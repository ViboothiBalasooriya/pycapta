"""Security verification audit tests for Step 05 Installation Protection."""

from __future__ import annotations

import hashlib
import io
import json
import zipfile
from pathlib import Path
from unittest.mock import MagicMock, patch

from installer.controlled_installer import ControlledInstaller


def _make_fake_python(tmp_path: Path) -> Path:
    """Create a dummy virtual environment interpreter file."""
    venv_py = tmp_path / "controlled_venv" / "Scripts" / "python.exe"
    venv_py.parent.mkdir(parents=True, exist_ok=True)
    venv_py.write_text("", encoding="utf-8")
    return venv_py


def _make_wheel_bytes(pkg: str = "demo-pkg", ver: str = "1.0.0") -> bytes:
    """Build a minimal valid wheel zip archive in memory."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        meta = f"Metadata-Version: 2.1\nName: {pkg}\nVersion: {ver}\n"
        zf.writestr(f"{pkg.replace('-', '_')}-{ver}.dist-info/METADATA", meta)
        zf.writestr(f"{pkg.replace('-', '_')}/__init__.py", "")
    return buf.getvalue()


@patch("installer.controlled_installer.subprocess.run")
@patch("installer.controlled_installer.requests.get")
def test_missing_hash_prevents_installation(
    mock_get: MagicMock,
    mock_run: MagicMock,
    tmp_path: Path,
) -> None:
    """Missing SHA256 in release metadata fails closed before download or pip."""
    venv_py = _make_fake_python(tmp_path)
    installer = ControlledInstaller(venv_python=venv_py)

    res = installer.install_verified_wheel(
        package_name="demo-pkg",
        decision_result={
            "package_name": "demo-pkg",
            "package_exists": True,
            "decision": "ALLOW",
            "overall_risk": 10.0,
        },
        provenance_data={
            "release_files": [
                {
                    "version": "1.0.0",
                    "filename": "demo_pkg-1.0.0-py3-none-any.whl",
                    "packagetype": "bdist_wheel",
                    "url": "https://files.pythonhosted.org/demo_pkg-1.0.0-py3-none-any.whl",
                    "sha256": None,
                }
            ]
        },
    )

    assert res["installation_status"] == "FAILED"
    assert "Missing or invalid SHA256" in res["message"]
    mock_get.assert_not_called()
    mock_run.assert_not_called()


@patch("installer.controlled_installer.subprocess.run")
@patch("installer.controlled_installer.requests.get")
def test_review_without_approval_and_wrong_package_approval(
    mock_get: MagicMock,
    mock_run: MagicMock,
    tmp_path: Path,
) -> None:
    """REVIEW requires human_approved=True AND exact matching package and version."""
    venv_py = _make_fake_python(tmp_path)
    wheel_bytes = _make_wheel_bytes()
    wheel_sha = hashlib.sha256(wheel_bytes).hexdigest()
    installer = ControlledInstaller(venv_python=venv_py)

    prov = {
        "release_files": [
            {
                "version": "1.0.0",
                "filename": "demo_pkg-1.0.0-py3-none-any.whl",
                "packagetype": "bdist_wheel",
                "url": "https://files.pythonhosted.org/demo_pkg-1.0.0-py3-none-any.whl",
                "sha256": wheel_sha,
            }
        ]
    }
    decision = {
        "package_name": "demo-pkg",
        "package_exists": True,
        "decision": "REVIEW",
        "overall_risk": 45.0,
    }

    # 1. No approval
    r1 = installer.install_verified_wheel(
        package_name="demo-pkg",
        decision_result=decision,
        provenance_data=prov,
        human_approved=False,
    )
    assert r1["installation_status"] == "APPROVAL_REQUIRED"

    # 2. Approval for a different package
    r2 = installer.install_verified_wheel(
        package_name="demo-pkg",
        decision_result=decision,
        provenance_data=prov,
        human_approved=True,
        approved_package="other-pkg",
        approved_version="1.0.0",
    )
    assert r2["installation_status"] == "APPROVAL_REQUIRED"

    mock_get.assert_not_called()
    mock_run.assert_not_called()


@patch("installer.controlled_installer.subprocess.run")
def test_ensure_controlled_venv_uses_shell_false_and_list_args(
    mock_run: MagicMock,
    tmp_path: Path,
) -> None:
    """Virtual environment creation uses argument list and shell=False."""
    base_py = tmp_path / "base_python.exe"
    base_py.write_text("", encoding="utf-8")
    target_dir = tmp_path / "new_venv"

    def create_venv_side_effect(cmd, **kwargs):
        assert isinstance(cmd, list)
        assert kwargs.get("shell") is False
        py = target_dir / "Scripts" / "python.exe"
        py.parent.mkdir(parents=True, exist_ok=True)
        py.write_text("", encoding="utf-8")
        return MagicMock(returncode=0, stdout="", stderr="")

    mock_run.side_effect = create_venv_side_effect
    venv_py, err = ControlledInstaller.ensure_controlled_venv(target_dir, base_py)
    assert err is None
    assert venv_py == target_dir / "Scripts" / "python.exe"


@patch("installer.controlled_installer.subprocess.run")
@patch("installer.controlled_installer.requests.get")
def test_audit_log_records_denial_and_sanitizes_control_chars(
    mock_get: MagicMock,
    mock_run: MagicMock,
    tmp_path: Path,
) -> None:
    """Audit log records BLOCK denial and strips newline injection characters."""
    venv_py = _make_fake_python(tmp_path)
    audit_log = tmp_path / "audit.log"
    installer = ControlledInstaller(venv_python=venv_py)

    res = installer.install_verified_wheel(
        package_name="evil-pkg\nFAKE_LOG_ENTRY",
        decision_result={
            "package_name": "evil-pkg",
            "package_exists": True,
            "decision": "BLOCK",
            "overall_risk": 95.0,
        },
        provenance_data={"release_files": []},
        human_approved=True,
        audit_log_path=audit_log,
    )

    assert res["installation_status"] == "REJECTED"
    lines = audit_log.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 1
    parsed = json.loads(lines[0])
    assert parsed["installation_status"] == "REJECTED"
    assert "\n" not in parsed["package_name"]
    mock_get.assert_not_called()
    mock_run.assert_not_called()
