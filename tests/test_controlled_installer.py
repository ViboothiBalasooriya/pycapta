"""Unit tests for ControlledInstaller using mocked subprocess calls."""

from __future__ import annotations

import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

from installer import ControlledInstaller


def _create_fake_python(tmp_path: Path) -> Path:
    """Create a dummy file representing a virtual environment Python binary."""
    fake_python = tmp_path / "python.exe"
    fake_python.write_text("", encoding="utf-8")
    return fake_python


@patch("installer.controlled_installer.subprocess.run")
def test_allow_installation(mock_run: MagicMock, tmp_path: Path) -> None:
    """ALLOW decision permits installation and invokes pip in the target venv."""
    fake_python = _create_fake_python(tmp_path)
    mock_run.return_value = MagicMock(returncode=0, stdout="Successfully installed", stderr="")

    installer = ControlledInstaller(venv_python=fake_python, timeout=60)
    result = installer.install("requests", {"decision": "ALLOW"})

    assert result["package_name"] == "requests"
    assert result["decision"] == "ALLOW"
    assert result["installation_status"] == "INSTALLED"
    assert result["return_code"] == 0
    mock_run.assert_called_once()


@patch("installer.controlled_installer.subprocess.run")
def test_review_without_approval(mock_run: MagicMock, tmp_path: Path) -> None:
    """REVIEW decision without human_approved=True returns APPROVAL_REQUIRED."""
    fake_python = _create_fake_python(tmp_path)
    installer = ControlledInstaller(venv_python=fake_python)

    result = installer.install("some-pkg", {"decision": "REVIEW"}, human_approved=False)

    assert result["installation_status"] == "APPROVAL_REQUIRED"
    assert result["return_code"] is None
    mock_run.assert_not_called()


@patch("installer.controlled_installer.subprocess.run")
def test_review_with_approval(mock_run: MagicMock, tmp_path: Path) -> None:
    """REVIEW decision with human_approved=True proceeds with installation."""
    fake_python = _create_fake_python(tmp_path)
    mock_run.return_value = MagicMock(returncode=0, stdout="Installed", stderr="")

    installer = ControlledInstaller(venv_python=fake_python)
    result = installer.install("some-pkg", {"decision": "REVIEW"}, human_approved=True)

    assert result["installation_status"] == "INSTALLED"
    assert result["return_code"] == 0
    mock_run.assert_called_once()


@patch("installer.controlled_installer.subprocess.run")
def test_block_rejection(mock_run: MagicMock, tmp_path: Path) -> None:
    """BLOCK decision is always rejected even if human_approved=True."""
    fake_python = _create_fake_python(tmp_path)
    installer = ControlledInstaller(venv_python=fake_python)

    result = installer.install("evil-pkg", {"decision": "BLOCK"}, human_approved=True)

    assert result["installation_status"] == "REJECTED"
    assert result["return_code"] is None
    mock_run.assert_not_called()


@patch("installer.controlled_installer.subprocess.run")
def test_invalid_package_name(mock_run: MagicMock, tmp_path: Path) -> None:
    """Invalid package names, flags, or shell metacharacters are rejected."""
    fake_python = _create_fake_python(tmp_path)
    installer = ControlledInstaller(venv_python=fake_python)

    for bad_name in ("", "   ", "--index-url=http://evil", "pkg; rm -rf /", "pkg==1.0", "pkg && whoami"):
        result = installer.install(bad_name, {"decision": "ALLOW"})
        assert result["installation_status"] == "REJECTED"
        assert result["return_code"] is None

    mock_run.assert_not_called()


@patch("installer.controlled_installer.subprocess.run")
def test_invalid_decision(mock_run: MagicMock, tmp_path: Path) -> None:
    """Missing or unrecognized decisions are rejected safely."""
    fake_python = _create_fake_python(tmp_path)
    installer = ControlledInstaller(venv_python=fake_python)

    for bad_decision in ({}, {"decision": "SKIP"}, {"decision": None}, "ALLOW"):
        result = installer.install("requests", bad_decision)  # type: ignore[arg-type]
        assert result["installation_status"] == "REJECTED"
        assert result["return_code"] is None

    mock_run.assert_not_called()


@patch("installer.controlled_installer.subprocess.run")
def test_subprocess_failure(mock_run: MagicMock, tmp_path: Path) -> None:
    """Non-zero pip exit code returns FAILED with the return code and error."""
    fake_python = _create_fake_python(tmp_path)
    mock_run.return_value = MagicMock(
        returncode=1,
        stdout="",
        stderr="ERROR: Could not find a version",
    )

    installer = ControlledInstaller(venv_python=fake_python)
    result = installer.install("requests", {"decision": "ALLOW"})

    assert result["installation_status"] == "FAILED"
    assert result["return_code"] == 1
    assert "Could not find a version" in result["message"]


@patch("installer.controlled_installer.subprocess.run")
def test_subprocess_timeout(mock_run: MagicMock, tmp_path: Path) -> None:
    """Subprocess timeout returns TIMEOUT safely."""
    fake_python = _create_fake_python(tmp_path)
    mock_run.side_effect = subprocess.TimeoutExpired(cmd=["pip"], timeout=30)

    installer = ControlledInstaller(venv_python=fake_python, timeout=30)
    result = installer.install("requests", {"decision": "ALLOW"})

    assert result["installation_status"] == "TIMEOUT"
    assert result["return_code"] is None


@patch("installer.controlled_installer.subprocess.run")
def test_missing_venv_interpreter(mock_run: MagicMock, tmp_path: Path) -> None:
    """Missing venv Python interpreter fails without falling back to system Python."""
    missing_python = tmp_path / "missing_venv" / "python.exe"
    installer = ControlledInstaller(venv_python=missing_python)

    result = installer.install("requests", {"decision": "ALLOW"})

    assert result["installation_status"] == "FAILED"
    assert result["return_code"] is None
    assert "not found" in result["message"].lower()
    mock_run.assert_not_called()


@patch("installer.controlled_installer.subprocess.run")
def test_shell_true_is_never_used(mock_run: MagicMock, tmp_path: Path) -> None:
    """subprocess.run is always invoked with shell=False and an argument list."""
    fake_python = _create_fake_python(tmp_path)
    mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")

    installer = ControlledInstaller(venv_python=fake_python)
    installer.install("requests", {"decision": "ALLOW"})

    mock_run.assert_called_once()
    call_args, call_kwargs = mock_run.call_args
    assert isinstance(call_args[0], list)
    assert call_args[0] == [str(fake_python), "-m", "pip", "install", "requests"]
    assert call_kwargs.get("shell") is False


def _make_wheel_bytes(requires_dist: list[str] | None = None) -> bytes:
    """Create a valid in-memory wheel zip archive without executing code."""
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        meta = "Metadata-Version: 2.1\nName: demo-pkg\nVersion: 1.0.0\n"
        for dep in requires_dist or []:
            meta += f"Requires-Dist: {dep}\n"
        zf.writestr("demo_pkg-1.0.0.dist-info/METADATA", meta)
        zf.writestr("demo_pkg/__init__.py", "__version__ = '1.0.0'\n")
    return buf.getvalue()


@patch("installer.controlled_installer.subprocess.run")
@patch("installer.controlled_installer.requests.get")
def test_verified_wheel_allow_installs_with_sha256_and_audit_log(
    mock_get: MagicMock,
    mock_run: MagicMock,
    tmp_path: Path,
) -> None:
    """ALLOW decision downloads wheel, verifies SHA256, installs --no-index --no-deps, and logs."""
    import hashlib
    import json

    fake_python = _create_fake_python(tmp_path)
    wheel_bytes = _make_wheel_bytes()
    wheel_sha = hashlib.sha256(wheel_bytes).hexdigest()

    mock_get.return_value = MagicMock(status_code=200, content=wheel_bytes)
    mock_run.return_value = MagicMock(returncode=0, stdout="Installed", stderr="")
    audit_log = tmp_path / "audit.log"

    installer = ControlledInstaller(venv_python=fake_python)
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
                    "sha256": wheel_sha,
                }
            ]
        },
        audit_log_path=audit_log,
    )

    assert res["installation_status"] == "INSTALLED"
    assert res["artifact_verified"] is True
    assert res["artifact_sha256"] == wheel_sha
    cmd = mock_run.call_args[0][0]
    assert "--no-index" in cmd
    assert "--no-deps" in cmd
    assert mock_run.call_args[1]["shell"] is False

    log_entry = json.loads(audit_log.read_text(encoding="utf-8").strip())
    assert log_entry["package_name"] == "demo-pkg"
    assert log_entry["artifact_sha256"] == wheel_sha
    assert log_entry["installation_status"] == "INSTALLED"


@patch("installer.controlled_installer.subprocess.run")
@patch("installer.controlled_installer.requests.get")
def test_verified_wheel_rejects_sha256_mismatch(
    mock_get: MagicMock,
    mock_run: MagicMock,
    tmp_path: Path,
) -> None:
    """SHA256 mismatch stops installation before pip runs."""
    fake_python = _create_fake_python(tmp_path)
    mock_get.return_value = MagicMock(status_code=200, content=_make_wheel_bytes())

    installer = ControlledInstaller(venv_python=fake_python)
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
                    "sha256": "0" * 64,
                }
            ]
        },
    )

    assert res["installation_status"] == "VERIFICATION_FAILED"
    assert res["artifact_verified"] is False
    mock_run.assert_not_called()


def test_verified_wheel_rejects_block_and_mismatched_review_approval(tmp_path: Path) -> None:
    """BLOCK cannot be overridden; REVIEW approval must match exact package and version."""
    fake_python = _create_fake_python(tmp_path)
    installer = ControlledInstaller(venv_python=fake_python)

    prov = {
        "release_files": [
            {
                "version": "1.0.0",
                "filename": "demo_pkg-1.0.0-py3-none-any.whl",
                "packagetype": "bdist_wheel",
                "url": "https://files.pythonhosted.org/demo_pkg-1.0.0-py3-none-any.whl",
                "sha256": "a" * 64,
            }
        ]
    }

    blk = installer.install_verified_wheel(
        package_name="demo-pkg",
        decision_result={
            "package_name": "demo-pkg",
            "package_exists": True,
            "decision": "BLOCK",
            "overall_risk": 90.0,
        },
        provenance_data=prov,
        human_approved=True,
        approved_package="demo-pkg",
        approved_version="1.0.0",
    )
    assert blk["installation_status"] == "REJECTED"

    rev_wrong_ver = installer.install_verified_wheel(
        package_name="demo-pkg",
        decision_result={
            "package_name": "demo-pkg",
            "package_exists": True,
            "decision": "REVIEW",
            "overall_risk": 45.0,
        },
        provenance_data=prov,
        human_approved=True,
        approved_package="demo-pkg",
        approved_version="0.9.0",
    )
    assert rev_wrong_ver["installation_status"] == "APPROVAL_REQUIRED"


@patch("installer.controlled_installer.requests.get")
def test_verified_wheel_stops_on_missing_dependencies(
    mock_get: MagicMock,
    tmp_path: Path,
) -> None:
    """Stops before installing if wheel requires unassessed dependencies missing from venv."""
    import hashlib

    fake_python = _create_fake_python(tmp_path)
    wheel_bytes = _make_wheel_bytes(requires_dist=["urllib3>=2.0"])
    wheel_sha = hashlib.sha256(wheel_bytes).hexdigest()
    mock_get.return_value = MagicMock(status_code=200, content=wheel_bytes)

    installer = ControlledInstaller(venv_python=fake_python)
    with patch.object(installer, "get_installed_packages_in_venv", return_value=set()):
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
                        "sha256": wheel_sha,
                    }
                ]
            },
        )

    assert res["installation_status"] == "MISSING_DEPENDENCIES"
    assert "urllib3" in res["missing_dependencies"]
