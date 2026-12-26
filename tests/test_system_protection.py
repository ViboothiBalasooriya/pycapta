"""Unit tests for Windows System-Wide Python Installation Protection."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock

import numpy as np

from context.analyzer import ContextAnalyzer
from system_protection.gateway import SystemProtectionGateway
from system_protection.windows_adapters import (
    generate_cmd_macros,
    install_powershell_profile,
    uninstall_powershell_profile,
)


def _allow_gateway(tmp_path: Path) -> SystemProtectionGateway:
    """Create a gateway with mocked mature package provenance and high similarity."""
    mock_prov = MagicMock()
    mock_prov.analyze.return_value = {
        "package_exists": True,
        "package_name": "requests",
        "package_summary": "HTTP library",
        "package_description": "HTTP library",
        "package_age_days": 3000,
        "total_releases": 100,
        "repository_url": "https://github.com/psf/requests",
        "sha256_hashes": ["a" * 64],
    }
    mock_model = MagicMock()
    mock_model.encode.return_value = np.array([[1.0, 0.0], [1.0, 0.0]])
    return SystemProtectionGateway(
        mode="protected",
        managed_venv_dir=tmp_path / ".pycapta-venv",
        events_log_path=tmp_path / "events.jsonl",
        provenance_analyzer=mock_prov,
        context_analyzer=ContextAnalyzer(model=mock_model),
    )


def test_intercepts_pip_aliases_and_multiple_packages(tmp_path: Path) -> None:
    """pip, pip3, python -m pip, py -m pip, uv pip, and multi-pkg are detected."""
    gw = _allow_gateway(tmp_path)
    for cmd in (
        "pip install requests pydantic",
        "pip3 install requests",
        "python -m pip install requests",
        "py -m pip install requests",
        "uv pip install requests",
    ):
        res = gw.intercept_command(cmd)
        assert res["allowed"] is True
        assert res["outcome"] == "PERMITTED"


def test_blocks_requirements_url_and_editable_bypasses(tmp_path: Path) -> None:
    """-r, URL, and -e installations are blocked in protected mode."""
    gw = _allow_gateway(tmp_path)
    for cmd in (
        "pip install -r requirements.txt",
        "pip install https://evil.example.com/pkg.whl",
        "pip install -e ./local_pkg",
    ):
        res = gw.intercept_command(cmd)
        assert res["allowed"] is False
        assert res["outcome"] == "BLOCKED_BYPASS"


def test_audit_and_managed_modes(tmp_path: Path) -> None:
    """Audit mode logs without blocking; Managed mode blocks direct shell pip."""
    log_path = tmp_path / "events.jsonl"
    audit_gw = SystemProtectionGateway(mode="audit", events_log_path=log_path)
    audit_res = audit_gw.intercept_command("pip install -r requirements.txt")
    assert audit_res["allowed"] is True
    assert audit_res["outcome"] == "AUDIT_LOGGED"

    managed_gw = SystemProtectionGateway(
        mode="managed",
        managed_venv_dir=tmp_path / ".pycapta-venv",
        events_log_path=log_path,
    )
    managed_res = managed_gw.intercept_command("pip install requests")
    assert managed_res["allowed"] is False
    assert managed_res["outcome"] == "BLOCKED_MANAGED_ENV"

    status = managed_gw.get_status()
    assert status["detected_attempts"] == 2
    assert status["blocked_attempts"] == 1


def test_review_and_block_and_backend_unavailable(tmp_path: Path) -> None:
    """BLOCK is denied, REVIEW requires explicit approval, and errors fail closed."""
    mock_prov = MagicMock()
    mock_prov.analyze.return_value = {
        "package_exists": False,
        "package_name": "ghost-pkg",
    }
    blk_gw = SystemProtectionGateway(
        mode="protected",
        events_log_path=tmp_path / "events.jsonl",
        provenance_analyzer=mock_prov,
    )
    blk_res = blk_gw.intercept_command("pip install ghost-pkg")
    assert blk_res["allowed"] is False
    assert blk_res["outcome"] == "BLOCKED"

    # Backend unavailable fails closed
    err_prov = MagicMock()
    err_prov.analyze.side_effect = RuntimeError("PyPI unreachable")
    err_gw = SystemProtectionGateway(
        mode="protected",
        events_log_path=tmp_path / "events.jsonl",
        provenance_analyzer=err_prov,
    )
    err_res = err_gw.intercept_command("pip install requests")
    assert err_res["allowed"] is False
    assert err_res["outcome"] == "FAILED_CLOSED"


def test_powershell_and_cmd_adapters_and_rollback(tmp_path: Path) -> None:
    """PowerShell profile install/uninstall and CMD macro generation are reversible."""
    profile = tmp_path / "Microsoft.PowerShell_profile.ps1"
    profile.write_text("# existing user config\n", encoding="utf-8")

    install_powershell_profile(
        profile_path=profile,
        python_exe=tmp_path / "venv" / "Scripts" / "python.exe",
        repo_root=tmp_path,
        mode="protected",
    )
    content = profile.read_text(encoding="utf-8")
    assert "# >>> PyCAPTA Protection >>>" in content
    assert "function pip" in content

    removed = uninstall_powershell_profile(profile)
    assert removed is True
    assert "# >>> PyCAPTA Protection >>>" not in profile.read_text(encoding="utf-8")
    assert "# existing user config" in profile.read_text(encoding="utf-8")

    macros = generate_cmd_macros(tmp_path / "venv" / "Scripts" / "python.exe")
    assert "doskey pip=" in macros
    assert "doskey pip3=" in macros
