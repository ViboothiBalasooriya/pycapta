"""Security & Bypass Audit regression tests for PyCAPTA."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock

import numpy as np

from context.analyzer import ContextAnalyzer
from hooks.pycapta_pre_install import extract_pip_install_targets
from installer.controlled_installer import ControlledInstaller
from mcp_server import server
from system_protection.gateway import SystemProtectionGateway


def test_quoted_python_path_with_spaces_and_chained_commands() -> None:
    """Quoted paths with spaces and chained commands are still detected."""
    is_pip, pkgs, err = extract_pip_install_targets(
        'echo ok && "C:\\Program Files\\Python314\\python.exe" -m pip install "requests[security]>=2.31.0"'
    )
    assert is_pip is True
    assert err is None
    assert pkgs == ["requests"]


def test_wheel_selection_rejects_mismatched_filename_prefix() -> None:
    """select_compatible_wheel rejects wheel whose filename belongs to another package."""
    wheel, err = ControlledInstaller.select_compatible_wheel(
        package_name="requests",
        release_files=[
            {
                "version": "1.0.0",
                "filename": "evil_pkg-1.0.0-py3-none-any.whl",
                "packagetype": "bdist_wheel",
                "url": "https://files.pythonhosted.org/evil_pkg-1.0.0-py3-none-any.whl",
                "sha256": "a" * 64,
            }
        ],
    )
    assert wheel is None
    assert err is not None and "does not match package" in err


def test_wheel_selection_rejects_non_https_url() -> None:
    """select_compatible_wheel rejects http:// or file:// artifact URLs."""
    wheel, err = ControlledInstaller.select_compatible_wheel(
        package_name="requests",
        release_files=[
            {
                "version": "1.0.0",
                "filename": "requests-1.0.0-py3-none-any.whl",
                "packagetype": "bdist_wheel",
                "url": "http://insecure.example.com/requests-1.0.0-py3-none-any.whl",
                "sha256": "a" * 64,
            }
        ],
    )
    assert wheel is None
    assert err is not None and "HTTPS" in err


def test_gateway_blocks_chained_block_package_even_with_allow_package(tmp_path: Path) -> None:
    """If any package in a multi-package install is BLOCK, the entire command is denied."""
    mock_prov = MagicMock()
    mock_prov.analyze.side_effect = [
        {
            "package_exists": True,
            "package_name": "requests",
            "package_summary": "HTTP",
            "package_description": "HTTP",
            "package_age_days": 3000,
            "total_releases": 100,
            "repository_url": "https://github.com/psf/requests",
            "sha256_hashes": ["a" * 64],
        },
        {"package_exists": False, "package_name": "ghost-pkg"},
    ]
    mock_model = MagicMock()
    mock_model.encode.return_value = np.array([[1.0, 0.0], [1.0, 0.0]])
    gw = SystemProtectionGateway(
        mode="protected",
        events_log_path=tmp_path / "events.jsonl",
        provenance_analyzer=mock_prov,
        context_analyzer=ContextAnalyzer(model=mock_model),
    )
    res = gw.intercept_command("pip install requests ghost-pkg")
    assert res["allowed"] is False
    assert res["outcome"] == "BLOCKED"


def test_mcp_rejects_fabricated_assessment_id() -> None:
    """MCP controlled_install_package rejects unknown assessment_id."""
    res = server.controlled_install_package(
        package_name="requests",
        version="2.32.3",
        assessment_id="forged-id-123",
    )
    assert res["installation_status"] == "REJECTED"
    assert "assessment_id" in res["reason"]
