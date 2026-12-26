"""Unit tests for the PyCAPTA Antigravity PreToolUse hook and configs."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock

import numpy as np

from context.analyzer import ContextAnalyzer
from hooks.pycapta_pre_install import (
    evaluate_hook_payload,
    extract_pip_install_targets,
)
from provenance.analyzer import PyPIProvenanceAnalyzer

ROOT_DIR = Path(__file__).resolve().parent.parent


def test_antigravity_configs_are_valid_json() -> None:
    """Validate .agents/mcp_config.json and .agents/hooks.json schemas."""
    mcp_cfg = json.loads(
        (ROOT_DIR / ".agents" / "mcp_config.json").read_text(encoding="utf-8")
    )
    assert "mcpServers" in mcp_cfg
    assert "pycapta" in mcp_cfg["mcpServers"]
    assert mcp_cfg["mcpServers"]["pycapta"]["args"] == ["-m", "mcp_server.server"]

    hooks_cfg = json.loads(
        (ROOT_DIR / ".agents" / "hooks.json").read_text(encoding="utf-8")
    )
    assert "pycapta-pre-install" in hooks_cfg
    pre_tool_use = hooks_cfg["pycapta-pre-install"]["PreToolUse"]
    assert pre_tool_use[0]["matcher"] == "run_command"


def test_extract_pip_aliases_and_multiple_packages() -> None:
    """Detect pip aliases, chained commands, and strip version specifiers."""
    for cmd in (
        "pip install requests==2.32.3 pydantic[email]>=2.0",
        "pip3 install -U requests pydantic",
        "python -m pip install requests pydantic",
        "py -m pip install requests pydantic",
        "uv pip install requests pydantic",
        "echo hi && pip install requests pydantic",
    ):
        is_pip, pkgs, err = extract_pip_install_targets(cmd)
        assert is_pip is True
        assert err is None
        assert pkgs == ["requests", "pydantic"]


def test_non_pip_command_allowed() -> None:
    """Non-pip commands are allowed without running PyCAPTA."""
    result = evaluate_hook_payload(
        {
            "toolCall": {
                "name": "run_command",
                "args": {"CommandLine": "pytest -v"},
            }
        }
    )
    assert result == {"decision": "allow"}


def test_hook_denies_block_package() -> None:
    """Non-existing package triggers BLOCK -> hook returns deny."""
    mock_prov = MagicMock(spec=PyPIProvenanceAnalyzer)
    mock_prov.analyze.return_value = {
        "package_exists": False,
        "package_name": "ghost-pkg",
    }

    result = evaluate_hook_payload(
        {
            "toolCall": {
                "name": "run_command",
                "args": {"CommandLine": "pip install ghost-pkg"},
            },
            "lastUserInput": "Install ghost-pkg",
        },
        provenance_analyzer=mock_prov,
    )
    assert result["decision"] == "deny"
    assert "BLOCKED" in result["reason"]


def test_hook_forces_ask_on_review_package() -> None:
    """REVIEW package triggers force_ask requiring explicit human confirmation."""
    mock_prov = MagicMock(spec=PyPIProvenanceAnalyzer)
    mock_prov.analyze.return_value = {
        "package_exists": True,
        "package_name": "new-pkg",
        "package_summary": "A new package.",
        "package_description": "A new package.",
        "package_age_days": 10,
        "total_releases": 2,
        "repository_url": "https://github.com/example/new-pkg",
        "sha256_hashes": ["abc"],
    }
    mock_model = MagicMock()
    mock_model.encode.return_value = np.array([[1.0, 0.0], [0.5, 0.866]])
    ctx = ContextAnalyzer(model=mock_model)

    result = evaluate_hook_payload(
        {
            "toolCall": {
                "name": "run_command",
                "args": {"CommandLine": "python -m pip install new-pkg"},
            },
            "lastUserInput": "Parse data with new-pkg",
        },
        provenance_analyzer=mock_prov,
        context_analyzer=ctx,
    )
    assert result["decision"] == "force_ask"
    assert "REVIEW REQUIRED" in result["reason"]


def test_hook_blocks_direct_pip_bypass_even_for_allow() -> None:
    """Even ALLOW packages cannot bypass ControlledInstaller via direct pip."""
    mock_prov = MagicMock(spec=PyPIProvenanceAnalyzer)
    mock_prov.analyze.return_value = {
        "package_exists": True,
        "package_name": "requests",
        "package_summary": "Python HTTP for Humans.",
        "package_description": "HTTP requests library.",
        "package_age_days": 3000,
        "total_releases": 100,
        "repository_url": "https://github.com/psf/requests",
        "sha256_hashes": ["abc"],
    }
    mock_model = MagicMock()
    mock_model.encode.return_value = np.array([[1.0, 0.0], [1.0, 0.0]])
    ctx = ContextAnalyzer(model=mock_model)

    result = evaluate_hook_payload(
        {
            "toolCall": {
                "name": "run_command",
                "args": {"CommandLine": "pip install requests"},
            },
            "lastUserInput": "Make HTTP GET requests",
        },
        provenance_analyzer=mock_prov,
        context_analyzer=ctx,
    )
    assert result["decision"] == "deny"
    assert "ControlledInstaller" in result["reason"]


def test_hook_fails_closed_on_requirements_file() -> None:
    """pip install -r requirements.txt fails closed with deny."""
    result = evaluate_hook_payload(
        {
            "toolCall": {
                "name": "run_command",
                "args": {"CommandLine": "pip install -r requirements.txt"},
            }
        }
    )
    assert result["decision"] == "deny"
    assert "bypasses" in result["reason"]
