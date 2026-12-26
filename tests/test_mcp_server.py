"""Unit tests for the PyCAPTA FastMCP server tools."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import numpy as np

from mcp_server import server


def _mock_pypi_response(status_code: int, payload: dict | None = None) -> MagicMock:
    """Create a mocked requests.Response object."""
    resp = MagicMock()
    resp.status_code = status_code
    if payload is not None:
        resp.json.return_value = payload
    else:
        resp.json.side_effect = ValueError("No JSON")
    return resp


def _existing_pkg_payload() -> dict:
    """Build a realistic mocked PyPI JSON payload for an established package."""
    now = datetime.now(timezone.utc)
    old_ts = (now - timedelta(days=500)).isoformat()
    new_ts = (now - timedelta(days=10)).isoformat()
    return {
        "info": {
            "name": "requests",
            "summary": "Python HTTP for Humans.",
            "description": "Send HTTP requests easily.",
            "version": "2.32.3",
            "project_urls": {"Source": "https://github.com/psf/requests"},
        },
        "releases": {
            "2.28.0": [
                {
                    "filename": "requests-2.28.0.tar.gz",
                    "packagetype": "sdist",
                    "upload_time_iso_8601": old_ts,
                    "digests": {"sha256": "hash_old"},
                }
            ],
            "2.29.0": [{"upload_time_iso_8601": old_ts, "digests": {"sha256": "h2"}}],
            "2.30.0": [{"upload_time_iso_8601": old_ts, "digests": {"sha256": "h3"}}],
            "2.31.0": [{"upload_time_iso_8601": old_ts, "digests": {"sha256": "h4"}}],
            "2.32.3": [
                {
                    "filename": "requests-2.32.3-py3-none-any.whl",
                    "packagetype": "bdist_wheel",
                    "upload_time_iso_8601": new_ts,
                    "digests": {"sha256": "hash_new"},
                }
            ],
        },
    }


@patch("subprocess.run")
@patch("provenance.analyzer.requests.get")
def test_check_package_provenance_existing(
    mock_get: MagicMock,
    mock_subprocess_run: MagicMock,
) -> None:
    """check_package_provenance returns structured evidence without installing."""
    mock_get.return_value = _mock_pypi_response(200, _existing_pkg_payload())

    result = server.check_package_provenance("requests")

    assert result["package_exists"] is True
    assert result["package_name"] == "requests"
    assert result["total_releases"] == 5
    assert result["repository_url"] == "https://github.com/psf/requests"
    mock_subprocess_run.assert_not_called()


@patch("provenance.analyzer.requests.get")
def test_check_package_provenance_missing(mock_get: MagicMock) -> None:
    """check_package_provenance handles HTTP 404 safely."""
    mock_get.return_value = _mock_pypi_response(404)

    result = server.check_package_provenance("nonexistent-pkg-xyz")

    assert result["package_exists"] is False
    assert result["package_name"] == "nonexistent-pkg-xyz"
    assert result["error"] is None


@patch("provenance.analyzer.requests.get")
def test_check_package_context_existing(mock_get: MagicMock) -> None:
    """check_package_context computes similarity using mocked embeddings."""
    mock_get.return_value = _mock_pypi_response(200, _existing_pkg_payload())

    mock_model = MagicMock()
    mock_model.encode.return_value = np.array([[1.0, 0.0], [0.99, 0.1]], dtype=float)
    original_model = server.context_analyzer._model
    server.context_analyzer._model = mock_model
    try:
        result = server.check_package_context(
            "requests",
            "Make HTTP GET requests to an API",
        )
    finally:
        server.context_analyzer._model = original_model

    assert result["error"] is None
    assert result["package_name"] == "requests"
    assert result["similarity_score"] is not None
    assert result["similarity_score"] > 0.99


@patch("provenance.analyzer.requests.get")
def test_check_package_context_invalid_task(mock_get: MagicMock) -> None:
    """Empty task_description returns a structured validation error."""
    result = server.check_package_context("requests", "   ")

    assert result["similarity_score"] is None
    assert result["error"] is not None
    mock_get.assert_not_called()


@patch("subprocess.run")
@patch("provenance.analyzer.requests.get")
def test_analyze_package_existing_allow(
    mock_get: MagicMock,
    mock_subprocess_run: MagicMock,
) -> None:
    """analyze_package returns ALLOW for a mature, relevant package without installing."""
    mock_get.return_value = _mock_pypi_response(200, _existing_pkg_payload())

    mock_model = MagicMock()
    mock_model.encode.return_value = np.array([[1.0, 0.0], [1.0, 0.0]], dtype=float)
    original_model = server.context_analyzer._model
    server.context_analyzer._model = mock_model
    try:
        result = server.analyze_package("requests", "Fetch JSON from HTTP API")
    finally:
        server.context_analyzer._model = original_model

    assert result["package_exists"] is True
    assert result["decision"] == "ALLOW"
    assert result["overall_risk"] == 0.0
    assert result["requires_human_review"] is False
    assert "provenance" in result
    assert "context" in result
    assert "risk" in result
    assert result["error"] is None
    mock_subprocess_run.assert_not_called()


@patch("provenance.analyzer.requests.get")
def test_analyze_package_missing_blocks(mock_get: MagicMock) -> None:
    """analyze_package returns BLOCK when package does not exist on PyPI."""
    mock_get.return_value = _mock_pypi_response(404)

    result = server.analyze_package("hallucinated-pkg", "Do something useful")

    assert result["package_exists"] is False
    assert result["decision"] == "BLOCK"
    assert result["overall_risk"] == 100.0
    assert "Hard-stop" in result["reason"]


@patch("provenance.analyzer.requests.get")
def test_analyze_package_invalid_task(mock_get: MagicMock) -> None:
    """analyze_package handles invalid task_description safely."""
    result = server.analyze_package("requests", "")

    assert result["decision"] is None
    assert result["error"] is not None
    mock_get.assert_not_called()


@patch("provenance.analyzer.requests.get")
def test_controlled_install_blocks_nonexistent_and_rejects_fabricated_assessment(
    mock_get: MagicMock,
) -> None:
    """controlled_install_package blocks 404 packages and rejects invalid assessment_id."""
    bad_id_res = server.controlled_install_package(
        package_name="requests",
        version="2.32.3",
        assessment_id="fabricated-id-999",
    )
    assert bad_id_res["installation_status"] == "REJECTED"
    assert "assessment_id" in bad_id_res["reason"]

    mock_get.return_value = _mock_pypi_response(404)
    blk_res = server.controlled_install_package(
        package_name="ghost-pkg-xyz",
        version="1.0.0",
        task_description="Install ghost",
    )
    assert blk_res["decision"] == "BLOCK"
    assert blk_res["installation_status"] == "REJECTED"


@patch("provenance.analyzer.requests.get")
def test_controlled_install_requires_human_approval_for_review(
    mock_get: MagicMock,
) -> None:
    """MCP callers cannot self-approve REVIEW packages."""
    now = datetime.now(timezone.utc)
    recent_ts = (now - timedelta(days=5)).isoformat()
    mock_get.return_value = _mock_pypi_response(
        200,
        {
            "info": {
                "name": "new-pkg",
                "summary": "A new package",
                "description": "A new package",
                "version": "0.1.0",
                "project_urls": {"Source": "https://github.com/example/new-pkg"},
            },
            "releases": {
                "0.1.0": [
                    {
                        "filename": "new_pkg-0.1.0-py3-none-any.whl",
                        "packagetype": "bdist_wheel",
                        "upload_time_iso_8601": recent_ts,
                        "digests": {"sha256": "a" * 64},
                    }
                ]
            },
        },
    )

    mock_model = MagicMock()
    mock_model.encode.return_value = np.array([[1.0, 0.0], [0.5, 0.866]], dtype=float)
    original_model = server.context_analyzer._model
    server.context_analyzer._model = mock_model
    try:
        res = server.controlled_install_package(
            package_name="new-pkg",
            version="0.1.0",
            task_description="Parse data",
        )
    finally:
        server.context_analyzer._model = original_model

    assert res["decision"] == "REVIEW"
    assert res["installation_status"] == "APPROVAL_REQUIRED"
    assert res["requires_human_approval"] is True


def test_controlled_install_rejects_mismatched_version_and_expired_assessment() -> None:
    """assessment_id must match exact package_version and not be expired."""
    import time

    server._ASSESSMENT_STORE["p0-ver-id"] = {
        "package_name": "requests",
        "package_version": "2.32.3",
        "decision": "ALLOW",
        "overall_risk": 10.0,
        "issued_at": time.monotonic(),
    }
    ver_mismatch = server.controlled_install_package(
        package_name="requests",
        version="2.31.0",
        assessment_id="p0-ver-id",
    )
    assert ver_mismatch["installation_status"] == "REJECTED"
    assert "version" in ver_mismatch["reason"].lower()

    server._ASSESSMENT_STORE["p0-expired-id"] = {
        "package_name": "requests",
        "package_version": "2.32.3",
        "decision": "ALLOW",
        "overall_risk": 10.0,
        "issued_at": time.monotonic() - server._ASSESSMENT_TTL_SECONDS - 10.0,
    }
    expired = server.controlled_install_package(
        package_name="requests",
        version="2.32.3",
        assessment_id="p0-expired-id",
    )
    assert expired["installation_status"] == "REJECTED"
    assert "expired" in expired["reason"].lower()


@patch("provenance.analyzer.requests.get")
def test_analyze_package_handles_negative_cosine_similarity(
    mock_get: MagicMock,
) -> None:
    """Negative cosine similarity from ContextAnalyzer maps cleanly to context_risk=100.0."""
    mock_get.return_value = _mock_pypi_response(200, _existing_pkg_payload())

    mock_model = MagicMock()
    mock_model.encode.return_value = np.array([[1.0, 0.0], [-0.5, 0.866]], dtype=float)
    original_model = server.context_analyzer._model
    server.context_analyzer._model = mock_model
    try:
        res = server.analyze_package("requests", "Unrelated task description")
    finally:
        server.context_analyzer._model = original_model

    assert res["error"] is None
    assert res["risk"]["context_risk"] == 100.0
    assert res["decision"] == "REVIEW"


@patch("provenance.analyzer.requests.get")
def test_resolve_latest_version_uses_info_version_over_release_key_order(
    mock_get: MagicMock,
) -> None:
    """Authoritative info['version'] wins even when '2.9.2' is last in releases."""
    payload = _existing_pkg_payload()
    payload["info"]["version"] = "2.32.3"
    payload["releases"] = {
        "2.32.3": [{"filename": "requests-2.32.3-py3-none-any.whl", "digests": {"sha256": "aaa"}}],
        "2.9.2": [{"filename": "requests-2.9.2-py3-none-any.whl", "digests": {"sha256": "bbb"}}],
    }
    mock_get.return_value = _mock_pypi_response(200, payload)

    prov = server.provenance_analyzer.analyze("requests")
    assert prov["package_version"] == "2.32.3"
    assert server._resolve_latest_version(prov) == "2.32.3"


def test_resolve_latest_version_fails_closed_on_missing_or_invalid_metadata() -> None:
    """Missing or invalid info['version'] returns None rather than release_files[-1]."""
    prov_missing = {
        "package_exists": True,
        "package_version": None,
        "release_files": [{"version": "2.9.2"}],
    }
    assert server._resolve_latest_version(prov_missing) is None

    prov_invalid = {
        "package_exists": True,
        "package_version": "not-a-valid-version!!!",
        "release_files": [{"version": "2.9.2"}],
    }
    assert server._resolve_latest_version(prov_invalid) is None


def test_resolve_latest_version_handles_explicit_requests() -> None:
    """Valid explicit version requests are preserved; invalid ones return None."""
    prov = {
        "package_exists": True,
        "package_version": "2.32.3",
        "release_files": [{"version": "2.9.2"}],
    }
    assert server._resolve_latest_version(prov, requested_version="2.31.0") == "2.31.0"
    assert server._resolve_latest_version(prov, requested_version=" 2.31.0 ") == "2.31.0"
    assert server._resolve_latest_version(prov, requested_version="bad;version") is None
    assert server._resolve_latest_version(prov, requested_version="   ") is None
