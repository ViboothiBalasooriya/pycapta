"""Unit tests for PyPIProvenanceAnalyzer using mocked HTTP responses."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import requests

from provenance import PyPIProvenanceAnalyzer


def _mock_response(status_code: int, payload: dict | None = None) -> MagicMock:
    """Create a mocked requests.Response object."""
    response = MagicMock()
    response.status_code = status_code
    if payload is not None:
        response.json.return_value = payload
    else:
        response.json.side_effect = ValueError("No JSON body")
    return response


@patch("provenance.analyzer.requests.get")
def test_existing_package(mock_get: MagicMock) -> None:
    """Existing package returns structured metadata, hashes, and release info."""
    upload_ts = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
    mock_get.return_value = _mock_response(
        200,
        {
            "info": {
                "name": "requests",
                "summary": "Python HTTP for Humans.",
                "description": "Requests allows you to send HTTP/1.1 requests.",
                "version": "2.32.3",
                "project_urls": {"Homepage": "https://requests.readthedocs.io"},
            },
            "releases": {
                "2.32.3": [
                    {
                        "filename": "requests-2.32.3-py3-none-any.whl",
                        "packagetype": "bdist_wheel",
                        "url": "https://files.pythonhosted.org/requests-2.32.3.whl",
                        "upload_time_iso_8601": upload_ts,
                        "digests": {"sha256": "abc123sha256"},
                    }
                ]
            },
            "urls": [],
        },
    )

    analyzer = PyPIProvenanceAnalyzer()
    result = analyzer.analyze("requests")

    assert result["package_exists"] is True
    assert result["package_name"] == "requests"
    assert result["package_summary"] == "Python HTTP for Humans."
    assert result["package_age_days"] is not None
    assert result["package_age_days"] >= 29
    assert result["total_releases"] == 1
    assert result["latest_release_date"] is not None
    assert result["sha256_hashes"] == ["abc123sha256"]
    assert len(result["release_files"]) == 1
    assert result["release_files"][0]["filename"] == "requests-2.32.3-py3-none-any.whl"
    assert result["error"] is None


@patch("provenance.analyzer.requests.get")
def test_non_existing_package(mock_get: MagicMock) -> None:
    """HTTP 404 returns package_exists=False without raising an error."""
    mock_get.return_value = _mock_response(404)

    analyzer = PyPIProvenanceAnalyzer()
    result = analyzer.analyze("definitely-not-a-real-pypi-pkg-xyz")

    assert result["package_exists"] is False
    assert result["package_name"] == "definitely-not-a-real-pypi-pkg-xyz"
    assert result["total_releases"] == 0
    assert result["release_files"] == []
    assert result["sha256_hashes"] == []
    assert result["error"] is None


@patch("provenance.analyzer.requests.get")
def test_missing_metadata(mock_get: MagicMock) -> None:
    """Incomplete PyPI metadata is handled safely without assuming malice."""
    mock_get.return_value = _mock_response(
        200,
        {
            "info": {
                "name": "minimal-pkg",
                "summary": None,
                "project_urls": None,
                "home_page": None,
            },
            "releases": {},
            "urls": [],
        },
    )

    analyzer = PyPIProvenanceAnalyzer()
    result = analyzer.analyze("minimal-pkg")

    assert result["package_exists"] is True
    assert result["package_name"] == "minimal-pkg"
    assert result["package_summary"] is None
    assert result["package_age_days"] is None
    assert result["total_releases"] == 0
    assert result["latest_release_date"] is None
    assert result["project_urls"] == {}
    assert result["repository_url"] is None
    assert result["release_files"] == []
    assert result["sha256_hashes"] == []
    assert result["attestation_available"] is None
    assert result["error"] is None


@patch("provenance.analyzer.requests.get")
def test_multiple_releases_age_and_latest_date(mock_get: MagicMock) -> None:
    """Package age uses earliest upload; latest_release_date uses newest upload."""
    now = datetime.now(timezone.utc)
    older_ts = (now - timedelta(days=100)).replace(microsecond=0)
    newer_ts = (now - timedelta(days=5)).replace(microsecond=0)

    mock_get.return_value = _mock_response(
        200,
        {
            "info": {"name": "multi-rel", "version": "0.2.0"},
            "releases": {
                "0.1.0": [
                    {
                        "filename": "multi-rel-0.1.0.tar.gz",
                        "packagetype": "sdist",
                        "upload_time_iso_8601": older_ts.isoformat(),
                        "digests": {"sha256": "hash_old"},
                    }
                ],
                "0.2.0": [
                    {
                        "filename": "multi-rel-0.2.0-py3-none-any.whl",
                        "packagetype": "bdist_wheel",
                        "upload_time_iso_8601": newer_ts.isoformat(),
                        "digests": {"sha256": "hash_new"},
                    }
                ],
            },
        },
    )

    analyzer = PyPIProvenanceAnalyzer()
    result = analyzer.analyze("multi-rel")

    assert result["package_exists"] is True
    assert result["total_releases"] == 2
    assert result["package_age_days"] is not None
    assert 99 <= result["package_age_days"] <= 101
    assert result["latest_release_date"] == newer_ts.isoformat()
    assert result["sha256_hashes"] == ["hash_old", "hash_new"]


@patch("provenance.analyzer.requests.get")
def test_repository_url_extraction(mock_get: MagicMock) -> None:
    """Repository URL is extracted from project_urls or fallback home_page."""
    mock_get.return_value = _mock_response(
        200,
        {
            "info": {
                "name": "repo-pkg",
                "project_urls": {
                    "Documentation": "https://docs.example.org",
                    "Source Code": "https://github.com/example/repo-pkg",
                },
            },
            "releases": {},
        },
    )

    analyzer = PyPIProvenanceAnalyzer()
    result = analyzer.analyze("repo-pkg")

    assert result["repository_url"] == "https://github.com/example/repo-pkg"
    assert result["project_urls"]["Documentation"] == "https://docs.example.org"


@patch("provenance.analyzer.requests.get")
def test_api_connection_failure(mock_get: MagicMock) -> None:
    """Connection errors and timeouts return structured error responses."""
    mock_get.side_effect = requests.exceptions.ConnectionError("DNS resolution failed")

    analyzer = PyPIProvenanceAnalyzer()
    result = analyzer.analyze("requests")

    assert result["package_exists"] is False
    assert result["error"] is not None
    assert "Connection error" in result["error"]


@patch("provenance.analyzer.requests.get")
def test_attestation_via_provenance_field(mock_get: MagicMock) -> None:
    """Attestation is marked True when a release file includes a provenance URL."""
    mock_get.return_value = _mock_response(
        200,
        {
            "info": {"name": "attested-pkg", "version": "1.0.0"},
            "releases": {
                "1.0.0": [
                    {
                        "filename": "attested_pkg-1.0.0-py3-none-any.whl",
                        "packagetype": "bdist_wheel",
                        "upload_time_iso_8601": "2026-01-01T00:00:00Z",
                        "digests": {"sha256": "hash_attested"},
                        "provenance": "https://pypi.org/integrity/attested-pkg/1.0.0/attested_pkg-1.0.0-py3-none-any.whl/provenance",
                    }
                ]
            },
        },
    )

    analyzer = PyPIProvenanceAnalyzer()
    result = analyzer.analyze("attested-pkg")

    assert result["attestation_available"] is True
