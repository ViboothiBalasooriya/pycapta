"""PyPI provenance evidence extractor for PyCAPTA.

Collects objective package metadata, release history, distribution hashes,
repository links, and PEP 740 digital attestation availability from the
official PyPI JSON API without installing or executing the target package.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote

import requests

from config import settings

logger = logging.getLogger("pycapta.provenance")

_REPO_KEY_PRIORITY = (
    "repository",
    "source",
    "source code",
    "github",
    "gitlab",
    "bitbucket",
    "code",
)

_REPO_HOSTS = (
    "github.com",
    "gitlab.com",
    "bitbucket.org",
    "codeberg.org",
    "sr.ht",
)


class PyPIProvenanceAnalyzer:
    """Extracts pre-installation provenance evidence from public PyPI."""

    def __init__(
        self,
        base_url: str = settings.pypi_api_base_url,
        timeout: int = settings.request_timeout_seconds,
        session: requests.Session | None = None,
    ) -> None:
        """Initialize the analyzer with PyPI API settings.

        Args:
            base_url: Base URL for the PyPI JSON API.
            timeout: HTTP request timeout in seconds.
            session: Optional requests.Session for connection reuse or testing.
        """
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.session = session

    def analyze(
        self,
        package_name: str,
        check_integrity_api: bool = False,
    ) -> dict[str, Any]:
        """Collect provenance metadata for a PyPI package.

        Args:
            package_name: Name of the Python package on PyPI.
            check_integrity_api: When True, query PyPI's PEP 740 Integrity API
                if the main JSON payload does not include provenance links.

        Returns:
            Structured dictionary of provenance evidence. Missing metadata is
            represented safely as None or empty collections.
        """
        cleaned_name = package_name.strip()
        if not cleaned_name:
            return self._empty_result(
                package_name=package_name,
                package_exists=False,
                error="Package name must not be empty.",
            )

        payload, exists, error = self._fetch_package_json(cleaned_name)
        if not exists or payload is None:
            return self._empty_result(
                package_name=cleaned_name,
                package_exists=False,
                error=error,
            )

        info = payload.get("info") if isinstance(payload.get("info"), dict) else {}
        releases = (
            payload.get("releases")
            if isinstance(payload.get("releases"), dict)
            else {}
        )
        urls = payload.get("urls") if isinstance(payload.get("urls"), list) else []

        canonical_name = info.get("name") or cleaned_name
        summary = info.get("summary")
        description = info.get("description")
        latest_version = info.get("version")

        project_urls = self._normalize_project_urls(info.get("project_urls"))
        repository_url = self._extract_repository_url(
            project_urls=project_urls,
            home_page=info.get("home_page"),
        )

        (
            package_age_days,
            total_releases,
            latest_release_date,
            release_files,
            sha256_hashes,
            attestation_available,
        ) = self._extract_release_metrics(
            releases=releases,
            urls=urls,
            latest_version=latest_version,
        )

        if attestation_available is None and check_integrity_api and latest_version:
            attestation_available = self._check_integrity_for_files(
                package_name=canonical_name,
                version=str(latest_version),
                release_files=release_files,
            )

        return {
            "package_exists": True,
            "package_name": canonical_name,
            "package_version": (
                latest_version.strip()
                if isinstance(latest_version, str) and latest_version.strip()
                else None
            ),
            "package_summary": summary,
            "package_description": description,
            "package_age_days": package_age_days,
            "total_releases": total_releases,
            "latest_release_date": latest_release_date,
            "project_urls": project_urls,
            "repository_url": repository_url,
            "release_files": release_files,
            "sha256_hashes": sha256_hashes,
            "attestation_available": attestation_available,
            "error": None,
        }

    def _empty_result(
        self,
        package_name: str,
        package_exists: bool,
        error: str | None = None,
    ) -> dict[str, Any]:
        """Build a safe default response when a package is absent or unreachable."""
        return {
            "package_exists": package_exists,
            "package_name": package_name,
            "package_version": None,
            "package_summary": None,
            "package_description": None,
            "package_age_days": None,
            "total_releases": 0,
            "latest_release_date": None,
            "project_urls": {},
            "repository_url": None,
            "release_files": [],
            "sha256_hashes": [],
            "attestation_available": None,
            "error": error,
        }

    def _http_get(self, url: str) -> requests.Response:
        """Perform an HTTP GET using the configured session or requests.get."""
        if self.session is not None:
            return self.session.get(url, timeout=self.timeout)
        return requests.get(url, timeout=self.timeout)

    def _fetch_package_json(
        self,
        package_name: str,
    ) -> tuple[dict[str, Any] | None, bool, str | None]:
        """Fetch package JSON metadata from the official PyPI API.

        Returns:
            Tuple of (payload, package_exists, error_message).
        """
        url = f"{self.base_url}/{quote(package_name, safe='')}/json"
        try:
            response = self._http_get(url)
        except requests.exceptions.Timeout:
            logger.warning("Timeout querying PyPI for package '%s'", package_name)
            return None, False, f"Request timed out after {self.timeout}s."
        except requests.exceptions.ConnectionError as exc:
            logger.warning(
                "Connection error querying PyPI for package '%s': %s",
                package_name,
                exc,
            )
            return None, False, f"Connection error: {exc}"
        except requests.exceptions.RequestException as exc:
            logger.warning(
                "HTTP request failed for package '%s': %s",
                package_name,
                exc,
            )
            return None, False, f"Request failed: {exc}"

        if response.status_code == 404:
            return None, False, None

        if response.status_code != 200:
            return (
                None,
                False,
                f"Unexpected PyPI API status code: {response.status_code}",
            )

        try:
            data = response.json()
        except ValueError as exc:
            return None, False, f"Invalid JSON response from PyPI: {exc}"

        if not isinstance(data, dict):
            return None, False, "Unexpected non-object JSON payload from PyPI."

        return data, True, None

    @staticmethod
    def _normalize_project_urls(raw_urls: Any) -> dict[str, str]:
        """Safely normalize project_urls into a string-to-string dictionary."""
        if not isinstance(raw_urls, dict):
            return {}
        return {
            str(key): str(value)
            for key, value in raw_urls.items()
            if key is not None and value is not None
        }

    @staticmethod
    def _extract_repository_url(
        project_urls: dict[str, str],
        home_page: Any,
    ) -> str | None:
        """Identify the most likely source repository URL from package metadata."""
        lowered = {key.strip().lower(): value for key, value in project_urls.items()}

        for candidate_key in _REPO_KEY_PRIORITY:
            if candidate_key in lowered and lowered[candidate_key]:
                return lowered[candidate_key]

        # Fall back to any URL pointing to a known source-code hosting domain.
        for value in project_urls.values():
            lower_val = value.lower()
            if any(host in lower_val for host in _REPO_HOSTS):
                return value

        if isinstance(home_page, str) and home_page.strip():
            lower_home = home_page.lower()
            if any(host in lower_home for host in _REPO_HOSTS):
                return home_page.strip()

        return None

    @staticmethod
    def _parse_timestamp(raw_ts: Any) -> datetime | None:
        """Parse an ISO-8601 timestamp string into a UTC-aware datetime."""
        if not isinstance(raw_ts, str) or not raw_ts.strip():
            return None

        normalized = raw_ts.strip()
        if normalized.endswith("Z"):
            normalized = normalized[:-1] + "+00:00"

        try:
            parsed = datetime.fromisoformat(normalized)
        except ValueError:
            return None

        if parsed.tzinfo is None:
            return parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)

    def _extract_release_metrics(
        self,
        releases: dict[str, Any],
        urls: list[dict[str, Any]],
        latest_version: Any,
    ) -> tuple[
        int | None,
        int,
        str | None,
        list[dict[str, Any]],
        list[str],
        bool | None,
    ]:
        """Extract age, release counts, file records, hashes, and attestation hints."""
        total_releases = len(releases)
        timestamps: list[datetime] = []
        release_files: list[dict[str, Any]] = []
        sha256_hashes: list[str] = []
        seen_hashes: set[str] = set()
        attestation_available: bool | None = None

        def record_file(file_entry: dict[str, Any], version: str | None) -> None:
            nonlocal attestation_available
            ts = self._parse_timestamp(
                file_entry.get("upload_time_iso_8601")
                or file_entry.get("upload_time")
            )
            if ts is not None:
                timestamps.append(ts)

            digests = (
                file_entry.get("digests")
                if isinstance(file_entry.get("digests"), dict)
                else {}
            )
            sha256 = digests.get("sha256")
            if isinstance(sha256, str) and sha256 and sha256 not in seen_hashes:
                seen_hashes.add(sha256)
                sha256_hashes.append(sha256)

            if file_entry.get("provenance"):
                attestation_available = True

            release_files.append(
                {
                    "version": version,
                    "filename": file_entry.get("filename"),
                    "packagetype": file_entry.get("packagetype"),
                    "url": file_entry.get("url"),
                    "upload_time": (
                        file_entry.get("upload_time_iso_8601")
                        or file_entry.get("upload_time")
                    ),
                    "sha256": sha256,
                }
            )

        for version, files in releases.items():
            if not isinstance(files, list):
                continue
            for file_entry in files:
                if isinstance(file_entry, dict):
                    record_file(file_entry, str(version))

        # Some PyPI responses or minimal mocks populate 'urls' without 'releases'.
        if not release_files and urls:
            version_str = str(latest_version) if latest_version else None
            for file_entry in urls:
                if isinstance(file_entry, dict):
                    record_file(file_entry, version_str)

        package_age_days: int | None = None
        latest_release_date: str | None = None

        if timestamps:
            earliest = min(timestamps)
            latest = max(timestamps)
            now = datetime.now(timezone.utc)
            package_age_days = max(0, (now - earliest).days)
            latest_release_date = latest.isoformat()

        return (
            package_age_days,
            total_releases,
            latest_release_date,
            release_files,
            sha256_hashes,
            attestation_available,
        )

    def _check_integrity_for_files(
        self,
        package_name: str,
        version: str,
        release_files: list[dict[str, Any]],
    ) -> bool | None:
        """Query PyPI's PEP 740 Integrity API for the latest release files."""
        target_files = [
            f for f in release_files if f.get("version") == version and f.get("filename")
        ]
        if not target_files:
            return None

        # Derive root origin from base_url (e.g. https://pypi.org/pypi -> https://pypi.org)
        origin = self.base_url.removesuffix("/pypi")
        saw_404 = False

        for file_info in target_files:
            filename = str(file_info["filename"])
            integrity_url = (
                f"{origin}/integrity/{quote(package_name, safe='')}/"
                f"{quote(version, safe='')}/{quote(filename, safe='')}/provenance"
            )
            try:
                resp = self._http_get(integrity_url)
            except requests.exceptions.RequestException:
                continue

            if resp.status_code == 200:
                try:
                    data = resp.json()
                except ValueError:
                    continue
                if isinstance(data, dict) and data.get("attestation_bundles"):
                    return True
            elif resp.status_code == 404:
                saw_404 = True

        return False if saw_404 else None
