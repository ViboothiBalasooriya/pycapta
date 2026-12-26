"""Controlled package installer gate for PyCAPTA.

Enforces DecisionEngine policies (ALLOW, REVIEW, BLOCK) before invoking
pip inside an explicitly specified virtual environment. Note that a virtual
environment isolates package dependencies, not untrusted code execution—
it is not a complete security sandbox.
"""

from __future__ import annotations

import email.parser
import hashlib
import hmac
import json
import logging
import re
import subprocess
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import requests
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

logger = logging.getLogger("pycapta.installer")

# Strict PEP 508 / PyPI package name allowlist (no flags, whitespace, or shell chars).
_PACKAGE_NAME_PATTERN = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$")
_VALID_DECISIONS = frozenset({"ALLOW", "REVIEW", "BLOCK"})
_CONTROL_CHARS_RE = re.compile(r"[\r\n\x00-\x1f\x7f]")


def sanitize_log_value(value: Any) -> str:
    """Strip control/newline characters to prevent log injection."""
    if value is None:
        return ""
    return _CONTROL_CHARS_RE.sub(" ", str(value)).strip()


class ControlledInstaller:
    """Policy-gated installer that executes pip only when permitted."""

    def __init__(self, venv_python: str | Path, timeout: int = 120) -> None:
        """Initialize ControlledInstaller with an explicit venv interpreter.

        Args:
            venv_python: Path to the target virtual environment's Python
                executable. Never falls back to system Python.
            timeout: Maximum seconds to wait for pip installation.
        """
        if not isinstance(venv_python, (str, Path)) or not str(venv_python).strip():
            raise ValueError("venv_python must be a non-empty path.")
        if isinstance(timeout, bool) or not isinstance(timeout, int) or timeout <= 0:
            raise ValueError("timeout must be a positive integer.")

        self.venv_python = Path(venv_python)
        self.timeout = timeout

    @staticmethod
    def validate_package_name(package_name: Any) -> tuple[bool, str | None]:
        """Validate package_name against a strict PyPI name allowlist.

        Returns:
            Tuple of (is_valid, error_message).
        """
        if not isinstance(package_name, str) or not package_name.strip():
            return False, "Package name must be a non-empty string."

        cleaned = package_name.strip()
        if len(cleaned) > 214:
            return False, "Package name exceeds maximum allowed length (214)."

        if not _PACKAGE_NAME_PATTERN.fullmatch(cleaned):
            return (
                False,
                f"Invalid package name '{cleaned}': only alphanumeric, '.', '_', and '-' are allowed.",
            )

        return True, None

    @staticmethod
    def validate_install_permission(
        decision_result: Any,
        human_approved: bool = False,
    ) -> tuple[bool, str, str | None]:
        """Check whether installation is permitted by the Decision Engine result.

        Returns:
            Tuple of (is_permitted, status, message).
        """
        if not isinstance(decision_result, dict):
            return False, "REJECTED", "decision_result must be a dictionary."
        if not isinstance(human_approved, bool):
            return False, "REJECTED", "human_approved must be a boolean."

        decision = decision_result.get("decision")
        if decision not in _VALID_DECISIONS:
            return (
                False,
                "REJECTED",
                f"Invalid or missing decision: {decision!r}.",
            )

        if decision == "BLOCK":
            return (
                False,
                "REJECTED",
                "Installation rejected: Decision Engine returned BLOCK.",
            )

        if decision == "REVIEW" and not human_approved:
            return (
                False,
                "APPROVAL_REQUIRED",
                "Installation paused: REVIEW decision requires explicit human_approved=True.",
            )

        return True, "APPROVED", None

    @staticmethod
    def ensure_controlled_venv(
        venv_dir: str | Path,
        base_python: str | Path,
        timeout: int = 120,
    ) -> tuple[Path | None, str | None]:
        """Ensure a dedicated virtual environment exists and return its python path."""
        target_dir = Path(venv_dir)
        win_python = target_dir / "Scripts" / "python.exe"
        posix_python = target_dir / "bin" / "python"

        if win_python.exists() and win_python.is_file():
            return win_python, None
        if posix_python.exists() and posix_python.is_file():
            return posix_python, None

        base_path = Path(base_python)
        if not base_path.exists() or not base_path.is_file():
            return None, f"Base Python interpreter not found: {base_path}"

        try:
            completed = subprocess.run(
                [str(base_path), "-m", "venv", str(target_dir)],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
                shell=False,
            )
        except subprocess.TimeoutExpired:
            return None, f"Virtual environment creation timed out after {timeout}s."
        except (OSError, subprocess.SubprocessError) as exc:
            return None, f"Failed to create virtual environment: {exc}"

        if completed.returncode != 0:
            detail = completed.stderr.strip() or f"exit code {completed.returncode}"
            return None, f"Virtual environment creation failed: {detail}"

        if win_python.exists() and win_python.is_file():
            return win_python, None
        if posix_python.exists() and posix_python.is_file():
            return posix_python, None

        return None, f"Virtual environment created at {target_dir}, but interpreter was not found."

    @staticmethod
    def select_compatible_wheel(
        package_name: str,
        release_files: list[dict[str, Any]],
        target_version: str | None = None,
    ) -> tuple[dict[str, Any] | None, str | None]:
        """Select a compatible wheel artifact with a trusted SHA256 hash.

        Rejects source distributions (sdist) because building them executes
        untrusted setup.py / build-backend code.
        """
        if not isinstance(release_files, list) or not release_files:
            return None, "No release files available in PyPI provenance metadata."

        canon_target = canonicalize_name(package_name)
        versions = [
            str(f["version"])
            for f in release_files
            if isinstance(f, dict) and f.get("version")
        ]
        if not versions and not target_version:
            return None, "No release versions found in PyPI metadata."

        chosen_version = target_version or versions[-1]
        version_files = [
            f
            for f in release_files
            if isinstance(f, dict) and str(f.get("version")) == chosen_version
        ]
        if not version_files:
            return None, f"Requested version '{chosen_version}' not found in PyPI release files."

        wheels = [
            f
            for f in version_files
            if f.get("packagetype") == "bdist_wheel"
            and isinstance(f.get("filename"), str)
            and f["filename"].endswith(".whl")
        ]
        if not wheels:
            return (
                None,
                f"No compatible wheel (.whl) found for {package_name}=={chosen_version}. "
                "Source distributions (sdist) are blocked to avoid executing untrusted build code.",
            )

        # Prefer pure-Python wheels (py3-none-any / py2.py3-none-any) first.
        def wheel_priority(entry: dict[str, Any]) -> int:
            fname = str(entry.get("filename", "")).lower()
            if "py3-none-any.whl" in fname or "py2.py3-none-any.whl" in fname:
                return 0
            if "none-any.whl" in fname:
                return 1
            return 2

        wheels.sort(key=wheel_priority)
        selected = wheels[0]

        filename = str(selected.get("filename", ""))
        wheel_pkg_prefix = filename.split("-")[0] if "-" in filename else ""
        if canonicalize_name(wheel_pkg_prefix) != canon_target:
            return (
                None,
                f"Artifact filename '{filename}' does not match package '{package_name}'.",
            )

        sha256 = selected.get("sha256")
        if not isinstance(sha256, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", sha256):
            return (
                None,
                f"Missing or invalid SHA256 hash for artifact '{filename}'.",
            )

        url = selected.get("url")
        if not isinstance(url, str) or urlparse(url).scheme != "https":
            return None, f"Artifact URL for '{filename}' must use HTTPS."

        return selected, None

    @staticmethod
    def inspect_wheel_dependencies(wheel_path: Path) -> list[str]:
        """Extract unconditional runtime dependencies from wheel METADATA safely."""
        deps: list[str] = []
        with zipfile.ZipFile(wheel_path, "r") as zf:
            metadata_names = [
                name for name in zf.namelist() if name.endswith(".dist-info/METADATA")
            ]
            if not metadata_names:
                return deps
            raw_meta = zf.read(metadata_names[0]).decode("utf-8", errors="replace")

        parsed = email.parser.Parser().parsestr(raw_meta)
        for req_line in parsed.get_all("Requires-Dist", []):
            try:
                req = Requirement(req_line)
            except Exception:
                continue
            if req.marker is not None:
                # Skip extra-only requirements; evaluate environment markers.
                if "extra" in str(req.marker):
                    continue
                if not req.marker.evaluate():
                    continue
            deps.append(req.name)
        return deps

    def get_installed_packages_in_venv(self) -> set[str]:
        """Return canonicalized package names installed in self.venv_python."""
        if not self.venv_python.exists() or not self.venv_python.is_file():
            return set()
        try:
            completed = subprocess.run(
                [
                    str(self.venv_python),
                    "-c",
                    "import importlib.metadata, json; print(json.dumps([d.metadata.get('Name','') for d in importlib.metadata.distributions()]))",
                ],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
                shell=False,
            )
            if completed.returncode != 0:
                return set()
            names = json.loads(completed.stdout)
            if not isinstance(names, list):
                return set()
            return {
                canonicalize_name(str(n))
                for n in names
                if isinstance(n, str) and n.strip()
            }
        except Exception:
            return set()

    @staticmethod
    def write_audit_log(
        audit_log_path: str | Path,
        entry: dict[str, Any],
    ) -> None:
        """Append a sanitized JSON-line audit record safely."""
        log_path = Path(audit_log_path)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        sanitized = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "package_name": sanitize_log_value(entry.get("package_name")),
            "version": sanitize_log_value(entry.get("version")),
            "decision": sanitize_log_value(entry.get("decision")),
            "risk_score": entry.get("risk_score"),
            "human_approved": bool(entry.get("human_approved", False)),
            "artifact_sha256": sanitize_log_value(entry.get("artifact_sha256")),
            "target_environment": sanitize_log_value(entry.get("target_environment")),
            "installation_status": sanitize_log_value(entry.get("installation_status")),
            "reason": sanitize_log_value(entry.get("reason")),
        }
        with log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(sanitized) + "\n")

    def install_verified_wheel(
        self,
        package_name: str,
        decision_result: dict[str, Any],
        provenance_data: dict[str, Any],
        human_approved: bool = False,
        approved_package: str | None = None,
        approved_version: str | None = None,
        target_version: str | None = None,
        audit_log_path: str | Path | None = None,
        http_session: requests.Session | None = None,
    ) -> dict[str, Any]:
        """Download, SHA256-verify, dependency-check, and install a wheel artifact."""
        decision_value = (
            decision_result.get("decision")
            if isinstance(decision_result, dict)
            else None
        )
        risk_score = (
            decision_result.get("overall_risk")
            if isinstance(decision_result, dict)
            else None
        )

        def finalize(
            status: str,
            message: str,
            return_code: int | None = None,
            version: str | None = target_version,
            sha256: str | None = None,
            missing_deps: list[str] | None = None,
        ) -> dict[str, Any]:
            if audit_log_path is not None:
                self.write_audit_log(
                    audit_log_path,
                    {
                        "package_name": package_name,
                        "version": version,
                        "decision": decision_value,
                        "risk_score": risk_score,
                        "human_approved": human_approved,
                        "artifact_sha256": sha256,
                        "target_environment": str(self.venv_python),
                        "installation_status": status,
                        "reason": message,
                    },
                )
            return {
                "package_name": package_name,
                "version": version,
                "decision": decision_value,
                "risk_score": risk_score,
                "installation_status": status,
                "message": message,
                "return_code": return_code,
                "artifact_sha256": sha256,
                "artifact_verified": bool(sha256 and status in {"INSTALLED", "FAILED", "TIMEOUT", "MISSING_DEPENDENCIES"}),
                "target_environment": str(self.venv_python),
                "missing_dependencies": missing_deps or [],
            }

        is_valid_name, name_error = self.validate_package_name(package_name)
        if not is_valid_name:
            return finalize("REJECTED", name_error or "Invalid package name.")

        cleaned_name = package_name.strip()

        if not isinstance(decision_result, dict):
            return finalize("REJECTED", "decision_result must be a dictionary.")

        if decision_result.get("package_exists") is not True:
            return finalize(
                "REJECTED",
                "Installation rejected: package_exists must be True.",
            )

        dec_pkg = decision_result.get("package_name")
        if (
            not isinstance(dec_pkg, str)
            or canonicalize_name(dec_pkg) != canonicalize_name(cleaned_name)
        ):
            return finalize(
                "REJECTED",
                "Installation rejected: decision_result package_name does not match target package.",
            )

        permitted, perm_status, perm_message = self.validate_install_permission(
            decision_result=decision_result,
            human_approved=human_approved,
        )
        if not permitted:
            return finalize(
                perm_status,
                perm_message or "Installation not permitted.",
            )

        release_files = (
            provenance_data.get("release_files")
            if isinstance(provenance_data, dict)
            else None
        )
        selected_wheel, wheel_err = self.select_compatible_wheel(
            cleaned_name,
            release_files if isinstance(release_files, list) else [],
            target_version=target_version,
        )
        if wheel_err or selected_wheel is None:
            return finalize("FAILED", wheel_err or "No compatible wheel found.")

        exact_version = str(selected_wheel["version"])
        expected_sha256 = str(selected_wheel["sha256"]).lower()
        wheel_url = str(selected_wheel["url"])
        wheel_filename = str(selected_wheel["filename"])

        # REVIEW approval must be package-specific and version-specific.
        if decision_value == "REVIEW":
            if (
                not approved_package
                or canonicalize_name(approved_package) != canonicalize_name(cleaned_name)
                or approved_version != exact_version
            ):
                return finalize(
                    "APPROVAL_REQUIRED",
                    f"REVIEW approval must explicitly match {cleaned_name}=={exact_version}.",
                    version=exact_version,
                )

        if not self.venv_python.exists() or not self.venv_python.is_file():
            return finalize(
                "FAILED",
                f"Controlled virtual environment interpreter not found: {self.venv_python}",
                version=exact_version,
            )

        with tempfile.TemporaryDirectory(prefix="pycapta_wheel_") as tmp_dir:
            local_wheel = Path(tmp_dir) / Path(wheel_filename).name
            try:
                getter = http_session.get if http_session is not None else requests.get
                resp = getter(wheel_url, timeout=30)
                if resp.status_code != 200:
                    return finalize(
                        "FAILED",
                        f"Artifact download failed with HTTP {resp.status_code}.",
                        version=exact_version,
                    )
                local_wheel.write_bytes(resp.content)
            except requests.exceptions.RequestException as exc:
                return finalize(
                    "FAILED",
                    f"Artifact download network error: {exc}",
                    version=exact_version,
                )

            actual_sha256 = hashlib.sha256(local_wheel.read_bytes()).hexdigest().lower()
            if not hmac.compare_digest(actual_sha256, expected_sha256):
                return finalize(
                    "VERIFICATION_FAILED",
                    f"SHA256 mismatch for '{wheel_filename}': expected {expected_sha256}, got {actual_sha256}.",
                    version=exact_version,
                )

            # Inspect dependencies without executing code.
            required_deps = self.inspect_wheel_dependencies(local_wheel)
            if required_deps:
                installed_pkgs = self.get_installed_packages_in_venv()
                missing = [
                    dep
                    for dep in required_deps
                    if canonicalize_name(dep) not in installed_pkgs
                    and canonicalize_name(dep) != canonicalize_name(cleaned_name)
                ]
                if missing:
                    return finalize(
                        "MISSING_DEPENDENCIES",
                        (
                            f"Stopped before installation: unassessed dependencies missing in "
                            f"controlled venv ({', '.join(missing)}). Assess and approve each dependency separately."
                        ),
                        version=exact_version,
                        sha256=actual_sha256,
                        missing_deps=missing,
                    )

            cmd = [
                str(self.venv_python),
                "-m",
                "pip",
                "install",
                "--no-index",
                "--no-deps",
                str(local_wheel),
            ]
            try:
                completed = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=self.timeout,
                    check=False,
                    shell=False,
                )
            except subprocess.TimeoutExpired:
                return finalize(
                    "TIMEOUT",
                    f"Installation timed out after {self.timeout}s.",
                    version=exact_version,
                    sha256=actual_sha256,
                )
            except (OSError, subprocess.SubprocessError) as exc:
                return finalize(
                    "FAILED",
                    f"Subprocess execution error: {exc}",
                    version=exact_version,
                    sha256=actual_sha256,
                )

            if completed.returncode == 0:
                return finalize(
                    "INSTALLED",
                    f"Verified SHA256 and installed '{wheel_filename}' into controlled venv.",
                    return_code=0,
                    version=exact_version,
                    sha256=actual_sha256,
                )

            return finalize(
                "FAILED",
                completed.stderr.strip()
                or f"pip exited with status code {completed.returncode}.",
                return_code=completed.returncode,
                version=exact_version,
                sha256=actual_sha256,
            )

    def install(
        self,
        package_name: str,
        decision_result: dict[str, Any],
        human_approved: bool = False,
    ) -> dict[str, Any]:
        """Install a package into the configured venv if policy permits.

        Args:
            package_name: Candidate PyPI package name (validated strictly).
            decision_result: Output dictionary from DecisionEngine.evaluate().
            human_approved: Explicit human approval flag required for REVIEW.

        Returns:
            Structured dictionary with package_name, decision,
            installation_status, message, and return_code.
        """
        decision_value = (
            decision_result.get("decision")
            if isinstance(decision_result, dict)
            else None
        )

        is_valid_name, name_error = self.validate_package_name(package_name)
        if not is_valid_name:
            return {
                "package_name": package_name,
                "decision": decision_value,
                "installation_status": "REJECTED",
                "message": name_error,
                "return_code": None,
            }

        cleaned_name = package_name.strip()

        permitted, status, perm_message = self.validate_install_permission(
            decision_result=decision_result,
            human_approved=human_approved,
        )
        if not permitted:
            return {
                "package_name": cleaned_name,
                "decision": decision_value,
                "installation_status": status,
                "message": perm_message,
                "return_code": None,
            }

        # Never silently fall back to the system Python interpreter.
        if not self.venv_python.exists() or not self.venv_python.is_file():
            return {
                "package_name": cleaned_name,
                "decision": decision_value,
                "installation_status": "FAILED",
                "message": f"Virtual environment interpreter not found: {self.venv_python}",
                "return_code": None,
            }

        cmd = [str(self.venv_python), "-m", "pip", "install", cleaned_name]
        try:
            completed = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout,
                check=False,
                shell=False,
            )
        except subprocess.TimeoutExpired:
            logger.warning(
                "Installation timed out after %ss for '%s'.",
                self.timeout,
                cleaned_name,
            )
            return {
                "package_name": cleaned_name,
                "decision": decision_value,
                "installation_status": "TIMEOUT",
                "message": f"Installation timed out after {self.timeout}s.",
                "return_code": None,
            }
        except (OSError, subprocess.SubprocessError) as exc:
            logger.warning(
                "Subprocess error installing '%s': %s",
                cleaned_name,
                exc,
            )
            return {
                "package_name": cleaned_name,
                "decision": decision_value,
                "installation_status": "FAILED",
                "message": f"Subprocess execution error: {exc}",
                "return_code": None,
            }

        if completed.returncode == 0:
            return {
                "package_name": cleaned_name,
                "decision": decision_value,
                "installation_status": "INSTALLED",
                "message": f"Successfully installed '{cleaned_name}'.",
                "return_code": 0,
                "stdout": completed.stdout,
                "stderr": completed.stderr,
            }

        return {
            "package_name": cleaned_name,
            "decision": decision_value,
            "installation_status": "FAILED",
            "message": (
                completed.stderr.strip()
                or f"pip exited with status code {completed.returncode}."
            ),
            "return_code": completed.returncode,
            "stdout": completed.stdout,
            "stderr": completed.stderr,
        }
