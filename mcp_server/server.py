"""FastMCP server exposing PyCAPTA pre-installation assessment tools.

Run locally over stdio:
    python -m mcp_server.server
"""

from __future__ import annotations

import logging
import sys
import time
import uuid
from collections import OrderedDict
from pathlib import Path
from typing import Any

# Ensure the project root is on sys.path when launched by file path (e.g., fastmcp run).
_PROJECT_ROOT = str(Path(__file__).resolve().parent.parent)
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

from fastmcp import FastMCP
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from config import BASE_DIR
from context.analyzer import ContextAnalyzer
from decision.engine import DecisionEngine
from decision.scoring import RiskScorer
from installer.controlled_installer import ControlledInstaller
from provenance.analyzer import PyPIProvenanceAnalyzer

logger = logging.getLogger("pycapta.mcp_server")

mcp = FastMCP("PyCAPTA")

# Shared component instances; ContextAnalyzer lazy-loads its model on first use.
provenance_analyzer = PyPIProvenanceAnalyzer()
context_analyzer = ContextAnalyzer()
risk_scorer = RiskScorer()
decision_engine = DecisionEngine()

# Bounded server-side store of issued assessment IDs (prevents fabricated assessments).
_MAX_STORED_ASSESSMENTS = 200
_ASSESSMENT_TTL_SECONDS = 900.0  # 15 minutes
_ASSESSMENT_STORE: OrderedDict[str, dict[str, Any]] = OrderedDict()


def _record_assessment(assessment: dict[str, Any]) -> str:
    """Generate a server-side assessment_id and store it in bounded memory."""
    assessment_id = uuid.uuid4().hex
    _ASSESSMENT_STORE[assessment_id] = {
        "package_name": assessment.get("package_name"),
        "package_version": assessment.get("package_version"),
        "decision": assessment.get("decision"),
        "overall_risk": assessment.get("overall_risk"),
        "issued_at": time.monotonic(),
    }
    while len(_ASSESSMENT_STORE) > _MAX_STORED_ASSESSMENTS:
        _ASSESSMENT_STORE.popitem(last=False)
    return assessment_id


def _validate_version_string(raw_version: Any) -> str | None:
    """Validate a version string against PEP 440; return None if invalid."""
    if not isinstance(raw_version, str):
        return None
    cleaned = raw_version.strip()
    if not cleaned:
        return None
    try:
        Version(cleaned)
    except InvalidVersion:
        return None
    return cleaned


def _resolve_latest_version(
    provenance_data: dict[str, Any],
    requested_version: str | None = None,
) -> str | None:
    """Resolve package version from explicit request or authoritative info['version'].

    Fails closed (returns None) if metadata is missing or invalid rather than
    falling back to an arbitrary release entry from release_files.
    """
    if requested_version is not None:
        return _validate_version_string(requested_version)
    return _validate_version_string(provenance_data.get("package_version"))


@mcp.tool
def check_package_provenance(
    package_name: str,
    version: str | None = None,
) -> dict[str, Any]:
    """Retrieve pre-installation PyPI provenance evidence for a package.

    Does not install or execute the package.

    Args:
        package_name: Name of the PyPI package to inspect.
        version: Optional target version to filter or highlight.

    Returns:
        Structured dictionary of PyPI provenance metadata.
    """
    if not isinstance(package_name, str) or not package_name.strip():
        return {
            "package_exists": False,
            "package_name": package_name,
            "requested_version": version,
            "error": "package_name must be a non-empty string.",
        }

    result = provenance_analyzer.analyze(package_name.strip())
    if isinstance(version, str) and version.strip():
        cleaned_ver = version.strip()
        release_files = result.get("release_files") or []
        matching_files = [
            f for f in release_files if isinstance(f, dict) and f.get("version") == cleaned_ver
        ]
        result = {
            **result,
            "requested_version": cleaned_ver,
            "version_found": len(matching_files) > 0,
            "version_files": matching_files,
        }
    return result


@mcp.tool
def check_package_context(
    package_name: str,
    task_description: str,
) -> dict[str, Any]:
    """Evaluate semantic relevance between a developer task and a PyPI package.

    Retrieves package metadata from PyPI without installing or executing the
    package, then computes semantic similarity via ContextAnalyzer.

    Args:
        package_name: Name of the PyPI package to evaluate.
        task_description: Natural-language description of the developer's task.

    Returns:
        Structured dictionary containing similarity_score, context_risk, and
        contextual explanation.
    """
    if not isinstance(package_name, str) or not package_name.strip():
        return {
            "task_description": task_description,
            "package_name": package_name,
            "package_text": "",
            "similarity_score": None,
            "context_risk": None,
            "contextual_explanation": None,
            "model_name": context_analyzer.model_name,
            "error": "package_name must be a non-empty string.",
        }

    if not isinstance(task_description, str) or not task_description.strip():
        return {
            "task_description": "",
            "package_name": package_name.strip(),
            "package_text": "",
            "similarity_score": None,
            "context_risk": None,
            "contextual_explanation": None,
            "model_name": context_analyzer.model_name,
            "error": "task_description must be a non-empty string.",
        }

    provenance_data = provenance_analyzer.analyze(package_name.strip())
    if not provenance_data.get("package_exists", False):
        return {
            "task_description": task_description.strip(),
            "package_name": provenance_data.get("package_name"),
            "package_text": "",
            "similarity_score": None,
            "context_risk": None,
            "contextual_explanation": None,
            "model_name": context_analyzer.model_name,
            "error": provenance_data.get("error")
            or f"Package '{package_name.strip()}' does not exist on PyPI.",
        }

    ctx = context_analyzer.analyze(task_description.strip(), provenance_data)
    sim = ctx.get("similarity_score")
    context_risk: float | None = None
    explanation: str | None = None
    if isinstance(sim, (int, float)) and not isinstance(sim, bool):
        context_risk = risk_scorer.calculate_context_risk(sim)
        explanation = (
            f"Semantic similarity between task and package metadata is {sim:.4f} "
            f"(context risk: {context_risk:.2f}/100)."
        )

    return {
        **ctx,
        "context_risk": context_risk,
        "contextual_explanation": explanation,
    }


@mcp.tool
def analyze_package(
    package_name: str,
    task_description: str,
    version: str | None = None,
) -> dict[str, Any]:
    """Run full PyCAPTA pre-installation trust assessment for a PyPI package.

    Combines ProvenanceAnalyzer, ContextAnalyzer, RiskScorer, and
    DecisionEngine to produce an ALLOW, REVIEW, or BLOCK decision without
    installing or executing the package.

    Args:
        package_name: Name of the candidate PyPI package.
        task_description: Natural-language description of the developer's task.
        version: Optional target version of the package.

    Returns:
        Structured assessment dictionary with decision, risk_score,
        assessment_id, provenance, and context details.
    """
    if not isinstance(package_name, str) or not package_name.strip():
        return {
            "package_name": package_name,
            "package_version": version,
            "decision": None,
            "overall_risk": None,
            "risk_score": None,
            "reason": None,
            "requires_human_review": False,
            "requires_human_approval": False,
            "assessment_id": None,
            "package_exists": False,
            "provenance": None,
            "context": None,
            "risk": None,
            "error": "package_name must be a non-empty string.",
        }

    if not isinstance(task_description, str) or not task_description.strip():
        return {
            "package_name": package_name.strip(),
            "package_version": version,
            "decision": None,
            "overall_risk": None,
            "risk_score": None,
            "reason": None,
            "requires_human_review": False,
            "requires_human_approval": False,
            "assessment_id": None,
            "package_exists": None,
            "provenance": None,
            "context": None,
            "risk": None,
            "error": "task_description must be a non-empty string.",
        }

    cleaned_pkg = package_name.strip()
    cleaned_task = task_description.strip()

    provenance_data = provenance_analyzer.analyze(cleaned_pkg)
    if provenance_data.get("error"):
        return {
            "package_name": provenance_data.get("package_name") or cleaned_pkg,
            "package_version": version,
            "decision": None,
            "overall_risk": None,
            "risk_score": None,
            "reason": None,
            "requires_human_review": False,
            "requires_human_approval": False,
            "assessment_id": None,
            "package_exists": False,
            "provenance": provenance_data,
            "context": None,
            "risk": None,
            "error": str(provenance_data["error"]),
        }

    package_exists = bool(provenance_data.get("package_exists", False))
    resolved_version = _resolve_latest_version(provenance_data, version)

    if not package_exists:
        placeholder_context = {
            "task_description": cleaned_task,
            "package_name": provenance_data.get("package_name"),
            "package_text": "",
            "similarity_score": None,
            "model_name": context_analyzer.model_name,
            "error": provenance_data.get("error"),
        }
        risk_result = risk_scorer.calculate_risk(
            provenance_data, placeholder_context
        )
        decision_result = decision_engine.evaluate(
            risk_result, package_exists=False, provenance_data=provenance_data
        )
        payload = {
            **decision_result,
            "package_version": resolved_version,
            "risk_score": decision_result["overall_risk"],
            "requires_human_approval": decision_result["requires_human_review"],
            "provenance": provenance_data,
            "context": placeholder_context,
            "risk": risk_result,
            "error": None,
        }
        payload["assessment_id"] = _record_assessment(payload)
        return payload

    context_data = context_analyzer.analyze(cleaned_task, provenance_data)
    sim_score = context_data.get("similarity_score")
    if sim_score is None:
        return {
            "package_name": provenance_data.get("package_name"),
            "package_version": resolved_version,
            "decision": None,
            "overall_risk": None,
            "risk_score": None,
            "reason": None,
            "requires_human_review": False,
            "requires_human_approval": False,
            "assessment_id": None,
            "package_exists": True,
            "provenance": provenance_data,
            "context": context_data,
            "risk": None,
            "error": context_data.get("error") or "Context analysis failed.",
        }

    try:
        risk_result = risk_scorer.calculate_risk(provenance_data, context_data)
        decision_result = decision_engine.evaluate(
            risk_result, package_exists=True, provenance_data=provenance_data
        )
    except (TypeError, ValueError) as exc:
        logger.warning("Assessment failed for '%s': %s", cleaned_pkg, exc)
        return {
            "package_name": provenance_data.get("package_name"),
            "package_version": resolved_version,
            "decision": None,
            "overall_risk": None,
            "risk_score": None,
            "reason": None,
            "requires_human_review": False,
            "requires_human_approval": False,
            "assessment_id": None,
            "package_exists": True,
            "provenance": provenance_data,
            "context": context_data,
            "risk": None,
            "error": str(exc),
        }

    payload = {
        **decision_result,
        "package_version": resolved_version,
        "risk_score": decision_result["overall_risk"],
        "requires_human_approval": decision_result["requires_human_review"],
        "provenance": provenance_data,
        "context": context_data,
        "risk": risk_result,
        "error": None,
    }
    payload["assessment_id"] = _record_assessment(payload)
    return payload


@mcp.tool
def controlled_install_package(
    package_name: str,
    version: str,
    task_description: str = "",
    assessment_id: str | None = None,
    controlled_venv_dir: str | None = None,
) -> dict[str, Any]:
    """Enforce PyCAPTA policy and install a verified wheel into a controlled venv.

    Security policy:
    - Validates package_name, version, and optional server-issued assessment_id.
    - Always runs a fresh server-side PyCAPTA assessment (cannot trust fabricated data).
    - BLOCK is always denied.
    - REVIEW cannot be approved by an MCP caller; returns APPROVAL_REQUIRED so a
      human can approve explicitly outside the agent's control.
    - ALLOW installs only a SHA256-verified wheel into the dedicated venv.
    """
    is_valid, name_err = ControlledInstaller.validate_package_name(package_name)
    if not is_valid:
        return {
            "package_name": package_name,
            "package_version": version,
            "decision": "BLOCK",
            "risk_score": None,
            "installation_status": "REJECTED",
            "requires_human_approval": False,
            "reason": name_err,
            "error": name_err,
        }

    cleaned_pkg = package_name.strip()
    if not isinstance(version, str) or not version.strip():
        return {
            "package_name": cleaned_pkg,
            "package_version": version,
            "decision": None,
            "risk_score": None,
            "installation_status": "REJECTED",
            "requires_human_approval": False,
            "reason": "Exact package version is required.",
            "error": "Exact package version is required.",
        }
    cleaned_ver = version.strip()

    if assessment_id is not None:
        if not isinstance(assessment_id, str) or not assessment_id.strip():
            return {
                "package_name": cleaned_pkg,
                "package_version": cleaned_ver,
                "decision": None,
                "risk_score": None,
                "installation_status": "REJECTED",
                "requires_human_approval": False,
                "reason": "Invalid or empty assessment_id; run analyze_package first.",
                "error": "Invalid assessment_id.",
            }
        stored = _ASSESSMENT_STORE.get(assessment_id)
        if not stored:
            return {
                "package_name": cleaned_pkg,
                "package_version": cleaned_ver,
                "decision": None,
                "risk_score": None,
                "installation_status": "REJECTED",
                "requires_human_approval": False,
                "reason": "Invalid or expired assessment_id; run analyze_package first.",
                "error": "Invalid or expired assessment_id.",
            }
        issued_at = stored.get("issued_at")
        if (
            not isinstance(issued_at, (int, float))
            or (time.monotonic() - float(issued_at)) > _ASSESSMENT_TTL_SECONDS
        ):
            _ASSESSMENT_STORE.pop(assessment_id, None)
            return {
                "package_name": cleaned_pkg,
                "package_version": cleaned_ver,
                "decision": None,
                "risk_score": None,
                "installation_status": "REJECTED",
                "requires_human_approval": False,
                "reason": "assessment_id has expired; run analyze_package again.",
                "error": "Expired assessment_id.",
            }
        stored_pkg = stored.get("package_name")
        if (
            not isinstance(stored_pkg, str)
            or canonicalize_name(stored_pkg) != canonicalize_name(cleaned_pkg)
        ):
            return {
                "package_name": cleaned_pkg,
                "package_version": cleaned_ver,
                "decision": None,
                "risk_score": None,
                "installation_status": "REJECTED",
                "requires_human_approval": False,
                "reason": "assessment_id does not match the requested package_name.",
                "error": "assessment_id package mismatch.",
            }
        stored_ver = stored.get("package_version")
        if not isinstance(stored_ver, str) or stored_ver.strip() != cleaned_ver:
            return {
                "package_name": cleaned_pkg,
                "package_version": cleaned_ver,
                "decision": None,
                "risk_score": None,
                "installation_status": "REJECTED",
                "requires_human_approval": False,
                "reason": "assessment_id does not match the requested package_version.",
                "error": "assessment_id version mismatch.",
            }
        if stored.get("decision") == "BLOCK":
            return {
                "package_name": cleaned_pkg,
                "package_version": cleaned_ver,
                "decision": "BLOCK",
                "risk_score": stored.get("overall_risk"),
                "assessment_id": assessment_id,
                "installation_status": "REJECTED",
                "requires_human_approval": False,
                "reason": "Stored assessment decision is BLOCK and cannot be overridden.",
                "error": None,
            }

    cleaned_task = (
        task_description.strip()
        if isinstance(task_description, str) and task_description.strip()
        else f"Install {cleaned_pkg}=={cleaned_ver} via PyCAPTA controlled installer"
    )

    fresh = analyze_package(cleaned_pkg, cleaned_task, version=cleaned_ver)
    if fresh.get("error") or not fresh.get("decision"):
        return {
            "package_name": cleaned_pkg,
            "package_version": cleaned_ver,
            "decision": fresh.get("decision"),
            "risk_score": fresh.get("risk_score"),
            "installation_status": "REJECTED",
            "requires_human_approval": False,
            "reason": fresh.get("error") or "Fresh security assessment failed.",
            "error": fresh.get("error") or "Fresh security assessment failed.",
        }

    decision = fresh["decision"]
    if decision == "BLOCK":
        return {
            "package_name": cleaned_pkg,
            "package_version": cleaned_ver,
            "decision": "BLOCK",
            "risk_score": fresh["risk_score"],
            "assessment_id": fresh["assessment_id"],
            "installation_status": "REJECTED",
            "requires_human_approval": False,
            "reason": fresh["reason"],
            "error": None,
        }

    if decision == "REVIEW":
        return {
            "package_name": cleaned_pkg,
            "package_version": cleaned_ver,
            "decision": "REVIEW",
            "risk_score": fresh["risk_score"],
            "assessment_id": fresh["assessment_id"],
            "installation_status": "APPROVAL_REQUIRED",
            "requires_human_approval": True,
            "reason": (
                f"{fresh['reason']} MCP callers cannot self-approve REVIEW packages; "
                "explicit human approval via the VS Code UI or human prompt is required."
            ),
            "error": None,
        }

    target_venv_dir = (
        Path(controlled_venv_dir.strip())
        if isinstance(controlled_venv_dir, str) and controlled_venv_dir.strip()
        else BASE_DIR / ".pycapta-venv"
    )
    venv_python, venv_err = ControlledInstaller.ensure_controlled_venv(
        venv_dir=target_venv_dir,
        base_python=sys.executable,
    )
    if venv_err or venv_python is None:
        return {
            "package_name": cleaned_pkg,
            "package_version": cleaned_ver,
            "decision": decision,
            "risk_score": fresh["risk_score"],
            "assessment_id": fresh["assessment_id"],
            "installation_status": "FAILED",
            "requires_human_approval": False,
            "reason": venv_err or "Failed to prepare controlled virtual environment.",
            "error": venv_err or "Failed to prepare controlled virtual environment.",
        }

    installer = ControlledInstaller(venv_python=venv_python)
    inst = installer.install_verified_wheel(
        package_name=cleaned_pkg,
        decision_result=fresh,
        provenance_data=fresh["provenance"],
        human_approved=False,
        target_version=cleaned_ver,
        audit_log_path=BASE_DIR / "logs" / "installation_audit.log",
    )
    return {
        **inst,
        "package_version": inst.get("version") or cleaned_ver,
        "assessment_id": fresh["assessment_id"],
        "requires_human_approval": inst["installation_status"] == "APPROVAL_REQUIRED",
        "reason": inst["message"],
        "error": None,
    }


if __name__ == "__main__":
    mcp.run()
