"""Isolated JSON stdin/stdout bridge between VS Code and the PyCAPTA backend.

Reads a single JSON request from stdin, invokes the existing PyCAPTA Python
classes without modifying them, and writes a single JSON response to stdout.
All diagnostic logging is directed to stderr so stdout remains clean JSON.
"""

from __future__ import annotations

import importlib.metadata
import json
import logging
import sys
from pathlib import Path
from typing import Any


def _configure_stderr_logging() -> None:
    """Route all Python logging to stderr so stdout only carries JSON."""
    logging.basicConfig(
        level=logging.WARNING,
        stream=sys.stderr,
        format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
    )


def _handle_health_check() -> dict[str, Any]:
    """Verify core PyCAPTA backend modules can be imported."""
    from context.analyzer import ContextAnalyzer  # noqa: F401
    from decision.engine import DecisionEngine  # noqa: F401
    from decision.scoring import RiskScorer  # noqa: F401
    from provenance.analyzer import PyPIProvenanceAnalyzer  # noqa: F401

    return {
        "ok": True,
        "action": "health_check",
        "status": "connected",
        "python_version": sys.version.split()[0],
        "modules": ["provenance", "context", "decision"],
    }


def _handle_list_installed() -> dict[str, Any]:
    """Return read-only list of installed distributions via importlib.metadata."""
    packages: list[dict[str, str]] = []
    seen: set[str] = set()

    for dist in importlib.metadata.distributions():
        name = dist.metadata.get("Name") or getattr(dist, "name", None)
        version = dist.version
        if not isinstance(name, str) or not name.strip():
            continue
        cleaned_name = name.strip()
        key = cleaned_name.lower()
        if key in seen:
            continue
        seen.add(key)
        packages.append(
            {
                "name": cleaned_name,
                "version": str(version) if version is not None else "",
            }
        )

    packages.sort(key=lambda item: item["name"].lower())
    return {
        "ok": True,
        "action": "list_installed",
        "packages": packages,
    }


def _run_single_assessment(
    package_name: str,
    task_description: str,
    provenance_analyzer: Any,
    context_analyzer: Any,
    risk_scorer: Any,
    decision_engine: Any,
) -> dict[str, Any]:
    """Run Provenance, Context, RiskScorer, and DecisionEngine with shared instances."""
    provenance_data = provenance_analyzer.analyze(package_name)
    if provenance_data.get("error"):
        return {
            "ok": False,
            "error": str(provenance_data["error"]),
        }

    package_exists = bool(provenance_data.get("package_exists", False))
    if not package_exists:
        placeholder_context = {
            "task_description": task_description,
            "package_name": provenance_data.get("package_name"),
            "package_text": "",
            "similarity_score": None,
            "model_name": context_analyzer.model_name,
            "error": None,
        }
        risk_result = risk_scorer.calculate_risk(
            provenance_data, placeholder_context
        )
        decision_result = decision_engine.evaluate(
            risk_result, package_exists=False, provenance_data=provenance_data
        )
        return {
            "ok": True,
            "result": {
                **decision_result,
                "provenance": provenance_data,
                "context": placeholder_context,
                "risk": risk_result,
            },
        }

    context_data = context_analyzer.analyze(task_description, provenance_data)
    sim_score = context_data.get("similarity_score")
    if sim_score is None:
        return {
            "ok": False,
            "error": str(
                context_data.get("error") or "Context similarity failed."
            ),
        }

    risk_result = risk_scorer.calculate_risk(provenance_data, context_data)
    decision_result = decision_engine.evaluate(
        risk_result, package_exists=True, provenance_data=provenance_data
    )

    return {
        "ok": True,
        "result": {
            **decision_result,
            "provenance": provenance_data,
            "context": context_data,
            "risk": risk_result,
        },
    }


def _handle_analyze_package(payload: dict[str, Any]) -> dict[str, Any]:
    """Run single-package assessment."""
    from context.analyzer import ContextAnalyzer
    from decision.engine import DecisionEngine
    from decision.scoring import RiskScorer
    from provenance.analyzer import PyPIProvenanceAnalyzer

    package_name = payload.get("package_name")
    task_description = payload.get("task_description")

    if not isinstance(package_name, str) or not package_name.strip():
        return {"ok": False, "error": "package_name must be a non-empty string."}
    if not isinstance(task_description, str) or not task_description.strip():
        return {
            "ok": False,
            "error": "task_description must be a non-empty string.",
        }

    outcome = _run_single_assessment(
        package_name=package_name.strip(),
        task_description=task_description.strip(),
        provenance_analyzer=PyPIProvenanceAnalyzer(),
        context_analyzer=ContextAnalyzer(),
        risk_scorer=RiskScorer(),
        decision_engine=DecisionEngine(),
    )
    if not outcome.get("ok"):
        return outcome

    return {
        "ok": True,
        "action": "analyze_package",
        "result": outcome["result"],
    }


def _handle_analyze_batch(payload: dict[str, Any]) -> dict[str, Any]:
    """Assess multiple packages while reusing a single ContextAnalyzer model."""
    import requests

    from context.analyzer import ContextAnalyzer
    from decision.engine import DecisionEngine
    from decision.scoring import RiskScorer
    from provenance.analyzer import PyPIProvenanceAnalyzer

    items = payload.get("packages")
    if not isinstance(items, list):
        return {"ok": False, "error": "packages must be a list."}

    session = requests.Session()
    provenance_analyzer = PyPIProvenanceAnalyzer(session=session)
    context_analyzer = ContextAnalyzer()
    risk_scorer = RiskScorer()
    decision_engine = DecisionEngine()

    results: list[dict[str, Any]] = []
    try:
        for entry in items:
            if not isinstance(entry, dict):
                results.append(
                    {
                        "package_name": "",
                        "ok": False,
                        "error": "Invalid package entry.",
                    }
                )
                continue

            pkg = entry.get("package_name")
            task = entry.get("task_description")
            if not isinstance(pkg, str) or not pkg.strip():
                results.append(
                    {
                        "package_name": str(pkg or ""),
                        "ok": False,
                        "error": "package_name must be a non-empty string.",
                    }
                )
                continue
            if not isinstance(task, str) or not task.strip():
                results.append(
                    {
                        "package_name": pkg.strip(),
                        "ok": False,
                        "error": "task_description must be a non-empty string.",
                    }
                )
                continue

            cleaned_pkg = pkg.strip()
            try:
                outcome = _run_single_assessment(
                    package_name=cleaned_pkg,
                    task_description=task.strip(),
                    provenance_analyzer=provenance_analyzer,
                    context_analyzer=context_analyzer,
                    risk_scorer=risk_scorer,
                    decision_engine=decision_engine,
                )
                results.append({"package_name": cleaned_pkg, **outcome})
            except Exception as exc:
                results.append(
                    {
                        "package_name": cleaned_pkg,
                        "ok": False,
                        "error": str(exc),
                    }
                )
    finally:
        session.close()

    return {
        "ok": True,
        "action": "analyze_batch",
        "results": results,
    }


def _handle_install_package(payload: dict[str, Any]) -> dict[str, Any]:
    """Run a fresh PyCAPTA assessment and enforce ControlledInstaller."""
    from context.analyzer import ContextAnalyzer
    from decision.engine import DecisionEngine
    from decision.scoring import RiskScorer
    from installer.controlled_installer import ControlledInstaller
    from provenance.analyzer import PyPIProvenanceAnalyzer

    package_name = payload.get("package_name")
    task_description = payload.get("task_description")
    controlled_venv_dir = payload.get("controlled_venv_dir")
    target_version = payload.get("target_version")
    human_approved = bool(payload.get("human_approved", False))
    approved_package = payload.get("approved_package")
    approved_version = payload.get("approved_version")
    backend_path = payload.get("backend_path")

    if not isinstance(package_name, str) or not package_name.strip():
        return {"ok": False, "error": "package_name must be a non-empty string."}
    if not isinstance(task_description, str) or not task_description.strip():
        return {"ok": False, "error": "task_description must be a non-empty string."}
    if not isinstance(controlled_venv_dir, str) or not controlled_venv_dir.strip():
        return {"ok": False, "error": "controlled_venv_dir must be provided."}

    cleaned_pkg = package_name.strip()
    cleaned_task = task_description.strip()

    assessment = _run_single_assessment(
        package_name=cleaned_pkg,
        task_description=cleaned_task,
        provenance_analyzer=PyPIProvenanceAnalyzer(),
        context_analyzer=ContextAnalyzer(),
        risk_scorer=RiskScorer(),
        decision_engine=DecisionEngine(),
    )
    if not assessment.get("ok"):
        return assessment

    result = assessment["result"]
    provenance_data = result["provenance"]

    venv_python, venv_err = ControlledInstaller.ensure_controlled_venv(
        venv_dir=controlled_venv_dir.strip(),
        base_python=sys.executable,
    )
    if venv_err or venv_python is None:
        return {
            "ok": False,
            "error": venv_err or "Failed to prepare controlled virtual environment.",
        }

    audit_log_path = (
        Path(backend_path.strip()) / "logs" / "installation_audit.log"
        if isinstance(backend_path, str) and backend_path.strip()
        else None
    )

    installer = ControlledInstaller(venv_python=venv_python)
    installation = installer.install_verified_wheel(
        package_name=cleaned_pkg,
        decision_result=result,
        provenance_data=provenance_data,
        human_approved=human_approved,
        approved_package=approved_package if isinstance(approved_package, str) else None,
        approved_version=approved_version if isinstance(approved_version, str) else None,
        target_version=target_version if isinstance(target_version, str) and target_version.strip() else None,
        audit_log_path=audit_log_path,
    )

    return {
        "ok": True,
        "action": "install_package",
        "assessment": result,
        "installation": installation,
    }


def _handle_check_mcp(payload: dict[str, Any]) -> dict[str, Any]:
    """Perform a real MCP stdio handshake against mcp_server.server and list tools."""
    import asyncio
    from mcp import ClientSession
    from mcp.client.stdio import StdioServerParameters, stdio_client

    backend_path = payload.get("backend_path")
    cwd = (
        str(Path(backend_path.strip()).resolve())
        if isinstance(backend_path, str) and backend_path.strip()
        else str(Path(__file__).resolve().parent.parent.parent)
    )

    async def _probe() -> list[dict[str, str]]:
        server_params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "mcp_server.server"],
            cwd=cwd,
        )
        async with stdio_client(server_params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools_resp = await session.list_tools()
                return [
                    {
                        "name": tool.name,
                        "description": (tool.description or "").strip().splitlines()[0]
                        if tool.description
                        else "",
                    }
                    for tool in tools_resp.tools
                ]

    tools = asyncio.run(_probe())
    return {
        "ok": True,
        "action": "check_mcp",
        "status": "connected",
        "transport": "stdio",
        "tools": tools,
    }


def main() -> int:
    """Bridge entrypoint reading JSON from stdin and writing JSON to stdout."""
    _configure_stderr_logging()
    try:
        raw = sys.stdin.read().lstrip("\ufeff").strip()
        if not raw:
            response: dict[str, Any] = {
                "ok": False,
                "error": "Empty request payload.",
            }
        else:
            payload = json.loads(raw)
            if not isinstance(payload, dict):
                response = {"ok": False, "error": "Request must be a JSON object."}
            else:
                backend_path = payload.get("backend_path")
                if isinstance(backend_path, str) and backend_path.strip():
                    resolved = str(Path(backend_path.strip()).resolve())
                    if resolved not in sys.path:
                        sys.path.insert(0, resolved)

                action = payload.get("action")
                if action == "health_check":
                    response = _handle_health_check()
                elif action == "list_installed":
                    response = _handle_list_installed()
                elif action == "analyze_package":
                    response = _handle_analyze_package(payload)
                elif action == "analyze_batch":
                    response = _handle_analyze_batch(payload)
                elif action == "install_package":
                    response = _handle_install_package(payload)
                elif action == "check_mcp":
                    response = _handle_check_mcp(payload)
                else:
                    response = {
                        "ok": False,
                        "error": f"Unsupported action: {action!r}.",
                    }
    except Exception as exc:
        response = {"ok": False, "error": f"Backend bridge error: {exc}"}

    sys.stdout.write(json.dumps(response))
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
