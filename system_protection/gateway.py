"""Centralized PyCAPTA CLI security gateway for Windows shell integrations."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from config import BASE_DIR, LOGS_DIR
from context.analyzer import ContextAnalyzer
from decision.engine import DecisionEngine
from decision.scoring import RiskScorer
from hooks.pycapta_pre_install import extract_pip_install_targets
from installer.controlled_installer import ControlledInstaller, sanitize_log_value
from provenance.analyzer import PyPIProvenanceAnalyzer

ENFORCEMENT_MODES = frozenset({"audit", "protected", "managed"})


class SystemProtectionGateway:
    """Routes shell package-installation requests through PyCAPTA policies."""

    def __init__(
        self,
        mode: str = "protected",
        managed_venv_dir: str | Path | None = None,
        events_log_path: str | Path | None = None,
        provenance_analyzer: PyPIProvenanceAnalyzer | None = None,
        context_analyzer: ContextAnalyzer | None = None,
        risk_scorer: RiskScorer | None = None,
        decision_engine: DecisionEngine | None = None,
    ) -> None:
        if mode not in ENFORCEMENT_MODES:
            raise ValueError(f"Unsupported enforcement mode: {mode!r}")
        self.mode = mode
        self.managed_venv_dir = (
            Path(managed_venv_dir)
            if managed_venv_dir is not None
            else BASE_DIR / ".pycapta-venv"
        )
        self.events_log_path = (
            Path(events_log_path)
            if events_log_path is not None
            else LOGS_DIR / "system_protection_events.jsonl"
        )
        self.provenance_analyzer = provenance_analyzer or PyPIProvenanceAnalyzer()
        self.context_analyzer = context_analyzer or ContextAnalyzer()
        self.risk_scorer = risk_scorer or RiskScorer()
        self.decision_engine = decision_engine or DecisionEngine()

    def record_event(self, event: dict[str, Any]) -> None:
        """Append a sanitized JSONL event to the system protection log."""
        self.events_log_path.parent.mkdir(parents=True, exist_ok=True)
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "mode": self.mode,
            "action": sanitize_log_value(event.get("action")),
            "command": sanitize_log_value(event.get("command")),
            "packages": event.get("packages") or [],
            "decision": sanitize_log_value(event.get("decision")),
            "outcome": sanitize_log_value(event.get("outcome")),
            "reason": sanitize_log_value(event.get("reason")),
        }
        with self.events_log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record) + "\n")

    def assess_package(
        self,
        package_name: str,
        task_description: str,
    ) -> dict[str, Any]:
        """Run Provenance, Context, RiskScorer, and DecisionEngine."""
        prov = self.provenance_analyzer.analyze(package_name)
        if prov.get("error"):
            raise RuntimeError(str(prov["error"]))

        pkg_exists = bool(prov.get("package_exists", False))
        if not pkg_exists:
            ctx = {"package_name": package_name, "similarity_score": None}
            risk = self.risk_scorer.calculate_risk(prov, ctx)
            dec = self.decision_engine.evaluate(
                risk, package_exists=False, provenance_data=prov
            )
            return {**dec, "provenance": prov, "context": ctx, "risk": risk}

        ctx = self.context_analyzer.analyze(task_description, prov)
        sim = ctx.get("similarity_score")
        if sim is None:
            raise RuntimeError(str(ctx.get("error") or "Context analysis failed."))

        risk = self.risk_scorer.calculate_risk(prov, ctx)
        dec = self.decision_engine.evaluate(
            risk, package_exists=True, provenance_data=prov
        )
        return {**dec, "provenance": prov, "context": ctx, "risk": risk}

    def intercept_command(
        self,
        command_line: str,
        task_description: str = "Install Python package from Windows shell",
        approval_prompt: Callable[[str, dict[str, Any]], bool] | None = None,
    ) -> dict[str, Any]:
        """Evaluate an intercepted shell command under the active enforcement mode."""
        is_pip, packages, parse_error = extract_pip_install_targets(command_line)
        if not is_pip:
            return {"allowed": True, "outcome": "NON_PIP_ALLOWED", "packages": []}

        if self.mode == "audit":
            self.record_event(
                {
                    "action": "intercept",
                    "command": command_line,
                    "packages": packages,
                    "decision": "AUDIT",
                    "outcome": "LOGGED_ONLY",
                    "reason": parse_error or "Audit mode logged installation attempt.",
                }
            )
            return {
                "allowed": True,
                "outcome": "AUDIT_LOGGED",
                "packages": packages,
                "reason": parse_error or "Logged in audit mode.",
            }

        if parse_error:
            self.record_event(
                {
                    "action": "intercept",
                    "command": command_line,
                    "packages": packages,
                    "decision": "BLOCK",
                    "outcome": "BLOCKED_BYPASS",
                    "reason": parse_error,
                }
            )
            return {
                "allowed": False,
                "outcome": "BLOCKED_BYPASS",
                "packages": packages,
                "reason": parse_error,
            }

        if self.mode == "managed":
            # In managed mode, direct shell pip invocations are blocked;
            # users must use PyCAPTA controlled install targeting managed_venv_dir.
            reason = (
                f"Managed Environment Mode: direct pip command blocked. "
                f"Use PyCAPTA gateway targeting '{self.managed_venv_dir}'."
            )
            self.record_event(
                {
                    "action": "intercept",
                    "command": command_line,
                    "packages": packages,
                    "decision": "BLOCK",
                    "outcome": "BLOCKED_MANAGED_ENV",
                    "reason": reason,
                }
            )
            return {
                "allowed": False,
                "outcome": "BLOCKED_MANAGED_ENV",
                "packages": packages,
                "reason": reason,
            }

        # Protected mode: assess every package and fail closed on errors.
        assessments: list[dict[str, Any]] = []
        for pkg in packages:
            try:
                assessment = self.assess_package(pkg, task_description)
            except Exception as exc:
                reason = f"PyCAPTA fail-closed for '{pkg}': {exc}"
                self.record_event(
                    {
                        "action": "intercept",
                        "command": command_line,
                        "packages": packages,
                        "decision": "BLOCK",
                        "outcome": "FAILED_CLOSED",
                        "reason": reason,
                    }
                )
                return {
                    "allowed": False,
                    "outcome": "FAILED_CLOSED",
                    "packages": packages,
                    "reason": reason,
                }

            if assessment["decision"] == "BLOCK":
                self.record_event(
                    {
                        "action": "intercept",
                        "command": command_line,
                        "packages": [pkg],
                        "decision": "BLOCK",
                        "outcome": "BLOCKED",
                        "reason": assessment["reason"],
                    }
                )
                return {
                    "allowed": False,
                    "outcome": "BLOCKED",
                    "packages": packages,
                    "reason": assessment["reason"],
                }

            if assessment["decision"] == "REVIEW":
                approved = (
                    approval_prompt(pkg, assessment)
                    if approval_prompt is not None
                    else False
                )
                if not approved:
                    self.record_event(
                        {
                            "action": "intercept",
                            "command": command_line,
                            "packages": [pkg],
                            "decision": "REVIEW",
                            "outcome": "APPROVAL_REQUIRED",
                            "reason": assessment["reason"],
                        }
                    )
                    return {
                        "allowed": False,
                        "outcome": "APPROVAL_REQUIRED",
                        "packages": packages,
                        "reason": f"REVIEW requires explicit human approval: {assessment['reason']}",
                    }

            assessments.append(assessment)

        self.record_event(
            {
                "action": "intercept",
                "command": command_line,
                "packages": packages,
                "decision": "ALLOW",
                "outcome": "PERMITTED_VIA_CONTROLLED_INSTALLER",
                "reason": "All packages passed PyCAPTA assessment.",
            }
        )
        return {
            "allowed": True,
            "outcome": "PERMITTED",
            "packages": packages,
            "assessments": assessments,
        }

    def get_status(self) -> dict[str, Any]:
        """Return current system protection status and event counts."""
        detected = 0
        blocked = 0
        if self.events_log_path.exists():
            for line in self.events_log_path.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                try:
                    entry = json.loads(line)
                    detected += 1
                    if str(entry.get("outcome", "")).startswith("BLOCKED") or entry.get("outcome") == "FAILED_CLOSED":
                        blocked += 1
                except ValueError:
                    continue
        return {
            "mode": self.mode,
            "managed_venv_dir": str(self.managed_venv_dir),
            "managed_venv_exists": self.managed_venv_dir.exists(),
            "detected_attempts": detected,
            "blocked_attempts": blocked,
        }


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for `python -m system_protection.gateway`."""
    parser = argparse.ArgumentParser(prog="pycapta-gateway")
    sub = parser.add_subparsers(dest="subcommand", required=True)

    status_p = sub.add_parser("status")
    status_p.add_argument("--mode", default="protected", choices=sorted(ENFORCEMENT_MODES))

    intercept_p = sub.add_parser("intercept")
    intercept_p.add_argument("--mode", default="protected", choices=sorted(ENFORCEMENT_MODES))
    intercept_p.add_argument("--task", default="Install Python package from Windows shell")
    intercept_p.add_argument("cmd", nargs=argparse.REMAINDER)

    args = parser.parse_args(argv)
    gw = SystemProtectionGateway(mode=args.mode)

    if args.subcommand == "status":
        sys.stdout.write(json.dumps(gw.get_status(), indent=2) + "\n")
        return 0

    cmd_tokens = [t for t in args.cmd if t != "--"]
    cmd_line = " ".join(cmd_tokens)
    result = gw.intercept_command(cmd_line, task_description=args.task)
    sys.stdout.write(json.dumps(result, indent=2) + "\n")
    return 0 if result.get("allowed") else 1


if __name__ == "__main__":
    sys.exit(main())
