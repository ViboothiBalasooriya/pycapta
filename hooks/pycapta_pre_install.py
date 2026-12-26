"""Antigravity PreToolUse hook for PyCAPTA pre-installation enforcement.

Reads the Antigravity PreToolUse JSON payload from stdin, inspects
run_command CommandLine arguments for Python package installation commands
(pip, pip3, python -m pip, py -m pip, uv pip, etc.), runs PyCAPTA
assessment, and outputs a strict PreToolUse decision JSON to stdout.

Fails closed (decision="deny") on BLOCK decisions, direct pip bypass
attempts, or internal hook/assessment errors.
"""

from __future__ import annotations

import json
import logging
import re
import shlex
import sys
from pathlib import Path
from typing import Any

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from config import LOGS_DIR  # noqa: E402
from context.analyzer import ContextAnalyzer  # noqa: E402
from decision.engine import DecisionEngine  # noqa: E402
from decision.scoring import RiskScorer  # noqa: E402
from provenance.analyzer import PyPIProvenanceAnalyzer  # noqa: E402

_SEGMENT_SPLIT_RE = re.compile(r"\s*(?:&&|\|\||[;|&])\s*")
_VERSION_SPLIT_RE = re.compile(r"[<>=!~;\[]")
_PIP_NAMES = frozenset({"pip", "pip3", "pip.exe", "pip3.exe"})
_PYTHON_NAMES = frozenset(
    {"python", "python3", "py", "python.exe", "python3.exe", "py.exe"}
)
_FLAGS_WITH_VALUE = frozenset(
    {
        "-i",
        "--index-url",
        "--extra-index-url",
        "-f",
        "--find-links",
        "-c",
        "--constraint",
        "-r",
        "--requirement",
        "-e",
        "--editable",
        "-t",
        "--target",
        "--prefix",
        "--root",
        "--cache-dir",
        "--python-version",
        "--platform",
        "--implementation",
        "--abi",
    }
)


def _configure_hook_logger() -> logging.Logger:
    """Configure file logging for hook enforcement outcomes."""
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    hook_logger = logging.getLogger("pycapta.hook")
    if not hook_logger.handlers:
        handler = logging.FileHandler(
            LOGS_DIR / "pycapta_hook.log", encoding="utf-8"
        )
        handler.setFormatter(
            logging.Formatter("%(asctime)s | %(levelname)s | %(message)s")
        )
        hook_logger.addHandler(handler)
        hook_logger.setLevel(logging.INFO)
    return hook_logger


def _tokenize(segment: str) -> list[str]:
    """Tokenize a command segment safely without executing shell commands."""
    try:
        return shlex.split(segment, posix=False)
    except ValueError:
        return segment.split()


def _find_pip_install_tokens(tokens: list[str]) -> list[str] | None:
    """Return remaining arguments after 'install' if tokens invoke pip install."""
    if not tokens:
        return None

    # Strip leading env var assignments or PowerShell call operator '&'
    idx = 0
    while idx < len(tokens) and (
        tokens[idx] == "&" or ("=" in tokens[idx] and not tokens[idx].startswith("-"))
    ):
        idx += 1

    if idx >= len(tokens):
        return None

    exe = Path(tokens[idx].strip("\"'")).name.lower()

    # Case 1: pip install ... / pip3 install ...
    if exe in _PIP_NAMES:
        if idx + 1 < len(tokens) and tokens[idx + 1].lower() == "install":
            return tokens[idx + 2 :]
        return None

    # Case 2: uv pip install ...
    if exe in {"uv", "uv.exe"}:
        if (
            idx + 2 < len(tokens)
            and tokens[idx + 1].lower() == "pip"
            and tokens[idx + 2].lower() == "install"
        ):
            return tokens[idx + 3 :]
        return None

    # Case 3: python -m pip install ... / py -3 -m pip install ...
    if exe in _PYTHON_NAMES:
        scan = idx + 1
        while scan < len(tokens):
            if tokens[scan] == "-m" and scan + 2 < len(tokens):
                mod = tokens[scan + 1].lower()
                subcmd = tokens[scan + 2].lower()
                if mod == "pip" and subcmd == "install":
                    return tokens[scan + 3 :]
                return None
            scan += 1

    return None


def extract_pip_install_targets(command_line: str) -> tuple[bool, list[str], str | None]:
    """Detect pip install invocations and extract target package names.

    Returns:
        Tuple of (is_pip_install, package_names, error_message).
    """
    if not isinstance(command_line, str) or not command_line.strip():
        return False, [], None

    segments = _SEGMENT_SPLIT_RE.split(command_line.strip())
    found_pip = False
    packages: list[str] = []

    for segment in segments:
        tokens = _tokenize(segment)
        install_args = _find_pip_install_tokens(tokens)
        if install_args is None:
            continue

        found_pip = True
        i = 0
        while i < len(install_args):
            arg = install_args[i].strip("\"'")
            if arg in {"-r", "--requirement", "-e", "--editable"}:
                return (
                    True,
                    packages,
                    f"Direct pip flag '{arg}' bypasses per-package PyCAPTA assessment.",
                )
            if arg in _FLAGS_WITH_VALUE:
                i += 2
                continue
            if arg.startswith("-"):
                i += 1
                continue
            if "://" in arg or arg.endswith((".whl", ".tar.gz", ".zip")) or "/" in arg or "\\" in arg:
                return (
                    True,
                    packages,
                    f"Direct URL or local path target '{arg}' requires PyCAPTA assessment.",
                )

            pkg_name = _VERSION_SPLIT_RE.split(arg, maxsplit=1)[0].strip()
            if pkg_name:
                packages.append(pkg_name)
            i += 1

    if found_pip and not packages:
        return (
            True,
            [],
            "pip install command detected without identifiable package names.",
        )

    return found_pip, packages, None


def evaluate_hook_payload(
    payload: dict[str, Any],
    provenance_analyzer: PyPIProvenanceAnalyzer | None = None,
    context_analyzer: ContextAnalyzer | None = None,
    risk_scorer: RiskScorer | None = None,
    decision_engine: DecisionEngine | None = None,
) -> dict[str, str]:
    """Evaluate an Antigravity PreToolUse payload and return a decision dict."""
    hook_logger = _configure_hook_logger()

    tool_call = payload.get("toolCall") if isinstance(payload, dict) else None
    if not isinstance(tool_call, dict):
        return {"decision": "allow"}

    tool_name = tool_call.get("name", "")
    if tool_name != "run_command":
        return {"decision": "allow"}

    args = tool_call.get("args")
    command_line = args.get("CommandLine", "") if isinstance(args, dict) else ""

    is_pip, packages, parse_error = extract_pip_install_targets(command_line)
    if not is_pip:
        return {"decision": "allow"}

    if parse_error:
        hook_logger.warning("DENY | %s | cmd=%r", parse_error, command_line)
        return {
            "decision": "deny",
            "reason": (
                f"PyCAPTA blocked direct pip installation: {parse_error} "
                "Assess packages with PyCAPTA analyze_package and install via ControlledInstaller."
            ),
        }

    task_description = str(payload.get("lastUserInput") or "").strip()
    if not task_description:
        task_description = "Install Python package for workspace task."

    prov = provenance_analyzer or PyPIProvenanceAnalyzer()
    ctx = context_analyzer or ContextAnalyzer()
    scorer = risk_scorer or RiskScorer()
    engine = decision_engine or DecisionEngine()

    decisions: list[tuple[str, str, float, str]] = []
    for pkg in packages:
        prov_data = prov.analyze(pkg)
        pkg_exists = bool(prov_data.get("package_exists", False))

        if not pkg_exists:
            ctx_data = {"package_name": pkg, "similarity_score": None}
            risk_res = scorer.calculate_risk(prov_data, ctx_data)
            dec_res = engine.evaluate(
                risk_res, package_exists=False, provenance_data=prov_data
            )
        else:
            ctx_data = ctx.analyze(task_description, prov_data)
            sim_score = ctx_data.get("similarity_score")
            if sim_score is None:
                msg = ctx_data.get("error") or "Context similarity unavailable."
                hook_logger.warning("DENY | pkg=%s | err=%s", pkg, msg)
                return {
                    "decision": "deny",
                    "reason": f"PyCAPTA fail-closed for '{pkg}': {msg}",
                }
            risk_res = scorer.calculate_risk(prov_data, ctx_data)
            dec_res = engine.evaluate(
                risk_res, package_exists=True, provenance_data=prov_data
            )

        decisions.append(
            (
                pkg,
                dec_res["decision"],
                dec_res["overall_risk"],
                dec_res["reason"],
            )
        )

    blocked = [d for d in decisions if d[1] == "BLOCK"]
    if blocked:
        summary = "; ".join(f"{p} (risk={r:.2f}: {why})" for p, _, r, why in blocked)
        hook_logger.warning("BLOCK | %s", summary)
        return {
            "decision": "deny",
            "reason": f"PyCAPTA BLOCKED installation: {summary}",
        }

    review = [d for d in decisions if d[1] == "REVIEW"]
    if review:
        summary = "; ".join(f"{p} (risk={r:.2f}: {why})" for p, _, r, why in review)
        hook_logger.info("REVIEW | %s", summary)
        return {
            "decision": "force_ask",
            "reason": (
                f"PyCAPTA REVIEW REQUIRED: {summary}. "
                "Explicit human approval is required; prefer ControlledInstaller."
            ),
        }

    # Even when all packages are ALLOW, prevent direct pip bypass of ControlledInstaller.
    pkg_list = ", ".join(p for p, _, _, _ in decisions)
    hook_logger.info("DENY_BYPASS | allow_assessed=%s", pkg_list)
    return {
        "decision": "deny",
        "reason": (
            f"PyCAPTA assessed [{pkg_list}] as ALLOW, but direct pip installation "
            "via terminal is blocked to enforce ControlledInstaller usage."
        ),
    }


def main() -> int:
    """Entry point for Antigravity PreToolUse hook."""
    try:
        raw_input = sys.stdin.read().lstrip("\ufeff")
        payload = json.loads(raw_input) if raw_input.strip() else {}
        result = evaluate_hook_payload(payload)
    except Exception as exc:
        result = {
            "decision": "deny",
            "reason": f"PyCAPTA hook failed closed due to internal error: {exc}",
        }

    sys.stdout.write(json.dumps(result))
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
