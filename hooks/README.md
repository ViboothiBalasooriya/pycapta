# PyCAPTA Pre-Installation Enforcement Hook

This directory contains the Antigravity `PreToolUse` hook that intercepts Python package installation commands executed via `run_command`.

## Files

- `pycapta_pre_install.py`: Reads Antigravity's `PreToolUse` JSON payload from `stdin`, detects `pip`, `pip3`, `python -m pip`, `py -m pip`, and `uv pip install` invocations (including chained commands and multi-package installs), runs PyCAPTA's provenance, context, scoring, and decision pipeline, logs outcomes to `logs/pycapta_hook.log`, and writes a strict `PreToolUse` decision JSON (`allow`, `deny`, or `force_ask`) to `stdout`.
- `.agents/hooks.json`: Registers `pycapta-pre-install` on `PreToolUse` matching `run_command`.

## Enforcement Behavior

- **Non-pip commands**: Returns `{"decision": "allow"}`.
- **`BLOCK` decisions or assessment errors**: Returns `{"decision": "deny", "reason": "..."}` (cannot be overridden).
- **`REVIEW` decisions**: Returns `{"decision": "force_ask", "reason": "..."}` requiring explicit user confirmation.
- **Direct `pip install` for `ALLOW` packages**: Returns `{"decision": "deny", "reason": "..."}` instructing the agent to use `ControlledInstaller` rather than bypassing it with direct terminal `pip`.

## Known Platform Limitations

1. **Direct Terminal Bypass**: Antigravity `PreToolUse` hooks intercept agent `run_command` tool calls. Commands typed directly by a human in an external terminal bypass this hook.
2. **Workspace Hook Fail-Open Fallback**: Per Antigravity's `hooks.json` specification, workspace-level `PreToolUse` hooks fail open if the hook process crashes without emitting valid JSON. To mitigate this, `pycapta_pre_install.py` wraps execution in a top-level exception handler so it always emits valid `{"decision": "deny", ...}` JSON on internal errors.
