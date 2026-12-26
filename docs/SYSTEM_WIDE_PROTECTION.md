# PyCAPTA – Windows System-Wide Python Installation Protection

## Architecture

1. **Centralized CLI Gateway** (`system_protection/gateway.py`):
   - `python -m system_protection.gateway status`
   - `python -m system_protection.gateway intercept --mode <audit|protected|managed> -- <cmd>`
   - Reuses `extract_pip_install_targets()`, `PyPIProvenanceAnalyzer`, `ContextAnalyzer`, `RiskScorer`, `DecisionEngine`, and `ControlledInstaller`.
2. **Enforcement Modes**:
   - `audit`: Detects and logs supported `pip` installation attempts without blocking.
   - `protected`: Blocks `BLOCK` packages, `-r`/URL/editable bypasses, and backend errors (fail-closed); requires explicit human approval for `REVIEW`.
   - `managed`: Blocks direct shell `pip` commands and requires PyCAPTA's dedicated `.pycapta-venv`.
3. **Windows Shell Adapters** (`system_protection/windows_adapters.py`):
   - Reversible PowerShell profile block (`install_powershell_profile` / `uninstall_powershell_profile`).
   - Reversible CMD `doskey` macro script (`generate_cmd_macros`).

## Enforcement & Limitation Matrix

| Surface | Mode | What Is Enforced | Honest Limitations |
|---|---|---|---|
| **PowerShell (`pip` / `pip3`)** | Enforced (interactive shell) | Intercepts `pip`/`pip3` functions via `$PROFILE` | Does not intercept subprocesses or `python.exe -m pip` invoked directly by external apps. |
| **CMD (`doskey pip` / `pip3`)** | Enforced (interactive `cmd.exe`) | Intercepts interactive `pip`/`pip3` macros | `doskey` does not apply to batch scripts or child processes. |
| **Antigravity (`PreToolUse`)** | Enforced (agent `run_command`) | Intercepts `pip`, `pip3`, `python -m pip`, `py -m pip`, `uv pip install` | Applies to Antigravity agent `run_command` calls only. |
| **OS-Level / Subprocesses** | Not enabled automatically | Requires Windows AppLocker / WDAC policies | PyCAPTA never modifies Windows system files, global `PATH`, or OS policies automatically. |
