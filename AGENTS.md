# PyCAPTA Agent Instructions (`AGENTS.md`)

You are operating inside the **PyCAPTA** workspace (`C:\Users\Viboothi\Downloads\pycapta`).
PyCAPTA is a Context- and Provenance-Aware Pre-Installation Trust Assessment Framework.

> **Advisory Notice:** These instructions are advisory guidelines for compatible AI coding agents unless the agent runtime actively enforces them (such as Antigravity's `PreToolUse` hook in `.agents/hooks.json`). Server-side enforcement in `mcp_server/server.py` and `ControlledInstaller` remains authoritative.

## Mandatory Package Installation Policy

1. **Never install a Python package without first assessing it through PyCAPTA.**
2. **Identify the exact package name and requested version** (if specified) before assessment.
3. **Identify the developer task** and clearly explain why the candidate package is needed for that task.
4. **Call PyCAPTA's `analyze_package` MCP tool** with:
   - `package_name`: exact package name
   - `task_description`: concise description of the developer's task
   - `version`: optional target version
5. **Explain the returned decision and risk assessment** (`decision`, `risk_score`, `reason`, `requires_human_approval`, `assessment_id`) clearly to the user.
6. **Enforce the returned decision**:
   - **`ALLOW`**: Proceed with installation **only** through PyCAPTA's `controlled_install_package` MCP tool (passing `package_name`, exact `package_version`, `task_description`, and `assessment_id`) or `ControlledInstaller`.
   - **`REVIEW`**: **Never treat `REVIEW` as `ALLOW`.** Stop immediately and request explicit human approval via the supported human-approval mechanism (e.g., the VS Code Security Guard modal). MCP callers cannot self-approve `REVIEW` packages.
   - **`BLOCK`**: **Never install `BLOCK` packages.** Reject the installation and inform the user of the reason.
7. **Never override `BLOCK`.**
8. **Never treat missing provenance evidence as proof of maliciousness**; incomplete metadata is an uncertainty signal, not proof of malice.
9. **Never silently bypass PyCAPTA.**
10. **Never use direct `pip install`, `pip3 install`, `python -m pip install`, or `uv pip install` in a terminal to bypass `ControlledInstaller`.**
11. **Never claim a package was installed unless `controlled_install_package` or `ControlledInstaller` confirms `installation_status == "INSTALLED"`.**
12. **Fail closed**: If the PyCAPTA MCP server is unavailable or returns an assessment error, refuse any package installation request and inform the user.
