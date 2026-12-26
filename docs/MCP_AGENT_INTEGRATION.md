# PyCAPTA AI Agent & MCP Integration (`Step 06`)

## MCP Architecture

PyCAPTA exposes its pre-installation security engine over the **Model Context Protocol (MCP)** using `FastMCP("PyCAPTA")` in `mcp_server/server.py` over `stdio` transport.

## Available MCP Tools

1. `analyze_package(package_name: str, task_description: str, version: str | None = None)`
   - Runs `PyPIProvenanceAnalyzer`, `ContextAnalyzer`, `RiskScorer`, and `DecisionEngine`.
   - Returns `decision`, `risk_score`, `package_name`, `package_version`, `reason`, `requires_human_approval`, and a server-issued `assessment_id`.
2. `check_package_provenance(package_name: str, version: str | None = None)`
   - Returns PyPI metadata, release history, hashes, and project URLs without installing.
3. `check_package_context(package_name: str, task_description: str)`
   - Computes semantic similarity and `context_risk` between task and package metadata.
4. `controlled_install_package(package_name: str, version: str, task_description: str = "", assessment_id: str | None = None, controlled_venv_dir: str | None = None)`
   - Enforces `ControlledInstaller.install_verified_wheel()` with fresh server-side assessment.
   - `BLOCK` is always rejected; `REVIEW` returns `APPROVAL_REQUIRED` (MCP callers cannot self-approve); `ALLOW` installs only a SHA256-verified wheel into `.pycapta-venv`.

## Antigravity Setup

- Workspace MCP config: `.agents/mcp_config.json` (`pycapta` server using `venv\Scripts\python.exe -m mcp_server.server`).
- Agent instructions: `AGENTS.md` (advisory unless enforced by `.agents/hooks.json` `PreToolUse` hook).

## Known Limitations

- `AGENTS.md` instructions are advisory unless the agent runtime enforces them (such as Antigravity's `PreToolUse` hook).
- MCP callers cannot self-approve `REVIEW` packages; human approval must occur through the VS Code Security Guard modal or explicit user confirmation.
