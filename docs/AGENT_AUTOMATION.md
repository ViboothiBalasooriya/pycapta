# PyCAPTA – Automated AI Agent Package Installation Protection

## Integration Support Matrix

| Agent / Runtime | Enforcement Mode | Mechanism | Bypass Protection |
|---|---|---|---|
| **Google Antigravity** | **Enforced** (agent `run_command`) + **MCP** | `.agents/hooks.json` (`PreToolUse` → `hooks/pycapta_pre_install.py`) + `.agents/mcp_config.json` + `AGENTS.md` | Intercepts `pip`, `pip3`, `python -m pip`, `py -m pip`, `uv pip install`, chained commands, and `-r` / URL / editable bypasses; directs `ALLOW` to `ControlledInstaller`. |
| **Gemini CLI** | **Advisory** + **MCP Server-Side** | `.gemini/settings.json` (`mcpServers.pycapta`) + `AGENTS.md` | No native pre-execution shell hook assumed; server-side enforcement applies when calling `controlled_install_package`. |
| **Other MCP-Compatible Agents** | **Advisory** + **MCP Server-Side** | Standard MCP `stdio` (`python -m mcp_server.server`) + `AGENTS.md` | Server-side `BLOCK` rejection, `REVIEW` human-approval gate, and `assessment_id` validation apply to all MCP tool calls. |

> **Important Limitation:** No coding-agent integration can universally intercept commands typed directly by a human in an external terminal outside the agent runtime.

## Centralized Workflow

1. **Detection**: `hooks/pycapta_pre_install.py` inspects `run_command` tool calls for Python package installation commands without executing them (`shell=False` / static tokenization).
2. **Assessment**: Invokes `PyPIProvenanceAnalyzer`, `ContextAnalyzer`, `RiskScorer`, and `DecisionEngine` (or `analyze_package` over MCP).
3. **Policy Enforcement**:
   - `BLOCK` → `{"decision": "deny"}` (cannot be overridden).
   - `REVIEW` → `{"decision": "force_ask"}` (or `APPROVAL_REQUIRED` over MCP; agents cannot self-approve).
   - `ALLOW` → Directs installation through `ControlledInstaller` / `controlled_install_package` (SHA256-verified wheel into `.pycapta-venv` with audit logging).
4. **Fail-Closed**: Assessment errors, PyPI outages, or malformed hook inputs return `{"decision": "deny"}`.

## Gemini CLI Configuration Example (`.gemini/settings.json`)

```json
{
  "mcpServers": {
    "pycapta": {
      "command": "C:\\Users\\Viboothi\\Downloads\\pycapta\\venv\\Scripts\\python.exe",
      "args": ["-m", "mcp_server.server"],
      "cwd": "C:\\Users\\Viboothi\\Downloads\\pycapta"
    }
  }
}
```
