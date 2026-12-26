# PyCAPTA Security Guard (VS Code Extension)

**PyCAPTA Security Guard** integrates context- and provenance-aware Python package security assessment into VS Code for developers and AI coding agents.

## Features

- **Backend & MCP Health**: Live Python backend (`pycapta_bridge.py`) and MCP `stdio` (`mcp_server.server`) connection checks.
- **Package & Workspace Scanner**: Assess individual packages or entire workspaces (`requirements.txt`, `pyproject.toml`, `Pipfile`, `Pipfile.lock`, `poetry.lock`, static `setup.cfg`) with read-only installed package detection.
- **Controlled Installation Protection**: Enforces `ALLOW` / `REVIEW` / `BLOCK` policies, downloads compatible wheels, verifies SHA256 hashes, checks unassessed dependencies, and installs into a dedicated `.pycapta-venv` with JSON-line audit logging.
- **Security History & Analytics**: Persistent history under `globalStorageUri`, search/filtering, pagination, accurate assessment vs. installation analytics, and JSON/CSV export with formula-injection protection.
- **Settings Management**: Configurable Python, backend, controlled venv, timeout, concurrency, and retention settings with read-only display of fixed backend thresholds.

## Python Backend Setup

From the PyCAPTA repository root (`C:\Users\Viboothi\Downloads\pycapta`):

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Configuration

- `pycapta.pythonPath`: Path to the Python interpreter (auto-detected from `<backendPath>/venv` if empty).
- `pycapta.backendPath`: Path to the PyCAPTA repository root.
- `pycapta.controlledVenvPath`: Dedicated virtual environment for controlled installations (defaults to `.pycapta-venv`).
- `pycapta.scanTimeoutSeconds`, `pycapta.maxConcurrentAssessments`, `pycapta.historyRetentionLimit`.

## MCP / Antigravity Integration

- Workspace MCP configuration: `.agents/mcp_config.json` (`pycapta` server via `python -m mcp_server.server`).
- Agent instructions: `AGENTS.md` (advisory unless enforced by `.agents/hooks.json` `PreToolUse` hook).

## Usage

1. Open the **PyCAPTA Security Guard** view in the Activity Bar or run **PyCAPTA: Open Security Dashboard** (`Ctrl+Shift+P`).
2. Click **Refresh** to verify Python backend connectivity and **Check MCP Connection** to verify MCP tools.
3. Scan a single package or click **Scan Workspace** to assess project manifests.
4. For `ALLOW` or explicitly approved `REVIEW` packages, use **Install** / **Review & Approve** to install verified wheels into `.pycapta-venv`.

## Security Limitations

- **No Universal Terminal Interception**: This extension enforces policy for PyCAPTA-initiated installations only; arbitrary commands typed directly into a terminal outside PyCAPTA are not universally intercepted.
- **Wheel-Only Controlled Install**: Source distributions (`sdist`) are blocked during controlled installation to avoid executing untrusted build code.
- **SHA256 Scope**: A matching SHA256 hash verifies artifact integrity against PyPI metadata, not that a package is benign.
