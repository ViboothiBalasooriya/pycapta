# PyCAPTA Security Guard – Backend Integration (`Step 02`)

## Architecture

The VS Code extension (`vscode-extension/`) communicates with the existing PyCAPTA Python security engine using a lightweight, isolated JSON-over-`stdio` bridge (`vscode-extension/python/pycapta_bridge.py`) spawned via Node.js `child_process.spawn(..., { shell: false })`.

```text
VS Code UI (Commands / Sidebar / Webview)
   │
   ▼
BackendService (TypeScript, child_process.spawn, shell: false)
   │  JSON request on stdin / JSON response on stdout
   ▼
pycapta_bridge.py (diagnostic logs to stderr only)
   │
   ▼
Existing PyCAPTA Python Engine:
  - provenance.analyzer.PyPIProvenanceAnalyzer
  - context.analyzer.ContextAnalyzer
  - decision.scoring.RiskScorer
  - decision.engine.DecisionEngine
```

This design reuses the existing Python classes directly without introducing an HTTP server, network ports, or duplicate scoring logic.

## Configuration Settings

- `pycapta.backendPath`: Path to the PyCAPTA repository root. If empty, defaults to the workspace folder or parent directory containing `provenance/analyzer.py`.
- `pycapta.pythonPath`: Path to the Python interpreter. If empty, defaults to `<backendPath>/venv/Scripts/python.exe` (Windows) or `<backendPath>/venv/bin/python` (POSIX).

## Testing Backend Connection

1. Open the **PyCAPTA Security Guard** sidebar or run **PyCAPTA: Check Backend Connection** from the Command Palette (`Ctrl+Shift+P`).
2. `BackendService.checkHealth()` spawns `pycapta_bridge.py` with `{"action": "health_check"}`.
3. The dashboard updates to `Connected` (with Python version and loaded modules) or `Backend error` if paths or imports fail.

## Scanning a Package

1. Run **PyCAPTA: Scan Python Package** (or use the **Scan Python Package** form in the Security Dashboard).
2. Enter a valid PyPI package name and a developer task description.
3. The backend executes `PyPIProvenanceAnalyzer.analyze()`, `ContextAnalyzer.analyze()`, `RiskScorer.calculate_risk()`, and `DecisionEngine.evaluate()`, returning `ALLOW`, `REVIEW`, or `BLOCK` along with risk and provenance details.

## Error Handling & Security

- Package names are validated in TypeScript (`validatePackageName`) before spawning Python.
- `shell: false` and argument arrays are strictly enforced.
- Overlapping requests are rejected while a request is in flight.
- Timeouts kill the child process and fail closed.
- Non-zero exit codes, invalid JSON, and unexpected payload shapes fail closed with descriptive errors.

## Current Limitations (Step 02)

- **Assessment Only**: Step 02 does not install packages or enforce installation blocking in the VS Code terminal.
- **First-Scan Model Load**: The first context analysis call loads `all-MiniLM-L6-v2` via `sentence-transformers`, which may take several seconds.
- **Negative Cosine Similarity Clamping**: `pycapta_bridge.py` clamps negative cosine similarity values to `0.0` before calling `RiskScorer.calculate_risk()` so unrelated pairs evaluate cleanly instead of raising `ValueError`.
