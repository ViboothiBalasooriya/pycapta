# PyCAPTA Security Guard – Workspace Package Scanner (`Step 04`)

## Overview

Step 04 adds read-only workspace dependency detection, installed package inspection, batched PyCAPTA backend assessment, and an interactive **Workspace Package Scanner** table in the Security Dashboard.

## Supported Manifest Formats

- `requirements.txt` (including `-r` / `--requirement` includes within the workspace boundary, line continuations `\`, comments, extras `[...]`, version constraints, and environment markers `; ...`)
- `pyproject.toml` (PEP 621 `[project.dependencies]`, `[project.optional-dependencies]`, and Poetry `[tool.poetry.dependencies]`, `[tool.poetry.group.*.dependencies]`, `[tool.poetry.dev-dependencies]`)
- `Pipfile` (`[packages]`, `[dev-packages]`)
- `Pipfile.lock` (`default`, `develop`)
- `poetry.lock` (`[[package]]` entries)
- `setup.cfg` (static `[options] install_requires` only; dynamic `attr:` / `file:` directives produce warnings)

## Unsupported Dependency Types

- `setup.py`: Reported as `UNSUPPORTED` without executing Python code.
- Editable (`-e`), VCS (`git+`, `hg+`, `svn+`, `bzr+`), direct URL (`https://...`), and local path (`./...`, `../...`) dependencies: Explicitly surfaced as `UNSUPPORTED` with warnings rather than silently discarded.

## Workspace Scanning & Installed Package Detection

- Scans only the selected VS Code workspace folder (multi-root workspaces expose a folder selector).
- Enforces a 5 MB per-file safety limit and prevents `-r` includes from escaping the workspace root.
- Deduplicates repeated package declarations while preserving duplicate warnings and manifest sources.
- Detects installed packages read-only via `importlib.metadata.distributions()` inside the configured Python interpreter (`pycapta_bridge.py` `list_installed` action). Never runs `pip install` or modifies the environment.

## Backend Assessment Flow

- Uses `BackendService.analyzeBatch()` (`analyze_batch` action in `pycapta_bridge.py`) in bounded chunks (`10` packages per batch) so `ContextAnalyzer` loads `all-MiniLM-L6-v2` once per batch instead of once per package.
- Supports scan progress updates and user cancellation (`CancellationTokenSource`).
- Reuses `PyPIProvenanceAnalyzer`, `ContextAnalyzer`, `RiskScorer`, and `DecisionEngine` without duplicating scoring logic.

## Security Limitations

- **Assessment Only**: Step 04 does not block terminal `pip install` commands or install packages via `ControlledInstaller`.
- **Static Manifest Scope**: Dynamic `setup.py` logic or runtime-computed dependencies cannot be resolved safely without code execution and are reported as `UNSUPPORTED`.
- **No Full Source Transmission**: Only package names, manifest context, and task descriptions are sent to the backend.
