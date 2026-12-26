# PyCAPTA Security Guard v0.1.0 – Release Notes

## Summary

Initial release of **PyCAPTA Security Guard** (`pycapta-security-guard` v0.1.0), integrating the PyCAPTA Python security engine into VS Code.

## Highlights

- **Step 01–02**: TypeScript extension foundation and isolated JSON-over-`stdio` Python bridge (`pycapta_bridge.py`).
- **Step 03**: SOC-style Security Dashboard Webview with strict nonce-based CSP and HTML escaping.
- **Step 04**: Workspace dependency manifest scanner (`requirements.txt`, `pyproject.toml`, `Pipfile`, `Pipfile.lock`, `poetry.lock`, static `setup.cfg`) and read-only installed package detection.
- **Step 05**: Controlled Installation Protection with SHA256-verified wheel installation, dependency checks, dedicated `.pycapta-venv`, and audit logging.
- **Step 06**: MCP server integration (`analyze_package`, `check_package_provenance`, `check_package_context`, `controlled_install_package`) and Antigravity configuration.
- **Step 07**: Persistent Security History, non-double-counted Analytics, Settings Management, and JSON/CSV export.
- **Step 08**: Final verification and VSIX packaging.
