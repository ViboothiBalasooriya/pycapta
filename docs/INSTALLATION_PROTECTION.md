# PyCAPTA Security Guard – Installation Protection (`Step 05`)

## Architecture

Step 05 wires PyCAPTA's policy-gated `ControlledInstaller` (`installer/controlled_installer.py`) into the VS Code extension through `pycapta_bridge.py` (`install_package` action) and `BackendService.installPackage()`.

1. **Fresh Assessment**: Every installation request runs a fresh `PyPIProvenanceAnalyzer`, `ContextAnalyzer`, `RiskScorer`, and `DecisionEngine` evaluation before any artifact is downloaded.
2. **Policy Enforcement**:
   - `ALLOW`: Proceeds to verified wheel download and installation.
   - `REVIEW`: Displays a modal confirmation in VS Code with package name, exact version, risk score, reason, and target virtual environment. Closing or canceling the dialog denies installation. Approval is bound to the exact package name and version in Python (`ControlledInstaller.install_verified_wheel`).
   - `BLOCK`: Always rejected in both the UI (no install button) and `ControlledInstaller` (cannot be overridden even if `human_approved=True`).
3. **Artifact Verification**:
   - Selects a compatible wheel (`.whl`) from PyPI metadata; blocks source distributions (`sdist`) to avoid executing untrusted `setup.py`/build code.
   - Downloads the wheel into a temporary directory (`tempfile.TemporaryDirectory`), computes SHA256 locally, and verifies it with `hmac.compare_digest` against the PyPI release hash. Missing or mismatched hashes fail closed.
4. **Dependency Safety**:
   - Inspects unconditional `Requires-Dist` metadata inside the wheel archive without executing code.
   - If any required dependency is missing from the target controlled virtual environment, stops before installation and reports `MISSING_DEPENDENCIES` so each dependency can be assessed separately.
5. **Dedicated Virtual Environment**:
   - Uses `pycapta.controlledVenvPath` (defaulting to `<workspace or backendPath>/.pycapta-venv`), created safely via `python -m venv` with `shell=False`, isolated from the global Python environment.
6. **Audit Logging**:
   - Appends sanitized JSON-line records to `logs/installation_audit.log` without secrets or control characters.

## Known Limitations

- **No Universal Terminal Interception**: This VS Code extension enforces policy for PyCAPTA-initiated installations only. Arbitrary commands typed directly into a terminal outside PyCAPTA are not universally intercepted by the extension.
- **SHA256 Scope**: A matching SHA256 hash verifies artifact integrity against PyPI release metadata; it does not prove a package is benign.
- **Source Distributions**: Packages without a compatible wheel are blocked rather than built from source.
