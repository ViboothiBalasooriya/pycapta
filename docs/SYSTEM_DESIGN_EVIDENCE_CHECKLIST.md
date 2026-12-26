# Chapter 4 System Design Evidence Checklist

Every architectural claim in [CHAPTER_04_SYSTEM_DESIGN.md](CHAPTER_04_SYSTEM_DESIGN.md) is mapped to its exact source file, class, constant, or function.

| Architectural Claim | Exact Source File | Class / Constant / Function | Verified? |
| :--- | :--- | :--- | :--- |
| Central settings (`0.60/0.40`, `30/70`, `all-MiniLM-L6-v2`, timeout `10s`) | `config.py` | `Settings`, `settings` | Yes |
| PyPI JSON API metadata, age, release count, repo URL, SHA-256, PEP 740 lookup | `provenance/analyzer.py` | `PyPIProvenanceAnalyzer`, `analyze()`, `_fetch_package_json()`, `_extract_repository_url()`, `_extract_release_metrics()`, `_check_integrity_for_files()` | Yes |
| Lazy-loaded SentenceTransformer & cosine similarity | `context/analyzer.py` | `ContextAnalyzer`, `_get_model()`, `build_package_text()`, `compute_similarity()`, `analyze()` | Yes |
| 5-factor provenance risk scoring + uncertainty handling + P1 signals | `decision/scoring.py` | `ProvenanceScoringConfig`, `RiskScoringConfig`, `RiskScorer`, `normalize_similarity()`, `assess_established_package()`, `calculate_provenance_risk()`, `calculate_risk()` | Yes |
| Thresholds from central config, hard `BLOCK`, high-provenance safeguard, established adjustment | `decision/engine.py` | `DecisionThresholds`, `FusionPolicy`, `DecisionEngine`, `evaluate()`, `compare_decisions()` | Yes |
| FastMCP server (`stdio`), 4 tools, TTL `900s`, bounded store `200`, fresh reassessment | `mcp_server/server.py` | `mcp`, `_ASSESSMENT_STORE`, `_MAX_STORED_ASSESSMENTS`, `_ASSESSMENT_TTL_SECONDS`, `_record_assessment()`, `check_package_provenance()`, `check_package_context()`, `analyze_package()`, `controlled_install_package()` | Yes |
| Strict name allowlist, permission gate, wheel-only, SHA-256 `compare_digest`, `Requires-Dist`, `--no-index --no-deps`, `shell=False`, log sanitization | `installer/controlled_installer.py` | `_PACKAGE_NAME_PATTERN`, `sanitize_log_value()`, `ControlledInstaller`, `validate_package_name()`, `validate_install_permission()`, `install_verified_wheel()`, `ensure_controlled_venv()`, `install()` | Yes |
| Antigravity `PreToolUse` hook & fail-closed bypass blocking | `hooks/pycapta_pre_install.py`, `.agents/hooks.json`, `.agents/mcp_config.json`, `AGENTS.md` | `extract_pip_install_targets()`, `evaluate_hook_payload()` | Yes |
| Windows CLI gateway (`audit`/`protected`/`managed`) & reversible shell adapters | `system_protection/gateway.py`, `system_protection/windows_adapters.py` | `ENFORCEMENT_MODES`, `SystemProtectionGateway`, `assess_package()`, `intercept_command()`, `install_powershell_profile()`, `uninstall_powershell_profile()`, `generate_cmd_macros()` | Yes |
| VS Code extension bridge (JSON-over-stdio, `stderr` logging, batch reuse) | `vscode-extension/python/pycapta_bridge.py` | `_configure_stderr_logging()`, `_handle_health_check()`, `_handle_list_installed()`, `_run_single_assessment()`, `_handle_analyze_package()`, `_handle_analyze_batch()` | Yes |
| VS Code extension TypeScript UI, scanner, history, analytics, CSV export | `vscode-extension/` | `BackendService`, `pycapta-security-guard-0.1.0.vsix` (34 Mocha tests passing) | Yes |
| Callers explicitly pass `provenance_data=` to `DecisionEngine.evaluate()` | `mcp_server/server.py`, `hooks/pycapta_pre_install.py`, `system_protection/gateway.py`, `vscode-extension/python/pycapta_bridge.py` | `decision_engine.evaluate(..., provenance_data=...)` | Yes |
