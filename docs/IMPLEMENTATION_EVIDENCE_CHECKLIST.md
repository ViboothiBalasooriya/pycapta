# Chapter 5 Implementation Evidence Checklist

Maps every major implementation claim in [CHAPTER_05_IMPLEMENTATION.md](CHAPTER_05_IMPLEMENTATION.md) to exact source files, classes, functions, and automated tests.

| Implementation Claim | Source File(s) | Class / Function | Relevant Test File(s) |
| :--- | :--- | :--- | :--- |
| Technology stack & Python dependencies | `requirements.txt` | `requests`, `packaging`, `sentence-transformers`, `scikit-learn`, `pydantic`, `mcp`, `pytest` | `tests/test_setup.py` |
| Central config & logging | `config.py` | `Settings`, `settings`, `configure_logging()` | `tests/test_setup.py`, `tests/test_decision_engine.py` |
| PyPI provenance extraction & PEP 740 check | `provenance/analyzer.py` | `PyPIProvenanceAnalyzer.analyze()`, `_fetch_package_json()`, `_extract_repository_url()`, `_extract_release_metrics()`, `_check_integrity_for_files()` | `tests/test_provenance_analyzer.py` (7 tests) |
| Semantic context similarity (`all-MiniLM-L6-v2`) | `context/analyzer.py` | `ContextAnalyzer._get_model()`, `build_package_text()`, `compute_similarity()`, `analyze()` | `tests/test_context_analyzer.py` (7 tests) |
| Risk scoring, uncertainty handling & centralized similarity normalization | `decision/scoring.py` | `ProvenanceScoringConfig`, `RiskScoringConfig`, `RiskScorer.normalize_similarity()`, `calculate_provenance_risk()`, `calculate_context_risk()`, `calculate_overall_risk()`, `calculate_risk()` | `tests/test_risk_scoring.py` (10 tests) |
| Decision fusion, hard `BLOCK`, safeguard & established-package comparison | `decision/engine.py` | `DecisionThresholds`, `FusionPolicy`, `DecisionEngine.evaluate()`, `compare_decisions()` | `tests/test_decision_engine.py` (10 tests), `tests/test_p1_fusion_and_baselines.py` (9 tests) |
| Six baseline evaluators | `benchmark/baselines.py` | `ExistenceOnlyBaseline`, `NameSimilarityOnlyBaseline`, `ProvenanceOnlyBaseline`, `ContextOnlyBaseline`, `TfidfKeywordContextBaseline`, `PyCAPTACombinedBaseline` | `tests/test_p1_fusion_and_baselines.py` |
| Immutable snapshot, checksum & P3 evaluation | `benchmark/snapshot.py`, `benchmark/splits.py`, `benchmark/metrics.py`, `benchmark/p3_evaluation.py` | `load_p2_snapshot()`, `verify_snapshot_checksum()`, `split_dataset_grouped()`, `mcnemar_test()`, `wilson_ci_95()`, `run_full_p3_evaluation()` | `tests/test_dataset_preservation.py` (6), `tests/test_p2_benchmark_and_adaptive.py` (6), `tests/test_p3_evaluation.py` (5), `tests/test_benchmark.py` (13) |
| MCP server, 4 tools, TTL `assessment_id`, fresh reassessment | `mcp_server/server.py` | `mcp`, `_record_assessment()`, `check_package_provenance()`, `check_package_context()`, `analyze_package()`, `controlled_install_package()` | `tests/test_mcp_server.py` (11), `tests/test_agent_automation.py` (3) |
| Controlled wheel-only installer & SHA-256 verification | `installer/controlled_installer.py` | `ControlledInstaller.validate_package_name()`, `validate_install_permission()`, `ensure_controlled_venv()`, `install_verified_wheel()`, `sanitize_log_value()` | `tests/test_controlled_installer.py` (14), `tests/test_step05_security_audit.py` (4), `tests/test_security_bypass_audit.py` (5) |
| Antigravity `PreToolUse` hook | `hooks/pycapta_pre_install.py`, `.agents/hooks.json`, `.agents/mcp_config.json`, `AGENTS.md` | `extract_pip_install_targets()`, `evaluate_hook_payload()` | `tests/test_pre_install_hook.py` (7), `tests/test_agent_automation.py` (3) |
| Windows CLI gateway & reversible adapters | `system_protection/gateway.py`, `system_protection/windows_adapters.py` | `SystemProtectionGateway`, `intercept_command()`, `record_event()`, `install_powershell_profile()`, `uninstall_powershell_profile()`, `generate_cmd_macros()` | `tests/test_system_protection.py` (5) |
| VS Code extension & Python bridge | `vscode-extension/package.json`, `vscode-extension/python/pycapta_bridge.py` | `_handle_health_check()`, `_handle_list_installed()`, `_handle_analyze_package()`, `_handle_analyze_batch()`, `BackendService` | `vscode-extension/test/` (34 Mocha tests passing) |

## Chapter 4 vs. Chapter 5 Consistency Check

- **Architecture & components:** **CONSISTENT** — every module, class, constant, threshold (`30/70`), weight (`0.60/0.40`), TTL (`900.0 s`), store limit (`200`), and security flag (`--no-index`, `--no-deps`, `shell=False`) matches identically across both chapters.
- **Minor discrepancies reported honestly (not silently altered):**
  1. `requirements.txt` declares `mcp>=1.0.0`, while `mcp_server/server.py` imports `from fastmcp import FastMCP` (installed in `venv/`).
  2. `python -m mcp_server.server` and `python -m benchmark.p3_evaluation` emit a benign `runpy` `RuntimeWarning` due to `__init__.py` re-exports.
  3. `main.py` and `README.md` still contain brief initial Step 01 placeholder descriptions.
