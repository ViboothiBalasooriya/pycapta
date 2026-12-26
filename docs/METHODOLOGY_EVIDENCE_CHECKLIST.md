# Chapter 3 Methodology Evidence Checklist

Every methodological claim in [CHAPTER_03_RESEARCH_METHODOLOGY.md](CHAPTER_03_RESEARCH_METHODOLOGY.md) is mapped to its exact supporting file, class/function, dataset, or experiment artifact.

| Methodology Claim / Component | Supporting File(s) | Class / Function / Artifact Key | Verified? |
| :--- | :--- | :--- | :--- |
| Experimental quantitative design & original 5 objectives | Authoritative Proposal PDF (pp. 10–11, 14) | Section 4.1, Section 6.1; `docs/PROPOSAL_VERIFICATION.md` | Yes |
| Central configuration defaults (`0.60/0.40`, `30/70`, timeout `10s`, `all-MiniLM-L6-v2`) | `config.py` | `Settings`, `settings` | Yes |
| PyPI JSON API metadata extraction, age, releases, repo URL, SHA-256, PEP 740 check | `provenance/analyzer.py` | `PyPIProvenanceAnalyzer.analyze()`, `_fetch_package_json()`, `_extract_release_metrics()`, `_check_integrity_for_files()` | Yes |
| Task-to-package text construction & SentenceTransformer cosine similarity | `context/analyzer.py` | `ContextAnalyzer.build_package_text()`, `compute_similarity()`, `analyze()` | Yes |
| Centralized cosine similarity normalization (`[-1, 1] → [0, 1]`) | `decision/scoring.py` | `RiskScorer.normalize_similarity()`, `calculate_context_risk()` | Yes |
| 5-factor provenance risk weights summing to `100.0` + partial missing-evidence scores | `decision/scoring.py` | `ProvenanceScoringConfig`, `RiskScorer.calculate_provenance_risk()` | Yes |
| Observe-only optional P1 signals (`latest_release_date`, `attestation_available`) | `decision/scoring.py` | `provenance_signals` in `calculate_provenance_risk()` | Yes |
| Hard-stop `BLOCK` for nonexistent PyPI packages | `decision/engine.py` | `DecisionEngine.evaluate()` | Yes |
| High-provenance-risk safeguard (`>= 70.0` prevents `ALLOW`) | `decision/engine.py` | `FusionPolicy.enable_high_provenance_safeguard`, `DecisionEngine.evaluate()` | Yes |
| Optional established-package adjustment (default `False`) & comparison | `decision/engine.py` | `FusionPolicy.enable_established_adjustment`, `DecisionEngine.compare_decisions()` | Yes |
| Immutable P2 snapshot (`220` records, `110 synthetic`, `110 simulated`, `0 verified`) | `benchmark/data/p2_dataset_v2.0.0.json`, `benchmark/data/p2_dataset_v2.0.0.sha256`, `benchmark/data/manifest.json` | SHA-256: `052118de1e8a68fa24331b7dfd14dbe9bc4e65210ced3e6a748d0fe780eaade8` | Yes |
| Snapshot write-protection & checksum verification | `benchmark/snapshot.py` | `create_p2_snapshot()`, `verify_snapshot_checksum()`, `load_p2_snapshot()`, `save_p3_dataset_version()` | Yes |
| Legacy 8-record dataset preserved | `benchmark/dataset.py` | `load_benchmark_dataset()` | Yes |
| Four scenario groups (`A=60, B=50, C=55, D=55`) & 4 adaptive types (`60` records) | `benchmark/p2_dataset.py` | `load_p2_benchmark_dataset()`, `summarize_p2_dataset()`, `validate_p2_dataset()` | Yes |
| Aged-package hijack FNs (`C-052`, `C-053`) | `benchmark/data/p2_dataset_v2.0.0.json`, `benchmark/results/final_test/p3_final_test_results.json` | `record_id` `"C-052"`, `"C-053"` (`overall_risk=15.75`, `ALLOW`) | Yes |
| Leak-free grouped train/val/test split (`132 / 45 / 43`, `seed=42`) | `benchmark/splits.py`, `benchmark/data/p2_splits_v2.0.0_seed42.json` | `_cluster_records()`, `split_dataset_grouped()`, `verify_no_split_leakage()` | Yes |
| Six independent baseline evaluators | `benchmark/baselines.py` | `ExistenceOnlyBaseline`, `NameSimilarityOnlyBaseline`, `ProvenanceOnlyBaseline`, `ContextOnlyBaseline`, `TfidfKeywordContextBaseline`, `PyCAPTACombinedBaseline` | Yes |
| Validation-only grid search (`160` candidates, `test_split_touched=False`) | `benchmark/p3_evaluation.py`, `benchmark/results/tuning/p3_tuning_results.json` | `tune_on_train_val()`, `selected_config`, `default_baseline_val` | Yes |
| Three-class & binary metrics, `UNKNOWN` exclusion (`5` test records: `D-006`, `D-015`, `D-016`, `D-017`, `D-022`) | `benchmark/metrics.py`, `benchmark/evaluation.py`, `benchmark/results/final_test/p3_final_test_results.json` | `compute_binary_research_metrics()`, `unknown_excluded=5` | Yes |
| ROC-AUC, PR-AUC, 95% Wilson score CIs, latency/failure tracking | `benchmark/metrics.py` | `compute_roc_auc()`, `compute_pr_auc()`, `wilson_ci_95()`, `summarize_latency_and_failures()` | Yes |
| Exact two-sided binomial McNemar's test + Holm-Bonferroni correction | `benchmark/metrics.py`, `benchmark/results/baselines/p3_baseline_comparison.json`, `docs/P3_FINAL_EVALUATION.md` | `mcnemar_test()`, `mcnemar_vs_pycapta_combined` (`p_holm=0.062500` for `context_only` & `provenance_only`) | Yes |
| Safe isolated local test-index E2E evaluation | `benchmark/e2e_evaluation.py`, `benchmark/p3_evaluation.py` | `LocalTestIndexSession`, `build_local_pypi_payload()`, `_run_timed_e2e_test()` | Yes |
| Controlled wheel-only installation & security enforcement | `installer/controlled_installer.py`, `mcp_server/server.py`, `hooks/pycapta_pre_install.py` | `ControlledInstaller.install_verified_wheel()`, `controlled_install_package()`, `evaluate_hook_payload()` | Yes |
| Automated test suites (`125` Python, `34` VS Code) | `tests/`, `vscode-extension/test/` | `pytest -v` (`125 passed`); `npm test` (`34 passing`) | Yes |
