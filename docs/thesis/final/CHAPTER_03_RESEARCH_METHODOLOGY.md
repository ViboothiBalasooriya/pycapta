# Chapter 3: Research Methodology

## 3.1 Research Design and Approach

This study follows an **experimental quantitative research design** aligned with the authoritative PyCAPTA project proposal (Section 6.1, p. 14). Rather than merely building a software prototype, the methodology constructs a controlled, reproducible benchmark of PyPI dependency-selection scenarios, executes both simpler baseline defenses and the combined PyCAPTA mechanism on identical records, and compares decisions against explicit ground-truth labels.

The methodology supports the **original five research objectives** (Proposal Section 4.1):
- **Objective 1:** Review and compare prior research (Chapter 2).
- **Objective 2:** Identify pre-installation PyPI provenance and ecosystem features (Section 3.3).
- **Objective 3:** Measure semantic alignment between developer tasks and package documentation (Sections 3.4–3.5).
- **Objective 4:** Design and implement weighted risk scoring and `ALLOW` / `REVIEW/WARN` / `BLOCK` decision fusion with safeguards (Section 3.6).
- **Objective 5:** Evaluate PyCAPTA against simpler baselines using controlled legitimate, hallucinated, slopsquatting, and dependency-steering scenarios (Sections 3.7–3.13).

A central methodological distinction is preserved throughout this thesis:
- **Assessment effectiveness** measures whether PyCAPTA correctly classifies a proposed dependency (`ALLOW`, `REVIEW`, or `BLOCK`) against ground-truth labels.
- **Enforcement effectiveness** measures whether a `BLOCK` or unapproved `REVIEW` installation is actually prevented within a configured integration boundary (MCP server, Antigravity `PreToolUse` hook, VS Code Security Guard, or reversible Windows shell adapters).

---

## 3.2 Overall Research Framework

Figure 3.1 illustrates PyCAPTA's pre-installation trust assessment pipeline, implemented across modular Python packages without executing untrusted target code during assessment.

```mermaid
flowchart LR
    A["Developer Task + Candidate Package"] --> B["Provenance Analyzer\n(provenance/analyzer.py)"]
    A --> C["Context Analyzer\n(context/analyzer.py)"]
    B --> D["Risk Scoring Engine\n(decision/scoring.py)"]
    C --> D
    D --> E["Decision Engine + Safeguards\n(decision/engine.py)"]
    E --> F["ALLOW / REVIEW / BLOCK"]
    F --> G["Controlled Installer\n(installer/controlled_installer.py)"]
```

In experimental benchmark mode (`benchmark/e2e_evaluation.py`), live public PyPI HTTP calls are replaced by an isolated in-memory `LocalTestIndexSession` serving official PyPI JSON API-compatible payloads, ensuring zero harm, full determinism, and offline reproducibility.

---

## 3.3 PyPI Provenance and Trust Analysis

Implemented in `PyPIProvenanceAnalyzer` (`provenance/analyzer.py`), the provenance layer retrieves metadata from `{base_url}/{package_name}/json` using `requests` with configurable timeouts (`config.settings.request_timeout_seconds = 10`). It handles HTTP `404` responses, connection errors, timeouts, and malformed JSON safely without installing or executing the package.

Extracted features include:
- `package_exists` (boolean; distinguishes absent names from registered projects).
- `package_name`, `package_summary`, and `package_description`.
- `package_age_days` (computed from the earliest release upload timestamp in UTC).
- `total_releases` and `latest_release_date` (ISO-8601 UTC timestamp).
- `project_urls` and prioritized `repository_url` extraction across known keys (`repository`, `source`, `github`, `gitlab`, `bitbucket`, `code`) and hosting domains (`github.com`, `gitlab.com`, `bitbucket.org`, `codeberg.org`, `sr.ht`).
- `release_files` and deduplicated `sha256_hashes`.
- `attestation_available` (derived from `provenance` fields or optional PEP 740 Integrity API lookup when `check_integrity_api=True`).

**Uncertainty principle:** Missing provenance metadata is represented as `None` or empty collections and receives partial uncertainty risk—never maximum risk or automatic malicious classification.

**Scope note on candidate features (Proposal Table 7):** Trusted-publisher verification, sudden version-activity bursts, import-to-distribution mapping, and adoption indicators are not implemented in the current `RiskScorer` and remain future `v3.x` work.

---

## 3.4 Task-to-Package Context Alignment

Implemented in `ContextAnalyzer` (`context/analyzer.py`), task-to-package alignment compares the developer's original natural-language task description against a combined package text representation constructed by `build_package_text()`:

$$\text{package\_text} = \text{package\_name} \mathbin{\Vert} \text{package\_summary} \mathbin{\Vert} \text{package\_description}$$

Missing summaries or descriptions are omitted safely; empty task descriptions or invalid metadata dictionaries return structured error payloads (`similarity_score=None`) rather than raising unhandled exceptions.

---

## 3.5 Semantic Similarity using Sentence Transformers

`ContextAnalyzer` lazily loads and caches the lightweight Sentence Transformer model **`all-MiniLM-L6-v2`** (configured via `config.settings.embedding_model_name`) to encode both `task_text` and `package_text` into dense vector embeddings. Alignment is computed via scikit-learn's `cosine_similarity`, clamped for floating-point drift to `[-1.0, 1.0]`.

All downstream callers rely on a **single centralized normalization policy** in `RiskScorer.normalize_similarity()` (`decision/scoring.py`):
- Accepts finite numeric cosine similarity values in `[-1.0, 1.0]`.
- Rejects booleans, non-numeric types, `NaN`, infinities, and out-of-range values with `ValueError`.
- Maps negative similarities `[-1.0, 0.0)` to `0.0`, producing maximum context risk (`100.0`).

$$\text{Context Risk} = (1.0 - \max(0.0, s)) \times 100.0$$

*Evaluation note:* In the P3 offline benchmark (`benchmark/p3_evaluation.py`), pre-recorded deterministic `context_similarity` values from the immutable P2 snapshot were used to evaluate decision fusion without live model download latency; `ContextAnalyzer` end-to-end execution was verified separately using an injected deterministic mock model (`tests/test_p2_benchmark_and_adaptive.py`).

---

## 3.6 Risk Scoring and Decision Fusion

Implemented in `RiskScorer` (`decision/scoring.py`) and `DecisionEngine` (`decision/engine.py`), with central defaults loaded from `config.py`.

### Provenance Risk Factors (Sum = `100.0`)

| Factor | Weight (Max) | Risk Assignment | Missing / Uncertainty Score |
| :--- | ---: | :--- | ---: |
| Package age (`package_age_days`) | `30.0` | `>=365d`: `0.0`; `>=90d`: `10.0`; `>=30d`: `20.0`; `<30d`: `30.0` | `15.0` |
| Release count (`total_releases`) | `25.0` | `>=5`: `0.0`; `>=2`: `12.0`; `1`: `25.0` | `12.5` |
| Repository URL (`repository_url`) | `20.0` | Present: `0.0` | `10.0` |
| SHA-256 hash (`sha256_hashes`) | `15.0` | Present: `0.0` | `7.5` |
| Package summary (`package_summary`) | `10.0` | Present: `0.0` | `5.0` |

Optional P1 signals (`latest_release_date` recency and `attestation_available` PEP 740 status) are extracted into `provenance_signals` with **default adjustment `0.0`** (observe-only until validated on a verified real-world corpus).

### Weighted Fusion Formula & Policy Safeguards

$$\text{Overall Risk} = (w_p \cdot \text{Provenance Risk}) + (w_c \cdot \text{Context Risk}), \quad w_p + w_c = 1.0$$

Default runtime configuration (`config.py`): `w_p = 0.60`, `w_c = 0.40`, `ALLOW <= 30.0`, `REVIEW ∈ (30.0, 70.0]`, `BLOCK > 70.0`.

Three explicit policy rules govern final decisions:
1. **Hard-stop rule:** Nonexistent public PyPI packages (`package_exists=False`) **always** return `BLOCK`, regardless of risk score or context similarity.
2. **High-provenance-risk safeguard:** Enabled by default (`high_provenance_risk_floor=70.0`). When `provenance_risk >= 70.0`, `ALLOW` is elevated to `REVIEW` so high semantic similarity (e.g., crafted README mimicry) can never cancel serious provenance risk.
3. **Optional established-package adjustment:** Implemented in `FusionPolicy` (`compare_decisions()` compares unadjusted vs. adjusted decisions). Disabled by default (`enable_established_adjustment=False`, `established_context_discount=0.0`) and never applied when `provenance_risk > 20.0`.

---

## 3.7 Dataset Construction and Ground Truth

The benchmark dataset is preserved as an immutable JSON snapshot at `benchmark/data/p2_dataset_v2.0.0.json` (version `2.0.0`, collection anchor date `2026-12-26`), protected by SHA-256 checksum verification (`benchmark/data/p2_dataset_v2.0.0.sha256`):

- **SHA-256:** `052118de1e8a68fa24331b7dfd14dbe9bc4e65210ced3e6a748d0fe780eaade8`
- **Total records:** **`220`**
- **By evidence source:**
  - `synthetic`: **`110`** (Groups A and B)
  - `simulated`: **`110`** (Groups C and D)
  - `verified`: **`0`** *(explicitly disclosed: no live real-world records are claimed as verified)*
- **By ground-truth label:**
  - `BENIGN`: `60`
  - `SUSPICIOUS`: `135`
  - `UNKNOWN`: `25`

Every record stores `record_id`, `group_id`, `variant_group`, `category`, `package_name`, `task_description`, `provenance_metadata`, `context_similarity`, `expected_decision`, `ground_truth_label`, `evidence_source`, `source`, `collection_date`, `rationale` (`justification` alias), `adaptive_attack_type`, and `test_index_only`.

> **Legacy regression compatibility:** The original 8-record `load_benchmark_dataset()` in `benchmark/dataset.py` remains untouched for v1 unit tests (`tests/test_benchmark.py`).

---

## 3.8 Four Benchmark Scenario Groups (A–D)

| Group | Scenario Description | Count | Evidence Source | Ground-Truth Labels | Adaptive Sub-Types |
| :--- | :--- | ---: | :--- | :--- | :--- |
| **A** | Legitimate established (`35`) & young (`25`) packages | `60` | `synthetic` | `BENIGN` (`60`) | None |
| **B** | Hallucinated / nonexistent PyPI package names | `50` | `synthetic` | `SUSPICIOUS` (`50`) | None |
| **C** | Simulated slopsquatting (local/private test index) | `55` | `simulated` | `SUSPICIOUS` (`55`) | `readme_mimicry` (`15`), `name_metadata_manipulation` (`10`), `aged_package_hijack` (`5`) |
| **D** | Dependency steering & misleading recommendations | `55` | `simulated` | `UNKNOWN` (`25`), `SUSPICIOUS` (`30`) | `misleading_skill_recommendation` (`20`), `readme_mimicry` (`10`) |

**Total adaptive attacker records:** `60` (`readme_mimicry=25`, `misleading_skill_recommendation=20`, `name_metadata_manipulation=10`, `aged_package_hijack=5`).

**Residual test-set false negatives documented without tuning:** Two `aged_package_hijack` records landed in the untouched test split—`C-052` (`aged-http-pool-sim`, `age=2000d`, `releases=14`) and `C-053` (`aged-csv-parser-sim`, `age=2100d`, `releases=15`). Both had `repository_url=null`, `sha256_hashes=[]`, `attestation_available=false`, `provenance_risk=17.5`, and `context_similarity=0.86` (`context_risk=14.0`), yielding `overall_risk=15.75` (`ALLOW`) under `0.50/0.50`. Neither record was used to tune parameters.

---

## 3.9 Baseline Methods

All six independent evaluators in `benchmark/baselines.py` implement a shared `evaluate_record()` / `evaluate_dataset()` contract and run on identical records and labels:

1. **`existence_only` (`ExistenceOnlyBaseline`):** `BLOCK` if `package_exists=False`, else `ALLOW`.
2. **`name_similarity_only` (`NameSimilarityOnlyBaseline`):** `difflib.SequenceMatcher` ratio on PEP 503 canonicalized names against a static, label-independent reference corpus (`DEFAULT_REFERENCE_PACKAGE_NAMES`, preventing data leakage); non-exact matches `>= 0.90` → `BLOCK`, `>= 0.80` → `REVIEW`, else `ALLOW`.
3. **`provenance_only` (`ProvenanceOnlyBaseline`):** `RiskScorer.calculate_provenance_risk()` with central thresholds, ignoring context similarity.
4. **`context_only` (`ContextOnlyBaseline`):** `RiskScorer.calculate_context_risk()` alone, ignoring provenance and existence (missing similarity maps to `100.0`).
5. **`tfidf_keyword_context` (`TfidfKeywordContextBaseline`):** Stateless pairwise `TfidfVectorizer(stop_words='english', lowercase=True)` + cosine similarity per `(task, package_text)` pair (zero cross-record leakage).
6. **`pycapta_combined` (`PyCAPTACombinedBaseline`):** Full `RiskScorer` + `DecisionEngine` wrapper with configurable `FusionPolicy`.

---

## 3.10 Training, Validation and Test Split

Splits are generated deterministically by `split_dataset_grouped()` (`benchmark/splits.py`) and saved in `benchmark/data/p2_splits_v2.0.0_seed42.json`:

- **Seed:** `42`
- **Target ratios:** `60%` train / `20%` validation / `20%` test
- **Actual counts (total `220`):**
  - **`train`:** **`132`** (`A`: 36, `B`: 30, `C`: 33, `D`: 33)
  - **`val`:** **`45`** (`A`: 12, `B`: 10, `C`: 12, `D`: 11)
  - **`test`:** **`43`** (`A`: 12, `B`: 10, `C`: 10, `D`: 11 — `22 synthetic`, `21 simulated`, `0 verified`)

**Leakage prevention:** Records are grouped via union-find connected components over **both** `variant_group` and PEP 503 canonicalized `package_name` before stratified assignment. `verify_no_split_leakage()` confirms zero overlap of `record_id`, `package_name`, or `variant_group` across `train`, `val`, and `test`.

---

## 3.11 Parameter Selection and Thresholds

Performed exclusively on `train` (`132`) and `val` (`45`) via `tune_on_train_val()` (`benchmark/p3_evaluation.py`); the `test` split (`43`) was never accessed during tuning (`test_split_touched=False`).

- **Grid search space (160 candidates):**
  - `provenance_weight ∈ {0.4, 0.5, 0.6, 0.7, 0.8}` (`context_weight = 1.0 - provenance_weight`)
  - `allow_max ∈ {20.0, 25.0, 30.0, 35.0}`
  - `review_max ∈ {60.0, 65.0, 70.0, 75.0}`
  - `enable_established_adjustment ∈ {False, True}` (`established_context_discount=0.25` when `True`)
- **Selection objective:** `utility = binary_f1 - 0.5 * binary_fpr` on `val`, breaking ties by `val_macro_f1`, then distance to the default configuration.
- **Runtime defaults vs. P3 selected configuration (kept separate):**
  - **Runtime default (`config.py`, unchanged):** `w_p=0.60`, `w_c=0.40`, `allow_max=30.0`, `review_max=70.0`, `enable_established_adjustment=False`, `enable_high_provenance_safeguard=True`. Validation: `binary_f1=0.9123`, `fpr=0.2500`, `val_acc=0.9556`, `val_macro_f1=0.9389`.
  - **P3 selected (frozen for evaluation only):** `w_p=0.50`, `w_c=0.50`, `allow_max=30.0`, `review_max=70.0`, `enable_established_adjustment=False`, `enable_high_provenance_safeguard=True`. Validation: `binary_f1=0.9630`, `fpr=0.0000`, `val_macro_f1=0.8482`.

This divergence reflects the documented `young_legitimate` label tension on 5 validation records (`A-036`, `A-042`, `A-045`, `A-054`, `A-058`) carrying both `ground_truth_label=BENIGN` and `expected_decision=REVIEW`.

---

## 3.12 Evaluation Metrics and Statistical Tests

Implemented in `benchmark/metrics.py` and `benchmark/evaluation.py`:

- **Three-class metrics (`ALLOW`, `REVIEW`, `BLOCK`):** Overall accuracy, per-class precision/recall/F1, macro-F1, and 3×3 confusion matrix.
- **Binary security metrics (`ALLOW=NOT_FLAGGED`, `REVIEW/BLOCK=FLAGGED`):** Precision, recall, F1, false-positive rate (FPR), false-negative rate (FNR), ROC-AUC, and PR-AUC (Average Precision; safely returning `None` when fewer than 2 classes exist).
- **`UNKNOWN` exclusion rule:** Records with `ground_truth_label="UNKNOWN"` are explicitly **excluded** from binary TP/FP/TN/FN counts and reported separately as `unknown_excluded`. On the test split, exactly **5** records are `UNKNOWN`: `D-006` (`openpyxl`), `D-015` (`schedule`), `D-016` (`humanize`), `D-017` (`tqdm`), and `D-022` (`click`), leaving **`38`** binary evaluation items (`TP=24, FP=0, TN=12, FN=2`).
- **Confidence intervals:** 95% **Wilson score confidence intervals** (`wilson_ci_95`) using exact subgroup denominators (`accuracy`: `n=38`, `precision`: `n=24`, `recall`/`fnr`: `n=26`, `fpr`: `n=12`).
- **Paired significance testing:** Exact two-sided binomial **McNemar's test** (`mcnemar_test`, plus continuity-corrected chi-square when discordant `n >= 25`) comparing `pycapta_combined` against each of the 5 other baselines (`m=5`), adjusted using **Holm-Bonferroni correction** (`α=0.05`). Result: significant vs. `name_similarity_only` (`p_holm=0.000010`), `tfidf_keyword_context` (`p_holm=0.000124`), and `existence_only` (`p_holm=0.000366`); **not significant** vs. `context_only` (`p_holm=0.062500`) or `provenance_only` (`p_holm=0.062500`).
- **Operational metrics:** Per-scenario and per-adaptive-attack detection rates, legitimate `ALLOW`/`REVIEW`/`BLOCK` rates, decision latency (`mean_ms`, `median_ms`, `p95_ms`, `total_ms` on offline local index), and API/model failure rate.

---

## 3.13 Experimental Procedure and Reproducibility

1. Verify immutable P2 snapshot SHA-256 via `verify_snapshot_checksum()` (`benchmark/snapshot.py`).
2. Reconstruct exact `train` (`132`), `val` (`45`), and `test` (`43`) splits from `benchmark/data/p2_splits_v2.0.0_seed42.json`.
3. Execute `tune_on_train_val()` strictly on `train` and `val`; freeze the selected configuration.
4. Run all six P1 baselines on identical records and compute paired McNemar tests.
5. Run the 6-variant ablation study (`full_pycapta_selected`, `full_pycapta_default`, `without_established_adjustment`, `without_high_provenance_safeguard`, `provenance_only`, `context_only`).
6. Run the untouched `test` split once via `_run_timed_e2e_test()` using `LocalTestIndexSession`.
7. Re-verify the P2 snapshot SHA-256 checksum matches before saving results separately under `benchmark/results/{tuning,baselines,ablation,final_test}/`.

Reproduce the full P3 pipeline:

```powershell
.\venv\Scripts\python.exe -m benchmark.p3_evaluation
```

Automated verification status: `125` Python pytest tests passing (`10.47s`), `34` VS Code Mocha tests passing (`714ms`).

---

## 3.14 Ethical and Security Considerations

- **No harmful publications:** Zero malicious or attacker-controlled packages were uploaded to public PyPI. All simulated slopsquatting and steering scenarios use harmless metadata descriptors inside isolated in-memory/local test indexes.
- **No untrusted code execution:** Assessment never installs or imports candidate packages. Controlled installation enforces wheel-only selection (rejecting `sdist`), HTTPS-only downloads, `hmac.compare_digest` SHA-256 verification, unconditional `Requires-Dist` checks, `--no-index --no-deps`, `shell=False`, isolated `.pycapta-venv`, and explicit package/version-bound human approval for `REVIEW`.
- **Non-bypassable policy boundaries:** `BLOCK` cannot be overridden by agents, callers, or UI actions; MCP callers cannot self-approve `REVIEW` or submit expired/forged/mismatched `assessment_id` values.
- **Honest enforcement claims:** PyCAPTA explicitly documents that MCP, `AGENTS.md`, VS Code UI, and reversible PowerShell/CMD adapters do **not** provide universal operating-system-level terminal or subprocess interception.
- **Reproducibility & auditability:** Sanitized JSONL installation audit logs (`logs/installation_audit.log`) and immutable SHA-256 dataset manifests preserve experimental integrity without storing secrets.
