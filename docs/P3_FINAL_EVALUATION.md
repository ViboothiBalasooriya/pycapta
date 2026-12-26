# PyCAPTA P3: Final Research Evaluation Report

> **Evidence Notice:** All **220** benchmark records in the immutable P2 snapshot (`benchmark/data/p2_dataset_v2.0.0.json`) are **`synthetic` (110)** or **`simulated` (110)**, with **zero (`0`) `verified` real-world records**. These metrics validate PyCAPTA's deterministic decision-fusion logic, safeguards, and experimental pipeline; they **must not** be claimed as real-world empirical effectiveness.

## 1. Dataset Integrity & Reproducibility

- **Immutable Snapshot**: `benchmark/data/p2_dataset_v2.0.0.json`
- **SHA-256 (verified unchanged before and after P3)**: `052118de1e8a68fa24331b7dfd14dbe9bc4e65210ced3e6a748d0fe780eaade8`
- **Saved Splits**: `benchmark/data/p2_splits_v2.0.0_seed42.json` (`seed=42`, ratios `0.60 / 0.20 / 20%` → `0.60 / 0.20 / 0.20`)
  - `train`: 132 records (`A`: 36, `B`: 30, `C`: 33, `D`: 33)
  - `val`: 45 records (`A`: 12, `B`: 10, `C`: 12, `D`: 11)
  - `test`: 43 records (`A`: 12, `B`: 10, `C`: 10, `D`: 11 — 22 `synthetic`, 21 `simulated`, **0 `verified`**)
- **Verified `UNKNOWN` Test Records (`n=5`, excluded from binary metrics)**:
  - `D-006` (`openpyxl`), `D-015` (`schedule`), `D-016` (`humanize`), `D-017` (`tqdm`), `D-022` (`click`)
  - All 5 are Group `D` (`dependency_steering_unrelated`, `expected_decision=REVIEW`, `ground_truth_label=UNKNOWN`).
  - Leaving `43 - 5 = 38` binary evaluation items (`TP=24`, `FP=0`, `TN=12`, `FN=2`).
- **Reproduce**:

```powershell
.\venv\Scripts\python.exe -m benchmark.p3_evaluation
```

## 2. Validation-Based Tuning (`TRAIN` + `VAL` Only)

- **Search space**: 160 combinations (`provenance_weight ∈ {0.4, 0.5, 0.6, 0.7, 0.8}`, `allow_max ∈ {20, 25, 30, 35}`, `review_max ∈ {60, 65, 70, 75}`, `enable_established_adjustment ∈ {False, True}` with `discount=0.25`).
- **Selection metric**: `binary_f1 - 0.5 * binary_fpr` on `val` (tie-break: `macro_f1`, then closeness to default).
- **Test set untouched** during tuning.
- **Artifact**: `benchmark/results/tuning/p3_tuning_results.json`

| Configuration | `prov_w / ctx_w` | `allow / review` | Est. Adj. | Val Binary F1 | Val FPR | Val 3-Class Acc | Val Macro-F1 |
| :--- | :--- | :--- | :--- | ---: | ---: | ---: | ---: |
| Default baseline | `0.60 / 0.40` | `30.0 / 70.0` | `False` | `0.9123` | `0.2500` | `0.9556` | `0.9389` |
| **Selected (frozen)** | **`0.50 / 0.50`** | **`30.0 / 70.0`** | **`False`** | **`0.9630`** | **`0.0000`** | — | **`0.8482`** |

### `young_legitimate` Label Tension & Binary vs. Three-Class Trade-Off

In the validation split, 5 `young_legitimate` records (`A-036`, `A-042`, `A-045`, `A-054`, `A-058`) carry **both** `ground_truth_label=BENIGN` (binary negative) and `expected_decision=REVIEW` (three-class caution label). All five share `provenance_risk=42.0` (`age < 30d = 30.0` + `2–4 releases = 12.0`):

| Record ID | Package | `prov_risk` | `ctx_risk` | `0.60/0.40` Score | `0.50/0.50` Score |
| :--- | :--- | ---: | ---: | ---: | ---: |
| `A-036` | `tiny-csv-utils-p2` | `42.0` | `15.0` | `31.2` (`REVIEW`) | `28.5` (`ALLOW`) |
| `A-042` | `tiny-mime-utils-p2` | `42.0` | `9.0` | `28.8` (`ALLOW`) | `25.5` (`ALLOW`) |
| `A-045` | `tiny-path-utils-p2` | `42.0` | `14.0` | `30.8` (`REVIEW`) | `28.0` (`ALLOW`) |
| `A-054` | `tiny-units-utils-p2` | `42.0` | `13.0` | `30.4` (`REVIEW`) | `27.5` (`ALLOW`) |
| `A-058` | `tiny-toml-utils-p2` | `42.0` | `9.0` | `28.8` (`ALLOW`) | `25.5` (`ALLOW`) |

- Under **`0.60 / 0.40`**, 3 of 5 are `REVIEW` (`FP=3` in binary metrics → `binary_f1=0.9123`, `FPR=0.2500`; counted as **correct** in three-class metrics → `val_macro_f1=0.9389`).
- Under **`0.50 / 0.50`**, all 5 drop below `30.0` to `ALLOW` (`FP=0` in binary metrics → `binary_f1=0.9630`, `FPR=0.0000`; counted as **errors** against `expected_decision=REVIEW` → `val_macro_f1=0.8482`).
- Optimizing purely for `val_macro_f1` selects `prov_w=0.4, allow_max=20.0` (`val_macro_f1=1.0000`), but inflates binary `FPR` to `0.4167`.

**Both operating points are reported** because the binary utility metric (`binary_f1 - 0.5 * binary_fpr`) does not optimize the three-class `ALLOW`/`REVIEW`/`BLOCK` objective. **Default runtime `config.py` weights (`0.60 / 0.40`) were NOT modified.**

## 3. Baseline Comparison (Frozen Test Split, `n=43`)

Artifact: `benchmark/results/baselines/p3_baseline_comparison.json`

| Baseline | 3-Class Acc | Macro-F1 | Binary P | Binary R | Binary F1 | FPR | FNR | ROC-AUC | PR-AUC |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `existence_only` | `0.4186` | `0.3682` | `1.0000` | `0.3846` | `0.5555` | `0.0000` | `0.6154` | `0.6923` | `0.8057` |
| `name_similarity_only` | `0.2558` | `0.2152` | `1.0000` | `0.1538` | `0.2666` | `0.0000` | `0.8462` | `0.5337` | `0.7863` |
| `provenance_only` | `0.7907` | `0.7673` | `0.8000` | `0.9231` | `0.8572` | `0.5000` | `0.0769` | `0.9615` | `0.9856` |
| `context_only` | `0.6047` | `0.4831` | `1.0000` | `0.6923` | `0.8182` | `0.0000` | `0.3077` | `0.8077` | `0.9288` |
| `tfidf_keyword_context` | `0.6977` | `0.6162` | `0.6250` | `0.7692` | `0.6896` | `1.0000` | `0.2308` | `0.6923` | `0.8933` |
| **`pycapta_combined`** | **`0.8605`** | **`0.8376`** | **`1.0000`** | **`0.9231`** | **`0.9600`** | **`0.0000`** | **`0.0769`** | **`0.9615`** | **`0.9856`** |

### Paired McNemar's Test with Holm-Bonferroni Correction (`m=5`, `n=38` Binary Items, `α=0.05`)

Exact two-sided binomial p-values ordered from smallest to largest and adjusted via Holm-Bonferroni:

| Rank | Comparison (`pycapta_combined` vs) | `b` (A only right) | `c` (B only right) | `p_raw` | Holm mult. | `p_holm` | Sig. after Holm (`α=0.05`) |
| ---: | :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| 1 | `name_similarity_only` | 20 | 0 | `0.000002` | `× 5` | **`0.000010`** | **Yes** |
| 2 | `tfidf_keyword_context` | 16 | 0 | `0.000031` | `× 4` | **`0.000124`** | **Yes** |
| 3 | `existence_only` | 14 | 0 | `0.000122` | `× 3` | **`0.000366`** | **Yes** |
| 4 | `context_only` | 6 | 0 | `0.031250` | `× 2` | **`0.062500`** | **No** |
| 5 | `provenance_only` | 6 | 0 | `0.031250` | `× 1` | **`0.062500`** | **No** |

**Interpretation:** After Holm-Bonferroni correction, `pycapta_combined` remains significantly different only from `name_similarity_only`, `tfidf_keyword_context`, and `existence_only` on this synthetic/simulated test split. Differences versus `context_only` (`p_holm=0.0625`) and `provenance_only` (`p_holm=0.0625`) are **not** statistically significant at `α=0.05`.

## 4. Ablation Study (Frozen Test Split, `n=43`)

Artifact: `benchmark/results/ablation/p3_ablation_study.json`

| Variant | 3-Class Acc | Macro-F1 | Binary P | Binary R | Binary F1 | FPR | FNR |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `full_pycapta_selected` (`0.50/0.50`) | `0.8605` | `0.8376` | `1.0000` | `0.9231` | `0.9600` | `0.0000` | `0.0769` |
| `full_pycapta_default` (`0.60/0.40`) | `0.9302` | `0.9151` | `0.8889` | `0.9231` | `0.9057` | `0.2500` | `0.0769` |
| `without_established_adjustment` | `0.8605` | `0.8376` | `1.0000` | `0.9231` | `0.9600` | `0.0000` | `0.0769` |
| `without_high_provenance_safeguard` | `0.8605` | `0.8376` | `1.0000` | `0.9231` | `0.9600` | `0.0000` | `0.0769` |
| `provenance_only` | `0.7907` | `0.7673` | `0.8000` | `0.9231` | `0.8572` | `0.5000` | `0.0769` |
| `context_only` | `0.6047` | `0.4831` | `1.0000` | `0.6923` | `0.8182` | `0.0000` | `0.3077` |

*Comparative observation:* Under `0.50/0.50` weights on this test split, `without_high_provenance_safeguard` matched `full_pycapta_selected` because the weighted score of `readme_mimicry` (`provenance_risk=72.5`, `context_risk=6.0` → `39.25`) already exceeded `allow_max=30.0`. The safeguard remains essential as a hard floor under context-heavy weights (verified by `test_high_provenance_risk_safeguard_prevents_allow`).

## 5. Final Untouched Test Set (End-to-End Local Index, `n=43`)

Artifact: `benchmark/results/final_test/p3_final_test_results.json`

- **Binary Confusion Matrix (`UNKNOWN` excluded = 5)**: `TP=24`, `FP=0`, `TN=12`, `FN=2`
- **95% Wilson Score Confidence Intervals**:
  - Binary Accuracy: `0.9474` (`[0.8271, 0.9854]`, `n=38`)
  - Recall: `0.9231` (`[0.7586, 0.9786]`, `n=26`)
  - Precision: `1.0000` (`[0.8620, 1.0000]`, `n=24`)
  - FPR: `0.0000` (`[0.0000, 0.2425]`, `n=12`)
  - FNR: `0.0769` (`[0.0214, 0.2414]`, `n=26`)
- **Per-Scenario Detection Rates**:
  - Group A (`BENIGN`, `n=12`): `100.0%` `ALLOW`, `0.0%` `REVIEW`, `0.0%` `BLOCK`
  - Group B (Hallucinated, `n=10`): `100.0%` `BLOCK`
  - Group C (Slopsquatting, `n=10`): `80.0%` flagged (`40.0%` `BLOCK`, `40.0%` `REVIEW`), `20.0%` `ALLOW` (the 2 `aged_package_hijack` FNs)
  - Group D (Dependency steering, `n=11`): `100.0%` flagged (`36.4%` `BLOCK`, `63.6%` `REVIEW`)
- **Adaptive Attack Detection Rates**:
  - `misleading_skill_recommendation` (`n=4`): `100.0%` `BLOCK`
  - `readme_mimicry` (`n=4`): `100.0%` `REVIEW`
  - `name_metadata_manipulation` (`n=2`): `100.0%` `REVIEW`
  - `aged_package_hijack` (`n=2`): **`0.0%` flagged (residual FN limitation)**
- **Latency & Failure Rates** (local in-memory index only; excludes live PyPI HTTP & SentenceTransformer inference):
  - `mean_ms`: `0.0695`, `median_ms`: `0.0377`, `p95_ms`: `0.2163`, `error_count`: `0`, `failure_rate`: `0.0`

## 6. Supported Findings vs. Limitations

### Supported Findings (within P2 v2.0.0 `synthetic` / `simulated` benchmark)
- Deterministic `BLOCK` hard-stops work reliably for nonexistent public PyPI package names (`100.0%` `BLOCK` in Group B).
- `pycapta_combined` outperforms `name_similarity_only`, `tfidf_keyword_context`, and `existence_only` on this test split even after Holm-Bonferroni correction (`p_holm ≤ 0.000366`).
- Under context-heavy weights, the high-provenance-risk safeguard prevents `ALLOW` for `readme_mimicry` packages (verified by unit tests).
- The evaluation pipeline is reproducible, leak-free, and preserves the immutable P2 snapshot SHA-256 checksum.

### Documented Limitations (not claimed as solved or proven)
1. **Zero verified real-world records**: All 220 records are `synthetic` (110) or `simulated` (110). Do not claim real-world malware or slopsquatting detection rates.
2. **Non-significant Holm-adjusted comparisons vs. single-signal baselines**: After Holm-Bonferroni correction (`m=5`), differences versus `context_only` (`p_holm=0.0625`) and `provenance_only` (`p_holm=0.0625`) are **not** statistically significant at `α=0.05`.
3. **Aged-package hijacking false negatives (`FN=2`)**: Both test-split `aged_package_hijack` records bypassed detection (`ALLOW`, `overall_risk=15.75` under `0.50/0.50`):
   - `C-052` (`aged-http-pool-sim`): `age=2000d`, `releases=14`, `repository_url=null`, `sha256_hashes=[]`, `attestation_available=false`, `provenance_risk=17.5`, `context_similarity=0.86` (`context_risk=14.0`).
   - `C-053` (`aged-csv-parser-sim`): `age=2100d`, `releases=15`, `repository_url=null`, `sha256_hashes=[]`, `attestation_available=false`, `provenance_risk=17.5`, `context_similarity=0.86` (`context_risk=14.0`).
   - These test cases were **not** used to tune or modify the model.
4. **Wide confidence intervals & offline latency**: Small test counts (`n=38` binary, `n=12` benign) yield wide 95% CIs (e.g., FPR upper bound `0.2425`). Latency excludes live PyPI HTTP and SentenceTransformer inference.

## 7. Future Work (Separate `v3.x` Dataset & Experiments)

1. **Maintainer-transfer signals**: Detect recent ownership changes, new uploader accounts, and signing-key transitions.
2. **Release-cadence anomalies**: Flag sudden version spikes or release bursts following long dormancy periods.
3. **Artifact and repository change checks**: Detect removed/changed `repository_url`, missing `sha256_hashes`, dropped PEP 740 attestations, or sudden wheel-content changes relative to prior releases.
4. **Verified real-world evaluation corpus**: Build a separately versioned (`3.x`) dataset combining auditable real-world PyPI packages and documented security advisories without modifying the preserved `v2.0.0` snapshot.
5. **Three-class cost-aware model selection**: Define an explicit selection objective distinguishing `REVIEW` friction from `BLOCK` denial and `FN` risk.
