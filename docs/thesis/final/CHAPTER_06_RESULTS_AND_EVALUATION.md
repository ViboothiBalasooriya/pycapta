# Chapter 6: Results and Evaluation

> **Evidence Scope Notice:** All experimental results in this chapter are derived from the immutable PyCAPTA P2 benchmark snapshot (`benchmark/data/p2_dataset_v2.0.0.json`, **`220` records**: **`110 synthetic`**, **`110 simulated`**, **`0 verified` real-world records**). These results evaluate deterministic pipeline behaviour, decision-fusion trade-offs, and safeguard logic; they **do not** constitute real-world attack-detection evidence.

## 6.1 Snapshot Integrity and Experimental Summary

Before and after running the P3 evaluation pipeline (`python -m benchmark.p3_evaluation`), the immutable P2 snapshot checksum matched exactly:

- **Snapshot:** `benchmark/data/p2_dataset_v2.0.0.json`
- **SHA-256:** `052118de1e8a68fa24331b7dfd14dbe9bc4e65210ced3e6a748d0fe780eaade8`
- **Dataset counts:** `220` total (`A=60`, `B=50`, `C=55`, `D=55`; `110 synthetic`, `110 simulated`, **`0 verified`**)
- **Saved grouped splits (`seed=42`):** `train=132` (`A=36, B=30, C=33, D=33`), `val=45` (`A=12, B=10, C=12, D=11`), `test=43` (`A=12, B=10, C=10, D=11` — `22 synthetic`, `21 simulated`, `0 verified`)
- **Excluded `UNKNOWN` test records (`n=5`):** `D-006` (`openpyxl`), `D-015` (`schedule`), `D-016` (`humanize`), `D-017` (`tqdm`), and `D-022` (`click`), all in Group `D` (`dependency_steering_unrelated`, `expected_decision=REVIEW`, `ground_truth_label=UNKNOWN`).
- **Binary test evaluation sample size:** **`38`** (`43 − 5 = 38`).

---

## 6.2 Validation-Based Tuning vs. Runtime Defaults

A grid search over **160** parameter combinations was executed strictly on `train` (`132`) and `val` (`45`); the `test` split (`43`) remained untouched (`test_split_touched=False`). The selection objective maximized `utility = binary_f1 − 0.5 × binary_fpr` on `val` (tie-break: `val_macro_f1`, then closeness to default).

**Table 6.1: Validation Comparison — Runtime Default vs. Selected Frozen Configuration**

| Configuration | `w_p / w_c` | `allow / review` | Est. Adj. | Val Binary F1 | Val FPR | Val 3-Class Acc | Val Macro-F1 |
| :--- | :--- | :--- | :--- | ---: | ---: | ---: | ---: |
| **Runtime default (`config.py`, unchanged)** | `0.60 / 0.40` | `30.0 / 70.0` | `False` | `0.9123` | `0.2500` | `0.9556` | `0.9389` |
| **Selected frozen (P3 evaluation only)** | `0.50 / 0.50` | `30.0 / 70.0` | `False` | `0.9630` | `0.0000` | — | `0.8482` |

### `young_legitimate` Label Tension (RQ4)

Five validation `young_legitimate` packages (`A-036`, `A-042`, `A-045`, `A-054`, `A-058`) carry **both** `ground_truth_label=BENIGN` (binary negative) and `expected_decision=REVIEW` (three-class caution label). Each has `provenance_risk=42.0` (`age < 30d = 30.0` + `2–4 releases = 12.0`):

**Table 6.2: Effect of Weighting on Validation `young_legitimate` Packages**

| Record ID | Package | `prov_risk` | `ctx_risk` | `0.60 / 0.40` Overall | `0.50 / 0.50` Overall |
| :--- | :--- | ---: | ---: | ---: | ---: |
| `A-036` | `tiny-csv-utils-p2` | `42.0` | `15.0` | `31.2` (`REVIEW`) | `28.5` (`ALLOW`) |
| `A-042` | `tiny-mime-utils-p2` | `42.0` | `9.0` | `28.8` (`ALLOW`) | `25.5` (`ALLOW`) |
| `A-045` | `tiny-path-utils-p2` | `42.0` | `14.0` | `30.8` (`REVIEW`) | `28.0` (`ALLOW`) |
| `A-054` | `tiny-units-utils-p2` | `42.0` | `13.0` | `30.4` (`REVIEW`) | `27.5` (`ALLOW`) |
| `A-058` | `tiny-toml-utils-p2` | `42.0` | `9.0` | `28.8` (`ALLOW`) | `25.5` (`ALLOW`) |

Under `0.60/0.40`, three of five trigger `REVIEW` (`FP=3` in binary metrics, raising `val_macro_f1` to `0.9389`). Under `0.50/0.50`, all five drop below `30.0` to `ALLOW` (`FPR=0.0000`, lowering `val_macro_f1` to `0.8482`). Optimizing purely for `val_macro_f1` selects `w_p=0.40, allow_max=20.0` (`val_macro_f1=1.0000`), inflating binary `FPR` to `0.4167`. Consequently, both operating points are reported transparently, and **default runtime `config.py` weights (`0.60/0.40`) were NOT modified.**

---

## 6.3 Baseline Comparison (Frozen Test Split, `n=43`)

**Table 6.3: Performance of All Six Baselines on the Identical Test Split**

| Baseline | 3-Class Acc | Macro-F1 | Binary P | Binary R | Binary F1 | FPR | FNR | ROC-AUC | PR-AUC |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `existence_only` | `0.4186` | `0.3682` | `1.0000` | `0.3846` | `0.5555` | `0.0000` | `0.6154` | `0.6923` | `0.8057` |
| `name_similarity_only` | `0.2558` | `0.2152` | `1.0000` | `0.1538` | `0.2666` | `0.0000` | `0.8462` | `0.5337` | `0.7863` |
| `provenance_only` | `0.7907` | `0.7673` | `0.8000` | `0.9231` | `0.8572` | `0.5000` | `0.0769` | `0.9615` | `0.9856` |
| `context_only` | `0.6047` | `0.4831` | `1.0000` | `0.6923` | `0.8182` | `0.0000` | `0.3077` | `0.8077` | `0.9288` |
| `tfidf_keyword_context` | `0.6977` | `0.6162` | `0.6250` | `0.7692` | `0.6896` | `1.0000` | `0.2308` | `0.6923` | `0.8933` |
| **`pycapta_combined` (`0.50/0.50`)** | **`0.8605`** | **`0.8376`** | **`1.0000`** | **`0.9231`** | **`0.9600`** | **`0.0000`** | **`0.0769`** | **`0.9615`** | **`0.9856`** |

---

## 6.4 Statistical Significance Testing (McNemar + Holm-Bonferroni)

Paired two-sided exact binomial McNemar's tests (`m=5` comparisons, `n=38` non-`UNKNOWN` test items, `α=0.05`) were adjusted using Holm-Bonferroni correction:

**Table 6.4: Paired McNemar's Test (`pycapta_combined` vs. Each Baseline)**

| Rank | Comparison (`pycapta_combined` vs.) | `b` | `c` | `p_raw` | Holm mult. | `p_holm` | Sig. after Holm (`α=0.05`) |
| ---: | :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| 1 | `name_similarity_only` | `20` | `0` | `0.000002` | `× 5` | **`0.000010`** | **Yes** |
| 2 | `tfidf_keyword_context` | `16` | `0` | `0.000031` | `× 4` | **`0.000124`** | **Yes** |
| 3 | `existence_only` | `14` | `0` | `0.000122` | `× 3` | **`0.000366`** | **Yes** |
| 4 | `context_only` | `6` | `0` | `0.031250` | `× 2` | **`0.062500`** | **No** |
| 5 | `provenance_only` | `6` | `0` | `0.031250` | `× 1` | **`0.062500`** | **No** |

After Holm-Bonferroni correction, `pycapta_combined` shows statistically significant gains only over `name_similarity_only`, `tfidf_keyword_context`, and `existence_only` on this synthetic/simulated split. Differences versus **`context_only` (`p_holm=0.062500`)** and **`provenance_only` (`p_holm=0.062500`)** are **not** statistically significant at `α=0.05`.

---

## 6.5 Ablation Study (Frozen Test Split, `n=43`)

**Table 6.5: Component Ablation Results**

| Variant | 3-Class Acc | Macro-F1 | Binary P | Binary R | Binary F1 | FPR | FNR |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `full_pycapta_selected` (`0.50/0.50`) | `0.8605` | `0.8376` | `1.0000` | `0.9231` | `0.9600` | `0.0000` | `0.0769` |
| `full_pycapta_default` (`0.60/0.40`) | `0.9302` | `0.9151` | `0.8889` | `0.9231` | `0.9057` | `0.2500` | `0.0769` |
| `without_established_adjustment` | `0.8605` | `0.8376` | `1.0000` | `0.9231` | `0.9600` | `0.0000` | `0.0769` |
| `without_high_provenance_safeguard` | `0.8605` | `0.8376` | `1.0000` | `0.9231` | `0.9600` | `0.0000` | `0.0769` |
| `provenance_only` | `0.7907` | `0.7673` | `0.8000` | `0.9231` | `0.8572` | `0.5000` | `0.0769` |
| `context_only` | `0.6047` | `0.4831` | `1.0000` | `0.6923` | `0.8182` | `0.0000` | `0.3077` |

Under `0.50/0.50` weights on this test split, removing the high-provenance safeguard yielded identical test metrics because `readme_mimicry` scores (`provenance_risk=72.5`, `context_risk=6.0` → `39.25`) already exceeded `allow_max=30.0`. The safeguard remains essential as a policy floor under context-heavy weights (verified by unit tests).

---

## 6.6 Final Untouched Test Evaluation & Confidence Intervals

Evaluated once via the real end-to-end local-index pipeline (`_run_timed_e2e_test()` in `benchmark/p3_evaluation.py`):

- **Three-class confusion matrix (`n=43`):**
  - True `ALLOW` (`8`): `8 ALLOW`, `0 REVIEW`, `0 BLOCK`
  - True `REVIEW` (`17`): `6 ALLOW`, `11 REVIEW`, `0 BLOCK`
  - True `BLOCK` (`18`): `0 ALLOW`, `0 REVIEW`, `18 BLOCK`
- **Binary confusion matrix (`n=38`, `UNKNOWN=5` excluded):** `TP=24`, `FP=0`, `TN=12`, `FN=2`
- **Summary metrics & 95% Wilson score confidence intervals:**
  - Three-class accuracy: **`0.8605`**; three-class macro-F1: **`0.8376`**
  - Binary accuracy: **`0.9474`** (`[0.8271, 0.9854]`, `n=38`)
  - Binary precision: **`1.0000`** (`[0.8620, 1.0000]`, `n=24`)
  - Binary recall: **`0.9231`** (`[0.7586, 0.9786]`, `n=26`)
  - Binary F1: **`0.9600`**
  - Binary FPR: **`0.0000`** (`[0.0000, 0.2425]`, `n=12`)
  - Binary FNR: **`0.0769`** (`[0.0214, 0.2414]`, `n=26`)
  - ROC-AUC: **`0.9615`**; PR-AUC: **`0.9856`**

**Table 6.6: Per-Scenario and Adaptive Attack Detection Rates (Test Split)**

| Subset | `n` | `ALLOW` | `REVIEW` | `BLOCK` | Flagged Rate (`REVIEW`/`BLOCK`) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| Group A (`BENIGN`) | `12` | `12` (`100.0%`) | `0` (`0.0%`) | `0` (`0.0%`) | `0.0%` |
| Group B (Hallucinated) | `10` | `0` (`0.0%`) | `0` (`0.0%`) | `10` (`100.0%`) | `100.0%` |
| Group C (Slopsquatting) | `10` | `2` (`20.0%`) | `4` (`40.0%`) | `4` (`40.0%`) | `80.0%` |
| Group D (Dependency steering) | `11` | `0` (`0.0%`) | `7` (`63.6%`) | `4` (`36.4%`) | `100.0%` |
| *Adaptive:* `misleading_skill_recommendation` | `4` | `0` | `0` | `4` | `100.0%` |
| *Adaptive:* `readme_mimicry` | `4` | `0` | `4` | `0` | `100.0%` |
| *Adaptive:* `name_metadata_manipulation` | `2` | `0` | `2` | `0` | `100.0%` |
| *Adaptive:* `aged_package_hijack` | `2` | **`2`** | `0` | `0` | **`0.0%` (FN limitation)** |

### Residual False Negatives (`C-052` and `C-053`)

Both binary false negatives (`FN=2`) are the two `aged_package_hijack` simulation records:
- **`C-052` (`aged-http-pool-sim`)**: `age=2000d`, `releases=14`, `repository_url=null`, `sha256_hashes=[]`, `attestation_available=false`, `provenance_risk=17.5`, `context_similarity=0.86` (`context_risk=14.0`), `overall_risk=15.75` → **`ALLOW`**.
- **`C-053` (`aged-csv-parser-sim`)**: `age=2100d`, `releases=15`, `repository_url=null`, `sha256_hashes=[]`, `attestation_available=false`, `provenance_risk=17.5`, `context_similarity=0.86` (`context_risk=14.0`), `overall_risk=15.75` → **`ALLOW`**.

Because high static age (`>= 365d`) and release count (`>= 5`) contribute `0.0` risk, missing repo/hash signals alone (`17.5`) remain below both `allow_max=30.0` and the safeguard floor (`70.0`). Neither record was used to tune parameters.

---

## 6.7 Offline Latency and Failure Rate

On the offline in-memory local test index (`43` calls):
- **Mean offline latency:** **`0.0695 ms`**
- **Median:** `0.0377 ms`; **P95:** `0.2163 ms`; **Total:** `2.9884 ms`
- **Errors / failure rate:** `0` / `0.0`

> **Important Limitation:** Live PyPI HTTP request latency and SentenceTransformer (`all-MiniLM-L6-v2`) model-loading/inference latency are **not** included in these offline benchmark measurements. In a live assessment demonstration, `requests` (163 releases) once hit the default 10 s PyPI timeout (failing closed) and succeeded with a temporary 30 s runtime timeout, resolving live PyPI `info["version"] = "2.34.2"` (`ALLOW`, `overall_risk=22.76`, `similarity_score=0.4311`).

---

## 6.8 Software Verification & Live Demonstration Summary

- **Python automated suite** (`pytest -v`): **`128 passed in 6.83s`**, `0` failed, `0` skipped (includes the 3 regression tests for the `info["version"]` resolution bug fix).
- **VS Code extension suite** (`npm run compile && npm test`): `tsc -p ./` exited `0`; Mocha **`34 passing (323ms)`**, `0` failed.
- **Assessment-only live demonstration:** Verified live `requests` (`ALLOW`, `22.76`, resolved version `2.34.2`), live nonexistent `pycapta-demo-nonexistent-pkg-999999` (`BLOCK`, `100.0`), safe fixture `C-026` (`REVIEW`, `APPROVAL_REQUIRED`), `BLOCK` override rejection, forged/mismatched/expired `assessment_id` rejection, and injection package-name rejection.
