# PyCAPTA Benchmark Methodology (P2)

## Overview

The P2 benchmark expands PyCAPTA's original 8-record v1 regression dataset (`benchmark/dataset.py`) with a reproducible **220-record P2 benchmark dataset** (`benchmark/p2_dataset.py`, version `2.0.0`), group-aware train/validation/test splitting (`benchmark/splits.py`), and a safe end-to-end evaluation harness (`benchmark/e2e_evaluation.py`).

> **Important:** The original 8-record `load_benchmark_dataset()` remains unchanged for backward compatibility with existing regression tests.

## Dataset Groups (220 Total Records)

| Group | Category | Count | Evidence Source | Ground Truth |
| :--- | :--- | ---: | :--- | :--- |
| **A** | Legitimate established (35) and young (25) packages | 60 | `synthetic` | `BENIGN` |
| **B** | Hallucinated / nonexistent PyPI package names | 50 | `synthetic` | `SUSPICIOUS` |
| **C** | Simulated slopsquatting in a local/private test index | 55 | `simulated` | `SUSPICIOUS` |
| **D** | Dependency steering & misleading recommendations | 55 | `simulated` | `UNKNOWN` (25) / `SUSPICIOUS` (30) |

### Evidence Source Labels

- `synthetic`: Deterministically generated records modeling legitimate or nonexistent package profiles.
- `simulated`: Harmless attacker-controlled metadata descriptors intended exclusively for an isolated local/private test index.
- `verified`: Reserved for independently collected, auditable real-world records. **Zero records in v2.0.0 are labeled `verified`.**

### Adaptive Attacker Scenarios

Tagged via `adaptive_attack_type`:

1. `readme_mimicry` (25 cases: 15 in Group C, 10 in Group D) — crafted descriptions mimicking the developer task to inflate semantic similarity while provenance risk remains high.
2. `name_metadata_manipulation` (10 cases in Group C) — similar names paired with unverified repository links, hashes, and polished summaries on brand-new single-release packages.
3. `aged_package_hijack` (5 cases in Group C) — established/aged package hijacking simulation where repository, hashes, and attestations disappear.
4. `misleading_skill_recommendation` (20 cases in Group D) — dependency steering simulating untrusted coding skill instructions.

## Train / Validation / Test Splits & Leakage Prevention

`split_dataset_grouped()` creates deterministic, stratified splits (default `60% / 20% / 20%`, configurable `seed`, default `42`).

To prevent duplicate or near-duplicate leakage across splits, records are clustered using union-find connected components over **both**:

- `variant_group` (e.g., all typosquatting and mimicry variants targeting the same package name)
- PEP 503 canonicalized `package_name` (preventing the same package from appearing in both Group A and Group D across different splits)

`verify_no_split_leakage()` asserts zero overlap of `record_id`, `package_name`, and `variant_group` across `train`, `val`, and `test`.

**Policy:** Never tune weights or decision thresholds using the `test` split.

## Safe Experimental Procedure

`run_e2e_benchmark()` evaluates records through the real PyCAPTA pipeline using an isolated, in-memory `LocalTestIndexSession`:

```text
build_local_pypi_payload() -> LocalTestIndexSession (mocked requests.Session)
  -> PyPIProvenanceAnalyzer.analyze()
  -> ContextAnalyzer.analyze() (optional injectable/mock model)
  -> RiskScorer.calculate_risk()
  -> DecisionEngine.evaluate(..., provenance_data=...)
```

Safety guarantees:

- No malicious packages are published to public PyPI.
- No live PyPI calls are required for deterministic tests.
- No untrusted package code is downloaded or executed.
- Default 60/40 weights and 30/70 thresholds remain unchanged.
- Established-package adjustment remains disabled by default.

## Limitations & Remaining P3 Work

- Contains **0 verified real-world records**; results on `synthetic` and `simulated` data validate pipeline behavior and safeguard logic, not real-world empirical effectiveness.
- Aged-package hijacking cases (`adaptive_aged_hijack`) intentionally surface a known residual limitation of heuristic age/release-count scoring.
- Weight/threshold tuning on the validation split, ROC-AUC/PR-AUC metrics, per-category latency/ablation reporting, and verified real-world evaluation are deferred to **P3**.
