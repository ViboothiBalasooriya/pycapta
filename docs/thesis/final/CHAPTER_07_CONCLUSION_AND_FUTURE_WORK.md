# Chapter 7: Conclusion and Future Work

## 7.1 Research Summary

This thesis presented **PyCAPTA** (*A Context- and Provenance-Aware Pre-Installation Trust Assessment Framework for PyPI Dependencies Selected by Autonomous AI Coding Agents*). Addressing the threat of hallucinated, slopsquatted, and steered dependency selections made by autonomous AI coding agents, PyCAPTA places a lightweight, fail-closed trust assessment gate before package installation. Its **core research contribution** combines objective PyPI provenance/ecosystem risk with semantic task-to-package contextual alignment into transparent `ALLOW`, `REVIEW/WARN`, or `BLOCK` decisions supported by hard policy safeguards. Supporting engineering layers—FastMCP server integration, Antigravity `PreToolUse` hook enforcement, wheel-only SHA-256-verified controlled installation, reversible Windows shell adapters, and an optional VS Code Security Guard extension—demonstrate practical deployment boundaries without claiming universal OS-level interception.

---

## 7.2 Achievement of the Five Original Research Objectives

| Proposal Objective | Summary of Achievement | Evidence Basis |
| :--- | :--- | :--- |
| **Objective 1:** Review and compare prior research on hallucination, slopsquatting, steering, malicious PyPI packages, provenance, and context-aware selection | **Achieved** | Proposal Section 2 and Chapter 2 (`[1]`–`[18]`), synthesizing 5 research gaps across Tables 2.1–2.2. |
| **Objective 2:** Identify PyPI provenance and ecosystem features for pre-installation trust assessment | **Partially achieved** | `PyPIProvenanceAnalyzer` & `RiskScorer` extract and score existence, age, release count, repo URL, SHA-256, and summary (plus observe-only `latest_release_date` and PEP 740 attestations). Trusted-publisher, sudden version activity, import-to-distribution mapping, and adoption indicators remain unimplemented. |
| **Objective 3:** Develop a method measuring task-to-package semantic alignment | **Achieved (offline-evaluated)** | `ContextAnalyzer` (`all-MiniLM-L6-v2` + cosine similarity), centralized `normalize_similarity()`, and TF-IDF baseline. Live model inference demonstrated on `requests` (`sim=0.4311`); P3 benchmark used recorded similarity scores. |
| **Objective 4:** Design and implement decision fusion producing `ALLOW`, `REVIEW/WARN`, or `BLOCK` | **Achieved (with documented adaptive limitation)** | `RiskScorer` + `DecisionEngine` + `FusionPolicy` enforce default `0.60/0.40`, `30/70`, nonexistent hard `BLOCK`, high-provenance safeguard (`>=70.0`), and optional established-package adjustment (`False`). Residual gap: `C-052`/`C-053` (`aged_package_hijack`) bypassed detection. |
| **Objective 5:** Evaluate PyCAPTA against simpler baselines across controlled scenarios | **Partially achieved** | Immutable P2 v2.0.0 snapshot (`220` records: `110 synthetic`, `110 simulated`, **`0 verified`**), grouped seed-42 splits (`132/45/43`), 6 baselines, ablation, Wilson 95% CIs, and Holm-adjusted McNemar tests. Significant vs. `name_similarity_only`, `tfidf_keyword_context`, and `existence_only`; **not** significant vs. `context_only`/`provenance_only` (`p_holm=0.062500`). |

---

## 7.3 Answers to the Original Research Questions

- **RQ1 (Provenance effectiveness):** On the `synthetic`/`simulated` test split, `provenance_only` achieved high recall (`0.9231`, `ROC-AUC=0.9615`) but high false-positive friction (`FPR=0.5000`, `F1=0.8572`). Static age and release heuristics also missed both `aged_package_hijack` simulations (`C-052`, `C-053`).
- **RQ2 (Context alignment effectiveness):** `context_only` achieved `F1=0.8182` (`FPR=0.0000`, `FNR=0.3077`), outperforming lexical `tfidf_keyword_context` (`F1=0.6896`, `FPR=1.0000`). However, adaptive `readme_mimicry` confirms context alone can be manipulated by crafted package descriptions.
- **RQ3 (Combined vs. single-signal baselines):** Fused `pycapta_combined` (`0.50/0.50`) achieved the highest overall test binary F1 (`0.9600`, `P=1.0000`, `R=0.9231`, `FPR=0.0000`). After Holm-Bonferroni correction (`m=5`, `α=0.05`), gains were statistically significant against `name_similarity_only` (`p_holm=0.000010`), `tfidf_keyword_context` (`p_holm=0.000124`), and `existence_only` (`p_holm=0.000366`), but **not** statistically significant against `context_only` (`p_holm=0.062500`) or `provenance_only` (`p_holm=0.062500`).
- **RQ4 (Security–usability trade-offs, young legitimate packages):** Explicitly surfaced on the 5 validation `young_legitimate` packages (`A-036`, `A-042`, `A-045`, `A-054`, `A-058`). Default `0.60/0.40` flagged 3 of 5 as `REVIEW` (`val_macro_f1=0.9389`, binary `FPR=0.2500`), whereas `0.50/0.50` allowed all 5 (`FPR=0.0000`, `val_macro_f1=0.8482`).

---

## 7.4 Main Contributions

1. **Multi-signal pre-installation trust fusion:** Transparent weighted combination of PyPI provenance risk and task-to-package semantic risk with nonexistent-package hard `BLOCK` and a high-provenance-risk safeguard.
2. **Reproducible, checksum-preserved benchmark & protocol:** Immutable P2 `v2.0.0` dataset (`220` records, Groups A–D + 60 adaptive records), union-find leak-free grouped splits (`132/45/43`, `seed=42`), 6 baselines, Wilson 95% CIs, and Holm-adjusted exact McNemar testing.
3. **Hardened supporting prototype:** FastMCP server with TTL `assessment_id` checks and fresh reassessment, wheel-only SHA-256-verified `ControlledInstaller`, Antigravity `PreToolUse` hook, reversible Windows shell adapters, and optional VS Code Security Guard extension (`128` Python + `34` VS Code tests passing).

---

## 7.5 Practical Implications

For developer workflows using AI coding agents, PyCAPTA demonstrates how a lightweight pre-installation layer can halt nonexistent hallucinations, surface suspicious or task-mismatched dependencies for human review, and restrict automated installations to SHA-256-verified wheels inside isolated virtual environments—without requiring heavy sandboxed dynamic analysis for every package.

---

## 7.6 Limitations

1. **Zero verified real-world benchmark records:** All 220 P2 records are `synthetic` (`110`) or `simulated` (`110`). Real-world effectiveness remains unverified.
2. **Non-significant Holm-adjusted comparisons vs. single-signal baselines:** With `n=38` binary test items, `p_holm=0.062500` vs. `context_only` and `provenance_only`.
3. **Aged-package hijacking false negatives:** Both `C-052` and `C-053` bypassed static age/release heuristics (`overall_risk=15.75`, `ALLOW`).
4. **Wide confidence intervals & offline latency:** Small test sample sizes produce wide 95% CIs (e.g., FPR upper bound `0.2425`), and offline latency (`0.0695 ms` mean) excludes live PyPI HTTP and SentenceTransformer inference.
5. **Non-universal terminal/OS interception:** MCP, `AGENTS.md`, VS Code UI, and interactive shell wrappers do not intercept arbitrary external terminals or subprocesses.

---

## 7.7 Future Work

1. **Verified real-world `v3.x` evaluation corpus:** Collect auditable benign and advisory-documented malicious/hijacked PyPI snapshots in a separately versioned dataset without modifying `p2_dataset_v2.0.0.json`.
2. **Dynamic supply-chain risk signals:** Implement maintainer-transfer tracking, release-cadence anomaly detection, and cross-release repository/artifact/attestation delta checks to address `aged_package_hijack`.
3. **Cost-aware three-class model selection:** Formulate an explicit selection metric distinguishing `REVIEW` usability friction from `BLOCK` denial and `FN` risk.
4. **Live multi-agent & performance study:** Measure end-to-end latency (including live PyPI HTTP and `all-MiniLM-L6-v2` inference) and enforcement rates across multiple live AI coding agents.
5. **Unimplemented Table 7 signals:** Evaluate trusted-publisher verification, import-to-distribution mapping, and adoption indicators once reliable sources are available.
