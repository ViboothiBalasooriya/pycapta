# Proposal Change Log

Comparison between the **original 23-page PyCAPTA Project Proposal PDF** and the updated [PYCAPTA_PROJECT_PROPOSAL.md](PYCAPTA_PROJECT_PROPOSAL.md).

## Preserved Verbatim / Unchanged
- **Document structure & section numbering:** Exact sections `1`–`13` and all subsections (`2.1`–`2.9`, `4.1`–`4.2`, `5.1`–`5.7`, `6.1`–`6.10`, `8.1`–`8.3`), matching Tables `1`–`9` and Figures `1`–`3`.
- **Cover page & Signature page:** Faculty of Applied Sciences, Rajarata University of Sri Lanka format with all Team Member, Registration No., Index No., Supervisor, Batch, and Date placeholders preserved.
- **Research Title:** Verbatim.
- **Problem Statement (Section 3):** Verbatim.
- **Research Aim (Section 4):** Verbatim.
- **Five Original Research Objectives (Section 4.1):** Verbatim and unchanged in meaning.
- **Four Original Research Questions (`RQ1`–`RQ4`, Section 4.2):** Verbatim and unchanged in meaning.
- **References (`[1]`–`[18]`, Section 12):** Verbatim; zero fabricated references added.

## Updated Using Completed Implementation & P2/P3 Evidence
- **Section 1 (Introduction):** Added brief status note distinguishing implemented offline-evaluated work from remaining real-world validation.
- **Section 2 (Table 4 & Table 5):** Updated PyCAPTA row from `"Planned"` to `"implemented; offline-evaluated"` with explicit `synthetic`/`simulated` scope.
- **Section 5 (Proposed Method):** Updated `5.1`–`5.7` to reflect exact implemented modules (`PyPIProvenanceAnalyzer`, `ContextAnalyzer`, `RiskScorer`, `DecisionEngine`, `FusionPolicy`, `FastMCP` 4 tools vs. original 2 logical names, `ControlledInstaller` wheel/SHA-256/`--no-index`/`--no-deps`/`shell=False`, Antigravity `PreToolUse` hook, Windows adapters, and optional VS Code Security Guard extension). Documented the authoritative `info["version"]` fix verified live on `requests` (`2.34.2`).
- **Section 6 (Methodology):** Updated `6.2`–`6.10` with exact immutable P2 snapshot details (`220` records: `110 synthetic`, `110 simulated`, **`0 verified`**; `A/B/C/D = 60/50/55/55`; splits `132/45/43`, `seed=42`; SHA-256 `052118de1e8a68fa24331b7dfd14dbe9bc4e65210ced3e6a748d0fe780eaade8`), exact 6 baselines, exact achieved P3 test results (`n=38` binary, `F1=0.9600`, `P=1.0000`, `R=0.9231`, `FPR=0.0000`, `FNR=0.0769`, `acc=0.8605`, `macro-F1=0.8376`, `ROC-AUC=0.9615`, `PR-AUC=0.9856`, mean offline latency `0.0695 ms`), Holm-adjusted McNemar p-values (`context_only`/`provenance_only` = `0.062500` not significant), and unimplemented Table 7 candidate features.
- **Section 7 (Project Timeline):** Added `Status` column distinguishing **Completed** activities from **Remaining** activities (`v3.x` verified corpus, PDF/DOCX export, team metadata).
- **Section 9 (Required Resources):** Updated to actual verified environment (`Python 3.14.3`, `VS Code 1.131.0`, `Node v24.14.1`, `npm 11.11.0`).
- **Section 10 (Limitations and Delimitations):** Added exact documented limitations (`0 verified`, `C-052`/`C-053` `aged_package_hijack` FNs, `p_holm=0.062500`, `young_legitimate` label tension, offline latency, non-universal enforcement).
- **Section 11 (Expected Contributions):** Explicitly marked each contribution as **Achieved** vs. **Remaining**.
