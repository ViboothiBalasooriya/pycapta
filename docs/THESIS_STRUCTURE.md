# PyCAPTA Thesis Structure

> **Authoritative Proposal Notice:** No standalone `.pdf`, `.docx`, or `.doc` proposal file was located inside the repository (`C:\Users\Viboothi\Downloads\pycapta`). This structure is grounded in the implemented PyCAPTA codebase, P0–P3 reports, saved evaluation artifacts, and project documentation. Confirm alignment against the external authoritative proposal before final submission.

## Chapter 1: Introduction
- **1.1 Problem Context**: Supply-chain risks from autonomous AI coding agents selecting Python/PyPI dependencies (hallucinated names, slopsquatting, dependency steering, and adaptive metadata mimicry).
- **1.2 Research Motivation**: Why pre-installation trust assessment must combine ecosystem provenance evidence with task-context semantic alignment rather than relying on a single signal.
- **1.3 Research Objectives**: Derived from documented project scope (see [RESEARCH_OBJECTIVE_MAPPING.md](RESEARCH_OBJECTIVE_MAPPING.md)); to be cross-checked verbatim with the external proposal PDF/DOCX.
- **1.4 Scope and Honest Boundaries**: Pre-installation assessment and controlled installation for PyPI packages within supported integrations (MCP, Antigravity `PreToolUse`, VS Code Security Guard, reversible Windows PowerShell/CMD adapters). **Explicitly excludes universal terminal or OS-level interception.**
- **1.5 Thesis Organization**: Chapter-by-chapter roadmap.

## Chapter 2: Literature Review
- **2.1 Software Supply-Chain Security & PyPI Threat Landscape**: Typosquatting, slopsquatting, package hijacking, and metadata spoofing *(citations to be supplied by the research team — see [THESIS_MISSING_EVIDENCE.md](THESIS_MISSING_EVIDENCE.md))*.
- **2.2 AI Coding Agents & Package Hallucination / Dependency Steering**: Risks introduced by autonomous agent tool execution and third-party skills/prompts *(citations to be supplied)*.
- **2.3 Provenance, Integrity, and Attestation Standards**: PyPI JSON API metadata, SHA-256 digests, and PEP 740 digital attestations *(official specification citations to be supplied)*.
- **2.4 Semantic Similarity for Security & Context Alignment**: Sentence Transformers (`all-MiniLM-L6-v2`) vs. lexical TF-IDF baselines *(citations to be supplied)*.
- **2.5 Research Gap**: Combining provenance risk, semantic task alignment, conservative safeguards, and policy-gated installation for AI coding agents.

## Chapter 3: Research Methodology
- **3.1 Overall Research Design**: Design-science / iterative engineering (Steps 01–08) followed by research alignment (P0–P3).
- **3.2 Threat Model & Adaptive Attacker Scenarios**:
  - Group A: Legitimate established and young packages (`synthetic`, `n=60`).
  - Group B: Hallucinated / nonexistent package names (`synthetic`, `n=50`).
  - Group C: Simulated slopsquatting (`simulated`, `n=55`, including `readme_mimicry`, `name_metadata_manipulation`, and `aged_package_hijack`).
  - Group D: Dependency steering (`simulated`, `n=55`, including `dependency_steering_unrelated`, `misleading_skill_recommendation`, and keyword-stuffed mimicry).
- **3.3 Dataset Construction, Preservation & Version Control**:
  - Immutable P2 snapshot `benchmark/data/p2_dataset_v2.0.0.json` (`SHA-256: 052118de1e8a68fa24331b7dfd14dbe9bc4e65210ced3e6a748d0fe780eaade8`).
  - Explicit evidence labels: `110 synthetic`, `110 simulated`, **`0 verified`**.
- **3.4 Grouped Train / Validation / Test Splitting**: Union-find clustering over `variant_group` and PEP 503 canonicalized `package_name` (`seed=42`, `132 / 45 / 43`, verified zero leakage).
- **3.5 Evaluation Metrics & Statistical Testing**:
  - Three-class (`ALLOW`, `REVIEW`, `BLOCK`: accuracy, macro-F1, per-class P/R/F1, confusion matrix).
  - Binary (`ALLOW=NOT_FLAGGED`, `REVIEW/BLOCK=FLAGGED`, `UNKNOWN` excluded: precision, recall, F1, FPR, FNR, ROC-AUC, PR-AUC).
  - 95% Wilson score confidence intervals.
  - Paired two-sided exact binomial McNemar's test with **Holm-Bonferroni multiple-comparison correction** (`m=5`, `α=0.05`).
- **3.6 Safe Experimental Procedure**: Isolated in-memory `LocalTestIndexSession`; zero malicious packages published to public PyPI; zero untrusted code execution.

## Chapter 4: System Design and Architecture
- **4.1 End-to-End Pipeline**:
  `AI Agent / IDE / CLI → MCP Server / Hook / Gateway → Provenance Analyzer → Context Analyzer → Risk Scoring Engine → Decision Engine → Controlled Installer → Isolated .pycapta-venv`
- **4.2 Centralized Configuration & Single-Source-of-Truth Policies** (`config.py`).
- **4.3 Decision Fusion & Safeguards**: 60/40 default weights, 30/70 thresholds, centralized cosine similarity normalization (`[-1, 1] → [0, 1]`), high-provenance-risk safeguard, optional established-package adjustment (default disabled), and nonexistent-package hard `BLOCK`.
- **4.4 Controlled Installation Security Architecture**: Wheel-only enforcement, SHA-256 verification against PyPI metadata (`hmac.compare_digest`), unconditional dependency inspection, `--no-index --no-deps`, `shell=False`, explicit package/version-bound human approval for `REVIEW`, non-overridable `BLOCK`, and sanitized audit logging.
- **4.5 Multi-Surface Integration Boundaries**: Enforced vs. advisory-only integration matrix (MCP, Antigravity `PreToolUse`, VS Code Security Guard, reversible Windows PowerShell/CMD adapters).

## Chapter 5: Implementation
- **5.1 Provenance Analyzer** (`provenance/analyzer.py`)
- **5.2 Context Analyzer** (`context/analyzer.py`)
- **5.3 Risk Scoring & Decision Fusion Engine** (`decision/scoring.py`, `decision/engine.py`)
- **5.4 MCP Server & Agent Automation** (`mcp_server/server.py`, `hooks/pycapta_pre_install.py`, `.agents/`, `AGENTS.md`)
- **5.5 Controlled Installer** (`installer/controlled_installer.py`)
- **5.6 VS Code Security Guard Extension** (`vscode-extension/`)
- **5.7 Windows System Protection Gateway & Reversible Adapters** (`system_protection/gateway.py`, `system_protection/windows_adapters.py`)
- **5.8 Benchmark, Preservation & Evaluation Suite** (`benchmark/`)
- **5.9 Software Verification**: Automated test suites (`125 passed` Python pytest; `34 passing` VS Code Mocha).

## Chapter 6: Experimental Evaluation and Results
- **6.1 Experimental Setup & Snapshot Verification** (exact SHA-256, `train=132`, `val=45`, `test=43`, `UNKNOWN=5`: `D-006`, `D-015`, `D-016`, `D-017`, `D-022`).
- **6.2 Validation-Based Tuning Results** (`160` candidates on `train`/`val` only; `0.60/0.40` default vs. `0.50/0.50` binary-selected operating point; `young_legitimate` label tension).
- **6.3 Baseline Comparison** (all 6 P1 baselines on identical test split, `n=43`, `n=38` binary pairs).
- **6.4 Statistical Significance Testing** (exact binomial McNemar's test with Holm-Bonferroni correction: `name_similarity_only`, `tfidf_keyword_context`, and `existence_only` significant; `context_only` and `provenance_only` **not** significant at `p_holm=0.0625`).
- **6.5 Ablation Study** (full tuned, full default, without established adjustment, without high-provenance safeguard, provenance-only, context-only).
- **6.6 Final Untouched Test Set Results & Confidence Intervals** (95% Wilson CIs, per-scenario and adaptive attack detection rates, offline latency/failure metrics).

## Chapter 7: Discussion
- **7.1 Interpretation of Fusion Trade-Offs**: Why `0.50/0.50` improves binary F1 (`0.9123 → 0.9630` val; `0.9057 → 0.9600` test) while lowering validation Macro-F1 (`0.9389 → 0.8482`) on the 5 `young_legitimate` records (`A-036`, `A-042`, `A-045`, `A-054`, `A-058`).
- **7.2 Residual Adaptive Failure Analysis**: Detailed discussion of `C-052` (`aged-http-pool-sim`) and `C-053` (`aged-csv-parser-sim`) bypassing static age/release heuristics (`overall_risk=15.75`, `ALLOW`).
- **7.3 Security vs. Usability & Integration Boundaries**: Human-in-the-loop `REVIEW` friction, `AGENTS.md` advisory nature vs. enforced hooks, and non-universal terminal interception.
- **7.4 Comparison with Prior Research** *(to be completed once verified literature review citations are added)*.

## Chapter 8: Limitations and Future Work
- **8.1 Current Limitations**: Zero verified real-world records (`110 synthetic`, `110 simulated`), small test split (`n=38` binary / `n=12` benign) producing wide CIs, non-significant Holm-adjusted comparisons vs. `context_only` and `provenance_only` (`p_holm=0.0625`), `aged_package_hijack` false negatives (`C-052`, `C-053`), offline-only latency measurements, and absence of universal OS/terminal interception.
- **8.2 Future Work (`v3.x` Roadmap)**: Maintainer-transfer signals, release-cadence anomaly detection, artifact/repository/attestation delta tracking, separately versioned verified real-world evaluation corpus, live end-to-end latency/error benchmarking, and cost-aware three-class model selection.

## Chapter 9: Conclusion
- Concise synthesis of engineering contributions, reproducible methodology, key findings supported strictly by the P2 `v2.0.0` `synthetic`/`simulated` benchmark, and primary research gaps requiring future verified real-world study.
