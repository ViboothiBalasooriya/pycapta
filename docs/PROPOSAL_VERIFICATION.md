# PyCAPTA Proposal Verification

**Source of Truth:** Authoritative 23-page Project Proposal PDF provided directly in this conversation (*Faculty of Applied Sciences, Rajarata University of Sri Lanka*).

> **Metadata Placeholders in Proposal Cover/Signature Pages:** Team members 1–5, Registration/Index numbers, Supervisor Name and Title, Batch, and Date remain bracketed placeholders in the supplied PDF and must be completed before final thesis submission.

---

## 1. Verbatim Extraction from Authoritative Proposal

### Research Title (p. 1)
> **PYCAPTA: A CONTEXT- AND PROVENANCE-AWARE PRE-INSTALLATION TRUST ASSESSMENT FRAMEWORK FOR PYPI DEPENDENCIES SELECTED BY AUTONOMOUS AI CODING AGENTS**
>
> Short name: **PyCAPTA**

### Problem Statement (Section 3, p. 10)
> Autonomous AI coding agents can select and install third-party Python packages as part of normal development tasks. Existing research shows that these agents can hallucinate package names [1], can be deliberately steered toward attacker-controlled dependencies [2], and can be influenced by neutral-looking persistent instructions [3]. At the same time, PyPI contains malicious, replicated, and low-trust packages that may look legitimate at first inspection [5], [9], [13]. Simple existence checks cannot solve the problem because a suspicious name may already be registered [4]. Deeper malware-analysis tools provide useful package-level protection, but they mainly classify package behaviour and do not consider whether the package matches the developer's requested task. Therefore, there is a need for a PyPI-focused pre-installation trust mechanism that evaluates both package provenance/ecosystem evidence and task-to-package contextual relevance before an autonomous coding agent is allowed to install the dependency.

### Research Aim (Section 4, p. 10)
> The aim of this study is to develop and experimentally evaluate PyCAPTA, a context- and provenance-aware pre-installation trust assessment mechanism for identifying suspicious PyPI dependency selections made by autonomous AI coding agents.

### Original Five Research Objectives (Section 4.1, pp. 10–11)
1. To review and compare existing research on package hallucination, slopsquatting, dependency steering, malicious PyPI packages, software supply-chain provenance, and context-aware Python package selection.
2. To identify PyPI provenance and ecosystem features that can help assess the trustworthiness of an AI-selected dependency before installation.
3. To develop a method that measures the semantic alignment between the developer's task and the selected PyPI package using package descriptions and available documentation.
4. To design and implement a PyCAPTA decision mechanism that combines provenance-based risk and contextual-alignment risk to produce ALLOW, REVIEW/WARN, or BLOCK decisions.
5. To evaluate PyCAPTA against simpler baseline defenses using controlled legitimate, hallucinated, slopsquatting, and dependency-steering scenarios.

### Original Four Research Questions (Section 4.2, p. 11)
1. **RQ1:** How effectively can PyPI provenance and ecosystem-level features distinguish suspicious AI-selected dependencies from legitimate dependencies?
2. **RQ2:** How accurately can task-to-package semantic alignment identify dependencies that are inappropriate for the developer's requested task?
3. **RQ3:** Does combining provenance-based trust and contextual alignment improve detection compared with existence-only, provenance-only, and context-only approaches?
4. **RQ4:** What security-usability trade-offs appear when PyCAPTA is applied before installation, especially for new but legitimate PyPI packages?

### Scope, Priorities & Limitations (Section 5.7, p. 14; Section 10, p. 20)
- **Must have (Section 5.7):** Provenance analyzer, context analyzer, decision fusion, benchmark, baseline comparison, MCP assessment tool, and a controlled pip wrapper tested with one agent.
- **Optional (Section 5.7):** Second coding agent, stronger enforcement (private index or network rules), and the VS Code extension or dashboard.
- **Limitations and Delimitations (Section 10, p. 20):**
  > The study is deliberately limited to the Python Package Index (PyPI). It will not evaluate npm, Maven, RubyGems, or other package ecosystems in the main experiment. This keeps the project manageable and allows the feature design to match PyPI's metadata and provenance mechanisms. The study will focus on dependency choices made by AI coding agents and will not attempt to become a general malware detector for all Python software. The provenance score may be limited by missing or incomplete package metadata. New legitimate packages may have short histories and few trust signals, which may increase false positives. The context score may also be imperfect for general-purpose packages or tasks with short descriptions. Results may depend on the selected coding agents, models, prompts, and the point-in-time state of PyPI. These limitations will be reported rather than hidden, and false-positive/false-negative analysis will be an important part of the evaluation.
  >
  > The context check can be evaded: an attacker who controls a package also controls its description and README, and can write them to match common tasks. A high similarity score is therefore not evidence that a package is safe, and it does not offset high provenance risk on its own. The adaptive-attacker cases are intended to measure this weakness.
  >
  > The MCP implementation will depend on the capabilities and configuration of the selected coding-agent clients. MCP does not, by itself, prevent a client from using another available execution path. Enforcement strength will therefore depend on host-level restrictions and the degree to which direct terminal or network access can be controlled. Results from one agent/client configuration may not generalize to all MCP-compatible agents. The study will report these limitations and will not describe MCP integration alone as a complete security boundary.

### Significance of the Research (Section 8, p. 19)
- **8.1 Technical Significance:**
  > PyCAPTA introduces a lightweight decision layer for AI-selected PyPI dependencies before installation. Instead of relying on only one signal, it combines package provenance/ecosystem evidence with the meaning of the developer's task. The study can show whether this combination is useful enough to act as an early security gate before deeper malware analysis.
- **8.2 Research Significance:**
  > The study connects research areas that are often evaluated separately: LLM package hallucination, dependency steering, PyPI package security, provenance, and context-aware package selection. It will also create a controlled benchmark that can be reused to compare pre-installation defenses across several types of agent-driven dependency risk.
- **8.3 Practical and Economic Significance:**
  > Developers are increasingly using AI coding tools to speed up development. A lightweight warning or blocking mechanism can reduce the chance of installing suspicious dependencies without requiring every package to go through a heavy dynamic-analysis process. This can reduce time spent on manual checking and may reduce the cost of supply-chain incidents caused by unsafe package choices.

---

## 2. Comparison: Original 5 Objectives vs. Previous RO-1 to RO-8 Mapping

| Previous Phase 01 ID | Previous Description | Match to Original Proposal Objective (Section 4.1) | Difference / Correction Needed |
| :--- | :--- | :--- | :--- |
| *(Missing)* | *(Not present)* | **Original Objective 1** (Literature Review & Comparison) | **Omitted in Phase 01.** Must be added as **Objective 1** (supported by proposal Section 2, pp. 4–10, `[1]`–`[18]`). |
| `RO-1` | Collect objective PyPI provenance evidence | **Original Objective 2** | Matches; note proposal also lists name similarity and trusted-publisher / release-frequency candidate features (Table 7, p. 16) that are not all in `RiskScorer`. |
| `RO-2` | Measure semantic alignment | **Original Objective 3** | Matches; P3 E2E test used recorded similarity scores rather than live `all-MiniLM-L6-v2` embeddings. |
| `RO-3` | Fuse provenance and context signals | **Original Objective 4** | Matches; default `config.py` remains `0.60/0.40` while P3 validation tuning explored `0.50/0.50`. |
| `RO-4` | Controlled wheel-only installer | **Proposed Implementation Layer** (Section 5.6, p. 13; Table in 5.7) | Not a standalone Research Objective in Section 4.1; reclassify as supporting architecture deliverable under Objective 4 / Section 5.6–5.7. |
| `RO-5` | MCP server & agent automation | **Proposed Implementation Layer** (Section 5.4, p. 12; Table in 5.7) | Not a standalone Research Objective in Section 4.1; reclassify as supporting architecture deliverable. Note tool naming change: proposal suggested `assess_package` / `install_approved_package`; implemented tools are `analyze_package` / `controlled_install_package` (+ `check_package_provenance`, `check_package_context`). |
| `RO-6` | VS Code extension & Windows adapters | **Optional Scope** (Section 5.7, p. 14) | Explicitly optional in the proposal; implemented beyond minimum scope, not a core objective. |
| `RO-7` | Reproducible benchmark dataset (A–D + adaptive) | **Original Objective 5** (part 1: scenario construction) | Combined with `RO-8` under **Original Objective 5**. Proposal target `>= 50` cases per group met (`A=60, B=50, C=55, D=55`). |
| `RO-8` | Tuning, baselines, ablation, stats | **Original Objective 5** (part 2: experimental evaluation) | Combined under **Original Objective 5**. Must disclose `0 verified` real-world records and Holm-adjusted `p_holm=0.0625` vs `context_only`/`provenance_only`. |

---

## 3. Proposal-vs-Implementation Verification Notes

| Proposal Item | Proposal Specification | Actual Repository Status |
| :--- | :--- | :--- |
| **MCP tool names** (pp. 12–13) | `assess_package`, `install_approved_package` | Implemented as `analyze_package`, `controlled_install_package`, plus `check_package_provenance` and `check_package_context` (`mcp_server/server.py`). |
| **Baseline methods** (Table 8, p. 16) | Existence-only, Name-similarity, Provenance-only, Context-only, PyCAPTA (+ TF-IDF in Section 5.2) | All 6 implemented in `benchmark/baselines.py`. |
| **Scenario group sizes** (p. 15) | Target `50–100` cases per group (A–D) + adaptive attacker cases | Achieved in P2 v2.0.0 (`A=60, B=50, C=55, D=55`; total `220`; 60 adaptive-tagged cases). **However, all 220 are `synthetic` (110) or `simulated` (110), with `0 verified` real-world records.** |
| **Provenance features** (Table 7, p. 16) | Age, time since latest release, release frequency, release count, sudden version activity, project URLs, repo link, attestations, trusted-publisher, hashes, name similarity, import-to-distribution mapping, adoption indicators | Core `RiskScorer` uses age, release count, repo URL, SHA-256 hash availability, summary availability. `latest_release_date` and `attestation_available` are extracted/tracked (observe-only default `0.0`). Trusted-publisher, sudden version activity, import-to-distribution mapping, and adoption indicators are **not implemented**. |
| **Established-package adjustment** (p. 12) | Optional lower context weight for established packages; report with & without | Implemented in `decision/engine.py` (`FusionPolicy` + `compare_decisions()`); disabled by default (`False`) and rejected by validation tuning (`selected: enable_established_adjustment=False`). |
| **Hard rule & adaptive safeguard** (p. 12) | Nonexistent public PyPI package always `BLOCK`; high context cannot cancel high provenance risk | Implemented and verified in `decision/engine.py` and unit tests. |
| **Statistics** (Section 6.7, p. 17) | Precision, Recall, F1, FPR, FNR, per-scenario detection, latency, legitimate block/review rate, 95% CIs, McNemar's test | All implemented in `benchmark/metrics.py` & `benchmark/p3_evaluation.py` + Holm-Bonferroni correction verified in audit. |
| **Live AI agent experiment** (Section 6.6 & 6.9) | Run 1–2 fixed AI coding agents with recorded model versions | **Partially fulfilled:** Antigravity `PreToolUse` hook and MCP server are implemented and unit-tested, but no multi-task live coding-agent benchmark run is archived in `benchmark/results/`. |
| **Optional VS Code extension** (Section 5.7) | Optional if time permits | Implemented and packaged (`pycapta-security-guard-0.1.0.vsix`, 34 Mocha tests passing). |
