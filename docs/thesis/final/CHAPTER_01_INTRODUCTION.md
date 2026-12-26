# Chapter 1: Introduction

## 1.1 Background of the Study

Software development is changing rapidly because artificial intelligence (AI) coding tools can now do more than suggest code fragments. Modern autonomous AI coding agents can create files, execute terminal commands, select third-party libraries, and issue installation commands. While this automation accelerates software delivery, it also shifts control over software supply-chain decisions to automated systems whose dependency choices developers may accept without independent verification.

In the Python ecosystem, third-party dependencies are primarily distributed through the Python Package Index (PyPI). Prior empirical research demonstrates that malicious packages appear on PyPI and employ techniques such as information stealing, command execution, code obfuscation, and imitation of well-known packages [13]. Additional work shows that packages may copy or closely replicate popular projects, confusing developers and creating pathways to vulnerable or malicious code [9].

AI-assisted coding introduces further dependency-selection risks. Spracklen et al. [1] studied package hallucinations across 16 code-generating large language models (LLMs) and 576,000 generated code samples, reporting 205,474 unique hallucinated package names. When an attacker observes a repeatedly hallucinated package name and registers it on PyPI, the resulting supply-chain attack is known as *slopsquatting*. Moreover, dependency selection can be manipulated intentionally: Liu et al. [2] introduced *Dependency Steering*, where a malicious persistent Skill influences an agent to select an attacker-controlled package during a benign coding task, while Hsu et al. [3] showed that neutral-looking persistent instructions can elevate hallucination and installation behaviour without directly requesting a malicious package.

Checking solely whether a package exists on PyPI is insufficient. Raj and Sahu [4] found that approximately half of the flagged hallucinations in their experiments corresponded to names already registered on PyPI, demonstrating that simple existence checks can pass low-trust or attacker-controlled packages. Meanwhile, PyPI exposes metadata, release history, hashes, and project links through its JSON API [18] and supports digital attestations under PEP 740 [15], [16], aligned with SLSA's concept of verifiable artifact provenance [17]. Yet provenance alone does not answer a second critical question: *does the selected package fit the developer's actual task?* Research on Python library recommendation—such as PyRec [11] and PySelect [12]—shows that project and user intent context significantly improve package selection beyond popularity alone.

This study introduces **PyCAPTA** (*PyCAPTA: A Context- and Provenance-Aware Pre-Installation Trust Assessment Framework for PyPI Dependencies Selected by Autonomous AI Coding Agents*). Rather than replacing PyPI or acting as a full malware scanner, PyCAPTA operates as a lightweight pre-installation trust assessment layer between dependency selection and package installation, combining provenance risk and task-to-package contextual alignment into `ALLOW`, `REVIEW/WARN`, or `BLOCK` decisions.

---

## 1.2 Problem Statement

Autonomous AI coding agents can select and install third-party Python packages as part of normal development tasks. Existing research shows that these agents can hallucinate package names [1], can be deliberately steered toward attacker-controlled dependencies [2], and can be influenced by neutral-looking persistent instructions [3]. At the same time, PyPI contains malicious, replicated, and low-trust packages that may look legitimate at first inspection [5], [9], [13]. Simple existence checks cannot solve the problem because a suspicious name may already be registered [4]. Deeper malware-analysis tools provide useful package-level protection, but they mainly classify package behaviour and do not consider whether the package matches the developer's requested task. Therefore, there is a need for a PyPI-focused pre-installation trust mechanism that evaluates both package provenance/ecosystem evidence and task-to-package contextual relevance before an autonomous coding agent is allowed to install the dependency.

---

## 1.3 Research Aim

The aim of this study is to develop and experimentally evaluate PyCAPTA, a context- and provenance-aware pre-installation trust assessment mechanism for identifying suspicious PyPI dependency selections made by autonomous AI coding agents.

---

## 1.4 Research Objectives

1. To review and compare existing research on package hallucination, slopsquatting, dependency steering, malicious PyPI packages, software supply-chain provenance, and context-aware Python package selection.
2. To identify PyPI provenance and ecosystem features that can help assess the trustworthiness of an AI-selected dependency before installation.
3. To develop a method that measures the semantic alignment between the developer's task and the selected PyPI package using package descriptions and available documentation.
4. To design and implement a PyCAPTA decision mechanism that combines provenance-based risk and contextual-alignment risk to produce `ALLOW`, `REVIEW/WARN`, or `BLOCK` decisions.
5. To evaluate PyCAPTA against simpler baseline defenses using controlled legitimate, hallucinated, slopsquatting, and dependency-steering scenarios.

---

## 1.5 Research Questions

- **RQ1:** How effectively can PyPI provenance and ecosystem-level features distinguish suspicious AI-selected dependencies from legitimate dependencies?
- **RQ2:** How accurately can task-to-package semantic alignment identify dependencies that are inappropriate for the developer's requested task?
- **RQ3:** Does combining provenance-based trust and contextual alignment improve detection compared with existence-only, provenance-only, and context-only approaches?
- **RQ4:** What security-usability trade-offs appear when PyCAPTA is applied before installation, especially for new but legitimate PyPI packages?

---

## 1.6 Research Scope and Limitations

This study is deliberately scoped to the **Python Package Index (PyPI)** and does not evaluate npm, Maven, RubyGems, or other package ecosystems. PyCAPTA focuses on pre-installation trust assessment for dependencies selected by AI coding agents and does not attempt to replace full static or dynamic malware scanners.

**Distinction between proposed, implemented, and experimentally evaluated capabilities:**
- **Implemented and unit-tested:** Provenance metadata extraction (`provenance/analyzer.py`), semantic context analysis (`context/analyzer.py`), weighted risk scoring and decision fusion with nonexistent-package hard `BLOCK` and high-provenance-risk safeguard (`decision/scoring.py`, `decision/engine.py`), FastMCP server (`mcp_server/server.py`), Antigravity `PreToolUse` enforcement hook (`hooks/pycapta_pre_install.py`), wheel-only SHA-256-verified controlled installer (`installer/controlled_installer.py`), optional VS Code Security Guard extension (`vscode-extension/`), and reversible Windows PowerShell/CMD adapters (`system_protection/`). Automated test suites pass (`125` Python pytest tests; `34` VS Code Mocha tests).
- **Experimentally evaluated (offline benchmark only):** P2 v2.0.0 immutable snapshot (`220` records: `110 synthetic`, `110 simulated`, **`0 verified` real-world records**) with seed-42 grouped splits (`132 train / 45 val / 43 test`), validation tuning, six-baseline comparison, ablation study, Wilson 95% confidence intervals, and Holm-Bonferroni-adjusted exact McNemar tests.
- **Not achieved / remaining limitations:**
  1. **Zero verified real-world records:** Results validate deterministic pipeline behavior and safeguard logic, not real-world empirical detection rates.
  2. **Non-universal enforcement:** Neither MCP nor PowerShell/CMD adapters provide universal operating-system-level terminal or subprocess interception.
  3. **Adaptive vulnerabilities:** Crafted descriptions can inflate similarity scores, and both test-split `aged_package_hijack` records (`C-052`, `C-053`) bypassed static age/release heuristics (`overall_risk=15.75`, `ALLOW`).
  4. **Statistical power:** On the small test split (`n=38` binary pairs), Holm-adjusted McNemar comparisons against `context_only` and `provenance_only` (`p_holm=0.062500`) are not statistically significant at `α=0.05`.
  5. **Offline latency:** P3 latency measurements exclude live PyPI HTTP requests and live SentenceTransformer inference.

---

## 1.7 Significance of the Study

- **Technical Significance:** PyCAPTA introduces a lightweight pre-installation decision layer for AI-selected PyPI dependencies that combines provenance/ecosystem evidence with developer-task semantics as an early gate before heavier malware analysis.
- **Research Significance:** The study connects research areas often evaluated in isolation—LLM package hallucination, dependency steering, PyPI package security, software supply-chain provenance, and context-aware package selection—while establishing a reproducible, checksum-preserved benchmark structure for comparing pre-installation defenses.
- **Practical and Economic Significance:** As developers increasingly rely on AI coding agents, a lightweight `ALLOW` / `REVIEW/WARN` / `BLOCK` gate can reduce accidental installation of suspicious or irrelevant dependencies without requiring dynamic analysis for every package, lowering manual review effort and potential supply-chain incident costs.

---

## 1.8 Thesis Organization

- **Chapter 1 – Introduction:** Research background, problem statement, aim, objectives, research questions, scope, limitations, and significance.
- **Chapter 2 – Literature Review:** Review of package hallucination, slopsquatting, dependency steering, malicious PyPI detection, provenance standards, and context-aware library recommendation.
- **Chapter 3 – Research Methodology:** Threat model, scenario design (Groups A–D and adaptive cases), immutable dataset versioning, grouped splitting, metrics, statistical testing, and ethical safety procedure.
- **Chapter 4 – System Design and Architecture:** End-to-end architecture, decision fusion and safeguards, controlled installation design, and multi-surface integration boundaries.
- **Chapter 5 – Implementation:** Module-level implementation of the analyzers, scoring/decision engines, MCP server, enforcement hook, controlled installer, VS Code extension, and Windows adapters.
- **Chapter 6 – Experimental Evaluation and Results:** Snapshot integrity verification, validation tuning, six-baseline comparison, Holm-adjusted McNemar tests, ablation study, and untouched test-set results.
- **Chapter 7 – Discussion:** Interpretation of binary vs. three-class trade-offs (`young_legitimate`), residual `aged_package_hijack` failure analysis, and security-usability implications.
- **Chapter 8 – Limitations and Future Work:** Honest boundaries and the `v3.x` roadmap (verified real-world dataset, maintainer-transfer signals, release-cadence anomalies, artifact/repository delta checks).
- **Chapter 9 – Conclusion:** Summary of contributions, supported findings, and concluding remarks.

---

## References (Cited from Authoritative Proposal)

- [1] J. Spracklen, R. Wijewickrama, A. H. M. N. Sakib, A. Maiti, B. Viswanath, and M. Jadliwala, "We Have a Package for You! A Comprehensive Analysis of Package Hallucinations by Code Generating LLMs," in *34th USENIX Security Symposium*, 2025, pp. 3687–3706.
- [2] Y. Liu, C.-Y. Hsu, C.-Y. Huang, M. Backes, R. Wen, and C.-M. Yu, "Trust Me, Import This: Dependency Steering Attacks via Malicious Agent Skills," *arXiv:2605.09594*, 2026.
- [3] C.-Y. Hsu, C.-M. Yu, C.-Y. Huang, and J. Sakuma, "Harmless Yet Harmful: Neutral Prompting Attacks for Stealthy Hallucination Steering in Agent Skills," *arXiv:2605.29354*, 2026.
- [4] A. Raj and S. Sahu, "Names Can Hurt: Spotting Slopsquatting Risks Caused by Package Name Hallucinations in Local Coding LLMs," *arXiv:2608.23897*, 2026.
- [5] X. Sun, X. Gao, S. Cao, L. Bo, X. Wu, and K. Huang, "1+1>2: Integrating Deep Code Behaviors with Metadata Features for Malicious PyPI Package Detection," in *Proc. 39th IEEE/ACM Int. Conf. Automated Software Engineering (ASE)*, 2024, pp. 1159–1170, doi: 10.1145/3691620.3695493.
- [9] S. Park, S. Han, and S. Woo, "Uncovering Similar but Different Packages in PyPI and Potential Security Threats," *Proc. ACM Software Engineering, FSE*, 2026, doi: 10.1145/3808217.
- [11] B. Li, H. Quan, J. Wang, P. Liu, H. Cai, Y. Miao, Y. Yang, and L. Li, "Neural Library Recommendation by Embedding Project-Library Knowledge Graph," *IEEE Transactions on Software Engineering*, vol. 50, no. 6, pp. 1620–1638, 2024, doi: 10.1109/TSE.2024.3393504.
- [12] S. Farshidi, A. Saberhabibi, B. Eskafi, N. Nikfarjam, S. Eskandari, S. Jansen, M. R. V. Chaudron, and B. Tekinerdogan, "Empirical Evaluation of AI-Assisted Software Package Selection: A Knowledge Graph Approach," *arXiv:2508.05693*, 2025.
- [13] W. Guo, Z. Xu, C. Liu, C. Huang, Y. Fang, and Y. Liu, "An Empirical Study of Malicious Code in PyPI Ecosystem," in *38th IEEE/ACM Int. Conf. Automated Software Engineering (ASE)*, 2023, doi: 10.1109/ASE56229.2023.00135.
- [15] Python Package Index (PyPI), "Introduction to Attestations," PyPI Documentation. Available: https://docs.pypi.org/attestations/. Accessed: Oct. 23, 2026.
- [16] W. Woodruff, F. Tuesca, and D. Ingram, "PEP 740 - Index support for digital attestations," Python Enhancement Proposals, 2024. Available: https://peps.python.org/pep-0740/. Accessed: Oct. 23, 2026.
- [17] Supply-chain Levels for Software Artifacts (SLSA), "Provenance," SLSA Specification v1.2. Available: https://slsa.dev/spec/v1.2/provenance. Accessed: Oct. 23, 2026.
- [18] Python Package Index (PyPI), "JSON API," PyPI Documentation. Available: https://docs.pypi.org/api/json/. Accessed: Oct. 23, 2026.
