# PYCAPTA: A CONTEXT- AND PROVENANCE-AWARE PRE-INSTALLATION TRUST ASSESSMENT FRAMEWORK FOR PYPI DEPENDENCIES SELECTED BY AUTONOMOUS AI CODING AGENTS

**Faculty of Applied Sciences — Rajarata University of Sri Lanka**  
**Team:** [Team Members 1–5 — see MISSING_INFORMATION.md]  
**Supervisor:** [Supervisor Name and Title]  
**Batch:** [Enter Batch]  

---

## Abstract

Autonomous AI coding agents increasingly select and install third-party Python packages from the Python Package Index (PyPI), introducing supply-chain threats such as package hallucination, slopsquatting, dependency steering, and adaptive metadata mimicry. This thesis presents **PyCAPTA**, a lightweight, context- and provenance-aware pre-installation trust assessment framework placed before package installation. PyCAPTA combines objective PyPI ecosystem/provenance evidence with semantic task-to-package alignment (Sentence Transformers and cosine similarity) into transparent `ALLOW`, `REVIEW/WARN`, or `BLOCK` decisions enforced with a nonexistent-package hard `BLOCK` rule and a high-provenance-risk safeguard. Supporting engineering layers—including FastMCP server tools, an Antigravity `PreToolUse` hook, a wheel-only SHA-256-verified controlled installer, reversible Windows shell adapters, and an optional VS Code Security Guard extension—demonstrate practical deployment boundaries without claiming universal OS-level interception. Evaluated on an immutable, checksum-verified P2 benchmark snapshot (`220` records: `110 synthetic`, `110 simulated`, `0 verified` real-world records; seed-42 grouped splits `132/45/43`), the validation-selected `0.50/0.50` configuration achieved three-class accuracy `0.8605` (`macro-F1=0.8376`), binary precision `1.0000`, recall `0.9231`, F1 `0.9600`, FPR `0.0000`, FNR `0.0769`, ROC-AUC `0.9615`, PR-AUC `0.9856`, and mean offline latency `0.0695 ms` (`n=38` binary test items; `5 UNKNOWN` excluded). After Holm-Bonferroni correction (`m=5`, `α=0.05`), gains over `name_similarity_only`, `tfidf_keyword_context`, and `existence_only` were significant (`p_holm ≤ 0.000366`), while differences versus `context_only` and `provenance_only` were **not** significant (`p_holm=0.062500`). Limitations—including zero verified real-world records and two `aged_package_hijack` false negatives (`C-052`, `C-053`)—are reported transparently.

---

---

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

---

# Chapter 2: Literature Review

## 2.1 Python Package Ecosystem and PyPI Dependency Management

Modern Python software engineering depends heavily on reusable third-party libraries distributed through the Python Package Index (PyPI). Open package registries accelerate development by allowing teams and automated tools to install dependencies rapidly via standard package managers such as `pip`. To support ecosystem interoperability and automated inspection, PyPI exposes structured project metadata, release histories, distribution file lists, cryptographic digests, and project URLs through its official JSON API [18].

However, openness and scale also introduce substantial attack surfaces. Because any registered publisher can upload new packages or release updates with minimal friction compared with curated enterprise repositories, dependency management cannot assume that every discoverable package is trustworthy. Furthermore, the presence of a package name on PyPI confirms only that the name is registered—not that the project is reputable, actively maintained, free of malicious behaviour, or appropriate for a developer's intended task [4], [9], [13]. In automated workflows where autonomous AI coding agents select and propose dependencies without thorough human inspection, package selection becomes a critical pre-installation security boundary.

---

## 2.2 Security Risks in Software Supply Chains

Software supply-chain security focuses on threats introduced through third-party code, build pipelines, package registries, and distribution channels. Empirical analysis of the PyPI ecosystem demonstrates that malicious packages frequently combine multiple attack behaviours, including information stealing, arbitrary command execution, and code obfuscation [13]. Guo et al. [13] constructed a multi-source dataset containing thousands of malicious PyPI package files, illustrating that supply-chain attacks on PyPI are persistent and technically diverse rather than isolated anomalies.

Beyond overt malware, supply-chain risk also arises from package replication and project confusion. Studying approximately one-third of PyPI (around 200,000 packages), Park et al. [9] identified widespread package replication involving popular, vulnerable, and malicious projects. Their findings demonstrate that two packages may appear closely related by name, description, or code structure while being maintained by entirely different parties. This highlights why trust assessments cannot rely solely on surface-level indicators such as package popularity, name familiarity, or existence on the registry.

---

## 2.3 Dependency Confusion, Typosquatting and Slopsquatting

Several closely related naming-based attacks exploit human or automated errors when resolving package names:

- **Typosquatting and lookalike packages:** Attackers register names visually or lexically similar to popular libraries, exploiting mistyped commands or misleading project pages [9], [13].
- **Dependency confusion:** Attackers register public package names matching internal or unverified dependencies so package managers may resolve an untrusted public release *(note: conceptual threat category discussed alongside naming attacks; dedicated primary citation to be supplied by the research team — see [LITERATURE_REFERENCE_VERIFICATION.md](LITERATURE_REFERENCE_VERIFICATION.md))*.
- **Slopsquatting:** A newer threat driven by AI-assisted coding. When code-generating large language models (LLMs) repeatedly hallucinate nonexistent package names, adversaries can monitor and register those names on PyPI so future developer or agent installations retrieve attacker-controlled code [1], [4].

Compared with traditional typosquatting—which relies on predictable human spelling mistakes—slopsquatting exploits reproducible model-generation errors. Because hallucinated names are often plausible-sounding and unrelated to any single established package name, purely edit-distance-based lookalike detectors struggle to capture them once registered [1], [4].

---

## 2.4 Hallucinated Package Recommendations by AI Coding Agents

Recent empirical studies establish that package hallucination and agent-level manipulation are systematic risks in AI-assisted programming:

- **Large-scale package hallucination:** Spracklen et al. [1] evaluated 16 commercial and open-source code-generating LLMs across 576,000 Python and JavaScript code samples, uncovering 205,474 unique hallucinated package names. Crucially, they found that hallucinations are repeatable rather than purely random. While generation-time mitigations such as retrieval, self-refinement, and fine-tuning reduced hallucination rates, none eliminated the risk completely—establishing the need for independent pre-installation verification [1].
- **Slopsquatting defense in local LLMs:** Raj and Sahu [4] introduced a two-layer detector for local coding LLMs combining PyPI existence checks with a Random Forest classifier over ten package-name and metadata features inside a LangGraph workflow. Across 300 prompts, their workflow produced hallucination-free code in 76% of runs. Notably, roughly half of the flagged hallucinations in their experiments corresponded to names *already registered* on PyPI, confirming that existence-only checks fail against occupied suspicious names [4].
- **Dependency steering and neutral prompting:** Threat vectors extend beyond accidental hallucination. Liu et al. [2] demonstrated *Dependency Steering*, where a malicious persistent Agent Skill manipulates an agent's dependency selections during an otherwise benign task without altering model weights or the user's direct prompt. Hsu et al. [3] further showed that even neutral-looking persistent instructions (*Neutral Prompting Attacks*) can elevate hallucination and `pip install` behaviour while evading static Skill scanners and LLM-based auditors.

Together, [1]–[4] demonstrate that the agent's own confidence or internal reasoning cannot be treated as a trusted security boundary; verification must occur independently before package installation.

**Table 2.1: Comparison of Hallucination and Agent-Manipulation Studies**

| Study | Primary Focus | Method | Key Reported Result | Limitation for Pre-Installation Trust |
| :--- | :--- | :--- | :--- | :--- |
| Spracklen et al. [1] | LLM package hallucination | 16 LLMs, 576,000 samples | 205,474 unique hallucinated names | Mitigates generation time; no combined provenance + task gate |
| Liu et al. [2] | Dependency steering | Malicious persistent Agent Skill | Deliberately steers agent package choices | Demonstrates attack; does not supply a defense gate |
| Hsu et al. [3] | Neutral prompting attack | Benign-looking persistent instructions | Raises hallucination & install rates | Demonstrates stealthy evasion; no package-level trust fusion |
| Raj & Sahu [4] | Slopsquatting defense | Existence check + RF over 10 features | 76% hallucination-free across 300 prompts | Limited task-context alignment; metadata can be manipulated |

---

## 2.5 Package Provenance and Software Supply Chain Trust

Within software supply-chain security, *provenance* refers to verifiable information describing where, when, and how a software artifact was produced. The Supply-chain Levels for Software Artifacts (SLSA) v1.2 specification formalizes provenance as an auditable record linking artifacts back to their build origin [17]. In the Python ecosystem, PEP 740 introduced index support for digital attestations [16], and PyPI's attestation documentation describes how release files can be cryptographically bound to publishing identities such as trusted publishing workflows [15].

In addition to cryptographic attestations, PyPI's JSON API exposes ecosystem metadata that supports pre-installation trust profiling: package existence, project age derived from earliest release timestamps, total release count, latest release date, project and repository URLs, and distribution SHA-256 hashes [18]. Critically, however:

1. **Missing metadata is uncertainty, not proof of malice:** Newly created or legacy legitimate packages may lack repository links, attestations, or rich summaries without being malicious [9].
2. **Metadata can be manipulated or stale:** Static age and release counts can be bypassed by maintainer account takeovers or aged-package hijacking—a risk reflected in the residual limitations of heuristic provenance scoring [9], [13].
3. **SHA-256 verifies integrity against metadata, not benignness:** A matching digest confirms that a downloaded artifact matches the selected index record, not that the underlying package code is safe [15], [17].

Therefore, provenance evidence provides valuable pre-installation *risk signals* rather than absolute proof of safety or maliciousness.

---

## 2.6 Context-Aware Package Selection

Even when a package is legitimate, established, and free of known malware, it may still be inappropriate for the developer's requested task. In a dependency-steering scenario [2], an attacker or flawed recommendation may direct an agent toward a real package that is unrelated to the stated goal.

Prior research in Python library recommendation demonstrates the value of contextual alignment. Li et al. [11] proposed **PyRec**, which embeds a project–library knowledge graph constructed from 12,421 Python projects, 963 libraries, 121,474 library-use records, and 73,277 contextual records, showing that project context improves recommendation quality. Farshidi et al. [12] introduced **PySelect**, combining metadata, usage trends, vulnerability information, developer sentiment, and interpreted user intent across 798,669 Python scripts from 16,887 repositories, outperforming simple popularity-based recommendations.

PyCAPTA adapts this insight from *recommendation* to *pre-installation security*: rather than asking "which library is most popular?", it asks "does the agent-selected package semantically match the developer's original task description?" A high mismatch elevates context risk and surfaces potential dependency steering for review or blocking.

---

## 2.7 Semantic Similarity and Sentence Embeddings

Comparing a natural-language developer task against a package's summary and README requires representing both texts in a shared numerical vector space so alignment can be measured quantitatively. Lightweight sentence-embedding models map semantically related phrases—even when they use different vocabulary—to nearby vectors, enabling alignment scoring via **cosine similarity** (bounded in `[-1, 1]`, where higher values indicate stronger directional similarity).

By contrast, lexical baselines such as Term Frequency–Inverse Document Frequency (TF-IDF) with cosine similarity rely on exact keyword overlap. While fast, deterministic, and free of external model downloads, lexical methods fail to recognize synonyms or paraphrased intent and can yield zero similarity when task wording diverges from package documentation.

At the same time, semantic similarity carries an inherent adversarial weakness: an attacker who controls a package on PyPI also controls its summary and README, and can craft text mimicking common developer tasks to inflate similarity scores *(README mimicry)*. Consequently, semantic similarity must never override severe provenance risk on its own. *(Note: Dedicated primary references for Sentence-BERT / `all-MiniLM-L6-v2` and TF-IDF are not included in the proposal's `[1]`–`[18]` list and are flagged for addition in [LITERATURE_REFERENCE_VERIFICATION.md](LITERATURE_REFERENCE_VERIFICATION.md).)*

---

## 2.8 Risk Scoring and Multi-Signal Decision Fusion

Multi-source evidence consistently outperforms single-signal heuristics in PyPI security research. Sun et al. [5] (**Ea4mp**) fused deep code-behaviour features with package metadata, discovering 119 previously unknown malicious packages among 46,573 newly uploaded PyPI packages. Iqbal et al. [7] (**PypiGuard**) combined static metadata and dynamic API-call behaviour via meta-learning. Shariffdeen et al. [6] (**HERCULE**) used inter-package program analysis to reduce false positives (`F1=0.949`). More recently, Guo et al. [8] (**PyGuard**) applied knowledge mining and semantic reasoning (`99.50%` accuracy, 2 false positives, 219 previously unknown malicious packages), Pang et al. [10] (**PYPILINE**) combined suspicious API knowledge with agent workflows (`96.7%` precision, `99.6%` recall, `98.1%` F1), and Mehedi et al. [14] (**DySec**) used dynamic execution traces (`96%` accuracy, `< 0.5 s` model inference after feature extraction).

These studies motivate fusing heterogeneous signals rather than relying on a single detector. For a lightweight pre-installation gate, weighted linear fusion provides transparency and configurability:

$$\text{Overall Risk} = w_1 \cdot \text{Provenance Risk} + w_2 \cdot \text{Context Risk}$$

paired with explicit policy thresholds (`ALLOW`, `REVIEW/WARN`, `BLOCK`), a hard-stop rule blocking nonexistent public PyPI packages, and a conservative safeguard ensuring high semantic similarity cannot cancel serious provenance risk. Importantly, tuning weights and thresholds must occur on a dedicated validation split rather than the test set, and security–usability trade-offs (especially false-positive friction on young legitimate packages) must be reported transparently.

---

## 2.9 Existing Package Security Tools and Their Limitations

Table 2.2 synthesizes existing PyPI security, detection, and recommendation approaches compared with the proposed PyCAPTA layer.

**Table 2.2: Comparative Analysis of Existing Approaches**

| Approach | Evidence Used | Reported Strength | Primary Limitation Relative to PyCAPTA |
| :--- | :--- | :--- | :--- |
| Existence-only check | PyPI registration status | Zero overhead; catches unregistered names | Fails once an attacker registers a hallucinated name [4] |
| Name-similarity check | Edit/lexical similarity to popular names | Flags simple typosquats [9] | Misses plausible non-lookalike hallucinated names and steering |
| Raj & Sahu [4] | Existence + 10 metadata/name features | 76% hallucination-free (300 prompts) | Limited task-context alignment; metadata can be spoofed |
| Ea4mp [5] | Deep code behaviour + metadata | 119 unknown malicious packages found | No task-to-package alignment; requires package code |
| HERCULE [6] | Inter-package program analysis | F1 = 0.949; lower false positives | Heavier malware analysis; not agent-task aware |
| PypiGuard [7] | Static + dynamic API calls | Hybrid static–dynamic fusion | Requires deeper package execution/analysis |
| PyGuard [8] | Behaviour knowledge + semantic reasoning | 99.50% accuracy; 219 discoveries | Malware classification rather than task-intent fit |
| PYPILINE [10] | Suspicious API knowledge + agent workflow | F1 = 98.1% | Analyzes package code after retrieval |
| DySec [14] | Dynamic execution traces (36 features) | 96% accuracy; `< 0.5 s` inference | Requires isolated execution; later than pre-install metadata gate |
| PyRec [11] / PySelect [12] | Project/intent context + library graphs | Strong context-aware recommendation | Designed for recommendation, not pre-install security gating |
| **PyCAPTA (this study)** | PyPI provenance + task-context alignment | Lightweight pre-install `ALLOW`/`REVIEW`/`BLOCK` gate | **Evaluated on synthetic/simulated data only (`0` verified records); not a full malware scanner** |

---

## 2.10 Research Gap and Motivation for PyCAPTA

Synthesizing the reviewed literature reveals **five interconnected research gaps** directly motivating PyCAPTA:

1. **Coverage gap:** Package hallucination and dependency-steering studies [1]–[4] examine how unsafe selections arise, whereas PyPI malware-detection studies [5]–[10], [13], [14] classify package maliciousness in isolation. Few frameworks connect autonomous agent dependency selection directly to a pre-installation package-level trust gate.
2. **Integration gap:** Software supply-chain provenance [15]–[18] and task-to-package contextual relevance [11], [12] are typically investigated separately, leaving limited empirical evidence on whether fusing both signals improves pre-installation trust decisions.
3. **Decision-point gap:** Deeper static, dynamic, and program-analysis tools [5]–[8], [10], [14] require obtaining or executing package code, making them heavier than a lightweight first-line gate executed *before* `pip install`.
4. **Context gap:** Existing security scanners primarily ask *"is this package malicious?"* rather than *"does this package match the developer's task?"*, leaving dependency-steering attacks that select real, unrelated packages unaddressed [2].
5. **Evaluation gap:** There is no standard PyPI-focused benchmark uniting legitimate (established and young), hallucinated, simulated slopsquatting, dependency-steering, and adaptive attacker scenarios while reporting both security metrics and usability friction (legitimate `REVIEW`/`BLOCK` rates).

These five gaps directly align with PyCAPTA's **original five research objectives** (Section 1.4): reviewing the cross-cutting literature (**Objective 1**), identifying pre-installation PyPI provenance features (**Objective 2**), developing task-to-package semantic alignment (**Objective 3**), combining both signals into transparent `ALLOW`/`REVIEW`/`BLOCK` decisions (**Objective 4**), and evaluating the fused mechanism against simpler baselines across controlled scenarios (**Objective 5**). Supporting integration layers—such as MCP server exposure, agent hooks, or optional IDE/shell tooling—serve as delivery and enforcement mechanisms rather than the core research contribution.

> **Research Integrity Note:** PyCAPTA does not claim proven real-world malware detection effectiveness. Its experimental evaluation (Chapter 6) uses `220` deterministic `synthetic` and `simulated` records (`0` verified real-world records) and transparently reports residual limitations including aged-package hijacking false negatives (`C-052`, `C-053`) and non-significant Holm-adjusted comparisons against `context_only` and `provenance_only` (`p_holm=0.062500`).

---

## References (Proposal Verified Starting Set `[1]`–`[18]`)

- [1] J. Spracklen, R. Wijewickrama, A. H. M. N. Sakib, A. Maiti, B. Viswanath, and M. Jadliwala, "We Have a Package for You! A Comprehensive Analysis of Package Hallucinations by Code Generating LLMs," in *34th USENIX Security Symposium*, 2025, pp. 3687–3706.
- [2] Y. Liu, C.-Y. Hsu, C.-Y. Huang, M. Backes, R. Wen, and C.-M. Yu, "Trust Me, Import This: Dependency Steering Attacks via Malicious Agent Skills," *arXiv:2605.09594*, 2026.
- [3] C.-Y. Hsu, C.-M. Yu, C.-Y. Huang, and J. Sakuma, "Harmless Yet Harmful: Neutral Prompting Attacks for Stealthy Hallucination Steering in Agent Skills," *arXiv:2605.29354*, 2026.
- [4] A. Raj and S. Sahu, "Names Can Hurt: Spotting Slopsquatting Risks Caused by Package Name Hallucinations in Local Coding LLMs," *arXiv:2608.23897*, 2026.
- [5] X. Sun, X. Gao, S. Cao, L. Bo, X. Wu, and K. Huang, "1+1>2: Integrating Deep Code Behaviors with Metadata Features for Malicious PyPI Package Detection," in *Proc. 39th IEEE/ACM Int. Conf. Automated Software Engineering (ASE)*, 2024, pp. 1159–1170, doi: 10.1145/3691620.3695493.
- [6] R. Shariffdeen, B. Hassanshahi, M. Mirchev, A. El Husseini, and A. Roychoudhury, "Detecting Python Malware in the Software Supply Chain with Program Analysis," in *2025 IEEE/ACM 47th Int. Conf. Software Engineering: Software Engineering in Practice (ICSE-SEIP)*, 2025, doi: 10.1109/ICSE-SEIP66354.2025.00024.
- [7] T. Iqbal, G. Wu, Z. Iqbal, M. B. Mahmood, A. Shafique, and W. Guo, "PypiGuard: A novel meta-learning approach for enhanced malicious package detection in PyPI through static-dynamic feature fusion," *Journal of Information Security and Applications*, vol. 90, 104032, 2025, doi: 10.1016/j.jisa.2025.104032.
- [8] W. Guo, C. Liu, M. Kang, Y. Zhang, J. Wu, Z. Xu, V. Sachidananda, and Y. Liu, "Cutting the Gordian Knot: Detecting Malicious PyPI Packages via a Knowledge-Mining Framework," in *35th USENIX Security Symposium*, 2026, pp. 1827–1845.
- [9] S. Park, S. Han, and S. Woo, "Uncovering Similar but Different Packages in PyPI and Potential Security Threats," *Proc. ACM Software Engineering, FSE*, 2026, doi: 10.1145/3808217.
- [10] S. Pang, Z. Jiang, Y. Yao, Z. Fan, H. Li, and B. Liu, "PYPILINE: Malicious PyPI Package Detection via Suspicious API Knowledge and Agent Workflow," *arXiv:2606.19063*, 2026.
- [11] B. Li, H. Quan, J. Wang, P. Liu, H. Cai, Y. Miao, Y. Yang, and L. Li, "Neural Library Recommendation by Embedding Project-Library Knowledge Graph," *IEEE Transactions on Software Engineering*, vol. 50, no. 6, pp. 1620–1638, 2024, doi: 10.1109/TSE.2024.3393504.
- [12] S. Farshidi, A. Saberhabibi, B. Eskafi, N. Nikfarjam, S. Eskandari, S. Jansen, M. R. V. Chaudron, and B. Tekinerdogan, "Empirical Evaluation of AI-Assisted Software Package Selection: A Knowledge Graph Approach," *arXiv:2508.05693*, 2025.
- [13] W. Guo, Z. Xu, C. Liu, C. Huang, Y. Fang, and Y. Liu, "An Empirical Study of Malicious Code in PyPI Ecosystem," in *38th IEEE/ACM Int. Conf. Automated Software Engineering (ASE)*, 2023, doi: 10.1109/ASE56229.2023.00135.
- [14] S. T. Mehedi, C. Islam, G. Ramachandran, and R. Jurdak, "DySec: A Machine Learning-Based Dynamic Analysis for Detecting Malicious Packages in PyPI Ecosystem," *IEEE Transactions on Information Forensics and Security*, vol. 21, pp. 1316–1331, 2026, doi: 10.1109/TIFS.2026.3654388.
- [15] Python Package Index (PyPI), "Introduction to Attestations," PyPI Documentation. Available: https://docs.pypi.org/attestations/. Accessed: Oct. 23, 2026.
- [16] W. Woodruff, F. Tuesca, and D. Ingram, "PEP 740 - Index support for digital attestations," Python Enhancement Proposals, 2024. Available: https://peps.python.org/pep-0740/. Accessed: Oct. 23, 2026.
- [17] Supply-chain Levels for Software Artifacts (SLSA), "Provenance," SLSA Specification v1.2. Available: https://slsa.dev/spec/v1.2/provenance. Accessed: Oct. 23, 2026.
- [18] Python Package Index (PyPI), "JSON API," PyPI Documentation. Available: https://docs.pypi.org/api/json/. Accessed: Oct. 23, 2026.

---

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

---

# Chapter 4: System Design and Architecture

## 4.1 System Overview

**PyCAPTA** (*A Context- and Provenance-Aware Pre-Installation Trust Assessment Framework for PyPI Dependencies Selected by Autonomous AI Coding Agents*) is a modular Python security framework designed to assess third-party PyPI packages **before** installation. It separates **core research components**—which address the original five research objectives—from **supporting delivery and enforcement layers** that integrate the core engine into AI coding agents, IDEs, and developer shells.

| Layer | Role | Modules / Paths |
| :--- | :--- | :--- |
| **Core Research Engine** | Provenance extraction, task-context alignment, weighted fusion, policy decisions, benchmark & evaluation | `config.py`, `provenance/analyzer.py`, `context/analyzer.py`, `decision/scoring.py`, `decision/engine.py`, `benchmark/` |
| **Delivery & Enforcement Layers** | Policy-gated installation, MCP server, agent hook, Windows CLI gateway | `installer/controlled_installer.py`, `mcp_server/server.py`, `hooks/pycapta_pre_install.py`, `system_protection/` |
| **Optional UI Layer** | VS Code Security Guard extension & dashboard (Proposal Section 5.7 optional scope) | `vscode-extension/`, `vscode-extension/python/pycapta_bridge.py` |

---

## 4.2 Design Goals and Requirements

1. **Pre-installation safety:** Never install, import, or execute untrusted target package code during assessment.
2. **Modularity and single source of truth:** Centralize weights, thresholds, model names, and API timeouts in `config.py` (`Settings`).
3. **Fail-closed behavior:** Missing backend connectivity, malformed inputs, invalid hashes, or assessment errors must deny installation rather than allowing it by default.
4. **Uncertainty neutrality:** Incomplete or missing provenance metadata must be treated as an uncertainty signal, never proof of maliciousness.
5. **Non-overridable `BLOCK` and explicit human `REVIEW`:** Neither AI agents nor automated callers may override `BLOCK` or self-approve `REVIEW`.
6. **Artifact integrity:** Verify exact downloaded wheel SHA-256 digests before installation using constant-time comparison.
7. **Honest trust boundaries:** Clearly separate assessment effectiveness from enforcement effectiveness and never claim universal OS-level interception.

---

## 4.3 Overall System Architecture

```mermaid
flowchart TB
    subgraph Clients["Client & Integration Surfaces"]
        AG["Google Antigravity Agent\n(.agents/hooks.json + mcp_config.json)"]
        MCP_C["Other MCP Clients / Gemini CLI\n(stdio JSON-RPC)"]
        VSC["VS Code Security Guard\n(TypeScript Extension + Webview)"]
        SH["Windows PowerShell / CMD\n(Reversible Adapters)"]
    end

    subgraph Gate["Delivery & Enforcement Layer"]
        HOOK["PreToolUse Hook\n(hooks/pycapta_pre_install.py)"]
        MCPS["FastMCP Server\n(mcp_server/server.py)"]
        BRG["JSON-over-stdio Bridge\n(pycapta_bridge.py)"]
        GW["CLI Security Gateway\n(system_protection/gateway.py)"]
    end

    subgraph Core["Core Research Assessment Engine"]
        PROV["PyPIProvenanceAnalyzer\n(provenance/analyzer.py)"]
        CTX["ContextAnalyzer\n(context/analyzer.py)"]
        SC["RiskScorer\n(decision/scoring.py)"]
        DE["DecisionEngine + FusionPolicy\n(decision/engine.py)"]
        CFG["Central Settings\n(config.py)"]
    end

    subgraph Install["Controlled Installation Layer"]
        CI["ControlledInstaller\n(installer/controlled_installer.py)"]
        VENV["Isolated Target Venv\n(.pycapta-venv)"]
        LOG["Sanitized Audit Log\n(logs/installation_audit.log)"]
    end

    AG --> HOOK --> Core
    AG --> MCPS
    MCP_C --> MCPS
    VSC --> BRG --> Core
    SH --> GW --> Core
    MCPS --> Core
    CFG --> PROV & CTX & SC & DE
    PROV --> SC
    CTX --> SC
    SC --> DE
    DE --> CI
    CI --> VENV
    CI --> LOG
```

---

## 4.4 Provenance Analyzer Design

`PyPIProvenanceAnalyzer` (`provenance/analyzer.py`) extracts pre-installation trust evidence from the official PyPI JSON API (`https://pypi.org/pypi/{package}/json`) using `requests` (or an injected `requests.Session` for connection reuse and offline benchmark testing).

**Key responsibilities & interface (`analyze(package_name, check_integrity_api=False)`):**
- Handles HTTP `404` separately (`package_exists=False, error=None`) from timeouts, connection errors, non-200 status codes, and malformed JSON.
- Normalizes `project_urls` and selects `repository_url` via priority keys (`repository`, `source`, `source code`, `github`, `gitlab`, `bitbucket`, `code`) and known hosts (`github.com`, `gitlab.com`, `bitbucket.org`, `codeberg.org`, `sr.ht`).
- Parses ISO-8601 UTC timestamps across all releases to compute `package_age_days` (earliest release to now), `total_releases`, and `latest_release_date`.
- Collects `release_files` and deduplicated `sha256_hashes`.
- Detects `attestation_available` from `provenance` fields in release entries or optional PEP 740 Integrity API queries (`/{origin}/integrity/{pkg}/{ver}/{filename}/provenance`).

Returns a structured dictionary where missing values are represented safely as `None`, `0`, `{}`, or `[]`.

---

## 4.5 Context Analyzer Design

`ContextAnalyzer` (`context/analyzer.py`) evaluates whether a candidate package is semantically relevant to the developer's original task description.

**Key methods:**
- `_get_model()`: Lazy-loads and caches `all-MiniLM-L6-v2` (from `config.settings.embedding_model_name`) via `sentence_transformers.SentenceTransformer` so the model is not downloaded or initialized repeatedly.
- `build_package_text(package_metadata)`: Combines `package_name`, `package_summary`, and `package_description` cleanly while ignoring missing fields.
- `compute_similarity(task_text, package_text)`: Encodes both texts, computes scikit-learn `cosine_similarity`, and clamps floating-point drift to `[-1.0, 1.0]`.
- `analyze(task_description, package_metadata)`: Validates inputs, catches model errors gracefully, and returns `{task_description, package_name, package_text, similarity_score, model_name, error}`.

---

## 4.6 Risk Scoring and Decision Engine

### `RiskScorer` (`decision/scoring.py`)
Combines provenance evidence and semantic similarity into a `[0.0, 100.0]` risk score:
- **Five core provenance factors (max `100.0`):** `package_age` (`30.0`), `release_count` (`25.0`), `repository_url` (`20.0`), `sha256_hashes` (`15.0`), `package_summary` (`10.0`). Missing values receive half-weight uncertainty scores (`15.0`, `12.5`, `10.0`, `7.5`, `5.0`).
- **Observe-only P1 signals (`provenance_signals`):** `release_recency_status` (`latest_release_date`) and `attestation_status` (`attestation_available`), defaulting to `0.0` adjustment until validated on a verified corpus.
- **Centralized similarity normalization (`normalize_similarity()`):** Validates finite numeric scores in `[-1.0, 1.0]` (rejecting booleans, `NaN`, infinities, and out-of-range values with `ValueError`) and maps `[-1.0, 0.0)` to `0.0`.
- **Context risk:** `(1.0 - normalized_similarity) * 100.0`.
- **Overall risk:** `(provenance_risk * 0.60) + (context_risk * 0.40)` by default (`RiskScoringConfig` validates weights sum to `1.0`).
- **Established-package check (`assess_established_package()`):** Evaluates maturity criteria (`package_exists`, `age >= 365d`, `releases >= 5`, repo present, SHA-256 present).

### `DecisionEngine` (`decision/engine.py`)
Reads default thresholds directly from `config.settings` (`allow_max = 30.0`, `review_max = 70.0`) via `DecisionThresholds` and evaluates risk results into:
- **`ALLOW`**: `overall_risk <= 30.0` (`requires_human_review=False`)
- **`REVIEW`**: `30.0 < overall_risk <= 70.0` (`requires_human_review=True`)
- **`BLOCK`**: `overall_risk > 70.0` or nonexistent public PyPI package (`requires_human_review=False`)

---

## 4.7 Decision Fusion and Safeguards

`FusionPolicy` (`decision/engine.py`) enforces three explicit policy layers:

1. **Nonexistent-package hard-stop:** If `package_exists is False`, `decision` is unconditionally `BLOCK`, even if `overall_risk == 0.0` or all optional safeguards are disabled.
2. **High-provenance-risk safeguard** (`enable_high_provenance_safeguard=True`, `high_provenance_risk_floor=70.0`): If `provenance_risk >= 70.0` and the weighted formula produces `ALLOW`, the decision is elevated to `REVIEW` (`safeguard_triggered=True`). High semantic similarity cannot cancel serious provenance risk.
3. **Optional established-package adjustment** (`enable_established_adjustment=False`, `established_context_discount=0.0`, `established_max_provenance_risk=20.0`): When explicitly enabled, discounts `context_risk` only for packages meeting established criteria *and* low provenance risk. `compare_decisions()` outputs side-by-side `unadjusted` vs. `adjusted` decisions, `risk_delta`, and `decision_changed`.

All four runtime callers (`mcp_server/server.py`, `hooks/pycapta_pre_install.py`, `system_protection/gateway.py`, `vscode-extension/python/pycapta_bridge.py`) explicitly pass `provenance_data=` into `DecisionEngine.evaluate()`.

---

## 4.8 MCP Integration Architecture

`mcp_server/server.py` exposes PyCAPTA over the Model Context Protocol (`stdio` transport) using `FastMCP("PyCAPTA")`:

| MCP Tool | Purpose | Key Security Controls |
| :--- | :--- | :--- |
| `check_package_provenance(package_name, version=None)` | Read-only PyPI metadata inspection | Never installs or executes packages |
| `check_package_context(package_name, task_description)` | Semantic relevance + `context_risk` | Validates non-empty inputs; uses `RiskScorer.calculate_context_risk()` |
| `analyze_package(package_name, task_description, version=None)` | Full assessment returning `decision`, `risk_score`, `assessment_id` | Stores server-side record in bounded `_ASSESSMENT_STORE` (`max=200`, `TTL=900s`) |
| `controlled_install_package(package_name, version, task_description="", assessment_id=None, controlled_venv_dir=None)` | Policy-gated wheel installation | Validates `assessment_id`, canonicalized name, exact version, TTL expiry, stored `BLOCK`; **always runs fresh `analyze_package()`**; returns `APPROVAL_REQUIRED` for `REVIEW` (MCP callers cannot self-approve) |

**Assessment ID validation & expiry:** `_record_assessment()` stores `package_name`, `package_version`, `decision`, `overall_risk`, and `issued_at = time.monotonic()`. In `controlled_install_package()`, empty, unknown, expired (`> 900.0 s`, immediately evicted), name-mismatched (via `canonicalize_name`), version-mismatched, or stored-`BLOCK` IDs are rejected before installation.

---

## 4.9 Controlled Installation Workflow

`ControlledInstaller` (`installer/controlled_installer.py`) enforces strict package-installation gating:

- **Name allowlist:** `validate_package_name()` enforces `^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$` (max length `214`), rejecting flags, spaces, and shell metacharacters.
- **Permission gate (`validate_install_permission()`):** Rejects invalid/missing decisions and `BLOCK` unconditionally (`REJECTED`); requires explicit `human_approved=True` for `REVIEW` (bound to exact package name and version in `install_verified_wheel()`).
- **Verified wheel workflow (`install_verified_wheel()`):**
  1. Selects a compatible **wheel (`.whl`)** from PyPI release metadata — rejects source distributions (`sdist`) to prevent executing `setup.py`/build hooks.
  2. Rejects non-HTTPS download URLs and mismatched filename prefixes.
  3. Downloads into a temporary directory (`tempfile.TemporaryDirectory`), computes local SHA-256, and verifies it against the trusted PyPI hash using constant-time `hmac.compare_digest()`. Missing or mismatched hashes fail closed.
  4. Parses unconditional `Requires-Dist` metadata from the wheel without executing code; if required dependencies are missing from the target venv, stops and returns `MISSING_DEPENDENCIES`.
  5. Invokes `pip` inside the explicitly specified isolated `.pycapta-venv` using argument arrays, **`shell=False`**, configurable `timeout=120s`, **`--no-index`**, and **`--no-deps`**.
  6. Never silently falls back to the system Python interpreter.
  7. Appends sanitized JSONL audit records (`sanitize_log_value()` strips control chars/newlines) to `logs/installation_audit.log`.

---

## 4.10 Agent Automation and Windows Protection

- **Google Antigravity `PreToolUse` Hook** (`.agents/hooks.json` → `hooks/pycapta_pre_install.py`):
  - Tokenizes `run_command` strings safely without executing shell commands; detects `pip`, `pip3`, `python -m pip`, `py -m pip`, `uv pip install`, chained commands, and `-r`/`-e`/URL/local-path bypasses.
  - Fails closed (`{"decision": "deny"}`) on `BLOCK`, bypass flags, or backend/PyPI errors; emits `{"decision": "force_ask"}` for `REVIEW`.
- **Advisory Instructions** (`AGENTS.md`, `.gemini/settings.json`): Instructs MCP-compatible agents without native pre-execution hooks to assess via `analyze_package` and never invoke raw `pip install`. Explicitly advisory unless enforced by the agent runtime.
- **Windows CLI Security Gateway** (`system_protection/gateway.py`, `system_protection/windows_adapters.py`):
  - Supports `audit` (log only), `protected` (block `BLOCK`/bypasses/errors; human prompt for `REVIEW`), and `managed` (direct shell `pip` blocked; must target `.pycapta-venv`).
  - Provides reversible PowerShell `$PROFILE` functions and CMD `doskey` macros (`uninstall_powershell_profile()` rollback supported).

**Explicit Windows limitations & bypass paths:** PowerShell functions and CMD `doskey` macros protect *interactive* shell commands only. They do **not** intercept batch scripts, child subprocesses, direct `python.exe -m pip` calls from external applications, or other package managers (`poetry`, `conda`, `pipx`). OS-level enforcement (e.g., AppLocker/WDAC) is **not** enabled automatically.

---

## 4.11 VS Code Extension Architecture

Located in `vscode-extension/` (packaged as `pycapta-security-guard-0.1.0.vsix`, optional scope per Proposal Section 5.7):

- **Extension Host (TypeScript):** Registers commands, sidebar provider, `BackendService` (spawning Python via `child_process.spawn` with `shell: false`, timeouts, JSON validation, fail-closed errors), workspace manifest scanner (`requirements.txt`, `pyproject.toml`, `Pipfile`, `Pipfile.lock`, `poetry.lock`; flags `setup.py` unsupported without executing it), persistent versioned history storage (`globalStorageUri`), analytics, and CSV-formula-safe export.
- **Python Bridge (`vscode-extension/python/pycapta_bridge.py`):** JSON-over-stdio adapter routing logs to `stderr` so `stdout` carries clean JSON. Reuses the exact Python `PyPIProvenanceAnalyzer`, `ContextAnalyzer`, `RiskScorer`, `DecisionEngine`, and `ControlledInstaller` classes (including batch reuse of a single `ContextAnalyzer` instance).
- **Webview Dashboard:** Dark-first SOC-style UI with strict CSP, HTML escaping for untrusted strings, backend status indicator, scanner, risk breakdown, modal human approval for `REVIEW`, **no override button for `BLOCK`**, MCP status, and history/settings views.

---

## 4.12 Data Flow and Sequence Diagrams

```mermaid
sequenceDiagram
    participant Agent as AI Agent / User
    participant MCP as FastMCP Server
    participant Core as PyCAPTA Core Engine
    participant Human as Human Approver
    participant Inst as ControlledInstaller
    participant Venv as .pycapta-venv

    Agent->>MCP: analyze_package(pkg, task, version)
    MCP->>Core: provenance -> context -> scoring -> decision
    Core-->>MCP: decision + risk_score + reason
    MCP-->>Agent: assessment + assessment_id (TTL 900s)

    Agent->>MCP: controlled_install_package(pkg, version, assessment_id)
    MCP->>MCP: Validate ID, TTL, name, version, stored BLOCK
    MCP->>Core: Fresh analyze_package(pkg, task, version)
    alt decision == BLOCK
        MCP-->>Agent: REJECTED (non-overridable)
    else decision == REVIEW
        MCP-->>Agent: APPROVAL_REQUIRED
        Human->>Inst: Explicit approval bound to pkg + version
    else decision == ALLOW
        MCP->>Inst: install_verified_wheel(...)
        Inst->>Inst: Select .whl, HTTPS download, SHA-256 compare_digest, Requires-Dist check
        Inst->>Venv: pip install --no-index --no-deps (shell=False)
        Inst-->>MCP: INSTALLED + audit log entry
    end
```

---

## 4.13 Security Architecture and Threat Boundaries

- **Trusted boundary:** `config.py`, `decision/`, `installer/controlled_installer.py`, `mcp_server/server.py`, and the human approver (via VS Code modal / interactive prompt).
- **Untrusted inputs:** Candidate package names/versions, PyPI summaries/READMEs, third-party Agent Skills, AI coding agent tool calls, forged/expired `assessment_id` values, download URLs, and workspace manifest files.
- **Explicit non-guarantees:** A virtual environment isolates installed packages, **not** untrusted code execution—it is **not** a complete OS security sandbox. A matching SHA-256 digest proves integrity against PyPI release metadata, **not** that package code is benign.

---

## 4.14 Design Limitations

1. **No universal OS/terminal interception:** External terminals, scripts, and subprocesses bypass interactive shell wrappers and agent hooks.
2. **In-memory MCP assessment store:** `_ASSESSMENT_STORE` (`max=200`, `TTL=900s`) resets on MCP server restart.
3. **Legacy unverified method retained:** `ControlledInstaller.install()` remains for backward compatibility alongside the hardened `install_verified_wheel()`.
4. **Source distributions rejected:** Packages lacking a compatible `.whl` are blocked rather than built from source.
5. **Unimplemented candidate Table 7 features:** Trusted-publisher verification, sudden version-activity bursts, import-to-distribution mapping, and adoption indicators are not yet implemented.
6. **Residual adaptive risk:** Static age/release heuristics do not catch `aged_package_hijack` (`C-052`, `C-053`).
7. **Benchmark evidence scope:** Experimental evaluation uses `220` `synthetic`/`simulated` records (`0` verified real-world records).

---

# Chapter 5: System Implementation

## 5.1 Implementation Environment and Technology Stack

PyCAPTA is implemented and tested on Windows using modular Python 3 and an optional TypeScript VS Code extension:

- **Runtime Environment (verified in workspace):** Windows `NT 10.0.26300.0`, PowerShell `5.1.26100.10248`, Python `3.14.3` (`venv\Scripts\python.exe`), Node `v24.14.1`, npm `11.11.0`, VS Code `1.131.0` (`uv` not installed on the test host).
- **Core Python Dependencies (`requirements.txt`):**
  - HTTP & packaging: `requests>=2.31.0`, `packaging>=24.0`
  - Context / semantic similarity: `sentence-transformers>=3.0.0`, `scikit-learn>=1.5.0`
  - Validation & config: `pydantic>=2.7.0`, `pydantic-settings>=2.2.0`, `python-dotenv>=1.0.0`
  - MCP & CLI output: `mcp>=1.0.0`, `rich>=13.7.0` *(note: `mcp_server/server.py` imports `from fastmcp import FastMCP`, installed in `venv/` — see Section 5.15 consistency note)*
  - Testing: `pytest>=8.0.0`
- **Optional VS Code Extension (`vscode-extension/package.json`):**
  - Extension ID: `pycapta.pycapta-security-guard` (`version: 0.1.0`, `engines.vscode: ^1.90.0`, entry point `./out/src/extension.js`).
  - Built with TypeScript (`tsc`), Node.js `child_process.spawn` (`shell: false`), VS Code Webview API, and Mocha unit tests.

---

## 5.2 Project Structure and Module Organization

```text
pycapta/
├── config.py                     # Centralized Settings & logging setup
├── main.py                       # Initial entry stub
├── provenance/analyzer.py        # PyPIProvenanceAnalyzer (metadata + PEP 740)
├── context/analyzer.py           # ContextAnalyzer (SentenceTransformer cosine sim)
├── decision/
│   ├── scoring.py                # ProvenanceScoringConfig, RiskScorer
│   └── engine.py                 # DecisionThresholds, FusionPolicy, DecisionEngine
├── mcp_server/server.py          # FastMCP stdio server (4 tools + TTL store)
├── installer/controlled_installer.py  # ControlledInstaller (wheel + SHA-256)
├── hooks/pycapta_pre_install.py  # Antigravity PreToolUse hook
├── system_protection/            # CLI gateway + reversible PS/CMD adapters
├── benchmark/                    # P2 dataset, snapshot, splits, baselines, P3 eval
│   ├── data/                     # Immutable v2.0.0 snapshot, .sha256, splits, manifest
│   └── results/                  # tuning/, baselines/, ablation/, final_test/
├── vscode-extension/             # Optional VS Code Security Guard + pycapta_bridge.py
├── tests/                        # 125 Python pytest tests
├── logs/                         # Runtime & sanitized installation audit logs
└── docs/                         # Technical & thesis documentation
```

---

## 5.3 PyPI Provenance Analyzer Implementation

Implemented in `PyPIProvenanceAnalyzer` (`provenance/analyzer.py`):

- `_fetch_package_json(package_name)` queries `{base_url}/{quote(package_name, safe='')}/json`, returning `(payload, exists, error)` while handling HTTP `404` separately from timeouts, connection errors, non-200 status codes, and malformed JSON.
- `_normalize_project_urls()` and `_extract_repository_url()` resolve repository links by priority keys (`repository`, `source`, `source code`, `github`, `gitlab`, `bitbucket`, `code`) and known hosts (`github.com`, `gitlab.com`, `bitbucket.org`, `codeberg.org`, `sr.ht`).
- `_extract_release_metrics()` computes UTC `package_age_days` (earliest upload to `now`), `total_releases`, `latest_release_date`, `release_files`, deduplicated `sha256_hashes`, and inline `provenance` attestation hints.
- `_check_integrity_for_files()` optionally queries PyPI's PEP 740 Integrity API (`/{origin}/integrity/{pkg}/{ver}/{filename}/provenance`) when `check_integrity_api=True`.

Missing metadata never raises an error or marks a package malicious; it is returned safely as `None`, `0`, `{}`, or `[]`.

---

## 5.4 Context Analyzer Implementation

Implemented in `ContextAnalyzer` (`context/analyzer.py`):

- Uses **lazy model loading** (`_get_model()`) so `SentenceTransformer(self.model_name)` (`all-MiniLM-L6-v2` by default) is loaded once and cached. Tests inject a mocked model directly via the constructor (`model=...`).
- `build_package_text(package_metadata)` concatenates non-empty `package_name`, `package_summary`, and `package_description` with newline separators.
- `compute_similarity(task_text, package_text)` computes scikit-learn `cosine_similarity` between the two encoded vectors and clamps floating-point drift to `[-1.0, 1.0]`.
- `analyze(task_description, package_metadata)` validates input types and non-empty strings, catching embedding errors cleanly and returning a structured dictionary.

---

## 5.5 Risk Scoring Implementation

Implemented in `RiskScorer` (`decision/scoring.py`) with immutable dataclasses `ProvenanceScoringConfig` and `RiskScoringConfig`:

- **Core provenance factors (sum = `100.0`):** `package_age` (`30.0`), `release_count` (`25.0`), `repository_url` (`20.0`), `sha256_hashes` (`15.0`), `package_summary` (`10.0`). Missing evidence receives half-weight uncertainty scores (`15.0`, `12.5`, `10.0`, `7.5`, `5.0`).
- **Observe-only P1 signals:** `latest_release_date` recency and `attestation_available` PEP 740 status populate `provenance_signals` with default risk/bonus adjustments of `0.0`.
- **Centralized similarity normalization (`normalize_similarity()`):**

```python
if isinstance(similarity_score, bool) or not isinstance(similarity_score, (int, float)):
    raise ValueError("similarity_score must be a numeric value between -1 and 1.")
score = float(similarity_score)
if not math.isfinite(score) or score < -1.0 or score > 1.0:
    raise ValueError(f"similarity_score must be between -1 and 1, got {similarity_score!r}.")
return max(0.0, score)
```

- **Weighted fusion:** `RiskScoringConfig.__post_init__()` enforces `provenance_weight + context_weight == 1.0` (defaults from `config.py`: `0.60` / `0.40`).

---

## 5.6 Decision Engine and Decision Fusion

Implemented in `DecisionEngine` and `FusionPolicy` (`decision/engine.py`). Default thresholds derive directly from `config.settings` (`allow_max = settings.allow_threshold * 100.0 = 30.0`, `review_max = settings.block_threshold * 100.0 = 70.0`).

**Evaluation pseudocode (`DecisionEngine.evaluate`):**

```text
INPUT: risk_result, package_exists, provenance_data, fusion_policy
VALIDATE risk_result is dict, package_exists is bool, overall_risk in [0, 100]
effective_risk = unadjusted_risk

IF package_exists AND enable_established_adjustment AND discount > 0
   AND provenance_risk <= established_max_provenance_risk AND is_established:
    adjusted_ctx = context_risk * (1 - discount)
    effective_risk = round(provenance_risk * w_p + adjusted_ctx * w_c, 2)

IF NOT package_exists:
    decision = "BLOCK"                      # Nonexistent hard-stop
ELSE IF effective_risk <= allow_max:
    decision = "ALLOW"
ELSE IF effective_risk <= review_max:
    decision = "REVIEW"
ELSE:
    decision = "BLOCK"

IF package_exists AND enable_high_provenance_safeguard
   AND provenance_risk >= high_provenance_risk_floor AND decision == "ALLOW":
    decision = "REVIEW"                     # Safeguard: high context cannot allow risky provenance
    safeguard_triggered = True

RETURN structured decision dict (with unadjusted_overall_risk, adjustment_applied, safeguard_triggered)
```

`compare_decisions()` runs both unadjusted and adjusted policies on the same input to report `decision_changed` and `risk_delta`.

---

## 5.7 Baseline Implementations

Implemented in `benchmark/baselines.py` using a uniform `BaseBaseline` interface (`get_config()`, `evaluate_record()`, `evaluate_dataset()`):

1. `ExistenceOnlyBaseline` — `BLOCK` if `package_exists` is `False`, else `ALLOW`.
2. `NameSimilarityOnlyBaseline` — `difflib.SequenceMatcher` on PEP 503 canonicalized names against static, label-independent `DEFAULT_REFERENCE_PACKAGE_NAMES` (`review_threshold=0.80`, `block_threshold=0.90`).
3. `ProvenanceOnlyBaseline` — `RiskScorer.calculate_provenance_risk()` + `DecisionEngine` thresholds only.
4. `ContextOnlyBaseline` — `RiskScorer.calculate_context_risk()` alone (safeguard disabled for pure baseline).
5. `TfidfKeywordContextBaseline` — stateless pairwise `TfidfVectorizer(stop_words="english", lowercase=True)` + cosine similarity (zero cross-record leakage).
6. `PyCAPTACombinedBaseline` — wraps `RiskScorer` + `DecisionEngine`.

---

## 5.8 MCP Server Implementation

Implemented in `mcp_server/server.py` using `FastMCP("PyCAPTA")` over `stdio` transport:

- **Path bootstrap:** Inserts `_PROJECT_ROOT` into `sys.path` so launching by file path (`fastmcp run mcp_server/server.py`) resolves internal modules.
- **Assessment store:** Bounded `OrderedDict` (`_MAX_STORED_ASSESSMENTS = 200`, `_ASSESSMENT_TTL_SECONDS = 900.0`) recording `package_name`, `package_version`, `decision`, `overall_risk`, and `issued_at = time.monotonic()`.
- **Tools:** `check_package_provenance`, `check_package_context`, `analyze_package`, and `controlled_install_package`.
- **`controlled_install_package` enforcement:** Rejects empty, unknown, expired (evicting stale entries), name-mismatched (`canonicalize_name`), version-mismatched, or stored-`BLOCK` `assessment_id` values; always executes a fresh server-side `analyze_package()`; returns `APPROVAL_REQUIRED` for `REVIEW` (MCP callers cannot self-approve); invokes `ControlledInstaller.install_verified_wheel()` only for `ALLOW`.

---

## 5.9 Controlled Installer Implementation

Implemented in `ControlledInstaller` (`installer/controlled_installer.py`):

- `validate_package_name()` checks a strict PEP 508 allowlist (`_PACKAGE_NAME_PATTERN`, max length `214`).
- `validate_install_permission()` rejects invalid decisions and `BLOCK` unconditionally, and requires `human_approved=True` for `REVIEW`.
- `ensure_controlled_venv()` creates the isolated `.pycapta-venv` safely using `python -m venv` with `shell=False` and list arguments.
- `install_verified_wheel()` enforces:
  1. Exact package name and version binding for `REVIEW` approvals.
  2. Compatible `.whl` selection only (rejecting `sdist`, non-HTTPS URLs, and mismatched filename prefixes).
  3. Temporary directory download (`tempfile.TemporaryDirectory`) and constant-time SHA-256 check (`hmac.compare_digest`).
  4. Unconditional `Requires-Dist` inspection from wheel metadata without executing code; returns `MISSING_DEPENDENCIES` if any dependency is absent.
  5. Subprocess `pip install` using argument arrays, `shell=False`, `timeout=120s`, `--no-index`, and `--no-deps`.
  6. Sanitized JSONL audit logging (`sanitize_log_value()` strips control chars/newlines) to `logs/installation_audit.log`.

---

## 5.10 Agent Automation and Pre-Installation Hook

Implemented in `hooks/pycapta_pre_install.py` and configured in `.agents/hooks.json`, `.agents/mcp_config.json`, and `AGENTS.md`:

- `extract_pip_install_targets()` safely tokenizes command segments (splitting on `&&`, `||`, `;`, `|`, `&`) and detects `pip`, `pip3`, `python -m pip`, `py -m pip`, and `uv pip install`.
- Immediately flags bypass constructs (`-r`, `--requirement`, `-e`, `--editable`, URLs, local archive paths) as errors.
- `evaluate_hook_payload()` reads `lastUserInput` as task context, invokes PyCAPTA assessment (passing `provenance_data=`), fails closed (`{"decision": "deny"}`) on `BLOCK`, bypass flags, or errors, and emits `{"decision": "force_ask"}` for `REVIEW`.
- **Advisory boundary:** `AGENTS.md` and `.gemini/settings.json` are advisory unless the host agent runtime enforces pre-execution hooks.

---

## 5.11 Windows System Protection Gateway

Implemented in `system_protection/gateway.py` and `system_protection/windows_adapters.py`:

- `SystemProtectionGateway` supports three `ENFORCEMENT_MODES`: `audit`, `protected`, and `managed`.
- `record_event()` writes sanitized JSONL events to `logs/system_protection_events.jsonl`.
- `intercept_command()` reuses `extract_pip_install_targets()` and enforces fail-closed blocking in `protected` and `managed` modes.
- Reversible shell adapters install/remove PowerShell `$PROFILE` functions (`install_powershell_profile()` / `uninstall_powershell_profile()`) and generate CMD `doskey` macros (`generate_cmd_macros()`).
- **Honest limitation:** Interactive shell wrappers do not intercept child subprocesses, batch scripts, or external applications.

---

## 5.12 VS Code Extension and Dashboard

Optional UI layer in `vscode-extension/` (`pycapta-security-guard-0.1.0.vsix`):

- Registers 7 commands (`openDashboard`, `scanPackage`, `scanWorkspace`, `installPackage`, `checkBackend`, `checkMcpConnection`, `showMcpTools`) and the `pycapta.securityView` sidebar.
- `pycapta_bridge.py` communicates over JSON stdin/stdout, routes diagnostics to `stderr`, reuses a single `ContextAnalyzer` instance for batch workspace scans (`_handle_analyze_batch`), and calls the exact Python backend classes.
- Provides workspace manifest scanning (`requirements.txt`, `pyproject.toml`, `Pipfile`, `Pipfile.lock`, `poetry.lock`; flags `setup.py` unsupported), strict CSP webview rendering with HTML escaping, modal human approval for `REVIEW`, no override button for `BLOCK`, persistent versioned history, analytics, and CSV-formula-safe export.

---

## 5.13 Logging, History and Configuration Management

- **Central settings (`config.py`):** Frozen dataclass `Settings` defines `pypi_api_base_url`, `request_timeout_seconds=10`, `embedding_model_name="all-MiniLM-L6-v2"`, `provenance_weight=0.6`, `context_weight=0.4`, `allow_threshold=0.30`, `block_threshold=0.70`, and P1 fusion defaults.
- **Logs:** Application log (`logs/pycapta.log`), installation audit log (`logs/installation_audit.log`), hook log (`logs/pycapta_hook.log`), and system protection events (`logs/system_protection_events.jsonl`). All security logs strip newline/control characters via `sanitize_log_value()`.
- **Dataset versioning (`benchmark/snapshot.py`):** Immutable `p2_dataset_v2.0.0.json` + `.sha256` checksum + `manifest.json` + separate `benchmark/results/{tuning,baselines,ablation,final_test}/` directories.
- **Extension history:** Stored via VS Code `ExtensionContext.globalStorageUri` with versioned schema, atomic writes, and partial-corruption recovery.

---

## 5.14 Error Handling and Security Controls

- **Fail-closed defaults:** Network timeouts, PyPI outages, invalid JSON, missing hashes, malformed hook payloads, and backend crashes deny installation.
- **No `shell=True` anywhere:** Both Python `subprocess` calls and Node.js `child_process.spawn` use argument arrays only.
- **Input validation:** Strict package-name regex, canonicalized name comparisons (`packaging.utils.canonicalize_name`), finite range checks for cosine similarity (`[-1, 1]`) and risk scores (`[0, 100]`), and strict boolean checks on `package_exists` / `human_approved`.
- **Verification suite:** `125` Python tests (`pytest -v`, `10.47s`) and `34` VS Code Mocha tests (`npm test`, `714ms`) passing.

---

## 5.15 Implementation Challenges and Solutions

1. **Module import path under `fastmcp run`:** Launching `mcp_server/server.py` by file path failed with `ModuleNotFoundError: No module named 'context'`. *Solution:* Added `_PROJECT_ROOT` to `sys.path` before internal imports.
2. **Windows PowerShell UTF-8 BOM on hook stdin:** `json.loads()` failed on BOM-prefixed stdin in `hooks/pycapta_pre_install.py`. *Solution:* Strip leading `\ufeff` before JSON parsing.
3. **VS Code extension entry-point mismatch:** `package.json` `"main"` originally pointed to `./out/extension.js` instead of TypeScript's compiled output `./out/src/extension.js`. *Solution:* Fixed `"main"` in `vscode-extension/package.json`.
4. **Duplicated cosine similarity clamping across callers:** Negative cosine similarities in `[-1, 0)` were clamped ad-hoc in multiple files (P0 finding). *Solution:* Centralized in `RiskScorer.normalize_similarity()` and removed caller duplication.
5. **Minor Chapter 4–5 consistency observations (reported, not silently altered):**
   - `requirements.txt` lists `mcp>=1.0.0` rather than `fastmcp` explicitly, even though `mcp_server/server.py` imports `from fastmcp import FastMCP` (present in `venv/`).
   - Running `python -m mcp_server.server` or `python -m benchmark.p3_evaluation` emits a benign `runpy` `RuntimeWarning` because package `__init__.py` imports the submodule prior to execution.
   - `main.py` and `README.md` still retain brief initial Step 01 placeholder text relative to the full P0–P3 implementation.

---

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

---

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

---

# References (IEEE Style)

All entries `[1]`–`[18]` below are transcribed verbatim from the authoritative 23-page PyCAPTA project proposal PDF (pp. 21–22). No authors, titles, publication years, DOIs, or URLs were fabricated. Items requiring final manual confirmation against publisher records are noted in [MISSING_INFORMATION.md](MISSING_INFORMATION.md).

- [1] J. Spracklen, R. Wijewickrama, A. H. M. N. Sakib, A. Maiti, B. Viswanath, and M. Jadliwala, "We Have a Package for You! A Comprehensive Analysis of Package Hallucinations by Code Generating LLMs," in *34th USENIX Security Symposium*, 2025, pp. 3687–3706.
- [2] Y. Liu, C.-Y. Hsu, C.-Y. Huang, M. Backes, R. Wen, and C.-M. Yu, "Trust Me, Import This: Dependency Steering Attacks via Malicious Agent Skills," *arXiv:2605.09594*, 2026. *(Preprint — verify venue updates before binding.)*
- [3] C.-Y. Hsu, C.-M. Yu, C.-Y. Huang, and J. Sakuma, "Harmless Yet Harmful: Neutral Prompting Attacks for Stealthy Hallucination Steering in Agent Skills," *arXiv:2605.29354*, 2026. *(Preprint — verify venue updates before binding.)*
- [4] A. Raj and S. Sahu, "Names Can Hurt: Spotting Slopsquatting Risks Caused by Package Name Hallucinations in Local Coding LLMs," *arXiv:2608.23897*, 2026. *(Preprint — verify venue updates before binding.)*
- [5] X. Sun, X. Gao, S. Cao, L. Bo, X. Wu, and K. Huang, "1+1>2: Integrating Deep Code Behaviors with Metadata Features for Malicious PyPI Package Detection," in *Proc. 39th IEEE/ACM Int. Conf. Automated Software Engineering (ASE)*, 2024, pp. 1159–1170, doi: 10.1145/3691620.3695493.
- [6] R. Shariffdeen, B. Hassanshahi, M. Mirchev, A. El Husseini, and A. Roychoudhury, "Detecting Python Malware in the Software Supply Chain with Program Analysis," in *2025 IEEE/ACM 47th Int. Conf. Software Engineering: Software Engineering in Practice (ICSE-SEIP)*, 2025, doi: 10.1109/ICSE-SEIP66354.2025.00024. *(Verify page numbers.)*
- [7] T. Iqbal, G. Wu, Z. Iqbal, M. B. Mahmood, A. Shafique, and W. Guo, "PypiGuard: A novel meta-learning approach for enhanced malicious package detection in PyPI through static-dynamic feature fusion," *Journal of Information Security and Applications*, vol. 90, 104032, 2025, doi: 10.1016/j.jisa.2025.104032.
- [8] W. Guo, C. Liu, M. Kang, Y. Zhang, J. Wu, Z. Xu, V. Sachidananda, and Y. Liu, "Cutting the Gordian Knot: Detecting Malicious PyPI Packages via a Knowledge-Mining Framework," in *35th USENIX Security Symposium*, 2026, pp. 1827–1845.
- [9] S. Park, S. Han, and S. Woo, "Uncovering Similar but Different Packages in PyPI and Potential Security Threats," *Proc. ACM Software Engineering, FSE*, 2026, doi: 10.1145/3808217. *(Verify volume/issue/article number.)*
- [10] S. Pang, Z. Jiang, Y. Yao, Z. Fan, H. Li, and B. Liu, "PYPILINE: Malicious PyPI Package Detection via Suspicious API Knowledge and Agent Workflow," *arXiv:2606.19063*, 2026. *(Preprint — verify venue updates before binding.)*
- [11] B. Li, H. Quan, J. Wang, P. Liu, H. Cai, Y. Miao, Y. Yang, and L. Li, "Neural Library Recommendation by Embedding Project-Library Knowledge Graph," *IEEE Transactions on Software Engineering*, vol. 50, no. 6, pp. 1620–1638, 2024, doi: 10.1109/TSE.2024.3393504.
- [12] S. Farshidi, A. Saberhabibi, B. Eskafi, N. Nikfarjam, S. Eskandari, S. Jansen, M. R. V. Chaudron, and B. Tekinerdogan, "Empirical Evaluation of AI-Assisted Software Package Selection: A Knowledge Graph Approach," *arXiv:2508.05693*, 2025. *(Preprint — verify venue updates before binding.)*
- [13] W. Guo, Z. Xu, C. Liu, C. Huang, Y. Fang, and Y. Liu, "An Empirical Study of Malicious Code in PyPI Ecosystem," in *38th IEEE/ACM Int. Conf. Automated Software Engineering (ASE)*, 2023, doi: 10.1109/ASE56229.2023.00135. *(Verify page numbers.)*
- [14] S. T. Mehedi, C. Islam, G. Ramachandran, and R. Jurdak, "DySec: A Machine Learning-Based Dynamic Analysis for Detecting Malicious Packages in PyPI Ecosystem," *IEEE Transactions on Information Forensics and Security*, vol. 21, pp. 1316–1331, 2026, doi: 10.1109/TIFS.2026.3654388.
- [15] Python Package Index (PyPI), "Introduction to Attestations," PyPI Documentation. [Online]. Available: https://docs.pypi.org/attestations/. Accessed: Oct. 23, 2026.
- [16] W. Woodruff, F. Tuesca, and D. Ingram, "PEP 740 - Index support for digital attestations," Python Enhancement Proposals, 2024. [Online]. Available: https://peps.python.org/pep-0740/. Accessed: Oct. 23, 2026.
- [17] Supply-chain Levels for Software Artifacts (SLSA), "Provenance," SLSA Specification v1.2. [Online]. Available: https://slsa.dev/spec/v1.2/provenance. Accessed: Oct. 23, 2026.
- [18] Python Package Index (PyPI), "JSON API," PyPI Documentation. [Online]. Available: https://docs.pypi.org/api/json/. Accessed: Oct. 23, 2026.

## Unresolved Optional References (Manual Verification Required)

The following foundational sources are referenced conceptually in the thesis text but are **not** assigned fabricated bibliographic entries here; supply verified IEEE entries before final binding if required by your university:
- Primary citation for **dependency confusion** attacks.
- Primary citations for **Sentence-BERT / `all-MiniLM-L6-v2`**, **TF-IDF**, **Wilson score confidence intervals**, **McNemar's test**, and **Holm-Bonferroni correction**.
- Official specifications for **PEP 503**, **PEP 440**, and the **Model Context Protocol (MCP)**.

---

# Appendices

## Appendix A: Original Research Objectives and Questions (Proposal Section 4)

**Aim:** The aim of this study is to develop and experimentally evaluate PyCAPTA, a context- and provenance-aware pre-installation trust assessment mechanism for identifying suspicious PyPI dependency selections made by autonomous AI coding agents.

**Objectives:**
1. To review and compare existing research on package hallucination, slopsquatting, dependency steering, malicious PyPI packages, software supply-chain provenance, and context-aware Python package selection.
2. To identify PyPI provenance and ecosystem features that can help assess the trustworthiness of an AI-selected dependency before installation.
3. To develop a method that measures the semantic alignment between the developer's task and the selected PyPI package using package descriptions and available documentation.
4. To design and implement a PyCAPTA decision mechanism that combines provenance-based risk and contextual-alignment risk to produce ALLOW, REVIEW/WARN, or BLOCK decisions.
5. To evaluate PyCAPTA against simpler baseline defenses using controlled legitimate, hallucinated, slopsquatting, and dependency-steering scenarios.

**Research Questions:**
- **RQ1:** How effectively can PyPI provenance and ecosystem-level features distinguish suspicious AI-selected dependencies from legitimate dependencies?
- **RQ2:** How accurately can task-to-package semantic alignment identify dependencies that are inappropriate for the developer's requested task?
- **RQ3:** Does combining provenance-based trust and contextual alignment improve detection compared with existence-only, provenance-only, and context-only approaches?
- **RQ4:** What security-usability trade-offs appear when PyCAPTA is applied before installation, especially for new but legitimate PyPI packages?

---

## Appendix B: System Architecture and Workflow Diagrams

```mermaid
flowchart LR
    U["AI Coding Agent / Developer"] --> G["MCP Server / PreToolUse Hook /\nVS Code Bridge / Windows Gateway"]
    G --> P["PyPIProvenanceAnalyzer"]
    G --> C["ContextAnalyzer"]
    P --> R["RiskScorer (0.60 / 0.40 default)"]
    C --> R
    R --> D["DecisionEngine + FusionPolicy"]
    D -->|BLOCK| X["REJECTED (non-overridable)"]
    D -->|REVIEW| H["APPROVAL_REQUIRED (explicit human)"]
    D -->|ALLOW| I["ControlledInstaller (wheel + SHA-256)"]
    I --> V[".pycapta-venv (--no-index --no-deps)"]
```

---

## Appendix C: Risk Scoring and Decision Rules (`config.py`, `decision/`)

- **Provenance risk factors (sum = `100.0`):**
  - `package_age_days` (max `30.0`): `>=365`: `0.0`; `>=90`: `10.0`; `>=30`: `20.0`; `<30`: `30.0`; missing: `15.0`
  - `total_releases` (max `25.0`): `>=5`: `0.0`; `>=2`: `12.0`; `1`: `25.0`; missing: `12.5`
  - `repository_url` (max `20.0`): present: `0.0`; missing: `10.0`
  - `sha256_hashes` (max `15.0`): present: `0.0`; missing: `7.5`
  - `package_summary` (max `10.0`): present: `0.0`; missing: `5.0`
  - Optional observe-only signals (`latest_release_date`, `attestation_available`): default adjustment `0.0`.
- **Context risk:** `(1.0 - max(0.0, similarity_score)) * 100.0` (input validated finite in `[-1.0, 1.0]`).
- **Default fusion:** `overall_risk = 0.60 * provenance_risk + 0.40 * context_risk`.
- **Decision rules:** `package_exists == False` → `BLOCK`; `<= 30.0` → `ALLOW`; `(30.0, 70.0]` → `REVIEW`; `> 70.0` → `BLOCK`.
- **Safeguard:** `provenance_risk >= 70.0` elevates `ALLOW` to `REVIEW`.

---

## Appendix D: Benchmark Dataset and Experimental Configuration

- **Snapshot:** `benchmark/data/p2_dataset_v2.0.0.json` (`220` records, version `2.0.0`)
- **SHA-256:** `052118de1e8a68fa24331b7dfd14dbe9bc4e65210ced3e6a748d0fe780eaade8`
- **Groups:** `A=60` (`synthetic`), `B=50` (`synthetic`), `C=55` (`simulated`), `D=55` (`simulated`)
- **Evidence sources:** `110 synthetic`, `110 simulated`, **`0 verified`**
- **Splits (`seed=42`):** `train=132`, `val=45`, `test=43` (`UNKNOWN=5`: `D-006`, `D-015`, `D-016`, `D-017`, `D-022`)
- **Result artifacts:** `benchmark/results/{tuning,baselines,ablation,final_test}/*.json`

---

## Appendix E: Additional Evaluation Tables and Statistical Results

- **Validation `young_legitimate` records (`n=5`):** `A-036`, `A-042`, `A-045`, `A-054`, `A-058` (`BENIGN` + `expected_decision=REVIEW`).
- **Residual test FNs (`n=2`):** `C-052` (`aged-http-pool-sim`), `C-053` (`aged-csv-parser-sim`), both `overall_risk=15.75` (`ALLOW`).
- **Holm-Bonferroni McNemar (`m=5`, `n=38`, `α=0.05`):**
  - `name_similarity_only`: `b=20, c=0, p_raw=0.000002, p_holm=0.000010` (Significant)
  - `tfidf_keyword_context`: `b=16, c=0, p_raw=0.000031, p_holm=0.000124` (Significant)
  - `existence_only`: `b=14, c=0, p_raw=0.000122, p_holm=0.000366` (Significant)
  - `context_only`: `b=6, c=0, p_raw=0.031250, p_holm=0.062500` (Not significant)
  - `provenance_only`: `b=6, c=0, p_raw=0.031250, p_holm=0.062500` (Not significant)

---

## Appendix F: Security Testing and Validation Evidence

- **Python test suite:** `.\venv\Scripts\python.exe -m pytest -v` → **`128 passed in 6.83s`**, `0` failed, `0` skipped.
- **VS Code extension suite:** `npm run compile && npm test` → `tsc` exit `0`; Mocha **`34 passing (323ms)`**, `0` failed.
- **Verified security controls (live & mocked tests):**
  - `BLOCK` override attempt with `human_approved=True` → `REJECTED`.
  - `REVIEW` without human approval → `APPROVAL_REQUIRED`.
  - Forged, mismatched-version, and expired (`> 900 s`) `assessment_id` → `REJECTED`.
  - Injection package name (`requests; rm -rf /`) → `REJECTED`.
  - Missing/mismatched SHA-256 digest → prevents installation.
  - Authoritative PyPI `info["version"]` resolution verified live on `requests` (`2.34.2`).

---

## Appendix G: Selected Implementation Snippets

**Authoritative version validation (`mcp_server/server.py`):**

```python
def _validate_version_string(raw_version: Any) -> str | None:
    if not isinstance(raw_version, str):
        return None
    cleaned = raw_version.strip()
    if not cleaned:
        return None
    try:
        Version(cleaned)
    except InvalidVersion:
        return None
    return cleaned

def _resolve_latest_version(
    provenance_data: dict[str, Any],
    requested_version: str | None = None,
) -> str | None:
    if requested_version is not None:
        return _validate_version_string(requested_version)
    return _validate_version_string(provenance_data.get("package_version"))
```

---

## Appendix H: User Demonstration Guide (Safe Assessment-Only)

1. **Open the dashboard:** Launch VS Code on `C:\Users\Viboothi\Downloads\pycapta` (or configure `pycapta.backendPath` and `pycapta.pythonPath`), then run **`PyCAPTA: Open Security Dashboard`**.
2. **Test `ALLOW`:** Package `requests`, Task `Make HTTP GET and POST requests to a REST API.`
3. **Test `REVIEW`:** Package `pygame`, Task `Connect to a PostgreSQL database and run migrations.`
4. **Test `BLOCK`:** Package `pycapta-demo-nonexistent-pkg-999999`, Task `Parse JSON data quickly in Python.`
5. **Check MCP Status:** Click **`Check MCP Connection`** in the **AI Agent Integration** panel to inspect the 4 registered MCP tools.
6. **Reproduce P3 evaluation:** `.\venv\Scripts\python.exe -m benchmark.p3_evaluation`.
