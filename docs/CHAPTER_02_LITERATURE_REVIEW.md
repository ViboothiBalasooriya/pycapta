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
