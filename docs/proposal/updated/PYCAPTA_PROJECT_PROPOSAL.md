# PROJECT PROPOSAL

**PYCAPTA: A CONTEXT- AND PROVENANCE-AWARE PRE-INSTALLATION TRUST ASSESSMENT FRAMEWORK FOR PYPI DEPENDENCIES SELECTED BY AUTONOMOUS AI CODING AGENTS**

**PyCAPTA**

| Name | Registration Number | Index Number |
| :--- | :--- | :--- |
| [Team Member 1] | [Registration No.] | [Index No.] |
| [Team Member 2] | [Registration No.] | [Index No.] |
| [Team Member 3] | [Registration No.] | [Index No.] |
| [Team Member 4] | [Registration No.] | [Index No.] |
| [Team Member 5] | [Registration No.] | [Index No.] |

Supervised By: [Supervisor Name and Title]

Faculty of Applied Sciences  
Rajarata University of Sri Lanka  
Batch: [Enter Batch]

---

## Table of Contents

1. Introduction
2. Literature Review
   - 2.1 Literature Search Approach
   - 2.2 Package Hallucination and Slopsquatting
   - 2.3 Dependency Steering and Agent Manipulation
   - 2.4 Malicious PyPI Package Detection
   - 2.5 Package Provenance and Trust Evidence
   - 2.6 Context-Aware Python Package Selection
   - 2.7 Existing Pre-Installation Defenses
   - 2.8 Comparative Analysis of Existing Approaches
   - 2.9 Research Gaps
3. Problem Statement
4. Aim
   - 4.1 Objectives
   - 4.2 Research Questions
5. Proposed Method
   - 5.1 Provenance and Trust Analyzer
   - 5.2 Context Alignment Analyzer
   - 5.3 Decision Fusion
   - 5.4 MCP-Based Implementation Architecture
   - 5.5 System Components and Data Flow
   - 5.6 Installation Enforcement and Bypass Resistance
   - 5.7 Implementation Scope and Development Order
6. Methodology
   - 6.1 Research Design
   - 6.2 Data Collection and Scenario Construction
   - 6.3 Provenance Feature Extraction
   - 6.4 Context Alignment Method
   - 6.5 Baseline Methods
   - 6.6 Experimental Procedure
   - 6.7 Evaluation Measurement
   - 6.8 Safety and Ethical Considerations
   - 6.9 MCP Integration and Enforcement Evaluation
   - 6.10 MCP-Related Safety and Reproducibility
7. Project Timeline
8. Significance
   - 8.1 Technical Significance
   - 8.2 Research Significance
   - 8.3 Practical and Economic Significance
9. Required Resources
10. Limitations and Delimitations
11. Expected Contributions
12. References
13. Signature Page

---

## 1. Introduction

Software development is changing quickly because AI coding tools can now do more than suggest a few lines of code. Modern coding agents can create files, run terminal commands, select third-party packages, and write installation commands. This saves time for developers, but it also gives the agent more control over software supply-chain decisions. When an agent chooses a dependency, the developer may accept the choice without checking the package in detail. For that reason, dependency selection by an AI coding agent is becoming an important security point.

Python developers usually install third-party packages from the Python Package Index (PyPI). PyPI makes it easy to reuse existing software, but an open package ecosystem also creates security risks. Previous research has shown that malicious packages can appear in PyPI and can use techniques such as information stealing, command execution, code obfuscation, or imitation of well-known packages [13]. More recent work also shows that packages can copy or closely replicate popular projects, which can confuse developers and create another path for vulnerable or malicious code [9].

A new risk appears when AI-generated code recommends package names. Spracklen et al. studied package hallucinations across 16 code-generating large language models and 576,000 generated code samples. They found that package hallucination is a persistent problem and reported 205,474 unique hallucinated package names [1]. A package hallucination happens when an AI model recommends a dependency that does not actually exist. If an attacker notices a package name that is repeatedly hallucinated and registers that name, the mistake can become a supply-chain attack. This attack idea is often called *slopsquatting*. The problem is not limited to accidental hallucination. Liu et al. introduced *Dependency Steering*, where a malicious persistent Skill can influence a coding agent to select an attacker-controlled package during an otherwise normal programming task [2]. Hsu et al. later showed that even neutral-looking instructions can increase package hallucination and package-installation behaviour without directly asking for a malicious package [3]. These studies show that the package selected by a coding agent should not be trusted only because the agent appears confident or because the package name looks reasonable.

```mermaid
flowchart LR
    A["Developer gives a coding task"] --> B["AI coding agent selects a package"]
    B --> C["Hallucinated, steered or low-trust name"]
    C --> D["Attacker-controlled package on PyPI"]
    D --> E["pip install without independent check"]
    E --> F["Supply-chain compromise"]
```

*Figure 1: Threat path that motivates PyCAPTA*

Checking only whether a package exists on PyPI is also not enough. Raj and Sahu proposed a two-layer detector that first checks PyPI existence and then uses package-name and metadata features [4]. Their results are important because about half of the flagged hallucinations in their experiments were names that were already registered on PyPI. This means that a simple existence check can pass a suspicious package if the name is already occupied by a low-quality or attacker-controlled project. At the same time, the PyPI ecosystem already provides useful trust evidence. PyPI exposes package metadata and release information through its APIs [18]. PyPI also supports digital attestations under PEP 740, which can provide verifiable information about the publisher and the origin of a release file [15], [16]. SLSA defines provenance as verifiable information about where, when, and how a software artifact was produced [17].

Package security alone is still not the full problem. A package can be legitimate but unnecessary or unsuitable for the developer's actual task. Research on Python library recommendation shows that project context can improve package recommendations. PyRec uses project–library relationships and contextual information to recommend Python libraries [11]. PySelect also combines package evidence with user intent and reports better support for context-aware Python package selection than simple popularity-based choices [12]. This motivates a second question: *does the selected package make sense for what the developer asked the coding agent to do?*

This proposal presents **PyCAPTA** (*PyPI Context-Aware Provenance Trust Assessment*), a pre-installation trust assessment layer for PyPI dependencies selected by autonomous AI coding agents. PyCAPTA does not replace PyPI or act as a general malware scanner. Before a selected package is installed, the system collects package provenance and ecosystem trust signals, measures how well the package matches the developer's task, and combines these results into an `ALLOW`, `REVIEW/WARN`, or `BLOCK` decision. *(Updated status: the core framework, supporting MCP/hook/installer/IDE/Windows integrations, and controlled P2/P3 offline benchmark evaluation have been implemented and tested, with real-world verified dataset validation remaining future work.)*

---

## 2. Literature Review

The literature review was organized around the exact parts of the PyCAPTA problem instead of summarizing papers one by one. Searches were carried out using Google Scholar, IEEE Xplore, ACM Digital Library, ScienceDirect, USENIX, arXiv, and official Python/PyPI documentation. The main search areas were AI coding agents, package hallucination, slopsquatting, dependency steering, malicious PyPI package detection, package provenance, and context-aware Python package selection. Recent work from 2024 to 2026 was given priority because AI coding-agent security is changing quickly. Older work was kept when it provided important PyPI security background.

### 2.1 Literature Search Approach

The search process used combinations of keywords such as `"package hallucination LLM"`, `"slopsquatting PyPI"`, `"dependency steering coding agent"`, `"malicious PyPI package detection"`, `"PyPI provenance"`, `"Python library recommendation"`, and `"task package similarity"`. Papers were kept when they directly addressed one or more parts of the research problem and explained their method or experimental evidence clearly. Official PyPI, Python packaging, and SLSA documentation was used only for technical definitions and available provenance/metadata mechanisms.

The core literature covers four evidence areas: (1) package hallucination and slopsquatting, (2) active manipulation of coding agents through persistent instructions or Skills, (3) malicious PyPI package detection using metadata, static, dynamic, or semantic analysis, and (4) package recommendation and contextual package selection.

### 2.2 Package Hallucination and Slopsquatting

Spracklen et al. performed a large-scale study using 16 commercial and open-source LLMs, two prompt datasets, and Python and JavaScript code [1]. They produced 576,000 code samples and found 205,474 unique nonexistent package recommendations. Their study showed that package hallucination is repeatable, creating opportunities for attackers to register hallucinated names before a developer or agent installs them. Mitigation methods such as retrieval, self-refinement, and fine-tuning reduced hallucination at generation time, but did not remove the need for an independent check at installation time [1].

Raj and Sahu moved closer to the PyCAPTA problem by proposing a detector for slopsquatting risks in local coding LLMs [4]. Their first layer checks PyPI existence, and their second layer uses a Random Forest classifier with ten package-name and PyPI metadata features inside a LangGraph workflow. Across 300 prompts, the workflow produced hallucination-free code in 76% of runs [4]. Many suspicious names already existed on PyPI, confirming that existence alone is not reliable; however, the approach does not fully test task-to-package appropriateness.

**Table 1: Package hallucination and slopsquatting studies related to PyCAPTA**

| Study | Main focus | Main method | Important result | Remaining issue for PyCAPTA |
| :--- | :--- | :--- | :--- | :--- |
| Spracklen et al. [1] | Package hallucination | Large-scale LLM experiment | 205,474 unique names | No combined pre-install trust + task check |
| Raj & Sahu [4] | Slopsquatting defense | Existence + RF metadata | 76% hallucination-free | Limited task alignment; metadata can be manipulated |

### 2.3 Dependency Steering and Agent Manipulation

Liu et al. introduced *Dependency Steering*, an attack where a malicious persistent Skill changes a coding agent's package choices while keeping the Skill's apparent purpose similar to the original [2]. The attack does not require changing model weights, training data, or the user's direct prompt. Hsu et al. studied a related stealthy attack called *Neutral Prompting Attack* [3], where neutral-looking instructions encourage behaviour that increases package hallucination and `pip install` rates while evading static Skill scanners and LLM-based auditors. These studies support verifying the final dependency decision independently rather than trusting the coding agent's internal reasoning.

**Table 2: Agent manipulation studies related to dependency selection**

| Study | Attack type | What is manipulated? | Why it matters to PyCAPTA |
| :--- | :--- | :--- | :--- |
| Liu et al. [2] | Dependency Steering | Persistent agent Skill | Shows that dependency selection can be actively controlled by an attacker |
| Hsu et al. [3] | Neutral Prompting Attack | Benign-looking persistent instructions | Shows that even subtle instructions can increase unsafe dependency behaviour |

### 2.4 Malicious PyPI Package Detection

Guo et al. carried out an empirical study of malicious code in PyPI, building a multi-source dataset showing that information stealing and command execution are common [13]. Sun et al. proposed *Ea4mp*, combining deep code-behaviour features with metadata via a fine-tuned BERT model, discovering 119 previously unknown malicious packages from 46,573 newly uploaded packages [5]. Shariffdeen et al. proposed *HERCULE*, an inter-package program analysis method achieving `F1=0.949` and identifying malicious packages removed by PyPI [6]. Iqbal et al. (*PypiGuard*) combined static metadata and dynamic API-call behaviour using meta-learning [7]. More recent 2026 work includes *PyGuard* [8] (99.50% accuracy, 2 false positives, 219 previously unknown malicious packages), *PYPILINE* [10] (96.7% precision, 99.6% recall, 98.1% F1), and *DySec* [14] (96% accuracy, `<0.5 s` model inference after feature extraction). Most of these methods answer *"Is this package malicious?"* rather than *"Should this AI-selected package be trusted and installed for this developer task?"*

**Table 3: Selected malicious PyPI package detection approaches**

| Approach | Evidence used | Reported strength | Limitation for PyCAPTA use |
| :--- | :--- | :--- | :--- |
| Ea4mp [5] | Code behaviour + metadata | Improved precision/recall; real-world discoveries | No task-to-package relevance |
| HERCULE [6] | Program/inter-package analysis | F1 = 0.949; lower false positives | Heavier malware analysis; not agent-selection focused |
| PypiGuard [7] | Static + dynamic features | Hybrid evidence for PyPI malware | Requires deeper execution/analysis |
| PyGuard [8] | Behaviour knowledge + semantic reasoning | 99.50% accuracy; very low false positives | Malware classification, not developer-task alignment |
| PYPILINE [10] | Suspicious API knowledge + agent workflow | F1 = 98.1% | Package code analysis after package is obtained |
| DySec [14] | Dynamic runtime behaviour | 96% accuracy; practical inference latency | Needs isolated execution; later than pure pre-install trust |

### 2.5 Package Provenance and Trust Evidence

SLSA defines provenance as verifiable information that can track an artifact back through its software supply chain [17]. In Python, PEP 740 introduced index support for digital attestations [16], binding release files to cryptographic digests and publishing identities such as trusted publishing workflows [15]. PyPI's JSON API also provides project metadata, release lists, distribution files, hashes, and project links [18]. Park et al. studied package replication across around one-third of PyPI (~200,000 packages) [9], finding replicated popular, vulnerable, and malicious packages and demonstrating why trust cannot rely on a single feature such as existence or popularity.

### 2.6 Context-Aware Python Package Selection

Li et al. proposed *PyRec*, a Python library recommendation method using a project–library knowledge graph (12,421 projects, 963 libraries, 121,474 library-use records, 73,277 contextual records), showing context improves recommendations [11]. Farshidi et al. proposed *PySelect*, combining metadata, usage trends, vulnerability info, developer sentiment, and interpreted user intent across 798,669 Python scripts from 16,887 repositories [12]. PyCAPTA adapts this concept from recommendation to pre-installation security by measuring whether the selected package matches the developer's original task description.

### 2.7 Existing Pre-Installation Defenses

Existing defenses span existence checks (fail once an attacker registers the name), name-similarity checks (miss non-lookalike hallucinated names), metadata classifiers (metadata may be incomplete or spoofed), strict allowlists (reduce flexibility for new legitimate packages), and deeper static/dynamic malware analysis (require source retrieval, sandbox execution, or higher compute) [5]–[8], [10], [14]. PyCAPTA focuses on a lighter first-line gate before installation.

### 2.8 Comparative Analysis of Existing Approaches

**Table 4: Comparison of existing work and the PyCAPTA framework**

| Study / approach | PyPI focus | Hallucination | Steering | Provenance | Task context | Pre-install trust decision |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Spracklen et al. [1] | Partial | Yes | No | Limited | No | No |
| Liu et al. [2] | Partial | Yes | Yes | No | No | No |
| Raj & Sahu [4] | Yes | Yes | No | Metadata | Limited | Yes |
| Ea4mp [5] | Yes | No | No | Metadata + code | No | Package detection |
| HERCULE [6] | Python/PyPI | No | No | Program analysis | No | Package detection |
| PyGuard [8] | Yes | No | No | Behaviour + semantics | No | Package detection |
| PyRec [11] | Python | No | No | No | Yes | Recommendation |
| PySelect [12] | Python/PyPI | No | No | Quality evidence | Yes | Recommendation |
| **PyCAPTA (implemented; offline-evaluated)** | **Yes** | **Yes (synthetic)** | **Yes (simulated)** | **Yes (metadata + PEP 740 hint)** | **Yes (embeddings)** | **Yes (`ALLOW`/`REVIEW`/`BLOCK`)** |

### 2.9 Research Gaps

Five research gaps motivate PyCAPTA:

1. **Gap 1 – Coverage gap:** Agent hallucination/steering studies and PyPI malware studies are studied separately.
2. **Gap 2 – Integration gap:** Package provenance/ecosystem trust and task-to-package contextual relevance are rarely combined.
3. **Gap 3 – Decision-point gap:** Limited lightweight pre-installation trust gates sit between an AI coding agent and `pip`.
4. **Gap 4 – Context gap:** Security tools rarely ask whether a real package matches the developer's actual task.
5. **Gap 5 – Evaluation gap:** No widely used PyPI benchmark unites legitimate, hallucinated, simulated slopsquatting, and dependency-steering scenarios while measuring false positives, false negatives, latency, and young legitimate package friction.

**Table 5: Research gaps and PyCAPTA's response**

| Research gap | Why it matters | How PyCAPTA addresses it |
| :--- | :--- | :--- |
| 1. Coverage | Agent threats and PyPI security are studied separately | Evaluates agent-selected PyPI dependencies in one workflow |
| 2. Integration | Trust/provenance and task relevance are rarely combined | Fuses provenance risk with context risk |
| 3. Decision point | Existing tools act at generation time or post-retrieval | Places a lightweight gate before `pip` installation |
| 4. Context | A real package can still be unrelated to the task | Measures developer-task to package semantic alignment |
| 5. Evaluation | No common benchmark covers all four scenario types | Provides an immutable 220-record benchmark (`v2.0.0`, `synthetic`/`simulated`) and 6-baseline comparison |

---

## 3. Problem Statement

Autonomous AI coding agents can select and install third-party Python packages as part of normal development tasks. Existing research shows that these agents can hallucinate package names [1], can be deliberately steered toward attacker-controlled dependencies [2], and can be influenced by neutral-looking persistent instructions [3]. At the same time, PyPI contains malicious, replicated, and low-trust packages that may look legitimate at first inspection [5], [9], [13]. Simple existence checks cannot solve the problem because a suspicious name may already be registered [4]. Deeper malware-analysis tools provide useful package-level protection, but they mainly classify package behaviour and do not consider whether the package matches the developer's requested task. Therefore, there is a need for a PyPI-focused pre-installation trust mechanism that evaluates both package provenance/ecosystem evidence and task-to-package contextual relevance before an autonomous coding agent is allowed to install the dependency.

---

## 4. Aim

The aim of this study is to develop and experimentally evaluate PyCAPTA, a context- and provenance-aware pre-installation trust assessment mechanism for identifying suspicious PyPI dependency selections made by autonomous AI coding agents.

### 4.1 Objectives

1. To review and compare existing research on package hallucination, slopsquatting, dependency steering, malicious PyPI packages, software supply-chain provenance, and context-aware Python package selection.
2. To identify PyPI provenance and ecosystem features that can help assess the trustworthiness of an AI-selected dependency before installation.
3. To develop a method that measures the semantic alignment between the developer's task and the selected PyPI package using package descriptions and available documentation.
4. To design and implement a PyCAPTA decision mechanism that combines provenance-based risk and contextual-alignment risk to produce ALLOW, REVIEW/WARN, or BLOCK decisions.
5. To evaluate PyCAPTA against simpler baseline defenses using controlled legitimate, hallucinated, slopsquatting, and dependency-steering scenarios.

### 4.2 Research Questions

1. **RQ1:** How effectively can PyPI provenance and ecosystem-level features distinguish suspicious AI-selected dependencies from legitimate dependencies?
2. **RQ2:** How accurately can task-to-package semantic alignment identify dependencies that are inappropriate for the developer's requested task?
3. **RQ3:** Does combining provenance-based trust and contextual alignment improve detection compared with existence-only, provenance-only, and context-only approaches?
4. **RQ4:** What security-usability trade-offs appear when PyCAPTA is applied before installation, especially for new but legitimate PyPI packages?

---

## 5. Proposed Method

PyCAPTA sits between the AI coding agent and package installation. It does not stop an agent from writing code; it evaluates dependencies before installation and returns `ALLOW`, `REVIEW/WARN`, or `BLOCK`.

```mermaid
flowchart LR
    A["AI coding agent proposes package"] --> B["PyCAPTA MCP server / hook / bridge"]
    B --> C["Provenance and context analyzers"]
    C --> D["Risk scoring (weighted fusion)"]
    D --> E["Decision engine: ALLOW / REVIEW / BLOCK"]
    E --> F["Controlled installer (approved only)"]
```

*Figure 2: PyCAPTA pre-installation trust assessment architecture (implemented)*

### 5.1 Provenance and Trust Analyzer

Implemented as `PyPIProvenanceAnalyzer` (`provenance/analyzer.py`), the analyzer queries the official PyPI JSON API [18] (`requests`, configurable `10 s` default timeout) without installing or executing target packages. It extracts `package_exists`, authoritative `package_version` (`info["version"]`, verified live on `requests` as `2.34.2`), `package_name`, `package_summary`, `package_description`, UTC `package_age_days`, `total_releases`, `latest_release_date`, `project_urls`, prioritized `repository_url`, `release_files`, deduplicated `sha256_hashes`, and optional PEP 740 `attestation_available` [15], [16]. Missing metadata is treated as uncertainty (`None`/empty), not proof of malice.

### 5.2 Context Alignment Analyzer

Implemented as `ContextAnalyzer` (`context/analyzer.py`), it lazily loads `all-MiniLM-L6-v2` (Sentence Transformers) and computes scikit-learn cosine similarity between the developer's original task and `package_name + package_summary + package_description`. Similarity normalization is centralized in `RiskScorer.normalize_similarity()` (validating finite values in `[-1.0, 1.0]` and mapping `[-1.0, 0.0)` to `0.0`). A stateless pairwise TF-IDF baseline (`TfidfKeywordContextBaseline`) is implemented in `benchmark/baselines.py`.

### 5.3 Decision Fusion

Implemented in `RiskScorer` (`decision/scoring.py`) and `DecisionEngine` + `FusionPolicy` (`decision/engine.py`), with centralized defaults in `config.py`:

$$\text{Final Risk} = w_1 \times \text{Provenance Risk} + w_2 \times \text{Context Risk}$$

- **Runtime defaults (`config.py`, unchanged):** `w_1 = 0.60`, `w_2 = 0.40`, `ALLOW <= 30.0`, `REVIEW ∈ (30.0, 70.0]`, `BLOCK > 70.0`.
- **Hard rule:** Nonexistent public PyPI packages always return `BLOCK` regardless of context score.
- **High-provenance-risk safeguard:** When `provenance_risk >= 70.0`, `ALLOW` is elevated to `REVIEW` so crafted descriptions cannot cancel serious provenance risk.
- **Optional established-package adjustment:** Implemented (`FusionPolicy`, `compare_decisions()`), disabled by default (`enable_established_adjustment=False`), and rejected by validation tuning.
- **Validation-selected operating point (P3 evaluation only):** `w_1 = 0.50`, `w_2 = 0.50`, `ALLOW <= 30.0`, `REVIEW <= 70.0`, `enable_established_adjustment = False`.

### 5.4 MCP-Based Implementation Architecture

Implemented as a `FastMCP("PyCAPTA")` `stdio` server (`mcp_server/server.py`). While the original proposal suggested two logical tools (`assess_package`, `install_approved_package`), the implemented server exposes four tools:
1. `analyze_package(package_name, task_description, version=None)`
2. `controlled_install_package(package_name, version, task_description="", assessment_id=None, controlled_venv_dir=None)`
3. `check_package_provenance(package_name, version=None)`
4. `check_package_context(package_name, task_description)`

Server-issued `assessment_id` tokens are validated against a bounded store (`max=200`, `TTL=900s`), canonicalized package name, exact version, and stored `BLOCK` state, followed by a fresh server-side reassessment. MCP callers cannot self-approve `REVIEW` packages.

### 5.5 System Components and Data Flow

All seven proposed components are implemented:
1. MCP Server / Agent Interface (`mcp_server/server.py`)
2. Provenance Engine (`provenance/analyzer.py`)
3. Context Analysis Engine (`context/analyzer.py`)
4. Risk Scoring Engine (`decision/scoring.py`)
5. Decision Engine (`decision/engine.py`)
6. Controlled Installation / Enforcement Layer (`installer/controlled_installer.py`)
7. Optional User Interface — VS Code Security Guard extension (`vscode-extension/`, `pycapta-security-guard-0.1.0.vsix`)

### 5.6 Installation Enforcement and Bypass Resistance

- **Controlled Installer (`installer/controlled_installer.py`):** Enforces strict PEP 508 name allowlist, wheel-only selection (rejects `sdist`), HTTPS-only URLs, temporary download with constant-time `hmac.compare_digest` SHA-256 verification, unconditional `Requires-Dist` check, `--no-index --no-deps`, `shell=False`, isolated `.pycapta-venv`, explicit package/version-bound human approval for `REVIEW`, non-overridable `BLOCK`, and sanitized JSONL audit logging.
- **Google Antigravity `PreToolUse` Hook (`hooks/pycapta_pre_install.py`, `.agents/hooks.json`):** Intercepts `pip`, `pip3`, `python -m pip`, `py -m pip`, `uv pip install`, chained commands, and `-r`/`-e`/URL bypasses; fails closed (`deny`) on errors or `BLOCK`.
- **Windows CLI Security Gateway (`system_protection/`):** Supports `audit`, `protected`, and `managed` modes with reversible PowerShell `$PROFILE` and CMD `doskey` adapters.
- **Honest boundary:** Neither MCP nor interactive shell wrappers provide universal OS-level or subprocess interception.

### 5.7 Implementation Scope and Development Order

| Priority | Proposal Items | Current Status |
| :--- | :--- | :--- |
| **Must have** | Provenance analyzer, context analyzer, decision fusion, benchmark, baseline comparison, MCP assessment tool, controlled pip wrapper | **Completed & unit-tested** (`128` Python pytest tests passing) |
| **Optional** | Second coding agent config, stronger enforcement (Windows gateway), VS Code extension/dashboard | **VS Code extension & Windows adapters completed** (`34` Mocha tests passing); multi-agent live benchmark **remaining** |

---

## 6. Methodology

### 6.1 Research Design

Experimental quantitative design comparing PyCAPTA and simpler baselines on identical controlled benchmark records using explicit ground-truth labels. Assessment effectiveness and enforcement effectiveness are evaluated separately.

### 6.2 Data Collection and Scenario Construction

An immutable, checksum-preserved P2 benchmark snapshot was created at `benchmark/data/p2_dataset_v2.0.0.json` (`SHA-256: 052118de1e8a68fa24331b7dfd14dbe9bc4e65210ced3e6a748d0fe780eaade8`). **All 220 records are `synthetic` (`110`) or `simulated` (`110`), with `0 verified` real-world records.** Zero malicious packages were uploaded to public PyPI.

**Table 6: Experimental scenario groups (P2 v2.0.0 — 220 total records)**

| Scenario group | Description | Count | Evidence source | Ground truth |
| :--- | :--- | ---: | :--- | :--- |
| **A – Legitimate** | Established (`35`) and young (`25`) legitimate packages | `60` | `synthetic` | `BENIGN` (`ALLOW` / `REVIEW`) |
| **B – Hallucinated** | Nonexistent PyPI package names | `50` | `synthetic` | `SUSPICIOUS` (`BLOCK`) |
| **C – Simulated slopsquatting** | Harmless local test-index entries (incl. `readme_mimicry=15`, `name_metadata_manipulation=10`, `aged_package_hijack=5`) | `55` | `simulated` | `SUSPICIOUS` (`BLOCK`/`REVIEW`, 5 hijacks) |
| **D – Dependency steering** | Unrelated established steering (`25`), `misleading_skill_recommendation` (`20`), keyword-stuffed mimicry (`10`) | `55` | `simulated` | `UNKNOWN` (`25`) / `SUSPICIOUS` (`30`) |

Reproducible union-find grouped splits (`seed=42`, zero leakage across `record_id`, canonicalized `package_name`, and `variant_group`): **`train=132`**, **`val=45`**, **`test=43`** (`5 UNKNOWN` records excluded from binary metrics: `D-006`, `D-015`, `D-016`, `D-017`, `D-022`, giving binary test **`n=38`**).

### 6.3 Provenance Feature Extraction

**Table 7: Candidate provenance features vs. implementation status**

| Feature group | Example features | Current status |
| :--- | :--- | :--- |
| Temporal | Project age (`30.0` weight); time since latest release | Age implemented; `latest_release_date` observe-only (`0.0`); release frequency future work |
| Release/history | Number of releases (`25.0` weight); sudden version activity | Count implemented; sudden version activity future work |
| Repository/provenance | Project URLs, repo link (`20.0`), SHA-256 (`15.0`), PEP 740 attestations, trusted-publisher | URL/repo/SHA-256 implemented; attestations observe-only; trusted-publisher future work |
| Name/ecosystem | Name similarity; import-to-distribution mapping; adoption indicators | Name similarity implemented as Baseline B; mapping & adoption future work |

### 6.4 Context Alignment Method

Combines `package_name`, `package_summary`, and `package_description` with `all-MiniLM-L6-v2` cosine similarity. Missing metadata is handled safely; negative similarities map to `0.0` (`context_risk=100.0`).

### 6.5 Baseline Methods

**Table 8: Implemented baseline comparisons (`benchmark/baselines.py`)**

| Method | Evidence used | Purpose |
| :--- | :--- | :--- |
| Baseline A – `existence_only` | PyPI registration status | Simplest check |
| Baseline B – `name_similarity_only` | `SequenceMatcher` vs. static reference list | Lookalike detection |
| Baseline C – `provenance_only` | Provenance risk alone | Trust evidence alone |
| Baseline D – `context_only` | Semantic similarity alone | Context alone |
| Baseline E – `tfidf_keyword_context` | Stateless pairwise TF-IDF cosine sim | Lexical baseline |
| **PyCAPTA (`pycapta_combined`)** | Provenance + context fusion | Combined framework |

### 6.6 Experimental Procedure

All nine planned procedure steps were executed offline using `LocalTestIndexSession` (steps involving live multi-agent prompt runs remain future work). Validation tuning evaluated 160 candidates strictly on `train`/`val` (`test_split_touched=False`).

### 6.7 Evaluation Measurement (Actual P3 Results Achieved)

**Table 9: Achieved P3 test-split results (`n=43` total; binary `n=38`; `0 verified` records)**

| Metric | Achieved (`0.50/0.50` frozen) | 95% Wilson CI / Notes |
| :--- | ---: | :--- |
| Three-class accuracy | **`0.8605`** | `macro-F1 = 0.8376` (`0.60/0.40` default: `acc=0.9302, macro-F1=0.9151`) |
| Binary Precision | **`1.0000`** | `[0.8620, 1.0000]` (`n=24`) |
| Binary Recall | **`0.9231`** | `[0.7586, 0.9786]` (`n=26`) |
| Binary F1-score | **`0.9600`** | `TP=24, FP=0, TN=12, FN=2` |
| False Positive Rate (FPR) | **`0.0000`** | `[0.0000, 0.2425]` (`n=12`) |
| False Negative Rate (FNR) | **`0.0769`** | `[0.0214, 0.2414]` (`n=26`) — **2 `aged_package_hijack` FNs (`C-052`, `C-053`)** |
| ROC-AUC / PR-AUC | **`0.9615` / `0.9856`** | Separable offline ranking |
| Mean Offline Latency | **`0.0695 ms`** | Excludes live PyPI HTTP & model loading (`error_count=0`) |

**Holm-Bonferroni McNemar (`m=5`, `α=0.05`):** Significant vs. `name_similarity_only` (`p_holm=0.000010`), `tfidf_keyword_context` (`p_holm=0.000124`), and `existence_only` (`p_holm=0.000366`); **not significant** vs. `context_only` (`p_holm=0.062500`) or `provenance_only` (`p_holm=0.062500`).

### 6.8 Safety and Ethical Considerations

No malicious packages were published to public PyPI. All simulated attacks used harmless local test-index metadata. Unknown packages were never executed. Controlled installs use isolated `.pycapta-venv` directories without modifying host environments.

### 6.9 MCP Integration and Enforcement Evaluation

Assessed via unit tests (`tests/test_mcp_server.py`, `tests/test_agent_automation.py`, `tests/test_pre_install_hook.py`) and safe assessment-only live demonstration: live `requests` (`ALLOW`, `22.76`, resolved `2.34.2`), live nonexistent (`BLOCK`, `100.0`), `C-026` (`REVIEW`, `APPROVAL_REQUIRED`), `BLOCK` override rejection, forged/mismatched/expired `assessment_id` rejection, and injection name rejection.

### 6.10 MCP-Related Safety and Reproducibility

All artifacts are checksum-tracked under `benchmark/data/` and `benchmark/results/{tuning,baselines,ablation,final_test}/`. Reproduce with: `.\venv\Scripts\python.exe -m benchmark.p3_evaluation`.

---

## 7. Project Timeline

*Figure 3 (table): Project timeline (M1–M10) showing completed vs. remaining activities*

| Stage | M1 | M2 | M3 | M4 | M5 | M6 | M7 | M8 | M9 | M10 | Status |
| :--- | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :--- |
| Literature review and benchmark design | ■ | ■ | | | | | | | | | **Completed** (P2 v2.0.0 snapshot) |
| Provenance engine | | | ■ | ■ | | | | | | | **Completed** (`provenance/analyzer.py`) |
| Context engine | | | | ■ | ■ | | | | | | **Completed** (`context/analyzer.py`) |
| Risk scoring and decision policy | | | | | ■ | ■ | | | | | **Completed** (`decision/` + P0/P1 fusion) |
| MCP server integration | | | | | | ■ | ■ | | | | **Completed** (`mcp_server/server.py`) |
| Controlled installation enforcement | | | | | | | ■ | | | | **Completed** (`installer/`, `hooks/`, `system_protection/`, VS Code) |
| Experiments and analysis (offline P3) | | | | | | | | ■ | ■ | | **Completed (offline)**; verified `v3.x` corpus **Remaining** |
| Final writing | | | | | | | | | ■ | ■ | **Completed (Markdown thesis)**; PDF/DOCX & team metadata **Remaining** |

---

## 8. Significance

### 8.1 Technical Significance

PyCAPTA provides a lightweight pre-installation decision layer for AI-selected PyPI dependencies combining provenance/ecosystem evidence with developer-task semantics as an early gate before deeper malware analysis.

### 8.2 Research Significance

Connects LLM package hallucination, dependency steering, PyPI security, provenance, and context-aware package selection in one reproducible, checksum-preserved benchmark comparing six baselines with Holm-adjusted statistical testing.

### 8.3 Practical and Economic Significance

Helps developers using AI coding agents catch nonexistent hallucinations, suspicious packages, and task mismatches before installation without running heavy dynamic analysis on every dependency.

---

## 9. Required Resources

- Desktop/laptop (`>= 8 GB RAM`; `16 GB` preferred) — *used in development*
- Internet connection for public PyPI metadata retrieval and literature access
- Python `3.14.3` virtual environment (`venv\`), `requests`, `packaging`, `sentence-transformers`, `scikit-learn`, `pydantic`, `fastmcp`, `mcp`, `pytest`
- Isolated target virtual environments (`.pycapta-venv`) and in-memory local test index
- VS Code (`1.131.0`), Node.js (`v24.14.1`), npm (`11.11.0`) for optional extension

---

## 10. Limitations and Delimitations

1. **PyPI-only scope:** Does not evaluate npm, Maven, RubyGems, or other ecosystems.
2. **Zero verified real-world records:** P2 v2.0.0 contains `110 synthetic` and `110 simulated` records only; real-world effectiveness is not yet empirically proven.
3. **Aged-package hijacking false negatives:** Both test-split `aged_package_hijack` records (`C-052`, `C-053`) bypassed static age/release heuristics (`overall_risk=15.75`, `ALLOW`).
4. **Statistical power:** Small test sample (`n=38` binary) yields wide 95% CIs and non-significant Holm-adjusted p-values vs. `context_only` and `provenance_only` (`p_holm=0.062500`).
5. **Young legitimate friction:** Five validation `young_legitimate` records (`A-036`, `A-042`, `A-045`, `A-054`, `A-058`) demonstrate the binary vs. three-class trade-off (`0.60/0.40` vs. `0.50/0.50`).
6. **Non-universal enforcement:** MCP, `AGENTS.md`, VS Code UI, and interactive shell wrappers do not intercept arbitrary external terminals or subprocesses.
7. **Offline latency:** Reported `0.0695 ms` mean latency excludes live PyPI HTTP and SentenceTransformer inference.

---

## 11. Expected Contributions

*(Distinguishing achieved contributions from remaining work)*

1. **Achieved (offline):** A reproducible PyPI benchmark (`v2.0.0`, `220` records, `synthetic`/`simulated`) covering Groups A–D and adaptive attacker scenarios.
2. **Achieved (core set):** Pre-installation provenance and ecosystem feature extractor (`PyPIProvenanceAnalyzer`).
3. **Achieved:** Task-to-package semantic alignment method (`ContextAnalyzer`, `all-MiniLM-L6-v2` + cosine similarity).
4. **Achieved:** Combined PyCAPTA decision mechanism producing `ALLOW`, `REVIEW/WARN`, and `BLOCK` with hard-stop and high-provenance safeguards.
5. **Achieved (offline):** Six-baseline comparison, ablation study, Wilson 95% CIs, and Holm-adjusted exact McNemar tests.
6. **Achieved (offline):** Empirical documentation of the security–usability trade-off on young legitimate packages (`RQ4`).
7. **Achieved:** Complete prototype, `128` Python + `34` VS Code automated tests, and finalized Markdown research thesis.
8. **Achieved (integration) / Remaining (live multi-agent study):** MCP-based PyCAPTA server, controlled wheel-only installer, Antigravity `PreToolUse` hook, reversible Windows adapters, and optional VS Code Security Guard extension. **Remaining:** verified real-world `v3.x` dataset and live multi-agent study.

---

## 12. References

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
- [15] Python Package Index (PyPI), "Introduction to Attestations," PyPI Documentation. [Online]. Available: https://docs.pypi.org/attestations/. Accessed: Oct. 23, 2026.
- [16] W. Woodruff, F. Tuesca, and D. Ingram, "PEP 740 - Index support for digital attestations," Python Enhancement Proposals, 2024. [Online]. Available: https://peps.python.org/pep-0740/. Accessed: Oct. 23, 2026.
- [17] Supply-chain Levels for Software Artifacts (SLSA), "Provenance," SLSA Specification v1.2. [Online]. Available: https://slsa.dev/spec/v1.2/provenance. Accessed: Oct. 23, 2026.
- [18] Python Package Index (PyPI), "JSON API," PyPI Documentation. [Online]. Available: https://docs.pypi.org/api/json/. Accessed: Oct. 23, 2026.

---

## 13. Signature Page

Signature of the team members

| Registration Number | Index Number | Name | Signature |
| :--- | :--- | :--- | :--- |
| [Registration No.] | [Index No.] | [Team Member 1] | |
| [Registration No.] | [Index No.] | [Team Member 2] | |
| [Registration No.] | [Index No.] | [Team Member 3] | |
| [Registration No.] | [Index No.] | [Team Member 4] | |
| [Registration No.] | [Index No.] | [Team Member 5] | |

Date: [Enter Date]  
Recommendation of the supervisor  
Name: [Supervisor Name and Title]  
Department / Organization: Computing  
Signature: \_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_
