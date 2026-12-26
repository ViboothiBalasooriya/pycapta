# Missing Evidence & Information Required from the Research Team

This document lists **every item missing from the repository** that must be supplied or confirmed by the research team before finalizing the PyCAPTA thesis. **No facts, citations, references, or experimental results have been invented.**

## 1. Authoritative Research Proposal Document
- **Status**: **Missing from repository** (no `.pdf`, `.docx`, or `.doc` proposal file found in `C:\Users\Viboothi\Downloads\pycapta`).
- **Required from team**:
  - Final approved proposal PDF/DOCX file (or exact verbatim text of research title, problem statement, research questions, objectives, and hypotheses).
  - Confirmation that `RO-1` through `RO-8` in [RESEARCH_OBJECTIVE_MAPPING.md](RESEARCH_OBJECTIVE_MAPPING.md) match the approved proposal wording and numbering.
  - Institutional metadata: university/department, degree title, author name(s), supervisor name(s), student ID(s), and submission date.

## 2. Literature Review Citations & References
- **Status**: **Not stored in repository**.
- **Required from team** (verified BibTeX / APA / IEEE entries only):
  - Peer-reviewed papers on PyPI/npm software supply-chain attacks (typosquatting, starjacking, dependency confusion, maintainer account takeover).
  - Peer-reviewed/preprint studies on AI coding agent package hallucination and slopsquatting.
  - Official specifications/docs for PyPI JSON API, PEP 503, PEP 440, PEP 740 (digital attestations), and the Model Context Protocol (MCP).
  - References for Sentence-BERT / `all-MiniLM-L6-v2`, TF-IDF, Wilson score confidence intervals, McNemar's test, and Holm-Bonferroni correction.
  - Prior pre-installation security tools / scanners used for qualitative comparison in Chapter 2 and Chapter 7.

## 3. Verified Real-World Evaluation Dataset (`v3.x`)
- **Status**: **0 `verified` real-world records** in the current immutable P2 snapshot (`110 synthetic`, `110 simulated`).
- **Required for real-world effectiveness claims**:
  - Separately versioned `benchmark/data/p3_dataset_v3.x.json` (never modifying `p2_dataset_v2.0.0.json`).
  - Auditable benign PyPI package snapshots with collection timestamps and source URLs.
  - Independently verified malicious/typosquatting/hijacked package metadata sourced safely from public security advisories (e.g., PyPI malware reports / OSV / documented incident datasets) without executing malicious code.
  - Larger sample size to narrow 95% confidence intervals (current test split has `n=38` binary pairs and `n=12` benign items; FPR upper CI bound is `0.2425`) and improve statistical power for McNemar comparisons against `context_only` and `provenance_only`.

## 4. Live End-to-End Performance & Reliability Measurements
- **Status**: Only offline in-memory local-index latency is archived (`mean=0.0695 ms`, `median=0.0377 ms`, `p95=0.2163 ms`, `error_count=0`).
- **Required from team** (optional empirical strengthening):
  - Live PyPI JSON API HTTP response latency distribution, timeout rate, and rate-limit behavior.
  - Real `all-MiniLM-L6-v2` SentenceTransformer cold-start load time and per-package CPU/GPU inference latency.
  - End-to-end E2E benchmark run using real `ContextAnalyzer` embeddings on the preserved P2 snapshot (in a separate results file).

## 5. Additional Supply-Chain Signals for Aged-Package Hijacking
- **Status**: Both test-split `aged_package_hijack` records (`C-052`, `C-053`) are documented false negatives (`overall_risk=15.75`, `ALLOW`).
- **Required for future `v3.x` work**:
  - Design and evaluate maintainer-transfer signals, release-cadence anomaly detection, and cross-release artifact/repository/attestation delta tracking.

## 6. Ethical, Institutional & Artifact Requirements
- **Required from team**:
  - Ethics/safety statement confirming no malicious packages were published to public PyPI and all attacker simulations remained isolated in local/in-memory test indexes.
  - Any required university formatting templates, word-count limits, citation style (IEEE/APA/ACM/Harvard), and declaration/acknowledgements text.
  - Optional: screenshots/diagrams of VS Code Security Guard dashboard, MCP Inspector tool invocation, and Antigravity `PreToolUse` denial/approval prompts for Chapter 5 (Implementation) figures.
