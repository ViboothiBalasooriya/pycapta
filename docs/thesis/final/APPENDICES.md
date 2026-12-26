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
