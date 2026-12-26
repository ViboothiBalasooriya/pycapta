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
