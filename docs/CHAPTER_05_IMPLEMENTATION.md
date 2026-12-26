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
