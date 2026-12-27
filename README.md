# PyCAPTA (PyPI Context-Aware Provenance Trust Assessment)

PyCAPTA is a pre-installation security assessment system designed to evaluate Python packages selected by autonomous AI coding agents before installation.

> **Current Status:** Core framework, integrations, and offline benchmark evaluation are complete.
> - **Implemented & Tested:** Provenance Analyzer (`provenance/`), Context Analyzer (`context/`), Risk Scoring & Decision Fusion (`decision/`), FastMCP server (`mcp_server/`), Antigravity `PreToolUse` hook (`hooks/`), wheel-only SHA-256-verified Controlled Installer (`installer/`), reversible Windows PowerShell/CMD protection adapters (`system_protection/`), and optional VS Code Security Guard extension (`vscode-extension/`). Verified by `128` passing Python pytest tests and `34` passing VS Code Mocha tests.
> - **Experimentally Evaluated (Offline Only):** Immutable P2 `v2.0.0` benchmark snapshot (`220` records: `110 synthetic`, `110 simulated`, **`0 verified` real-world records**) with seed-42 grouped splits (`132/45/43`), 6-baseline comparison, ablation study, Wilson 95% CIs, and Holm-Bonferroni McNemar tests (`benchmark/`). Real-world verified corpus validation and universal OS-level interception remain out of scope / future work.

## Project Structure

```text
pycapta/
├── provenance/      # PyPI metadata, age, release history, hashes, repo links, attestations
├── context/         # Semantic similarity between task and package (Sentence Transformers)
├── decision/        # Risk scoring engine & decision engine (ALLOW, REVIEW/WARN, BLOCK)
├── mcp_server/      # MCP server exposing assessment tools to AI coding agents
├── installer/       # Controlled package installer gated by decision policy
├── benchmark/       # Evaluation scenarios (legitimate, hallucinated, slopsquatting, etc.)
├── tests/           # Unit and integration tests
├── logs/            # Runtime log files
├── config.py        # Central configuration and logging setup
├── main.py          # Application entry point
├── requirements.txt # Python dependencies
└── README.md        # Project documentation
```

## Setup & Installation (Windows PowerShell)

1. **Create a virtual environment** (if not already created):
   ```powershell
   python -m venv venv
   ```

2. **Activate the virtual environment**:
   ```powershell
   .\venv\Scripts\Activate.ps1
   ```
   *(If script execution is restricted in PowerShell, run `Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser` first.)*

3. **Install dependencies**:
   ```powershell
   python -m pip install --upgrade pip
   pip install -r requirements.txt
   ```

## Verification

Run the entry point and test suite:

```powershell
python main.py --check-setup
pytest
```
