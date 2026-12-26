# PyCAPTA (PyPI Context-Aware Provenance Trust Assessment)

PyCAPTA is a pre-installation security assessment system designed to evaluate Python packages selected by autonomous AI coding agents before installation.

> **Current Status:** Step 01 (Project Setup) is complete. Security analysis modules are scaffolded only and not yet implemented.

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
