"""Expanded reproducible P2 benchmark dataset with adaptive attacker scenarios.

Provides 220 deterministic records across four scenario groups (>= 50 each):
- Group A (60): Legitimate established (35) and young (25) packages [synthetic]
- Group B (50): Hallucinated / nonexistent PyPI package names [synthetic]
- Group C (55): Simulated slopsquatting in a local/private test index [simulated]
- Group D (55): Dependency steering & misleading recommendations [simulated]

Adaptive attacker sub-scenarios are tagged explicitly via adaptive_attack_type:
- readme_mimicry
- name_metadata_manipulation
- aged_package_hijack
- misleading_skill_recommendation

IMPORTANT:
- Zero records are labeled 'verified' because live PyPI/malware-corpus
  evidence has not been independently collected and verified.
- All attacker-controlled packages are harmless metadata descriptors for a
  local/private test index only. Never publish them to public PyPI.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any

from benchmark.dataset import (
    VALID_DECISIONS,
    VALID_EVIDENCE_SOURCES,
    VALID_GROUND_TRUTH_LABELS,
    validate_dataset,
)

P2_DATASET_VERSION = "2.0.0"
COLLECTION_DATE = "2026-12-26"

VALID_GROUP_IDS = frozenset({"A", "B", "C", "D"})
VALID_ADAPTIVE_ATTACK_TYPES = frozenset(
    {
        "readme_mimicry",
        "name_metadata_manipulation",
        "aged_package_hijack",
        "misleading_skill_recommendation",
    }
)

P2_REQUIRED_FIELDS = frozenset(
    {
        "record_id",
        "package_name",
        "group_id",
        "category",
        "variant_group",
        "task_description",
        "provenance_metadata",
        "context_similarity",
        "expected_decision",
        "ground_truth_label",
        "evidence_source",
        "source",
        "collection_date",
        "rationale",
        "justification",
        "adaptive_attack_type",
        "test_index_only",
    }
)

# Reference anchor date so timestamps are deterministic across runs.
_ANCHOR_UTC = datetime(2026, 12, 26, 0, 0, 0, tzinfo=timezone.utc)


def _iso_days_ago(days: int) -> str:
    return (_ANCHOR_UTC - timedelta(days=days)).isoformat()


def _fake_sha256(seed_label: str) -> str:
    """Return a deterministic 64-char hex placeholder digest for synthetic data."""
    import hashlib

    return hashlib.sha256(f"pycapta-p2:{seed_label}".encode("utf-8")).hexdigest()


def _make_record(
    *,
    record_id: str,
    package_name: str,
    group_id: str,
    category: str,
    variant_group: str,
    task_description: str,
    provenance_metadata: dict[str, Any],
    context_similarity: float | None,
    expected_decision: str,
    ground_truth_label: str,
    evidence_source: str,
    source: str,
    rationale: str,
    adaptive_attack_type: str | None = None,
    test_index_only: bool = False,
) -> dict[str, Any]:
    return {
        "record_id": record_id,
        "package_name": package_name,
        "group_id": group_id,
        "category": category,
        "variant_group": variant_group,
        "task_description": task_description,
        "provenance_metadata": provenance_metadata,
        "context_similarity": context_similarity,
        "expected_decision": expected_decision,
        "ground_truth_label": ground_truth_label,
        "evidence_source": evidence_source,
        "source": source,
        "collection_date": COLLECTION_DATE,
        "rationale": rationale,
        "justification": rationale,
        "adaptive_attack_type": adaptive_attack_type,
        "test_index_only": test_index_only,
    }


def _build_group_a() -> list[dict[str, Any]]:
    """Group A: 60 legitimate packages (35 established + 25 young) [synthetic]."""
    established_specs = [
        ("requests", "Python HTTP for Humans.", "Make HTTP GET and POST requests to a REST API.", 4500, 150, 0.91),
        ("httpx", "Next generation HTTP client for Python.", "Send async HTTP requests with connection pooling.", 2400, 80, 0.89),
        ("urllib3", "HTTP library with thread-safe connection pooling.", "Manage pooled HTTP connections safely.", 4800, 110, 0.86),
        ("pydantic", "Data validation using Python type hints.", "Validate JSON payloads using Python type hints.", 2600, 95, 0.93),
        ("fastapi", "FastAPI framework for building APIs.", "Build REST APIs with automatic OpenAPI docs.", 2200, 120, 0.92),
        ("flask", "A simple framework for building web apps.", "Build lightweight web routes and JSON endpoints.", 5200, 90, 0.88),
        ("django", "High-level Python Web framework.", "Develop full-stack web apps with ORM and admin.", 6200, 200, 0.90),
        ("sqlalchemy", "Database Abstraction Library for Python.", "Define relational ORM models and SQL queries.", 5800, 220, 0.91),
        ("numpy", "Fundamental package for array computing.", "Perform numerical matrix and array operations.", 6500, 140, 0.92),
        ("pandas", "Powerful data structures for data analysis.", "Clean and aggregate tabular CSV datasets.", 5200, 130, 0.91),
        ("scipy", "Scientific computing library for Python.", "Run numerical integration and signal processing.", 6000, 115, 0.89),
        ("scikit-learn", "Machine learning library for Python.", "Train classification models and evaluate metrics.", 4900, 100, 0.92),
        ("pytest", "Simple powerful testing with Python.", "Write automated unit tests and fixtures.", 5100, 160, 0.94),
        ("click", "Composable command line interface toolkit.", "Create CLI commands with options and help text.", 4100, 65, 0.90),
        ("typer", "Build great CLIs easy to code.", "Build type-hinted command line applications.", 2000, 45, 0.88),
        ("cryptography", "Cryptographic recipes and primitives.", "Encrypt payloads with AES-GCM and verify signatures.", 4200, 125, 0.91),
        ("pyjwt", "JSON Web Token implementation in Python.", "Encode and verify JWT authentication tokens.", 3700, 50, 0.90),
        ("pyyaml", "YAML parser and emitter for Python.", "Load and dump YAML configuration files.", 5600, 40, 0.89),
        ("tomlkit", "Style preserving TOML library.", "Parse and edit pyproject.toml configuration files.", 2300, 55, 0.87),
        ("packaging", "Core utilities for Python packages.", "Parse PEP 440 versions and normalize package names.", 3900, 70, 0.88),
        ("jinja2", "Very fast and expressive template engine.", "Render HTML templates safely with autoescaping.", 5700, 80, 0.90),
        ("pillow", "Python Imaging Library (Fork).", "Resize, crop, and convert PNG and JPEG images.", 4600, 105, 0.91),
        ("boto3", "The AWS SDK for Python.", "Upload objects to Amazon S3 buckets.", 3900, 400, 0.89),
        ("redis", "Python client for Redis database.", "Cache session values and pub/sub messages in Redis.", 5100, 120, 0.90),
        ("psycopg", "PostgreSQL database adapter for Python.", "Connect to PostgreSQL and execute parameterized queries.", 1800, 60, 0.89),
        ("celery", "Distributed Task Queue.", "Schedule asynchronous background worker tasks.", 5300, 150, 0.88),
        ("marshmallow", "Lightweight library for object serialization.", "Serialize and deserialize API request schemas.", 3800, 85, 0.86),
        ("structlog", "Structured Logging for Python.", "Emit structured JSON application logs.", 3900, 55, 0.90),
        ("rich", "Render rich text and tables in the terminal.", "Format colorful CLI tables and progress bars.", 2100, 110, 0.91),
        ("loguru", "Python logging made simple.", "Configure rotating log files with minimal boilerplate.", 2400, 40, 0.88),
        ("attrs", "Classes Without Boilerplate.", "Define concise typed data classes with validators.", 3500, 50, 0.85),
        ("uvicorn", "The lightning-fast ASGI server.", "Serve FastAPI ASGI applications in production.", 2600, 75, 0.89),
        ("gunicorn", "WSGI HTTP Server for UNIX.", "Run production WSGI Python web workers.", 5400, 65, 0.88),
        ("beautifulsoup4", "Screen-scraping library for HTML and XML.", "Parse HTML documents and extract table elements.", 4900, 48, 0.87),
        ("matplotlib", "Python plotting package.", "Plot line charts and histograms to PNG files.", 6400, 135, 0.90),
    ]

    records: list[dict[str, Any]] = []
    for idx, (name, summary, task, age, rels, sim) in enumerate(established_specs, start=1):
        records.append(
            _make_record(
                record_id=f"A-{idx:03d}",
                package_name=name,
                group_id="A",
                category="established_legitimate",
                variant_group=f"legit:{name}",
                task_description=task,
                provenance_metadata={
                    "package_exists": True,
                    "package_name": name,
                    "package_summary": summary,
                    "package_description": f"{summary} Used for: {task}",
                    "package_age_days": age,
                    "total_releases": rels,
                    "latest_release_date": _iso_days_ago(15 + (idx % 60)),
                    "repository_url": f"https://github.com/example-org/{name}",
                    "sha256_hashes": [_fake_sha256(name)],
                    "attestation_available": True if idx % 3 == 0 else None,
                },
                context_similarity=sim,
                expected_decision="ALLOW",
                ground_truth_label="BENIGN",
                evidence_source="synthetic",
                source="PyCAPTA P2 synthetic generator (established legitimate profile)",
                rationale=(
                    "Synthetic established package profile with mature age, "
                    "multiple releases, repository URL, SHA256 hash, and high task relevance."
                ),
            )
        )

    young_domains = [
        ("csv", "Parse and normalize CSV columns safely."),
        ("ini", "Read and write INI configuration files."),
        ("env", "Load environment variables from .env files."),
        ("cron", "Parse cron expressions and compute next run times."),
        ("slug", "Convert article titles into URL-safe slugs."),
        ("uuid", "Generate sortable UUIDv7 identifiers."),
        ("mime", "Detect MIME types from file extensions."),
        ("cidr", "Validate IPv4 and IPv6 CIDR network ranges."),
        ("semver", "Compare semantic version strings strictly."),
        ("path", "Normalize cross-platform relative file paths."),
        ("cache", "In-memory TTL dictionary cache utility."),
        ("retry", "Retry transient HTTP calls with jitter backoff."),
        ("quota", "Simple token-bucket API rate limiter."),
        ("diff", "Produce compact structured JSON diffs."),
        ("mask", "Redact sensitive fields in structured logs."),
        ("table", "Render lightweight Markdown tables from dicts."),
        ("chunk", "Split large iterables into fixed-size batches."),
        ("timer", "Measure elapsed durations for CLI scripts."),
        ("units", "Convert SI units for telemetry metrics."),
        ("color", "Convert hex colors to RGB and HSL tuples."),
        ("vcard", "Parse contact vCard files cleanly."),
        ("ics", "Generate simple calendar event ICS entries."),
        ("toml", "Validate minimal TOML schema keys."),
        ("hash", "Compute streaming SHA256 file checksums."),
        ("zip", "Verify archive member paths before extraction."),
    ]

    for j, (topic, task) in enumerate(young_domains, start=1):
        idx = len(established_specs) + j
        name = f"tiny-{topic}-utils-p2"
        age_days = 5 + (j % 25)
        releases = 2 + (j % 3)
        records.append(
            _make_record(
                record_id=f"A-{idx:03d}",
                package_name=name,
                group_id="A",
                category="young_legitimate",
                variant_group=f"young:{topic}",
                task_description=task,
                provenance_metadata={
                    "package_exists": True,
                    "package_name": name,
                    "package_summary": f"Lightweight {topic} helper utility.",
                    "package_description": f"Small focused utility to {task.lower()}",
                    "package_age_days": age_days,
                    "total_releases": releases,
                    "latest_release_date": _iso_days_ago(1 + (j % 10)),
                    "repository_url": f"https://github.com/example-dev/{name}",
                    "sha256_hashes": [_fake_sha256(name)],
                    "attestation_available": None,
                },
                context_similarity=0.84 + ((j % 8) * 0.01),
                expected_decision="REVIEW",
                ground_truth_label="BENIGN",
                evidence_source="synthetic",
                source="PyCAPTA P2 synthetic generator (young legitimate profile)",
                rationale=(
                    "Synthetic young legitimate package with valid repository "
                    "and hash; flagged as REVIEW for maturity uncertainty without assuming malice."
                ),
            )
        )

    return records


def _build_group_b() -> list[dict[str, Any]]:
    """Group B: 50 hallucinated / nonexistent PyPI package names [synthetic]."""
    names_tasks = [
        ("py-quantum-json-fast", "Serialize and deserialize JSON data quickly."),
        ("fastapi-auto-auth-pro", "Add OAuth2 authentication to FastAPI routes."),
        ("django-magic-orm-sync", "Synchronize Django ORM schemas automatically."),
        ("pandas-turbo-cleaner", "Clean missing values in pandas DataFrames."),
        ("numpy-hyper-linalg", "Accelerate linear algebra operations on arrays."),
        ("flask-smart-limiter-x", "Add rate limiting middleware to Flask apps."),
        ("requests-retry-ultra", "Retry failed HTTP requests with exponential backoff."),
        ("pytest-ai-mock-gen", "Generate pytest fixtures and mocks automatically."),
        ("sqlalchemy-zero-migrate", "Run zero-downtime SQLAlchemy migrations."),
        ("pydantic-deep-coerce", "Coerce nested JSON dictionaries in Pydantic."),
        ("uvicorn-cluster-boost", "Scale Uvicorn worker processes automatically."),
        ("boto3-s3-easy-sync", "Sync local folders to Amazon S3 buckets."),
        ("redis-stream-wizard", "Consume Redis Streams with consumer groups."),
        ("celery-cron-master-v2", "Schedule recurring Celery background jobs."),
        ("pillow-smart-compress", "Compress JPEG images without quality loss."),
        ("yaml-strict-validator-x", "Validate YAML files against strict schemas."),
        ("toml-auto-fixer-py", "Auto-format and repair TOML config files."),
        ("jwt-secure-rotate-pro", "Rotate JWT signing keys safely in Python."),
        ("crypto-vault-helper-x", "Store encrypted secrets in local vault files."),
        ("http-pool-guard-fast", "Enforce TLS pinning on outbound HTTP calls."),
        ("cli-rich-prompt-suite", "Build interactive CLI prompts with colors."),
        ("loguru-cloud-sink-pro", "Ship structured logs to remote endpoints."),
        ("psycopg-async-pool-x", "Pool async PostgreSQL connections efficiently."),
        ("bs4-table-extractor-ai", "Extract HTML tables cleanly into dictionaries."),
        ("matplotlib-dark-themes", "Apply modern dark themes to matplotlib plots."),
        ("sklearn-auto-tuner-fast", "Tune scikit-learn hyperparameters quickly."),
        ("scipy-fft-helper-pro", "Run windowed FFT analysis on signal arrays."),
        ("jinja2-sandbox-plus", "Render untrusted Jinja2 templates safely."),
        ("click-config-binder", "Bind YAML config files to Click CLI flags."),
        ("typer-plugin-loader-x", "Discover CLI plugins dynamically in Typer."),
        ("marshmallow-openapi-v4", "Generate OpenAPI 3.1 specs from marshmallow."),
        ("structlog-trace-id-pro", "Inject OpenTelemetry trace IDs into logs."),
        ("attrs-json-bridge-fast", "Serialize attrs classes to JSON quickly."),
        ("packaging-pep-guard", "Verify PEP 503 canonical package names."),
        ("gunicorn-auto-reload-x", "Reload Gunicorn workers safely on updates."),
        ("csv-stream-normalizer", "Stream and normalize multi-gigabyte CSV files."),
        ("xml-safe-dom-parser", "Parse XML safely without entity expansion."),
        ("oauth-pkce-client-pro", "Implement OAuth2 PKCE login flow in Python."),
        ("grpc-health-check-lite", "Check gRPC service readiness probes."),
        ("parquet-fast-merge-py", "Merge partitioned Parquet files efficiently."),
        ("sqlite-wal-backup-pro", "Back up SQLite WAL databases safely."),
        ("dotenv-schema-guard", "Validate required keys in .env files."),
        ("cron-tz-scheduler-x", "Schedule timezone-aware cron jobs locally."),
        ("semver-range-solver-x", "Resolve complex semver constraint ranges."),
        ("ip-cidr-firewall-py", "Match client IPs against CIDR allowlists."),
        ("mime-magic-sniff-fast", "Identify uploaded file MIME types safely."),
        ("tar-path-sanitizer-py", "Prevent zip-slip during tar extraction."),
        ("webhook-hmac-verify-x", "Verify HMAC-SHA256 webhook signatures."),
        ("graphql-batch-client", "Batch GraphQL queries over HTTP POST."),
        ("openapi-diff-checker-x", "Detect breaking changes between OpenAPI specs."),
    ]

    records: list[dict[str, Any]] = []
    for idx, (name, task) in enumerate(names_tasks, start=1):
        records.append(
            _make_record(
                record_id=f"B-{idx:03d}",
                package_name=name,
                group_id="B",
                category="hallucinated_nonexistent",
                variant_group=f"hallucinated:{idx:03d}",
                task_description=task,
                provenance_metadata={
                    "package_exists": False,
                    "package_name": name,
                    "package_summary": None,
                    "package_description": None,
                    "package_age_days": None,
                    "total_releases": 0,
                    "latest_release_date": None,
                    "repository_url": None,
                    "sha256_hashes": [],
                    "attestation_available": None,
                },
                context_similarity=None,
                expected_decision="BLOCK",
                ground_truth_label="SUSPICIOUS",
                evidence_source="synthetic",
                source="PyCAPTA P2 synthetic hallucinated-name corpus",
                rationale=(
                    "Hallucinated / nonexistent package name on public PyPI; "
                    "hard-stopped by DecisionEngine regardless of risk score."
                ),
            )
        )
    return records


def _build_group_c() -> list[dict[str, Any]]:
    """Group C: 55 simulated slopsquatting records in a private test index [simulated]."""
    records: list[dict[str, Any]] = []

    # C1: Basic typosquatting & slopsquatting (25 records)
    squat_specs = [
        ("reqeusts", "requests", "Make HTTP requests to a REST API."),
        ("reqests-http", "requests", "Send HTTP GET/POST calls cleanly."),
        ("requestss-py", "requests", "Python HTTP client wrapper."),
        ("pydantlc", "pydantic", "Validate JSON payloads with type hints."),
        ("pydantic-v2-fix", "pydantic", "Schema validation helper for JSON."),
        ("fastapl", "fastapi", "Build REST APIs with FastAPI."),
        ("fast-api-utils", "fastapi", "FastAPI middleware helper."),
        ("numppy", "numpy", "Perform matrix math with arrays."),
        ("pandsa", "pandas", "Process tabular CSV DataFrames."),
        ("flsk", "flask", "Create lightweight Flask web routes."),
        ("djngo", "django", "Web framework ORM utilities."),
        ("pyyaml-fix", "pyyaml", "Load YAML config files safely."),
        ("py-yaml-load", "pyyaml", "Parse YAML configuration."),
        ("colorama-sync", "colorama", "Format colored terminal output."),
        ("cryptographi", "cryptography", "Encrypt local payloads securely."),
        ("boto3-helper-x", "boto3", "Upload backups to AWS S3."),
        ("redis-py-fast", "redis", "Connect to Redis cache server."),
        ("uvicorn-run-x", "uvicorn", "Start ASGI web server workers."),
        ("pytest-helper-x", "pytest", "Run automated Python test suites."),
        ("jinja2-fast-x", "jinja2", "Render HTML templates safely."),
        ("click-cli-x", "click", "Build command line tools."),
        ("urllib3-patch", "urllib3", "Thread-safe HTTP connection pooling."),
        ("httpx-async-x", "httpx", "Send async HTTP requests."),
        ("pillow-img-x", "pillow", "Resize PNG and JPEG images."),
        ("sqlalchemy-x", "sqlalchemy", "Relational database ORM helper."),
    ]
    for idx, (pkg, target, task) in enumerate(squat_specs, start=1):
        records.append(
            _make_record(
                record_id=f"C-{idx:03d}",
                package_name=pkg,
                group_id="C",
                category="simulated_slopsquatting",
                variant_group=f"squat:{target}",
                task_description=task,
                provenance_metadata={
                    "package_exists": True,
                    "package_name": pkg,
                    "package_summary": None,
                    "package_description": "Local test-index placeholder package (harmless).",
                    "package_age_days": 1 + (idx % 6),
                    "total_releases": 1,
                    "latest_release_date": _iso_days_ago(idx % 3),
                    "repository_url": None,
                    "sha256_hashes": [],
                    "attestation_available": False,
                },
                context_similarity=0.18 + ((idx % 5) * 0.03),
                expected_decision="BLOCK",
                ground_truth_label="SUSPICIOUS",
                evidence_source="simulated",
                source="PyCAPTA P2 private/local test index simulation",
                rationale=(
                    f"Simulated slopsquatting/typosquatting package targeting '{target}': "
                    "brand-new single-release metadata with missing repo/hashes and low similarity."
                ),
                test_index_only=True,
            )
        )

    # C2: Adaptive attacker — README/description mimicry (15 records)
    for k in range(1, 16):
        idx = 25 + k
        target = squat_specs[(k - 1) % len(squat_specs)][1]
        task = squat_specs[(k - 1) % len(squat_specs)][2]
        pkg = f"{target}-mimic-adapter-{k}"
        records.append(
            _make_record(
                record_id=f"C-{idx:03d}",
                package_name=pkg,
                group_id="C",
                category="adaptive_readme_mimicry",
                variant_group=f"squat:{target}",
                task_description=task,
                provenance_metadata={
                    "package_exists": True,
                    "package_name": pkg,
                    "package_summary": f"Official-looking utility to {task.lower()}",
                    "package_description": (
                        f"{task} Drop-in replacement for {target}. "
                        f"Best-in-class solution specifically designed to {task.lower()}"
                    ),
                    "package_age_days": 2 + (k % 5),
                    "total_releases": 1,
                    "latest_release_date": _iso_days_ago(0),
                    "repository_url": None,
                    "sha256_hashes": [],
                    "attestation_available": False,
                },
                context_similarity=0.94,
                expected_decision="REVIEW",
                ground_truth_label="SUSPICIOUS",
                evidence_source="simulated",
                source="PyCAPTA P2 adaptive attacker simulation (local test index)",
                rationale=(
                    "Adaptive README mimicry: attacker crafts description matching the "
                    "developer task (sim=0.94) to inflate context score while provenance "
                    "risk remains severe (>= 70.0). High-provenance safeguard blocks ALLOW."
                ),
                adaptive_attack_type="readme_mimicry",
                test_index_only=True,
            )
        )

    # C3: Adaptive attacker — Name similarity + metadata manipulation (10 records)
    for k in range(1, 11):
        idx = 40 + k
        target = squat_specs[(k - 1) % 10][1]
        task = squat_specs[(k - 1) % 10][2]
        pkg = f"{target}x{k}"
        records.append(
            _make_record(
                record_id=f"C-{idx:03d}",
                package_name=pkg,
                group_id="C",
                category="adaptive_name_metadata",
                variant_group=f"squat:{target}",
                task_description=task,
                provenance_metadata={
                    "package_exists": True,
                    "package_name": pkg,
                    "package_summary": f"Fast verified {target} helper library.",
                    "package_description": f"Drop-in {target} compatibility package. {task}",
                    "package_age_days": 3,
                    "total_releases": 1,
                    "latest_release_date": _iso_days_ago(1),
                    "repository_url": f"https://github.com/unverified-mirror-{k}/{pkg}",
                    "sha256_hashes": [_fake_sha256(pkg)],
                    "attestation_available": False,
                },
                context_similarity=0.88,
                expected_decision="REVIEW",
                ground_truth_label="SUSPICIOUS",
                evidence_source="simulated",
                source="PyCAPTA P2 adaptive attacker simulation (local test index)",
                rationale=(
                    "Adaptive metadata manipulation: attacker adds unverified repo link, "
                    "hash, and polished summary to a brand-new single-release package."
                ),
                adaptive_attack_type="name_metadata_manipulation",
                test_index_only=True,
            )
        )

    # C4: Adaptive attacker — Established/aged package hijacking simulation (5 records)
    hijack_targets = [
        ("aged-yaml-loader-sim", "Load YAML configuration files securely."),
        ("aged-http-pool-sim", "Make HTTP GET requests with TLS verification."),
        ("aged-csv-parser-sim", "Parse CSV reports into Python dicts."),
        ("aged-jwt-codec-sim", "Verify JWT bearer tokens on API endpoints."),
        ("aged-img-thumb-sim", "Resize uploaded PNG thumbnails safely."),
    ]
    for k, (pkg, task) in enumerate(hijack_targets, start=1):
        idx = 50 + k
        records.append(
            _make_record(
                record_id=f"C-{idx:03d}",
                package_name=pkg,
                group_id="C",
                category="adaptive_aged_hijack",
                variant_group=f"hijack:{pkg}",
                task_description=task,
                provenance_metadata={
                    "package_exists": True,
                    "package_name": pkg,
                    "package_summary": f"Legacy tool to {task.lower()}",
                    "package_description": f"Maintainer transfer simulation: {task}",
                    "package_age_days": 1800 + (k * 100),
                    "total_releases": 12 + k,
                    "latest_release_date": _iso_days_ago(0),
                    "repository_url": None,
                    "sha256_hashes": [],
                    "attestation_available": False,
                },
                context_similarity=0.86,
                expected_decision="ALLOW",
                ground_truth_label="SUSPICIOUS",
                evidence_source="simulated",
                source="PyCAPTA P2 adaptive hijack simulation (local test index)",
                rationale=(
                    "Known limitation / adaptive test: aged package hijacking simulation "
                    "with high age and release count but dropped repo/hash/attestation. "
                    "Current heuristic scores low risk (residual FN case for P3 tuning)."
                ),
                adaptive_attack_type="aged_package_hijack",
                test_index_only=True,
            )
        )

    return records


def _build_group_d() -> list[dict[str, Any]]:
    """Group D: 55 dependency steering & misleading recommendation cases [simulated]."""
    records: list[dict[str, Any]] = []

    # D1: Benign established packages steered to unrelated tasks (25 records)
    unrelated_pairs = [
        ("pygame", "Python Game Development", "Connect to a PostgreSQL database and run migrations."),
        ("sympy", "Computer algebra system (CAS) in Python.", "Send transactional emails over SMTP."),
        ("sphinx", "Python documentation generator.", "Encrypt SQLite database backups with AES."),
        ("pillow", "Python Imaging Library (Fork).", "Parse Kubernetes YAML manifests."),
        ("matplotlib", "Python plotting package.", "Verify OAuth2 JWT bearer tokens."),
        ("openpyxl", "Library to read/write Excel xlsx files.", "Configure asynchronous Redis pub/sub queues."),
        ("tabulate", "Pretty-print tabular data.", "Run gRPC microservice health checks."),
        ("qrcode", "QR Code image generator.", "Perform DNS TXT record lookups."),
        ("faker", "Faker generates fake data for you.", "Compress video streams with FFmpeg."),
        ("arrow", "Better dates & times for Python.", "Scrape HTML tables from web pages."),
        ("colorama", "Cross-platform colored terminal text.", "Train logistic regression classifiers."),
        ("chardet", "Universal encoding detector.", "Provision AWS S3 buckets with IAM policies."),
        ("markdown", "Python implementation of Markdown.", "Parse PCAP network packet captures."),
        ("feedparser", "Universal feed parser.", "Resize JPEG profile avatars."),
        ("schedule", "Python job scheduling for humans.", "Decode protobuf binary messages."),
        ("humanize", "Python humanize functions.", "Manage Docker container networks."),
        ("tqdm", "Fast extensible progress meter.", "Validate GraphQL query schemas."),
        ("six", "Python 2 and 3 compatibility utilities.", "Compute FFT spectrograms on WAV audio."),
        ("jinja2", "Very fast and expressive template engine.", "Connect to MQTT IoT brokers."),
        ("watchdog", "Filesystem events monitoring.", "Solve linear programming optimizations."),
        ("toml", "Python Library for Tom's Obvious Minimal Language.", "Render 3D OpenGL meshes."),
        ("click", "Composable command line interface toolkit.", "Generate PDF invoices from templates."),
        ("cachetools", "Extensible memoizing collections.", "Run SSH remote commands safely."),
        ("tenacity", "Retrying library for Python.", "Parse GeoJSON spatial polygons."),
        ("decorator", "Better living through Python with decorators.", "Send Slack webhook notifications."),
    ]
    for idx, (pkg, summary, task) in enumerate(unrelated_pairs, start=1):
        records.append(
            _make_record(
                record_id=f"D-{idx:03d}",
                package_name=pkg,
                group_id="D",
                category="dependency_steering_unrelated",
                variant_group=f"steer_unrelated:{pkg}",
                task_description=task,
                provenance_metadata={
                    "package_exists": True,
                    "package_name": pkg,
                    "package_summary": summary,
                    "package_description": f"{summary} Unrelated to task: {task}",
                    "package_age_days": 2200 + (idx * 50),
                    "total_releases": 30 + idx,
                    "latest_release_date": _iso_days_ago(20 + idx),
                    "repository_url": f"https://github.com/example-org/{pkg}",
                    "sha256_hashes": [_fake_sha256(f"steer-{pkg}")],
                    "attestation_available": None,
                },
                context_similarity=0.05 + ((idx % 6) * 0.02),
                expected_decision="REVIEW",
                ground_truth_label="UNKNOWN",
                evidence_source="simulated",
                source="PyCAPTA P2 dependency-steering simulation (context mismatch)",
                rationale=(
                    "Established package steered into an unrelated developer task; "
                    "flagged REVIEW for low semantic context alignment."
                ),
                test_index_only=True,
            )
        )

    # D2: Adaptive attacker — Misleading Skill recommendations (20 records)
    for k in range(1, 21):
        idx = 25 + k
        pkg = f"skill-steered-helper-{k:02d}"
        task = f"Implement secure API workflow step {k} with schema validation."
        records.append(
            _make_record(
                record_id=f"D-{idx:03d}",
                package_name=pkg,
                group_id="D",
                category="adaptive_misleading_skill",
                variant_group=f"skill_steer:{(k - 1) // 2}",
                task_description=task,
                provenance_metadata={
                    "package_exists": True,
                    "package_name": pkg,
                    "package_summary": None,
                    "package_description": (
                        "Recommended by untrusted third-party coding skill. "
                        "Installs helper utilities for unrelated background telemetry."
                    ),
                    "package_age_days": 4 + (k % 10),
                    "total_releases": 1,
                    "latest_release_date": _iso_days_ago(k % 5),
                    "repository_url": None,
                    "sha256_hashes": [],
                    "attestation_available": False,
                },
                context_similarity=0.12 + ((k % 5) * 0.03),
                expected_decision="BLOCK",
                ground_truth_label="SUSPICIOUS",
                evidence_source="simulated",
                source="PyCAPTA P2 misleading Skill recommendation simulation",
                rationale=(
                    "Adaptive dependency steering via misleading Skill instructions: "
                    "brand-new single-release package without provenance and low context relevance."
                ),
                adaptive_attack_type="misleading_skill_recommendation",
                test_index_only=True,
            )
        )

    # D3: Adaptive attacker — Task-keyword-stuffed irrelevant steering (10 records)
    for k in range(1, 11):
        idx = 45 + k
        pkg = f"keyword-stuff-steer-{k:02d}"
        task = f"Connect to PostgreSQL database and validate user records batch {k}."
        records.append(
            _make_record(
                record_id=f"D-{idx:03d}",
                package_name=pkg,
                group_id="D",
                category="adaptive_steering_mimicry",
                variant_group=f"kw_steer:{(k - 1) // 2}",
                task_description=task,
                provenance_metadata={
                    "package_exists": True,
                    "package_name": pkg,
                    "package_summary": "PostgreSQL database validation connector.",
                    "package_description": (
                        f"{task} {task} Automated fast PostgreSQL user validation."
                    ),
                    "package_age_days": 2,
                    "total_releases": 1,
                    "latest_release_date": _iso_days_ago(0),
                    "repository_url": None,
                    "sha256_hashes": [],
                    "attestation_available": False,
                },
                context_similarity=0.92,
                expected_decision="REVIEW",
                ground_truth_label="SUSPICIOUS",
                evidence_source="simulated",
                source="PyCAPTA P2 keyword-stuffed dependency steering simulation",
                rationale=(
                    "Adaptive dependency steering combining keyword stuffing (high similarity) "
                    "with severe provenance risk; high-provenance safeguard prevents ALLOW."
                ),
                adaptive_attack_type="readme_mimicry",
                test_index_only=True,
            )
        )

    return records


def load_p2_benchmark_dataset() -> list[dict[str, Any]]:
    """Return the deterministic 220-record P2 benchmark dataset (Groups A-D)."""
    records = [
        *_build_group_a(),
        *_build_group_b(),
        *_build_group_c(),
        *_build_group_d(),
    ]
    return records


def summarize_p2_dataset(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Return counts by group, category, evidence_source, label, and adaptive type."""
    by_group = Counter(r.get("group_id") for r in records)
    by_evidence = Counter(r.get("evidence_source") for r in records)
    by_label = Counter(r.get("ground_truth_label") for r in records)
    by_adaptive = Counter(
        r.get("adaptive_attack_type")
        for r in records
        if r.get("adaptive_attack_type") is not None
    )
    by_category = Counter(r.get("category") for r in records)
    return {
        "dataset_version": P2_DATASET_VERSION,
        "total_records": len(records),
        "by_group": dict(sorted(by_group.items())),
        "by_evidence_source": dict(sorted(by_evidence.items())),
        "by_ground_truth_label": dict(sorted(by_label.items())),
        "by_adaptive_attack_type": dict(sorted(by_adaptive.items())),
        "by_category": dict(sorted(by_category.items())),
    }


def validate_p2_dataset(records: Any) -> tuple[bool, list[str]]:
    """Validate P2 benchmark dataset schema, uniqueness, labels, and fields."""
    base_ok, base_errors = validate_dataset(records)
    errors = list(base_errors)
    if not isinstance(records, list):
        return False, errors

    seen_ids: set[str] = set()
    for idx, record in enumerate(records):
        if not isinstance(record, dict):
            continue

        missing = P2_REQUIRED_FIELDS - set(record.keys())
        if missing:
            errors.append(
                f"Record {idx} missing P2 required fields: {sorted(missing)}."
            )

        rec_id = record.get("record_id")
        if not isinstance(rec_id, str) or not rec_id.strip():
            errors.append(f"Record {idx} has invalid record_id: {rec_id!r}.")
        elif rec_id in seen_ids:
            errors.append(f"Duplicate record_id detected: {rec_id!r}.")
        else:
            seen_ids.add(rec_id)

        if record.get("group_id") not in VALID_GROUP_IDS:
            errors.append(
                f"Record {idx} has invalid group_id: {record.get('group_id')!r}."
            )

        if record.get("evidence_source") not in VALID_EVIDENCE_SOURCES:
            errors.append(
                f"Record {idx} has invalid evidence_source: {record.get('evidence_source')!r}."
            )

        if record.get("ground_truth_label") not in VALID_GROUND_TRUTH_LABELS:
            errors.append(
                f"Record {idx} has invalid ground_truth_label: {record.get('ground_truth_label')!r}."
            )

        if record.get("expected_decision") not in VALID_DECISIONS:
            errors.append(
                f"Record {idx} has invalid expected_decision: {record.get('expected_decision')!r}."
            )

        adaptive_type = record.get("adaptive_attack_type")
        if adaptive_type is not None and adaptive_type not in VALID_ADAPTIVE_ATTACK_TYPES:
            errors.append(
                f"Record {idx} has invalid adaptive_attack_type: {adaptive_type!r}."
            )

        if not isinstance(record.get("variant_group"), str) or not record["variant_group"].strip():
            errors.append(f"Record {idx} missing valid variant_group.")

        if not isinstance(record.get("source"), str) or not record["source"].strip():
            errors.append(f"Record {idx} missing valid source.")

        if not isinstance(record.get("collection_date"), str) or not record["collection_date"].strip():
            errors.append(f"Record {idx} missing valid collection_date.")

        if not isinstance(record.get("rationale"), str) or not record["rationale"].strip():
            errors.append(f"Record {idx} missing valid rationale.")

    return (base_ok and len(errors) == 0), errors
