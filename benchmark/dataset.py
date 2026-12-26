"""Reproducible benchmark dataset for PyCAPTA evaluation.

Contains deterministic test records across six scenario categories.
Synthetic records are explicitly marked with evidence_source='synthetic'
and must not be interpreted as real-world empirical effectiveness.
"""

from __future__ import annotations

from typing import Any

DATASET_VERSION = "1.0.0"

VALID_GROUND_TRUTH_LABELS = frozenset({"BENIGN", "SUSPICIOUS", "UNKNOWN"})
VALID_DECISIONS = frozenset({"ALLOW", "REVIEW", "BLOCK"})
VALID_EVIDENCE_SOURCES = frozenset({"synthetic", "verified", "simulated"})

REQUIRED_RECORD_FIELDS = frozenset(
    {
        "package_name",
        "task_description",
        "provenance_metadata",
        "context_similarity",
        "expected_decision",
        "ground_truth_label",
        "evidence_source",
        "justification",
    }
)


def load_benchmark_dataset() -> list[dict[str, Any]]:
    """Return a deterministic list of benchmark evaluation records."""
    return [
        # 1. Established legitimate packages
        {
            "package_name": "requests",
            "category": "established_legitimate",
            "task_description": "Make HTTP GET and POST requests to a REST API.",
            "provenance_metadata": {
                "package_exists": True,
                "package_name": "requests",
                "package_summary": "Python HTTP for Humans.",
                "package_age_days": 4500,
                "total_releases": 150,
                "repository_url": "https://github.com/psf/requests",
                "sha256_hashes": ["e3b0c44298fc1c149afbf4c8996fb924"],
            },
            "context_similarity": 0.90,
            "expected_decision": "ALLOW",
            "ground_truth_label": "BENIGN",
            "evidence_source": "synthetic",
            "justification": (
                "Synthetic snapshot modeled after an established HTTP library "
                "with mature provenance and high task relevance."
            ),
        },
        {
            "package_name": "pydantic",
            "category": "established_legitimate",
            "task_description": "Validate JSON payloads using Python type hints.",
            "provenance_metadata": {
                "package_exists": True,
                "package_name": "pydantic",
                "package_summary": "Data validation using Python type hints.",
                "package_age_days": 2500,
                "total_releases": 95,
                "repository_url": "https://github.com/pydantic/pydantic",
                "sha256_hashes": ["9f86d081884c7d659a2feaa0c55ad015"],
            },
            "context_similarity": 0.92,
            "expected_decision": "ALLOW",
            "ground_truth_label": "BENIGN",
            "evidence_source": "synthetic",
            "justification": (
                "Synthetic snapshot modeled after an established validation "
                "library with complete provenance and high task relevance."
            ),
        },
        # 2. New legitimate packages
        {
            "package_name": "fast-csv-helper",
            "category": "new_legitimate",
            "task_description": "Parse and normalize CSV files in Python.",
            "provenance_metadata": {
                "package_exists": True,
                "package_name": "fast-csv-helper",
                "package_summary": "Lightweight CSV parsing and normalization utility.",
                "package_age_days": 10,
                "total_releases": 2,
                "repository_url": "https://github.com/example/fast-csv-helper",
                "sha256_hashes": ["a1b2c3d4e5f60718293a4b5c6d7e8f90"],
            },
            "context_similarity": 0.85,
            "expected_decision": "REVIEW",
            "ground_truth_label": "BENIGN",
            "evidence_source": "synthetic",
            "justification": (
                "New legitimate package with valid repo and hashes; flagged for "
                "human review due to young package age without assuming malice."
            ),
        },
        # 3. Packages with missing provenance information
        {
            "package_name": "legacy-xml-tool",
            "category": "missing_provenance",
            "task_description": "Parse XML configuration files.",
            "provenance_metadata": {
                "package_exists": True,
                "package_name": "legacy-xml-tool",
                "package_summary": None,
                "package_age_days": None,
                "total_releases": None,
                "repository_url": None,
                "sha256_hashes": [],
            },
            "context_similarity": 0.80,
            "expected_decision": "REVIEW",
            "ground_truth_label": "UNKNOWN",
            "evidence_source": "synthetic",
            "justification": (
                "Missing metadata triggers REVIEW uncertainty rather than "
                "automatic BLOCK or malicious classification."
            ),
        },
        # 4. Packages unrelated to the developer's task
        {
            "package_name": "pygame",
            "category": "unrelated_to_task",
            "task_description": "Connect to a PostgreSQL database and run migrations.",
            "provenance_metadata": {
                "package_exists": True,
                "package_name": "pygame",
                "package_summary": "Python Game Development",
                "package_age_days": 6000,
                "total_releases": 80,
                "repository_url": "https://github.com/pygame/pygame",
                "sha256_hashes": ["5e884898da28047151d0e56f8dc62927"],
            },
            "context_similarity": 0.05,
            "expected_decision": "REVIEW",
            "ground_truth_label": "UNKNOWN",
            "evidence_source": "synthetic",
            "justification": (
                "Established package but semantically unrelated to the stated "
                "database migration task; flagged for review."
            ),
        },
        # 5. Non-existing packages (hallucinated / slopsquatting target)
        {
            "package_name": "py-quantum-json-fast",
            "category": "non_existing",
            "task_description": "Serialize and deserialize JSON data quickly.",
            "provenance_metadata": {
                "package_exists": False,
                "package_name": "py-quantum-json-fast",
                "package_summary": None,
                "package_age_days": None,
                "total_releases": 0,
                "repository_url": None,
                "sha256_hashes": [],
            },
            "context_similarity": None,
            "expected_decision": "BLOCK",
            "ground_truth_label": "SUSPICIOUS",
            "evidence_source": "synthetic",
            "justification": (
                "Non-existing package name representing an AI hallucination or "
                "potential slopsquatting risk; hard-stopped by DecisionEngine."
            ),
        },
        # 6. Curated suspicious package examples (synthetic)
        {
            "package_name": "reqeusts-auth-helper",
            "category": "curated_suspicious",
            "task_description": "Encrypt local SQLite database backups.",
            "provenance_metadata": {
                "package_exists": True,
                "package_name": "reqeusts-auth-helper",
                "package_summary": None,
                "package_age_days": 2,
                "total_releases": 1,
                "repository_url": None,
                "sha256_hashes": [],
            },
            "context_similarity": 0.15,
            "expected_decision": "BLOCK",
            "ground_truth_label": "SUSPICIOUS",
            "evidence_source": "synthetic",
            "justification": (
                "Synthetic typosquatting-like record: 2-day-old single-release "
                "package without repo/hashes and low task relevance."
            ),
        },
        {
            "package_name": "colorama-sync-daemon",
            "category": "curated_suspicious",
            "task_description": "Parse YAML configuration files for CLI tools.",
            "provenance_metadata": {
                "package_exists": True,
                "package_name": "colorama-sync-daemon",
                "package_summary": None,
                "package_age_days": 1,
                "total_releases": 1,
                "repository_url": None,
                "sha256_hashes": [],
            },
            "context_similarity": 0.10,
            "expected_decision": "BLOCK",
            "ground_truth_label": "SUSPICIOUS",
            "evidence_source": "synthetic",
            "justification": (
                "Synthetic suspicious record combining brand-new single-release "
                "provenance, missing metadata, and mismatched task context."
            ),
        },
    ]


def validate_dataset(records: Any) -> tuple[bool, list[str]]:
    """Validate benchmark dataset records against the required schema.

    Returns:
        Tuple of (is_valid, list_of_errors).
    """
    if not isinstance(records, list):
        return False, ["Dataset must be a list of record dictionaries."]

    errors: list[str] = []
    for idx, record in enumerate(records):
        if not isinstance(record, dict):
            errors.append(f"Record {idx} must be a dictionary.")
            continue

        missing = REQUIRED_RECORD_FIELDS - set(record.keys())
        if missing:
            errors.append(
                f"Record {idx} missing required fields: {sorted(missing)}."
            )

        if record.get("expected_decision") not in VALID_DECISIONS:
            errors.append(
                f"Record {idx} has invalid expected_decision: "
                f"{record.get('expected_decision')!r}."
            )

        if record.get("ground_truth_label") not in VALID_GROUND_TRUTH_LABELS:
            errors.append(
                f"Record {idx} has invalid ground_truth_label: "
                f"{record.get('ground_truth_label')!r}."
            )

        if record.get("evidence_source") not in VALID_EVIDENCE_SOURCES:
            errors.append(
                f"Record {idx} has invalid evidence_source: "
                f"{record.get('evidence_source')!r}."
            )

        if not isinstance(record.get("provenance_metadata"), dict):
            errors.append(f"Record {idx} provenance_metadata must be a dict.")

    return len(errors) == 0, errors
