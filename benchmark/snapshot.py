"""Immutable dataset snapshot, checksum verification, and artifact storage.

Preserves the original PyCAPTA P2 dataset (v2.0.0, 220 records) at
``benchmark/data/p2_dataset_v2.0.0.json`` with a recorded SHA-256 checksum so
that all P3 experiments read from an auditable, unmodified baseline snapshot.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from benchmark.p2_dataset import (
    P2_DATASET_VERSION,
    load_p2_benchmark_dataset,
    summarize_p2_dataset,
    validate_p2_dataset,
)
from benchmark.splits import split_dataset_grouped, verify_no_split_leakage

BENCHMARK_DIR: Path = Path(__file__).resolve().parent
BENCHMARK_DATA_DIR: Path = BENCHMARK_DIR / "data"
EXPERIMENT_RESULTS_DIR: Path = BENCHMARK_DIR / "results"

P2_SNAPSHOT_PATH: Path = BENCHMARK_DATA_DIR / f"p2_dataset_v{P2_DATASET_VERSION}.json"
P2_CHECKSUM_PATH: Path = BENCHMARK_DATA_DIR / f"p2_dataset_v{P2_DATASET_VERSION}.sha256"
P2_SPLITS_PATH: Path = BENCHMARK_DATA_DIR / f"p2_splits_v{P2_DATASET_VERSION}_seed42.json"
DATASET_MANIFEST_PATH: Path = BENCHMARK_DATA_DIR / "manifest.json"

DEFAULT_SPLIT_SEED = 42
VALID_RESULT_CATEGORIES = frozenset({"tuning", "baselines", "ablation", "final_test"})


def compute_file_sha256(path: str | Path) -> str:
    """Compute the lowercase hex SHA-256 digest of a file's raw bytes."""
    file_path = Path(path)
    digest = hashlib.sha256()
    with file_path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _write_canonical_json(path: Path, data: Any) -> None:
    """Write deterministic UTF-8 JSON with LF newlines."""
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def _read_expected_checksum(checksum_path: Path) -> str:
    """Parse the hex SHA-256 digest from a standard .sha256 file."""
    content = checksum_path.read_text(encoding="utf-8").strip()
    if not content:
        raise ValueError(f"Checksum file is empty: {checksum_path}")
    return content.split()[0].strip().lower()


def create_p2_snapshot(
    snapshot_path: Path = P2_SNAPSHOT_PATH,
    checksum_path: Path = P2_CHECKSUM_PATH,
    splits_path: Path = P2_SPLITS_PATH,
    manifest_path: Path = DATASET_MANIFEST_PATH,
    seed: int = DEFAULT_SPLIT_SEED,
) -> dict[str, Any]:
    """Create the immutable P2 snapshot, SHA-256 checksum, splits, and manifest.

    Refuses to overwrite an existing snapshot file to protect dataset integrity.
    """
    if snapshot_path.exists():
        raise FileExistsError(
            f"Refusing to overwrite immutable P2 snapshot: {snapshot_path}"
        )

    records = load_p2_benchmark_dataset()
    is_valid, errors = validate_p2_dataset(records)
    if not is_valid:
        raise ValueError(f"P2 dataset validation failed: {errors}")

    summary = summarize_p2_dataset(records)
    _write_canonical_json(snapshot_path, records)

    sha256_hex = compute_file_sha256(snapshot_path)
    checksum_path.parent.mkdir(parents=True, exist_ok=True)
    with checksum_path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(f"{sha256_hex}  {snapshot_path.name}\n")

    split_result = split_dataset_grouped(
        records,
        train_ratio=0.60,
        val_ratio=0.20,
        test_ratio=0.20,
        seed=seed,
    )
    leak_ok, leak_errors = verify_no_split_leakage(split_result)
    if not leak_ok:
        raise ValueError(f"Split leakage detected: {leak_errors}")

    # Store compact, auditable split assignments keyed by record_id plus summary.
    split_assignments = {
        "dataset_version": P2_DATASET_VERSION,
        "dataset_snapshot": snapshot_path.name,
        "dataset_sha256": sha256_hex,
        "seed": seed,
        "ratios": split_result["ratios"],
        "total_records": split_result["total_records"],
        "total_clusters": split_result["total_clusters"],
        "split_counts": split_result["split_counts"],
        "group_distribution": split_result["group_distribution"],
        "record_ids": {
            split_name: [str(r["record_id"]) for r in items]
            for split_name, items in split_result["splits"].items()
        },
        "package_names": {
            split_name: [str(r["package_name"]) for r in items]
            for split_name, items in split_result["splits"].items()
        },
    }
    _write_canonical_json(splits_path, split_assignments)

    manifest = {
        "schema_version": "1.0.0",
        "immutable_baseline": {
            "dataset_version": P2_DATASET_VERSION,
            "path": f"benchmark/data/{snapshot_path.name}",
            "checksum_path": f"benchmark/data/{checksum_path.name}",
            "sha256": sha256_hex,
            "total_records": summary["total_records"],
            "by_group": summary["by_group"],
            "by_evidence_source": summary["by_evidence_source"],
            "by_ground_truth_label": summary["by_ground_truth_label"],
            "by_adaptive_attack_type": summary["by_adaptive_attack_type"],
            "created_utc": datetime.now(timezone.utc).isoformat(),
            "read_only_policy": (
                "Never modify or overwrite this snapshot. All new or modified "
                "experimental records must be saved under a separate P3 version."
            ),
        },
        "saved_splits": {
            "path": f"benchmark/data/{splits_path.name}",
            "dataset_version": P2_DATASET_VERSION,
            "seed": seed,
            "ratios": split_result["ratios"],
            "split_counts": split_result["split_counts"],
            "group_distribution": split_result["group_distribution"],
        },
        "result_directories": {
            cat: f"benchmark/results/{cat}" for cat in sorted(VALID_RESULT_CATEGORIES)
        },
    }
    _write_canonical_json(manifest_path, manifest)

    # Ensure separate P3 result directories exist.
    for category in sorted(VALID_RESULT_CATEGORIES):
        (EXPERIMENT_RESULTS_DIR / category).mkdir(parents=True, exist_ok=True)

    return manifest


def verify_snapshot_checksum(
    snapshot_path: Path = P2_SNAPSHOT_PATH,
    checksum_path: Path = P2_CHECKSUM_PATH,
) -> tuple[bool, str, str]:
    """Verify the snapshot file matches its recorded SHA-256 checksum."""
    actual = compute_file_sha256(snapshot_path)
    expected = _read_expected_checksum(checksum_path)
    return (actual == expected), actual, expected


def load_p2_snapshot(
    snapshot_path: Path = P2_SNAPSHOT_PATH,
    checksum_path: Path = P2_CHECKSUM_PATH,
    verify_checksum: bool = True,
) -> list[dict[str, Any]]:
    """Read the preserved P2 snapshot without modifying it."""
    if not snapshot_path.exists():
        raise FileNotFoundError(f"P2 snapshot not found: {snapshot_path}")

    if verify_checksum:
        ok, actual, expected = verify_snapshot_checksum(snapshot_path, checksum_path)
        if not ok:
            raise ValueError(
                f"P2 snapshot checksum mismatch! expected={expected}, actual={actual}"
            )

    data = json.loads(snapshot_path.read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise ValueError("P2 snapshot must contain a JSON list of records.")
    return data


def load_p2_splits(splits_path: Path = P2_SPLITS_PATH) -> dict[str, Any]:
    """Load the saved P2 train/val/test split assignments and metadata."""
    if not splits_path.exists():
        raise FileNotFoundError(f"P2 split file not found: {splits_path}")
    return json.loads(splits_path.read_text(encoding="utf-8"))


def save_p3_dataset_version(
    version: str,
    records: list[dict[str, Any]],
    *,
    data_dir: Path = BENCHMARK_DATA_DIR,
    notes: str = "",
) -> dict[str, Any]:
    """Save a separate P3 dataset version without touching the P2 snapshot."""
    cleaned_version = version.strip()
    if not cleaned_version or cleaned_version == P2_DATASET_VERSION:
        raise ValueError(
            f"New dataset version must be non-empty and different from '{P2_DATASET_VERSION}'."
        )
    if not cleaned_version.startswith("3."):
        raise ValueError(
            f"P3 dataset version must start with '3.', got {cleaned_version!r}."
        )

    out_path = data_dir / f"p3_dataset_v{cleaned_version}.json"
    if out_path.resolve() == P2_SNAPSHOT_PATH.resolve():
        raise FileExistsError("Refusing to write to the immutable P2 snapshot path.")
    if out_path.exists():
        raise FileExistsError(f"Dataset version already exists: {out_path}")

    _write_canonical_json(out_path, records)
    sha256_hex = compute_file_sha256(out_path)
    checksum_path = data_dir / f"p3_dataset_v{cleaned_version}.sha256"
    with checksum_path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(f"{sha256_hex}  {out_path.name}\n")

    return {
        "version": cleaned_version,
        "path": str(out_path),
        "checksum_path": str(checksum_path),
        "sha256": sha256_hex,
        "total_records": len(records),
        "notes": notes,
    }


def save_experiment_result(
    category: str,
    filename: str,
    payload: dict[str, Any],
    *,
    results_dir: Path = EXPERIMENT_RESULTS_DIR,
) -> Path:
    """Save tuning, baseline, ablation, or final_test results separately."""
    if category not in VALID_RESULT_CATEGORIES:
        raise ValueError(
            f"category must be one of {sorted(VALID_RESULT_CATEGORIES)}, got {category!r}."
        )
    safe_name = Path(filename).name
    if not safe_name.endswith(".json"):
        raise ValueError(f"Result filename must end with '.json': {filename!r}")

    target = results_dir / category / safe_name
    _write_canonical_json(target, payload)
    return target
