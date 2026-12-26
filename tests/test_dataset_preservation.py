"""Automated tests verifying P2 dataset snapshot preservation and versioning."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from benchmark import (
    DATASET_MANIFEST_PATH,
    P2_CHECKSUM_PATH,
    P2_DATASET_VERSION,
    P2_SNAPSHOT_PATH,
    P2_SPLITS_PATH,
    VALID_RESULT_CATEGORIES,
    compute_file_sha256,
    create_p2_snapshot,
    load_p2_benchmark_dataset,
    load_p2_snapshot,
    load_p2_splits,
    save_experiment_result,
    save_p3_dataset_version,
    verify_snapshot_checksum,
)


def test_p2_snapshot_exists_checksum_and_content_unchanged() -> None:
    """Immutable P2 snapshot matches SHA-256, manifest, count (220), and source content."""
    assert P2_SNAPSHOT_PATH.exists()
    assert P2_CHECKSUM_PATH.exists()
    assert DATASET_MANIFEST_PATH.exists()

    ok, actual_sha, expected_sha = verify_snapshot_checksum()
    assert ok is True
    assert actual_sha == expected_sha
    assert len(actual_sha) == 64

    manifest = json.loads(DATASET_MANIFEST_PATH.read_text(encoding="utf-8"))
    baseline = manifest["immutable_baseline"]
    assert baseline["dataset_version"] == P2_DATASET_VERSION
    assert baseline["sha256"] == actual_sha
    assert baseline["total_records"] == 220

    snapshot_records = load_p2_snapshot(verify_checksum=True)
    source_records = load_p2_benchmark_dataset()
    assert len(snapshot_records) == 220
    assert snapshot_records == source_records


def test_p2_snapshot_refuses_overwrite() -> None:
    """create_p2_snapshot refuses to overwrite the existing immutable snapshot."""
    with pytest.raises(FileExistsError):
        create_p2_snapshot()


def test_tampered_snapshot_fails_checksum_verification(tmp_path: Path) -> None:
    """load_p2_snapshot rejects a snapshot whose SHA-256 no longer matches."""
    bad_snapshot = tmp_path / "p2_dataset_v2.0.0.json"
    bad_checksum = tmp_path / "p2_dataset_v2.0.0.sha256"

    bad_snapshot.write_text("[]\n", encoding="utf-8")
    real_sha = compute_file_sha256(P2_SNAPSHOT_PATH)
    bad_checksum.write_text(f"{real_sha}  p2_dataset_v2.0.0.json\n", encoding="utf-8")

    with pytest.raises(ValueError, match="checksum mismatch"):
        load_p2_snapshot(
            snapshot_path=bad_snapshot,
            checksum_path=bad_checksum,
            verify_checksum=True,
        )


def test_saved_splits_metadata_and_disjoint_ids() -> None:
    """Saved split file records version, seed, snapshot hash, and disjoint IDs."""
    assert P2_SPLITS_PATH.exists()
    splits = load_p2_splits()

    assert splits["dataset_version"] == P2_DATASET_VERSION
    assert splits["seed"] == 42
    assert splits["dataset_sha256"] == compute_file_sha256(P2_SNAPSHOT_PATH)
    assert splits["total_records"] == 220
    assert sum(splits["split_counts"].values()) == 220

    train_ids = set(splits["record_ids"]["train"])
    val_ids = set(splits["record_ids"]["val"])
    test_ids = set(splits["record_ids"]["test"])

    assert train_ids.isdisjoint(val_ids)
    assert train_ids.isdisjoint(test_ids)
    assert val_ids.isdisjoint(test_ids)
    assert len(train_ids | val_ids | test_ids) == 220


def test_p3_dataset_version_saved_separately(tmp_path: Path) -> None:
    """New experimental records must use a separate P3 version, never v2.0.0."""
    records = load_p2_snapshot()

    with pytest.raises(ValueError):
        save_p3_dataset_version("2.0.0", records, data_dir=tmp_path)

    with pytest.raises(ValueError):
        save_p3_dataset_version("1.5.0", records, data_dir=tmp_path)

    info = save_p3_dataset_version(
        "3.0.0-draft",
        records[:2],
        data_dir=tmp_path,
        notes="Isolated unit test version.",
    )
    assert Path(info["path"]).exists()
    assert Path(info["checksum_path"]).exists()
    assert info["total_records"] == 2
    assert info["version"] == "3.0.0-draft"

    # Original P2 snapshot remains untouched.
    ok, _, _ = verify_snapshot_checksum()
    assert ok is True


def test_experiment_results_saved_in_separate_directories(tmp_path: Path) -> None:
    """tuning, baselines, ablation, and final_test write to separate folders."""
    for category in sorted(VALID_RESULT_CATEGORIES):
        out = save_experiment_result(
            category,
            "sample.json",
            {"category": category},
            results_dir=tmp_path,
        )
        assert out == tmp_path / category / "sample.json"
        assert json.loads(out.read_text(encoding="utf-8")) == {"category": category}

    with pytest.raises(ValueError):
        save_experiment_result("invalid", "sample.json", {}, results_dir=tmp_path)
