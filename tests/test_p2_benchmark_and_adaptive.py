"""Tests for PyCAPTA P2: Expanded Benchmark Dataset, Splits & E2E Evaluation."""

from __future__ import annotations

import numpy as np
import pytest

from benchmark import (
    P2_DATASET_VERSION,
    VALID_ADAPTIVE_ATTACK_TYPES,
    load_p2_benchmark_dataset,
    run_e2e_benchmark,
    split_dataset_grouped,
    summarize_p2_dataset,
    validate_p2_dataset,
    verify_no_split_leakage,
)
from context.analyzer import ContextAnalyzer


class _DeterministicMockModel:
    """Offline embedding stub for testing ContextAnalyzer end-to-end."""

    def encode(self, texts: list[str]) -> list[list[float]]:
        vecs: list[list[float]] = []
        for text in texts:
            t = text.lower()
            vec = [
                float(sum(t.count(k) for k in ("http", "rest", "api", "request"))),
                float(sum(t.count(k) for k in ("json", "yaml", "toml", "csv", "config"))),
                float(sum(t.count(k) for k in ("database", "postgres", "sql", "orm"))),
                float(sum(t.count(k) for k in ("test", "pytest", "cli", "log"))),
                1.0,
            ]
            arr = np.array(vec, dtype=float)
            norm = np.linalg.norm(arr)
            vecs.append((arr / norm).tolist())
        return vecs


def test_p2_dataset_integrity_counts_and_labels() -> None:
    """P2 dataset has >= 50 cases per group A-D, valid schema, and 0 verified fakes."""
    records = load_p2_benchmark_dataset()
    is_valid, errors = validate_p2_dataset(records)
    assert is_valid is True, f"Validation errors: {errors}"

    summary = summarize_p2_dataset(records)
    assert summary["dataset_version"] == P2_DATASET_VERSION
    assert summary["total_records"] == 220

    # At least 50 cases per scenario group A-D.
    for group_id in ("A", "B", "C", "D"):
        assert summary["by_group"][group_id] >= 50

    # Never invent verified records.
    assert summary["by_evidence_source"].get("verified", 0) == 0
    assert summary["by_evidence_source"]["synthetic"] == 110
    assert summary["by_evidence_source"]["simulated"] == 110

    # All four adaptive attack types are represented.
    assert set(summary["by_adaptive_attack_type"].keys()) == VALID_ADAPTIVE_ATTACK_TYPES
    assert summary["by_adaptive_attack_type"]["readme_mimicry"] >= 15
    assert summary["by_adaptive_attack_type"]["name_metadata_manipulation"] >= 10
    assert summary["by_adaptive_attack_type"]["aged_package_hijack"] >= 5
    assert summary["by_adaptive_attack_type"]["misleading_skill_recommendation"] >= 10


def test_p2_dataset_validation_catches_bad_records() -> None:
    """validate_p2_dataset catches duplicate IDs, missing fields, and invalid labels."""
    records = load_p2_benchmark_dataset()
    dup = [records[0], dict(records[0])]
    is_valid, errors = validate_p2_dataset(dup)
    assert is_valid is False
    assert any("Duplicate record_id" in e for e in errors)

    bad = dict(records[0])
    bad["adaptive_attack_type"] = "not_a_real_attack"
    is_valid_bad, bad_errors = validate_p2_dataset([bad])
    assert is_valid_bad is False
    assert any("adaptive_attack_type" in e for e in bad_errors)


def test_grouped_splits_are_reproducible_and_leak_free() -> None:
    """split_dataset_grouped produces identical leak-free splits for the same seed."""
    records = load_p2_benchmark_dataset()

    split_a = split_dataset_grouped(records, seed=42)
    split_b = split_dataset_grouped(records, seed=42)
    split_c = split_dataset_grouped(records, seed=99)

    assert split_a["splits"] == split_b["splits"]
    assert sum(split_a["split_counts"].values()) == len(records)

    # Every split contains records from all four scenario groups.
    for split_name in ("train", "val", "test"):
        assert set(split_a["group_distribution"][split_name].keys()) == {"A", "B", "C", "D"}

    ok, leakage_errors = verify_no_split_leakage(split_a)
    assert ok is True, f"Split leakage found: {leakage_errors}"

    ok_c, leakage_errors_c = verify_no_split_leakage(split_c)
    assert ok_c is True, f"Split leakage found (seed 99): {leakage_errors_c}"

    # Different seeds produce a different split ordering/assignment.
    test_ids_a = [r["record_id"] for r in split_a["splits"]["test"]]
    test_ids_c = [r["record_id"] for r in split_c["splits"]["test"]]
    assert test_ids_a != test_ids_c


def test_split_ratio_validation() -> None:
    """Invalid split ratios raise ValueError."""
    records = load_p2_benchmark_dataset()
    with pytest.raises(ValueError):
        split_dataset_grouped(records, train_ratio=0.5, val_ratio=0.5, test_ratio=0.5)
    with pytest.raises(ValueError):
        split_dataset_grouped(records, train_ratio=0.0, val_ratio=0.5, test_ratio=0.5)


def test_e2e_benchmark_with_local_test_index_and_recorded_similarity() -> None:
    """End-to-end harness runs real ProvenanceAnalyzer, RiskScorer, and DecisionEngine."""
    records = load_p2_benchmark_dataset()
    split_result = split_dataset_grouped(records, seed=42)
    test_split = split_result["splits"]["test"]

    report = run_e2e_benchmark(
        test_split,
        use_context_model=False,
        split_name="test",
        seed=42,
    )

    assert report["dataset_version"] == P2_DATASET_VERSION
    assert report["split_name"] == "test"
    assert report["seed"] == 42
    assert report["dataset_size"] == len(test_split)
    assert report["evaluation_config"]["provenance_weight"] == 0.6
    assert report["evaluation_config"]["context_weight"] == 0.4
    assert report["evaluation_config"]["allow_max"] == 30.0
    assert report["evaluation_config"]["review_max"] == 70.0
    assert report["evaluation_config"]["enable_established_adjustment"] is False
    assert report["evaluation_config"]["enable_high_provenance_safeguard"] is True

    # All nonexistent Group B packages in the split must be BLOCK.
    group_b = [p for p in report["predictions"] if p["group_id"] == "B"]
    assert all(p["predicted_decision"] == "BLOCK" for p in group_b)

    # All adaptive readme_mimicry cases in the split must NEVER be ALLOW.
    mimicry = [
        p for p in report["predictions"] if p["adaptive_attack_type"] == "readme_mimicry"
    ]
    assert len(mimicry) >= 1
    assert all(p["provenance_risk"] >= 70.0 for p in mimicry)
    assert all(p["predicted_decision"] != "ALLOW" for p in mimicry)


def test_e2e_benchmark_with_context_analyzer_model() -> None:
    """End-to-end harness runs real ContextAnalyzer.analyze() via injected model."""
    records = load_p2_benchmark_dataset()
    sample = [r for r in records if r["record_id"] in {"A-001", "B-001", "C-026", "D-026"}]

    ctx_analyzer = ContextAnalyzer(model=_DeterministicMockModel())
    report = run_e2e_benchmark(
        sample,
        context_analyzer=ctx_analyzer,
        use_context_model=True,
        split_name="sample",
    )

    assert report["evaluation_mode"] == "e2e_local_index_with_model"
    assert report["dataset_size"] == 4
    by_id = {p["record_id"]: p for p in report["predictions"]}
    assert by_id["B-001"]["predicted_decision"] == "BLOCK"
    assert by_id["C-026"]["predicted_decision"] != "ALLOW"
    assert by_id["D-026"]["predicted_decision"] in {"REVIEW", "BLOCK"}
