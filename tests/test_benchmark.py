"""Unit tests for the PyCAPTA Benchmark Dataset and Evaluation Engine."""

from __future__ import annotations

import json
from pathlib import Path

from benchmark import (
    BenchmarkEvaluator,
    DATASET_VERSION,
    load_benchmark_dataset,
    validate_dataset,
)


def test_dataset_loading() -> None:
    """Benchmark dataset loads deterministically with all scenario categories."""
    records = load_benchmark_dataset()
    assert len(records) >= 6
    categories = {r["category"] for r in records}
    assert {
        "established_legitimate",
        "new_legitimate",
        "missing_provenance",
        "unrelated_to_task",
        "non_existing",
        "curated_suspicious",
    }.issubset(categories)


def test_dataset_schema_validation() -> None:
    """validate_dataset passes valid records and catches schema violations."""
    records = load_benchmark_dataset()
    is_valid, errors = validate_dataset(records)
    assert is_valid is True
    assert errors == []

    bad_records = [{"package_name": "only-name", "expected_decision": "INVALID"}]
    is_valid_bad, bad_errors = validate_dataset(bad_records)
    assert is_valid_bad is False
    assert len(bad_errors) >= 1


def test_accuracy_calculation() -> None:
    """Accuracy equals correct predictions divided by total predictions."""
    evaluator = BenchmarkEvaluator()
    acc = evaluator.calculate_accuracy(
        ["ALLOW", "REVIEW", "BLOCK", "ALLOW"],
        ["ALLOW", "BLOCK", "BLOCK", "ALLOW"],
    )
    assert acc == 0.75


def test_precision_calculation() -> None:
    """Precision equals TP / (TP + FP)."""
    evaluator = BenchmarkEvaluator()
    assert evaluator.calculate_precision(tp=3, fp=1) == 0.75


def test_recall_calculation() -> None:
    """Recall equals TP / (TP + FN)."""
    evaluator = BenchmarkEvaluator()
    assert evaluator.calculate_recall(tp=3, fn=1) == 0.75


def test_f1_score_calculation() -> None:
    """F1 equals 2 * P * R / (P + R)."""
    evaluator = BenchmarkEvaluator()
    assert evaluator.calculate_f1_score(precision=0.8, recall=0.5) == 0.6154


def test_false_positive_rate() -> None:
    """FPR equals FP / (FP + TN)."""
    evaluator = BenchmarkEvaluator()
    assert evaluator.calculate_false_positive_rate(fp=1, tn=3) == 0.25


def test_confusion_matrix_generation() -> None:
    """Confusion matrix counts true vs predicted labels accurately."""
    evaluator = BenchmarkEvaluator()
    matrix = evaluator.generate_confusion_matrix(
        ["ALLOW", "ALLOW", "REVIEW", "BLOCK"],
        ["ALLOW", "REVIEW", "REVIEW", "BLOCK"],
    )
    assert matrix["ALLOW"]["ALLOW"] == 1
    assert matrix["ALLOW"]["REVIEW"] == 1
    assert matrix["REVIEW"]["REVIEW"] == 1
    assert matrix["BLOCK"]["BLOCK"] == 1


def test_three_class_evaluation() -> None:
    """Three-class evaluation computes accuracy, per-class metrics, and macro F1."""
    evaluator = BenchmarkEvaluator()
    records = load_benchmark_dataset()
    report = evaluator.generate_evaluation_report(records)

    three = report["three_class_evaluation"]
    assert three["accuracy"] == 1.0
    assert three["macro_f1"] == 1.0
    assert set(three["per_class"].keys()) == {"ALLOW", "REVIEW", "BLOCK"}


def test_binary_evaluation() -> None:
    """Binary evaluation maps ALLOW->NOT_FLAGGED, REVIEW/BLOCK->FLAGGED."""
    evaluator = BenchmarkEvaluator()
    records = load_benchmark_dataset()
    report = evaluator.generate_evaluation_report(records)

    binary = report["binary_evaluation"]
    # Dataset has: 2 BENIGN ALLOW (TN=2), 1 BENIGN REVIEW (new_legitimate -> FP=1),
    # 3 SUSPICIOUS BLOCK (TP=3), 0 FN, 2 UNKNOWN excluded.
    assert binary["tp"] == 3
    assert binary["fp"] == 1
    assert binary["tn"] == 2
    assert binary["fn"] == 0
    assert binary["unknown_excluded"] == 2
    assert binary["precision"] == 0.75
    assert binary["recall"] == 1.0
    assert binary["false_positive_rate"] == 0.3333


def test_empty_dataset_handling() -> None:
    """Empty dataset produces a valid report with zeroed metrics."""
    evaluator = BenchmarkEvaluator()
    report = evaluator.generate_evaluation_report([])

    assert report["dataset_size"] == 0
    assert report["three_class_evaluation"]["accuracy"] == 0.0
    assert report["binary_evaluation"]["precision"] == 0.0
    assert report["binary_evaluation"]["false_positive_rate"] == 0.0


def test_zero_division_handling() -> None:
    """All metric helpers return 0.0 safely when denominators are zero."""
    evaluator = BenchmarkEvaluator()
    assert evaluator.calculate_accuracy([], []) == 0.0
    assert evaluator.calculate_precision(0, 0) == 0.0
    assert evaluator.calculate_recall(0, 0) == 0.0
    assert evaluator.calculate_f1_score(0.0, 0.0) == 0.0
    assert evaluator.calculate_false_positive_rate(0, 0) == 0.0


def test_json_report_generation(tmp_path: Path) -> None:
    """Evaluation report writes valid JSON and readable text summary files."""
    evaluator = BenchmarkEvaluator()
    records = load_benchmark_dataset()

    json_file = tmp_path / "report.json"
    text_file = tmp_path / "summary.txt"

    report = evaluator.generate_evaluation_report(
        records,
        output_json_path=json_file,
        output_text_path=text_file,
    )

    assert json_file.exists()
    assert text_file.exists()

    loaded = json.loads(json_file.read_text(encoding="utf-8"))
    assert loaded["dataset_version"] == DATASET_VERSION
    assert loaded["dataset_size"] == len(records)
    assert report["evidence_breakdown"]["synthetic"] == len(records)
    assert "PyCAPTA Benchmark Evaluation Summary" in text_file.read_text(
        encoding="utf-8"
    )
