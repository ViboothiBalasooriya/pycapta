"""Unit and integrity tests for PyCAPTA P3 Final Research Evaluation."""

from __future__ import annotations

import json
from pathlib import Path

from benchmark import (
    EXPERIMENT_RESULTS_DIR,
    compute_pr_auc,
    compute_roc_auc,
    load_verified_splits,
    mcnemar_test,
    run_full_p3_evaluation,
    tune_on_train_val,
    verify_snapshot_checksum,
    wilson_ci_95,
)


def test_wilson_ci_and_auc_edge_cases() -> None:
    """Statistical helpers handle valid and degenerate inputs safely."""
    ci = wilson_ci_95(9, 10)
    assert ci["valid"] is True
    assert 0.0 <= ci["lower"] <= ci["estimate"] <= ci["upper"] <= 1.0

    empty_ci = wilson_ci_95(0, 0)
    assert empty_ci["valid"] is False

    # Single-class AUC must safely return valid=False, value=None.
    roc_single = compute_roc_auc([1, 1, 1], [0.2, 0.5, 0.9])
    assert roc_single["valid"] is False
    assert roc_single["value"] is None

    pr_single = compute_pr_auc([0, 0, 0], [0.1, 0.2, 0.3])
    assert pr_single["valid"] is False
    assert pr_single["value"] is None

    # Valid separable scores yield 1.0.
    assert compute_roc_auc([0, 0, 1, 1], [0.1, 0.2, 0.8, 0.9])["value"] == 1.0
    assert compute_pr_auc([0, 0, 1, 1], [0.1, 0.2, 0.8, 0.9])["value"] == 1.0


def test_mcnemar_test_exact_and_no_discordant() -> None:
    """McNemar's test computes exact binomial p-values and handles zero discordance."""
    res_same = mcnemar_test([True, False, True], [True, False, True])
    assert res_same["valid"] is False
    assert res_same["p_value"] == 1.0
    assert res_same["significant"] is False

    res_diff = mcnemar_test(
        [True] * 8 + [False] * 2,
        [False] * 8 + [False] * 2,
        label_a="pycapta",
        label_b="baseline",
    )
    assert res_diff["valid"] is True
    assert res_diff["b_a_only_correct"] == 8
    assert res_diff["c_b_only_correct"] == 0
    assert res_diff["p_value"] < 0.05
    assert res_diff["significant"] is True


def test_tuning_never_touches_test_split() -> None:
    """tune_on_train_val records splits_used=['train', 'val'] and test_split_touched=False."""
    splits, splits_meta, sha = load_verified_splits()
    tuning = tune_on_train_val(
        splits["train"],
        splits["val"],
        dataset_sha256=sha,
        seed=int(splits_meta["seed"]),
    )
    assert tuning["splits_used"] == ["train", "val"]
    assert tuning["test_split_touched"] is False
    assert tuning["train_size"] == 132
    assert tuning["val_size"] == 45
    assert tuning["total_candidates_evaluated"] > 0


def test_p3_artifacts_exist_and_snapshot_checksum_intact() -> None:
    """Saved P3 result artifacts exist separately and P2 snapshot checksum is unchanged."""
    expected_files = {
        "tuning": EXPERIMENT_RESULTS_DIR / "tuning" / "p3_tuning_results.json",
        "baselines": EXPERIMENT_RESULTS_DIR / "baselines" / "p3_baseline_comparison.json",
        "ablation": EXPERIMENT_RESULTS_DIR / "ablation" / "p3_ablation_study.json",
        "final_test": EXPERIMENT_RESULTS_DIR / "final_test" / "p3_final_test_results.json",
    }
    for key, path in expected_files.items():
        assert path.exists(), f"Missing P3 artifact for {key}: {path}"
        data = json.loads(path.read_text(encoding="utf-8"))
        assert data["dataset_version"] == "2.0.0"

    final_test = json.loads(expected_files["final_test"].read_text(encoding="utf-8"))
    assert final_test["dataset_size"] == 43
    assert final_test["evidence_breakdown"]["verified"] == 0
    assert "latency_and_failures" in final_test
    assert "ci_95" in final_test["binary_evaluation"]

    ok, actual_sha, expected_sha = verify_snapshot_checksum()
    assert ok is True
    assert actual_sha == expected_sha
    assert actual_sha == final_test["dataset_sha256"]


def test_run_full_p3_evaluation_reproducible_without_modifying_snapshot() -> None:
    """Re-running P3 in-memory preserves snapshot SHA-256 and reproduces selected config."""
    report = run_full_p3_evaluation(save_artifacts=False)
    assert report["snapshot_intact"] is True
    assert report["dataset_sha256_before"] == report["dataset_sha256_after"]
    assert report["final_test"]["dataset_size"] == 43
    assert report["final_test"]["binary_evaluation"]["fpr"] == 0.0
    assert report["final_test"]["binary_evaluation"]["f1_score"] == 0.96
