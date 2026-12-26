"""PyCAPTA P3: Final Research Evaluation Runner.

Reads strictly from the immutable P2 snapshot (checksum-verified) and the
saved seed-42 train/validation/test split assignments.

Pipeline:
1. Verify P2 snapshot SHA-256 checksum.
2. Tune provenance/context weights and decision thresholds using TRAIN + VAL only.
3. Freeze the selected configuration before any test-set evaluation.
4. Run all six P1 baseline comparisons with McNemar's paired test.
5. Run the component ablation study.
6. Evaluate the untouched TEST split once via the real end-to-end local-index
   pipeline, measuring decision latency and failure rates.
7. Re-verify P2 snapshot SHA-256 checksum.
"""

from __future__ import annotations

import time
from typing import Any

from benchmark.baselines import (
    BaseBaseline,
    ContextOnlyBaseline,
    ExistenceOnlyBaseline,
    NameSimilarityOnlyBaseline,
    ProvenanceOnlyBaseline,
    PyCAPTACombinedBaseline,
    TfidfKeywordContextBaseline,
)
from benchmark.e2e_evaluation import LocalTestIndexSession
from benchmark.evaluation import BenchmarkEvaluator
from benchmark.metrics import (
    compute_binary_research_metrics,
    compute_scenario_breakdown,
    mcnemar_test,
    summarize_latency_and_failures,
)
from benchmark.snapshot import (
    load_p2_snapshot,
    load_p2_splits,
    save_experiment_result,
    verify_snapshot_checksum,
)
from decision.engine import DecisionEngine, FusionPolicy
from decision.scoring import RiskScorer, RiskScoringConfig
from provenance.analyzer import PyPIProvenanceAnalyzer

# Predefined search ranges for validation-based tuning.
WEIGHT_GRID: tuple[float, ...] = (0.4, 0.5, 0.6, 0.7, 0.8)
ALLOW_MAX_GRID: tuple[float, ...] = (20.0, 25.0, 30.0, 35.0)
REVIEW_MAX_GRID: tuple[float, ...] = (60.0, 65.0, 70.0, 75.0)
ESTABLISHED_ADJ_GRID: tuple[bool, ...] = (False, True)
ESTABLISHED_DISCOUNT_WHEN_ENABLED = 0.25

DEFAULT_CONFIG: dict[str, Any] = {
    "provenance_weight": 0.6,
    "context_weight": 0.4,
    "allow_max": 30.0,
    "review_max": 70.0,
    "enable_established_adjustment": False,
    "established_context_discount": 0.0,
    "enable_high_provenance_safeguard": True,
}


def load_verified_splits() -> tuple[dict[str, list[dict[str, Any]]], dict[str, Any], str]:
    """Load P2 snapshot with SHA-256 verification and reconstruct exact splits."""
    ok, actual_sha, expected_sha = verify_snapshot_checksum()
    if not ok:
        raise ValueError(
            f"P2 snapshot checksum mismatch before P3 run: expected={expected_sha}, actual={actual_sha}"
        )

    records = load_p2_snapshot(verify_checksum=True)
    splits_meta = load_p2_splits()
    by_id = {str(r["record_id"]): r for r in records}

    splits: dict[str, list[dict[str, Any]]] = {}
    for split_name in ("train", "val", "test"):
        ids = splits_meta["record_ids"][split_name]
        splits[split_name] = [by_id[str(rid)] for rid in ids]

    return splits, splits_meta, actual_sha


def _build_scorer_and_engine(cfg: dict[str, Any]) -> tuple[RiskScorer, DecisionEngine]:
    scorer = RiskScorer(
        RiskScoringConfig(
            provenance_weight=float(cfg["provenance_weight"]),
            context_weight=float(cfg["context_weight"]),
        )
    )
    policy = FusionPolicy(
        enable_high_provenance_safeguard=bool(cfg.get("enable_high_provenance_safeguard", True)),
        enable_established_adjustment=bool(cfg.get("enable_established_adjustment", False)),
        established_context_discount=(
            float(cfg.get("established_context_discount", 0.0))
            if cfg.get("enable_established_adjustment", False)
            else 0.0
        ),
    )
    engine = DecisionEngine(
        allow_max=float(cfg["allow_max"]),
        review_max=float(cfg["review_max"]),
        fusion_policy=policy,
    )
    return scorer, engine


def _evaluate_predictions_with_metadata(
    records: list[dict[str, Any]],
    predictions: list[dict[str, Any]],
) -> dict[str, Any]:
    """Attach group_id / adaptive_attack_type and compute full P3 metrics."""
    evaluator = BenchmarkEvaluator()
    enriched: list[dict[str, Any]] = []
    for rec, pred in zip(records, predictions):
        enriched.append(
            {
                **pred,
                "record_id": rec.get("record_id"),
                "group_id": rec.get("group_id"),
                "adaptive_attack_type": rec.get("adaptive_attack_type"),
                "evidence_source": rec.get("evidence_source"),
                "ground_truth_label": rec.get("ground_truth_label"),
                "expected_decision": rec.get("expected_decision"),
            }
        )

    y_true = [p["expected_decision"] for p in enriched]
    y_pred = [p["predicted_decision"] for p in enriched]

    return {
        "three_class_evaluation": evaluator._compute_three_class_metrics(y_true, y_pred),
        "binary_evaluation": compute_binary_research_metrics(enriched),
        "scenario_breakdown": compute_scenario_breakdown(enriched),
        "predictions": enriched,
    }


def _binary_correctness_vector(predictions: list[dict[str, Any]]) -> list[bool]:
    """Return binary correctness flags for items with BENIGN/SUSPICIOUS labels."""
    vec: list[bool] = []
    for item in predictions:
        gt = item["ground_truth_label"]
        if gt == "UNKNOWN":
            continue
        flagged = item["predicted_decision"] in {"REVIEW", "BLOCK"}
        expected_flagged = gt == "SUSPICIOUS"
        vec.append(flagged == expected_flagged)
    return vec


def _distance_to_default(cfg: dict[str, Any]) -> float:
    return (
        abs(cfg["provenance_weight"] - DEFAULT_CONFIG["provenance_weight"])
        + abs(cfg["allow_max"] - DEFAULT_CONFIG["allow_max"]) / 100.0
        + abs(cfg["review_max"] - DEFAULT_CONFIG["review_max"]) / 100.0
        + (0.1 if cfg["enable_established_adjustment"] else 0.0)
    )


def tune_on_train_val(
    train_records: list[dict[str, Any]],
    val_records: list[dict[str, Any]],
    *,
    dataset_sha256: str,
    seed: int,
) -> dict[str, Any]:
    """Grid-search weights & thresholds using TRAIN + VAL only (never TEST).

    Selection objective on validation split:
        utility = binary_f1 - 0.5 * binary_fpr
    Tie-breakers:
        1. higher validation three-class macro_f1
        2. closer to default configuration (0.6/0.4, 30/70, established_adj=False)
    """
    history: list[dict[str, Any]] = []
    best_entry: dict[str, Any] | None = None
    best_key: tuple[float, float, float] | None = None

    for prov_w in WEIGHT_GRID:
        ctx_w = round(1.0 - prov_w, 4)
        for allow_max in ALLOW_MAX_GRID:
            for review_max in REVIEW_MAX_GRID:
                if allow_max >= review_max:
                    continue
                for est_adj in ESTABLISHED_ADJ_GRID:
                    cfg = {
                        "provenance_weight": prov_w,
                        "context_weight": ctx_w,
                        "allow_max": allow_max,
                        "review_max": review_max,
                        "enable_established_adjustment": est_adj,
                        "established_context_discount": (
                            ESTABLISHED_DISCOUNT_WHEN_ENABLED if est_adj else 0.0
                        ),
                        "enable_high_provenance_safeguard": True,
                    }
                    scorer, engine = _build_scorer_and_engine(cfg)
                    baseline = PyCAPTACombinedBaseline(
                        risk_scorer=scorer, decision_engine=engine
                    )

                    train_metrics = _evaluate_predictions_with_metadata(
                        train_records, baseline.evaluate_dataset(train_records)
                    )
                    val_metrics = _evaluate_predictions_with_metadata(
                        val_records, baseline.evaluate_dataset(val_records)
                    )

                    val_f1 = val_metrics["binary_evaluation"]["f1_score"]
                    val_fpr = val_metrics["binary_evaluation"]["fpr"]
                    val_macro = val_metrics["three_class_evaluation"]["macro_f1"]
                    utility = round(val_f1 - 0.5 * val_fpr, 6)

                    entry = {
                        "config": cfg,
                        "val_utility": utility,
                        "val_binary_f1": val_f1,
                        "val_binary_fpr": val_fpr,
                        "val_binary_fnr": val_metrics["binary_evaluation"]["fnr"],
                        "val_macro_f1": val_macro,
                        "train_binary_f1": train_metrics["binary_evaluation"]["f1_score"],
                        "train_binary_fpr": train_metrics["binary_evaluation"]["fpr"],
                        "train_macro_f1": train_metrics["three_class_evaluation"]["macro_f1"],
                    }
                    history.append(entry)

                    key = (utility, val_macro, -_distance_to_default(cfg))
                    if best_key is None or key > best_key:
                        best_key = key
                        best_entry = entry

    assert best_entry is not None

    # Record default baseline on train+val explicitly.
    def_scorer, def_engine = _build_scorer_and_engine(DEFAULT_CONFIG)
    def_baseline = PyCAPTACombinedBaseline(
        risk_scorer=def_scorer, decision_engine=def_engine
    )
    default_val = _evaluate_predictions_with_metadata(
        val_records, def_baseline.evaluate_dataset(val_records)
    )

    return {
        "dataset_version": "2.0.0",
        "dataset_sha256": dataset_sha256,
        "seed": seed,
        "splits_used": ["train", "val"],
        "test_split_touched": False,
        "train_size": len(train_records),
        "val_size": len(val_records),
        "search_space": {
            "provenance_weight": list(WEIGHT_GRID),
            "allow_max": list(ALLOW_MAX_GRID),
            "review_max": list(REVIEW_MAX_GRID),
            "enable_established_adjustment": list(ESTABLISHED_ADJ_GRID),
            "established_context_discount_when_enabled": ESTABLISHED_DISCOUNT_WHEN_ENABLED,
        },
        "selection_metric": "binary_f1 - 0.5 * binary_fpr (tie-break: macro_f1, closeness to default)",
        "total_candidates_evaluated": len(history),
        "default_baseline_val": {
            "config": DEFAULT_CONFIG,
            "binary_evaluation": default_val["binary_evaluation"],
            "three_class_evaluation": default_val["three_class_evaluation"],
        },
        "selected_config": best_entry["config"],
        "selected_summary": best_entry,
        "tuning_history": history,
    }


def _evaluate_baselines_on_split(
    records: list[dict[str, Any]],
    selected_config: dict[str, Any],
) -> dict[str, Any]:
    scorer, engine = _build_scorer_and_engine(selected_config)
    baselines: list[BaseBaseline] = [
        ExistenceOnlyBaseline(),
        NameSimilarityOnlyBaseline(),
        ProvenanceOnlyBaseline(),
        ContextOnlyBaseline(),
        TfidfKeywordContextBaseline(),
        PyCAPTACombinedBaseline(risk_scorer=scorer, decision_engine=engine),
    ]

    results: dict[str, Any] = {}
    correctness_by_name: dict[str, list[bool]] = {}

    for baseline in baselines:
        preds = baseline.evaluate_dataset(records)
        metrics = _evaluate_predictions_with_metadata(records, preds)
        results[baseline.name] = {
            "config": baseline.get_config(),
            "three_class_evaluation": metrics["three_class_evaluation"],
            "binary_evaluation": metrics["binary_evaluation"],
            "scenario_breakdown": metrics["scenario_breakdown"],
        }
        correctness_by_name[baseline.name] = _binary_correctness_vector(
            metrics["predictions"]
        )

    pycapta_vec = correctness_by_name["pycapta_combined"]
    mcnemar_comparisons = {
        name: mcnemar_test(
            pycapta_vec,
            vec,
            label_a="pycapta_combined",
            label_b=name,
        )
        for name, vec in correctness_by_name.items()
        if name != "pycapta_combined"
    }

    return {
        "split_size": len(records),
        "results": results,
        "mcnemar_vs_pycapta_combined": mcnemar_comparisons,
    }


def run_ablation_study(
    records: list[dict[str, Any]],
    selected_config: dict[str, Any],
    *,
    split_name: str,
    dataset_sha256: str,
    seed: int,
) -> dict[str, Any]:
    """Compare full PyCAPTA against ablated configurations on identical records."""
    no_est_cfg = {**selected_config, "enable_established_adjustment": False, "established_context_discount": 0.0}
    no_safeguard_cfg = {**selected_config, "enable_high_provenance_safeguard": False}

    variants: list[tuple[str, BaseBaseline]] = [
        (
            "full_pycapta_selected",
            PyCAPTACombinedBaseline(*_build_scorer_and_engine(selected_config)),
        ),
        (
            "full_pycapta_default",
            PyCAPTACombinedBaseline(*_build_scorer_and_engine(DEFAULT_CONFIG)),
        ),
        (
            "without_established_adjustment",
            PyCAPTACombinedBaseline(*_build_scorer_and_engine(no_est_cfg)),
        ),
        (
            "without_high_provenance_safeguard",
            PyCAPTACombinedBaseline(*_build_scorer_and_engine(no_safeguard_cfg)),
        ),
        ("provenance_only", ProvenanceOnlyBaseline()),
        ("context_only", ContextOnlyBaseline()),
    ]

    results: dict[str, Any] = {}
    correctness_by_variant: dict[str, list[bool]] = {}
    for name, baseline in variants:
        preds = baseline.evaluate_dataset(records)
        metrics = _evaluate_predictions_with_metadata(records, preds)
        results[name] = {
            "config": baseline.get_config(),
            "three_class_evaluation": metrics["three_class_evaluation"],
            "binary_evaluation": metrics["binary_evaluation"],
            "scenario_breakdown": metrics["scenario_breakdown"],
        }
        correctness_by_variant[name] = _binary_correctness_vector(metrics["predictions"])

    ref_vec = correctness_by_variant["full_pycapta_selected"]
    mcnemar_vs_full = {
        name: mcnemar_test(ref_vec, vec, label_a="full_pycapta_selected", label_b=name)
        for name, vec in correctness_by_variant.items()
        if name != "full_pycapta_selected"
    }

    return {
        "dataset_version": "2.0.0",
        "dataset_sha256": dataset_sha256,
        "seed": seed,
        "split_name": split_name,
        "split_size": len(records),
        "variants": results,
        "mcnemar_vs_full_selected": mcnemar_vs_full,
    }


def _run_timed_e2e_test(
    test_records: list[dict[str, Any]],
    selected_config: dict[str, Any],
) -> dict[str, Any]:
    """Evaluate untouched TEST split once through real PyPIProvenanceAnalyzer + scoring + engine."""
    session = LocalTestIndexSession(test_records)
    prov_analyzer = PyPIProvenanceAnalyzer(
        base_url="https://test-index.local/pypi",
        session=session,  # type: ignore[arg-type]
    )
    scorer, engine = _build_scorer_and_engine(selected_config)

    predictions: list[dict[str, Any]] = []
    latencies_ms: list[float] = []
    error_count = 0

    for record in test_records:
        start = time.perf_counter()
        try:
            prov_data = prov_analyzer.analyze(record["package_name"])
            if prov_data.get("error"):
                error_count += 1
            pkg_exists = bool(prov_data.get("package_exists", False))
            ctx_data = {
                "package_name": record["package_name"],
                "similarity_score": record.get("context_similarity") if pkg_exists else None,
            }
            risk_result = scorer.calculate_risk(prov_data, ctx_data)
            dec_result = engine.evaluate(
                risk_result, package_exists=pkg_exists, provenance_data=prov_data
            )
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            latencies_ms.append(elapsed_ms)
            predictions.append(
                {
                    "record_id": record.get("record_id"),
                    "package_name": record["package_name"],
                    "group_id": record.get("group_id"),
                    "adaptive_attack_type": record.get("adaptive_attack_type"),
                    "evidence_source": record.get("evidence_source"),
                    "ground_truth_label": record.get("ground_truth_label"),
                    "expected_decision": record.get("expected_decision"),
                    "predicted_decision": dec_result["decision"],
                    "risk_score": dec_result["overall_risk"],
                    "provenance_risk": risk_result["provenance_risk"],
                    "context_risk": risk_result["context_risk"],
                    "safeguard_triggered": dec_result["safeguard_triggered"],
                    "adjustment_applied": dec_result["adjustment_applied"],
                    "latency_ms": round(elapsed_ms, 4),
                }
            )
        except Exception as exc:  # pragma: no cover - defensive fail-closed path
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            latencies_ms.append(elapsed_ms)
            error_count += 1
            predictions.append(
                {
                    "record_id": record.get("record_id"),
                    "package_name": record["package_name"],
                    "group_id": record.get("group_id"),
                    "adaptive_attack_type": record.get("adaptive_attack_type"),
                    "evidence_source": record.get("evidence_source"),
                    "ground_truth_label": record.get("ground_truth_label"),
                    "expected_decision": record.get("expected_decision"),
                    "predicted_decision": "BLOCK",
                    "risk_score": 100.0,
                    "error": str(exc),
                    "latency_ms": round(elapsed_ms, 4),
                }
            )

    metrics = _evaluate_predictions_with_metadata(test_records, predictions)
    latency_summary = summarize_latency_and_failures(
        latencies_ms=latencies_ms,
        error_count=error_count,
        total_count=len(test_records),
    )

    evidence_counts: dict[str, int] = {}
    for rec in test_records:
        src = str(rec.get("evidence_source"))
        evidence_counts[src] = evidence_counts.get(src, 0) + 1

    return {
        "dataset_version": "2.0.0",
        "split_name": "test",
        "dataset_size": len(test_records),
        "evidence_breakdown": {
            "synthetic": evidence_counts.get("synthetic", 0),
            "simulated": evidence_counts.get("simulated", 0),
            "verified": evidence_counts.get("verified", 0),
        },
        "frozen_config": selected_config,
        "latency_and_failures": latency_summary,
        "three_class_evaluation": metrics["three_class_evaluation"],
        "binary_evaluation": metrics["binary_evaluation"],
        "scenario_breakdown": metrics["scenario_breakdown"],
        "predictions": metrics["predictions"],
        "limitations": (
            "Evaluated on the untouched seed-42 test split (43 records) using an "
            "isolated local test index. Contains 0 verified real-world records; "
            "do not generalize these metrics as real-world empirical effectiveness."
        ),
    }


def run_full_p3_evaluation(*, save_artifacts: bool = True) -> dict[str, Any]:
    """Execute the complete reproducible P3 evaluation workflow."""
    splits, splits_meta, sha_before = load_verified_splits()
    seed = int(splits_meta["seed"])

    # Step 1: Validation-based tuning on TRAIN + VAL ONLY.
    tuning_results = tune_on_train_val(
        splits["train"],
        splits["val"],
        dataset_sha256=sha_before,
        seed=seed,
    )
    selected_config = dict(tuning_results["selected_config"])

    # Step 2: Baseline comparisons (validation and frozen test kept separate).
    baseline_results = {
        "dataset_version": "2.0.0",
        "dataset_sha256": sha_before,
        "seed": seed,
        "selected_config": selected_config,
        "validation": _evaluate_baselines_on_split(splits["val"], selected_config),
        "test": _evaluate_baselines_on_split(splits["test"], selected_config),
    }

    # Step 3: Ablation study on frozen test split.
    ablation_results = run_ablation_study(
        splits["test"],
        selected_config,
        split_name="test",
        dataset_sha256=sha_before,
        seed=seed,
    )

    # Step 4: Final untouched test evaluation via real end-to-end local index.
    final_test_results = _run_timed_e2e_test(splits["test"], selected_config)
    final_test_results["dataset_sha256"] = sha_before
    final_test_results["seed"] = seed

    # Step 5: Re-verify immutable P2 snapshot checksum.
    ok_after, sha_after, _ = verify_snapshot_checksum()
    if not ok_after or sha_after != sha_before:
        raise RuntimeError(
            f"P2 snapshot integrity violation detected! before={sha_before}, after={sha_after}"
        )

    saved_paths: dict[str, str] = {}
    if save_artifacts:
        saved_paths["tuning"] = str(
            save_experiment_result("tuning", "p3_tuning_results.json", tuning_results)
        )
        saved_paths["baselines"] = str(
            save_experiment_result("baselines", "p3_baseline_comparison.json", baseline_results)
        )
        saved_paths["ablation"] = str(
            save_experiment_result("ablation", "p3_ablation_study.json", ablation_results)
        )
        saved_paths["final_test"] = str(
            save_experiment_result("final_test", "p3_final_test_results.json", final_test_results)
        )

    return {
        "dataset_sha256_before": sha_before,
        "dataset_sha256_after": sha_after,
        "snapshot_intact": ok_after and (sha_after == sha_before),
        "saved_paths": saved_paths,
        "tuning": tuning_results,
        "baselines": baseline_results,
        "ablation": ablation_results,
        "final_test": final_test_results,
    }


if __name__ == "__main__":
    import json

    summary = run_full_p3_evaluation(save_artifacts=True)
    print(
        json.dumps(
            {
                "snapshot_intact": summary["snapshot_intact"],
                "sha256": summary["dataset_sha256_after"],
                "selected_config": summary["tuning"]["selected_config"],
                "saved_paths": summary["saved_paths"],
            },
            indent=2,
        )
    )
