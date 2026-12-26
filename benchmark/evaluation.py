"""Benchmark evaluation engine for PyCAPTA.

Evaluates RiskScorer and DecisionEngine predictions on reproducible benchmark
datasets using both three-class (ALLOW, REVIEW, BLOCK) and binary
(NOT_FLAGGED vs. FLAGGED) security metrics.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from benchmark.dataset import DATASET_VERSION, VALID_DECISIONS
from decision.engine import DecisionEngine
from decision.scoring import RiskScorer


class BenchmarkEvaluator:
    """Computes three-class and binary evaluation metrics for PyCAPTA."""

    def __init__(
        self,
        risk_scorer: RiskScorer | None = None,
        decision_engine: DecisionEngine | None = None,
    ) -> None:
        """Initialize evaluator with existing RiskScorer and DecisionEngine."""
        self.risk_scorer = risk_scorer or RiskScorer()
        self.decision_engine = decision_engine or DecisionEngine()

    def evaluate_predictions(
        self,
        records: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """Run RiskScorer and DecisionEngine on each benchmark record."""
        if not isinstance(records, list):
            raise TypeError("records must be a list of dictionaries.")

        predictions: list[dict[str, Any]] = []
        for record in records:
            provenance_data = record["provenance_metadata"]
            context_data = {
                "package_name": record["package_name"],
                "similarity_score": record.get("context_similarity"),
            }
            package_exists = bool(provenance_data.get("package_exists", False))

            risk_result = self.risk_scorer.calculate_risk(
                provenance_data, context_data
            )
            decision_result = self.decision_engine.evaluate(
                risk_result, package_exists=package_exists
            )

            predictions.append(
                {
                    "package_name": record["package_name"],
                    "category": record.get("category"),
                    "expected_decision": record["expected_decision"],
                    "predicted_decision": decision_result["decision"],
                    "ground_truth_label": record["ground_truth_label"],
                    "evidence_source": record["evidence_source"],
                    "overall_risk": decision_result["overall_risk"],
                    "provenance_risk": risk_result["provenance_risk"],
                    "context_risk": risk_result["context_risk"],
                }
            )
        return predictions

    @staticmethod
    def calculate_accuracy(y_true: list[str], y_pred: list[str]) -> float:
        """Calculate overall classification accuracy with zero-division safety."""
        if not y_true or len(y_true) != len(y_pred):
            return 0.0
        correct = sum(1 for t, p in zip(y_true, y_pred) if t == p)
        return round(correct / len(y_true), 4)

    @staticmethod
    def calculate_precision(tp: int, fp: int) -> float:
        """Calculate precision = TP / (TP + FP), returning 0.0 on zero division."""
        denom = tp + fp
        if denom == 0:
            return 0.0
        return round(tp / denom, 4)

    @staticmethod
    def calculate_recall(tp: int, fn: int) -> float:
        """Calculate recall = TP / (TP + FN), returning 0.0 on zero division."""
        denom = tp + fn
        if denom == 0:
            return 0.0
        return round(tp / denom, 4)

    @staticmethod
    def calculate_f1_score(precision: float, recall: float) -> float:
        """Calculate F1 = 2 * P * R / (P + R), returning 0.0 on zero division."""
        denom = precision + recall
        if denom == 0.0:
            return 0.0
        return round((2.0 * precision * recall) / denom, 4)

    @staticmethod
    def calculate_false_positive_rate(fp: int, tn: int) -> float:
        """Calculate FPR = FP / (FP + TN), returning 0.0 on zero division."""
        denom = fp + tn
        if denom == 0:
            return 0.0
        return round(fp / denom, 4)

    @staticmethod
    def generate_confusion_matrix(
        y_true: list[str],
        y_pred: list[str],
        labels: list[str] | None = None,
    ) -> dict[str, dict[str, int]]:
        """Generate a nested confusion matrix dict[true_label][pred_label]."""
        target_labels = labels or ["ALLOW", "REVIEW", "BLOCK"]
        matrix: dict[str, dict[str, int]] = {
            true_lbl: {pred_lbl: 0 for pred_lbl in target_labels}
            for true_lbl in target_labels
        }
        for t, p in zip(y_true, y_pred):
            if t in matrix and p in matrix[t]:
                matrix[t][p] += 1
        return matrix

    def _compute_three_class_metrics(
        self,
        y_true: list[str],
        y_pred: list[str],
    ) -> dict[str, Any]:
        """Compute accuracy, per-class P/R/F1, macro-F1, and confusion matrix."""
        classes = ["ALLOW", "REVIEW", "BLOCK"]
        accuracy = self.calculate_accuracy(y_true, y_pred)
        confusion_matrix = self.generate_confusion_matrix(
            y_true, y_pred, labels=classes
        )

        per_class: dict[str, dict[str, Any]] = {}
        f1_values: list[float] = []

        for cls in classes:
            tp = sum(1 for t, p in zip(y_true, y_pred) if t == cls and p == cls)
            fp = sum(1 for t, p in zip(y_true, y_pred) if t != cls and p == cls)
            fn = sum(1 for t, p in zip(y_true, y_pred) if t == cls and p != cls)
            support = sum(1 for t in y_true if t == cls)

            precision = self.calculate_precision(tp, fp)
            recall = self.calculate_recall(tp, fn)
            f1 = self.calculate_f1_score(precision, recall)
            f1_values.append(f1)

            per_class[cls] = {
                "precision": precision,
                "recall": recall,
                "f1_score": f1,
                "support": support,
            }

        macro_f1 = round(sum(f1_values) / len(classes), 4) if classes else 0.0

        return {
            "accuracy": accuracy,
            "per_class": per_class,
            "macro_f1": macro_f1,
            "confusion_matrix": confusion_matrix,
        }

    def _compute_binary_metrics(
        self,
        predictions: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Compute binary security metrics (ALLOW=NOT_FLAGGED, REVIEW/BLOCK=FLAGGED).

        Evaluates against ground_truth_label:
        - SUSPICIOUS -> positive (expected FLAGGED)
        - BENIGN -> negative (expected NOT_FLAGGED)
        - UNKNOWN -> excluded from binary TP/FP/TN/FN and counted separately.
        """
        tp = fp = tn = fn = unknown_count = 0

        for item in predictions:
            gt = item["ground_truth_label"]
            if gt == "UNKNOWN":
                unknown_count += 1
                continue

            flagged = item["predicted_decision"] in {"REVIEW", "BLOCK"}
            is_suspicious = gt == "SUSPICIOUS"

            if is_suspicious and flagged:
                tp += 1
            elif not is_suspicious and flagged:
                fp += 1
            elif not is_suspicious and not flagged:
                tn += 1
            else:
                fn += 1

        precision = self.calculate_precision(tp, fp)
        recall = self.calculate_recall(tp, fn)
        f1 = self.calculate_f1_score(precision, recall)
        fpr = self.calculate_false_positive_rate(fp, tn)

        return {
            "mapping": {
                "NOT_FLAGGED": ["ALLOW"],
                "FLAGGED": ["REVIEW", "BLOCK"],
            },
            "tp": tp,
            "fp": fp,
            "tn": tn,
            "fn": fn,
            "unknown_excluded": unknown_count,
            "precision": precision,
            "recall": recall,
            "f1_score": f1,
            "false_positive_rate": fpr,
        }

    def generate_evaluation_report(
        self,
        records: list[dict[str, Any]],
        output_json_path: str | Path | None = None,
        output_text_path: str | Path | None = None,
    ) -> dict[str, Any]:
        """Run evaluation and optionally write JSON and text reports."""
        predictions = self.evaluate_predictions(records)

        y_true = [p["expected_decision"] for p in predictions]
        y_pred = [p["predicted_decision"] for p in predictions]

        synthetic_count = sum(
            1 for r in records if r.get("evidence_source") == "synthetic"
        )
        verified_count = sum(
            1 for r in records if r.get("evidence_source") == "verified"
        )

        report: dict[str, Any] = {
            "dataset_version": DATASET_VERSION,
            "dataset_size": len(records),
            "evidence_breakdown": {
                "synthetic": synthetic_count,
                "verified": verified_count,
            },
            "evaluation_config": {
                "provenance_weight": self.risk_scorer.config.provenance_weight,
                "context_weight": self.risk_scorer.config.context_weight,
                "allow_max": self.decision_engine.thresholds.allow_max,
                "review_max": self.decision_engine.thresholds.review_max,
            },
            "three_class_evaluation": self._compute_three_class_metrics(
                y_true, y_pred
            ),
            "binary_evaluation": self._compute_binary_metrics(predictions),
            "predictions": predictions,
            "limitations": (
                "Synthetic benchmark records validate deterministic pipeline "
                "behavior and do not represent real-world empirical effectiveness."
            ),
        }

        if output_json_path is not None:
            json_path = Path(output_json_path)
            json_path.parent.mkdir(parents=True, exist_ok=True)
            json_path.write_text(
                json.dumps(report, indent=2),
                encoding="utf-8",
            )

        if output_text_path is not None:
            text_path = Path(output_text_path)
            text_path.parent.mkdir(parents=True, exist_ok=True)
            text_path.write_text(
                self._format_text_summary(report),
                encoding="utf-8",
            )

        return report

    @staticmethod
    def _format_text_summary(report: dict[str, Any]) -> str:
        """Render a human-readable summary of the evaluation report."""
        three = report["three_class_evaluation"]
        binary = report["binary_evaluation"]
        lines = [
            f"PyCAPTA Benchmark Evaluation Summary (Dataset v{report['dataset_version']})",
            "=" * 60,
            f"Total records : {report['dataset_size']}",
            (
                f"Sources       : synthetic={report['evidence_breakdown']['synthetic']}, "
                f"verified={report['evidence_breakdown']['verified']}"
            ),
            "",
            "Three-Class Evaluation (ALLOW / REVIEW / BLOCK)",
            f"  Accuracy : {three['accuracy']}",
            f"  Macro F1 : {three['macro_f1']}",
            "",
            "Binary Security Evaluation (ALLOW=NOT_FLAGGED, REVIEW/BLOCK=FLAGGED)",
            f"  Precision           : {binary['precision']}",
            f"  Recall              : {binary['recall']}",
            f"  F1-score            : {binary['f1_score']}",
            f"  False Positive Rate : {binary['false_positive_rate']}",
            f"  UNKNOWN excluded    : {binary['unknown_excluded']}",
            "",
            f"Note: {report['limitations']}",
        ]
        return "\n".join(lines) + "\n"
