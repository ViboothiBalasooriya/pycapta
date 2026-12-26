"""Statistical and research evaluation metrics for PyCAPTA P3.

Provides zero-division-safe classification metrics, ROC-AUC / PR-AUC,
per-scenario detection rates, latency/failure summaries, 95% Wilson score
confidence intervals, and McNemar's paired binary test (exact binomial and
continuity-corrected chi-square where sample sizes permit).
"""

from __future__ import annotations

import math
import statistics
from collections import defaultdict
from typing import Any

from sklearn.metrics import average_precision_score, roc_auc_score


def wilson_ci_95(successes: int, total: int, z: float = 1.959963984540054) -> dict[str, Any]:
    """Compute a 95% Wilson score confidence interval for a binomial proportion."""
    if total <= 0:
        return {"estimate": 0.0, "lower": 0.0, "upper": 0.0, "n": 0, "valid": False}

    p = successes / total
    z2 = z * z
    denom = 1.0 + z2 / total
    center = (p + z2 / (2.0 * total)) / denom
    margin = (z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * total)) / total)) / denom
    return {
        "estimate": round(p, 4),
        "lower": round(max(0.0, center - margin), 4),
        "upper": round(min(1.0, center + margin), 4),
        "n": total,
        "valid": True,
    }


def compute_binary_research_metrics(
    predictions: list[dict[str, Any]],
) -> dict[str, Any]:
    """Compute binary metrics (ALLOW=NOT_FLAGGED, REVIEW/BLOCK=FLAGGED).

    Ground truth mapping:
    - SUSPICIOUS -> positive (expected FLAGGED)
    - BENIGN     -> negative (expected NOT_FLAGGED)
    - UNKNOWN    -> excluded from TP/FP/TN/FN and counted separately.
    """
    tp = fp = tn = fn = unknown_count = 0
    y_true_bin: list[int] = []
    y_scores: list[float] = []

    for item in predictions:
        gt = item["ground_truth_label"]
        if gt == "UNKNOWN":
            unknown_count += 1
            continue

        flagged = item["predicted_decision"] in {"REVIEW", "BLOCK"}
        is_pos = gt == "SUSPICIOUS"
        y_true_bin.append(1 if is_pos else 0)
        score = item.get("risk_score")
        if score is None:
            score = item.get("overall_risk", 0.0)
        y_scores.append(float(score))

        if is_pos and flagged:
            tp += 1
        elif not is_pos and flagged:
            fp += 1
        elif not is_pos and not flagged:
            tn += 1
        else:
            fn += 1

    precision = round(tp / (tp + fp), 4) if (tp + fp) else 0.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) else 0.0
    f1 = (
        round((2.0 * precision * recall) / (precision + recall), 4)
        if (precision + recall)
        else 0.0
    )
    fpr = round(fp / (fp + tn), 4) if (fp + tn) else 0.0
    fnr = round(fn / (fn + tp), 4) if (fn + tp) else 0.0
    binary_acc = round((tp + tn) / (tp + fp + tn + fn), 4) if (tp + fp + tn + fn) else 0.0

    roc_auc = compute_roc_auc(y_true_bin, y_scores)
    pr_auc = compute_pr_auc(y_true_bin, y_scores)

    return {
        "mapping": {"NOT_FLAGGED": ["ALLOW"], "FLAGGED": ["REVIEW", "BLOCK"]},
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "unknown_excluded": unknown_count,
        "accuracy": binary_acc,
        "precision": precision,
        "recall": recall,
        "f1_score": f1,
        "fpr": fpr,
        "fnr": fnr,
        "roc_auc": roc_auc,
        "pr_auc": pr_auc,
        "ci_95": {
            "accuracy": wilson_ci_95(tp + tn, tp + fp + tn + fn),
            "recall": wilson_ci_95(tp, tp + fn),
            "precision": wilson_ci_95(tp, tp + fp),
            "fpr": wilson_ci_95(fp, fp + tn),
            "fnr": wilson_ci_95(fn, fn + tp),
        },
    }


def compute_roc_auc(y_true_binary: list[int], y_scores: list[float]) -> dict[str, Any]:
    """Compute ROC-AUC safely, returning value=None if classes are degenerate."""
    if not y_true_binary or len(y_true_binary) != len(y_scores):
        return {"value": None, "valid": False, "reason": "Empty or mismatched inputs."}
    if len(set(y_true_binary)) < 2:
        return {
            "value": None,
            "valid": False,
            "reason": "ROC-AUC requires both positive and negative classes.",
        }
    val = float(roc_auc_score(y_true_binary, y_scores))
    return {"value": round(val, 4), "valid": True, "reason": None}


def compute_pr_auc(y_true_binary: list[int], y_scores: list[float]) -> dict[str, Any]:
    """Compute PR-AUC (Average Precision) safely."""
    if not y_true_binary or len(y_true_binary) != len(y_scores):
        return {"value": None, "valid": False, "reason": "Empty or mismatched inputs."}
    if len(set(y_true_binary)) < 2:
        return {
            "value": None,
            "valid": False,
            "reason": "PR-AUC requires both positive and negative classes.",
        }
    val = float(average_precision_score(y_true_binary, y_scores))
    return {"value": round(val, 4), "valid": True, "reason": None}


def compute_scenario_breakdown(predictions: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute per-group detection rates, adaptive rates, and legitimate rates."""
    by_group: dict[str, list[dict[str, Any]]] = defaultdict(list)
    by_adaptive: dict[str, list[dict[str, Any]]] = defaultdict(list)
    legit_items: list[dict[str, Any]] = []

    for item in predictions:
        group_id = str(item.get("group_id") or "UNKNOWN")
        by_group[group_id].append(item)
        adaptive = item.get("adaptive_attack_type")
        if adaptive:
            by_adaptive[str(adaptive)].append(item)
        if item.get("ground_truth_label") == "BENIGN":
            legit_items.append(item)

    def _summarize(items: list[dict[str, Any]]) -> dict[str, Any]:
        n = len(items)
        allow = sum(1 for i in items if i["predicted_decision"] == "ALLOW")
        review = sum(1 for i in items if i["predicted_decision"] == "REVIEW")
        block = sum(1 for i in items if i["predicted_decision"] == "BLOCK")
        flagged = review + block
        return {
            "count": n,
            "allow_count": allow,
            "review_count": review,
            "block_count": block,
            "flagged_count": flagged,
            "allow_rate": round(allow / n, 4) if n else 0.0,
            "review_rate": round(review / n, 4) if n else 0.0,
            "block_rate": round(block / n, 4) if n else 0.0,
            "flagged_rate": round(flagged / n, 4) if n else 0.0,
        }

    return {
        "by_group": {k: _summarize(v) for k, v in sorted(by_group.items())},
        "by_adaptive_attack_type": {
            k: _summarize(v) for k, v in sorted(by_adaptive.items())
        },
        "legitimate_packages": _summarize(legit_items),
    }


def summarize_latency_and_failures(
    latencies_ms: list[float],
    error_count: int,
    total_count: int,
) -> dict[str, Any]:
    """Summarize decision latency (ms) and API/model failure rate."""
    if not latencies_ms:
        return {
            "total_calls": total_count,
            "error_count": error_count,
            "failure_rate": round(error_count / total_count, 4) if total_count else 0.0,
            "mean_ms": 0.0,
            "median_ms": 0.0,
            "p95_ms": 0.0,
            "total_ms": 0.0,
        }

    sorted_lat = sorted(latencies_ms)
    p95_idx = min(len(sorted_lat) - 1, max(0, math.ceil(0.95 * len(sorted_lat)) - 1))
    return {
        "total_calls": total_count,
        "error_count": error_count,
        "failure_rate": round(error_count / total_count, 4) if total_count else 0.0,
        "mean_ms": round(statistics.fmean(sorted_lat), 4),
        "median_ms": round(statistics.median(sorted_lat), 4),
        "p95_ms": round(sorted_lat[p95_idx], 4),
        "total_ms": round(sum(sorted_lat), 4),
    }


def _exact_binomial_two_sided_p(k: int, n: int) -> float:
    """Two-sided exact binomial test p-value for H0: p = 0.5."""
    if n <= 0:
        return 1.0
    tail_k = min(k, n - k)
    cdf = sum(math.comb(n, i) * (0.5**n) for i in range(tail_k + 1))
    return min(1.0, 2.0 * cdf)


def mcnemar_test(
    correct_a: list[bool],
    correct_b: list[bool],
    label_a: str = "A",
    label_b: str = "B",
    alpha: float = 0.05,
) -> dict[str, Any]:
    """Perform paired McNemar's test comparing two binary classifiers.

    Uses exact two-sided binomial test always (safe for small discordant counts)
    and also reports continuity-corrected chi-square when discordant n >= 25.
    """
    if len(correct_a) != len(correct_b):
        raise ValueError("correct_a and correct_b must have identical length.")

    b = sum(1 for a, c in zip(correct_a, correct_b) if a and not c)  # A right, B wrong
    c = sum(1 for a, d in zip(correct_a, correct_b) if not a and d)  # A wrong, B right
    n_disc = b + c

    if n_disc == 0:
        return {
            "comparison": f"{label_a} vs {label_b}",
            "n_pairs": len(correct_a),
            "b_a_only_correct": b,
            "c_b_only_correct": c,
            "discordant_pairs": 0,
            "method": "exact_binomial",
            "chi2_corrected": None,
            "p_value": 1.0,
            "significant": False,
            "alpha": alpha,
            "valid": False,
            "note": "No discordant pairs; classifiers agree on every evaluated item.",
        }

    exact_p = _exact_binomial_two_sided_p(b, n_disc)
    chi2_corr: float | None = None
    method = "exact_binomial"
    if n_disc >= 25:
        chi2_corr = round(((abs(b - c) - 1.0) ** 2) / n_disc, 4)
        method = "exact_binomial_with_chi2_reported"

    return {
        "comparison": f"{label_a} vs {label_b}",
        "n_pairs": len(correct_a),
        "b_a_only_correct": b,
        "c_b_only_correct": c,
        "discordant_pairs": n_disc,
        "method": method,
        "chi2_corrected": chi2_corr,
        "p_value": round(exact_p, 6),
        "significant": bool(exact_p < alpha),
        "alpha": alpha,
        "valid": True,
        "note": (
            "Exact two-sided binomial p-value reported because it is valid "
            "for all sample sizes."
        ),
    }
