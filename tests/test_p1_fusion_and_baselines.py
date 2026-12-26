"""Unit tests for PyCAPTA P1: Advanced Decision Fusion & Baseline Evaluators."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from benchmark import (
    ContextOnlyBaseline,
    ExistenceOnlyBaseline,
    NameSimilarityOnlyBaseline,
    ProvenanceOnlyBaseline,
    PyCAPTACombinedBaseline,
    TfidfKeywordContextBaseline,
    build_default_baselines,
    compare_baselines,
    load_benchmark_dataset,
)
from decision.engine import DecisionEngine, FusionPolicy
from decision.scoring import (
    ProvenanceScoringConfig,
    RiskScorer,
    RiskScoringConfig,
)


def _mature_provenance(**overrides: object) -> dict:
    base: dict = {
        "package_exists": True,
        "package_name": "requests",
        "package_summary": "Python HTTP for Humans.",
        "package_age_days": 2000,
        "total_releases": 50,
        "repository_url": "https://github.com/psf/requests",
        "sha256_hashes": ["abc123"],
        "latest_release_date": datetime.now(timezone.utc).isoformat(),
        "attestation_available": True,
    }
    base.update(overrides)
    return base


def _high_risk_provenance(**overrides: object) -> dict:
    base: dict = {
        "package_exists": True,
        "package_name": "suspicious-new-pkg",
        "package_summary": None,
        "package_age_days": 2,
        "total_releases": 1,
        "repository_url": None,
        "sha256_hashes": [],
        "latest_release_date": datetime.now(timezone.utc).isoformat(),
        "attestation_available": False,
    }
    base.update(overrides)
    return base


# ---------------------------------------------------------------------------
# Part 1: Advanced Decision Fusion & Provenance Signals
# ---------------------------------------------------------------------------


def test_high_provenance_risk_safeguard_prevents_allow() -> None:
    """High context similarity must never cancel serious provenance risk to ALLOW."""
    # Even with context-heavy custom weights (0.20 / 0.80):
    # provenance_risk = 77.5, context_risk = 0.0 -> overall = 15.5 (<= 30.0)
    scorer = RiskScorer(
        RiskScoringConfig(provenance_weight=0.20, context_weight=0.80)
    )
    engine = DecisionEngine()
    prov = _high_risk_provenance()
    ctx = {"package_name": prov["package_name"], "similarity_score": 1.0}

    risk = scorer.calculate_risk(prov, ctx)
    assert risk["provenance_risk"] == 77.5
    assert risk["overall_risk"] == 15.5

    decision = engine.evaluate(risk, package_exists=True, provenance_data=prov)
    assert decision["decision"] == "REVIEW"
    assert decision["requires_human_review"] is True
    assert decision["safeguard_triggered"] is True
    assert "safeguard" in decision["reason"].lower()


def test_missing_attestation_and_repository_are_uncertainty_not_malice() -> None:
    """Missing attestation and repository must not trigger BLOCK by themselves."""
    scorer = RiskScorer()
    engine = DecisionEngine()
    prov = _mature_provenance(
        repository_url=None,
        attestation_available=None,
    )
    ctx = {"package_name": prov["package_name"], "similarity_score": 0.90}

    risk = scorer.calculate_risk(prov, ctx)
    # Default attestation adjustment is 0.0; missing repo contributes partial risk (10.0).
    assert risk["provenance_risk"] == 10.0
    assert risk["provenance_signals"]["attestation_status"] == "unknown"
    assert risk["provenance_signals"]["repository_status"] == "missing"

    decision = engine.evaluate(risk, package_exists=True, provenance_data=prov)
    assert decision["decision"] != "BLOCK"
    assert decision["decision"] == "ALLOW"


def test_optional_attestation_and_recency_signals_configurable() -> None:
    """Release recency and attestation signals integrate cleanly when configured."""
    stale_date = (datetime.now(timezone.utc) - timedelta(days=900)).isoformat()
    cfg = RiskScoringConfig(
        provenance_config=ProvenanceScoringConfig(
            release_recency_stale_days=730,
            release_recency_stale_risk=10.0,
            attestation_verified_bonus=-5.0,
            attestation_absent_risk=5.0,
        )
    )
    scorer = RiskScorer(cfg)

    stale_no_att = _mature_provenance(
        repository_url=None,  # 10.0
        latest_release_date=stale_date,  # +10.0
        attestation_available=False,  # +5.0
    )
    res_stale = scorer.calculate_provenance_risk(stale_no_att)
    assert res_stale["provenance_risk"] == 25.0
    assert res_stale["provenance_signals"]["release_recency_status"] == "stale"
    assert res_stale["provenance_signals"]["attestation_status"] == "not_present"
    assert res_stale["provenance_breakdown"]["release_recency"] == 10.0
    assert res_stale["provenance_breakdown"]["attestation"] == 5.0

    verified = _mature_provenance(
        repository_url=None,  # 10.0
        attestation_available=True,  # -5.0
    )
    res_verified = scorer.calculate_provenance_risk(verified)
    assert res_verified["provenance_risk"] == 5.0
    assert res_verified["provenance_signals"]["attestation_status"] == "verified"
    assert res_verified["provenance_breakdown"]["attestation"] == -5.0


def test_established_package_adjustment_and_comparison() -> None:
    """compare_decisions cleanly separates unadjusted vs adjusted outcomes."""
    scorer = RiskScorer()
    engine = DecisionEngine()

    prov = _mature_provenance()
    # Low similarity (0.15 -> context_risk 85.0) => unadjusted overall = 34.0 (REVIEW)
    ctx = {"package_name": "requests", "similarity_score": 0.15}
    risk = scorer.calculate_risk(prov, ctx)
    assert risk["established_package"]["is_established"] is True
    assert risk["overall_risk"] == 34.0

    adjusted_policy = FusionPolicy(
        enable_established_adjustment=True,
        established_context_discount=0.25,
        established_max_provenance_risk=20.0,
    )
    comparison = engine.compare_decisions(
        risk_result=risk,
        package_exists=True,
        provenance_data=prov,
        fusion_policy=adjusted_policy,
    )

    assert comparison["unadjusted"]["decision"] == "REVIEW"
    assert comparison["unadjusted"]["overall_risk"] == 34.0
    assert comparison["unadjusted"]["adjustment_applied"] is False

    # adjusted_ctx = 85 * 0.75 = 63.75 -> overall = 0.6 * 0 + 0.4 * 63.75 = 25.5 (ALLOW)
    assert comparison["adjusted"]["decision"] == "ALLOW"
    assert comparison["adjusted"]["overall_risk"] == 25.5
    assert comparison["adjusted"]["adjustment_applied"] is True
    assert comparison["decision_changed"] is True
    assert comparison["risk_delta"] == -8.5


def test_established_adjustment_never_applies_to_high_risk_package() -> None:
    """Established adjustment is strictly skipped when provenance risk is elevated."""
    scorer = RiskScorer()
    engine = DecisionEngine()
    prov = _high_risk_provenance()
    ctx = {"package_name": prov["package_name"], "similarity_score": 0.50}
    risk = scorer.calculate_risk(prov, ctx)

    policy = FusionPolicy(
        enable_established_adjustment=True,
        established_context_discount=0.50,
    )
    decision = engine.evaluate(
        risk, package_exists=True, provenance_data=prov, fusion_policy=policy
    )
    assert decision["adjustment_applied"] is False
    assert decision["overall_risk"] == decision["unadjusted_overall_risk"]


def test_hard_block_for_nonexistent_package_cannot_be_bypassed() -> None:
    """Nonexistent public PyPI packages always return BLOCK under any policy."""
    engine = DecisionEngine(
        fusion_policy=FusionPolicy(
            enable_high_provenance_safeguard=False,
            enable_established_adjustment=True,
            established_context_discount=1.0,
        )
    )
    result = engine.evaluate(
        {
            "package_name": "does-not-exist-on-pypi",
            "overall_risk": 0.0,
            "provenance_risk": 0.0,
            "context_risk": 0.0,
            "established_package": {"is_established": True},
        },
        package_exists=False,
    )
    assert result["decision"] == "BLOCK"
    assert result["package_exists"] is False
    assert result["requires_human_review"] is False
    assert "Hard-stop" in result["reason"]


def test_configurable_weights_and_validation() -> None:
    """RiskScoringConfig supports custom weights summing to 1.0 and rejects others."""
    scorer = RiskScorer(
        RiskScoringConfig(provenance_weight=0.75, context_weight=0.25)
    )
    assert scorer.calculate_overall_risk(40.0, 20.0) == 35.0

    with pytest.raises(ValueError):
        RiskScoringConfig(provenance_weight=0.70, context_weight=0.50)

    with pytest.raises(ValueError):
        FusionPolicy(established_context_discount=1.5)


# ---------------------------------------------------------------------------
# Part 2: Baseline Evaluators & Fair Comparison
# ---------------------------------------------------------------------------


def test_all_baseline_methods_individually() -> None:
    """Each independent baseline evaluates records without errors."""
    records = load_benchmark_dataset()
    req_record = next(r for r in records if r["package_name"] == "requests")
    ghost_record = next(r for r in records if r["package_name"] == "py-quantum-json-fast")
    typo_record = {
        "package_name": "reqeusts",
        "task_description": "Make HTTP requests.",
        "provenance_metadata": _high_risk_provenance(package_name="reqeusts"),
        "context_similarity": 0.80,
        "expected_decision": "BLOCK",
        "ground_truth_label": "SUSPICIOUS",
        "evidence_source": "synthetic",
        "justification": "Synthetic single-transposition typosquat name test.",
    }

    existence = ExistenceOnlyBaseline()
    assert existence.evaluate_record(req_record)["predicted_decision"] == "ALLOW"
    assert existence.evaluate_record(ghost_record)["predicted_decision"] == "BLOCK"

    name_sim = NameSimilarityOnlyBaseline()
    assert name_sim.evaluate_record(req_record)["predicted_decision"] == "ALLOW"
    assert name_sim.evaluate_record(typo_record)["predicted_decision"] in {"REVIEW", "BLOCK"}

    prov_only = ProvenanceOnlyBaseline()
    assert prov_only.evaluate_record(req_record)["predicted_decision"] == "ALLOW"
    assert prov_only.evaluate_record(ghost_record)["predicted_decision"] == "BLOCK"

    ctx_only = ContextOnlyBaseline()
    assert ctx_only.evaluate_record(req_record)["predicted_decision"] == "ALLOW"
    assert ctx_only.evaluate_record(ghost_record)["predicted_decision"] == "BLOCK"

    tfidf = TfidfKeywordContextBaseline()
    tfidf_req = tfidf.evaluate_record(req_record)
    assert tfidf_req["details"]["tfidf_similarity"] > 0.0
    assert tfidf_req["predicted_decision"] in {"ALLOW", "REVIEW", "BLOCK"}

    combined = PyCAPTACombinedBaseline()
    assert combined.evaluate_record(req_record)["predicted_decision"] == "ALLOW"
    assert combined.evaluate_record(ghost_record)["predicted_decision"] == "BLOCK"


def test_compare_baselines_identical_inputs_and_reproducibility(
    tmp_path: Path,
) -> None:
    """compare_baselines runs all 6 baselines deterministically on identical inputs."""
    records = load_benchmark_dataset()
    out_file = tmp_path / "baseline_comparison.json"

    report_1 = compare_baselines(records, output_json_path=out_file)
    report_2 = compare_baselines(records)

    assert report_1["dataset_size"] == len(records)
    assert report_1["evidence_breakdown"] == {
        "synthetic": len(records),
        "verified": 0,
    }
    assert report_1["baselines_compared"] == [b.name for b in build_default_baselines()]
    assert len(report_1["baselines_compared"]) == 6

    # Reproducibility: identical inputs produce identical outputs.
    assert report_1["results"] == report_2["results"]

    # Every baseline evaluated the exact same record count and package order.
    expected_names = [r["package_name"] for r in records]
    for name in report_1["baselines_compared"]:
        preds = report_1["results"][name]["predictions"]
        assert [p["package_name"] for p in preds] == expected_names
        assert "three_class_evaluation" in report_1["results"][name]
        assert "binary_evaluation" in report_1["results"][name]

    assert out_file.exists()
    loaded = json.loads(out_file.read_text(encoding="utf-8"))
    assert loaded["baselines_compared"] == report_1["baselines_compared"]
