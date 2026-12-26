"""Unit tests for the PyCAPTA Decision Engine."""

from __future__ import annotations

import pytest

from decision.engine import DecisionEngine


def test_allow_decision() -> None:
    """Low risk score on an existing package produces ALLOW."""
    engine = DecisionEngine()
    result = engine.evaluate(
        {"package_name": "requests", "overall_risk": 15.0},
        package_exists=True,
    )

    assert result["package_name"] == "requests"
    assert result["decision"] == "ALLOW"
    assert result["overall_risk"] == 15.0
    assert result["package_exists"] is True
    assert result["requires_human_review"] is False
    assert "ALLOW" in result["reason"]


def test_review_decision() -> None:
    """Moderate risk score on an existing package produces REVIEW."""
    engine = DecisionEngine()
    result = engine.evaluate(
        {"package_name": "moderate-pkg", "overall_risk": 50.0},
        package_exists=True,
    )

    assert result["decision"] == "REVIEW"
    assert result["requires_human_review"] is True
    assert "review" in result["reason"].lower()


def test_block_decision() -> None:
    """High risk score on an existing package produces BLOCK."""
    engine = DecisionEngine()
    result = engine.evaluate(
        {"package_name": "risky-pkg", "overall_risk": 85.0},
        package_exists=True,
    )

    assert result["decision"] == "BLOCK"
    assert result["requires_human_review"] is False
    assert "blocked" in result["reason"].lower()


def test_exact_threshold_boundaries() -> None:
    """Exact lower and upper boundaries map to the expected decisions."""
    engine = DecisionEngine()

    assert engine.evaluate({"overall_risk": 0.0}, True)["decision"] == "ALLOW"
    assert engine.evaluate({"overall_risk": 30.0}, True)["decision"] == "ALLOW"
    assert engine.evaluate({"overall_risk": 30.01}, True)["decision"] == "REVIEW"
    assert engine.evaluate({"overall_risk": 70.0}, True)["decision"] == "REVIEW"
    assert engine.evaluate({"overall_risk": 70.01}, True)["decision"] == "BLOCK"
    assert engine.evaluate({"overall_risk": 100.0}, True)["decision"] == "BLOCK"


def test_non_existing_package_hard_stop() -> None:
    """Non-existing package is always BLOCK even when overall_risk is low."""
    engine = DecisionEngine()
    result = engine.evaluate(
        {"package_name": "ghost-pkg", "overall_risk": 5.0},
        package_exists=False,
    )

    assert result["decision"] == "BLOCK"
    assert result["package_exists"] is False
    assert result["requires_human_review"] is False
    assert "Hard-stop" in result["reason"]


def test_invalid_risk_score() -> None:
    """Out-of-range or non-numeric risk scores raise ValueError."""
    engine = DecisionEngine()

    for bad_score in (-1.0, 100.1, float("nan"), "50", True):
        with pytest.raises(ValueError):
            engine.evaluate({"overall_risk": bad_score}, package_exists=True)


def test_missing_risk_score() -> None:
    """Missing overall_risk raises ValueError."""
    engine = DecisionEngine()

    with pytest.raises(ValueError):
        engine.evaluate({"package_name": "pkg"}, package_exists=True)

    with pytest.raises(ValueError):
        engine.evaluate({"overall_risk": None}, package_exists=True)


def test_invalid_package_exists_input() -> None:
    """Non-boolean package_exists raises TypeError."""
    engine = DecisionEngine()

    for bad_exists in ("true", 1, 0, None):
        with pytest.raises(TypeError):
            engine.evaluate({"overall_risk": 20.0}, package_exists=bad_exists)  # type: ignore[arg-type]


def test_human_review_flag() -> None:
    """requires_human_review is True only for REVIEW decisions."""
    engine = DecisionEngine()

    allow_res = engine.evaluate({"overall_risk": 10.0}, package_exists=True)
    review_res = engine.evaluate({"overall_risk": 45.0}, package_exists=True)
    block_res = engine.evaluate({"overall_risk": 90.0}, package_exists=True)

    assert allow_res["requires_human_review"] is False
    assert review_res["requires_human_review"] is True
    assert block_res["requires_human_review"] is False


def test_thresholds_derived_from_central_config() -> None:
    """DecisionEngine default thresholds come from config.settings."""
    from config import settings

    engine = DecisionEngine()
    assert engine.thresholds.allow_max == settings.allow_threshold * 100.0
    assert engine.thresholds.review_max == settings.block_threshold * 100.0
