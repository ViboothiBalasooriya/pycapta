"""Unit tests for the PyCAPTA Risk Scoring Engine."""

from __future__ import annotations

import pytest

from decision.scoring import RiskScorer


def test_low_provenance_risk() -> None:
    """Mature package with full provenance evidence yields 0.0 provenance risk."""
    scorer = RiskScorer()
    provenance = {
        "package_exists": True,
        "package_name": "requests",
        "package_age_days": 1000,
        "total_releases": 50,
        "repository_url": "https://github.com/psf/requests",
        "sha256_hashes": ["abc123"],
        "package_summary": "Python HTTP for Humans.",
    }
    result = scorer.calculate_provenance_risk(provenance)

    assert result["provenance_risk"] == 0.0
    assert result["missing_evidence"] == []


def test_high_provenance_risk() -> None:
    """Brand-new single-release package without repo, hashes, or summary yields high risk."""
    scorer = RiskScorer()
    provenance = {
        "package_exists": True,
        "package_name": "brand-new-pkg",
        "package_age_days": 2,
        "total_releases": 1,
        "repository_url": None,
        "sha256_hashes": [],
        "package_summary": None,
    }
    result = scorer.calculate_provenance_risk(provenance)

    # 30 (age < 30d) + 25 (1 release) + 10 (missing repo) + 7.5 (missing hash) + 5 (missing summary) = 77.5
    assert result["provenance_risk"] == 77.5
    assert "repository_url" in result["missing_evidence"]
    assert "sha256_hashes" in result["missing_evidence"]
    assert "package_summary" in result["missing_evidence"]


def test_high_context_similarity() -> None:
    """High similarity score (0.95) yields low context risk (5.0)."""
    scorer = RiskScorer()
    assert scorer.calculate_context_risk(0.95) == 5.0


def test_low_context_similarity() -> None:
    """Low similarity score (0.10) yields high context risk (90.0)."""
    scorer = RiskScorer()
    assert scorer.calculate_context_risk(0.10) == 90.0


def test_missing_provenance_evidence() -> None:
    """Missing metadata receives partial uncertainty scores, not maximum 100 risk."""
    scorer = RiskScorer()
    provenance = {
        "package_exists": True,
        "package_name": "partial-pkg",
        "package_age_days": None,
        "total_releases": None,
        "repository_url": None,
        "sha256_hashes": None,
        "package_summary": None,
    }
    result = scorer.calculate_provenance_risk(provenance)

    # 15 + 12.5 + 10 + 7.5 + 5 = 50.0 (neutral uncertainty, not 100.0)
    assert result["provenance_risk"] == 50.0
    assert set(result["missing_evidence"]) == {
        "package_age_days",
        "total_releases",
        "repository_url",
        "sha256_hashes",
        "package_summary",
    }


def test_non_existing_package() -> None:
    """Non-existing PyPI package yields 100.0 provenance risk and handles missing context."""
    scorer = RiskScorer()
    provenance = {
        "package_exists": False,
        "package_name": "hallucinated-pkg",
    }
    context = {
        "package_name": "hallucinated-pkg",
        "similarity_score": None,
    }
    result = scorer.calculate_risk(provenance, context)

    assert result["package_name"] == "hallucinated-pkg"
    assert result["provenance_risk"] == 100.0
    assert result["context_risk"] == 100.0
    assert result["overall_risk"] == 100.0
    assert "package_not_found_on_pypi" in result["missing_evidence"]


def test_invalid_similarity_score() -> None:
    """Similarity scores outside [-1, 1], non-finite, or non-numeric types raise ValueError."""
    scorer = RiskScorer()

    for invalid in (-1.1, 1.1, float("nan"), float("inf"), float("-inf"), "0.5", None, True):
        with pytest.raises(ValueError):
            scorer.calculate_context_risk(invalid)


def test_negative_zero_and_positive_cosine_similarity() -> None:
    """Centralized similarity policy normalizes [-1, 0) to 0.0 (context_risk=100.0)."""
    scorer = RiskScorer()

    assert scorer.normalize_similarity(-1.0) == 0.0
    assert scorer.normalize_similarity(-0.1) == 0.0
    assert scorer.normalize_similarity(0.0) == 0.0
    assert scorer.normalize_similarity(0.6) == 0.6
    assert scorer.normalize_similarity(1.0) == 1.0

    assert scorer.calculate_context_risk(-1.0) == 100.0
    assert scorer.calculate_context_risk(-0.1) == 100.0
    assert scorer.calculate_context_risk(0.0) == 100.0
    assert scorer.calculate_context_risk(0.6) == 40.0
    assert scorer.calculate_context_risk(1.0) == 0.0


def test_overall_score_calculation() -> None:
    """Overall risk combines provenance (60%) and context (40%) accurately."""
    scorer = RiskScorer()
    provenance = {
        "package_exists": True,
        "package_name": "example-pkg",
        "package_age_days": 120,     # 10.0 risk
        "total_releases": 3,         # 12.0 risk
        "repository_url": "https://github.com/org/example",  # 0.0
        "sha256_hashes": ["hash1"],  # 0.0
        "package_summary": "Example package.",  # 0.0
    }
    context = {
        "package_name": "example-pkg",
        "similarity_score": 0.75,    # (1 - 0.75) * 100 = 25.0 risk
    }
    result = scorer.calculate_risk(provenance, context)

    # provenance_risk = 22.0, context_risk = 25.0
    # overall = (22.0 * 0.60) + (25.0 * 0.40) = 13.2 + 10.0 = 23.2
    assert result["provenance_risk"] == 22.0
    assert result["context_risk"] == 25.0
    assert result["overall_risk"] == 23.2
    assert result["scoring_weights"] == {
        "provenance_weight": 0.6,
        "context_weight": 0.4,
    }


def test_score_boundaries() -> None:
    """Risk scores stay strictly within [0.0, 100.0]."""
    scorer = RiskScorer()

    assert scorer.calculate_context_risk(1.0) == 0.0
    assert scorer.calculate_context_risk(0.0) == 100.0
    assert scorer.calculate_overall_risk(0.0, 0.0) == 0.0
    assert scorer.calculate_overall_risk(100.0, 100.0) == 100.0
