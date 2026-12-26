"""Risk Scoring Engine for PyCAPTA.

Combines objective evidence from the Provenance Analyzer and semantic
similarity from the Context Analyzer into a transparent, configurable
pre-installation risk score in [0.0, 100.0].
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from config import settings


@dataclass(frozen=True)
class ProvenanceScoringConfig:
    """Configurable thresholds and factor weights for provenance risk scoring.

    The core five factors sum to 100.0. Missing evidence receives a partial
    uncertainty score (missing_*_risk) rather than maximum risk so that
    incomplete metadata is never treated as proof of maliciousness.

    Optional P1 signals (latest_release_date recency and PEP 740 attestation
    availability) default to 0.0 risk/bonus adjustment so baseline scores
    remain unchanged until tuned on a validated real-world dataset.
    """

    # Factor 1: Package age (max 30.0)
    age_mature_days: int = 365
    age_moderate_days: int = 90
    age_young_days: int = 30
    age_mature_risk: float = 0.0
    age_moderate_risk: float = 10.0
    age_young_risk: float = 20.0
    age_new_risk: float = 30.0
    age_missing_risk: float = 15.0

    # Factor 2: Release count (max 25.0)
    releases_established_min: int = 5
    releases_moderate_min: int = 2
    releases_established_risk: float = 0.0
    releases_moderate_risk: float = 12.0
    releases_single_risk: float = 25.0
    releases_missing_risk: float = 12.5

    # Factor 3: Repository URL availability (max 20.0)
    repo_present_risk: float = 0.0
    repo_missing_risk: float = 10.0

    # Factor 4: SHA256 hash availability (max 15.0)
    sha256_present_risk: float = 0.0
    sha256_missing_risk: float = 7.5

    # Factor 5: Package summary availability (max 10.0)
    summary_present_risk: float = 0.0
    summary_missing_risk: float = 5.0

    # Optional P1 signal: Release recency (latest_release_date)
    # Default adjustments are 0.0 (observe-only until validated).
    release_recency_stale_days: int = settings.stale_release_days
    release_recency_stale_risk: float = 0.0
    release_recency_missing_risk: float = 0.0

    # Optional P1 signal: Digital attestation availability (PEP 740)
    # Missing/unknown attestation is uncertainty, NEVER proof of maliciousness.
    # Default adjustments are 0.0 (observe-only until validated).
    attestation_verified_bonus: float = 0.0
    attestation_absent_risk: float = 0.0
    attestation_unknown_risk: float = 0.0


@dataclass(frozen=True)
class RiskScoringConfig:
    """Top-level weights and provenance configuration for RiskScorer."""

    provenance_weight: float = settings.provenance_weight
    context_weight: float = settings.context_weight
    provenance_config: ProvenanceScoringConfig = field(
        default_factory=ProvenanceScoringConfig
    )

    def __post_init__(self) -> None:
        total = self.provenance_weight + self.context_weight
        if not math.isclose(total, 1.0, rel_tol=1e-6):
            raise ValueError(
                f"Scoring weights must sum to 1.0, got {total:.4f}."
            )


class RiskScorer:
    """Calculates provenance, context, and overall package risk scores."""

    def __init__(self, config: RiskScoringConfig | None = None) -> None:
        """Initialize RiskScorer with optional custom scoring configuration."""
        self.config = config or RiskScoringConfig()

    @staticmethod
    def _parse_iso_timestamp(raw_ts: Any) -> datetime | None:
        """Parse an ISO-8601 timestamp string into a UTC-aware datetime."""
        if not isinstance(raw_ts, str) or not raw_ts.strip():
            return None
        normalized = raw_ts.strip()
        if normalized.endswith("Z"):
            normalized = normalized[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(normalized)
        except ValueError:
            return None
        if parsed.tzinfo is None:
            return parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)

    @staticmethod
    def assess_established_package(
        provenance_data: dict[str, Any],
        min_age_days: int = settings.established_package_min_age_days,
        min_releases: int = settings.established_package_min_releases,
        require_repo: bool = True,
        require_sha256: bool = True,
    ) -> dict[str, Any]:
        """Determine whether a package meets established-package criteria.

        Being established is an approximate maturity indicator, never a proof
        of safety or maliciousness.
        """
        if not isinstance(provenance_data, dict):
            return {"is_established": False, "criteria": {}}

        exists = bool(provenance_data.get("package_exists", False))
        age_days = provenance_data.get("package_age_days")
        total_releases = provenance_data.get("total_releases")
        repo_url = provenance_data.get("repository_url")
        hashes = provenance_data.get("sha256_hashes")

        age_ok = (
            isinstance(age_days, int)
            and not isinstance(age_days, bool)
            and age_days >= min_age_days
        )
        releases_ok = (
            isinstance(total_releases, int)
            and not isinstance(total_releases, bool)
            and total_releases >= min_releases
        )
        repo_ok = (
            isinstance(repo_url, str) and bool(repo_url.strip())
            if require_repo
            else True
        )
        sha256_ok = (
            isinstance(hashes, list)
            and any(isinstance(h, str) and h.strip() for h in hashes)
            if require_sha256
            else True
        )

        is_established = bool(exists and age_ok and releases_ok and repo_ok and sha256_ok)
        return {
            "is_established": is_established,
            "criteria": {
                "package_exists": exists,
                "age_ok": age_ok,
                "releases_ok": releases_ok,
                "repo_ok": repo_ok,
                "sha256_ok": sha256_ok,
            },
        }

    def calculate_provenance_risk(
        self,
        provenance_data: dict[str, Any],
    ) -> dict[str, Any]:
        """Compute heuristic provenance risk (0-100) from PyPI evidence.

        Args:
            provenance_data: Output dictionary from PyPIProvenanceAnalyzer.

        Returns:
            Dictionary with provenance_risk, provenance_breakdown,
            missing_evidence, provenance_signals, and established_package.
        """
        if not isinstance(provenance_data, dict):
            raise TypeError("provenance_data must be a dictionary.")

        if not provenance_data.get("package_exists", False):
            return {
                "provenance_risk": 100.0,
                "provenance_breakdown": {
                    "package_exists": 100.0,
                    "package_age": 0.0,
                    "release_count": 0.0,
                    "repository_url": 0.0,
                    "sha256_hashes": 0.0,
                    "package_summary": 0.0,
                },
                "missing_evidence": ["package_not_found_on_pypi"],
                "provenance_signals": {
                    "release_history_status": "missing",
                    "latest_release_date": None,
                    "days_since_latest_release": None,
                    "release_recency_status": "missing",
                    "attestation_status": "unknown",
                    "repository_status": "missing",
                    "sha256_status": "missing",
                },
                "established_package": self.assess_established_package(provenance_data),
            }

        cfg = self.config.provenance_config
        missing_evidence: list[str] = []

        # 1. Package age (approximate indicator, not proof of trustworthiness)
        age_days = provenance_data.get("package_age_days")
        if isinstance(age_days, int) and not isinstance(age_days, bool) and age_days >= 0:
            if age_days >= cfg.age_mature_days:
                age_risk = cfg.age_mature_risk
            elif age_days >= cfg.age_moderate_days:
                age_risk = cfg.age_moderate_risk
            elif age_days >= cfg.age_young_days:
                age_risk = cfg.age_young_risk
            else:
                age_risk = cfg.age_new_risk
        else:
            age_risk = cfg.age_missing_risk
            missing_evidence.append("package_age_days")

        # 2. Release count & release history status
        total_releases = provenance_data.get("total_releases")
        if (
            isinstance(total_releases, int)
            and not isinstance(total_releases, bool)
            and total_releases > 0
        ):
            if total_releases >= cfg.releases_established_min:
                release_risk = cfg.releases_established_risk
                release_history_status = "established"
            elif total_releases >= cfg.releases_moderate_min:
                release_risk = cfg.releases_moderate_risk
                release_history_status = "moderate"
            else:
                release_risk = cfg.releases_single_risk
                release_history_status = "single"
        else:
            release_risk = cfg.releases_missing_risk
            release_history_status = "missing"
            missing_evidence.append("total_releases")

        # 3. Repository URL availability
        repo_url = provenance_data.get("repository_url")
        if isinstance(repo_url, str) and repo_url.strip():
            repo_risk = cfg.repo_present_risk
            repository_status = "present"
        else:
            repo_risk = cfg.repo_missing_risk
            repository_status = "missing"
            missing_evidence.append("repository_url")

        # 4. SHA256 hash availability (integrity signal, not proof of safety)
        hashes = provenance_data.get("sha256_hashes")
        if isinstance(hashes, list) and any(
            isinstance(h, str) and h.strip() for h in hashes
        ):
            sha256_risk = cfg.sha256_present_risk
            sha256_status = "present"
        else:
            sha256_risk = cfg.sha256_missing_risk
            sha256_status = "missing"
            missing_evidence.append("sha256_hashes")

        # 5. Package summary availability
        summary = provenance_data.get("package_summary")
        if isinstance(summary, str) and summary.strip():
            summary_risk = cfg.summary_present_risk
        else:
            summary_risk = cfg.summary_missing_risk
            missing_evidence.append("package_summary")

        # Optional P1 signal 6: Release recency (latest_release_date)
        latest_release_raw = provenance_data.get("latest_release_date")
        days_since_latest: int | None = None
        recency_adjustment = 0.0
        if latest_release_raw is None or (
            isinstance(latest_release_raw, str) and not latest_release_raw.strip()
        ):
            release_recency_status = "missing"
            recency_adjustment = cfg.release_recency_missing_risk
        else:
            parsed_latest = self._parse_iso_timestamp(latest_release_raw)
            if parsed_latest is None:
                release_recency_status = "invalid"
                recency_adjustment = cfg.release_recency_missing_risk
            else:
                days_since_latest = max(
                    0, (datetime.now(timezone.utc) - parsed_latest).days
                )
                if days_since_latest >= cfg.release_recency_stale_days:
                    release_recency_status = "stale"
                    recency_adjustment = cfg.release_recency_stale_risk
                else:
                    release_recency_status = "recent"

        # Optional P1 signal 7: Digital attestation (PEP 740)
        # Missing/unknown attestation is treated as uncertainty, not malice.
        attestation_raw = provenance_data.get("attestation_available")
        attestation_adjustment = 0.0
        if attestation_raw is True:
            attestation_status = "verified"
            attestation_adjustment = cfg.attestation_verified_bonus
        elif attestation_raw is False:
            attestation_status = "not_present"
            attestation_adjustment = cfg.attestation_absent_risk
        else:
            attestation_status = "unknown"
            attestation_adjustment = cfg.attestation_unknown_risk

        breakdown = {
            "package_age": round(age_risk, 2),
            "release_count": round(release_risk, 2),
            "repository_url": round(repo_risk, 2),
            "sha256_hashes": round(sha256_risk, 2),
            "package_summary": round(summary_risk, 2),
        }
        if recency_adjustment != 0.0:
            breakdown["release_recency"] = round(recency_adjustment, 2)
        if attestation_adjustment != 0.0:
            breakdown["attestation"] = round(attestation_adjustment, 2)

        total_risk = round(
            max(0.0, min(100.0, sum(breakdown.values()))),
            2,
        )

        provenance_signals = {
            "release_history_status": release_history_status,
            "latest_release_date": (
                latest_release_raw if isinstance(latest_release_raw, str) else None
            ),
            "days_since_latest_release": days_since_latest,
            "release_recency_status": release_recency_status,
            "attestation_status": attestation_status,
            "repository_status": repository_status,
            "sha256_status": sha256_status,
        }

        return {
            "provenance_risk": total_risk,
            "provenance_breakdown": breakdown,
            "missing_evidence": missing_evidence,
            "provenance_signals": provenance_signals,
            "established_package": self.assess_established_package(provenance_data),
        }

    @staticmethod
    def normalize_similarity(similarity_score: Any) -> float:
        """Validate cosine similarity in [-1, 1] and normalize to [0, 1].

        Centralized similarity policy:
        - Accepts finite numeric cosine similarity scores in [-1.0, 1.0].
        - Rejects booleans, non-numeric values, NaN, infinities, and values
          outside [-1.0, 1.0] with ValueError.
        - Maps negative cosine similarities [-1.0, 0.0) to 0.0 so that any
          non-positive semantic alignment yields maximum context risk (100.0)
          without raising errors in downstream scoring.
        """
        if isinstance(similarity_score, bool) or not isinstance(
            similarity_score, (int, float)
        ):
            raise ValueError(
                "similarity_score must be a numeric value between -1 and 1."
            )

        score = float(similarity_score)
        if not math.isfinite(score) or score < -1.0 or score > 1.0:
            raise ValueError(
                f"similarity_score must be between -1 and 1, got {similarity_score!r}."
            )

        return max(0.0, score)

    @staticmethod
    def calculate_context_risk(similarity_score: Any) -> float:
        """Convert cosine similarity [-1, 1] into context risk [0, 100].

        Uses normalize_similarity() as the single policy for validating and
        mapping negative cosine similarities to 0.0 before computing:
            context_risk = (1 - normalized_similarity) * 100
        """
        normalized = RiskScorer.normalize_similarity(similarity_score)
        risk = (1.0 - normalized) * 100.0
        return round(max(0.0, min(100.0, risk)), 2)

    def calculate_overall_risk(
        self,
        provenance_risk: float,
        context_risk: float,
    ) -> float:
        """Combine provenance and context risks using configured weights.

        Formula: overall_risk = (provenance_risk * 0.60) + (context_risk * 0.40)
        """
        for label, value in (
            ("provenance_risk", provenance_risk),
            ("context_risk", context_risk),
        ):
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise TypeError(f"{label} must be numeric.")
            if math.isnan(value) or value < 0.0 or value > 100.0:
                raise ValueError(f"{label} must be between 0 and 100.")

        combined = (
            float(provenance_risk) * self.config.provenance_weight
            + float(context_risk) * self.config.context_weight
        )
        return round(max(0.0, min(100.0, combined)), 2)

    def calculate_risk(
        self,
        provenance_data: dict[str, Any],
        context_data: dict[str, Any],
    ) -> dict[str, Any]:
        """Compute full risk assessment from provenance and context outputs.

        Args:
            provenance_data: Dictionary returned by PyPIProvenanceAnalyzer.
            context_data: Dictionary returned by ContextAnalyzer.

        Returns:
            Structured risk dictionary containing package_name, provenance_risk,
            context_risk, overall_risk, provenance_breakdown, missing_evidence,
            and scoring_weights.
        """
        if not isinstance(provenance_data, dict):
            raise TypeError("provenance_data must be a dictionary.")
        if not isinstance(context_data, dict):
            raise TypeError("context_data must be a dictionary.")

        package_name = (
            provenance_data.get("package_name")
            or context_data.get("package_name")
        )

        prov_result = self.calculate_provenance_risk(provenance_data)
        provenance_risk = prov_result["provenance_risk"]
        missing_evidence = list(prov_result["missing_evidence"])

        similarity_score = context_data.get("similarity_score")
        if similarity_score is None and not provenance_data.get("package_exists", False):
            # Non-existing packages may lack metadata for context comparison.
            context_risk = 100.0
            missing_evidence.append("similarity_score")
        else:
            context_risk = self.calculate_context_risk(similarity_score)

        overall_risk = self.calculate_overall_risk(provenance_risk, context_risk)

        return {
            "package_name": package_name,
            "provenance_risk": provenance_risk,
            "context_risk": context_risk,
            "overall_risk": overall_risk,
            "provenance_breakdown": prov_result["provenance_breakdown"],
            "missing_evidence": missing_evidence,
            "provenance_signals": prov_result["provenance_signals"],
            "established_package": prov_result["established_package"],
            "scoring_weights": {
                "provenance_weight": self.config.provenance_weight,
                "context_weight": self.config.context_weight,
            },
        }
