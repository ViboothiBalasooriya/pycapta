"""Decision Engine for PyCAPTA.

Converts RiskScorer output and explicit package existence status into an
actionable pre-installation decision: ALLOW, REVIEW, or BLOCK.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any

from config import settings


@dataclass(frozen=True)
class FusionPolicy:
    """Configurable decision-fusion safeguards and established-package policy.

    Defaults preserve existing 60/40 unadjusted scoring behavior while always
    enforcing the high-provenance-risk safeguard so high context similarity
    can never cancel serious provenance risk.
    """

    enable_high_provenance_safeguard: bool = True
    high_provenance_risk_floor: float = settings.high_provenance_risk_floor
    enable_established_adjustment: bool = False
    established_context_discount: float = settings.established_package_context_discount
    established_max_provenance_risk: float = (
        settings.established_package_max_provenance_risk
    )

    def __post_init__(self) -> None:
        if not (0.0 <= self.high_provenance_risk_floor <= 100.0):
            raise ValueError(
                "high_provenance_risk_floor must be between 0 and 100."
            )
        if not (0.0 <= self.established_context_discount <= 1.0):
            raise ValueError(
                "established_context_discount must be between 0 and 1."
            )
        if not (0.0 <= self.established_max_provenance_risk <= 100.0):
            raise ValueError(
                "established_max_provenance_risk must be between 0 and 100."
            )


@dataclass(frozen=True)
class DecisionThresholds:
    """Configurable risk score boundaries for pre-installation decisions.

    Defaults derive from config.settings (which stores ratios in [0.0, 1.0])
    scaled to the [0.0, 100.0] risk score range.
    """

    allow_max: float = settings.allow_threshold * 100.0
    review_max: float = settings.block_threshold * 100.0

    def __post_init__(self) -> None:
        if not (0.0 <= self.allow_max < self.review_max <= 100.0):
            raise ValueError(
                "Thresholds must satisfy 0 <= allow_max < review_max <= 100."
            )


class DecisionEngine:
    """Evaluates risk assessment results against configurable policy thresholds."""

    def __init__(
        self,
        allow_max: float = settings.allow_threshold * 100.0,
        review_max: float = settings.block_threshold * 100.0,
        fusion_policy: FusionPolicy | None = None,
    ) -> None:
        """Initialize DecisionEngine with configurable risk thresholds and fusion policy.

        Args:
            allow_max: Maximum overall risk score (inclusive) for ALLOW.
            review_max: Maximum overall risk score (inclusive) for REVIEW.
            fusion_policy: Optional FusionPolicy controlling safeguards and
                established-package adjustment.
        """
        self.thresholds = DecisionThresholds(
            allow_max=float(allow_max),
            review_max=float(review_max),
        )
        self.fusion_policy = fusion_policy or FusionPolicy()

    @staticmethod
    def _validate_risk_score(overall_risk: Any) -> float:
        """Validate that overall_risk is a finite number in [0, 100]."""
        if overall_risk is None:
            raise ValueError("Missing 'overall_risk' in risk_result.")
        if isinstance(overall_risk, bool) or not isinstance(
            overall_risk, (int, float)
        ):
            raise ValueError("overall_risk must be a numeric value.")

        score = float(overall_risk)
        if math.isnan(score) or score < 0.0 or score > 100.0:
            raise ValueError(
                f"overall_risk must be between 0 and 100, got {overall_risk!r}."
            )
        return round(score, 2)

    def get_decision_reason(
        self,
        decision: str,
        overall_risk: float,
        package_exists: bool,
        safeguard_triggered: bool = False,
        adjustment_applied: bool = False,
    ) -> str:
        """Generate a clear human-readable explanation for a decision."""
        if not package_exists:
            return (
                "Hard-stop triggered: package does not exist on public PyPI "
                f"(overall risk: {overall_risk:.2f})."
            )

        if safeguard_triggered:
            return (
                "High-provenance-risk safeguard triggered: elevated provenance "
                "risk prevents ALLOW regardless of context similarity "
                f"(overall risk: {overall_risk:.2f}, decision: {decision})."
            )

        suffix = (
            " Established-package adjustment applied."
            if adjustment_applied
            else ""
        )

        if decision == "ALLOW":
            return (
                f"Overall risk score ({overall_risk:.2f}) is within the ALLOW "
                f"threshold (<= {self.thresholds.allow_max:.2f}).{suffix}"
            )
        if decision == "REVIEW":
            return (
                f"Overall risk score ({overall_risk:.2f}) exceeds ALLOW "
                f"({self.thresholds.allow_max:.2f}) and requires human review "
                f"(<= {self.thresholds.review_max:.2f}).{suffix}"
            )
        return (
            f"Overall risk score ({overall_risk:.2f}) exceeds the REVIEW "
            f"threshold (> {self.thresholds.review_max:.2f}) and is blocked.{suffix}"
        )

    @staticmethod
    def _extract_is_established(
        risk_result: dict[str, Any],
        provenance_data: dict[str, Any] | None,
    ) -> bool:
        """Read established-package flag from risk_result or provenance_data."""
        est_info = risk_result.get("established_package")
        if isinstance(est_info, dict) and isinstance(est_info.get("is_established"), bool):
            return est_info["is_established"]

        if isinstance(provenance_data, dict):
            from decision.scoring import RiskScorer

            return bool(
                RiskScorer.assess_established_package(provenance_data)["is_established"]
            )
        return False

    def evaluate(
        self,
        risk_result: dict[str, Any],
        package_exists: bool,
        provenance_data: dict[str, Any] | None = None,
        fusion_policy: FusionPolicy | None = None,
    ) -> dict[str, Any]:
        """Evaluate a RiskScorer result and return a policy decision.

        Args:
            risk_result: Output dictionary from RiskScorer.calculate_risk().
            package_exists: Explicit boolean indicating whether the package
                exists on public PyPI.
            provenance_data: Optional provenance dict for established-package
                evaluation when not already present on risk_result.
            fusion_policy: Optional per-call override of self.fusion_policy.

        Returns:
            Structured decision dictionary containing package_name, decision,
            overall_risk, reason, requires_human_review, package_exists,
            unadjusted_overall_risk, adjustment_applied, and safeguard_triggered.
        """
        if not isinstance(risk_result, dict):
            raise TypeError("risk_result must be a dictionary.")
        if not isinstance(package_exists, bool):
            raise TypeError("package_exists must be a boolean.")

        policy = fusion_policy or self.fusion_policy
        unadjusted_risk = self._validate_risk_score(risk_result.get("overall_risk"))
        effective_risk = unadjusted_risk
        package_name = risk_result.get("package_name")

        raw_prov_risk = risk_result.get("provenance_risk")
        prov_risk = (
            float(raw_prov_risk)
            if isinstance(raw_prov_risk, (int, float))
            and not isinstance(raw_prov_risk, bool)
            and math.isfinite(raw_prov_risk)
            else None
        )
        raw_ctx_risk = risk_result.get("context_risk")
        ctx_risk = (
            float(raw_ctx_risk)
            if isinstance(raw_ctx_risk, (int, float))
            and not isinstance(raw_ctx_risk, bool)
            and math.isfinite(raw_ctx_risk)
            else None
        )

        # Optional established-package adjustment (never applies when provenance risk is elevated).
        adjustment_applied = False
        if (
            package_exists
            and policy.enable_established_adjustment
            and policy.established_context_discount > 0.0
            and prov_risk is not None
            and ctx_risk is not None
            and prov_risk <= policy.established_max_provenance_risk
            and self._extract_is_established(risk_result, provenance_data)
        ):
            weights = risk_result.get("scoring_weights")
            prov_w = (
                float(weights["provenance_weight"])
                if isinstance(weights, dict)
                and isinstance(weights.get("provenance_weight"), (int, float))
                else settings.provenance_weight
            )
            ctx_w = (
                float(weights["context_weight"])
                if isinstance(weights, dict)
                and isinstance(weights.get("context_weight"), (int, float))
                else settings.context_weight
            )
            adjusted_ctx = ctx_risk * (1.0 - policy.established_context_discount)
            effective_risk = round(
                max(0.0, min(100.0, (prov_risk * prov_w) + (adjusted_ctx * ctx_w))),
                2,
            )
            adjustment_applied = effective_risk != unadjusted_risk

        safeguard_triggered = False

        # Hard-stop rule: non-existing packages are always blocked.
        if not package_exists:
            decision = "BLOCK"
        elif effective_risk <= self.thresholds.allow_max:
            decision = "ALLOW"
        elif effective_risk <= self.thresholds.review_max:
            decision = "REVIEW"
        else:
            decision = "BLOCK"

        # High provenance risk safeguard: high context similarity can never
        # cancel serious provenance risk to allow automatic installation.
        if (
            package_exists
            and policy.enable_high_provenance_safeguard
            and prov_risk is not None
            and prov_risk >= policy.high_provenance_risk_floor
            and decision == "ALLOW"
        ):
            decision = "REVIEW"
            safeguard_triggered = True

        reason = self.get_decision_reason(
            decision=decision,
            overall_risk=effective_risk,
            package_exists=package_exists,
            safeguard_triggered=safeguard_triggered,
            adjustment_applied=adjustment_applied,
        )

        return {
            "package_name": package_name,
            "decision": decision,
            "overall_risk": effective_risk,
            "unadjusted_overall_risk": unadjusted_risk,
            "reason": reason,
            "requires_human_review": decision == "REVIEW",
            "package_exists": package_exists,
            "adjustment_applied": adjustment_applied,
            "safeguard_triggered": safeguard_triggered,
        }

    def compare_decisions(
        self,
        risk_result: dict[str, Any],
        package_exists: bool,
        provenance_data: dict[str, Any] | None = None,
        fusion_policy: FusionPolicy | None = None,
    ) -> dict[str, Any]:
        """Compare unadjusted vs adjusted decisions for the same assessment."""
        target_policy = fusion_policy or self.fusion_policy
        unadjusted_policy = FusionPolicy(
            enable_high_provenance_safeguard=target_policy.enable_high_provenance_safeguard,
            high_provenance_risk_floor=target_policy.high_provenance_risk_floor,
            enable_established_adjustment=False,
            established_context_discount=0.0,
            established_max_provenance_risk=target_policy.established_max_provenance_risk,
        )

        unadjusted = self.evaluate(
            risk_result=risk_result,
            package_exists=package_exists,
            provenance_data=provenance_data,
            fusion_policy=unadjusted_policy,
        )
        adjusted = self.evaluate(
            risk_result=risk_result,
            package_exists=package_exists,
            provenance_data=provenance_data,
            fusion_policy=target_policy,
        )

        return {
            "package_name": risk_result.get("package_name"),
            "unadjusted": unadjusted,
            "adjusted": adjusted,
            "decision_changed": unadjusted["decision"] != adjusted["decision"],
            "risk_delta": round(
                adjusted["overall_risk"] - unadjusted["overall_risk"], 2
            ),
            "adjustment_applied": adjusted["adjustment_applied"],
            "safeguard_triggered": adjusted["safeguard_triggered"],
        }
