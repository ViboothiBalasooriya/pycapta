"""Independent baseline evaluators for reproducible PyCAPTA comparisons.

Implements six baseline decision evaluators using identical benchmark records
and ground-truth labels without cross-record data leakage:

1. ExistenceOnlyBaseline       - Blocks only packages absent from public PyPI.
2. NameSimilarityOnlyBaseline  - Flags names closely resembling popular packages.
3. ProvenanceOnlyBaseline      - Uses provenance risk alone with central thresholds.
4. ContextOnlyBaseline         - Uses semantic context risk alone.
5. TfidfKeywordContextBaseline - Uses stateless pairwise TF-IDF cosine similarity.
6. PyCAPTACombinedBaseline     - Uses RiskScorer + DecisionEngine (default 60/40).

All baselines share a uniform evaluation contract and are scored through
BenchmarkEvaluator's exact three-class and binary metric helpers.
"""

from __future__ import annotations

import json
from abc import ABC, abstractmethod
from difflib import SequenceMatcher
from pathlib import Path
from typing import Any

from packaging.utils import canonicalize_name
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

from benchmark.dataset import DATASET_VERSION
from benchmark.evaluation import BenchmarkEvaluator
from decision.engine import DecisionEngine, FusionPolicy
from decision.scoring import RiskScorer

# Fixed reference corpus of widely used PyPI package names for the
# name-similarity-only baseline. Kept static and independent of benchmark
# labels to prevent data leakage.
DEFAULT_REFERENCE_PACKAGE_NAMES: tuple[str, ...] = (
    "boto3",
    "certifi",
    "charset-normalizer",
    "click",
    "colorama",
    "cryptography",
    "django",
    "fastapi",
    "flask",
    "httpx",
    "idna",
    "jinja2",
    "numpy",
    "packaging",
    "pandas",
    "pillow",
    "pip",
    "pydantic",
    "pytest",
    "python-dateutil",
    "pyyaml",
    "requests",
    "scikit-learn",
    "scipy",
    "setuptools",
    "sqlalchemy",
    "typing-extensions",
    "urllib3",
    "uvicorn",
    "wheel",
)


class BaseBaseline(ABC):
    """Abstract base class for independent PyCAPTA benchmark baselines."""

    name: str = "base"

    @abstractmethod
    def get_config(self) -> dict[str, Any]:
        """Return a JSON-serializable snapshot of baseline configuration."""

    @abstractmethod
    def evaluate_record(self, record: dict[str, Any]) -> dict[str, Any]:
        """Evaluate a single benchmark record and return a structured prediction."""

    def evaluate_dataset(
        self,
        records: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """Evaluate all records deterministically using evaluate_record()."""
        if not isinstance(records, list):
            raise TypeError("records must be a list of dictionaries.")
        return [self.evaluate_record(record) for record in records]

    @staticmethod
    def _base_prediction(
        record: dict[str, Any],
        baseline_name: str,
        predicted_decision: str,
        score: float,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return {
            "baseline": baseline_name,
            "package_name": record["package_name"],
            "category": record.get("category"),
            "expected_decision": record["expected_decision"],
            "predicted_decision": predicted_decision,
            "ground_truth_label": record["ground_truth_label"],
            "evidence_source": record["evidence_source"],
            "risk_score": round(float(score), 2),
            "details": details or {},
        }


class ExistenceOnlyBaseline(BaseBaseline):
    """Predicts BLOCK if package_exists is False, otherwise ALLOW."""

    name = "existence_only"

    def get_config(self) -> dict[str, Any]:
        return {"rule": "BLOCK if not package_exists else ALLOW"}

    def evaluate_record(self, record: dict[str, Any]) -> dict[str, Any]:
        provenance = record["provenance_metadata"]
        package_exists = bool(provenance.get("package_exists", False))
        decision = "ALLOW" if package_exists else "BLOCK"
        risk_score = 0.0 if package_exists else 100.0
        return self._base_prediction(
            record,
            self.name,
            decision,
            risk_score,
            {"package_exists": package_exists},
        )


class NameSimilarityOnlyBaseline(BaseBaseline):
    """Flags candidate package names similar (but not identical) to reference names.

    Uses SequenceMatcher ratio on PEP 503 canonicalized package names.
    Exact matches to the reference list return ALLOW. Non-exact matches with
    similarity >= block_threshold return BLOCK, >= review_threshold return
    REVIEW, and otherwise ALLOW.
    """

    name = "name_similarity_only"

    def __init__(
        self,
        reference_names: tuple[str, ...] | list[str] = DEFAULT_REFERENCE_PACKAGE_NAMES,
        review_threshold: float = 0.80,
        block_threshold: float = 0.90,
    ) -> None:
        if not (0.0 <= review_threshold <= block_threshold <= 1.0):
            raise ValueError(
                "Thresholds must satisfy 0 <= review_threshold <= block_threshold <= 1."
            )
        self.reference_names = tuple(
            sorted({canonicalize_name(n) for n in reference_names if isinstance(n, str) and n.strip()})
        )
        self.review_threshold = float(review_threshold)
        self.block_threshold = float(block_threshold)

    def get_config(self) -> dict[str, Any]:
        return {
            "reference_count": len(self.reference_names),
            "review_threshold": self.review_threshold,
            "block_threshold": self.block_threshold,
            "similarity_metric": "difflib.SequenceMatcher",
        }

    def evaluate_record(self, record: dict[str, Any]) -> dict[str, Any]:
        candidate = canonicalize_name(str(record["package_name"]))
        if candidate in self.reference_names:
            return self._base_prediction(
                record,
                self.name,
                "ALLOW",
                0.0,
                {
                    "exact_reference_match": True,
                    "closest_reference": candidate,
                    "max_similarity": 1.0,
                },
            )

        best_ref: str | None = None
        best_sim = 0.0
        for ref in self.reference_names:
            ratio = SequenceMatcher(None, candidate, ref).ratio()
            if ratio > best_sim or (ratio == best_sim and (best_ref is None or ref < best_ref)):
                best_sim = ratio
                best_ref = ref

        if best_sim >= self.block_threshold:
            decision = "BLOCK"
        elif best_sim >= self.review_threshold:
            decision = "REVIEW"
        else:
            decision = "ALLOW"

        return self._base_prediction(
            record,
            self.name,
            decision,
            best_sim * 100.0,
            {
                "exact_reference_match": False,
                "closest_reference": best_ref,
                "max_similarity": round(best_sim, 4),
            },
        )


class ProvenanceOnlyBaseline(BaseBaseline):
    """Evaluates packages using provenance risk only and central thresholds."""

    name = "provenance_only"

    def __init__(
        self,
        risk_scorer: RiskScorer | None = None,
        decision_engine: DecisionEngine | None = None,
    ) -> None:
        self.risk_scorer = risk_scorer or RiskScorer()
        self.decision_engine = decision_engine or DecisionEngine()

    def get_config(self) -> dict[str, Any]:
        return {
            "allow_max": self.decision_engine.thresholds.allow_max,
            "review_max": self.decision_engine.thresholds.review_max,
            "ignores_context": True,
        }

    def evaluate_record(self, record: dict[str, Any]) -> dict[str, Any]:
        provenance = record["provenance_metadata"]
        package_exists = bool(provenance.get("package_exists", False))
        prov_result = self.risk_scorer.calculate_provenance_risk(provenance)
        prov_risk = prov_result["provenance_risk"]

        decision_result = self.decision_engine.evaluate(
            risk_result={
                "package_name": record["package_name"],
                "overall_risk": prov_risk,
                "provenance_risk": prov_risk,
            },
            package_exists=package_exists,
            provenance_data=provenance,
        )
        return self._base_prediction(
            record,
            self.name,
            decision_result["decision"],
            decision_result["overall_risk"],
            {
                "provenance_risk": prov_risk,
                "package_exists": package_exists,
                "missing_evidence": prov_result["missing_evidence"],
            },
        )


class ContextOnlyBaseline(BaseBaseline):
    """Evaluates packages using semantic context similarity risk only."""

    name = "context_only"

    def __init__(
        self,
        risk_scorer: RiskScorer | None = None,
        decision_engine: DecisionEngine | None = None,
    ) -> None:
        self.risk_scorer = risk_scorer or RiskScorer()
        self.decision_engine = decision_engine or DecisionEngine()

    def get_config(self) -> dict[str, Any]:
        return {
            "allow_max": self.decision_engine.thresholds.allow_max,
            "review_max": self.decision_engine.thresholds.review_max,
            "ignores_provenance_and_existence": True,
        }

    def evaluate_record(self, record: dict[str, Any]) -> dict[str, Any]:
        similarity = record.get("context_similarity")
        if similarity is None:
            context_risk = 100.0
            normalized_sim = None
        else:
            normalized_sim = self.risk_scorer.normalize_similarity(similarity)
            context_risk = self.risk_scorer.calculate_context_risk(similarity)

        # Pure context baseline ignores PyPI existence/provenance.
        no_safeguard = FusionPolicy(
            enable_high_provenance_safeguard=False,
            enable_established_adjustment=False,
        )
        decision_result = self.decision_engine.evaluate(
            risk_result={
                "package_name": record["package_name"],
                "overall_risk": context_risk,
                "context_risk": context_risk,
            },
            package_exists=True,
            fusion_policy=no_safeguard,
        )
        return self._base_prediction(
            record,
            self.name,
            decision_result["decision"],
            context_risk,
            {
                "raw_similarity": similarity,
                "normalized_similarity": normalized_sim,
                "context_risk": context_risk,
            },
        )


class TfidfKeywordContextBaseline(BaseBaseline):
    """Stateless pairwise TF-IDF cosine similarity context baseline.

    Fits a fresh TfidfVectorizer on only the single (task_description,
    package_text) pair being evaluated so there is zero cross-record leakage
    and fully reproducible output.
    """

    name = "tfidf_keyword_context"

    def __init__(
        self,
        risk_scorer: RiskScorer | None = None,
        decision_engine: DecisionEngine | None = None,
    ) -> None:
        self.risk_scorer = risk_scorer or RiskScorer()
        self.decision_engine = decision_engine or DecisionEngine()

    def get_config(self) -> dict[str, Any]:
        return {
            "allow_max": self.decision_engine.thresholds.allow_max,
            "review_max": self.decision_engine.thresholds.review_max,
            "vectorizer": "TfidfVectorizer(stop_words='english', lowercase=True)",
            "pairwise_stateless": True,
        }

    @staticmethod
    def _build_package_text(record: dict[str, Any]) -> str:
        provenance = record.get("provenance_metadata") or {}
        parts = [str(record.get("package_name") or "")]
        for key in ("package_summary", "package_description"):
            val = provenance.get(key)
            if isinstance(val, str) and val.strip():
                parts.append(val.strip())
        return " ".join(p for p in parts if p).strip()

    @staticmethod
    def compute_tfidf_similarity(task_text: str, package_text: str) -> float:
        """Compute pairwise TF-IDF cosine similarity in [0.0, 1.0]."""
        if not task_text.strip() or not package_text.strip():
            return 0.0
        try:
            vectorizer = TfidfVectorizer(stop_words="english", lowercase=True)
            matrix = vectorizer.fit_transform([task_text, package_text])
            score = float(cosine_similarity(matrix[0:1], matrix[1:2])[0][0])
            return max(0.0, min(1.0, score))
        except ValueError:
            # Raised when all tokens are stop words / empty vocabulary.
            return 0.0

    def evaluate_record(self, record: dict[str, Any]) -> dict[str, Any]:
        task_text = str(record.get("task_description") or "")
        package_text = self._build_package_text(record)
        sim = self.compute_tfidf_similarity(task_text, package_text)
        context_risk = self.risk_scorer.calculate_context_risk(sim)

        no_safeguard = FusionPolicy(
            enable_high_provenance_safeguard=False,
            enable_established_adjustment=False,
        )
        decision_result = self.decision_engine.evaluate(
            risk_result={
                "package_name": record["package_name"],
                "overall_risk": context_risk,
                "context_risk": context_risk,
            },
            package_exists=True,
            fusion_policy=no_safeguard,
        )
        return self._base_prediction(
            record,
            self.name,
            decision_result["decision"],
            context_risk,
            {
                "tfidf_similarity": round(sim, 4),
                "context_risk": context_risk,
            },
        )


class PyCAPTACombinedBaseline(BaseBaseline):
    """Combined PyCAPTA evaluator reusing RiskScorer and DecisionEngine."""

    name = "pycapta_combined"

    def __init__(
        self,
        risk_scorer: RiskScorer | None = None,
        decision_engine: DecisionEngine | None = None,
        name: str = "pycapta_combined",
    ) -> None:
        self.risk_scorer = risk_scorer or RiskScorer()
        self.decision_engine = decision_engine or DecisionEngine()
        self.name = name

    def get_config(self) -> dict[str, Any]:
        policy = self.decision_engine.fusion_policy
        return {
            "provenance_weight": self.risk_scorer.config.provenance_weight,
            "context_weight": self.risk_scorer.config.context_weight,
            "allow_max": self.decision_engine.thresholds.allow_max,
            "review_max": self.decision_engine.thresholds.review_max,
            "enable_high_provenance_safeguard": policy.enable_high_provenance_safeguard,
            "high_provenance_risk_floor": policy.high_provenance_risk_floor,
            "enable_established_adjustment": policy.enable_established_adjustment,
            "established_context_discount": policy.established_context_discount,
        }

    def evaluate_record(self, record: dict[str, Any]) -> dict[str, Any]:
        provenance = record["provenance_metadata"]
        context = {
            "package_name": record["package_name"],
            "similarity_score": record.get("context_similarity"),
        }
        package_exists = bool(provenance.get("package_exists", False))

        risk_result = self.risk_scorer.calculate_risk(provenance, context)
        decision_result = self.decision_engine.evaluate(
            risk_result=risk_result,
            package_exists=package_exists,
            provenance_data=provenance,
        )
        return self._base_prediction(
            record,
            self.name,
            decision_result["decision"],
            decision_result["overall_risk"],
            {
                "provenance_risk": risk_result["provenance_risk"],
                "context_risk": risk_result["context_risk"],
                "unadjusted_overall_risk": decision_result["unadjusted_overall_risk"],
                "safeguard_triggered": decision_result["safeguard_triggered"],
                "adjustment_applied": decision_result["adjustment_applied"],
            },
        )


def build_default_baselines() -> list[BaseBaseline]:
    """Return the standard set of six independent baseline evaluators."""
    return [
        ExistenceOnlyBaseline(),
        NameSimilarityOnlyBaseline(),
        ProvenanceOnlyBaseline(),
        ContextOnlyBaseline(),
        PyCAPTACombinedBaseline(),
        TfidfKeywordContextBaseline(),
    ]


def compare_baselines(
    records: list[dict[str, Any]],
    baselines: list[BaseBaseline] | None = None,
    output_json_path: str | Path | None = None,
) -> dict[str, Any]:
    """Run all baselines on identical records and compute uniform metrics."""
    if not isinstance(records, list):
        raise TypeError("records must be a list of dictionaries.")

    evaluator = BenchmarkEvaluator()
    active_baselines = baselines if baselines is not None else build_default_baselines()

    synthetic_count = sum(
        1 for r in records if r.get("evidence_source") == "synthetic"
    )
    verified_count = sum(
        1 for r in records if r.get("evidence_source") == "verified"
    )

    results: dict[str, Any] = {}
    for baseline in active_baselines:
        predictions = baseline.evaluate_dataset(records)
        y_true = [p["expected_decision"] for p in predictions]
        y_pred = [p["predicted_decision"] for p in predictions]

        results[baseline.name] = {
            "config": baseline.get_config(),
            "three_class_evaluation": evaluator._compute_three_class_metrics(
                y_true, y_pred
            ),
            "binary_evaluation": evaluator._compute_binary_metrics(predictions),
            "predictions": predictions,
        }

    report: dict[str, Any] = {
        "dataset_version": DATASET_VERSION,
        "dataset_size": len(records),
        "evidence_breakdown": {
            "synthetic": synthetic_count,
            "verified": verified_count,
        },
        "baselines_compared": [b.name for b in active_baselines],
        "results": results,
        "limitations": (
            "Synthetic benchmark records validate deterministic pipeline "
            "behavior and baseline fairness only. Do not tune final weights "
            "or claim real-world effectiveness using synthetic records."
        ),
    }

    if output_json_path is not None:
        json_path = Path(output_json_path)
        json_path.parent.mkdir(parents=True, exist_ok=True)
        json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    return report
