"""Safe end-to-end benchmark evaluation harness for PyCAPTA P2.

Connects P2 benchmark records to the real PyCAPTA pipeline without live PyPI
calls, malicious package publication, or untrusted package execution:

    build_local_pypi_payload() -> mocked requests.Session
        -> PyPIProvenanceAnalyzer.analyze()
        -> ContextAnalyzer.analyze() (optional injectable/mock model)
        -> RiskScorer.calculate_risk()
        -> DecisionEngine.evaluate(..., provenance_data=...)

Supports both:
- end-to-end provenance parsing + context scoring (with real or injected model)
- end-to-end provenance parsing + recorded context_similarity fallback
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import quote

from benchmark.evaluation import BenchmarkEvaluator
from benchmark.p2_dataset import P2_DATASET_VERSION
from context.analyzer import ContextAnalyzer
from decision.engine import DecisionEngine
from decision.scoring import RiskScorer
from provenance.analyzer import PyPIProvenanceAnalyzer


def build_local_pypi_payload(record: dict[str, Any]) -> tuple[int, dict[str, Any] | None]:
    """Build a PyPI JSON API-compatible payload for a local/in-memory test index."""
    prov = record.get("provenance_metadata") or {}
    if not prov.get("package_exists", False):
        return 404, None

    pkg_name = str(prov.get("package_name") or record["package_name"])
    age_days = prov.get("package_age_days")
    total_releases = prov.get("total_releases")
    latest_date = prov.get("latest_release_date")
    repo_url = prov.get("repository_url")
    hashes = prov.get("sha256_hashes") or []
    summary = prov.get("package_summary")
    description = prov.get("package_description")
    attestation = prov.get("attestation_available")

    now = datetime.now(timezone.utc)
    if isinstance(age_days, int) and not isinstance(age_days, bool) and age_days >= 0:
        earliest_ts = (now - timedelta(days=age_days)).isoformat()
    else:
        earliest_ts = None

    latest_ts = latest_date if isinstance(latest_date, str) and latest_date.strip() else earliest_ts

    releases: dict[str, list[dict[str, Any]]] = {}
    if isinstance(total_releases, int) and not isinstance(total_releases, bool) and total_releases > 0:
        for i in range(total_releases):
            ver = f"0.{i}.0"
            if i == 0:
                ts = earliest_ts
            elif i == total_releases - 1:
                ts = latest_ts
            else:
                ts = latest_ts

            file_entry: dict[str, Any] = {
                "filename": f"{pkg_name.replace('-', '_')}-{ver}-py3-none-any.whl",
                "packagetype": "bdist_wheel",
                "url": f"https://test-index.local/packages/{quote(pkg_name, safe='')}-{ver}.whl",
                "upload_time_iso_8601": ts,
                "digests": {},
            }
            if i == total_releases - 1 and hashes:
                file_entry["digests"]["sha256"] = str(hashes[0])
            if i == total_releases - 1 and attestation is True:
                file_entry["provenance"] = {
                    "version": 1,
                    "attestation_bundles": [{"simulated": True}],
                }
            releases[ver] = [file_entry]

    project_urls = {"Repository": repo_url} if isinstance(repo_url, str) and repo_url.strip() else {}

    payload: dict[str, Any] = {
        "info": {
            "name": pkg_name,
            "version": f"0.{max(0, (total_releases or 1) - 1)}.0",
            "summary": summary,
            "description": description,
            "project_urls": project_urls,
        },
        "releases": releases,
        "urls": [],
    }
    return 200, payload


class _MockResponse:
    def __init__(self, status_code: int, payload: dict[str, Any] | None) -> None:
        self.status_code = status_code
        self._payload = payload

    def json(self) -> dict[str, Any]:
        if self._payload is None:
            raise ValueError("No JSON payload for non-200 response.")
        return self._payload


class LocalTestIndexSession:
    """In-memory mock requests.Session serving local PyPI JSON API responses."""

    def __init__(self, records: list[dict[str, Any]]) -> None:
        self._index: dict[str, tuple[int, dict[str, Any] | None]] = {}
        for record in records:
            name = str(record["package_name"]).strip().lower()
            self._index[name] = build_local_pypi_payload(record)

    def get(self, url: str, timeout: int = 10) -> _MockResponse:
        # Expected format: {base_url}/{quoted_name}/json
        parts = url.rstrip("/").split("/")
        if len(parts) >= 2 and parts[-1] == "json":
            from urllib.parse import unquote

            pkg = unquote(parts[-2]).strip().lower()
            if pkg in self._index:
                status, payload = self._index[pkg]
                return _MockResponse(status, payload)
        return _MockResponse(404, None)


def run_e2e_benchmark(
    records: list[dict[str, Any]],
    *,
    context_analyzer: ContextAnalyzer | None = None,
    use_context_model: bool = False,
    risk_scorer: RiskScorer | None = None,
    decision_engine: DecisionEngine | None = None,
    split_name: str = "all",
    seed: int | None = None,
) -> dict[str, Any]:
    """Run records through PyPIProvenanceAnalyzer -> Context -> RiskScorer -> DecisionEngine."""
    session = LocalTestIndexSession(records)
    prov_analyzer = PyPIProvenanceAnalyzer(
        base_url="https://test-index.local/pypi",
        session=session,  # type: ignore[arg-type]
    )
    ctx_analyzer = context_analyzer or ContextAnalyzer()
    scorer = risk_scorer or RiskScorer()
    engine = decision_engine or DecisionEngine()
    evaluator = BenchmarkEvaluator(risk_scorer=scorer, decision_engine=engine)

    predictions: list[dict[str, Any]] = []
    for record in records:
        pkg_name = record["package_name"]
        task = record["task_description"]

        prov_data = prov_analyzer.analyze(pkg_name)
        pkg_exists = bool(prov_data.get("package_exists", False))

        if not pkg_exists:
            ctx_data: dict[str, Any] = {
                "package_name": pkg_name,
                "similarity_score": None,
            }
        elif use_context_model:
            ctx_data = ctx_analyzer.analyze(task, prov_data)
        else:
            ctx_data = {
                "package_name": pkg_name,
                "similarity_score": record.get("context_similarity"),
            }

        risk_result = scorer.calculate_risk(prov_data, ctx_data)
        decision_result = engine.evaluate(
            risk_result,
            package_exists=pkg_exists,
            provenance_data=prov_data,
        )

        predictions.append(
            {
                "record_id": record.get("record_id"),
                "package_name": pkg_name,
                "group_id": record.get("group_id"),
                "category": record.get("category"),
                "adaptive_attack_type": record.get("adaptive_attack_type"),
                "expected_decision": record["expected_decision"],
                "predicted_decision": decision_result["decision"],
                "ground_truth_label": record["ground_truth_label"],
                "evidence_source": record["evidence_source"],
                "overall_risk": decision_result["overall_risk"],
                "provenance_risk": risk_result["provenance_risk"],
                "context_risk": risk_result["context_risk"],
                "safeguard_triggered": decision_result["safeguard_triggered"],
                "adjustment_applied": decision_result["adjustment_applied"],
            }
        )

    y_true = [p["expected_decision"] for p in predictions]
    y_pred = [p["predicted_decision"] for p in predictions]

    group_counts = dict(sorted(Counter(r.get("group_id") for r in records).items()))
    evidence_counts = dict(sorted(Counter(r.get("evidence_source") for r in records).items()))
    adaptive_counts = dict(
        sorted(
            Counter(
                r.get("adaptive_attack_type")
                for r in records
                if r.get("adaptive_attack_type") is not None
            ).items()
        )
    )

    return {
        "dataset_version": P2_DATASET_VERSION,
        "split_name": split_name,
        "seed": seed,
        "dataset_size": len(records),
        "evaluation_mode": "e2e_local_index_with_model" if use_context_model else "e2e_local_index_recorded_similarity",
        "group_breakdown": group_counts,
        "evidence_breakdown": evidence_counts,
        "adaptive_attack_breakdown": adaptive_counts,
        "evaluation_config": {
            "provenance_weight": scorer.config.provenance_weight,
            "context_weight": scorer.config.context_weight,
            "allow_max": engine.thresholds.allow_max,
            "review_max": engine.thresholds.review_max,
            "enable_high_provenance_safeguard": engine.fusion_policy.enable_high_provenance_safeguard,
            "enable_established_adjustment": engine.fusion_policy.enable_established_adjustment,
        },
        "three_class_evaluation": evaluator._compute_three_class_metrics(y_true, y_pred),
        "binary_evaluation": evaluator._compute_binary_metrics(predictions),
        "predictions": predictions,
        "limitations": (
            "Evaluated using an isolated in-memory local test index with synthetic "
            "and simulated records (0 verified real-world records). Do not tune "
            "final weights or claim real-world effectiveness without verified data."
        ),
    }
