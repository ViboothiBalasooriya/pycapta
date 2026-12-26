"""Benchmark and Evaluation package for PyCAPTA.

Provides reproducible dataset loading, schema validation, and three-class /
binary evaluation metrics via BenchmarkEvaluator.
"""

from benchmark.baselines import (
    BaseBaseline,
    ContextOnlyBaseline,
    DEFAULT_REFERENCE_PACKAGE_NAMES,
    ExistenceOnlyBaseline,
    NameSimilarityOnlyBaseline,
    PyCAPTACombinedBaseline,
    ProvenanceOnlyBaseline,
    TfidfKeywordContextBaseline,
    build_default_baselines,
    compare_baselines,
)
from benchmark.dataset import (
    DATASET_VERSION,
    load_benchmark_dataset,
    validate_dataset,
)
from benchmark.e2e_evaluation import (
    LocalTestIndexSession,
    build_local_pypi_payload,
    run_e2e_benchmark,
)
from benchmark.evaluation import BenchmarkEvaluator
from benchmark.metrics import (
    compute_binary_research_metrics,
    compute_pr_auc,
    compute_roc_auc,
    compute_scenario_breakdown,
    mcnemar_test,
    summarize_latency_and_failures,
    wilson_ci_95,
)
from benchmark.p2_dataset import (
    P2_DATASET_VERSION,
    VALID_ADAPTIVE_ATTACK_TYPES,
    VALID_GROUP_IDS,
    load_p2_benchmark_dataset,
    summarize_p2_dataset,
    validate_p2_dataset,
)
from benchmark.p3_evaluation import (
    DEFAULT_CONFIG,
    load_verified_splits,
    run_ablation_study,
    run_full_p3_evaluation,
    tune_on_train_val,
)
from benchmark.snapshot import (
    DATASET_MANIFEST_PATH,
    DEFAULT_SPLIT_SEED,
    EXPERIMENT_RESULTS_DIR,
    P2_CHECKSUM_PATH,
    P2_SNAPSHOT_PATH,
    P2_SPLITS_PATH,
    VALID_RESULT_CATEGORIES,
    compute_file_sha256,
    create_p2_snapshot,
    load_p2_snapshot,
    load_p2_splits,
    save_experiment_result,
    save_p3_dataset_version,
    verify_snapshot_checksum,
)
from benchmark.splits import (
    split_dataset_grouped,
    verify_no_split_leakage,
)

__all__ = [
    "BaseBaseline",
    "BenchmarkEvaluator",
    "ContextOnlyBaseline",
    "DATASET_MANIFEST_PATH",
    "DATASET_VERSION",
    "DEFAULT_CONFIG",
    "DEFAULT_REFERENCE_PACKAGE_NAMES",
    "DEFAULT_SPLIT_SEED",
    "EXPERIMENT_RESULTS_DIR",
    "ExistenceOnlyBaseline",
    "LocalTestIndexSession",
    "NameSimilarityOnlyBaseline",
    "P2_CHECKSUM_PATH",
    "P2_DATASET_VERSION",
    "P2_SNAPSHOT_PATH",
    "P2_SPLITS_PATH",
    "PyCAPTACombinedBaseline",
    "ProvenanceOnlyBaseline",
    "TfidfKeywordContextBaseline",
    "VALID_ADAPTIVE_ATTACK_TYPES",
    "VALID_GROUP_IDS",
    "VALID_RESULT_CATEGORIES",
    "build_default_baselines",
    "build_local_pypi_payload",
    "compare_baselines",
    "compute_binary_research_metrics",
    "compute_file_sha256",
    "compute_pr_auc",
    "compute_roc_auc",
    "compute_scenario_breakdown",
    "create_p2_snapshot",
    "load_benchmark_dataset",
    "load_p2_benchmark_dataset",
    "load_p2_snapshot",
    "load_p2_splits",
    "load_verified_splits",
    "mcnemar_test",
    "run_ablation_study",
    "run_e2e_benchmark",
    "run_full_p3_evaluation",
    "save_experiment_result",
    "save_p3_dataset_version",
    "split_dataset_grouped",
    "summarize_latency_and_failures",
    "summarize_p2_dataset",
    "tune_on_train_val",
    "validate_dataset",
    "validate_p2_dataset",
    "verify_no_split_leakage",
    "verify_snapshot_checksum",
    "wilson_ci_95",
]
