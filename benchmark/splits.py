"""Reproducible group-aware train/validation/test splits for PyCAPTA P2.

Prevents data leakage across splits by grouping records via connected
components over BOTH:
- variant_group (related attacker/squatting variants)
- PEP 503 canonicalized package_name (same package identity across groups)

No weights or thresholds should ever be tuned on the test split.
"""

from __future__ import annotations

import math
import random
from collections import Counter, defaultdict
from typing import Any

from packaging.utils import canonicalize_name

from benchmark.p2_dataset import P2_DATASET_VERSION


def _cluster_records(records: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
    """Group records into disjoint clusters sharing package identity or variant_group."""
    n = len(records)
    parent = list(range(n))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    by_variant: dict[str, int] = {}
    by_pkg: dict[str, int] = {}

    for idx, record in enumerate(records):
        vgroup = str(record.get("variant_group") or "").strip()
        if vgroup:
            if vgroup in by_variant:
                union(idx, by_variant[vgroup])
            else:
                by_variant[vgroup] = idx

        raw_name = str(record.get("package_name") or "").strip()
        if raw_name:
            canon = str(canonicalize_name(raw_name))
            if canon in by_pkg:
                union(idx, by_pkg[canon])
            else:
                by_pkg[canon] = idx

    clusters_map: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for idx, record in enumerate(records):
        clusters_map[find(idx)].append(record)

    # Sort deterministically by smallest record_id/package_name in each cluster.
    clusters = list(clusters_map.values())
    for cluster in clusters:
        cluster.sort(key=lambda r: (str(r.get("record_id") or ""), str(r.get("package_name") or "")))
    clusters.sort(key=lambda c: (str(c[0].get("record_id") or ""), str(c[0].get("package_name") or "")))
    return clusters


def _dominant_group(cluster: list[dict[str, Any]]) -> str:
    """Assign a cluster to its most frequent group_id (deterministic tie-break)."""
    counts = Counter(str(r.get("group_id") or "UNKNOWN") for r in cluster)
    return sorted(counts.items(), key=lambda item: (-item[1], item[0]))[0][0]


def split_dataset_grouped(
    records: list[dict[str, Any]],
    train_ratio: float = 0.60,
    val_ratio: float = 0.20,
    test_ratio: float = 0.20,
    seed: int = 42,
) -> dict[str, Any]:
    """Create reproducible, stratified, leak-free train/val/test splits."""
    if not isinstance(records, list):
        raise TypeError("records must be a list of dictionaries.")

    ratio_sum = train_ratio + val_ratio + test_ratio
    if (
        train_ratio <= 0.0
        or val_ratio <= 0.0
        or test_ratio <= 0.0
        or not math.isclose(ratio_sum, 1.0, rel_tol=1e-6)
    ):
        raise ValueError(
            "train_ratio, val_ratio, and test_ratio must be positive and sum to 1.0."
        )

    clusters = _cluster_records(records)
    by_group: dict[str, list[list[dict[str, Any]]]] = defaultdict(list)
    for cluster in clusters:
        by_group[_dominant_group(cluster)].append(cluster)

    rng = random.Random(seed)
    splits: dict[str, list[dict[str, Any]]] = {"train": [], "val": [], "test": []}

    for group_id in sorted(by_group.keys()):
        group_clusters = list(by_group[group_id])
        rng.shuffle(group_clusters)

        total_items = sum(len(c) for c in group_clusters)
        targets = {
            "train": total_items * train_ratio,
            "val": total_items * val_ratio,
            "test": total_items * test_ratio,
        }
        assigned = {"train": 0, "val": 0, "test": 0}

        for cluster in group_clusters:
            # Place each cluster in the split furthest below its target count.
            best_split = max(
                ("train", "val", "test"),
                key=lambda s: (targets[s] - assigned[s], s == "train", s == "val"),
            )
            splits[best_split].extend(cluster)
            assigned[best_split] += len(cluster)

    for split_name in ("train", "val", "test"):
        splits[split_name].sort(
            key=lambda r: (str(r.get("record_id") or ""), str(r.get("package_name") or ""))
        )

    group_distribution = {
        split_name: dict(sorted(Counter(r.get("group_id") for r in items).items()))
        for split_name, items in splits.items()
    }

    return {
        "dataset_version": P2_DATASET_VERSION,
        "seed": seed,
        "ratios": {
            "train": train_ratio,
            "val": val_ratio,
            "test": test_ratio,
        },
        "total_records": len(records),
        "total_clusters": len(clusters),
        "split_counts": {k: len(v) for k, v in splits.items()},
        "group_distribution": group_distribution,
        "splits": splits,
    }


def verify_no_split_leakage(split_result: dict[str, Any]) -> tuple[bool, list[str]]:
    """Verify zero record_id, package_name, or variant_group overlap across splits."""
    splits = split_result.get("splits")
    if not isinstance(splits, dict):
        return False, ["split_result must contain a 'splits' dict."]

    errors: list[str] = []
    split_names = ("train", "val", "test")

    sets_by_split: dict[str, dict[str, set[str]]] = {}
    for name in split_names:
        items = splits.get(name) or []
        ids = {str(r["record_id"]) for r in items if r.get("record_id")}
        pkgs = {
            str(canonicalize_name(str(r["package_name"])))
            for r in items
            if r.get("package_name")
        }
        vgroups = {str(r["variant_group"]) for r in items if r.get("variant_group")}
        sets_by_split[name] = {
            "record_id": ids,
            "package_name": pkgs,
            "variant_group": vgroups,
        }

    pairs = (("train", "val"), ("train", "test"), ("val", "test"))
    for a, b in pairs:
        for field in ("record_id", "package_name", "variant_group"):
            overlap = sets_by_split[a][field] & sets_by_split[b][field]
            if overlap:
                errors.append(
                    f"Leakage detected between '{a}' and '{b}' on {field}: "
                    f"{sorted(overlap)[:5]}"
                )

    return len(errors) == 0, errors
