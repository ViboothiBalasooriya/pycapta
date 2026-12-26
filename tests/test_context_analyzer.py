"""Unit tests for ContextAnalyzer using a mocked embedding model."""

from __future__ import annotations

from unittest.mock import MagicMock

import numpy as np

from context import ContextAnalyzer


def _make_mock_model(task_vec: list[float], pkg_vec: list[float]) -> MagicMock:
    """Create a mock SentenceTransformer returning deterministic embeddings."""
    model = MagicMock()
    model.encode.return_value = np.array([task_vec, pkg_vec], dtype=float)
    return model


def test_relevant_package_and_task() -> None:
    """Relevant task and package produce a high cosine similarity score."""
    mock_model = _make_mock_model([1.0, 0.2, 0.0], [0.98, 0.19, 0.0])
    analyzer = ContextAnalyzer(model=mock_model)

    metadata = {
        "package_name": "requests",
        "package_summary": "Python HTTP for Humans.",
        "package_description": "Send HTTP/1.1 requests and handle JSON responses.",
    }
    result = analyzer.analyze("Make HTTP GET requests to a REST API", metadata)

    assert result["error"] is None
    assert result["package_name"] == "requests"
    assert result["model_name"] == "all-MiniLM-L6-v2"
    assert "requests" in result["package_text"]
    assert "Python HTTP for Humans." in result["package_text"]
    assert result["similarity_score"] is not None
    assert result["similarity_score"] > 0.99


def test_irrelevant_package_and_task() -> None:
    """Unrelated task and package produce a low cosine similarity score."""
    mock_model = _make_mock_model([1.0, 0.0, 0.0], [0.0, 1.0, 0.0])
    analyzer = ContextAnalyzer(model=mock_model)

    metadata = {
        "package_name": "pygame",
        "package_summary": "Python Game Development",
        "package_description": "Library for writing 2D video games.",
    }
    result = analyzer.analyze("Parse SQL database migrations", metadata)

    assert result["error"] is None
    assert result["similarity_score"] is not None
    assert abs(result["similarity_score"]) < 1e-6


def test_missing_package_description() -> None:
    """Missing description/summary still analyzes safely using package name."""
    mock_model = _make_mock_model([0.8, 0.6], [0.7, 0.7])
    analyzer = ContextAnalyzer(model=mock_model)

    metadata = {
        "package_name": "httpx",
        "package_summary": None,
        "package_description": None,
    }
    result = analyzer.analyze("Send async HTTP requests", metadata)

    assert result["error"] is None
    assert result["package_name"] == "httpx"
    assert result["package_text"] == "httpx"
    assert result["similarity_score"] is not None


def test_empty_task_description() -> None:
    """Empty or whitespace-only task description returns a safe error."""
    mock_model = _make_mock_model([1.0, 0.0], [1.0, 0.0])
    analyzer = ContextAnalyzer(model=mock_model)

    result = analyzer.analyze("   ", {"package_name": "requests"})

    assert result["similarity_score"] is None
    assert result["error"] is not None
    mock_model.encode.assert_not_called()


def test_missing_package_name() -> None:
    """Missing package name returns a safe error without calling the model."""
    mock_model = _make_mock_model([1.0, 0.0], [1.0, 0.0])
    analyzer = ContextAnalyzer(model=mock_model)

    result = analyzer.analyze(
        "Send HTTP requests",
        {"package_summary": "HTTP client"},
    )

    assert result["package_name"] is None
    assert result["similarity_score"] is None
    assert result["error"] is not None
    mock_model.encode.assert_not_called()


def test_invalid_metadata() -> None:
    """Non-dict metadata is handled safely without raising exceptions."""
    mock_model = _make_mock_model([1.0, 0.0], [1.0, 0.0])
    analyzer = ContextAnalyzer(model=mock_model)

    result = analyzer.analyze("Send HTTP requests", None)

    assert result["package_name"] is None
    assert result["similarity_score"] is None
    assert result["error"] is not None
    mock_model.encode.assert_not_called()


def test_similarity_score_boundaries() -> None:
    """Similarity scores remain bounded within [-1.0, 1.0]."""
    # Identical vectors -> 1.0
    analyzer_same = ContextAnalyzer(model=_make_mock_model([1.0, 2.0], [1.0, 2.0]))
    res_same = analyzer_same.analyze("task", {"package_name": "pkg"})
    assert -1.0 <= res_same["similarity_score"] <= 1.0
    assert abs(res_same["similarity_score"] - 1.0) < 1e-6

    # Opposite vectors -> -1.0
    analyzer_opp = ContextAnalyzer(model=_make_mock_model([1.0, 0.0], [-1.0, 0.0]))
    res_opp = analyzer_opp.analyze("task", {"package_name": "pkg"})
    assert -1.0 <= res_opp["similarity_score"] <= 1.0
    assert abs(res_opp["similarity_score"] - (-1.0)) < 1e-6
