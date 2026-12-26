"""Semantic context analyzer for PyCAPTA.

Evaluates whether a candidate PyPI package is semantically relevant to a
developer's task description using Sentence Transformers and cosine similarity.
"""

from __future__ import annotations

import logging
from typing import Any

from sklearn.metrics.pairwise import cosine_similarity

from config import settings

logger = logging.getLogger("pycapta.context")


class ContextAnalyzer:
    """Computes semantic similarity between a developer task and package metadata."""

    def __init__(
        self,
        model_name: str = settings.embedding_model_name,
        model: Any | None = None,
    ) -> None:
        """Initialize the ContextAnalyzer with lazy model loading.

        Args:
            model_name: Name or path of the Sentence Transformer model.
            model: Optional pre-loaded embedding model (useful for testing).
        """
        self.model_name = model_name
        self._model = model

    def _get_model(self) -> Any:
        """Lazily load and cache the Sentence Transformer model."""
        if self._model is None:
            from sentence_transformers import SentenceTransformer

            logger.info("Loading SentenceTransformer model '%s'.", self.model_name)
            self._model = SentenceTransformer(self.model_name)
        return self._model

    @staticmethod
    def build_package_text(
        package_metadata: Any,
    ) -> tuple[str | None, str, str | None]:
        """Extract package name, summary, and description into a combined text.

        Args:
            package_metadata: Dictionary produced by the Provenance Analyzer.

        Returns:
            Tuple of (package_name, combined_package_text, error_message).
        """
        if not isinstance(package_metadata, dict):
            return None, "", "Package metadata must be a dictionary."

        raw_name = package_metadata.get("package_name") or package_metadata.get("name")
        package_name = (
            raw_name.strip()
            if isinstance(raw_name, str) and raw_name.strip()
            else None
        )
        if package_name is None:
            return None, "", "Package name is missing or empty."

        raw_summary = (
            package_metadata.get("package_summary")
            or package_metadata.get("summary")
        )
        raw_description = (
            package_metadata.get("package_description")
            or package_metadata.get("description")
        )

        parts = [package_name]
        for field in (raw_summary, raw_description):
            if isinstance(field, str) and field.strip():
                parts.append(field.strip())

        return package_name, "\n".join(parts), None

    def compute_similarity(self, task_text: str, package_text: str) -> float:
        """Generate embeddings and compute cosine similarity using scikit-learn.

        Args:
            task_text: Normalized developer task description.
            package_text: Combined package text representation.

        Returns:
            Cosine similarity score clamped to [-1.0, 1.0].
        """
        model = self._get_model()
        embeddings = model.encode([task_text, package_text])

        task_vec = [embeddings[0]]
        pkg_vec = [embeddings[1]]
        raw_score = float(cosine_similarity(task_vec, pkg_vec)[0][0])

        # Clamp floating-point precision drift to valid cosine bounds [-1.0, 1.0].
        return max(-1.0, min(1.0, raw_score))

    def analyze(
        self,
        task_description: Any,
        package_metadata: Any,
    ) -> dict[str, Any]:
        """Evaluate semantic relevance between a task and a PyPI package.

        Args:
            task_description: Natural-language description of the developer's task.
            package_metadata: Dictionary of package metadata from Provenance Analyzer.

        Returns:
            Structured dictionary containing task_description, package_name,
            package_text, similarity_score, model_name, and error.
        """
        cleaned_task = (
            task_description.strip()
            if isinstance(task_description, str)
            else ""
        )

        package_name, package_text, meta_error = self.build_package_text(
            package_metadata
        )

        if not cleaned_task:
            return {
                "task_description": cleaned_task,
                "package_name": package_name,
                "package_text": package_text,
                "similarity_score": None,
                "model_name": self.model_name,
                "error": "Task description must be a non-empty string.",
            }

        if meta_error is not None:
            return {
                "task_description": cleaned_task,
                "package_name": package_name,
                "package_text": package_text,
                "similarity_score": None,
                "model_name": self.model_name,
                "error": meta_error,
            }

        try:
            score = self.compute_similarity(cleaned_task, package_text)
        except Exception as exc:
            logger.warning(
                "Context similarity calculation failed for '%s': %s",
                package_name,
                exc,
            )
            return {
                "task_description": cleaned_task,
                "package_name": package_name,
                "package_text": package_text,
                "similarity_score": None,
                "model_name": self.model_name,
                "error": f"Similarity computation failed: {exc}",
            }

        return {
            "task_description": cleaned_task,
            "package_name": package_name,
            "package_text": package_text,
            "similarity_score": score,
            "model_name": self.model_name,
            "error": None,
        }
