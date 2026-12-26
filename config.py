"""Central configuration for PyCAPTA (PyPI Context-Aware Provenance Trust Assessment)."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path

BASE_DIR: Path = Path(__file__).resolve().parent
LOGS_DIR: Path = BASE_DIR / "logs"


@dataclass(frozen=True)
class Settings:
    """Application settings and placeholder policy parameters for PyCAPTA."""

    app_name: str = "PyCAPTA"
    version: str = "0.1.0"
    pypi_api_base_url: str = "https://pypi.org/pypi"
    request_timeout_seconds: int = 10
    embedding_model_name: str = "all-MiniLM-L6-v2"
    provenance_weight: float = 0.6
    context_weight: float = 0.4
    allow_threshold: float = 0.30
    block_threshold: float = 0.70
    # P1 Decision Fusion defaults (conservative; not tuned on synthetic data)
    high_provenance_risk_floor: float = 70.0
    established_package_min_age_days: int = 365
    established_package_min_releases: int = 5
    established_package_context_discount: float = 0.0
    established_package_max_provenance_risk: float = 20.0
    stale_release_days: int = 730
    log_level: str = "INFO"


settings = Settings()


def configure_logging(level: str = settings.log_level) -> logging.Logger:
    """Configure application logging to console and the logs directory."""
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    log_file = LOGS_DIR / "pycapta.log"

    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
        handlers=[
            logging.StreamHandler(),
            logging.FileHandler(log_file, encoding="utf-8"),
        ],
    )
    return logging.getLogger("pycapta")
