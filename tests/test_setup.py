"""Smoke tests verifying Step 01 project setup."""

from __future__ import annotations

import importlib

import config
import main


def test_config_settings_loaded() -> None:
    """Verify core configuration defaults are defined."""
    assert config.settings.app_name == "PyCAPTA"
    assert config.BASE_DIR.exists()


def test_packages_importable() -> None:
    """Verify all scaffolded PyCAPTA packages can be imported."""
    packages = [
        "provenance",
        "context",
        "decision",
        "mcp_server",
        "installer",
        "benchmark",
    ]
    for package_name in packages:
        module = importlib.import_module(package_name)
        assert module is not None


def test_main_runs_cleanly() -> None:
    """Verify the CLI entry point exits with code 0."""
    assert main.main(["--check-setup"]) == 0
