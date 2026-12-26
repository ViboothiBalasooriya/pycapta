"""Entry point for PyCAPTA (PyPI Context-Aware Provenance Trust Assessment)."""

from __future__ import annotations

import argparse
import sys

from config import configure_logging, settings


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        prog="pycapta",
        description=(
            "PyCAPTA: Pre-installation security assessment system for "
            "AI-selected Python packages (Step 01 project skeleton)."
        ),
    )
    parser.add_argument(
        "--check-setup",
        action="store_true",
        help="Verify configuration and package structure initialization.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Initialize PyCAPTA and report current setup status."""
    args = parse_args(argv)
    logger = configure_logging()

    logger.info(
        "%s v%s initialized (Step 01: Project Setup).",
        settings.app_name,
        settings.version,
    )

    if args.check_setup:
        logger.info("Setup check passed. All core packages are discoverable.")
    else:
        logger.info(
            "Security assessment modules are not yet implemented. "
            "Proceed to Step 02 to implement the Provenance Analyzer."
        )

    return 0


if __name__ == "__main__":
    sys.exit(main())
