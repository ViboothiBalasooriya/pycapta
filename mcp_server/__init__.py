"""MCP Server package for PyCAPTA.

Exposes PyCAPTA assessment and controlled installation tools through FastMCP.
"""

from mcp_server.server import (
    analyze_package,
    check_package_context,
    check_package_provenance,
    controlled_install_package,
    mcp,
)

__all__ = [
    "analyze_package",
    "check_package_context",
    "check_package_provenance",
    "controlled_install_package",
    "mcp",
]
