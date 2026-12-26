"""Windows System-Wide Python Installation Protection for PyCAPTA."""

from system_protection.gateway import (
    ENFORCEMENT_MODES,
    SystemProtectionGateway,
)
from system_protection.windows_adapters import (
    generate_cmd_macros,
    generate_powershell_profile_block,
    install_powershell_profile,
    uninstall_powershell_profile,
)

__all__ = [
    "ENFORCEMENT_MODES",
    "SystemProtectionGateway",
    "generate_cmd_macros",
    "generate_powershell_profile_block",
    "install_powershell_profile",
    "uninstall_powershell_profile",
]
