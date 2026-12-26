"""Controlled Installer package for PyCAPTA.

Provides ControlledInstaller for enforcing DecisionEngine policies before
running pip inside an isolated virtual environment.
"""

from installer.controlled_installer import ControlledInstaller

__all__ = ["ControlledInstaller"]
