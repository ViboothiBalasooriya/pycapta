"""Reversible Windows PowerShell and CMD adapters for PyCAPTA."""

from __future__ import annotations

from pathlib import Path

_START_MARKER = "# >>> PyCAPTA Protection >>>"
_END_MARKER = "# <<< PyCAPTA Protection <<<"


def generate_powershell_profile_block(
    python_exe: str | Path,
    repo_root: str | Path,
    mode: str = "protected",
) -> str:
    """Generate a reversible PowerShell function block for pip/pip3/uv."""
    py = str(python_exe)
    root = str(repo_root)
    return "\n".join(
        [
            _START_MARKER,
            f"$env:PYCAPTA_PROTECTION_MODE = '{mode}'",
            "function Invoke-PycaptaGateway {",
            "    param([string[]]$OriginalArgs)",
            f"    & '{py}' -m system_protection.gateway intercept --mode $env:PYCAPTA_PROTECTION_MODE -- @OriginalArgs",
            "    return $LASTEXITCODE",
            "}",
            "function pip { Invoke-PycaptaGateway (@('pip') + $args) }",
            "function pip3 { Invoke-PycaptaGateway (@('pip3') + $args) }",
            _END_MARKER,
        ]
    )


def install_powershell_profile(
    profile_path: str | Path,
    python_exe: str | Path,
    repo_root: str | Path,
    mode: str = "protected",
) -> None:
    """Safely append or update the PyCAPTA block in a PowerShell profile."""
    target = Path(profile_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    block = generate_powershell_profile_block(python_exe, repo_root, mode=mode)

    if not target.exists():
        target.write_text(block + "\n", encoding="utf-8")
        return

    existing = target.read_text(encoding="utf-8")
    if _START_MARKER in existing and _END_MARKER in existing:
        before = existing.split(_START_MARKER, 1)[0].rstrip()
        after = existing.split(_END_MARKER, 1)[1].lstrip()
        parts = [p for p in (before, block, after) if p]
        target.write_text("\n\n".join(parts) + "\n", encoding="utf-8")
    else:
        sep = "\n\n" if existing.strip() else ""
        target.write_text(existing.rstrip() + sep + block + "\n", encoding="utf-8")


def uninstall_powershell_profile(profile_path: str | Path) -> bool:
    """Remove the PyCAPTA block from a PowerShell profile cleanly."""
    target = Path(profile_path)
    if not target.exists():
        return False
    existing = target.read_text(encoding="utf-8")
    if _START_MARKER not in existing or _END_MARKER not in existing:
        return False
    before = existing.split(_START_MARKER, 1)[0].rstrip()
    after = existing.split(_END_MARKER, 1)[1].lstrip()
    cleaned = "\n\n".join(p for p in (before, after) if p)
    target.write_text((cleaned + "\n") if cleaned else "", encoding="utf-8")
    return True


def generate_cmd_macros(
    python_exe: str | Path,
    mode: str = "protected",
) -> str:
    """Generate reversible CMD doskey macros for interactive cmd.exe sessions."""
    py = str(python_exe)
    return "\n".join(
        [
            "@echo off",
            "REM PyCAPTA CMD Doskey Macros (interactive cmd.exe only)",
            f'doskey pip="{py}" -m system_protection.gateway intercept --mode {mode} -- pip $*',
            f'doskey pip3="{py}" -m system_protection.gateway intercept --mode {mode} -- pip3 $*',
        ]
    )
