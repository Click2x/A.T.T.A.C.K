"""Dry-run / confirm helpers shared by every mutating command."""
from __future__ import annotations

import typer
from rich.console import Console

from attack.core.log import log

console = Console()


class Aborted(Exception):
    pass


def confirm(message: str, *, yes: bool = False, typed: str | None = None) -> None:
    """Ask before a change. `typed` requires the user to type that exact word (for risky tiers)."""
    if yes and typed is None:
        return
    if typed:
        ans = typer.prompt(f"{message}\nType '{typed}' to continue")
        if ans.strip() != typed:
            log.info("aborted by user: %s", message)
            raise Aborted(message)
        return
    if not typer.confirm(message, default=False):
        log.info("aborted by user: %s", message)
        raise Aborted(message)
