"""`attack adb ...`: run the adb ATTACK installed, passing arguments straight through."""
from __future__ import annotations

import subprocess

import typer

from attack.bootstrap import platform_tools as pt
from attack.core.safety import console

SETTINGS = {"allow_extra_args": True, "ignore_unknown_options": True, "help_option_names": []}


def adb(ctx: typer.Context):
    """Run adb directly: attack adb shell pm list packages -d"""
    path = pt.find_adb()
    if not path:
        console.print("[red]adb not installed.[/] Run `attack doctor` and accept the download.")
        raise typer.Exit(1)
    raise typer.Exit(subprocess.call([path, *ctx.args]))
