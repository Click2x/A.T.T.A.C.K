"""`attack adb ...`: run the adb ATTACK installed, passing arguments straight through."""
from __future__ import annotations

import subprocess

import typer

from attack.bootstrap import platform_tools as pt
from attack.core.safety import console

app = typer.Typer(help="Run adb directly: attack adb shell pm list packages -d")


@app.callback(invoke_without_command=True,
              context_settings={"allow_extra_args": True, "ignore_unknown_options": True,
                                "help_option_names": []})
def adb(ctx: typer.Context):
    path = pt.find_adb()
    if not path:
        console.print("[red]adb not installed.[/] Run `attack doctor` and accept the download.")
        raise typer.Exit(1)
    raise typer.Exit(subprocess.call([path, *ctx.args]))
