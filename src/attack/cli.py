"""attack: Android Total Toolkit - Audit, Clean, Kill/Keep."""
from __future__ import annotations

import sys

import typer

from attack import __version__
from attack.core import log as _log
from attack.plugins import (
    adbpass,
    backup,
    connect,
    debloat,
    deploy,
    doctor,
    gui,
    hunt,
    menu,
    report,
    scan,
    scrcpy,
)

app = typer.Typer(help="A.T.T.A.C.K. Android Total Toolkit: Audit, Clean, Kill/Keep.",
                  invoke_without_command=True)
app.add_typer(doctor.app, name="doctor")
app.add_typer(connect.app, name="wifi", help="Wireless adb: wifi connect / wifi pair")
app.add_typer(scan.app, name="scan")
app.add_typer(backup.app, name="backup")
app.add_typer(backup.restore_app, name="restore")
app.add_typer(debloat.app, name="debloat")
app.add_typer(hunt.app, name="hunt")
app.add_typer(deploy.app, name="deploy")
app.add_typer(report.app, name="report")
app.add_typer(menu.app, name="menu")
app.add_typer(gui.app, name="gui")
app.command("scrcpy", help="Mirror a device with scrcpy")(scrcpy.scrcpy)
app.command("adb", context_settings=adbpass.SETTINGS,
            help="Run the installed adb directly: attack adb shell ...")(adbpass.adb)


def _version(value: bool):
    if value:
        typer.echo(__version__)
        raise typer.Exit()


@app.callback()
def _root(ctx: typer.Context,
          version: bool = typer.Option(False, "--version", callback=_version, is_eager=True),
          verbose: bool = typer.Option(False, "--verbose", "-v")):
    _log.setup(verbose)
    if ctx.invoked_subcommand is None:
        if sys.stdin.isatty():
            menu.run_menu(menu._invoke)
        else:
            typer.echo(ctx.get_help())
        raise typer.Exit()
    if ctx.invoked_subcommand:
        typer.secho(f"A.T.T.A.C.K. {__version__} (ALPHA: read-only commands first, "
                    "back up before changing anything)", fg="yellow", err=True)


def main():
    app()
