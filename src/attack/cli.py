"""attack: Android Total Toolkit - Audit, Clean, Kill/Keep."""
from __future__ import annotations

import typer

from attack import __version__
from attack.core import log as _log
from attack.plugins import backup, debloat, doctor, hunt, scan

app = typer.Typer(help="A.T.T.A.C.K. Android Total Toolkit: Audit, Clean, Kill/Keep.",
                  no_args_is_help=True)
app.add_typer(doctor.app, name="doctor")
app.add_typer(scan.app, name="scan")
app.add_typer(backup.app, name="backup")
app.add_typer(backup.restore_app, name="restore")
app.add_typer(debloat.app, name="debloat")
app.add_typer(hunt.app, name="hunt")


@app.callback()
def _root(version: bool = typer.Option(False, "--version", is_eager=True),
          verbose: bool = typer.Option(False, "--verbose", "-v")):
    _log.setup(verbose)
    if version:
        typer.echo(__version__)
        raise typer.Exit()


def main():
    app()
