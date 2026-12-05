"""`attack gui`: the same toolkit in a browser window (local only)."""
from __future__ import annotations

import typer

app = typer.Typer(help="Open the graphical front end in your browser.")


@app.callback(invoke_without_command=True)
def gui(port: int = typer.Option(8765, help="Preferred port (next free one is used)"),
        no_browser: bool = typer.Option(False, "--no-browser")):
    """Start the local GUI (127.0.0.1 only)."""
    from attack.gui.server import serve
    serve(port, open_browser=not no_browser)
