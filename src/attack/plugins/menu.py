"""Interactive menu: `attack menu` (also opens when `attack` is run with no args in a terminal)."""
from __future__ import annotations

import shlex
from collections.abc import Callable

import typer

from attack.core.safety import console

app = typer.Typer(help="Interactive menu.")

# key -> (label, argv). Mutating actions show their own dry-run/confirm prompts.
ITEMS: dict[str, tuple[str, list[str]]] = {
    "1": ("Doctor: check adb, cable, drivers, device state", ["doctor"]),
    "2": ("Scan: fingerprint the device", ["scan"]),
    "3": ("Backup: APKs, settings, shared storage", ["backup"]),
    "4": ("Hunt: audit for adware/droppers", ["hunt", "audit"]),
    "5": ("Hunt: watch foreground app (wait for an ad)", ["hunt", "watch"]),
    "6": ("Debloat: list packages", ["debloat", "list"]),
    "7": ("Report: inventory", ["report", "inventory"]),
    "8": ("Mirror screen (scrcpy)", ["scrcpy"]),
}


def run_menu(invoke: Callable[[list[str]], None], ask: Callable[[str], str] = input) -> None:
    while True:
        console.print("\n[bold]A.T.T.A.C.K.[/] menu")
        for k, (label, _) in ITEMS.items():
            console.print(f"  {k}) {label}")
        console.print("  c) custom command   q) quit")
        try:
            choice = ask("> ").strip().lower()
        except EOFError:
            return
        if choice in ("q", "quit", "exit", ""):
            return
        if choice == "c":
            line = ask("attack ").strip()
            if line:
                invoke(shlex.split(line))
            continue
        if choice in ITEMS:
            invoke(ITEMS[choice][1])
        else:
            console.print("[yellow]Unknown choice.[/]")


def _invoke(argv: list[str]) -> None:
    from attack.cli import app as root
    try:
        root(argv, standalone_mode=False)
    except (SystemExit, typer.Exit):
        pass
    except Exception as e:  # keep the menu alive
        console.print(f"[red]{e}[/]")


@app.callback(invoke_without_command=True)
def menu():
    run_menu(_invoke)
