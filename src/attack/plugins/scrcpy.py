"""`attack scrcpy`: launch scrcpy for a device. Never downloads binaries."""
from __future__ import annotations

import shutil
import subprocess
import sys

import typer

from attack.adb.client import AdbClient
from attack.adb.devices import pick_device
from attack.bootstrap import platform_tools as pt
from attack.core.safety import console

HOW = {"win32": "winget install Genymobile.scrcpy", "darwin": "brew install scrcpy",
       "linux": "sudo apt install scrcpy   (or your distro's package manager)"}


def find_scrcpy() -> str | None:
    return shutil.which("scrcpy")


def install_hint(platform: str = sys.platform) -> str:
    return HOW.get(platform, HOW["linux"])


def build_argv(exe: str, serial: str, extra: list[str]) -> list[str]:
    return [exe, "-s", serial, *extra]


def scrcpy(serial: str = typer.Option(None, "--serial", "-s"),
           args: list[str] = typer.Argument(None, help="Extra scrcpy flags")):
    """Mirror and control a device (add --no-control for view-only)."""
    exe = find_scrcpy()
    if not exe:
        console.print("[red]scrcpy not found.[/] Install it with your package manager:\n  "
                      + install_hint())
        raise typer.Exit(2)
    adb = AdbClient(adb_path=pt.find_adb() or "adb")
    try:
        dev = pick_device(adb, serial)
    except ValueError as e:
        console.print(f"[red]{e}[/]")
        raise typer.Exit(2)
    raise typer.Exit(subprocess.call(build_argv(exe, dev.serial, list(args or []))))
