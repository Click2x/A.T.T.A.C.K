"""`attack doctor`: find out why a device is not working, in plain language."""
from __future__ import annotations

import sys
from dataclasses import dataclass

import typer
from rich.table import Table

from attack.adb.client import AdbClient
from attack.adb.devices import EXPLAIN, list_devices
from attack.bootstrap import platform_tools as pt
from attack.bootstrap import usbscan
from attack.core.safety import console

app = typer.Typer(help="Diagnose adb, drivers, cables and device authorisation.")


@dataclass
class Finding:
    level: str  # ok | warn | fail
    title: str
    fix: str = ""


def diagnose(adb: AdbClient, usb: list | None = None) -> list[Finding]:
    out: list[Finding] = []
    ver = adb.version()
    if not ver:
        out.append(Finding(
            "fail", "adb not found",
            "Run `attack doctor --install` to download Google platform-tools (checksum verified)."))
        return out
    out.append(Finding("ok", f"adb found: {ver}"))

    devs = list_devices(adb)
    if not devs:
        if usb is None:
            usb = usbscan.scan(adb.runner)
        if usb is not None:
            for lvl, title, fix in usbscan.analyze(usb):
                out.append(Finding(lvl, title, fix))
        else:
            out.append(Finding(
                "fail", "No devices detected",
                "1) Use a data cable (many are charge-only: if the device does not show a USB "
                "'File transfer' prompt, swap the cable). 2) Enable Developer options (tap Build "
                "number 7x) then USB debugging. 3) Set USB mode to File transfer. 4) Try another "
                "port, avoid hubs. " + pt.windows_driver_hint()))
        return out

    usable = [d for d in devs if d.usable]
    for d in devs:
        if d.usable:
            kind = "wireless" if d.wireless else "USB"
            out.append(Finding("ok", f"{d.serial} ready ({kind}) {d.info.get('model', '')}".strip()))
        else:
            what, fix = EXPLAIN.get(d.state, (f"State '{d.state}'.", "Replug the device."))
            out.append(Finding("fail", f"{d.serial}: {d.state} - {what}", fix))
    if len(usable) > 1:
        out.append(Finding(
            "warn", f"{len(usable)} devices connected",
            "Commands that change things need --serial <id> so the wrong device is never touched."))
    return out


def render(findings: list[Finding]) -> None:
    t = Table(show_header=False, box=None)
    icon = {"ok": "[green]OK[/]", "warn": "[yellow]!![/]", "fail": "[red]XX[/]"}
    for f in findings:
        t.add_row(icon[f.level], f.title)
        if f.fix:
            t.add_row("", f"[dim]fix: {f.fix}[/]")
    console.print(t)


@app.callback(invoke_without_command=True)
def doctor(ctx: typer.Context,
           install: bool = typer.Option(False, "--install", help="Download platform-tools"),
           install_from: str = typer.Option(None, "--install-from",
                                            help="Install platform-tools from a zip you downloaded")):
    """Check adb, cable, drivers, authorisation, multi-device and wireless state."""
    if install_from:
        from pathlib import Path
        path, sha = pt.install_from_zip(Path(install_from))
        console.print(f"Installed: {path}\nzip sha256: {sha}\nCompare it with the checksum on "
                      "Google's platform-tools download page.")
    elif install:
        _download_adb()
    adb = AdbClient(adb_path=pt.find_adb() or "adb")
    findings = diagnose(adb)
    if findings and findings[0].title == "adb not found" and sys.stdin.isatty() and not install_from:
        console.print("[yellow]adb (Android Debug Bridge) is not installed.[/]")
        if typer.confirm("Download Google platform-tools now (checksum verified)?", default=True):
            _download_adb()
            adb = AdbClient(adb_path=pt.find_adb() or "adb")
            findings = diagnose(adb)
    render(findings)
    if any(f.level == "fail" for f in findings):
        raise typer.Exit(1)


def _download_adb() -> None:
    from attack.core.net import NetError
    console.print("Downloading Google platform-tools and verifying checksum...")
    try:
        path = pt.install()
    except (NetError, pt.ChecksumError, RuntimeError) as e:
        console.print(f"[red]Install failed:[/] {e}")
        raise typer.Exit(1)
    console.print(f"Installed: {path}")
