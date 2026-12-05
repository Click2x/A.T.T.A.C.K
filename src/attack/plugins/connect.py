"""`attack connect` / `attack pair`: wireless adb for devices on your network."""
from __future__ import annotations

import typer

from attack.adb.client import AdbClient
from attack.adb.devices import list_devices
from attack.bootstrap import platform_tools as pt
from attack.core.safety import console

app = typer.Typer(help="Connect to a device over Wi-Fi (wireless adb).")


def _adb() -> AdbClient:
    return AdbClient(adb_path=pt.find_adb() or "adb")


def normalise(host: str) -> str:
    return host if ":" in host else f"{host}:5555"


@app.command("connect")
def connect(host: str = typer.Argument(..., help="IP or IP:port of a device you administer")):
    """adb connect HOST[:5555]. The device must already have network debugging enabled."""
    adb = _adb()
    target = normalise(host)
    r = adb.adb("connect", target, timeout=20)
    text = (r.out + r.err).strip()
    console.print(text)
    ok = "connected to" in text and "cannot" not in text and "failed" not in text
    if not ok:
        console.print(
            "[yellow]Could not connect.[/] The device must have adb over network enabled "
            "(Android 11+: Developer options > Wireless debugging > pair first with `attack pair`). "
            "Many appliances (thermostats, TVs, kiosks) do not expose adb at all; that is normal.")
        raise typer.Exit(1)
    for d in list_devices(adb):
        if d.serial == target:
            console.print(f"state: {d.state}")


@app.command("pair")
def pair(host_port: str = typer.Argument(..., help="IP:PORT shown on the pairing screen"),
         code: str = typer.Argument(..., help="6-digit pairing code")):
    """Android 11+ Wireless debugging pairing."""
    r = _adb().adb("pair", host_port, code, timeout=30)
    console.print((r.out + r.err).strip())
    if not r.ok or "Successfully" not in r.out:
        raise typer.Exit(1)
