"""`attack scan`: fingerprint a device and save a JSON profile."""
from __future__ import annotations

import json
import re
from datetime import datetime
from pathlib import Path

import typer

from attack.adb.client import AdbClient
from attack.adb.devices import pick_device
from attack.bootstrap import platform_tools as pt
from attack.core.paths import safe_name, sub
from attack.core.safety import console

app = typer.Typer(help="Fingerprint a device and save a profile.")

PROPS = {
    "manufacturer": "ro.product.manufacturer",
    "brand": "ro.product.brand",
    "model": "ro.product.model",
    "device": "ro.product.device",
    "board": "ro.product.board",
    "soc_manufacturer": "ro.soc.manufacturer",
    "soc_model": "ro.soc.model",
    "hardware": "ro.hardware",
    "android_version": "ro.build.version.release",
    "sdk": "ro.build.version.sdk",
    "build_id": "ro.build.display.id",
    "fingerprint": "ro.build.fingerprint",
    "security_patch": "ro.build.version.security_patch",
    "build_type": "ro.build.type",
    "debuggable": "ro.debuggable",
    "verified_boot": "ro.boot.verifiedbootstate",
    "flash_locked": "ro.boot.flash.locked",
    "oem_unlock_supported": "ro.oem_unlock_supported",
    "abi": "ro.product.cpu.abi",
}


def _pkgs(out: str) -> list[str]:
    return sorted(line.split(":", 1)[1].strip() for line in out.splitlines() if ":" in line)


def fingerprint(adb: AdbClient) -> dict:
    props = {k: adb.getprop(v) for k, v in PROPS.items()}
    # bootloader state: best-effort from props; "unknown" is honest.
    locked = props.get("flash_locked")
    vb = props.get("verified_boot")
    bootloader = (
        "locked" if locked == "1" or vb == "green"
        else "unlocked" if locked == "0" or vb == "orange" else "unknown"
    )
    root = adb.shell("id").out
    is_root = "uid=0" in root
    su = adb.shell("which su").out.strip()
    storage = adb.shell("df -h /data /sdcard").out
    mem = re.search(r"MemTotal:\s+(\d+)", adb.shell("cat /proc/meminfo").out)
    sys_pk = _pkgs(adb.shell("pm list packages -s").out)
    usr_pk = _pkgs(adb.shell("pm list packages -3").out)
    dis_pk = _pkgs(adb.shell("pm list packages -d").out)
    return {
        "serial": adb.serial,
        "scanned_at": datetime.now().isoformat(timespec="seconds"),
        "props": props,
        "bootloader": bootloader,
        "root": {"adb_root": is_root, "su_binary": bool(su)},
        "ram_kb": int(mem.group(1)) if mem else None,
        "storage_df": storage,
        "packages": {"system": sys_pk, "user": usr_pk, "disabled": dis_pk},
    }


def save_profile(profile: dict) -> Path:
    serial = profile["serial"] or "unknown"
    p = sub("profiles") / f"{safe_name(serial)}.json"
    p.write_text(json.dumps(profile, indent=2), encoding="utf-8")
    return p


@app.callback(invoke_without_command=True)
def scan(serial: str = typer.Option(None, "--serial", "-s")):
    """Collect model, SoC, Android/build/patch, bootloader, root, storage and packages."""
    adb = AdbClient(adb_path=pt.find_adb() or "adb")
    try:
        d = pick_device(adb, serial)
    except ValueError as e:
        console.print(f"[red]{e}[/]")
        raise typer.Exit(1)
    prof = fingerprint(adb.for_serial(d.serial))
    path = save_profile(prof)
    p = prof["props"]
    console.print(
        f"[bold]{p['manufacturer']} {p['model']}[/] Android {p['android_version']} "
        f"(SDK {p['sdk']}) patch {p['security_patch']} build {p['build_id']}\n"
        f"bootloader: {prof['bootloader']}  root: {prof['root']}  "
        f"packages: {len(prof['packages']['system'])} system / {len(prof['packages']['user'])} user\n"
        f"profile saved: {path}")
