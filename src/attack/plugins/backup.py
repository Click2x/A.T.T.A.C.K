"""`attack backup` / `attack restore`: versioned, timestamped, honest about what was skipped."""
from __future__ import annotations

import json
import re
from datetime import datetime
from pathlib import Path

import typer

from attack.adb.client import AdbClient
from attack.adb.devices import pick_device
from attack.bootstrap import platform_tools as pt
from attack.core.log import log
from attack.core.paths import safe_name, sub
from attack.core.safety import Aborted, confirm, console

app = typer.Typer(help="Back up a device (APKs, package list, permissions, settings, media...).")
restore_app = typer.Typer(help="Restore from a backup made by `attack backup`.")

MEDIA_DIRS = ["DCIM", "Pictures", "Documents", "Download", "Movies", "Music"]
PROVIDERS = {
    "contacts": "content://com.android.contacts/data",
    "sms": "content://sms",
    "call_log": "content://call_log/calls",
}


def parse_pm_path(out: str) -> list[str]:
    return [line.split(":", 1)[1].strip() for line in out.splitlines() if line.startswith("package:")]


def parse_package_info(dump: str) -> dict:
    """Pull backup-relevant facts from `dumpsys package <pkg>`."""
    m = re.search(r"targetSdk=(\d+)", dump)
    flags = re.search(r"\bflags=\[([^\]]*)\]", dump)
    fl = flags.group(1) if flags else ""
    version = re.search(r"versionName=(\S+)", dump)
    code = re.search(r"versionCode=(\d+)", dump)
    granted = sorted(set(re.findall(r"^\s+([\w.]+): granted=true", dump, re.M)))
    return {
        "target_sdk": int(m.group(1)) if m else None,
        "debuggable": "DEBUGGABLE" in fl,
        "allow_backup": "ALLOW_BACKUP" in fl,
        "version_name": version.group(1) if version else None,
        "version_code": int(code.group(1)) if code else None,
        "granted_permissions": granted,
    }


def app_data_eligible(info: dict) -> tuple[bool, str]:
    """Can `adb backup` capture this app's data? Android 12+ rules (see docs)."""
    if not info.get("allow_backup"):
        return False, "app opts out (allowBackup=false)"
    if (info.get("target_sdk") or 0) >= 31 and not info.get("debuggable"):
        return False, "targetSdk>=31 and not debuggable: Android excludes app data from adb backup"
    return True, ""


def detect_root(adb: AdbClient) -> str | None:
    """'adb_root' if adbd already runs as root, 'su' if a working su exists, else None."""
    if "uid=0" in adb.shell("id").out:
        return "adb_root"
    if "uid=0" in adb.shell("su -c id", timeout=15).out:
        return "su"
    return None


def backup_app_data_tar(adb: AdbClient, pkg: str, dest: Path, method: str) -> tuple[bool, str]:
    """Stream an app's data dir as a tar. method: run-as (debuggable apps) | adb_root | su."""
    cmds = {"run-as": f"run-as {pkg} tar -cf - .",
            "adb_root": f"tar -cf - -C /data/data {pkg}",
            "su": f"su -c 'tar -cf - -C /data/data {pkg}'"}
    if method not in cmds:
        return False, f"unknown method {method}"
    dest.parent.mkdir(parents=True, exist_ok=True)
    r = adb.exec_out_to_file(cmds[method], str(dest))
    bad = any(x in r.err for x in ("run-as:", "Permission denied", "unknown package", "not debuggable"))
    size = dest.stat().st_size if dest.exists() else 0
    if bad or size < 512:
        dest.unlink(missing_ok=True)
        return False, (r.err.strip()[:160] or f"no data captured ({size} bytes)")
    return True, ""


def create_backup(adb: AdbClient, out_root: Path, *, include_system: bool = False,
                  media: bool = False, personal: bool = False, app_data: bool = False,
                  say=lambda s: None) -> Path:
    serial = adb.serial or "unknown"
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    root = out_root / safe_name(serial) / ts
    root.mkdir(parents=True, exist_ok=True)
    done: list[dict] = []
    skipped: list[dict] = []

    flag = "-s" if include_system else "-3"
    pk_out = adb.shell(f"pm list packages {flag}").out
    pkgs = sorted(line.split(":", 1)[1].strip() for line in pk_out.splitlines() if ":" in line)
    say(f"{len(pkgs)} packages")

    pkg_meta: dict[str, dict] = {}
    eligible: list[str] = []
    for pkg in pkgs:
        info = parse_package_info(adb.shell(f"dumpsys package {pkg}", timeout=30).out)
        paths = parse_pm_path(adb.shell(f"pm path {pkg}").out)
        info["apk_paths"] = paths
        pkg_meta[pkg] = info
        ok, why = app_data_eligible(info)
        if ok:
            eligible.append(pkg)
        elif app_data:
            skipped.append({"item": f"app_data:{pkg}", "reason": why})
        # APKs (base + splits). System APKs are listed but only pulled when requested.
        d = root / "apks" / pkg
        d.mkdir(parents=True, exist_ok=True)
        got = 0
        for rp in paths:
            r = adb.pull(rp, str(d / Path(rp).name))
            if r.ok:
                got += 1
            else:
                skipped.append({"item": f"apk:{rp}", "reason": r.err.strip() or "pull failed"})
        done.append({"item": f"apk:{pkg}", "files": got, "splits": max(0, len(paths) - 1)})
    (root / "packages.json").write_text(json.dumps(pkg_meta, indent=2), encoding="utf-8")
    done.append({"item": "packages.json", "note": "app list, versions, granted permissions"})

    for ns in ("system", "secure", "global"):
        r = adb.shell(f"settings list {ns}")
        if r.ok:
            (root / f"settings_{ns}.txt").write_text(r.out, encoding="utf-8")
            done.append({"item": f"settings:{ns}", "lines": len(r.out.splitlines())})
        else:
            skipped.append({"item": f"settings:{ns}", "reason": r.err.strip()})

    skipped.append({"item": "wifi", "reason": "Wi-Fi passwords need root (/data/misc/wifi); not captured"})

    if personal:
        for name, uri in PROVIDERS.items():
            r = adb.shell(f"content query --uri {uri}", timeout=180)
            bad = (not r.ok) or "Error while accessing provider" in r.out + r.err or "Permission" in r.err
            if bad or not r.out.strip():
                skipped.append({"item": name, "reason": (r.err or r.out).strip()[:200] or "empty"})
            else:
                (root / f"{name}.txt").write_text(r.out, encoding="utf-8")
                done.append({"item": name, "rows": r.out.count("Row:")})
    else:
        skipped.append({"item": "contacts/sms/call_log", "reason": "not requested (--personal)"})

    if media:
        for dname in MEDIA_DIRS:
            r = adb.pull(f"/sdcard/{dname}", str(root / "media"), timeout=3600)
            (done if r.ok else skipped).append(
                {"item": f"media:{dname}", **({} if r.ok else {"reason": r.err.strip()[:200]})})
    else:
        skipped.append({"item": "media", "reason": "not requested (--media)"})

    if app_data:
        if eligible:
            say(f"adb backup for {len(eligible)} eligible apps: CONFIRM ON THE DEVICE SCREEN")
            ab = root / "appdata.ab"
            r = adb.adb("backup", "-f", str(ab), "-noapk", *eligible, timeout=900)
            ok = r.ok and ab.exists() and ab.stat().st_size > 64
            (done if ok else skipped).append(
                {"item": "app_data", "apps": eligible} if ok else
                {"item": "app_data", "reason": "adb backup produced no data (denied or unsupported)"})
        else:
            skipped.append({"item": "app_data", "reason": "no app is eligible for adb backup"})
        rooted = detect_root(adb)
        targets = [(p, "run-as") for p in pkgs if pkg_meta[p].get("debuggable")]
        if rooted:
            targets += [(p, rooted) for p in pkgs if not pkg_meta[p].get("debuggable")]
        for p, meth in targets:
            ok, why = backup_app_data_tar(adb, p, root / "appdata" / f"{p}.tar", meth)
            if ok:
                done.append({"item": f"app_data:{p}", "method": meth})
            else:
                skipped.append({"item": f"app_data:{p}", "reason": f"{meth}: {why}"})
        if not rooted:
            skipped.append({"item": "app_data:root", "reason": "device is not rooted"})
    else:
        skipped.append({"item": "app_data", "reason": "not requested (--app-data)"})

    manifest = {
        "attack_version": "0.1.0a9", "serial": serial, "created": ts,
        "options": {"system": include_system, "media": media, "personal": personal,
                    "app_data": app_data},
        "done": done, "skipped": skipped,
    }
    (root / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    log.info("backup %s: %d done, %d skipped", root, len(done), len(skipped))
    return root


def latest_backup(serial: str) -> Path | None:
    d = sub("backups") / safe_name(serial)
    runs = sorted(p for p in d.glob("*") if (p / "manifest.json").exists()) if d.exists() else []
    return runs[-1] if runs else None


@app.callback(invoke_without_command=True)
def backup(serial: str = typer.Option(None, "--serial", "-s"),
           system: bool = typer.Option(False, help="Also pull system APKs (large)"),
           media: bool = typer.Option(False, help="Pull DCIM/Pictures/Documents/Download/..."),
           personal: bool = typer.Option(False, help="Contacts/SMS/call log (sensitive data)"),
           app_data: bool = typer.Option(False, "--app-data", help="Try adb backup for eligible apps"),
           dry_run: bool = typer.Option(False, "--dry-run"),
           yes: bool = typer.Option(False, "--yes", "-y")):
    """Create a versioned backup under <data>/backups/<serial>/<timestamp>/."""
    adb = AdbClient(adb_path=pt.find_adb() or "adb")
    try:
        d = pick_device(adb, serial)
    except ValueError as e:
        console.print(f"[red]{e}[/]")
        raise typer.Exit(1)
    opts = dict(system=system, media=media, personal=personal, app_data=app_data)
    console.print(f"Backup of {d.serial}: {opts}")
    if personal:
        console.print("[yellow]Personal data will be stored UNENCRYPTED on this computer.[/]")
    if dry_run:
        console.print("[dim]dry-run: nothing written[/]")
        return
    try:
        confirm("Proceed?", yes=yes)
    except Aborted:
        raise typer.Exit(1)
    root = create_backup(adb.for_serial(d.serial), sub("backups"), include_system=system,
                         media=media, personal=personal, app_data=app_data,
                         say=lambda s: console.print(s))
    m = json.loads((root / "manifest.json").read_text())
    console.print(f"[green]Done[/] {root}\n{len(m['done'])} items saved, {len(m['skipped'])} skipped "
                  f"(see manifest.json)")


def _installed_now(adb: AdbClient) -> set[str]:
    return {line.split(":", 1)[1].strip() for line in adb.shell("pm list packages").out.splitlines()
            if ":" in line}


@restore_app.callback(invoke_without_command=True)
def restore(path: Path = typer.Argument(None, help="Backup dir (default: latest for the device)"),
            serial: str = typer.Option(None, "--serial", "-s"),
            dry_run: bool = typer.Option(False, "--dry-run"),
            yes: bool = typer.Option(False, "--yes", "-y")):
    """Reinstall missing apps (incl. split APKs) and restore app data if present.

    Settings, Wi-Fi and personal data are NOT auto-restored (too risky); files are kept for manual use.
    """
    adb = AdbClient(adb_path=pt.find_adb() or "adb")
    try:
        d = pick_device(adb, serial)
    except ValueError as e:
        console.print(f"[red]{e}[/]")
        raise typer.Exit(1)
    adb = adb.for_serial(d.serial)
    src = path or latest_backup(d.serial)
    if not src or not (Path(src) / "manifest.json").exists():
        console.print("[red]No backup found.[/]")
        raise typer.Exit(1)
    src = Path(src)
    installed = {line.split(":", 1)[1].strip() for line in
                 adb.shell("pm list packages").out.splitlines() if ":" in line}
    todo = [p for p in sorted((src / "apks").glob("*")) if p.name not in installed
            and list(p.glob("*.apk"))]
    console.print(f"{len(todo)} apps to reinstall from {src}")
    for p in todo:
        console.print(f"  {p.name} ({len(list(p.glob('*.apk')))} apk)")
    ab = src / "appdata.ab"
    if ab.exists():
        console.print("app data: appdata.ab will be restored (confirm on device)")
    if dry_run:
        console.print("[dim]dry-run: nothing installed[/]")
        return
    try:
        confirm(f"Install {len(todo)} apps on {d.serial}?", yes=yes)
    except Aborted:
        raise typer.Exit(1)
    for p in todo:
        apks = [str(a) for a in sorted(p.glob("*.apk"))]
        cmd = ["install-multiple", "-r", *apks] if len(apks) > 1 else ["install", "-r", *apks]
        r = adb.adb(*cmd, timeout=300)
        console.print(f"{'[green]ok[/]' if r.ok and 'Success' in r.out else '[red]fail[/]'} {p.name}"
                      + ("" if r.ok else f" {r.err.strip() or r.out.strip()}"))
    if ab.exists():
        adb.adb("restore", str(ab), timeout=900)
    mf = json.loads((src / "manifest.json").read_text())
    for item in mf.get("done", []):
        if item.get("method") == "run-as":
            pkg = item["item"].split(":", 1)[1]
            tar = src / "appdata" / f"{pkg}.tar"
            if tar.exists() and pkg in _installed_now(adb):
                adb.shell(f"am force-stop {pkg}")
                r = adb.shell_stdin_file(f"run-as {pkg} tar -xf -", str(tar))
                console.print(f"{'[green]ok[/]' if r.ok else '[red]fail[/]'} app data {pkg} (run-as)"
                              + ("" if r.ok else f" {r.err.strip()[:100]}"))
    if any(i.get("method") in ("adb_root", "su") for i in mf.get("done", [])):
        console.print("[yellow]Root-method app data tars are kept in appdata/ but NOT auto-restored "
                      "(file ownership/SELinux need care). Restore them manually.[/]")
