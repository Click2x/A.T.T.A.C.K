"""`attack debloat`: reversible per-user removal/disable with undo journal and tiered lists."""
from __future__ import annotations

import fnmatch
import json
import urllib.request
from pathlib import Path

import typer
import yaml
from rich.table import Table

from attack.adb.client import AdbClient
from attack.adb.devices import pick_device
from attack.bootstrap import platform_tools as pt
from attack.core import journal
from attack.core.log import log
from attack.core.paths import sub
from attack.core.safety import Aborted, confirm, console

app = typer.Typer(help="Reversible debloat: uninstall for user 0 or disable, with undo.")

# Believed location of the UAD-ng list; unverified from this sandbox (network blocked).
UAD_URL = ("https://raw.githubusercontent.com/Universal-Debloater-Alliance/"
           "universal-android-debloater-next-generation/main/resources/assets/uad_lists.json")

TIER_MAP = {"recommended": "safe", "advanced": "caution", "expert": "caution",
            "unsafe": "unsafe", "safe": "safe", "caution": "caution"}
TIER_ORDER = {"safe": 0, "caution": 1, "unsafe": 2, "unlisted": 3}

# Never touched, regardless of lists or flags.
NEVER = ["android", "com.android.systemui", "com.android.settings", "com.android.phone",
         "com.android.providers.*", "com.android.shell", "com.android.packageinstaller",
         "com.google.android.packageinstaller", "com.android.server.telecom",
         "com.android.bluetooth", "com.android.nfc", "com.android.permissioncontroller",
         "com.google.android.permissioncontroller", "com.android.inputmethod.latin"]


def lists_path() -> Path:
    return sub("lists") / "debloat-lists.json"


def normalise_uad(raw: dict) -> dict[str, dict]:
    """Accept UAD-ng style {pkg: {removal, description, list, ...}} and map to our tiers."""
    out: dict[str, dict] = {}
    for pkg, v in raw.items():
        if not isinstance(v, dict):
            continue
        tier = TIER_MAP.get(str(v.get("removal", "")).lower(), "unlisted")
        out[pkg] = {"tier": tier, "description": v.get("description", ""), "list": v.get("list", "")}
    return out


def load_lists() -> dict[str, dict]:
    p = lists_path()
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}


def never_touch(pkg: str) -> bool:
    return any(fnmatch.fnmatchcase(pkg, pat) for pat in NEVER)


def select_packages(installed: set[str], packages=(), patterns=(), profile: dict | None = None,
                    tier: str | None = None, lists: dict | None = None) -> list[str]:
    lists = lists or {}
    chosen: set[str] = set()
    pk = list(packages) + list((profile or {}).get("packages", []))
    pt_ = list(patterns) + list((profile or {}).get("patterns", []))
    chosen |= {p for p in pk if p in installed}
    for pat in pt_:
        chosen |= {p for p in installed if fnmatch.fnmatchcase(p, pat)}
    if tier:
        limit = TIER_ORDER[tier]
        chosen |= {p for p in installed
                   if p in lists and TIER_ORDER.get(lists[p]["tier"], 9) <= limit
                   and lists[p]["tier"] != "unlisted"}
    return sorted(chosen)


def remove(adb: AdbClient, pkg: str, mode: str) -> tuple[bool, str]:
    if mode == "disable":
        r = adb.shell(f"pm disable-user --user 0 {pkg}")
        return ("disabled" in r.out.lower() or "new state" in r.out.lower()) and r.ok, r.out + r.err
    r = adb.shell(f"pm uninstall -k --user 0 {pkg}")
    return "Success" in r.out, r.out + r.err


def restore_pkg(adb: AdbClient, pkg: str, action: str) -> tuple[bool, str]:
    if action == "disable_user":
        r = adb.shell(f"pm enable {pkg}")
        return r.ok and "enabled" in r.out.lower(), r.out + r.err
    r = adb.shell(f"cmd package install-existing --user 0 {pkg}")
    if "unknown command" in (r.out + r.err).lower():
        r = adb.shell(f"pm install-existing --user 0 {pkg}")
    return "installed for user" in r.out.lower(), r.out + r.err


def _dev(serial):
    adb = AdbClient(adb_path=pt.find_adb() or "adb")
    try:
        d = pick_device(adb, serial)
    except ValueError as e:
        console.print(f"[red]{e}[/]")
        raise typer.Exit(1)
    return adb.for_serial(d.serial)


def _installed(adb: AdbClient) -> set[str]:
    return {line.split(":", 1)[1].strip() for line in adb.shell("pm list packages").out.splitlines()
            if ":" in line}


@app.command("import")
def import_list(src: str = typer.Argument(UAD_URL, help="URL or file of a UAD-ng style list")):
    """Import a community list (UAD-ng JSON). Maps Recommended/Advanced/Expert/Unsafe to tiers."""
    raw = (urllib.request.urlopen(src, timeout=60).read().decode("utf-8")  # noqa: S310
           if src.startswith("https://") else Path(src).read_text(encoding="utf-8"))
    lst = normalise_uad(json.loads(raw))
    lists_path().write_text(json.dumps(lst), encoding="utf-8")
    from collections import Counter
    console.print(f"Imported {len(lst)} entries: {dict(Counter(v['tier'] for v in lst.values()))}")
    console.print("[dim]Check the list's licence before redistributing it.[/]")


@app.command("list")
def list_cmd(serial: str = typer.Option(None, "--serial", "-s"),
             tier: str = typer.Option(None, help="safe|caution|unsafe|unlisted")):
    """Show installed packages with their tier (unlisted = not in the imported list)."""
    adb = _dev(serial)
    lists = load_lists()
    rows = []
    for p in sorted(_installed(adb)):
        t = lists.get(p, {}).get("tier", "unlisted")
        if tier and t != tier:
            continue
        rows.append((p, t, lists.get(p, {}).get("description", "")[:70]))
    tb = Table("package", "tier", "description")
    for r in rows:
        tb.add_row(*r)
    console.print(tb)


@app.command("apply")
def apply(serial: str = typer.Option(None, "--serial", "-s"),
          package: list[str] = typer.Option([], "--package", "-p"),
          pattern: list[str] = typer.Option([], "--pattern", help="glob, e.g. 'com.facebook.*'"),
          profile: Path = typer.Option(None, help="YAML with packages:/patterns:"),
          tier: str = typer.Option(None, help="include listed packages up to this tier"),
          mode: str = typer.Option("uninstall", help="uninstall (pm uninstall -k --user 0) | disable"),
          dry_run: bool = typer.Option(False, "--dry-run"),
          yes: bool = typer.Option(False, "--yes", "-y")):
    """Remove/disable packages for user 0. Always journaled; undo with `debloat undo`."""
    if mode not in ("uninstall", "disable"):
        raise typer.BadParameter("mode must be uninstall or disable")
    if tier and tier not in TIER_ORDER:
        raise typer.BadParameter("tier must be safe|caution|unsafe")
    adb = _dev(serial)
    prof = yaml.safe_load(profile.read_text(encoding="utf-8")) if profile else None
    lists = load_lists()
    sel = select_packages(_installed(adb), package, pattern, prof, tier, lists)
    blocked = [p for p in sel if never_touch(p)]
    sel = [p for p in sel if not never_touch(p)]
    for p in blocked:
        console.print(f"[red]refusing[/] {p} (protected core package)")
    if not sel:
        console.print("Nothing selected.")
        return
    tb = Table("package", "tier", "action")
    for p in sel:
        tb.add_row(p, lists.get(p, {}).get("tier", "unlisted"), mode)
    console.print(tb)
    if dry_run:
        console.print("[dim]dry-run: no changes made[/]")
        return
    risky = [p for p in sel if lists.get(p, {}).get("tier") == "unsafe"]
    try:
        if risky:
            console.print(f"[red]UNSAFE tier: {', '.join(risky)} (can cause boot loops)[/]")
            confirm("Remove UNSAFE packages?", typed="UNSAFE")
        else:
            confirm(f"{mode} {len(sel)} packages on {adb.serial}?", yes=yes)
    except Aborted:
        raise typer.Exit(1)
    action = "disable_user" if mode == "disable" else "uninstall_user0"
    for p in sel:
        journal.record(adb.serial, action, p)  # written before the change
        ok, msg = remove(adb, p, mode)
        journal.mark(adb.serial, p, action, "applied" if ok else "failed")
        log.info("%s %s -> %s %s", action, p, ok, msg.strip())
        console.print(f"{'[green]ok[/]' if ok else '[red]fail[/]'} {p} {'' if ok else msg.strip()}")


@app.command("undo")
def undo(serial: str = typer.Option(None, "--serial", "-s"),
         package: list[str] = typer.Option([], "--package", "-p"),
         all_: bool = typer.Option(False, "--all", help="Undo everything ATTACK removed"),
         dry_run: bool = typer.Option(False, "--dry-run"),
         yes: bool = typer.Option(False, "--yes", "-y")):
    """Restore packages via `cmd package install-existing` (or `pm enable` for disabled)."""
    adb = _dev(serial)
    act = journal.active(adb.serial)
    if not all_:
        act = [e for e in act if e["package"] in package]
    if not act:
        console.print("Nothing to undo (journal empty for selection).")
        return
    for e in act:
        console.print(f"restore {e['package']} ({e['action']})")
    if dry_run:
        return
    try:
        confirm(f"Restore {len(act)} packages?", yes=yes)
    except Aborted:
        raise typer.Exit(1)
    for e in act:
        ok, msg = restore_pkg(adb, e["package"], e["action"])
        if ok:
            journal.mark(adb.serial, e["package"], e["action"], "undone")
        console.print(f"{'[green]ok[/]' if ok else '[red]fail[/]'} {e['package']} {'' if ok else msg.strip()}")
