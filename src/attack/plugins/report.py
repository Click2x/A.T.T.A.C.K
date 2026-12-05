"""`attack report`: fleet inventory (CSV/JSON/HTML) and golden-profile diff.

Device-supplied strings (model, package names...) are untrusted: HTML is escaped and CSV cells that
could be read as spreadsheet formulas are neutralised.
"""
from __future__ import annotations

import csv
import html
import io
import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

import typer
from rich.table import Table

from attack.adb.client import AdbClient
from attack.adb.devices import list_devices
from attack.bootstrap import platform_tools as pt
from attack.core.paths import safe_name, sub
from attack.core.safety import console
from attack.plugins import huntlist as hl
from attack.plugins.scan import fingerprint, save_profile

app = typer.Typer(help="Fleet inventory exports and golden-profile diffs.")

COLUMNS = ["serial", "manufacturer", "model", "android", "sdk", "patch", "build", "bootloader",
           "root", "system_pkgs", "user_pkgs", "disabled_pkgs", "huntlist_suspect",
           "huntlist_watch", "scanned_at"]

DIFF_PROPS = ["android_version", "sdk", "build_id", "security_patch", "verified_boot",
              "flash_locked"]


def row_from_profile(p: dict, entries: list | None = None) -> dict:
    pr = p.get("props", {})
    pk = p.get("packages", {})
    allpk = set(pk.get("system", [])) | set(pk.get("user", []))
    hits = hl.match(allpk, entries if entries is not None else hl.load())
    return {
        "serial": p.get("serial", ""), "manufacturer": pr.get("manufacturer", ""),
        "model": pr.get("model", ""), "android": pr.get("android_version", ""),
        "sdk": pr.get("sdk", ""), "patch": pr.get("security_patch", ""),
        "build": pr.get("build_id", ""), "bootloader": p.get("bootloader", ""),
        "root": "yes" if p.get("root", {}).get("adb_root") or p.get("root", {}).get("su_binary")
        else "no",
        "system_pkgs": len(pk.get("system", [])), "user_pkgs": len(pk.get("user", [])),
        "disabled_pkgs": len(pk.get("disabled", [])),
        "huntlist_suspect": sum(1 for _, e in hits if e.verdict == "suspect"),
        "huntlist_watch": sum(1 for _, e in hits if e.verdict == "watch"),
        "scanned_at": p.get("scanned_at", ""),
    }


def _csv_safe(v) -> str:
    s = str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def to_csv(rows: list[dict]) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=COLUMNS)
    w.writeheader()
    for r in rows:
        w.writerow({k: _csv_safe(r.get(k, "")) for k in COLUMNS})
    return buf.getvalue()


def to_json(rows: list[dict]) -> str:
    return json.dumps({"generated": datetime.now().isoformat(timespec="seconds"),
                       "devices": rows}, indent=2)


def to_html(rows: list[dict], title: str = "A.T.T.A.C.K. fleet inventory") -> str:
    e = html.escape
    head = "".join(f"<th>{e(c)}</th>" for c in COLUMNS)
    body = ""
    for r in rows:
        cls = ' class="bad"' if r.get("huntlist_suspect") else (
            ' class="warn"' if r.get("huntlist_watch") else "")
        body += f"<tr{cls}>" + "".join(f"<td>{e(str(r.get(c, '')))}</td>" for c in COLUMNS) + "</tr>\n"
    bad = sum(1 for r in rows if r.get("huntlist_suspect"))
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>{e(title)}</title>
<style>body{{font-family:Segoe UI,Arial,sans-serif;margin:24px;background:#0d1117;color:#e6edf3}}
table{{border-collapse:collapse;width:100%;font-size:13px}}th,td{{border:1px solid #30363d;padding:6px 8px;text-align:left}}
th{{background:#161b22}}tr.bad td{{background:#4a1d1d}}tr.warn td{{background:#4a3d1d}}h1{{color:#3ddc84}}.m{{color:#8b949e}}</style>
</head><body><h1>{e(title)} <small class="m">(alpha)</small></h1>
<p class="m">Generated {datetime.now():%Y-%m-%d %H:%M} &middot; {len(rows)} device(s) &middot; {bad} with suspected packages</p>
<table><tr>{head}</tr>
{body}</table></body></html>"""


def load_profiles(d: Path | None = None) -> list[dict]:
    d = d or sub("profiles")
    return [json.loads(p.read_text(encoding="utf-8")) for p in sorted(d.glob("*.json"))]


@dataclass
class Diff:
    prop_changes: list[tuple[str, str, str]] = field(default_factory=list)
    extra_pkgs: list[str] = field(default_factory=list)      # on device, not in golden
    missing_pkgs: list[str] = field(default_factory=list)    # in golden, not on device
    newly_disabled: list[str] = field(default_factory=list)
    newly_enabled: list[str] = field(default_factory=list)

    @property
    def empty(self) -> bool:
        return not (self.prop_changes or self.extra_pkgs or self.missing_pkgs
                    or self.newly_disabled or self.newly_enabled)


def diff_profiles(golden: dict, current: dict, user_only: bool = False) -> Diff:
    d = Diff()
    gp, cp = golden.get("props", {}), current.get("props", {})
    for k in DIFF_PROPS:
        if gp.get(k, "") != cp.get(k, ""):
            d.prop_changes.append((k, gp.get(k, ""), cp.get(k, "")))
    if golden.get("bootloader") != current.get("bootloader"):
        d.prop_changes.append(("bootloader", str(golden.get("bootloader")),
                               str(current.get("bootloader"))))
    gr = bool(golden.get("root", {}).get("su_binary"))
    cr = bool(current.get("root", {}).get("su_binary"))
    if gr != cr:
        d.prop_changes.append(("su_binary", str(gr), str(cr)))

    def pkgs(p):
        k = p.get("packages", {})
        return set(k.get("user", [])) | (set() if user_only else set(k.get("system", [])))
    g, c = pkgs(golden), pkgs(current)
    d.extra_pkgs, d.missing_pkgs = sorted(c - g), sorted(g - c)
    gd = set(golden.get("packages", {}).get("disabled", []))
    cd = set(current.get("packages", {}).get("disabled", []))
    d.newly_disabled, d.newly_enabled = sorted(cd - gd), sorted(gd - cd)
    return d


def golden_dir() -> Path:
    return sub("golden")


def resolve_golden(name_or_path: str) -> dict:
    p = Path(name_or_path)
    if not p.exists():
        p = golden_dir() / f"{safe_name(name_or_path)}.json"
    if not p.exists():
        raise typer.BadParameter(f"golden profile not found: {name_or_path}")
    return json.loads(p.read_text(encoding="utf-8"))


def _devices(serial: list[str], all_: bool) -> tuple[AdbClient, list[str]]:
    base = AdbClient(adb_path=pt.find_adb() or "adb")
    usable = [d.serial for d in list_devices(base) if d.usable]
    if serial:
        bad = [s for s in serial if s not in usable]
        if bad:
            raise typer.BadParameter(f"not connected/usable: {bad}")
        return base, serial
    if all_ or len(usable) == 1:
        return base, usable
    raise typer.BadParameter("zero or multiple devices: pass --serial (repeatable) or --all")


@app.command("inventory")
def inventory(serial: list[str] = typer.Option([], "--serial", "-s"),
              all_: bool = typer.Option(False, "--all"),
              from_profiles: bool = typer.Option(False, "--from-profiles",
                                                 help="Use saved profiles, no devices needed"),
              fmt: list[str] = typer.Option(["html", "csv", "json"], "--format",
                                            help="html, csv, json (repeatable)"),
              out: Path = typer.Option(None, "--out", help="Output folder")):
    """Scan connected devices (or reuse saved profiles) and export an inventory."""
    if from_profiles:
        profiles = load_profiles()
    else:
        base, serials = _devices(serial, all_)
        profiles = []
        for s in serials:
            prof = fingerprint(base.for_serial(s))
            save_profile(prof)
            profiles.append(prof)
    if not profiles:
        console.print("[red]No devices/profiles.[/]")
        raise typer.Exit(1)
    entries = hl.load()
    rows = [row_from_profile(p, entries) for p in profiles]
    out = out or sub("reports")
    out.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    writers = {"csv": to_csv, "json": to_json, "html": to_html}
    for f in fmt:
        if f not in writers:
            raise typer.BadParameter(f"unknown format {f}")
        path = out / f"inventory-{stamp}.{f}"
        path.write_text(writers[f](rows), encoding="utf-8")
        console.print(f"wrote {path}")
    tb = Table("serial", "model", "android", "patch", "suspect", "watch")
    for r in rows:
        tb.add_row(r["serial"], f"{r['manufacturer']} {r['model']}", str(r["android"]), r["patch"],
                   str(r["huntlist_suspect"]), str(r["huntlist_watch"]))
    console.print(tb)


@app.command("golden")
def golden(name: str, serial: str = typer.Option(None, "--serial", "-s"),
           from_profile: Path = typer.Option(None, "--from-profile")):
    """Save a device (or an existing profile JSON) as the golden reference NAME."""
    if from_profile:
        prof = json.loads(from_profile.read_text(encoding="utf-8"))
    else:
        base, serials = _devices([serial] if serial else [], False)
        prof = fingerprint(base.for_serial(serials[0]))
    path = golden_dir() / f"{safe_name(name)}.json"
    path.write_text(json.dumps(prof, indent=2), encoding="utf-8")
    console.print(f"golden '{name}' saved: {path}")


@app.command("diff")
def diff(golden_name: str = typer.Argument(..., help="golden name or path to profile JSON"),
         serial: list[str] = typer.Option([], "--serial", "-s"),
         all_: bool = typer.Option(False, "--all"),
         user_only: bool = typer.Option(False, "--user-only", help="ignore system packages"),
         from_profiles: bool = typer.Option(False, "--from-profiles")):
    """Compare devices to a golden profile. Exit code 1 if any differ."""
    gold = resolve_golden(golden_name)
    if from_profiles:
        profs = [p for p in load_profiles() if not serial or p.get("serial") in serial]
    else:
        base, serials = _devices(serial, all_)
        profs = []
        for s in serials:
            p = fingerprint(base.for_serial(s))
            save_profile(p)
            profs.append(p)
    differs = False
    for p in profs:
        d = diff_profiles(gold, p, user_only)
        console.print(f"\n[bold]{p.get('serial')}[/] vs golden '{golden_name}': "
                      + ("[green]identical[/]" if d.empty else "[red]DIFFERS[/]"))
        for k, g, c in d.prop_changes:
            console.print(f"  {k}: golden={g!r} device={c!r}")
        for label, items in (("extra on device", d.extra_pkgs), ("missing from device", d.missing_pkgs),
                             ("disabled here, not in golden", d.newly_disabled),
                             ("enabled here, disabled in golden", d.newly_enabled)):
            if items:
                shown = ", ".join(items[:15]) + (f" ... (+{len(items) - 15})" if len(items) > 15 else "")
                console.print(f"  {label} ({len(items)}): {shown}")
        differs |= not d.empty
    if differs:
        raise typer.Exit(1)
