"""`attack hunt`: find what is showing ads and audit for adware/dropper traits.

Heuristic, read-only. Output is evidence for a human to review, not a verdict.
Adb command output formats vary by Android/OEM version; parsers are tolerant and unverified on
real hardware until validated (see docs/DEVICE_NOTES).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
import urllib.error
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

import typer
from rich.table import Table

from attack.adb.client import AdbClient
from attack.adb.devices import pick_device
from attack.bootstrap import platform_tools as pt
from attack.core.log import log
from attack.core.net import https_get
from attack.core.paths import safe_name, sub
from attack.core.safety import console
from attack.plugins import huntlist as hl

app = typer.Typer(help="Hunt adware/droppers: live foreground watcher + permission/package audit.")

FOCUS_RE = re.compile(r"mCurrentFocus=Window\{[0-9a-f]+ u\d+ ([\w.]+)/([\w.$]+)")
FOCUS_RE2 = re.compile(r"(?:mFocusedApp|topResumedActivity|mResumedActivity).*? ([\w.]+)/([\w.$]+)")
FOCUS_BARE = re.compile(r"mCurrentFocus=Window\{[0-9a-f]+ u\d+ ([\w.]+)\}")

BENIGN_PREFIXES = ("com.android.", "android", "com.google.android.", "com.sprd.", "com.unisoc.",
                   "com.spreadtrum.", "com.qualcomm.", "com.mediatek.", "com.samsung.",
                   "com.sec.", "com.mi.", "com.xiaomi.", "com.huawei.", "com.oppo.", "com.coloros.")
LAUNCHER_HINTS = ("launcher", "systemui")
DROPPER_PERMS = {"android.permission.INSTALL_PACKAGES": 3,
                 "android.permission.REQUEST_INSTALL_PACKAGES": 3,
                 "android.permission.SYSTEM_ALERT_WINDOW": 0,  # counted via appops
                 "android.permission.RECEIVE_BOOT_COMPLETED": 0.5,
                 "android.permission.REQUEST_DELETE_PACKAGES": 1}
WEIGHTS = {"overlay": 3, "accessibility": 4, "device_admin": 4, "notification_listener": 2,
           "unknown_sources": 2, "no_launcher": 1, "unlisted_system": 2, "recent_install": 1.5,
           "sideloaded": 1, "foreground_sighting": 2}


def parse_focus(dump: str) -> tuple[str, str] | None:
    for rx in (FOCUS_RE, FOCUS_RE2):
        m = rx.search(dump)
        if m:
            return m.group(1), m.group(2)
    m = FOCUS_BARE.search(dump)
    return (m.group(1), "") if m else None


def current_focus(adb: AdbClient) -> tuple[str, str] | None:
    r = adb.shell("dumpsys window windows | grep -E 'mCurrentFocus|mFocusedApp'")
    f = parse_focus(r.out) if r.out.strip() else None
    if f is None:
        f = parse_focus(adb.shell("dumpsys window").out)
    if f is None:
        f = parse_focus(adb.shell("dumpsys activity activities").out)
    return f


def parse_pkg_list(out: str) -> set[str]:
    return {line.split(":", 1)[1].strip() for line in out.splitlines() if ":" in line}


def parse_appops(out: str) -> set[str]:
    """`cmd appops query-op OP allow` -> package names (one per line)."""
    if "No operations" in out or "Unknown" in out or "Error" in out:
        return set()
    return {line.strip().split()[0] for line in out.splitlines()
            if re.fullmatch(r"[\w.]+", line.strip().split()[0] if line.strip() else "")}


def parse_components(setting: str) -> set[str]:
    s = setting.strip()
    if not s or s == "null":
        return set()
    return {c.split("/")[0] for c in s.split(":") if "/" in c}


def parse_device_admins(dump: str) -> set[str]:
    out: set[str] = set()
    m = re.search(r"Enabled Device Admins.*?(?=\n\S|\Z)", dump, re.S)
    for pkg in re.findall(r"ComponentInfo\{([\w.]+)/", m.group(0) if m else ""):
        out.add(pkg)
    return out


@dataclass
class PkgMeta:
    name: str
    system: bool = False
    installer: str | None = None
    first_install: datetime | None = None
    last_update: datetime | None = None
    code_path: str = ""
    perms: set[str] = field(default_factory=set)


def _dt(s: str | None):
    if not s:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S.%f"):
        try:
            return datetime.strptime(s.strip(), fmt)
        except ValueError:
            pass
    return None


def parse_package_dump(dump: str) -> dict[str, PkgMeta]:
    metas: dict[str, PkgMeta] = {}
    blocks = re.split(r"\n\s*Package \[", "\n" + dump.split("Packages:", 1)[-1])
    for b in blocks[1:]:
        name = b.split("]", 1)[0]
        m = PkgMeta(name)
        m.installer = (re.search(r"installerPackageName=(\S+)", b) or [None, None])[1]
        if m.installer == "null":
            m.installer = None
        m.first_install = _dt((re.search(r"firstInstallTime=([\d\- :.]+)", b) or [None, None])[1])
        m.last_update = _dt((re.search(r"lastUpdateTime=([\d\- :.]+)", b) or [None, None])[1])
        m.code_path = (re.search(r"codePath=(\S+)", b) or [None, ""])[1]
        fl = re.search(r"\bflags=\[([^\]]*)\]", b)
        m.system = bool(fl and "SYSTEM" in fl.group(1)) or m.code_path.startswith(
            ("/system", "/product", "/vendor", "/system_ext", "/odm"))
        req = re.search(r"requested permissions:\n((?:\s+[\w.]+(?::.*)?\n)+)", b)
        if req:
            m.perms = set(re.findall(r"^\s+([\w.]+)", req.group(1), re.M))
        metas[name] = m
    return metas


COMPONENT_LINE = re.compile(r"^\s+[0-9a-f]{5,} ([\w.]+)/([\w.$]+) filter [0-9a-f]+")
ACTION_LINE = re.compile(r'^\s+Action: "([^"]+)"')
# action -> (signal label, weight). Droppers/adware commonly hang off these triggers.
TRIGGER_ACTIONS = {
    "android.intent.action.PACKAGE_ADDED": ("watches_installs", 2.0),
    "android.intent.action.PACKAGE_REPLACED": ("watches_installs", 2.0),
    "android.intent.action.PACKAGE_INSTALL": ("watches_installs", 2.0),
    "android.intent.action.USER_PRESENT": ("fires_on_unlock", 1.5),
    "android.intent.action.SCREEN_ON": ("fires_on_screen_on", 1.5),
    "android.net.conn.CONNECTIVITY_CHANGE": ("fires_on_network_change", 1.0),
    "android.intent.action.BOOT_COMPLETED": ("starts_at_boot", 0.5),
    "android.intent.action.ACTION_POWER_CONNECTED": ("fires_on_charger", 0.5),
}


def parse_receiver_actions(dump: str) -> dict[str, set[str]]:
    """component -> set of intent actions, from the 'Receiver Resolver Table' of dumpsys package."""
    out: dict[str, set[str]] = {}
    in_table = False
    cur: str | None = None
    for line in dump.splitlines():
        if line.startswith("Receiver Resolver Table"):
            in_table, cur = True, None
            continue
        if in_table and line and not line[0].isspace() and line.rstrip().endswith(":"):
            in_table = False  # next top-level section
        if not in_table:
            continue
        m = COMPONENT_LINE.match(line)
        if m:
            cur = f"{m.group(1)}/{m.group(2)}"
            out.setdefault(cur, set())
            continue
        a = ACTION_LINE.match(line)
        if a and cur:
            out[cur].add(a.group(1))
    return out


def signals_for_actions(actions: set[str]) -> list[tuple[str, float]]:
    seen: dict[str, float] = {}
    for act in actions:
        if act in TRIGGER_ACTIONS:
            label, w = TRIGGER_ACTIONS[act]
            seen[label] = w
    return [(f"receiver:{k}", w) for k, w in sorted(seen.items())]


def receiver_signals(dump: str) -> list[tuple[str, float]]:
    """Signals from broadcast receivers found in a `dumpsys package <pkg>` dump."""
    acts: set[str] = set()
    for actions in parse_receiver_actions(dump).values():
        acts |= actions
    return signals_for_actions(acts)


COMPONENT_BRIEF = re.compile(r"^\s*(?:name=)?([A-Za-z][\w]*(?:\.[\w]+)+)/[\w.$]+\s*$", re.M)


def query_receivers(adb: AdbClient) -> dict[str, set[str]]:
    """package -> trigger actions it has manifest receivers for, via `cmd package query-receivers`.

    Second source alongside the dumpsys parse (either may be empty on a given Android version).
    """
    out: dict[str, set[str]] = {}
    for act in TRIGGER_ACTIONS:
        r = adb.shell(f"cmd package query-receivers --brief -a {act}", timeout=30)
        for pkg in COMPONENT_BRIEF.findall(r.out):
            out.setdefault(pkg, set()).add(act)
    return out


@dataclass
class Finding:
    package: str
    score: float = 0.0
    signals: list[str] = field(default_factory=list)
    where: str = ""

    @property
    def level(self) -> str:
        return "HIGH" if self.score >= 7 else "MEDIUM" if self.score >= 4 else "LOW" if self.score >= 2 else "info"

    def add(self, sig: str, w: float | None = None):
        self.signals.append(sig)
        self.score += WEIGHTS.get(sig, 0) if w is None else w


def audit(adb: AdbClient, *, lists: dict | None = None, days: int = 14,
          sightings: set[str] | None = None, now: datetime | None = None,
          huntlist: list | None = None, deep: bool = True, max_deep: int = 60) -> list[Finding]:
    now = now or datetime.now()
    lists = lists or {}
    sightings = sightings or set()
    allpk = parse_pkg_list(adb.shell("pm list packages").out)
    sysp = parse_pkg_list(adb.shell("pm list packages -s").out)
    overlay = parse_appops(adb.shell("cmd appops query-op SYSTEM_ALERT_WINDOW allow").out)
    unknown = parse_appops(adb.shell("cmd appops query-op REQUEST_INSTALL_PACKAGES allow").out)
    acc = parse_components(adb.shell("settings get secure enabled_accessibility_services").out)
    nls = parse_components(adb.shell("settings get secure enabled_notification_listeners").out)
    admins = parse_device_admins(adb.shell("dumpsys device_policy").out)
    launcher_out = adb.shell("cmd package query-activities --brief -a android.intent.action.MAIN "
                             "-c android.intent.category.LAUNCHER").out
    has_launcher = set(re.findall(r"^\s*([\w.]+)/", launcher_out, re.M))
    metas = parse_package_dump(adb.shell("dumpsys package packages", timeout=120).out)

    res: dict[str, Finding] = {}

    def f(p: str) -> Finding:
        if p not in res:
            res[p] = Finding(p, where="system" if p in sysp else "user")
        return res[p]

    for p in overlay & allpk:
        f(p).add("overlay")
    for p in acc:
        f(p).add("accessibility")
    for p in admins:
        f(p).add("device_admin")
    for p in nls:
        f(p).add("notification_listener")
    for p in unknown & allpk:
        f(p).add("unknown_sources")
    for p in allpk:
        is_sys = p in sysp
        if has_launcher and p not in has_launcher and not is_sys and p in allpk:
            f(p).add("no_launcher")
        if is_sys:
            listed = p in lists and lists[p]["tier"] != "unlisted"
            if (lists and not listed and not p.startswith(BENIGN_PREFIXES)) or (
                    not lists and not p.startswith(BENIGN_PREFIXES)):
                f(p).add("unlisted_system")
        m = metas.get(p)
        if m:
            if not is_sys and m.installer is None:
                f(p).add("sideloaded")
            cutoff = now - timedelta(days=days)
            for ts, label in ((m.first_install, "installed"), (m.last_update, "updated")):
                if ts and ts > cutoff and not (is_sys and label == "installed"):
                    f(p).add("recent_install", None)
                    f(p).signals[-1] = f"recent_install({label} {ts:%Y-%m-%d})"
                    break
            for perm, w in DROPPER_PERMS.items():
                if perm in m.perms and w:
                    f(p).add(f"perm:{perm.rsplit('.', 1)[-1]}", w)
            if is_sys and m.last_update and m.first_install and m.last_update > m.first_install:
                pass
    for p in sightings & allpk:
        if not any(h in p for h in LAUNCHER_HINTS):
            f(p).add("foreground_sighting")
    for p, fi in res.items():
        m = metas.get(p)
        if m:
            fi.where = f"{fi.where} {m.code_path}".strip()
    if deep:
        cands = list(res) + sorted(allpk - sysp - set(res))
        cands = sorted(set(cands), key=lambda p: -(res[p].score if p in res else 0))[:max_deep]
        by_query = query_receivers(adb)
        for p in cands:
            dump = adb.shell(f"dumpsys package {p}", timeout=30).out
            acts = set(by_query.get(p, set()))
            for comp_actions in parse_receiver_actions(dump).values():
                acts |= comp_actions
            sigs = signals_for_actions(acts)
            for sig, w in sigs:
                f(p).add(sig, w)
            has_trigger = any(x in ("receiver:fires_on_unlock", "receiver:fires_on_screen_on")
                              for x, _ in sigs)
            if has_trigger and p in res and "overlay" in res[p].signals:
                f(p).add("overlay_plus_wake_trigger", 1.5)
    for p, e in hl.match(allpk, huntlist or []):
        if e.verdict == "benign":
            res.pop(p, None)
            continue
        fi = f(p)
        fi.add(f"huntlist:{e.verdict}({e.confidence})", hl.WEIGHT[e.verdict])
    return sorted((x for x in res.values() if x.score > 0), key=lambda x: -x.score)


def sightings_path(serial: str) -> Path:
    return sub("hunt") / f"{safe_name(serial)}-sightings.json"


def load_sightings(serial: str) -> dict[str, int]:
    p = sightings_path(serial)
    return json.loads(p.read_text()) if p.exists() else {}


def _dev(serial):
    adb = AdbClient(adb_path=pt.find_adb() or "adb")
    try:
        d = pick_device(adb, serial)
    except ValueError as e:
        console.print(f"[red]{e}[/]")
        raise typer.Exit(1)
    return adb.for_serial(d.serial)


def notify(hits: list) -> int:
    """Print huntlist matches loudly. Returns exit code: 2 if any 'suspect', else 0."""
    from rich.panel import Panel
    sus = [(p, e) for p, e in hits if e.verdict == "suspect"]
    watch = [(p, e) for p, e in hits if e.verdict == "watch"]
    junk = [(p, e) for p, e in hits if e.verdict == "junk"]
    benign = [p for p, e in hits if e.verdict == "benign"]

    def block(items):
        lines = []
        for p, e in items:
            lines.append(f"[bold]{p}[/] ({e.confidence} confidence)\n  {e.summary}")
            if e.evidence:
                lines.append(f"  evidence: {e.evidence}")
            for src in e.sources[:2]:
                lines.append(f"  [dim]{src}[/]")
        return "\n".join(lines)
    if sus:
        console.print(Panel(block(sus), title="HUNTLIST: SUSPECTED ADWARE/MALWARE FOUND",
                            border_style="red"))
        console.print("[red]Next:[/] back up, then `attack debloat apply -p <pkg> --mode disable "
                      "--dry-run`. Reversible with `attack debloat undo`.")
    if watch:
        console.print(Panel(block(watch), title="HUNTLIST: needs review", border_style="yellow"))
    if junk:
        console.print(Panel(block(junk), title="HUNTLIST: unneeded/factory junk (low-risk to disable)",
                            border_style="blue"))
    if benign:
        console.print(f"[dim]{len(benign)} known-benign packages hidden from the audit.[/]")
    if not (sus or watch or junk):
        console.print("[green]No huntlist matches.[/]")
    return 2 if sus else 0


@app.command("check")
def check(serial: str = typer.Option(None, "--serial", "-s")):
    """Fast check: installed packages vs the huntlist (no deep audit). Exit 2 if suspects found."""
    adb = _dev(serial)
    hits = hl.match(parse_pkg_list(adb.shell("pm list packages").out), hl.load())
    code = notify(hits)
    if code:
        raise typer.Exit(code)


@app.command("list")
def list_cmd(verdict: str = typer.Option(None, help="suspect|watch|junk|benign")):
    """Show the huntlist (bundled + local)."""
    tb = Table("verdict", "conf", "package", "origin", "summary")
    tb.columns[2].overflow = "fold"
    for e in hl.load():
        if verdict and e.verdict != verdict:
            continue
        tb.add_row(e.verdict, e.confidence, e.package, e.origin, e.summary[:80])
    console.print(tb)


@app.command("add")
def add_cmd(package: str, verdict: str = typer.Option("watch"),
            confidence: str = typer.Option("low"), note: str = typer.Option("", "--note"),
            source: list[str] = typer.Option([], "--source")):
    """Add/update an entry in your LOCAL huntlist (to share, copy it into the repo via PR)."""
    try:
        p = hl.add_local(package, verdict, confidence, note, source)
    except ValueError as e:
        raise typer.BadParameter(str(e))
    console.print(f"Saved to {p}")


@app.command("import")
def import_cmd(file: Path, source: str = typer.Option(..., help="Where the list came from (URL/report)"),
               verdict: str = typer.Option("suspect")):
    """Import package names (one per line / first CSV column) from a report into your local list."""
    n = hl.import_names(file.read_text(encoding="utf-8"), source, verdict)
    console.print(f"Imported {n} package names as '{verdict}' (confidence low).")


@app.command("watch")
def watch(serial: str = typer.Option(None, "--serial", "-s"),
          interval: float = typer.Option(1.0), duration: int = typer.Option(300, help="seconds")):
    """Poll the foreground app. Show an ad, and the package that owns it appears here."""
    adb = _dev(serial)
    counts = load_sightings(adb.serial)
    last = None
    end = time.time() + duration
    console.print(f"Watching {adb.serial} for {duration}s. Trigger the ad now. Ctrl+C to stop.")
    try:
        while time.time() < end:
            f = current_focus(adb)
            if f and f != last:
                last = f
                counts[f[0]] = counts.get(f[0], 0) + 1
                path = adb.shell(f"pm path {f[0]}").out.strip().replace("package:", "")
                console.print(f"{datetime.now():%H:%M:%S}  [bold]{f[0]}[/] {f[1]}  [dim]{path}[/]")
                log.info("focus %s/%s %s", f[0], f[1], path)
            time.sleep(interval)
    except KeyboardInterrupt:
        pass
    sightings_path(adb.serial).write_text(json.dumps(counts, indent=2))
    console.print(f"Saved sightings to {sightings_path(adb.serial)}")


def vt_lookup(sha256: str, key: str) -> str:
    try:
        body = https_get(f"https://www.virustotal.com/api/v3/files/{sha256}", 30,
                         {"x-apikey": key})
        st = json.loads(body)["data"]["attributes"]["last_analysis_stats"]
        return f"{st.get('malicious', 0)} malicious / {st.get('suspicious', 0)} suspicious"
    except urllib.error.HTTPError as e:
        return "not found" if e.code == 404 else f"error {e.code}"


@app.command("audit")
def audit_cmd(serial: str = typer.Option(None, "--serial", "-s"),
              days: int = typer.Option(14, help="flag installs/updates newer than this"),
              json_out: Path = typer.Option(None, "--json", help="write findings to file"),
              vt: bool = typer.Option(False, "--vt", help="hash lookup on VirusTotal (needs VT_API_KEY)"),
              min_score: float = typer.Option(2.0),
              deep: bool = typer.Option(True, "--deep/--no-deep",
                                        help="also inspect receivers of candidate apps (slower)")):
    """Audit overlay/admin/accessibility/listener/unknown-sources/no-icon/unlisted/recent packages."""
    from attack.plugins.debloat import load_lists
    adb = _dev(serial)
    seen = set(load_sightings(adb.serial))
    entries = hl.load()
    findings = [x for x in audit(adb, lists=load_lists(), days=days, sightings=seen,
                                 huntlist=entries, deep=deep) if x.score >= min_score]
    hits = hl.match(parse_pkg_list(adb.shell("pm list packages").out), entries)
    tb = Table("level", "score", "package", "where", "signals")
    tb.columns[2].overflow = "fold"
    tb.columns[3].overflow = "fold"
    for x in findings:
        tb.add_row(x.level, f"{x.score:.1f}", x.package, x.where, ", ".join(x.signals))
    console.print(tb)
    code = notify(hits)
    console.print("[dim]Heuristic: review each. Disable first (`attack debloat apply -p PKG "
                  "--mode disable`), it is reversible.[/]")
    if vt:
        key = os.environ.get("VT_API_KEY")
        if not key:
            console.print("[red]Set VT_API_KEY. Note: the public API forbids commercial use "
                          "(4 req/min, 500/day).[/]")
        else:
            for x in [y for y in findings if y.level in ("HIGH", "MEDIUM")][:10]:
                path = adb.shell(f"pm path {x.package}").out.split(":", 1)[-1].strip().splitlines()
                if not path:
                    continue
                tmp = sub("hunt") / f"{safe_name(x.package)}.apk"
                if adb.pull(path[0], str(tmp)).ok:
                    h = hashlib.sha256(tmp.read_bytes()).hexdigest()
                    tmp.unlink(missing_ok=True)
                    console.print(f"{x.package} {h[:16]}... VT: {vt_lookup(h, key)}")
                    time.sleep(16)  # 4 req/min
    if json_out:
        json_out.write_text(json.dumps([x.__dict__ | {"level": x.level} for x in findings], indent=2))
    if code:
        raise typer.Exit(code)
