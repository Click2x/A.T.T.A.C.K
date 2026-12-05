"""`attack deploy`: install apps and apply config to one or many devices from a YAML manifest.

Safety rules: every APK needs a sha256 in the manifest and must match; no raw shell in manifests
(only typed fields, all values validated/quoted); no device-owner/kiosk lock (irreversible-ish);
dry-run, confirmation and logging everywhere.
"""
from __future__ import annotations

import hashlib
import os
import re
import shlex
import tempfile
import zipfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

import typer
import yaml
from rich.table import Table

from attack.adb.client import AdbClient
from attack.adb.devices import list_devices
from attack.bootstrap import platform_tools as pt
from attack.core import journal
from attack.core.log import log
from attack.core.safety import Aborted, confirm, console
from attack.plugins.backup import parse_package_info

app = typer.Typer(help="Deploy apps and config to devices from a YAML manifest.")

PKG_RE = re.compile(r"^[A-Za-z][\w]*(\.[\w]+)+$")
PERM_RE = re.compile(r"^[A-Za-z][\w]*(\.[\w]+)+$")
KEY_RE = re.compile(r"^[\w.]+$")
COMPONENT_RE = re.compile(r"^[A-Za-z][\w]*(\.[\w]+)+(/[\w.$]+)?$")
SHA_RE = re.compile(r"^[0-9a-fA-F]{64}$")
ABIS = ("arm64_v8a", "armeabi_v7a", "armeabi", "x86_64", "x86", "mips")


class ManifestError(ValueError):
    pass


@dataclass
class AppSpec:
    file: Path
    sha256: str
    package: str | None = None
    version: str | None = None
    grant: list[str] = field(default_factory=list)


@dataclass
class Manifest:
    name: str
    base: Path
    apps: list[AppSpec] = field(default_factory=list)
    launcher: str | None = None
    settings: dict[str, dict[str, str]] = field(default_factory=dict)
    wifi: dict | None = None
    disable: list[str] = field(default_factory=list)


def load_manifest(path: Path) -> Manifest:
    path = Path(path)
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    unknown = set(raw) - {"name", "apps", "launcher", "settings", "wifi", "disable"}
    if unknown:
        raise ManifestError(f"unknown manifest keys: {sorted(unknown)} (raw shell is not supported)")
    m = Manifest(str(raw.get("name", path.stem)), path.parent)
    for i, a in enumerate(raw.get("apps") or []):
        if "file" not in a or not SHA_RE.match(str(a.get("sha256", ""))):
            raise ManifestError(f"apps[{i}]: needs 'file' and a 64-hex 'sha256'")
        if a.get("package") and not PKG_RE.match(a["package"]):
            raise ManifestError(f"apps[{i}]: bad package name")
        grants = list(a.get("grant") or [])
        for g in grants:
            if not PERM_RE.match(g):
                raise ManifestError(f"apps[{i}]: bad permission {g!r}")
        m.apps.append(AppSpec(m.base / a["file"], str(a["sha256"]).lower(), a.get("package"),
                              str(a["version"]) if a.get("version") else None, grants))
    if raw.get("launcher"):
        if not COMPONENT_RE.match(raw["launcher"]):
            raise ManifestError("launcher must be 'package' or 'package/Activity'")
        m.launcher = raw["launcher"]
    for ns, kv in (raw.get("settings") or {}).items():
        if ns not in ("system", "secure", "global"):
            raise ManifestError(f"settings namespace must be system/secure/global, got {ns}")
        for k, v in kv.items():
            if not KEY_RE.match(str(k)):
                raise ManifestError(f"bad settings key {k!r}")
            m.settings.setdefault(ns, {})[str(k)] = str(v)
    if raw.get("wifi"):
        w = raw["wifi"]
        if not w.get("ssid") or w.get("security", "wpa2") not in ("open", "wpa2", "wpa3"):
            raise ManifestError("wifi needs ssid and security open|wpa2|wpa3")
        if "password" in w:
            raise ManifestError("put the Wi-Fi password in an environment variable: "
                                "wifi.password_env: NAME (never in git)")
        m.wifi = w
    for p in raw.get("disable") or []:
        if not PKG_RE.match(p):
            raise ManifestError(f"bad package in disable: {p!r}")
        m.disable.append(p)
    return m


def verify_files(m: Manifest) -> list[str]:
    """Return problems (missing file / checksum mismatch). Empty = all good."""
    problems = []
    for a in m.apps:
        if not a.file.exists():
            problems.append(f"missing: {a.file}")
            continue
        h = hashlib.sha256(a.file.read_bytes()).hexdigest()
        if h != a.sha256:
            problems.append(f"sha256 mismatch for {a.file.name}: got {h}")
    return problems


def abi_token(abi: str) -> str:
    return abi.strip().replace("-", "_")


def expand_apks(file: Path, device_abi: str, workdir: Path) -> list[Path]:
    """.apk -> [file]; .apks/.xapk -> extracted apks, dropping splits for other CPU ABIs."""
    if file.suffix.lower() == ".apk":
        return [file]
    if file.suffix.lower() not in (".apks", ".xapk"):
        raise ManifestError(f"unsupported file type: {file.name}")
    mine = abi_token(device_abi)
    out = []
    with zipfile.ZipFile(file) as z:
        for n in z.namelist():
            if not n.lower().endswith(".apk"):
                continue
            base = Path(n).name
            other = [t for t in ABIS if t != mine and f"config.{t}" in base]
            if other and f"config.{mine}" not in base:
                continue
            dest = workdir / base
            dest.write_bytes(z.read(n))
            out.append(dest)
    if not out:
        raise ManifestError(f"no installable apk inside {file.name}")
    return sorted(out, key=lambda p: (p.name != "base.apk", p.name))


@dataclass
class Report:
    serial: str
    steps: list[tuple[str, bool, str]] = field(default_factory=list)

    def add(self, name: str, ok: bool, detail: str = ""):
        self.steps.append((name, ok, detail))
        log.info("deploy %s: %s %s %s", self.serial, name, "ok" if ok else "FAIL", detail)

    @property
    def ok(self) -> bool:
        return all(ok for _, ok, _ in self.steps)


def verify_device(adb: AdbClient, m: Manifest, rep: Report | None = None) -> Report:
    rep = rep or Report(adb.serial or "?")
    for a in m.apps:
        if not a.package:
            continue
        has = "package:" in adb.shell(f"pm path {a.package}").out
        rep.add(f"verify installed {a.package}", has)
        if has and (a.version or a.grant):
            info = parse_package_info(adb.shell(f"dumpsys package {a.package}", timeout=30).out)
            if a.version:
                rep.add(f"verify version {a.package}={a.version}", info["version_name"] == a.version,
                        f"found {info['version_name']}")
            for g in a.grant:
                rep.add(f"verify permission {g}", g in info["granted_permissions"])
    for ns, kv in m.settings.items():
        for k, v in kv.items():
            got = adb.shell(f"settings get {ns} {k}").out.strip()
            rep.add(f"verify setting {ns}.{k}={v}", got == v, f"found {got}")
    if m.launcher:
        out = adb.shell("cmd package resolve-activity --brief -a android.intent.action.MAIN "
                        "-c android.intent.category.HOME").out
        rep.add(f"verify default launcher {m.launcher}", m.launcher.split("/")[0] in out)
    for p in m.disable:
        dis = p in adb.shell("pm list packages -d").out
        rep.add(f"verify disabled {p}", dis)
    return rep


def deploy_device(adb: AdbClient, m: Manifest, dry_run: bool = False,
                  env: dict | None = None) -> Report:
    env = os.environ if env is None else env
    rep = Report(adb.serial or "?")
    if dry_run:
        for a in m.apps:
            rep.add(f"would install {a.file.name}", True)
        for ns, kv in m.settings.items():
            for k, v in kv.items():
                rep.add(f"would set {ns}.{k}={v}", True)
        if m.wifi:
            rep.add(f"would join Wi-Fi {m.wifi['ssid']}", True)
        for p in m.disable:
            rep.add(f"would disable {p}", True)
        if m.launcher:
            rep.add(f"would set launcher {m.launcher}", True)
        return rep
    abi = adb.getprop("ro.product.cpu.abi") or "arm64-v8a"
    rep.add("device reachable", bool(abi))
    with tempfile.TemporaryDirectory() as tmp:
        for a in m.apps:
            try:
                apks = expand_apks(a.file, abi, Path(tmp))
            except (ManifestError, zipfile.BadZipFile) as e:
                rep.add(f"prepare {a.file.name}", False, str(e))
                continue
            cmd = ["install-multiple", "-r", *map(str, apks)] if len(apks) > 1 \
                else ["install", "-r", str(apks[0])]
            r = adb.adb(*cmd, timeout=600)
            ok = r.ok and "Success" in r.out
            rep.add(f"install {a.file.name}", ok, "" if ok else (r.out + r.err).strip()[:200])
            if ok and a.package:
                for g in a.grant:
                    gr = adb.shell(f"pm grant {a.package} {g}")
                    rep.add(f"grant {g}", gr.ok, (gr.out + gr.err).strip()[:120])
    for p in m.disable:
        journal.record(adb.serial, "disable_user", p)
        r = adb.shell(f"pm disable-user --user 0 {p}")
        ok = r.ok and "disabled" in (r.out).lower()
        journal.mark(adb.serial, p, "disable_user", "applied" if ok else "failed")
        rep.add(f"disable {p}", ok, (r.out + r.err).strip()[:120])
    for ns, kv in m.settings.items():
        for k, v in kv.items():
            r = adb.shell(f"settings put {ns} {k} {shlex.quote(v)}")
            rep.add(f"set {ns}.{k}", r.ok, (r.out + r.err).strip()[:120])
    if m.wifi:
        w = m.wifi
        sec = w.get("security", "wpa2")
        pw = env.get(w["password_env"]) if w.get("password_env") else None
        if sec != "open" and not pw:
            rep.add(f"wifi {w['ssid']}", False, f"environment variable {w.get('password_env')} not set")
        else:
            cmd = f"cmd wifi connect-network {shlex.quote(w['ssid'])} {sec}"
            if sec != "open":
                cmd += f" {shlex.quote(pw)}"
            r = adb.shell(cmd)
            rep.add(f"wifi {w['ssid']}", r.ok and "rror" not in r.out + r.err,
                    (r.out + r.err).strip()[:120])
    if m.launcher:
        comp = m.launcher
        r = adb.shell(f"cmd package set-home-activity {comp}") if "/" in comp else None
        if r is None or not r.ok or "rror" in r.out + r.err:
            pkg = comp.split("/")[0]
            r = adb.shell(f"cmd role add-role-holder --user 0 android.app.role.HOME {pkg}")
        rep.add(f"set launcher {comp}", r.ok and "rror" not in r.out + r.err,
                (r.out + r.err).strip()[:120])
    return verify_device(adb, m, rep)


def run_fleet(base: AdbClient, serials: list[str], m: Manifest, dry_run: bool,
              workers: int = 4) -> list[Report]:
    def one(s: str) -> Report:
        return deploy_device(base.for_serial(s), m, dry_run)
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(serials) or 1))) as ex:
        return list(ex.map(one, serials))


def _pick(base: AdbClient, serial: list[str], all_: bool) -> list[str]:
    usable = [d.serial for d in list_devices(base) if d.usable]
    if serial:
        missing = [s for s in serial if s not in usable]
        if missing:
            raise typer.BadParameter(f"not connected/usable: {missing}")
        return serial
    if all_:
        return usable
    if len(usable) == 1:
        return usable
    raise typer.BadParameter("zero or multiple devices: pass --serial (repeatable) or --all")


def _print(reports: list[Report]) -> bool:
    ok = True
    for r in reports:
        tb = Table("step", "result", "detail", title=r.serial)
        tb.columns[0].overflow = "fold"
        tb.columns[2].overflow = "fold"
        for n, good, d in r.steps:
            tb.add_row(n, "[green]ok[/]" if good else "[red]FAIL[/]", d)
        console.print(tb)
        ok &= r.ok
    return ok


@app.command("run")
def run(manifest: Path, serial: list[str] = typer.Option([], "--serial", "-s"),
        all_: bool = typer.Option(False, "--all", help="Every connected device"),
        workers: int = typer.Option(4), dry_run: bool = typer.Option(False, "--dry-run"),
        yes: bool = typer.Option(False, "--yes", "-y")):
    """Install and configure devices from MANIFEST, then verify."""
    try:
        m = load_manifest(manifest)
    except (ManifestError, yaml.YAMLError, OSError) as e:
        console.print(f"[red]Manifest problem:[/] {e}")
        raise typer.Exit(1)
    problems = verify_files(m)
    if problems:
        console.print("[red]Refusing to deploy:[/]\n  " + "\n  ".join(problems))
        raise typer.Exit(1)
    base = AdbClient(adb_path=pt.find_adb() or "adb")
    serials = _pick(base, serial, all_)
    console.print(f"Manifest '{m.name}': {len(m.apps)} apps, {sum(len(v) for v in m.settings.values())} "
                  f"settings, {len(m.disable)} disables -> {len(serials)} device(s): {', '.join(serials)}")
    if not dry_run:
        try:
            confirm("Deploy now?", yes=yes)
        except Aborted:
            raise typer.Exit(1)
    reports = run_fleet(base, serials, m, dry_run, workers)
    if not _print(reports):
        raise typer.Exit(2)


@app.command("verify")
def verify(manifest: Path, serial: list[str] = typer.Option([], "--serial", "-s"),
           all_: bool = typer.Option(False, "--all")):
    """Check devices against MANIFEST without changing anything."""
    m = load_manifest(manifest)
    base = AdbClient(adb_path=pt.find_adb() or "adb")
    reports = [verify_device(base.for_serial(s), m) for s in _pick(base, serial, all_)]
    if not _print(reports):
        raise typer.Exit(2)


@app.command("init")
def init(path: Path = typer.Argument(Path("deploy.yaml"))):
    """Write an example manifest. Compute hashes with: certutil -hashfile app.apk SHA256"""
    if path.exists():
        raise typer.BadParameter(f"{path} already exists")
    path.write_text(EXAMPLE, encoding="utf-8")
    console.print(f"Wrote {path}. Edit it, then: attack deploy run {path} --dry-run")


EXAMPLE = """# attack deploy run deploy.yaml --dry-run
name: example-tablet
apps:
  - file: apks/myapp.apk            # .apk, .apks or .xapk, path relative to this file
    sha256: "0000000000000000000000000000000000000000000000000000000000000000"
    package: com.example.myapp      # enables post-deploy verification
    version: "1.0"                  # optional: expected versionName
    grant: [android.permission.CAMERA]
launcher: com.example.myapp/.MainActivity   # optional default home app
settings:
  system: {screen_off_timeout: "600000"}
  global: {stay_on_while_plugged_in: "3"}
wifi:                                # optional; password comes from an env variable
  ssid: ClinicWiFi
  security: wpa2
  password_env: CLINIC_WIFI_PASS
disable: []                          # packages to disable (user 0, undoable)
"""
