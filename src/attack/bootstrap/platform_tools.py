"""Find or install Google platform-tools (adb/fastboot) with checksum verification.

Trust model: the repository manifest (repository2-3.xml) and the zip are both fetched from
dl.google.com over TLS. The zip must match the checksum in the manifest or install aborts.
This is trust-in-Google-over-TLS, not an independent signature.
"""
from __future__ import annotations

import hashlib
import platform
import shutil
import sys
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass
from pathlib import Path

from attack.core.log import log
from attack.core.net import https_get
from attack.core.paths import sub

BASE = "https://dl.google.com/android/repository/"
MANIFEST = BASE + "repository2-3.xml"


class ChecksumError(RuntimeError):
    pass


@dataclass
class Archive:
    url: str
    checksum: str
    algo: str
    revision: str


def host_os() -> str:
    s = sys.platform
    return "windows" if s.startswith("win") else "macosx" if s == "darwin" else "linux"


def exe_name(tool: str = "adb") -> str:
    return tool + (".exe" if host_os() == "windows" else "")


def managed_dir() -> Path:
    return sub("platform-tools")


def find_adb() -> str | None:
    """Prefer our managed copy, then PATH."""
    m = managed_dir() / "platform-tools" / exe_name()
    if m.exists():
        return str(m)
    return shutil.which("adb")


def parse_manifest(xml_text: str, os_name: str | None = None) -> Archive:
    os_name = os_name or host_os()
    root = ET.fromstring(xml_text)
    for pkg in root.iter("remotePackage"):
        if pkg.get("path") != "platform-tools":
            continue
        rev = pkg.find("revision")
        revision = ".".join(
            (rev.findtext(k) or "0") for k in ("major", "minor", "micro")
        ) if rev is not None else "?"
        for arc in pkg.iter("archive"):
            if (arc.findtext("host-os") or "") != os_name:
                continue
            comp = arc.find("complete")
            if comp is None:
                continue
            ck = comp.find("checksum")
            url = comp.findtext("url") or ""
            if ck is None or not ck.text or not url:
                continue
            return Archive(BASE + url, ck.text.strip().lower(), (ck.get("type") or "sha1").lower(),
                           revision)
    raise RuntimeError(f"platform-tools for {os_name} not found in manifest")


def verify(path: Path, expected: str, algo: str) -> None:
    h = hashlib.new(algo)
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    if h.hexdigest().lower() != expected.lower():
        raise ChecksumError(f"{algo} mismatch for {path.name}: got {h.hexdigest()}, want {expected}")


def _fetch(url: str, timeout: int = 120) -> bytes:
    return https_get(url, timeout)


def install(dest: Path | None = None) -> str:
    dest = dest or managed_dir()
    log.info("fetching manifest %s", MANIFEST)
    arc = parse_manifest(_fetch(MANIFEST).decode("utf-8"))
    log.info("platform-tools %s: %s", arc.revision, arc.url)
    zpath = dest / "platform-tools.zip"
    zpath.write_bytes(_fetch(arc.url, 600))
    try:
        verify(zpath, arc.checksum, arc.algo)
    except ChecksumError:
        zpath.unlink(missing_ok=True)
        raise
    with zipfile.ZipFile(zpath) as z:
        z.extractall(dest)
    zpath.unlink(missing_ok=True)
    adb = dest / "platform-tools" / exe_name()
    if host_os() != "windows":
        for t in ("adb", "fastboot"):
            p = dest / "platform-tools" / t
            if p.exists():
                p.chmod(0o755)
    return str(adb)


def install_from_zip(zip_path: Path, dest: Path | None = None) -> tuple[str, str]:
    """Install a platform-tools zip the user downloaded themselves. Returns (adb path, sha256).

    No automatic checksum is possible offline; the sha256 is shown so the user can compare it with
    the value on Google's download page.
    """
    dest = dest or managed_dir()
    h = hashlib.sha256(Path(zip_path).read_bytes()).hexdigest()
    with zipfile.ZipFile(zip_path) as z:
        if not any(n.startswith("platform-tools/adb") for n in z.namelist()):
            raise RuntimeError("That zip does not look like Google platform-tools")
        z.extractall(dest)
    if host_os() != "windows":
        for t in ("adb", "fastboot"):
            p = dest / "platform-tools" / t
            if p.exists():
                p.chmod(0o755)
    return str(dest / "platform-tools" / exe_name()), h


def windows_driver_hint() -> str:
    return (
        "Windows: if `adb devices` shows nothing but the tablet is plugged in, open Device "
        "Manager and look for 'Android', 'ADB Interface', or an item with a yellow '!'. Pixel: "
        "install Google USB Driver. Others: install the maker's USB driver. Generic Unisoc "
        "tablets often need the 'Unisoc/SPRD ADB driver' (find it from the seller). "
        "Also try a different cable: many are charge-only."
    ) if platform.system() == "Windows" else ""
