"""Look at the host's USB bus to explain 'adb sees nothing': missing driver, wrong USB mode, or a
charge-only cable/port. Read-only. Parsers are unit-tested; the OS commands themselves are unverified
on real machines until alpha testers report back.
"""
from __future__ import annotations

import json
import re
import sys
from dataclasses import dataclass

from attack.adb.client import Runner

# USB vendor IDs commonly seen on Android devices (not exhaustive). 1782 = Spreadtrum/Unisoc.
ANDROID_VIDS = {
    "18d1": "Google", "04e8": "Samsung", "22b8": "Motorola", "0bb4": "HTC", "12d1": "Huawei",
    "2717": "Xiaomi", "1782": "Spreadtrum/Unisoc", "19d2": "ZTE", "2a70": "OnePlus",
    "0e8d": "MediaTek", "05c6": "Qualcomm", "054c": "Sony", "1004": "LG", "2d95": "vivo/OPPO",
    "0fce": "Sony Mobile", "2207": "Rockchip", "1f3a": "Allwinner", "0955": "NVIDIA", "1949": "Amazon",
}
NAME_HINTS = ("android", "adb", "mtp", "portable device", "composite adb", "fastboot", "bootloader")

PS_CMD = ("Get-PnpDevice -PresentOnly | Where-Object { $_.InstanceId -like 'USB*' } | "
          "Select-Object FriendlyName,Class,Status,InstanceId,Problem | ConvertTo-Json -Compress")


@dataclass
class UsbDev:
    name: str
    cls: str = ""
    status: str = "OK"
    instance_id: str = ""
    problem: str = ""
    vid: str = ""
    pid: str = ""

    @property
    def android_like(self) -> bool:
        n = self.name.lower()
        return (self.vid in ANDROID_VIDS or self.cls.lower() in ("androidusbdeviceclass", "wpd")
                or any(h in n for h in NAME_HINTS))

    @property
    def is_adb_interface(self) -> bool:
        n = self.name.lower()
        return "adb" in n or self.cls.lower() == "androidusbdeviceclass"

    @property
    def has_problem(self) -> bool:
        return self.status.lower() not in ("ok", "") or self.problem.upper() not in ("", "CM_PROB_NONE")


def _vidpid(text: str) -> tuple[str, str]:
    m = re.search(r"VID_([0-9A-Fa-f]{4}).*?PID_([0-9A-Fa-f]{4})", text)
    return (m.group(1).lower(), m.group(2).lower()) if m else ("", "")


def parse_windows(json_text: str) -> list[UsbDev]:
    if not json_text.strip():
        return []
    data = json.loads(json_text)
    if isinstance(data, dict):
        data = [data]
    out = []
    for d in data:
        iid = d.get("InstanceId") or ""
        vid, pid = _vidpid(iid)
        out.append(UsbDev(d.get("FriendlyName") or "Unknown device", d.get("Class") or "",
                          d.get("Status") or "", iid, str(d.get("Problem") or ""), vid, pid))
    return out


def parse_lsusb(text: str) -> list[UsbDev]:
    out = []
    for line in text.splitlines():
        m = re.match(r"Bus \d+ Device \d+: ID ([0-9a-f]{4}):([0-9a-f]{4})\s*(.*)", line.strip())
        if m and m.group(1) != "1d6b":  # skip Linux root hubs
            out.append(UsbDev(m.group(3) or "USB device", vid=m.group(1), pid=m.group(2)))
    return out


def scan(runner: Runner, platform: str | None = None) -> list[UsbDev] | None:
    """Return USB devices, or None if this platform/tool is unsupported."""
    platform = platform or sys.platform
    if platform.startswith("win"):
        r = runner.run(["powershell", "-NoProfile", "-Command", PS_CMD], 30)
        if not r.ok:
            return None
        try:
            return parse_windows(r.out)
        except (ValueError, TypeError):
            return None
    if platform.startswith("linux"):
        r = runner.run(["lsusb"], 15)
        return parse_lsusb(r.out) if r.ok else None
    return None


def analyze(devs: list[UsbDev]) -> list[tuple[str, str, str]]:
    """Return (level, title, fix) tuples explaining why adb sees nothing."""
    android = [d for d in devs if d.android_like]
    if not android:
        return [("fail",
                 "The computer sees no Android device on USB at all",
                 "This almost always means a charge-only cable, a dead port, or a hub that is "
                 "not passing data. Use the cable that came with the device (or one that "
                 "transfers files), plug straight into the computer, try another port. If the "
                 "tablet shows 'charging' only, that is the cable.")]
    out = []
    bad = [d for d in android if d.has_problem]
    for d in bad:
        extra = f" ({ANDROID_VIDS[d.vid]})" if d.vid in ANDROID_VIDS else ""
        out.append(("fail", f"Driver problem: '{d.name}'{extra} VID_{d.vid} PID_{d.pid} "
                            f"status {d.status} {d.problem}".strip(),
                    "Windows found the device but has no working driver. Open Device Manager, "
                    "right-click it, Update driver. Pixel: Google USB Driver. Others: the "
                    "maker's USB driver. Generic Unisoc/Spreadtrum tablets (VID 1782): the "
                    "'Spreadtrum/Unisoc USB driver' from the seller. Then replug."))
    if not bad and not any(d.is_adb_interface for d in android):
        names = ", ".join(sorted({d.name for d in android}))
        out.append(("warn", f"Device is connected for file transfer/charging only ({names}), "
                            "but there is no adb interface",
                    "On the device: turn on Developer options > USB debugging, set USB mode to "
                    "'File transfer', and unlock the screen. Then replug."))
    if not out:
        out.append(("warn", "An adb interface is present but adb lists no device",
                    "Try `adb kill-server`, unplug/replug, and accept the 'Allow USB debugging' "
                    "prompt on the device screen."))
    return out
