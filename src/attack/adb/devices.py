"""Parse `adb devices -l` and turn odd states into plain-language diagnoses."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from attack.adb.client import AdbClient

_LINE = re.compile(r"^(?P<serial>\S+)\s+(?P<rest>.+)$")
_KV = re.compile(r"(\w+):(\S+)")


@dataclass
class Device:
    serial: str
    state: str  # device | unauthorized | offline | no permissions | recovery | sideload | bootloader
    info: dict[str, str] = field(default_factory=dict)

    @property
    def wireless(self) -> bool:
        return ":" in self.serial or "_adb-tls-connect" in self.serial

    @property
    def usable(self) -> bool:
        return self.state == "device"


def parse_devices(output: str) -> list[Device]:
    devices: list[Device] = []
    for line in output.splitlines():
        line = line.strip()
        if not line or line.startswith(("List of devices", "*")):
            continue
        m = _LINE.match(line)
        if not m:
            continue
        rest = m.group("rest")
        if rest.startswith("no permissions"):
            state = "no permissions"
            info = dict(_KV.findall(rest))
        else:
            state, _, tail = rest.partition(" ")
            info = dict(_KV.findall(tail))
        devices.append(Device(m.group("serial"), state, info))
    return devices


def list_devices(adb: AdbClient) -> list[Device]:
    r = adb.runner.run([adb.adb_path, "devices", "-l"], 30)
    return parse_devices(r.out) if r.ok else []


# state -> (what it means, how to fix), plain language
EXPLAIN = {
    "unauthorized": (
        "The device is connected but has not trusted this computer.",
        "Unlock the device and tap 'Allow' on the 'Allow USB debugging?' prompt "
        "(tick 'Always allow'). No prompt? Unplug, then Developer options > 'Revoke USB "
        "debugging authorizations', replug.",
    ),
    "offline": (
        "adb sees the device but it is not responding.",
        "Replug the cable, toggle USB debugging off/on, or run `adb kill-server`. "
        "Try another port or cable.",
    ),
    "no permissions": (
        "Linux is blocking access to the USB device.",
        "Install udev rules (Debian/Ubuntu: `sudo apt install android-sdk-platform-tools-common`) "
        "and add your user to the plugdev group, then replug.",
    ),
    "recovery": ("The device is in recovery mode.", "Reboot to Android to use ATTACK."),
    "sideload": ("The device is in sideload mode.", "Reboot to Android to use ATTACK."),
    "bootloader": ("The device is in bootloader/fastboot mode.", "Reboot to Android."),
}


def pick_device(adb: AdbClient, serial: str | None) -> Device:
    """Return exactly one usable device or raise ValueError with a plain-language reason."""
    devs = list_devices(adb)
    if serial:
        for d in devs:
            if d.serial == serial:
                if not d.usable:
                    what, fix = EXPLAIN.get(d.state, (d.state, ""))
                    raise ValueError(f"{serial}: {what} {fix}")
                return d
        raise ValueError(f"Device {serial} not found. Run `attack doctor`.")
    usable = [d for d in devs if d.usable]
    if not usable:
        raise ValueError("No usable device. Run `attack doctor` for help.")
    if len(usable) > 1:
        names = ", ".join(d.serial for d in usable)
        raise ValueError(f"Multiple devices connected ({names}). Choose one with --serial.")
    return usable[0]
