"""Single choke point for talking to adb. Everything goes through a Runner so tests can fake it."""
from __future__ import annotations

import shlex
import subprocess
from dataclasses import dataclass
from typing import Protocol

from attack.core.log import log


@dataclass
class Result:
    code: int
    out: str = ""
    err: str = ""

    @property
    def ok(self) -> bool:
        return self.code == 0


class Runner(Protocol):
    def run(self, argv: list[str], timeout: float | None = None) -> Result: ...


class SubprocessRunner:
    def run(self, argv: list[str], timeout: float | None = 60) -> Result:
        log.debug("exec: %s", shlex.join(argv))
        try:
            p = subprocess.run(
                argv, capture_output=True, text=True, timeout=timeout, encoding="utf-8",
                errors="replace",
            )
        except FileNotFoundError:
            return Result(127, "", f"{argv[0]}: not found")
        except subprocess.TimeoutExpired:
            return Result(124, "", f"timeout after {timeout}s")
        return Result(p.returncode, p.stdout, p.stderr)


class AdbClient:
    def __init__(self, runner: Runner | None = None, adb_path: str = "adb",
                 serial: str | None = None):
        self.runner = runner or SubprocessRunner()
        self.adb_path = adb_path
        self.serial = serial

    def for_serial(self, serial: str) -> AdbClient:
        return AdbClient(self.runner, self.adb_path, serial)

    def _base(self) -> list[str]:
        return [self.adb_path] + (["-s", self.serial] if self.serial else [])

    def adb(self, *args: str, timeout: float | None = 60) -> Result:
        return self.runner.run(self._base() + list(args), timeout)

    def shell(self, cmd: str, timeout: float | None = 60) -> Result:
        return self.adb("shell", cmd, timeout=timeout)

    def getprop(self, key: str) -> str:
        return self.shell(f"getprop {key}").out.strip()

    def pull(self, remote: str, local: str, timeout: float | None = 600) -> Result:
        return self.adb("pull", remote, local, timeout=timeout)

    def version(self) -> str | None:
        r = self.runner.run([self.adb_path, "version"], 15)
        return r.out.splitlines()[0] if r.ok and r.out else None
