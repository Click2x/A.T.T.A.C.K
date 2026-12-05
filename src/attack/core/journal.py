"""Append-only undo journal (JSONL), one per device serial. Written BEFORE a change is made."""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from attack.core.paths import safe_name, sub


def journal_path(serial: str) -> Path:
    return sub("journal") / f"{safe_name(serial)}.jsonl"


def record(serial: str, action: str, package: str, **extra) -> dict:
    """action: uninstall_user0 | disable_user. Recorded as 'pending'; call mark() after success."""
    entry = {
        "ts": datetime.now().isoformat(timespec="seconds"),
        "action": action,
        "package": package,
        "status": "pending",
        **extra,
    }
    with journal_path(serial).open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")
    return entry


def mark(serial: str, package: str, action: str, status: str) -> None:
    """Append a status line (applied/failed/undone). Latest line per (package, action) wins."""
    with journal_path(serial).open("a", encoding="utf-8") as f:
        f.write(
            json.dumps(
                {
                    "ts": datetime.now().isoformat(timespec="seconds"),
                    "action": action,
                    "package": package,
                    "status": status,
                }
            )
            + "\n"
        )


def load(serial: str) -> list[dict]:
    p = journal_path(serial)
    if not p.exists():
        return []
    return [json.loads(line) for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]


def active(serial: str) -> list[dict]:
    """Packages currently removed/disabled by us (latest status == applied)."""
    latest: dict[tuple[str, str], dict] = {}
    for e in load(serial):
        latest[(e["package"], e["action"])] = e
    return [e for e in latest.values() if e["status"] == "applied"]
