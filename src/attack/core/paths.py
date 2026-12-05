"""Where ATTACK keeps its data. Override with ATTACK_DATA."""
from __future__ import annotations

import os
from pathlib import Path


def data_dir() -> Path:
    p = Path(os.environ.get("ATTACK_DATA") or Path.home() / ".attack-data")
    p.mkdir(parents=True, exist_ok=True)
    return p


def sub(name: str) -> Path:
    p = data_dir() / name
    p.mkdir(parents=True, exist_ok=True)
    return p


def safe_name(s: str) -> str:
    """Make a serial/model string safe as a path component (wireless serials contain ':')."""
    return "".join(c if c.isalnum() or c in "-_." else "_" for c in s)
