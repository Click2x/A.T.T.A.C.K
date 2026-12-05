"""File + console logging. Every run logs to <data>/logs/attack-YYYYMMDD.log."""
from __future__ import annotations

import logging
from datetime import datetime

from attack.core.paths import sub

log = logging.getLogger("attack")
_configured = False


def setup(verbose: bool = False) -> None:
    global _configured
    if _configured:
        return
    _configured = True
    log.setLevel(logging.DEBUG)
    fh = logging.FileHandler(sub("logs") / f"attack-{datetime.now():%Y%m%d}.log", encoding="utf-8")
    fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    fh.setLevel(logging.DEBUG)
    log.addHandler(fh)
