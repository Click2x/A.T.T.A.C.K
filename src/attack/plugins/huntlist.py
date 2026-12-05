"""Huntlist: packages we have opinions about. Bundled YAML + optional local YAML, matched by glob."""
from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from datetime import date
from importlib import resources
from pathlib import Path

import yaml

from attack.core.paths import data_dir

VERDICTS = ("suspect", "watch", "junk", "benign")
CONFIDENCE = ("high", "medium", "low")
WEIGHT = {"suspect": 10.0, "watch": 3.0, "junk": 0.5, "benign": 0.0}


@dataclass
class Entry:
    package: str  # exact name or glob (e.g. com.badsdk.*)
    verdict: str
    confidence: str = "low"
    summary: str = ""
    evidence: str = ""
    seen_on: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    origin: str = "bundled"

    def matches(self, pkg: str) -> bool:
        return fnmatch.fnmatchcase(pkg, self.package)


def parse(text: str, origin: str) -> list[Entry]:
    doc = yaml.safe_load(text) or {}
    out: list[Entry] = []
    for i, raw in enumerate(doc.get("entries", [])):
        if not isinstance(raw, dict) or "package" not in raw:
            raise ValueError(f"{origin}: entry {i} missing 'package'")
        if raw.get("verdict") not in VERDICTS:
            raise ValueError(f"{origin}: {raw['package']}: verdict must be one of {VERDICTS}")
        conf = raw.get("confidence", "low")
        if conf not in CONFIDENCE:
            raise ValueError(f"{origin}: {raw['package']}: confidence must be one of {CONFIDENCE}")
        out.append(Entry(raw["package"], raw["verdict"], conf, raw.get("summary", ""),
                         raw.get("evidence", ""), list(raw.get("seen_on", [])),
                         list(raw.get("sources", [])), origin))
    return out


def local_path() -> Path:
    return data_dir() / "huntlist.local.yaml"


def load(include_local: bool = True) -> list[Entry]:
    entries = parse(resources.files("attack.data").joinpath("huntlist.yaml").read_text("utf-8"),
                    "bundled")
    if include_local and local_path().exists():
        entries = parse(local_path().read_text("utf-8"), "local") + entries  # local wins
    return entries


def match(packages: set[str], entries: list[Entry]) -> list[tuple[str, Entry]]:
    """First matching entry per package (local entries come first, so they override)."""
    hits = []
    for p in sorted(packages):
        for e in entries:
            if e.matches(p):
                hits.append((p, e))
                break
    return hits


def add_local(package: str, verdict: str, confidence: str, summary: str,
              sources: list[str] | None = None) -> Path:
    if verdict not in VERDICTS or confidence not in CONFIDENCE:
        raise ValueError("bad verdict/confidence")
    p = local_path()
    doc = yaml.safe_load(p.read_text("utf-8")) if p.exists() else None
    doc = doc or {"version": 1, "entries": []}
    doc["entries"] = [e for e in doc["entries"] if e["package"] != package]
    doc["entries"].append({"package": package, "verdict": verdict, "confidence": confidence,
                           "summary": summary, "sources": sources or [],
                           "added": date.today().isoformat()})
    p.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return p


def import_names(text: str, source: str, verdict: str = "suspect") -> int:
    """Import package names from text/CSV (one per line or first column; # comments ok)."""
    n = 0
    for line in text.splitlines():
        name = line.split("#")[0].split(",")[0].strip()
        if name and all(c.isalnum() or c in "._*-" for c in name) and "." in name:
            add_local(name, verdict, "low", f"Imported from {source}", [source])
            n += 1
    return n
