"""Shared plumbing for the blog scripts: harvest Sentinel YAML, load schemas.

Every script takes ``--sentinel-repo PATH`` pointing at a local clone of
https://github.com/Azure/Azure-Sentinel and reads only from ``Solutions/``
and the schema fixtures under ``.script/``. Nothing is written into the clone.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import warnings
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path

import yaml

# Kustology warns when a schema column has a type KQL doesn't know and falls
# back to string. We normalize the common spellings below; the rest are noise.
warnings.filterwarnings("ignore", category=RuntimeWarning, module="kustology")

RULE_DIRS = re.compile(r"/(analytic rules|analytics rules)/", re.IGNORECASE)
HUNT_DIRS = re.compile(r"/hunting queries/", re.IGNORECASE)
CUSTOM_TABLES = Path(".script/tests/KqlvalidationsTests/CustomTables")

# Spellings found in the Sentinel CustomTables JSON -> KQL scalar types.
_TYPE_ALIASES = {
    "integer": "int", "int32": "int", "int64": "long", "bigint": "long",
    "double": "real", "float": "real", "boolean": "bool", "sbyte": "bool",
    "timestamp": "datetime", "timetamp": "datetime", "date/time": "datetime",
    "object": "dynamic",
}
_KQL_TYPES = {"string", "int", "long", "real", "bool", "datetime",
              "timespan", "dynamic", "guid", "decimal"}


@dataclass
class Detection:
    """One analytic rule or hunting query, as harvested from YAML."""

    path: Path
    solution: str
    kind: str  # "rule" or "hunt"
    query: str
    label: str  # path relative to Solutions/, for output
    meta: dict = field(repr=False)

    @property
    def name(self) -> str:
        return str(self.meta.get("name") or self.path.stem)

    @property
    def query_period(self) -> timedelta | None:
        return parse_period(self.meta.get("queryPeriod"))

    @property
    def query_frequency(self) -> timedelta | None:
        return parse_period(self.meta.get("queryFrequency"))


def cli(description: str) -> argparse.ArgumentParser:
    """Return an argument parser preloaded with ``--sentinel-repo``."""
    p = argparse.ArgumentParser(description=description)
    p.add_argument("--sentinel-repo", type=Path, required=True,
                   help="path to a local Azure-Sentinel clone")
    p.add_argument("--learn-docs", type=Path, default=None,
                   help="sparse clone of MicrosoftDocs/azure-monitor-docs (see learn_schemas.py)")
    return p


def sentinel_sha(repo: Path) -> str:
    """Return the clone's HEAD commit, so every number can be pinned to it."""
    out = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"],
                         capture_output=True, text=True, check=False)
    return out.stdout.strip() or "unknown"


def parse_period(value: object) -> timedelta | None:
    """Parse a Sentinel duration such as ``5h``, ``1D`` or ``1h10m``."""
    if value is None:
        return None
    parts = re.findall(r"(\d+)\s*([dhm])", str(value).lower())
    if not parts or "".join(n + u for n, u in parts) != re.sub(r"\s", "", str(value).lower()):
        return None
    units = {"d": "days", "h": "hours", "m": "minutes"}
    return sum((timedelta(**{units[u]: int(n)}) for n, u in parts), timedelta())


def iter_detections(repo: Path, *, rules: bool = True, hunts: bool = False) -> Iterator[Detection]:
    """Yield every analytic rule and/or hunting query under ``Solutions/``."""
    root = repo / "Solutions"
    for path in sorted(root.rglob("*.yaml")):
        posix = path.as_posix()
        if rules and RULE_DIRS.search(posix):
            kind = "rule"
        elif hunts and HUNT_DIRS.search(posix):
            kind = "hunt"
        else:
            continue
        try:
            meta = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (yaml.YAMLError, UnicodeDecodeError):
            continue
        if isinstance(meta, dict) and isinstance(meta.get("query"), str) and meta["query"].strip():
            solution = path.relative_to(root).parts[0]
            label = path.relative_to(root).as_posix()
            yield Detection(path, solution, kind, meta["query"], label, meta)


def normalize_type(raw: object) -> str:
    t = str(raw).strip().strip(",").lower()
    t = _TYPE_ALIASES.get(t, t)
    return t if t in _KQL_TYPES else "string"


def load_custom_tables(repo: Path) -> dict[str, dict[str, str]]:
    """Load the ``{table: {column: type}}`` schemas Sentinel's own KQL CI uses.

    These cover custom (``_CL``) and solution tables. Built-in tables such as
    SecurityEvent come from learn.microsoft.com; see ``learn_schemas.py``.
    """
    schemas: dict[str, dict[str, str]] = {}
    for path in sorted((repo / CUSTOM_TABLES).glob("*.json")):
        try:
            doc = json.loads(path.read_text(encoding="utf-8-sig"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            continue
        if not isinstance(doc, dict):
            continue
        doc = {k.lower(): v for k, v in doc.items()}
        name, props = doc.get("name"), doc.get("properties")
        if not isinstance(name, str) or not isinstance(props, list):
            continue
        columns = {}
        for prop in props:
            prop = {k.lower(): v for k, v in prop.items()} if isinstance(prop, dict) else {}
            if isinstance(prop.get("name"), str):
                columns[prop["name"]] = normalize_type(prop.get("type"))
        schemas[name] = columns
    return schemas

