"""Schemas and tier flags for built-in tables, from the learn.microsoft.com sources.

The Azure Monitor table reference (learn.microsoft.com/azure/azure-monitor/
reference/tables/<table>) is generated from markdown that is public on
GitHub. Fetch only that directory:

    git clone --depth 1 --filter=blob:none --sparse \\
        https://github.com/MicrosoftDocs/azure-monitor-docs.git
    git -C azure-monitor-docs sparse-checkout set articles/azure-monitor/reference/tables

Each page carries a ``## Columns`` table and a ``## Table attributes`` table
whose flags (Basic, Auxiliary / Lake, DCR workspace transformation) say
which cost levers a table supports.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from common import load_custom_tables, normalize_type

TABLES_DIR = Path("articles/azure-monitor/reference/tables")
_TITLE = re.compile(r"^title:\s*[\"']?Azure Monitor Logs reference\s*[-\u2013\u2014]\s*(\w+)[\"']?\s*$", re.MULTILINE)
_ROW = re.compile(r"^\|\s*([^|]+?)\s*\|\s*([^|]+?)\s*\|")


@dataclass
class TableInfo:
    name: str
    columns: dict[str, str]
    attributes: dict[str, str] = field(default_factory=dict)

    def supports(self, attribute: str) -> bool:
        """``supports("DCR workspace transformation")`` -> True/False."""
        for key, value in self.attributes.items():
            if attribute.lower() in key.lower():
                return value.strip().lower().startswith("yes")
        return False


def _section(text: str, heading: str) -> list[tuple[str, str]]:
    """Return the first two cells of each row of the table under ``## heading``."""
    m = re.search(rf"^## {re.escape(heading)}\s*$(.*?)(?=^## |\Z)", text, re.MULTILINE | re.DOTALL)
    if not m:
        return []
    rows = []
    for line in m.group(1).splitlines():
        row = _ROW.match(line)
        if row and not set(row.group(1)) <= set("-: "):
            rows.append((row.group(1).replace("\\_", "_").replace("*", "").strip(), row.group(2)))
    return rows[1:]  # drop the header row


def load_learn_tables(docs_repo: Path) -> dict[str, TableInfo]:
    """Parse every table reference page under ``docs_repo``."""
    tables: dict[str, TableInfo] = {}
    for path in sorted((docs_repo / TABLES_DIR).glob("*.md")):
        text = path.read_text(encoding="utf-8")
        title = _TITLE.search(text)
        columns = {c: normalize_type(t) for c, t in _section(text, "Columns")}
        if title and columns:
            attributes = dict(_section(text, "Table attributes"))
            tables[title.group(1)] = TableInfo(title.group(1), columns, attributes)
    return tables


def load_all_schemas(sentinel_repo: Path, docs_repo: Path | None) -> tuple[dict[str, dict[str, str]], dict[str, TableInfo]]:
    """Merge Sentinel's CustomTables with learn.microsoft.com; learn wins on conflicts.

    A CustomTables file is keyed by the ``Name`` it declares, not its file
    name, and at least one (``ThreatIntelligenceIndicator.json``) declares
    a different table, so the built-ins have to come from learn.
    """
    schemas = load_custom_tables(sentinel_repo)
    info = load_learn_tables(docs_repo) if docs_repo else {}
    schemas.update({name: t.columns for name, t in info.items()})
    return schemas, info
