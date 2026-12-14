"""Sentinel deployment context -> contradiction-analyzer assumptions.

This is the only file that knows about rule YAML. The analyzer sees KQL
plus a mapping of source facts; nothing about Sentinel leaks into it.
"""

from __future__ import annotations

import sys
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import Detection  # noqa: E402
from contradictions import Assumption, Val  # noqa: E402

# The columns queryPeriod bounds: TimeGenerated everywhere, and Timestamp on
# the Defender XDR tables, where it tracks TimeGenerated.
TIME_COLUMNS = ("TimeGenerated", "Timestamp")


def query_period_assumptions(period: timedelta) -> dict[str, list[Assumption]]:
    """Every table row a scheduled rule sees is newer than `ago(queryPeriod)`.

    Strict `>`: a window that ends exactly at the horizon shares one instant
    with the rule's range, which is no data in practice.
    """
    ticks = int(period.total_seconds() * 10_000_000)
    label = f"queryPeriod {_fmt(period)}"
    return {"*": [Assumption(col, ">", Val("rel", -ticks), label) for col in TIME_COLUMNS]}


def assumptions_for(det: Detection) -> dict[str, list[Assumption]]:
    """Analytic rules with a queryPeriod get that fact; everything else gets none.

    NRT rules carry no queryPeriod, so they fall out here without a `kind` check.
    """
    if det.kind == "rule" and det.query_period is not None:
        return query_period_assumptions(det.query_period)
    return {}


def _fmt(td: timedelta) -> str:
    secs = int(td.total_seconds())
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if secs and secs % size == 0:
            return f"{secs // size}{unit}"
    return str(td)
