"""Lint Sentinel rule YAML in CI: one analyzer list, GitHub annotations, non-zero exit on errors.

    python kustology/part_2_ir_analyzers/sentinel_audit/ci_example/lint_rules.py path/to/rule.yaml [...]

Wire it up as a pre-commit hook (see .pre-commit-config.yaml) or a GitHub
Action step (see lint-rules.yml). Each analyzer is a plain function from
``QueryIR`` to ``Finding``s; adding a rule means appending to ``analyzers``.
"""

from __future__ import annotations

import sys
from functools import partial
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import parse_period  # noqa: E402
from contradictions import contradiction_findings  # noqa: E402
from sentinel_context import query_period_assumptions  # noqa: E402

from kustology import parse  # noqa: E402
from kustology.ir import BinOp, Finding, LiteralExpr, QueryIR, find_all  # noqa: E402


def contains_where_has_would_do(ir: QueryIR):
    """``contains`` is an unindexed substring scan; ``has`` uses the term index."""
    for node in find_all(ir, BinOp):
        if node.op in ("contains", "contains_cs") and isinstance(node.right, LiteralExpr):
            yield Finding(rule_id="perf.contains_vs_has", severity="info", span=node.span,
                          message=f"`{node.op}` scans; prefer `has` for whole terms.")


def query_node(text: str):
    """The YAML scalar node holding ``query``, for its position and style."""
    root = yaml.compose(text)
    for key, value in getattr(root, "value", []):
        if getattr(key, "value", None) == "query":
            return value
    return None


def file_line(text: str, node, query: str, offset: int) -> int:
    """Map a character offset in the parsed query back to a 1-based file line."""
    if node is None:
        return 1
    if node.style == "|":  # literal block: query lines are file lines, one for one
        return node.start_mark.line + 2 + query[:offset].count("\n")
    needle = query[offset:].split("\n", 1)[0].strip()[:40]
    lines = text.splitlines()
    for n in range(node.start_mark.line, min(node.end_mark.line + 1, len(lines))):
        if needle and needle in lines[n]:
            return n + 1
    return node.start_mark.line + 1


def lint(path: Path) -> list[tuple[Finding, int]]:
    text = path.read_text(encoding="utf-8")
    try:
        meta = yaml.safe_load(text)
        node = query_node(text)
    except yaml.YAMLError as e:
        mark = getattr(e, "problem_mark", None)
        return [(Finding(rule_id="yaml.parse_error", severity="error", message=str(e).splitlines()[0]),
                 mark.line + 1 if mark else 1)]
    query = meta.get("query") if isinstance(meta, dict) else None
    if not isinstance(query, str):
        return []
    result = parse(query)
    findings = [Finding(rule_id=f"kusto.{d['code']}", severity="error", message=d["message"],
                        span={"text_start": d["start"], "width": d["length"]})
                for d in result.diagnostics if d["severity"] == "Error"]
    period = parse_period(meta.get("queryPeriod"))
    assumptions = query_period_assumptions(period) if period is not None else {}
    analyzers = [
        partial(contradiction_findings, query=query, assumptions=assumptions),
        contains_where_has_would_do,
    ]
    ir = result.to_ir()
    findings += [f for analyzer in analyzers for f in analyzer(ir)]
    return [(f, file_line(text, node, query, f.span.text_start if f.span else 0)) for f in findings]


def main(paths: list[str]) -> int:
    level = {"error": "error", "warning": "warning", "info": "notice"}
    failed = False
    for name in paths:
        for f, line in lint(Path(name)):
            print(f"::{level[f.severity]} file={name},line={line},title={f.rule_id}::{f.message}")
            failed |= f.severity == "error"
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
