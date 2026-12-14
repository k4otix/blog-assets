"""A lookback analyzer: flag time windows a scheduled rule can never see.

A Sentinel scheduled rule only gets ``queryPeriod`` worth of data, whatever
its KQL asks for. ``where TimeGenerated between (ago(14d) .. ago(1d))`` in a
rule with ``queryPeriod: 1d`` is not a 14-day baseline; it is an empty table.
Every table the rule reads is clipped the same way, including the right
side of a join, which is exactly where baselines usually live.

The analyzer follows kustology's analyzer contract (``QueryIR`` in,
``Finding``s out), with the rule's ``queryPeriod`` bound in by ``partial``.
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import timedelta

from kustology.ir import (
    Between,
    BinOp,
    ColumnRef,
    Finding,
    FuncCall,
    KustoType,
    JoinOp,
    LetRef,
    LetValueRef,
    LiteralExpr,
    LookupOp,
    QueryIR,
    SetMembership,
    UnionOp,
    find_all,
)

NOW = timedelta(0)


class Unresolved(Exception):
    """The expression isn't a constant offset from now."""


def offset(expr, env: dict[str, timedelta]) -> timedelta:
    """Return a datetime's offset from now (negative = past) or a timespan's length.

    Adapted from kustology's ``examples/lookback_window.py``. ``result_type``
    keeps ``ago(2h)`` (a datetime) and ``2h`` (a timespan) apart, even
    when both arrive through ``let`` names.
    """
    if isinstance(expr, LiteralExpr) and expr.result_type is KustoType.TIMESPAN:
        return timedelta(microseconds=expr.ticks // 10)
    if isinstance(expr, FuncCall) and expr.name == "ago" and len(expr.args) == 1:
        return -offset(expr.args[0], env)
    if isinstance(expr, FuncCall) and expr.name == "now" and not expr.args:
        return NOW
    if isinstance(expr, LetValueRef) and expr.name in env:
        return env[expr.name]
    if isinstance(expr, BinOp) and expr.op in ("+", "-"):
        left, right = offset(expr.left, env), offset(expr.right, env)
        return left + right if expr.op == "+" else left - right
    raise Unresolved(getattr(expr, "kind", type(expr).__name__))


def let_offsets(ir: QueryIR) -> dict[str, timedelta]:
    """Resolve every ``let`` that names a constant datetime or timespan."""
    env: dict[str, timedelta] = {}
    for binding in ir.let_bindings:
        rhs = getattr(binding, "rhs_expr", None)
        if rhs is None or rhs.result_type not in (KustoType.DATETIME, KustoType.TIMESPAN):
            continue
        try:
            env[binding.name] = offset(rhs, env)
        except Unresolved:
            pass
    return env


# The columns queryPeriod bounds: TimeGenerated everywhere, and Timestamp on
# the Defender XDR tables, where it tracks TimeGenerated. A filter on any
# other datetime (StartTime, LastSeen, ...) is a legitimate field filter.
TIME_COLUMNS = {"TimeGenerated", "Timestamp"}


def _is_time_column(node) -> bool:
    return isinstance(node, ColumnRef) and node.name in TIME_COLUMNS


def time_windows(ir: QueryIR):
    """Yield ``(node, oldest, newest)`` for every constant filter on the ingestion time.

    Offsets are negative timedeltas. ``newest`` is ``NOW`` for an open-ended
    ``TimeGenerated > ago(x)``; ``oldest`` is ``None`` for an upper bound
    alone (``TimeGenerated < ago(x)``). ``!between`` keeps everything
    *outside* the range, so it isn't a window and is skipped. ``find_all``
    reaches every ``let`` body, join and subquery, not just the main pipeline.
    """
    env = let_offsets(ir)
    for node in find_all(ir, Between):
        if _is_time_column(node.target) and node.polarity != "exclusion":
            try:
                yield node, offset(node.low, env), offset(node.high, env)
            except Unresolved:
                pass
    lower = {">": "left", ">=": "left", "<": "right", "<=": "right"}  # side the column is on
    for node in find_all(ir, BinOp):
        if node.op not in lower:
            continue
        column_on = "left" if _is_time_column(node.left) else "right" if _is_time_column(node.right) else None
        if column_on is None:
            continue
        bound = node.right if column_on == "left" else node.left
        if bound.result_type is not KustoType.DATETIME:
            continue
        try:
            at = offset(bound, env)
        except Unresolved:
            continue
        if lower[node.op] == column_on:   # TimeGenerated > x  /  x < TimeGenerated
            yield node, at, NOW
        else:                             # TimeGenerated < x  /  x > TimeGenerated
            yield node, None, at


# Join kinds whose output is empty when the right side is empty.
_EMPTY_IF_RIGHT_EMPTY = {"inner", "innerunique", "leftsemi", "rightsemi", "rightouter", "rightanti"}


def _names(node) -> set[str]:
    """Names of the ``let`` tables a node reads: ``LetRef`` sources and ``LetValueRef``s."""
    return {n.name for n in find_all(node, (LetRef, LetValueRef))}


def _contains(root, node) -> bool:
    return any(n is node for n in find_all(root, type(node)))


def _join_impact(op) -> str | None:
    """What an empty right side does to a join or lookup."""
    if isinstance(op, LookupOp):
        return "`lookup` against an empty baseline adds nothing: every row passes unenriched"
    kind = op.join_kind or "innerunique"  # KQL's default join flavour
    if kind in _EMPTY_IF_RIGHT_EMPTY:
        return f"`join kind={kind}` against it returns nothing: the rule can never fire"
    if kind in ("leftanti", "leftouter"):
        return (f"`join kind={kind}` against an empty baseline lets every row "
                "through: \"new\" or \"rare\" means \"any\"")
    return None


def impact(ir: QueryIR, window) -> str | None:
    """Describe what an always-empty window does to the rule's output.

    Finds where the window lives: in a ``let`` (followed through any other
    ``let`` built from it), inline on the right side of a join, or directly
    in the main pipeline. Then it looks at how the query consumes that data.
    """
    tainted = {b.name for b in ir.let_bindings if _contains(b, window)}
    for b in ir.let_bindings:  # let Y = X | ... inherits X's emptiness
        if b.name not in tainted and _names(b) & tainted:
            tainted.add(b.name)
    if any(_contains(u, window) for u in find_all(ir, UnionOp)):
        return None  # other union branches may still produce rows
    joins = list(find_all(ir, (JoinOp, LookupOp)))
    if not tainted:
        for op in joins:
            if _contains(op.right, window):
                return _join_impact(op)
        if _contains(ir.main_pipeline, window):
            return "the main pipeline filters every row away: the rule can never fire"
        return None
    for op in joins:
        if _names(op.right) & tainted:
            return _join_impact(op)
    for node in find_all(ir, SetMembership):
        if any(_names(v) & tainted for v in node.values):
            if node.polarity == "exclusion":
                return f"`{node.op}` against an empty baseline is always true: every value looks new"
            return f"`{node.op}` against an empty baseline is always false: the filter drops every row"
    return None


def _fmt(td: timedelta) -> str:
    secs = int(abs(td).total_seconds())
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if secs and secs % size == 0:
            return f"{secs // size}{unit}"
    return str(abs(td))


def lookback_findings(ir: QueryIR, query_period: timedelta) -> Iterable[Finding]:
    """Flag time windows that reach past ``query_period``, graded by impact."""
    horizon = -query_period
    for node, oldest, newest in time_windows(ir):
        if oldest is None:  # upper bound only: dead if it ends before the horizon
            if newest > horizon:
                continue
        elif oldest >= horizon:
            continue
        window = f"{_fmt(oldest) if oldest is not None else ''}..{_fmt(newest) if newest else 'now'}"
        extra = {"window": window, "query_period": _fmt(query_period)}
        if newest <= horizon:
            why = impact(ir, node)
            if why:
                extra["impact"] = why
            yield Finding(
                rule_id="lookback.window_outside_query_period",
                severity="error",
                span=node.span,
                message=f"Window {window} lies entirely before the "
                        f"{_fmt(query_period)} queryPeriod: it always reads zero rows"
                        + (f"; {why}." if why else "."),
                extra=extra,
            )
        elif newest != NOW:
            seen = newest - horizon
            yield Finding(
                rule_id="lookback.window_truncated",
                severity="warning",
                span=node.span,
                message=f"Window {window} is clipped by the {_fmt(query_period)} "
                        f"queryPeriod: only {_fmt(seen)} of {_fmt(newest - oldest)} is visible.",
                extra=extra,
            )
        else:
            yield Finding(
                rule_id="lookback.filter_wider_than_query_period",
                severity="info",
                span=node.span,
                message=f"Filter asks for {_fmt(oldest)} but the rule only sees "
                        f"{_fmt(query_period)}; the filter is a no-op and misleads readers.",
                extra=extra,
            )
