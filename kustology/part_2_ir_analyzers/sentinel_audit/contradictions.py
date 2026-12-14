"""A structural-contradiction analyzer for KQL, with optional source assumptions.

A contradiction is a filter no row can pass (`x == "a" and x == "b"`,
`n > 5 and n < 3`, `between (ago(1d) .. ago(7d))`). The analyzer collects
facts about each column from consecutive `where`s, carries them through
`let`s and into joins, and checks them against each other.

Some contradictions only exist in a deployment. A Sentinel scheduled rule
reads only `queryPeriod` of data, so `between (ago(14d) .. ago(1d))` in a
rule with `queryPeriod: 1d` is empty, though the KQL alone is fine. The
query text doesn't carry that fact, so the caller passes it in, the same
way `parse()` takes a schema:

    contradiction_findings(ir, query,
        assumptions={"*": [Assumption("TimeGenerated", ">", ago_1d, "queryPeriod 1d")]})

Assumptions are seeded on rows leaving every table source (not functions,
watchlists or datatables). Findings that depend on one say so in
`extra["assumptions"]`, so "unsatisfiable" and "unsatisfiable in this
deployment" stay distinguishable.

An empty pipeline is then followed to where it is consumed: an inner join
against it is empty, `!in` against it is always true, and an empty main
pipeline means the rule can never fire.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field

from kustology.ir import (
    And, Between, BinOp, ColumnRef, DistinctOp, Exists, ExtendOp, FilterOp, Finding, FuncCall,
    FuncCallSource, JoinOp, LetRef, LetValueRef, LiteralExpr, LookupOp, Or, Pipeline, ProjectAwayOp,
    ProjectKeepOp, ProjectOp, ProjectRenameOp, ProjectReorderOp, SetMembership, SortOp,
    SummarizeOp, TableRef, TakeOp, ToScalarExpr, TopOp, UnionOp, find_all,
)

KEEPS_VALUES = (FilterOp, SortOp, TakeOp, TopOp, ProjectAwayOp, ProjectKeepOp,
                ProjectReorderOp, DistinctOp)
FLIP = {"<": ">", ">": "<", "<=": ">=", ">=": "<=", "==": "==", "!=": "!=", "=~": "=~", "!~": "!~"}
RANGED = ("num", "rel", "abs")
# A datetime equality window (`between (x .. x)`, `>= x and <= x`) is one
# instant. For a number that's just `== x`; for ingestion time it's no rows.
TIME_DOMS = ("rel", "abs")
# Join kinds whose output is empty when the right side is empty.
EMPTY_IF_RIGHT_EMPTY = {"inner", "innerunique", "leftsemi", "rightsemi", "rightouter", "rightanti"}


# ---------------------------------------------------------------- values

@dataclass(frozen=True)
class Val:
    """A resolved constant. `dom` keeps incomparable domains apart."""
    dom: str            # "str" | "num" | "bool" | "span" | "rel" (ticks from now) | "abs"
    v: object


def resolve(expr, lets) -> Val | None:
    """Literal, `let x = <constant>`, `ago()`/`now()` and +/- on time values."""
    if isinstance(expr, LetValueRef) and expr.name in lets:
        return resolve(lets[expr.name], lets)
    if isinstance(expr, LiteralExpr):
        k, v = expr.literal_kind, expr.value
        if k == "string" and isinstance(v, str):
            return Val("str", v)
        if k in ("long", "int", "real", "decimal") and isinstance(v, (int, float)) and not isinstance(v, bool):
            return Val("num", v)
        if k == "bool" and isinstance(v, bool):
            return Val("bool", v)
        if k == "timespan" and expr.ticks is not None:
            return Val("span", expr.ticks)
        if k == "datetime" and expr.ticks is not None:
            return Val("abs", expr.ticks)
    if isinstance(expr, FuncCall):
        if expr.name == "now" and not expr.args:
            return Val("rel", 0)
        if expr.name == "ago" and len(expr.args) == 1:
            span = resolve(expr.args[0], lets)
            return Val("rel", -span.v) if span and span.dom == "span" else None
    if isinstance(expr, BinOp) and expr.op in ("+", "-"):
        a, b = resolve(expr.left, lets), resolve(expr.right, lets)
        if not (a and b):
            return None
        sign = 1 if expr.op == "+" else -1
        if b.dom == "span" and a.dom in ("span", "rel", "abs"):
            return Val(a.dom, a.v + sign * b.v)
        if expr.op == "-" and a.dom == b.dom and a.dom in ("rel", "abs"):
            return Val("span", a.v - b.v)
    return None


def fmt(v: Val) -> str:
    if v.dom == "rel":
        return "now()" if v.v == 0 else f"ago({span_text(-v.v)})"
    if v.dom == "span":
        return span_text(v.v)
    return repr(v.v)


def span_text(ticks: int) -> str:
    secs = abs(ticks) // 10_000_000
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60), ("s", 1)):
        if secs and secs % size == 0:
            return f"{secs // size}{unit}"
    return f"{ticks}ticks"


# ---------------------------------------------------------------- facts

@dataclass(frozen=True)
class Assumption:
    """A fact the caller knows about every row of a source, e.g. queryPeriod."""
    column: str
    op: str             # ">", ">=", "<", "<=", "==", "!="
    value: Val
    label: str          # shown in findings: "queryPeriod 1d"


@dataclass(frozen=True)
class Src:
    """Where a fact came from: a predicate in the query, or an assumption."""
    text: str
    node: object = None     # IR node with a span, None for an assumption
    assumed: str | None = None


@dataclass
class Facts:
    """What holds on every row so far, for one compared expression."""
    eq: list = field(default_factory=list)       # (Val, case_sensitive, Src)
    ne: list = field(default_factory=list)
    ins: list = field(default_factory=list)      # (set[Val], case_sensitive, Src)
    notin: list = field(default_factory=list)
    lo: tuple | None = None                      # (Val, strict, Src)
    hi: tuple | None = None
    empty: tuple | None = None                   # (must_be_empty, Src)
    strops: list = field(default_factory=list)   # (op, term, Src)

    def tighten(self, side: str, bound: tuple) -> None:
        cur = getattr(self, side)
        if cur is None or cur[0].dom != bound[0].dom:
            setattr(self, side, bound)
            return
        better = bound[0].v > cur[0].v if side == "lo" else bound[0].v < cur[0].v
        if better or (bound[0].v == cur[0].v and bound[1] and not cur[1]):
            setattr(self, side, bound)

    def merge(self, other: "Facts") -> "Facts":
        m = Facts(self.eq + other.eq, self.ne + other.ne, self.ins + other.ins,
                  self.notin + other.notin, self.lo, self.hi, self.empty or other.empty,
                  self.strops + other.strops)
        for side in ("lo", "hi"):
            if getattr(other, side):
                m.tighten(side, getattr(other, side))
        return m


def same(a: Val, b: Val, cs: bool) -> bool:
    if a.dom != b.dom:
        return False
    if a.dom == "str" and not cs:
        return a.v.lower() == b.v.lower()
    return a.v == b.v


def in_set(v: Val, values, cs) -> bool:
    return any(same(v, w, cs) for w in values)


STRING_OPS = {"contains", "contains_cs", "startswith", "startswith_cs", "endswith",
              "endswith_cs", "has", "has_cs", "hasprefix", "hasprefix_cs", "hassuffix", "hassuffix_cs"}
STRING_OPS |= {"!" + o for o in STRING_OPS}


def satisfies(op: str, term: str, value: str) -> bool | None:
    """Does `value` pass `<col> op term`? None when it can't be decided."""
    neg, base = op.startswith("!"), op.lstrip("!")
    cs = base.endswith("_cs")
    base = base.removesuffix("_cs")
    v, t = (value, term) if cs else (value.lower(), term.lower())
    if base == "contains":
        ok = t in v
    elif base == "startswith":
        ok = v.startswith(t)
    elif base == "endswith":
        ok = v.endswith(t)
    elif t not in v:                 # has / hasprefix / hassuffix need the term as a substring
        ok = False
    elif base == "has" and re.search(rf"(?<![0-9a-z]){re.escape(t)}(?![0-9a-z])", v, 0 if cs else re.I):
        ok = True
    else:
        return None
    return (not ok) if neg else ok


def implies_negated(pos: tuple, neg: tuple) -> bool:
    """Every value passing `pos` fails `neg`: contains "a.exe" vs !contains ".exe"."""
    (pop, pt, _), (nop, nt, _) = pos, neg
    pbase, nbase = pop.removesuffix("_cs"), nop.lstrip("!").removesuffix("_cs")
    if pop.endswith("_cs") or not nop.endswith("_cs"):
        a, b = (pt, nt) if nop.endswith("_cs") else (pt.lower(), nt.lower())
    else:
        return False                 # case-insensitive positive vs case-sensitive negative
    if nbase == "contains":
        return pbase in ("contains", "startswith", "endswith", "has") and b in a
    if nbase == pbase == "startswith":
        return a.startswith(b)
    if nbase == pbase == "endswith":
        return a.endswith(b)
    if nbase == pbase == "has":
        return a == b
    return False


def conflicts(f: Facts) -> list[tuple[str, list[Src]]]:
    """Every pair of facts in `f` that no value can satisfy together."""
    out = []
    for i, (a, acs, at) in enumerate(f.eq):
        for b, bcs, bt in f.eq[i + 1:]:
            if a.dom == b.dom and not same(a, b, acs and bcs):
                out.append(("eq-vs-eq", [at, bt]))
        for b, bcs, bt in f.ne:
            if same(a, b, acs and bcs):
                out.append(("eq-vs-ne", [at, bt]))
        for vals, scs, st in f.ins:
            if vals and all(w.dom == a.dom for w in vals) and not in_set(a, vals, acs and scs):
                out.append(("eq-not-in-set", [at, st]))
        for vals, scs, st in f.notin:
            if in_set(a, vals, acs and scs):
                out.append(("eq-in-excluded-set", [at, st]))
        if a.dom in RANGED:
            if f.lo and f.lo[0].dom == a.dom and (a.v < f.lo[0].v or (a.v == f.lo[0].v and f.lo[1])):
                out.append(("eq-outside-range", [at, f.lo[2]]))
            if f.hi and f.hi[0].dom == a.dom and (a.v > f.hi[0].v or (a.v == f.hi[0].v and f.hi[1])):
                out.append(("eq-outside-range", [at, f.hi[2]]))
        if f.empty and f.empty[0] and a.dom == "str" and a.v != "":
            out.append(("empty-vs-value", [f.empty[1], at]))
        if f.empty and not f.empty[0] and a.dom == "str" and a.v == "":
            out.append(("notempty-vs-empty-string", [f.empty[1], at]))
    value_sets = [([a], at) for a, _, at in f.eq] + [(list(vals), st) for vals, _, st in f.ins]
    for vals, vt in value_sets:
        if all(v.dom == "str" for v in vals):
            for op, term, ot in f.strops:
                if all(satisfies(op, term, v.v) is False for v in vals):
                    out.append((f"value-fails-{op}", [vt, ot]))
    pos = [s for s in f.strops if not s[0].startswith("!")]
    for p_ in pos:
        for n_ in (s for s in f.strops if s[0].startswith("!")):
            if implies_negated(p_, n_):
                out.append(("strop-vs-negated", [p_[2], n_[2]]))
    starts = [s for s in pos if s[0] in ("startswith", "startswith_cs")]
    for i, (o1, a, t1) in enumerate(starts):
        for o2, b, t2 in starts[i + 1:]:
            x, y = (a, b) if o1.endswith("_cs") and o2.endswith("_cs") else (a.lower(), b.lower())
            if not (x.startswith(y) or y.startswith(x)):
                out.append(("disjoint-prefixes", [t1, t2]))
    for i, (s1, c1, t1) in enumerate(f.ins):
        for s2, c2, t2 in f.ins[i + 1:]:
            if not any(in_set(v, s2, c1 and c2) for v in s1):
                out.append(("disjoint-sets", [t1, t2]))
        for s2, c2, t2 in f.notin:
            if all(in_set(v, s2, c1 and c2) for v in s1):
                out.append(("set-fully-excluded", [t1, t2]))
    if f.lo and f.hi and f.lo[0].dom == f.hi[0].dom:
        (l, ls, lt), (h, hs, ht) = f.lo, f.hi
        if l.v > h.v or (l.v == h.v and (ls or hs)):
            out.append(("empty-range", [lt, ht] if lt != ht else [lt]))
        elif l.v == h.v and l.dom in TIME_DOMS:
            out.append(("zero-width-window", [lt, ht] if lt != ht else [lt]))
    return out


# ---------------------------------------------------------------- pipelines

@dataclass
class Cause:
    """Why a pipeline is empty, and what that emptiness goes on to break."""
    kind: str
    srcs: list[Src]
    effects: list[str] = field(default_factory=list)
    severity: str = "warning"


@dataclass
class End:
    """The state of rows leaving a pipeline."""
    facts: dict
    empty: str | None = None        # None | "empty" | "empty-agg" (one row of empty aggregates)
    cause: Cause | None = None
    seeded: frozenset = frozenset()  # assumption labels that hold on every row


def join_keys(op):
    """`on X` -> (X, X); `on $left.a == $right.b` -> (a, b)."""
    for e in op.on:
        if isinstance(e, ColumnRef):
            yield e.name, e.name
        elif isinstance(e, BinOp) and e.op == "==" and isinstance(e.left, ColumnRef) and isinstance(e.right, ColumnRef):
            left, right = (e.left, e.right) if e.left.join_side != "right" else (e.right, e.left)
            yield left.name, right.name


def conjuncts(pred):
    if isinstance(pred, And):
        for op in pred.operands:
            yield from conjuncts(op)
    else:
        yield pred


class Analyzer:
    def __init__(self, ir, query: str, assumptions: Mapping[str, list[Assumption]]):
        self.ir, self.query, self.assumptions = ir, query, assumptions
        self.lets = {b.name: b.rhs_expr for b in ir.let_bindings if b.rhs_expr is not None}
        self.let_pipes = {}
        for b in ir.let_bindings:
            if b.rhs_pipeline is not None:
                self.let_pipes[b.name] = b.rhs_pipeline
            elif isinstance(b.rhs_expr, ToScalarExpr) and b.rhs_expr.pipeline is not None:
                self.let_pipes[b.name] = b.rhs_expr.pipeline
        self.ends: dict[int, End] = {}
        self.causes: list[Cause] = []
        self.notes: list[Finding] = []

    # -- helpers
    def text(self, node) -> str:
        return " ".join(node.span.text(self.query).split())

    def key(self, expr) -> str | None:
        if not isinstance(expr, ColumnRef) and not any(True for _ in find_all(expr, ColumnRef)):
            return None
        return " ".join(expr.span.text(self.query).split())

    def let_end(self, name: str) -> End | None:
        pipe = self.let_pipes.get(name)
        return self.end(pipe) if pipe is not None else None

    def end(self, pipe: Pipeline) -> End:
        if id(pipe) not in self.ends:
            self.ends[id(pipe)] = End({})          # recursion guard
            self.ends[id(pipe)] = self.run(pipe)
        return self.ends[id(pipe)]

    def seed(self, facts, table: str) -> frozenset:
        labels = set()
        for sel in ("*", table):
            for a in self.assumptions.get(sel, []):
                f = facts.setdefault(a.column, Facts())
                src = Src(f"{a.column} {a.op} {fmt(a.value)}", None, a.label)
                if a.op in (">", ">="):
                    f.tighten("lo", (a.value, a.op == ">", src))
                elif a.op in ("<", "<="):
                    f.tighten("hi", (a.value, a.op == "<", src))
                elif a.op == "==":
                    f.eq.append((a.value, True, src))
                elif a.op == "!=":
                    f.ne.append((a.value, True, src))
                labels.add(a.label)
        return frozenset(labels)

    # -- one pipeline
    def run(self, pipe: Pipeline) -> End:
        facts: dict[str, Facts] = {}
        state = End(facts)
        src = pipe.source
        if isinstance(src, TableRef) and not src.is_wildcard:
            state.seeded = self.seed(facts, src.name)
        elif isinstance(src, FuncCallSource) and src.name == "table":   # table("X") / table(param)
            name = resolve(src.args[0], self.lets) if src.args else None
            state.seeded = self.seed(facts, name.v if name and name.dom == "str" else "")
        elif isinstance(src, LetRef) and (up := self.let_end(src.name)):
            for k, f in up.facts.items():
                facts[k] = Facts().merge(f)
            state.empty, state.cause, state.seeded = up.empty, up.cause, up.seeded
        for op in pipe.operators:
            if isinstance(op, FilterOp):
                self.filter(op, state)
            elif isinstance(op, SummarizeOp):
                if state.empty:
                    state.empty = "empty" if op.by else "empty-agg"
                facts.clear()
            elif isinstance(op, (JoinOp, LookupOp)):
                self.join(op, state)
                facts.clear()
            elif isinstance(op, UnionOp):
                self.union(op, state)
            elif isinstance(op, KEEPS_VALUES):
                continue
            elif isinstance(op, ExtendOp):
                self.forget(facts, {a.name for a in op.assignments})
            elif isinstance(op, (ProjectOp, ProjectRenameOp)):
                touched = {a.name for a in op.columns if hasattr(a, "expr")}
                touched |= {r.name for a in op.columns if hasattr(a, "expr") for r in find_all(a.expr, ColumnRef)}
                self.forget(facts, touched)
            else:
                facts.clear()
        return state

    @staticmethod
    def forget(facts, names: set[str]) -> None:
        for k in list(facts):
            if set(re.findall(r"\w+", k)) & names:
                del facts[k]

    def mark_empty(self, state: End, cause: Cause) -> None:
        if not state.empty:
            state.empty, state.cause = "empty", cause

    def filter(self, op: FilterOp, state: End) -> None:
        facts = state.facts
        for atom in conjuncts(op.predicate):
            self.add_atom(atom, state)
        for o in find_all(op.predicate, Or):
            for kind, srcs in self.tautologies(o):
                self.causes.append(Cause(kind, srcs, ["the filter keeps every row"], "warning"))
        if state.empty:
            return
        for f in facts.values():
            for kind, srcs in conflicts(f):
                cause = self.cause_for(kind, srcs)
                self.mark_empty(state, cause)

    def cause_for(self, kind, srcs) -> Cause:
        for c in self.causes:
            if c.kind == kind and c.srcs == srcs:
                return c
        c = Cause(kind, srcs)
        self.causes.append(c)
        return c

    def add_atom(self, atom, state: End) -> None:
        facts, t = state.facts, Src(self.text(atom), atom)
        if isinstance(atom, BinOp) and atom.op in STRING_OPS:
            term = resolve(atom.right, self.lets)
            if term and term.dom == "str" and term.v and (k := self.key(atom.left)):
                facts.setdefault(k, Facts()).strops.append((atom.op, term.v, t))
        elif isinstance(atom, BinOp) and atom.op in FLIP:
            left, right, op = atom.left, atom.right, atom.op
            lv, rv = resolve(left, self.lets), resolve(right, self.lets)
            if lv and not rv:
                left, right, op, rv = right, left, FLIP[op], lv
            if rv is None or (k := self.key(left)) is None:
                return
            f = facts.setdefault(k, Facts())
            cs = op not in ("=~", "!~")
            if op in ("==", "=~"):
                f.eq.append((rv, cs, t))
            elif op in ("!=", "!~"):
                f.ne.append((rv, cs, t))
            elif rv.dom in RANGED:
                side = "lo" if op[0] == ">" else "hi"
                self.check_redundant(f, side, rv, None, t, k)
                f.tighten(side, (rv, op in ("<", ">"), t))
        elif isinstance(atom, Between) and atom.polarity == "inclusion":
            lo, hi = resolve(atom.low, self.lets), resolve(atom.high, self.lets)
            if lo and hi and lo.dom == hi.dom and lo.dom in RANGED and (k := self.key(atom.target)):
                f = facts.setdefault(k, Facts())
                if lo.v > hi.v:                    # the range itself is empty
                    f.lo, f.hi = (lo, False, t), (hi, False, t)
                    return
                if lo.v == hi.v and lo.dom in TIME_DOMS:  # one instant: no rows in practice
                    self.mark_empty(state, self.cause_for("zero-width-window", [t]))
                    return
                self.check_redundant(f, "lo", lo, hi, t, k)
                f.tighten("lo", (lo, False, t))
                f.tighten("hi", (hi, False, t))
        elif isinstance(atom, SetMembership) and atom.op in ("in", "in~", "!in", "!in~"):
            if self.empty_baseline(atom, state):
                return
            vals = [resolve(v, self.lets) for v in atom.values]
            if vals and all(vals) and (k := self.key(atom.column)):
                entry = (set(vals), atom.op in ("in", "!in"), t)
                f = facts.setdefault(k, Facts())
                (f.ins if atom.polarity == "inclusion" else f.notin).append(entry)
        elif isinstance(atom, Exists) and atom.op in ("isempty", "isnotempty") and (k := self.key(atom.target)):
            facts.setdefault(k, Facts()).empty = (atom.op == "isempty", t)
        elif isinstance(atom, Or) and (as_set := self.or_as_set(atom)):
            k, vals, cs = as_set
            facts.setdefault(k, Facts()).ins.append((vals, cs, t))

    def check_redundant(self, f: Facts, side: str, bound: Val, upper: Val | None, src: Src, key: str):
        """An explicit lower bound looser than an *assumed* one: clipped or a no-op."""
        cur = f.lo if side == "lo" else None
        if not (cur and cur[2].assumed and cur[0].dom == bound.dom and bound.v < cur[0].v):
            return
        label, floor = cur[2].assumed, cur[0]
        if upper is not None and upper.v <= floor.v:
            return                                  # an empty window: conflicts() reports it
        if upper is not None and upper.v != 0:
            seen, asked = upper.v - floor.v, upper.v - bound.v
            self.notes.append(Finding(
                rule_id="contradiction.window_clipped", severity="warning", span=src.node.span,
                message=f"`{src.text}` is clipped by {label}: only {span_text(seen)} "
                        f"of the {span_text(asked)} window is visible.",
                extra={"assumptions": [label], "column": key}))
        else:
            self.notes.append(Finding(
                rule_id="contradiction.implied_by_assumption", severity="info", span=src.node.span,
                message=f"`{src.text}` asks for more than {label} provides; the filter is a no-op.",
                extra={"assumptions": [label], "column": key}))

    def empty_baseline(self, atom: SetMembership, state: End) -> bool:
        """`x in (L)` / `x !in (L)` where the let `L` is always empty."""
        for v in atom.values:
            names = {n.name for n in find_all(v, (LetRef, LetValueRef))} | (
                {v.name} if isinstance(v, (LetRef, LetValueRef)) else set())
            for name in names:
                up = self.let_end(name)
                if up and up.empty and up.cause:
                    if atom.polarity == "exclusion":
                        up.cause.effects.append(f"`{atom.op}` against it is always true: every value looks new")
                        up.cause.severity = "error"
                    else:
                        up.cause.effects.append(f"`{atom.op}` against it is always false")
                        self.mark_empty(state, up.cause)
                    return True
        return False

    def join(self, op, state: End) -> None:
        right = self.end(op.right)
        if isinstance(op, JoinOp) and (op.join_kind or "innerunique") in EMPTY_IF_RIGHT_EMPTY:
            for lk, rk in join_keys(op):              # keys filtered to disjoint values
                if lk in state.facts and rk in right.facts:
                    for kind, srcs in conflicts(state.facts[lk].merge(right.facts[rk])):
                        cause = self.cause_for(kind, srcs)
                        cause.effects.append(f"the `join kind={op.join_kind or 'innerunique'}` keys can never match")
                        self.mark_empty(state, cause)
        if not (right.empty and right.cause):
            return
        if isinstance(op, LookupOp):
            right.cause.effects.append("`lookup` against it adds nothing: every row passes unenriched")
            return
        kind = op.join_kind or "innerunique"
        if kind in EMPTY_IF_RIGHT_EMPTY:
            right.cause.effects.append(f"`join kind={kind}` against it returns nothing")
            self.mark_empty(state, right.cause)
        elif kind in ("leftanti", "leftouter"):
            right.cause.effects.append(f"`join kind={kind}` against it lets every row through: "
                                       "\"new\" or \"rare\" means \"any\"")
            right.cause.severity = "error"

    def union(self, op: UnionOp, state: End) -> None:
        branches = [self.end(p) for p in op.pipelines]
        state.facts.clear()
        if branches and all(b.empty for b in branches):
            self.mark_empty(state, branches[0].cause)
        common = frozenset.intersection(*(b.seeded for b in branches)) if branches else frozenset()
        if common:                                  # every branch is a seeded table
            state.seeded = self.seed(state.facts, "") & common

    def or_as_set(self, node: Or):
        """`x == a or x == b` -> (x, {a, b}, case_sensitive); None for any other shape."""
        keys, vals, cs = set(), set(), True
        for op in node.operands:
            if not (isinstance(op, BinOp) and op.op in ("==", "=~")):
                return None
            v = resolve(op.right, self.lets)
            if v is None or (k := self.key(op.left)) is None:
                return None
            keys.add(k), vals.add(v)
            cs &= op.op == "=="
        return (keys.pop(), vals, cs) if len(keys) == 1 else None

    def tautologies(self, node: Or):
        """`x != a or x != b` (a != b) is always true: almost always a typo for `and`."""
        by_key = defaultdict(list)
        for op in node.operands:
            if isinstance(op, BinOp) and op.op in ("!=", "!~"):
                v = resolve(op.right, self.lets)
                if v is not None and (k := self.key(op.left)):
                    by_key[k].append((v, op.op == "!=", Src(self.text(op), op)))
        for items in by_key.values():
            for i, (a, acs, at) in enumerate(items):
                for b, bcs, bt in items[i + 1:]:
                    if a.dom == b.dom and not same(a, b, acs and bcs):
                        yield "ne-or-ne-tautology", [at, bt]

    # -- whole query
    def findings(self) -> list[Finding]:
        main = self.ir.main_pipeline
        if main is not None:
            end = self.end(main)
            if end.empty == "empty" and end.cause:
                end.cause.effects.append("the main pipeline is empty: the rule can never fire")
                end.cause.severity = "error"
        for pipe in find_all(self.ir, Pipeline):
            self.end(pipe)
        out = []
        for c in self.causes:
            assumed = sorted({s.assumed for s in c.srcs if s.assumed})
            node = next((s.node for s in c.srcs if s.node is not None), None)
            what = " and ".join(f"`{s.text}`" + (f" ({s.assumed})" if s.assumed else "") for s in c.srcs)
            msg = f"{c.kind}: {what} can't both hold"
            if c.kind == "zero-width-window":
                msg = f"{what} is a single instant: it matches no rows"
            if c.kind == "ne-or-ne-tautology":
                msg = f"{what}: one side is always true, so the filter keeps every row (`and` intended?)"
            if c.effects and c.kind != "ne-or-ne-tautology":
                msg += "; " + "; ".join(dict.fromkeys(c.effects))
            out.append(Finding(
                rule_id="contradiction.context" if assumed else "contradiction." + c.kind,
                severity="error" if assumed else c.severity,
                span=node.span if node is not None else None,
                message=msg + ".",
                extra={"kind": c.kind, "assumptions": assumed, "effects": list(dict.fromkeys(c.effects))}))
        return out + self.notes


def contradiction_findings(ir, query: str, assumptions: Mapping[str, list[Assumption]] | None = None
                           ) -> Iterable[Finding]:
    """Structural contradictions in `ir`, optionally under source `assumptions`."""
    return Analyzer(ir, query, assumptions or {}).findings()
