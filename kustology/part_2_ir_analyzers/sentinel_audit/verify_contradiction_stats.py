"""Verify the three negative-result sanity checks against the Sentinel catalog.

1. Predicate coverage: share of all `where` conjuncts that `contradictions.py`
   turns into facts (reported for rules+hunts and for all queries incl. parsers).
2. Positive control: strip trailing `;` and append `| where ControlCol == "a"
   | where ControlCol == "b"` to every analytic rule, counting detections and
   explaining every miss.
3. Regex cross-check: scan all queries for literal `col == a and col == b`
   (case-sensitive column name, since KQL identifiers are case-sensitive).

    python kustology/part_2_ir_analyzers/sentinel_audit/verify_contradiction_stats.py --sentinel-repo ~/src/Azure-Sentinel
"""

from __future__ import annotations

import re
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from common import cli, iter_detections, sentinel_sha  # noqa: E402
from contradictions import Analyzer, End, Facts, contradiction_findings, conjuncts  # noqa: E402
from run_contradictions import load_parsers  # noqa: E402

from kustology import parse  # noqa: E402
from kustology.ir import FilterOp, Or, find_all  # noqa: E402


def atom_handled(analyzer: Analyzer, atom) -> bool:
    """True when `contradictions.Analyzer` extracts a fact or tautology from `atom`."""
    facts: dict[str, Facts] = {}
    state = End(facts)
    analyzer.add_atom(atom, state)
    if state.empty:
        return True
    if any(
        f.eq or f.ne or f.ins or f.notin or f.lo or f.hi or f.empty or f.strops
        for f in facts.values()
    ):
        return True
    if isinstance(atom, Or) and any(True for _ in analyzer.tautologies(atom)):
        return True
    return False


def measure_coverage(items) -> tuple[int, int, Counter[str]]:
    total = 0
    handled = 0
    unhandled: Counter[str] = Counter()
    for _, _, query in items:
        ir = parse(query).to_ir()
        an = Analyzer(ir, query, {})
        for op in find_all(ir, FilterOp):
            for atom in conjuncts(op.predicate):
                total += 1
                if atom_handled(an, atom):
                    handled += 1
                else:
                    unhandled[type(atom).__name__] += 1
    return handled, total, unhandled


def main() -> None:
    args = cli(__doc__).parse_args()
    dets = list(iter_detections(args.sentinel_repo, rules=True, hunts=True))
    rules = [d for d in dets if d.kind == "rule"]
    parsers = list(load_parsers(args.sentinel_repo))
    det_items = [(d.kind, d.label, d.query) for d in dets]
    all_items = det_items + [("parser", p.label, p.query) for p in parsers]

    print(f"Azure-Sentinel @ {sentinel_sha(args.sentinel_repo)[:8]}; "
          f"{len(all_items)} queries ({len(rules)} rules, {len(dets) - len(rules)} hunts, {len(parsers)} parsers)\n")

    for scope, subset in (("rules+hunts", det_items), ("all (incl. parsers)", all_items)):
        h, t, un = measure_coverage(subset)
        print(f"1. Coverage [{scope}]: {h}/{t} filter predicates understood ({100.0 * h / t:.1f}%)")
        print(f"   top unhandled: {un.most_common(6)}")
    print()

    suffix = '\n| where ControlCol == "a"\n| where ControlCol == "b"'
    detected = 0
    misses = []
    for d in rules:
        mutated = d.query.rstrip().rstrip(";") + suffix
        ir = parse(mutated).to_ir()
        findings = list(contradiction_findings(ir, mutated))
        if any(f.extra.get("kind") == "eq-vs-eq" and "ControlCol" in f.message for f in findings):
            detected += 1
        else:
            tail = repr(d.query.rstrip()[-70:])
            misses.append((d.label, [(f.rule_id, f.extra.get("kind")) for f in findings], tail))
    print(f"2. Positive control: detected in {detected}/{len(rules)} analytic rules ({len(misses)} misses)")
    for label, fs, tail in misses:
        print(f"   miss: {label}")
        print(f"         findings={fs}  tail={tail}")
    print()

    pat_exact = re.compile(
        r"""\b([A-Za-z_]\w*)\s*==~?\s*(['"])([^'"]+)\2\s+[aA][nN][dD]\s+\1\s*==~?\s*(['"])([^'"]+)\4"""
    )
    pat_naive = re.compile(
        r"""([A-Za-z_]\w*)\s*==~?\s*(['"])([^'"]+)\2\s+[aA][nN][dD]\s+\1\s*==~?\s*(['"])([^'"]+)\4"""
    )
    exact_hits = []
    naive_hits = []
    for kind, label, query in all_items:
        for m in pat_exact.finditer(query):
            if m.group(3).lower() != m.group(5).lower():
                exact_hits.append((kind, label, m.group(0)))
        for m in pat_naive.finditer(query):
            if m.group(3).lower() != m.group(5).lower():
                start = max(0, m.start() - 25)
                naive_hits.append((kind, label, query[start:m.end()]))
    print(f"3. Regex cross-check (exact same column): {len(exact_hits)} hits")
    for hit in exact_hits[:10]:
        print("  ", hit)
    print(f"   Regex cross-check (without leading \\b): {len(naive_hits)} hits")
    for hit in naive_hits[:10]:
        print("  ", hit)


if __name__ == "__main__":
    main()
