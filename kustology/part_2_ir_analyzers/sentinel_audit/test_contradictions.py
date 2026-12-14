"""Unit cases for contradictions.py: each must fire (or stay silent) as named.

    python kustology/part_2_ir_analyzers/sentinel_audit/test_contradictions.py
"""

import sys
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from contradictions import contradiction_findings  # noqa: E402
from sentinel_context import query_period_assumptions  # noqa: E402

from kustology import parse  # noqa: E402

DAY = query_period_assumptions(timedelta(days=1))

# (query, assumptions, expected rule_id substring or None for silence, expected severity)
# A contradiction in the main pipeline empties it, so the rule can never fire: "error".
CASES = {
    "eq vs eq":          ('T | where x == "a" and x == "b"', {}, "eq-vs-eq", "error"),
    "eq via let":        ('let v = "b"; T | where x == "a" | where x == v', {}, "eq-vs-eq", "error"),
    "numeric range":     ('T | where n > 5 | where n < 3', {}, "empty-range", "error"),
    "reversed between":  ('T | where TimeGenerated between (ago(1d) .. ago(7d))', {}, "empty-range", "error"),
    "time via lets":     ('let lb = 7d; T | where TimeGenerated > ago(1d) and TimeGenerated < ago(lb)', {}, "empty-range", "error"),
    "disjoint in":       ('T | where s in ("a","b") and s in ("c")', {}, "disjoint-sets", "error"),
    "in vs !in":         ('T | where s in ("a") | where s !in ("a","b")', {}, "set-fully-excluded", "error"),
    "ne-or-ne":          ('T | where s != "a" or s != "b"', {}, "ne-or-ne-tautology", "warning"),
    "isempty vs value":  ('T | where isempty(s) and s == "x"', {}, "empty-vs-value", "error"),
    "or as set":         ('T | where s == "a" or s == "b" | where s == "c"', {}, "eq-not-in-set", "error"),
    "let seeds":         ('let X = T | where a == "1"; X | where a == "2"', {}, "eq-vs-eq", "error"),
    "join keys":         ('T | where k == "a" | join kind=inner (T | where k == "b") on k', {}, "eq-vs-eq", "error"),
    "eq vs contains":    ('T | where p == "cmd.exe" and p contains "powershell"', {}, "value-fails-contains", "error"),
    "has vs !has":       ('T | where c has "iex" and c !has "IEX"', {}, "strop-vs-negated", "error"),
    "prefixes":          ('T | where c startswith "C:" and c startswith "D:"', {}, "disjoint-prefixes", "error"),
    "zero-width":        ('T | where TimeGenerated between (ago(14d) .. ago(14d))', {}, "zero-width-window", "error"),
    "zero-width >= <=":  ('let t = ago(1d); T | where TimeGenerated >= t and TimeGenerated <= t', {}, "zero-width-window", "error"),
    "zero-width let":    ('let lb = 14d; let K = T | where TimeGenerated between (ago(lb) .. ago(lb)) '
                          '| summarize make_set(u); T | where u in (K)', {}, "zero-width-window", "error"),
    # assumptions
    "dead baseline":     ('let B = T | where TimeGenerated between (ago(14d) .. ago(1d)) | summarize by k; '
                          'T | join kind=inner B on k', DAY, "contradiction.context", "error"),
    "!in empty":         ('let B = T | where TimeGenerated between (ago(14d) .. ago(2d)) | summarize make_set(k); '
                          'T | where k !in (B)', DAY, "contradiction.context", "error"),
    "clipped":           ('T | where TimeGenerated between (ago(2d) .. ago(1h))', DAY, "window_clipped", "warning"),
    "no-op filter":      ('T | where TimeGenerated > ago(7d)', DAY, "implied_by_assumption", "info"),
    "union reseeds":     ('union A, B | where TimeGenerated < ago(2d)', DAY, "contradiction.context", "error"),
    "table() seeds":     ('let f = (t:string) { table(t) | where TimeGenerated < ago(2d) }; f("A")', DAY,
                          "contradiction.context", "error"),
    # silence
    "OK extend resets":  ('T | where x == "a" | extend x = "b" | where x == "b"', {}, None, None),
    "OK summarize":      ('T | where x == "a" | summarize count() by x | where x == "b"', {}, None, None),
    "OK =~ vs ==":       ('T | where x == "A" and x =~ "a"', {}, None, None),
    "OK normal window":  ('T | where TimeGenerated between (ago(7d) .. ago(1d))', {}, None, None),
    "OK ne and ne":      ('T | where s != "a" and s != "b"', {}, None, None),
    "OK leftouter":      ('T | where k == "a" | join kind=leftouter (T | where k == "b") on k', {}, None, None),
    "OK has partial":    ('T | where c == "foo-bar" and c has "bar"', {}, None, None),
    "OK cs vs ci":       ('T | where c contains "A" and c !contains_cs "a"', {}, None, None),
    "OK no context":     ('let B = T | where TimeGenerated between (ago(14d) .. ago(1d)); T | join B on k', {}, None, None),
    "OK watchlist":      ('_GetWatchlist("x") | where TimeGenerated < ago(2d)', DAY, None, None),
    "OK numeric point":  ('T | where n between (5 .. 5)', {}, None, None),
    "OK within period":  ('T | where TimeGenerated > ago(1h)', DAY, None, None),
}

# Text-only beats context: the Oracle shape under a queryPeriod that the
# window touches must be reported without depending on the assumption.
ORACLE = ('let lb = 14d; let K = T | where TimeGenerated between (ago(lb) .. ago(lb)) '
          '| summarize make_set(u); T | where u in (K)')
oracle = list(contradiction_findings(parse(ORACLE).to_ir(), ORACLE, query_period_assumptions(timedelta(days=14))))
oracle_ok = [f.extra["kind"] for f in oracle] == ["zero-width-window"] and not oracle[0].extra["assumptions"]
print(f"{'ok  ' if oracle_ok else 'FAIL'} oracle w/ context  {[(f.extra['kind'], f.extra['assumptions']) for f in oracle]}")

failed = 0 if oracle_ok else 1
for name, (q, assume, want, sev) in CASES.items():
    got = list(contradiction_findings(parse(q).to_ir(), q, assume))
    if want is None:
        ok = not got
    else:
        ok = any(want in f.rule_id or want == f.extra.get("kind") for f in got) and any(f.severity == sev for f in got)
    failed += not ok
    print(f"{'ok  ' if ok else 'FAIL'} {name:18} {[(f.rule_id, f.severity) for f in got]}")
print(f"\n{len(CASES) + 1 - failed}/{len(CASES) + 1} passed")
sys.exit(1 if failed else 0)
