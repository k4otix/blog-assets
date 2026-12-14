"""Run the contradiction analyzer over the Sentinel catalog.

Analytic rules get their queryPeriod as an assumption; hunts and parsers
run with none (their time range is chosen at run time).

    python kustology/part_2_ir_analyzers/sentinel_audit/run_contradictions.py --sentinel-repo ~/src/Azure-Sentinel
"""

from __future__ import annotations

import importlib.util
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from common import cli, iter_detections, sentinel_sha  # noqa: E402
from contradictions import contradiction_findings  # noqa: E402
from sentinel_context import assumptions_for  # noqa: E402

from kustology import parse  # noqa: E402


def load_parsers(repo: Path):
    spec = importlib.util.spec_from_file_location("column_audit", HERE / "04_column_audit.py")
    mod = sys.modules["column_audit"] = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.iter_parsers(repo)


def main():
    args = cli(__doc__).parse_args()
    items = [(d.kind, d.label, d.query, assumptions_for(d))
             for d in iter_detections(args.sentinel_repo, rules=True, hunts=True)]
    items += [("parser", p.label, p.query, {}) for p in load_parsers(args.sentinel_repo)]
    counts, rows = Counter(), []
    for kind, label, query, assume in items:
        for f in contradiction_findings(parse(query).to_ir(), query, assume):
            ctx = "with context" if f.extra.get("assumptions") else "text only"
            counts[kind, ctx, f.severity] += 1
            rows.append((f.severity, kind, ctx, label, f.message))
    print(f"Azure-Sentinel @ {sentinel_sha(args.sentinel_repo)[:8]}; {len(items)} queries "
          f"({sum(k == 'rule' for k, *_ in items)} rules, {sum(k == 'hunt' for k, *_ in items)} hunts, "
          f"{sum(k == 'parser' for k, *_ in items)} parsers)\n")
    for (kind, ctx, sev), n in sorted(counts.items()):
        print(f"  {kind:6} {ctx:12} {sev:7} {n}")
    if not any(ctx == "text only" for _, ctx, _ in counts):
        print("  (no text-only contradictions in any rule, hunt or parser)")
    order = {"error": 0, "warning": 1, "info": 2}
    for sev, kind, ctx, label, msg in sorted(rows, key=lambda r: (order[r[0]], r[3])):
        if sev != "info":
            print(f"\n[{sev}] ({kind}, {ctx}) {label}\n    {msg[:300]}")


if __name__ == "__main__":
    main()
