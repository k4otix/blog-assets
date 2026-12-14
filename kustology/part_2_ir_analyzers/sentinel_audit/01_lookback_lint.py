"""Use case 1: lint every Solutions analytic rule for windows it can't see.

    python kustology/part_2_ir_analyzers/sentinel_audit/01_lookback_lint.py --sentinel-repo ~/src/Azure-Sentinel
"""

from __future__ import annotations

import time
from collections import Counter

from common import cli, iter_detections, sentinel_sha
from lookback import lookback_findings

from kustology import parse


def main() -> None:
    args = cli(__doc__).parse_args()
    started = time.perf_counter()
    rules = list(iter_detections(args.sentinel_repo))
    parse_errors = 0
    findings = []
    for det in rules:
        result = parse(det.query)
        if any(d["severity"] == "Error" for d in result.diagnostics):
            parse_errors += 1
        if det.query_period is None:
            continue
        for f in lookback_findings(result.to_ir(), det.query_period):
            findings.append((det, f))
    elapsed = time.perf_counter() - started

    print(f"Azure-Sentinel @ {sentinel_sha(args.sentinel_repo)[:8]}")
    print(f"{len(rules)} analytic rules, {parse_errors} with parse errors, {elapsed:.1f}s\n")
    order = {"error": 0, "warning": 1, "info": 2}
    for det, f in sorted(findings, key=lambda x: (order[x[1].severity], x[0].label)):
        print(f"[{f.severity}] {det.label}")
        print(f"    {f.message}")
        print(f"    -> {f.span.text(det.query)!r}\n")
    counts = Counter(f.severity for _, f in findings)
    rules_hit = len({det.path for det, _ in findings})
    print(f"{rules_hit} rules flagged: " + ", ".join(f"{counts[s]} {s}" for s in order))


if __name__ == "__main__":
    main()
