"""Acceptance gate: the contradiction analyzer, given queryPeriod as an
assumption, must reproduce the standalone lookback linter.

Pass criteria:
  * the same error-severity rules, each with an impact;
  * the same clipped-window rules (warning).
Info-level no-ops and any *extra* findings are reported, not gated.

    python kustology/part_2_ir_analyzers/sentinel_audit/test_acceptance.py --sentinel-repo ~/src/Azure-Sentinel
"""

from __future__ import annotations

import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import cli, iter_detections  # noqa: E402
from contradictions import contradiction_findings  # noqa: E402
from lookback import lookback_findings  # noqa: E402
from sentinel_context import assumptions_for  # noqa: E402

from kustology import parse  # noqa: E402


def main():
    args = cli(__doc__).parse_args()
    old, new = defaultdict(set), defaultdict(set)
    messages = defaultdict(list)
    for det in iter_detections(args.sentinel_repo, rules=True, hunts=False):
        if det.query_period is None:
            continue
        ir = parse(det.query).to_ir()
        for f in lookback_findings(ir, det.query_period):
            old[f.severity].add(det.label)
        for f in contradiction_findings(ir, det.query, assumptions_for(det)):
            if f.extra.get("assumptions"):
                new[f.severity].add(det.label)
                messages[det.label].append(f"[{f.severity}] {f.message}")
            else:
                new["no-context " + f.severity].add(det.label)
                messages[det.label].append(f"[no-context {f.severity}] {f.message}")

    ok = True
    for sev in ("error", "warning", "info"):
        missing, extra = old[sev] - new[sev], new[sev] - old[sev]
        gated = sev in ("error", "warning")
        status = "PASS" if not missing else ("FAIL" if gated else "diff")
        ok &= not (gated and missing)
        print(f"{sev:8} lookback={len(old[sev]):3}  contradictions={len(new[sev]):3}  "
              f"missing={len(missing)}  extra={len(extra)}  {status}{'' if gated else ' (not gated)'}")
        for label in sorted(missing):
            print(f"   - missing: {label}")
        for label in sorted(extra):
            print(f"   + extra:   {label}")
    for sev in sorted(k for k in new if k.startswith("no-context")):
        print(f"{sev}: {len(new[sev])} rules")
    print("\nError messages:")
    for label in sorted(new["error"]):
        print(f"  {label}")
        for m in messages[label]:
            if m.startswith("[error]"):
                print(f"      {m[:260]}")
    print("\nACCEPTANCE", "PASS" if ok else "FAIL")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
