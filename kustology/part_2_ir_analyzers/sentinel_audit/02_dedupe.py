"""Use case 2: find duplicate and near-duplicate rules, and diff them.

    python kustology/part_2_ir_analyzers/sentinel_audit/02_dedupe.py --sentinel-repo ~/src/Azure-Sentinel [--threshold 0.9]

``semantic_hash`` groups rules that are the same query apart from formatting,
comments, ``let`` names and operand order. ``similarity_sketch`` then finds
pairs that are *almost* the same, and ``differing_subtrees`` says exactly
where they diverge.
"""

from __future__ import annotations

import time
from collections import defaultdict
from itertools import combinations

from common import cli, iter_detections, sentinel_sha

from kustology import parse
from kustology.ir import differing_subtrees, similarity, similarity_sketch, sketch_similarity


def print_diff(score, a, ir_a, b, ir_b) -> None:
    """Print the smallest subtrees each side has that the other lacks."""
    print(f"\n  {score:.2f}  A {a.label}\n        B {b.label}")
    for side, x, y, det in (("A", ir_a, ir_b, a), ("B", ir_b, ir_a, b)):
        for h in differing_subtrees(x, y, min_size=1)[:3]:
            text = " ".join(h.span.text(det.query).split())
            print(f"        {side} only: {text[:100]!r}")


def main() -> None:
    p = cli(__doc__)
    p.add_argument("--threshold", type=float, default=0.9)
    p.add_argument("--fork-threshold", type=float, default=0.75)
    p.add_argument("--groups", type=int, default=5, help="duplicate groups to list")
    p.add_argument("--show", type=int, default=6, help="cross-solution forks to diff")
    args = p.parse_args()

    started = time.perf_counter()
    rules = list(iter_detections(args.sentinel_repo))
    irs = [parse(det.query).to_ir() for det in rules]
    print(f"Azure-Sentinel @ {sentinel_sha(args.sentinel_repo)[:8]}: {len(rules)} analytic rules\n")

    # Exact: one digest per query, insensitive to formatting, comments and let names.
    groups = defaultdict(list)
    for i, ir in enumerate(irs):
        groups[ir.semantic_hash].append(i)
    dupes = [g for g in groups.values() if len(g) > 1]
    cross = [g for g in dupes if len({rules[i].solution for i in g}) > 1]
    print(f"Exact semantic duplicates: {len(dupes)} groups, {sum(map(len, dupes))} rules "
          f"({len(cross)} groups span more than one solution)")
    for g in sorted(dupes, key=len, reverse=True)[: args.groups]:
        print(f"  x{len(g)}  " + " | ".join(rules[i].label for i in g))

    # Graded: fixed-size sketches make all-pairs comparison cheap.
    sketches = [similarity_sketch(ir) for ir in irs]
    near, forks = [], []
    for i, j in combinations(range(len(irs)), 2):
        if irs[i].semantic_hash == irs[j].semantic_hash:
            continue
        estimate = sketch_similarity(sketches[i], sketches[j])
        if estimate >= args.threshold:
            near.append((similarity(irs[i], irs[j]), i, j))
        elif estimate >= args.fork_threshold and rules[i].solution != rules[j].solution:
            forks.append((similarity(irs[i], irs[j]), i, j))
    families = defaultdict(set)
    for _, i, j in near:
        if rules[i].solution == rules[j].solution:
            families[rules[i].solution] |= {i, j}
    print(f"\nNear-duplicates (sketch >= {args.threshold}, not identical): {len(near)} pairs")
    for solution, members in sorted(families.items(), key=lambda kv: -len(kv[1])):
        print(f"  template family: {len(members)} rules in {solution}")

    # The interesting ones: copies living in different solutions that have drifted.
    forks.sort(reverse=True)
    print(f"\nCross-solution forks ({args.fork_threshold} <= sketch < {args.threshold}): {len(forks)} pairs")
    for score, i, j in forks[: args.show]:
        print_diff(score, rules[i], irs[i], rules[j], irs[j])
    print(f"\n{time.perf_counter() - started:.1f}s")


if __name__ == "__main__":
    main()
