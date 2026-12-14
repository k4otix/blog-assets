"""Use case 4: which columns do detections read, and which are you paying to store unread?

    python kustology/part_2_ir_analyzers/sentinel_audit/04_column_audit.py --sentinel-repo ~/src/Azure-Sentinel \\
        --learn-docs ~/src/azure-monitor-docs [--solutions "A,B"] [--heatmap out/heatmap.png]

Every rule, hunt and parser is bound against its tables' schemas, and every
``ColumnRef`` the IR holds is attributed to its source table, through
``let`` aliases and joins. Regex can't do that: ``Computer`` exists in
dozens of tables.

The audit is deliberately conservative about what counts as "unread":
* a query using ``search``, ``where * has ...`` or ``pack_all()`` depends on
  columns it never names, so every column of its tables counts as read
  (``arg_max(t, *)`` and ``project-keep *`` don't: any later use of a column
  they carry shows up as a ``ColumnRef``);
* a column named in a rule's entity mappings, custom details or alert
  overrides counts as read for every table the rule touches;
* a column the IR can't attribute to one table is credited to every table
  the query reads that has a column of that name;
* parsers (YAML, ``.txt`` and ``.kql``) count as readers, and a rule that
  calls a parser function (``_Im_Dns``, ``imNetworkSession``, a solution
  parser) depends on every column the parsers it reaches read.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

import yaml
from common import cli, iter_detections, sentinel_sha
from learn_schemas import load_all_schemas

from kustology import format_query, parse
from kustology.ir import (BinOp, ColumnRef, FuncCall, LetRef, LiteralExpr, PathExpr, ProjectAwayOp, SearchOp,
                          StarExpr, find_all)

# Columns a DCR transform must keep, or that Azure Monitor manages itself.
SYSTEM_COLUMNS = {"TimeGenerated", "Type", "TenantId", "SourceSystem", "MG", "ManagementGroupName",
                  "_ResourceId", "_SubscriptionId", "_BilledSize", "_IsBillable", "_ItemId", "_Internal_WorkspaceResourceId"}
OPAQUE_FUNCS = {"pack_all", "bag_pack_columns"}
PLACEHOLDER = re.compile(r"\{\{\s*(\w+)\s*\}\}")


def quote(name: str) -> str:
    """Kusto bracketed identifier, as in kustology's examples/safe_interpolation.py."""
    return "['" + name.replace("'", "''") + "']"


def mapped_columns(meta: dict) -> set[str]:
    """Columns a rule's YAML reads from its results, outside the KQL."""
    cols = set()
    for entity in meta.get("entityMappings") or []:
        for fm in entity.get("fieldMappings") or []:
            cols.add(str(fm.get("columnName", "")))
    cols.update(str(v) for v in (meta.get("customDetails") or {}).values())
    override = meta.get("alertDetailsOverride") or {}
    for value in override.values():
        if isinstance(value, str):
            cols.update(PLACEHOLDER.findall(value))
        elif isinstance(value, list):
            cols.update(str(p.get("value", "")) for p in value if isinstance(p, dict))
    return cols - {""}


@dataclass
class Parser:
    label: str
    query: str
    names: set[str]  # every name the function can be called by


def iter_parsers(repo: Path):
    """Yield every parser function: ASIM and solution YAML, plus ``.txt``/``.kql`` files."""
    for path in sorted(repo.rglob("*")):
        posix = path.as_posix()
        if "parsers" not in posix.lower() or path.suffix.lower() not in (".yaml", ".yml", ".txt", ".kql"):
            continue
        label = path.relative_to(repo).as_posix()
        if path.suffix.lower() in (".txt", ".kql"):
            try:
                yield Parser(label, path.read_text(encoding="utf-8-sig"), {path.stem})
            except UnicodeDecodeError:
                pass
            continue
        try:
            doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (yaml.YAMLError, UnicodeDecodeError):
            continue
        if not isinstance(doc, dict):
            continue
        body = doc.get("ParserQuery") or doc.get("FunctionQuery")
        if isinstance(body, str) and body.strip():
            names = {doc.get(k) for k in ("ParserName", "EquivalentBuiltInParser", "FunctionName", "FunctionAlias")}
            yield Parser(label, body, {n for n in names if isinstance(n, str) and n} or {path.stem})


def called_names(query: str) -> set[str]:
    """Function and table-like names a query invokes; parsers can appear as either."""
    q = parse(query)
    return set(q.get_referenced_functions()) | set(q.get_referenced_tables())


def is_opaque(ir) -> bool:
    """True when a query depends on columns it never names.

    ``search`` and ``where * has "x"`` match across every column, and
    ``pack_all()`` serializes them all. ``arg_max(t, *)`` and
    ``project-keep *`` are not opaque: they carry whatever columns exist, and
    any later use of one shows up as a ``ColumnRef``.
    """
    if any(True for _ in find_all(ir, SearchOp)):
        return True
    if any(f.name in OPAQUE_FUNCS for f in find_all(ir, FuncCall)):
        return True
    return any(isinstance(b.left, StarExpr) or isinstance(b.right, StarExpr) for b in find_all(ir, BinOp))


def dynamic_column_names(ir) -> set[str]:
    """Columns named by string, as in ``column_ifexists("Col", default)``."""
    return {f.args[0].value for f in find_all(ir, FuncCall)
            if f.name == "column_ifexists" and f.args and isinstance(f.args[0], LiteralExpr)
            and isinstance(f.args[0].value, str)}


def let_tables(ir) -> dict[str, set[str]]:
    """``let`` name -> the real tables behind it, following let-of-let chains.

    On a bound parse ``ColumnRef.table`` is the scope a column was read
    through, which for ``let x = T | ...; x | ...`` is ``x``, not ``T``.
    """
    out: dict[str, set[str]] = {}
    for b in ir.let_bindings:
        out[b.name] = set(b.inner_tables).union(*(out.get(r.name, set()) for r in find_all(b, LetRef)))
    return out


class Audit:
    def __init__(self, schemas: dict[str, dict[str, str]]):
        self.schemas = schemas
        self.readers: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
        self.rules_per_table: dict[str, set[str]] = defaultdict(set)
        self.opaque: dict[str, set[str]] = defaultdict(set)

    def credit(self, label: str, kind: str, reads: set[tuple[str, str]]) -> None:
        for t, c in reads:
            self.readers[t][c].add(label)
            if kind == "rule":
                self.rules_per_table[t].add(label)

    def add(self, label: str, query: str, kind: str, extra_columns: set[str] = frozenset()) -> set[tuple[str, str]]:
        """Bind ``query``, credit the columns it reads, and return them as ``(table, column)``."""
        tables = {t for t in parse(query).get_referenced_tables() if t in self.schemas}
        if not tables:
            return set()
        schema = {t: self.schemas[t] for t in tables}
        ir = parse(query, schema=schema).to_ir()
        if kind == "rule":
            for t in tables:
                self.rules_per_table[t].add(label)
        reads: set[tuple[str, str]] = set()
        if is_opaque(ir):
            for t in tables:
                self.opaque[t].add(label)
                reads |= {(t, c) for c in schema[t]}
        names = set(extra_columns) | dynamic_column_names(ir)
        # `project-away X` names X without needing it; it's the opposite of a read.
        dropped = {id(r) for op in find_all(ir, ProjectAwayOp) for r in find_all(op, ColumnRef)}
        # `EventData.LogonGuid` is a property of a dynamic value, not a column,
        # though the IR models each path segment as a ColumnRef selector.
        dropped |= {id(p.selector) for p in find_all(ir, PathExpr)}
        aliases = let_tables(ir)
        for ref in find_all(ir, ColumnRef):
            if id(ref) in dropped:
                continue
            owners = {ref.table} if ref.table in schema else aliases.get(ref.table, set())
            owners = {t for t in owners if t in schema and ref.name in schema[t]}
            if owners:
                reads |= {(t, ref.name) for t in owners}
            else:
                names.add(ref.name)  # unattributed: credit every read table that has it
        for t in tables:
            reads |= {(t, name) for name in names & schema[t].keys()}
        self.credit(label, kind, reads)
        return reads

    def unread(self, table: str) -> list[str]:
        read = self.readers[table]
        return [c for c in self.schemas[table] if c not in read and c not in SYSTEM_COLUMNS]


def dcr_transform(table: str, unread: list[str], schema: dict[str, str]) -> str:
    """Build a DCR ``transformKql`` dropping ``unread``, and prove it binds."""
    kql = "source | project-away " + ", ".join(quote(c) for c in unread)
    errors = [d for d in parse(kql, schema={"source": schema}).diagnostics if d["severity"] == "Error"]
    if errors:
        raise ValueError(f"{table}: generated transform does not bind: {errors[0]['message']}")
    return format_query(kql)


def sizing_query(table: str, unread: list[str]) -> str:
    """A query to run in *your* workspace: what share of this table's bytes is unread?"""
    cols = ", ".join(quote(c) for c in unread)
    return (f"{quote(table)}\n| where TimeGenerated > ago(1d)\n"
            f"| summarize TotalBytes = sum(estimate_data_size(*)), UnreadBytes = sum(estimate_data_size({cols}))\n"
            f"| extend UnreadShare = round(100.0 * UnreadBytes / TotalBytes, 1)")


def heatmap(audit: Audit, tables: list[str], out: Path, title: str) -> None:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import numpy as np
    from matplotlib.colors import ListedColormap, LogNorm

    max_cols = max(len(audit.schemas[t]) for t in tables)
    grid = np.full((len(tables), max_cols), np.nan)
    zero = np.full_like(grid, np.nan)
    labels = []
    for r, t in enumerate(tables):
        counts = sorted((len(audit.readers[t].get(c, ())) for c in audit.schemas[t]), reverse=True)
        for c, n in enumerate(counts):
            (grid if n else zero)[r, c] = n or 1
        read = sum(1 for c in audit.schemas[t] if audit.readers[t].get(c))
        labels.append(f"{t}  {read}/{len(audit.schemas[t])}")

    blues = ListedColormap(["#cde2fb", "#9ec5f4", "#6da7ec", "#3987e5", "#256abf", "#184f95", "#0d366b"])
    fig, ax = plt.subplots(figsize=(14, 0.42 * len(tables) + 1.6), dpi=200)
    fig.patch.set_facecolor("#fcfcfb")
    ax.set_facecolor("#fcfcfb")
    ax.imshow(zero, aspect="auto", cmap=ListedColormap(["#e4e3df"]), interpolation="nearest")
    im = ax.imshow(grid, aspect="auto", cmap=blues, norm=LogNorm(1, np.nanmax(grid)), interpolation="nearest")
    ax.set_yticks(range(len(tables)), labels, fontsize=9, color="#0b0b0b")
    ax.set_xticks([])
    ax.set_xticks(np.arange(-0.5, max_cols), minor=True)
    ax.set_yticks(np.arange(-0.5, len(tables)), minor=True)
    ax.grid(which="minor", color="#fcfcfb", linewidth=0.8)
    ax.tick_params(which="both", length=0)
    for s in ax.spines.values():
        s.set_visible(False)
    ax.set_xlabel("each cell is one column, most-read first   ·   gray = no rule, hunt or parser reads it",
                  fontsize=9, color="#52514e")
    ax.set_title(title, loc="left", fontsize=13, color="#0b0b0b")
    cbar = fig.colorbar(im, ax=ax, fraction=0.02, pad=0.01)
    cbar.set_label("queries reading the column", fontsize=8, color="#52514e")
    cbar.ax.tick_params(labelsize=8, colors="#52514e")
    cbar.outline.set_visible(False)
    fig.tight_layout()
    out.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out, facecolor=fig.get_facecolor())


def main() -> None:
    p = cli(__doc__)
    p.add_argument("--heatmap", type=Path, default=Path("out/column_heatmap.png"))
    p.add_argument("--example-table", default="CommonSecurityLog")
    p.add_argument("--solutions", default="",
                   help="comma-separated solution names: audit only what this deployment enables")
    args = p.parse_args()
    enabled = {s.strip() for s in args.solutions.split(",") if s.strip()}
    schemas, info = load_all_schemas(args.sentinel_repo, args.learn_docs)
    audit = Audit(schemas)

    counts = defaultdict(int)
    # Parsers first, so a rule that calls one inherits the columns it reads.
    parser_reads: dict[str, set[tuple[str, str]]] = {}
    parser_calls: dict[str, set[str]] = {}
    for parser in iter_parsers(args.sentinel_repo):
        # Shared parsers (top-level Parsers/) always count; solution parsers only if enabled.
        if enabled and parser.label.startswith("Solutions/") and parser.label.split("/")[1] not in enabled:
            continue
        reads = audit.add(parser.label, parser.query, "parser")
        for name in parser.names:
            parser_reads.setdefault(name, set()).update(reads)
            parser_calls.setdefault(name, set()).update(called_names(parser.query))
        counts["parser"] += 1

    def via_parsers(query: str) -> set[tuple[str, str]]:
        """Columns read by every parser a query reaches, following parser-to-parser calls."""
        todo, seen, reads = called_names(query) & parser_reads.keys(), set(), set()
        while todo:
            name = todo.pop()
            seen.add(name)
            reads |= parser_reads[name]
            todo |= (parser_calls[name] & parser_reads.keys()) - seen
        return reads

    for det in iter_detections(args.sentinel_repo, rules=True, hunts=True):
        if enabled and det.solution not in enabled:
            continue
        audit.add(det.label, det.query, det.kind, mapped_columns(det.meta) if det.kind == "rule" else set())
        audit.credit(det.label, det.kind, via_parsers(det.query))
        counts[det.kind] += 1

    print(f"Azure-Sentinel @ {sentinel_sha(args.sentinel_repo)[:8]}; {len(schemas)} table schemas "
          f"({len(info)} from learn.microsoft.com)")
    if enabled:
        print("Deployment: " + ", ".join(sorted(enabled)))
    print(f"Loaded {counts['rule']} rules, {counts['hunt']} hunts, {counts['parser']} parsers\n")

    # Blast radius: the columns the most rules depend on.
    blast = sorted(((len({l for l in labels if l in audit.rules_per_table[t]}), t, c)
                    for t, cols in audit.readers.items() for c, labels in cols.items()), reverse=True)
    print("Load-bearing columns (analytic rules that go blind if this column breaks):")
    for n, t, c in blast[:12]:
        print(f"  {n:4}  {t}.{c}")

    # Coverage for the tables the most rules read.
    top = [t for t in sorted(audit.rules_per_table, key=lambda t: -len(audit.rules_per_table[t])) if audit.rules_per_table[t]][:15]
    print(f"\n{'table':<34}{'rules':>6}{'cols':>6}{'read':>6}{'unread':>8}  DCR  notes   (unread excludes system columns)")
    for t in top:
        total, unread = len(schemas[t]), audit.unread(t)
        dcr = info[t].supports("DCR workspace transformation") if t in info else None
        note = f"opaque: {len(audit.opaque[t])} queries use * / pack_all / search" if audit.opaque[t] else ""
        read = sum(1 for c in schemas[t] if audit.readers[t].get(c))
        print(f"{t:<34}{len(audit.rules_per_table[t]):>6}{total:>6}{read:>6}"
              f"{len(unread):>8}  {'yes' if dcr else 'no ' if dcr is False else ' ? '}  {note}")

    t = args.example_table
    unread = audit.unread(t)
    system = [c for c in schemas[t] if c in SYSTEM_COLUMNS and not audit.readers[t].get(c)]
    print(f"\n{t}: {len(unread)} of {len(schemas[t])} columns are never read by any rule, hunt or parser "
          f"(plus {len(system)} unread system columns, which a transform must keep).")
    if audit.opaque[t]:
        print(f"  ...but {len(audit.opaque[t])} queries read it opaquely, so treat this as a review list.")
    print(f"\nDCR transformKql (validated by binding against the {t} schema):\n")
    print(dcr_transform(t, unread, schemas[t]))
    print("\nRun this in your workspace to price it:\n")
    print(sizing_query(t, unread))

    scope = "a " + " + ".join(sorted(enabled)) + " deployment" if enabled else "the Sentinel Solutions catalog"
    heatmap(audit, top[:12], args.heatmap, f"Which columns do detections read? ({scope})")
    print(f"\nheat map -> {args.heatmap}")


if __name__ == "__main__":
    main()
