"""Render the §3 'Context as Facts' flow diagram matching deploy_heatmap.png's style.

    python kustology/part_2_ir_analyzers/sentinel_audit/render_context_diagram.py
"""

from __future__ import annotations

from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch

OUT = Path(__file__).resolve().parent / "out" / "context_flow.png"


def draw_box(
    ax,
    x: float,
    y: float,
    w: float,
    h: float,
    *,
    tag: str,
    title: str,
    lines: list[tuple[str, bool, str]],
    facecolor: str,
    edgecolor: str,
    tag_color: str,
) -> None:
    box = FancyBboxPatch(
        (x, y),
        w,
        h,
        boxstyle="round,pad=0.02,rounding_size=0.05",
        facecolor=facecolor,
        edgecolor=edgecolor,
        linewidth=1.6,
        zorder=2,
    )
    ax.add_patch(box)

    cx = x + w / 2
    ax.text(
        cx,
        y + h - 0.14,
        tag.upper(),
        ha="center",
        va="top",
        fontsize=7.8,
        fontweight="bold",
        color=tag_color,
        zorder=3,
    )
    ax.text(
        cx,
        y + h - 0.34,
        title,
        ha="center",
        va="top",
        fontsize=10.5,
        fontweight="bold",
        color="#0b0b0b",
        zorder=3,
    )
    start_y = y + h - 0.64
    step = 0.24
    for i, (text, is_mono, color) in enumerate(lines):
        ax.text(
            cx,
            start_y - i * step,
            text,
            ha="center",
            va="top",
            fontsize=8.3 if is_mono else 8.6,
            family="monospace" if is_mono else "sans-serif",
            fontweight="bold" if (not is_mono and color != "#52514e") else "normal",
            color=color,
            zorder=3,
        )


def draw_arrow(ax, x0: float, x1: float, y: float, label: str, color: str = "#52514e") -> None:
    arrow = FancyArrowPatch(
        (x0, y),
        (x1, y),
        arrowstyle="-|>,head_length=6.5,head_width=4.2",
        color=color,
        linewidth=1.6,
        zorder=3,
    )
    ax.add_patch(arrow)
    ax.text(
        (x0 + x1) / 2,
        y + 0.10,
        label,
        ha="center",
        va="bottom",
        fontsize=7.8,
        fontweight="bold",
        color=color,
        zorder=4,
    )


def main() -> None:
    widths = [2.45, 2.85, 3.25, 2.85]
    gap = 1.18
    margin_x = 0.25
    total_w = margin_x * 2 + sum(widths) + gap * (len(widths) - 1)

    fig, ax = plt.subplots(figsize=(14.0, 3.2), dpi=240)
    bg = "#fcfcfb"
    fig.patch.set_facecolor(bg)
    ax.set_facecolor(bg)
    ax.set_xlim(0, total_w)
    ax.set_ylim(0, 3.25)
    ax.axis("off")

    # Header matching deploy_heatmap.png
    ax.text(
        margin_x,
        3.04,
        "How deployment context flows through the contradiction analyzer",
        ha="left",
        va="top",
        fontsize=13.0,
        fontweight="bold",
        color="#0b0b0b",
    )
    ax.text(
        margin_x,
        2.70,
        "Cisco ISE · CiscoISECmdExecutionWithHighestPrivilegesNewIP.yaml",
        ha="left",
        va="top",
        fontsize=9.2,
        color="#52514e",
    )

    y = 0.72
    h = 1.46
    xs = [margin_x]
    for w in widths[:-1]:
        xs.append(xs[-1] + w + gap)

    draw_box(
        ax,
        xs[0],
        y,
        widths[0],
        h,
        tag="1. Rule YAML",
        title="Deployment bound",
        lines=[
            ("queryPeriod: 5m", True, "#0b0b0b"),
            ("queryFrequency: 5m", True, "#52514e"),
            ("not visible in KQL", False, "#52514e"),
        ],
        facecolor="#f4f3ef",
        edgecolor="#9c9a92",
        tag_color="#52514e",
    )

    draw_box(
        ax,
        xs[1],
        y,
        widths[1],
        h,
        tag="2. TableRef seed",
        title="CiscoISEEvent",
        lines=[
            ("TimeGenerated > ago(5m)", True, "#0d366b"),
            ("seeded on every table", False, "#52514e"),
            ("(not watchlists/funcs)", False, "#52514e"),
        ],
        facecolor="#eef5fd",
        edgecolor="#256abf",
        tag_color="#184f95",
    )

    draw_box(
        ax,
        xs[2],
        y,
        widths[2],
        h,
        tag="3. Baseline let",
        title="knownAdminIpList",
        lines=[
            ("between (ago(14d)..ago(15m))", True, "#7f1d1d"),
            ("empty-range conflict", False, "#b91c1c"),
            ("baseline always = 0 rows", False, "#52514e"),
        ],
        facecolor="#fef2f2",
        edgecolor="#dc2626",
        tag_color="#b91c1c",
    )

    draw_box(
        ax,
        xs[3],
        y,
        widths[3],
        h,
        tag="4. Main pipeline",
        title="Graded impact",
        lines=[
            ("SrcIpAddr !in (empty)", True, "#7f1d1d"),
            ("always true on every row", False, "#991b1b"),
            ("Every IP looks \"new\"", False, "#991b1b"),
        ],
        facecolor="#fde8e8",
        edgecolor="#991b1b",
        tag_color="#991b1b",
    )

    mid_y = y + h / 2
    pad = 0.08
    draw_arrow(ax, xs[0] + widths[0] + pad, xs[1] - pad, mid_y, "Assumption", "#184f95")
    draw_arrow(ax, xs[1] + widths[1] + pad, xs[2] - pad, mid_y, "fact flows in", "#b91c1c")
    draw_arrow(ax, xs[2] + widths[2] + pad, xs[3] - pad, mid_y, "empty let", "#991b1b")

    ax.text(
        margin_x,
        0.28,
        "One mechanism catches 7 broken Sentinel rules: 3 permanently silent (inner join / in / empty main) "
        "and 4 alert floods (!in / leftanti).",
        ha="left",
        va="center",
        fontsize=8.8,
        color="#52514e",
    )

    OUT.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(OUT, facecolor=fig.get_facecolor(), bbox_inches="tight", pad_inches=0.18)
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
