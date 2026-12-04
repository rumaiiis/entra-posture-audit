"""Inline SVG chart generators for HTML reports."""

from __future__ import annotations

import math


def posture_gauge(score: int, width: int = 280, height: int = 160) -> str:
    """Semicircular gauge for overall posture score (0-100)."""
    score = max(0, min(100, score))
    cx, cy = width // 2, height - 20
    r = min(cx - 10, cy - 10)

    if score >= 80:
        color = "#00ff88"
    elif score >= 60:
        color = "#f1c40f"
    elif score >= 40:
        color = "#e67e22"
    else:
        color = "#e74c3c"

    arc_len = math.pi * r
    filled = arc_len * score / 100

    return f"""<svg width="{width}" height="{height}" xmlns="http://www.w3.org/2000/svg">
  <path d="M {cx - r} {cy} A {r} {r} 0 0 1 {cx + r} {cy}"
        fill="none" stroke="#1e2a1e" stroke-width="18" stroke-linecap="round"/>
  <path d="M {cx - r} {cy} A {r} {r} 0 0 1 {cx + r} {cy}"
        fill="none" stroke="{color}" stroke-width="18" stroke-linecap="round"
        stroke-dasharray="{filled} {arc_len}" opacity="0.9"/>
  <text x="{cx}" y="{cy - 20}" text-anchor="middle"
        font-family="monospace" font-size="38" font-weight="bold" fill="{color}">{score}</text>
  <text x="{cx}" y="{cy + 2}" text-anchor="middle"
        font-family="sans-serif" font-size="12" fill="#8b949e">POSTURE SCORE</text>
  <text x="{cx - r}" y="{cy + 16}" text-anchor="middle"
        font-family="monospace" font-size="10" fill="#8b949e">0</text>
  <text x="{cx + r}" y="{cy + 16}" text-anchor="middle"
        font-family="monospace" font-size="10" fill="#8b949e">100</text>
</svg>"""


def donut_chart(
    values: list[tuple[str, int, str]],
    width: int = 200,
    height: int = 200,
    inner_r: int = 50,
    outer_r: int = 80,
) -> str:
    """Donut chart from (label, value, color) tuples."""
    total = sum(v for _, v, _ in values)
    if total == 0:
        return '<p style="color:#8b949e">No data</p>'

    cx, cy = width // 2, height // 2
    segments = []
    angle = -90

    for label, val, color in values:
        pct = val / total
        sweep = pct * 360
        large = 1 if sweep > 180 else 0
        a1 = math.radians(angle)
        a2 = math.radians(angle + sweep)

        x1_o = cx + outer_r * math.cos(a1)
        y1_o = cy + outer_r * math.sin(a1)
        x2_o = cx + outer_r * math.cos(a2)
        y2_o = cy + outer_r * math.sin(a2)
        x1_i = cx + inner_r * math.cos(a2)
        y1_i = cy + inner_r * math.sin(a2)
        x2_i = cx + inner_r * math.cos(a1)
        y2_i = cy + inner_r * math.sin(a1)

        path = (
            f"M {x1_o:.1f} {y1_o:.1f} "
            f"A {outer_r} {outer_r} 0 {large} 1 {x2_o:.1f} {y2_o:.1f} "
            f"L {x1_i:.1f} {y1_i:.1f} "
            f"A {inner_r} {inner_r} 0 {large} 0 {x2_i:.1f} {y2_i:.1f} Z"
        )
        segments.append(f'  <path d="{path}" fill="{color}" opacity="0.85"/>')
        angle += sweep

    pct_text = ""
    if values:
        main_pct = round(values[0][1] / total * 100)
        pct_text = (
            f'<text x="{cx}" y="{cy + 5}" text-anchor="middle" '
            f'font-family="monospace" font-size="22" font-weight="bold" '
            f'fill="{values[0][2]}">{main_pct}%</text>'
        )

    legend_y = height + 5
    legend_items = []
    for i, (label, val, color) in enumerate(values):
        ly = legend_y + i * 18
        legend_items.append(
            f'  <rect x="10" y="{ly}" width="10" height="10" fill="{color}" rx="2"/>'
            f'  <text x="26" y="{ly + 10}" font-family="sans-serif" font-size="11" '
            f'fill="#c8e6c9">{label}: {val}</text>'
        )

    total_h = height + len(values) * 18 + 10

    return (
        f'<svg width="{width}" height="{total_h}" xmlns="http://www.w3.org/2000/svg">\n'
        + "\n".join(segments)
        + f"\n  {pct_text}\n"
        + "\n".join(legend_items)
        + "\n</svg>"
    )


def severity_bars(counts: dict[str, int], width: int = 350, bar_h: int = 24) -> str:
    """Horizontal bar chart for severity distribution."""
    colors = {
        "critical": "#e74c3c",
        "high": "#e67e22",
        "medium": "#f1c40f",
        "low": "#3498db",
        "info": "#90a4ae",
    }
    max_val = max(counts.values()) if counts.values() else 1
    label_w = 70
    chart_w = width - label_w - 50
    gap = 6
    rows = []
    y = 5

    for sev in ("critical", "high", "medium", "low", "info"):
        val = counts.get(sev, 0)
        bar_w = max(2, (val / max_val) * chart_w) if max_val > 0 else 0
        c = colors.get(sev, "#666")
        rows.append(
            f'  <text x="{label_w - 5}" y="{y + bar_h // 2 + 4}" '
            f'text-anchor="end" font-family="monospace" font-size="11" fill="#c8e6c9">'
            f'{sev.upper()}</text>'
            f'  <rect x="{label_w}" y="{y}" width="{bar_w:.0f}" height="{bar_h}" '
            f'fill="{c}" rx="3" opacity="0.8"/>'
            f'  <text x="{label_w + bar_w + 6:.0f}" y="{y + bar_h // 2 + 4}" '
            f'font-family="monospace" font-size="11" fill="#c8e6c9">{val}</text>'
        )
        y += bar_h + gap

    total_h = y + 5
    return (
        f'<svg width="{width}" height="{total_h}" xmlns="http://www.w3.org/2000/svg">\n'
        + "\n".join(rows)
        + "\n</svg>"
    )


def compliance_grid(findings: list, width: int = 500) -> str:
    """Visual grid showing compliance framework mapping coverage."""
    frameworks = {"CIS": set(), "ISO 27001": set(), "NIST CSF": set()}

    for f in findings:
        if f.cis_benchmark:
            frameworks["CIS"].add(f.cis_benchmark)
        if f.iso_27001:
            frameworks["ISO 27001"].add(f.iso_27001)
        if f.nist_csf:
            frameworks["NIST CSF"].add(f.nist_csf)

    row_h = 50
    gap = 8
    total_h = len(frameworks) * (row_h + gap) + 30
    col_w = width // 3

    rows = []
    y = 10
    colors = {"CIS": "#3498db", "ISO 27001": "#9b59b6", "NIST CSF": "#00ff88"}

    for fw_name, controls in frameworks.items():
        c = colors.get(fw_name, "#666")
        count = len(controls)
        rows.append(
            f'  <rect x="0" y="{y}" width="{width}" height="{row_h}" '
            f'fill="#161b22" rx="6" stroke="#30363d" stroke-width="1"/>'
            f'  <circle cx="30" cy="{y + row_h // 2}" r="8" fill="{c}" opacity="0.3"/>'
            f'  <circle cx="30" cy="{y + row_h // 2}" r="5" fill="{c}"/>'
            f'  <text x="50" y="{y + 20}" font-family="sans-serif" font-size="13" '
            f'font-weight="bold" fill="#e6edf3">{fw_name}</text>'
            f'  <text x="50" y="{y + 38}" font-family="monospace" font-size="11" '
            f'fill="#8b949e">{count} controls mapped</text>'
            f'  <text x="{width - 15}" y="{y + row_h // 2 + 5}" text-anchor="end" '
            f'font-family="monospace" font-size="20" font-weight="bold" fill="{c}">'
            f'{count}</text>'
        )
        y += row_h + gap

    return (
        f'<svg width="{width}" height="{total_h}" xmlns="http://www.w3.org/2000/svg">\n'
        + "\n".join(rows)
        + "\n</svg>"
    )


def identity_risk_matrix(
    findings: list,
    width: int = 480,
    height: int = 380,
) -> str:
    """Identity risk matrix -- plots findings by likelihood vs impact."""
    severity_x = {"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}

    margin = 60
    chart_w = width - 2 * margin
    chart_h = height - 2 * margin - 20

    cells: dict[tuple[int, int], int] = {}
    for f in findings:
        x = severity_x.get(f.severity.lower(), 3)
        y = min(5, max(1, x))
        key = (x, y)
        cells[key] = cells.get(key, 0) + 1

    lines = [
        f'<svg width="{width}" height="{height}" xmlns="http://www.w3.org/2000/svg">',
        f'<rect width="{width}" height="{height}" fill="#0d1117" rx="8" />',
        f'<text x="{width/2}" y="18" text-anchor="middle" fill="#58a6ff" '
        f'font-size="13" font-family="sans-serif" font-weight="bold">Identity Risk Matrix</text>',
    ]

    cell_w = chart_w / 5
    cell_h = chart_h / 5

    for xi in range(5):
        for yi in range(5):
            x = margin + xi * cell_w
            y = margin + (4 - yi) * cell_h

            risk_level = (xi + 1) + (yi + 1)
            if risk_level >= 9:
                bg = "#3d1111"
            elif risk_level >= 7:
                bg = "#3d2211"
            elif risk_level >= 5:
                bg = "#2d2d11"
            else:
                bg = "#11223d"

            lines.append(
                f'<rect x="{x:.0f}" y="{y:.0f}" width="{cell_w:.0f}" height="{cell_h:.0f}" '
                f'fill="{bg}" stroke="#30363d" stroke-width="0.5" />'
            )

            count = cells.get((xi + 1, yi + 1), 0)
            if count > 0:
                high_risk_colors = {
                    (5, 5): "#e74c3c", (5, 4): "#e74c3c", (4, 5): "#e74c3c",
                    (4, 4): "#e67e22", (3, 5): "#e67e22", (5, 3): "#e67e22",
                }
                dot_color = high_risk_colors.get((xi + 1, yi + 1), "#3498db")
                cx_pos = x + cell_w / 2
                cy_pos = y + cell_h / 2
                dot_r = min(8 + count * 2, cell_w / 3)
                lines.append(
                    f'<circle cx="{cx_pos:.0f}" cy="{cy_pos:.0f}" r="{dot_r:.0f}" '
                    f'fill="{dot_color}" opacity="0.7" />'
                    f'<text x="{cx_pos:.0f}" y="{cy_pos + 4:.0f}" text-anchor="middle" '
                    f'fill="#fff" font-size="11" font-weight="bold">{count}</text>'
                )

    x_labels = ["Info", "Low", "Med", "High", "Crit"]
    for i, label in enumerate(x_labels):
        x = margin + i * cell_w + cell_w / 2
        lines.append(
            f'<text x="{x:.0f}" y="{margin + chart_h + 16}" text-anchor="middle" '
            f'fill="#8b949e" font-size="10" font-family="monospace">{label}</text>'
        )

    for i in range(5):
        y = margin + (4 - i) * cell_h + cell_h / 2 + 4
        lines.append(
            f'<text x="{margin - 10}" y="{y:.0f}" text-anchor="end" '
            f'fill="#8b949e" font-size="10" font-family="monospace">{i + 1}</text>'
        )

    lines.append(
        f'<text x="{width/2}" y="{height - 5}" text-anchor="middle" '
        f'fill="#8b949e" font-size="10" font-family="sans-serif">Impact</text>'
    )
    lines.append(
        f'<text x="12" y="{height/2}" text-anchor="middle" fill="#8b949e" '
        f'font-size="10" font-family="sans-serif" '
        f'transform="rotate(-90, 12, {height/2})">Likelihood</text>'
    )

    lines.append("</svg>")
    return "\n".join(lines)


def benchmark_bars(
    results: list,
    width: int = 450,
) -> str:
    """Horizontal bar chart for benchmark category scores."""
    bar_h = 32
    gap = 8
    label_w = 160
    chart_w = width - label_w - 50
    total_h = len(results) * (bar_h + gap) + 20

    lines = [f'<svg width="{width}" height="{total_h}" xmlns="http://www.w3.org/2000/svg">']

    y = 10
    for r in results:
        pct = r.pct
        bar_w = max(2, (pct / 100) * chart_w)

        if pct >= 80:
            color = "#00ff88"
        elif pct >= 60:
            color = "#f1c40f"
        elif pct >= 40:
            color = "#e67e22"
        else:
            color = "#e74c3c"

        lines.append(
            f'<text x="{label_w - 8}" y="{y + bar_h / 2 + 4}" text-anchor="end" '
            f'fill="#e6edf3" font-size="11" font-family="sans-serif">{r.category}</text>'
        )
        lines.append(
            f'<rect x="{label_w}" y="{y}" width="{chart_w}" height="{bar_h}" '
            f'fill="#161b22" rx="4" />'
        )
        lines.append(
            f'<rect x="{label_w}" y="{y}" width="{bar_w:.0f}" height="{bar_h}" '
            f'fill="{color}" rx="4" opacity="0.8" />'
        )
        lines.append(
            f'<text x="{label_w + bar_w + 8:.0f}" y="{y + bar_h / 2 + 4}" '
            f'fill="#8b949e" font-size="11" font-family="monospace">{pct:.0f}%</text>'
        )
        y += bar_h + gap

    lines.append("</svg>")
    return "\n".join(lines)
