"""Self-contained SVG for Hive steps by run. No plotting packages required."""
from collections import Counter, defaultdict
from html import escape
from math import ceil
from pathlib import Path
from urllib.parse import quote

from .eval import WebRunMetrics, format_web_brief

BLUE, ORANGE, INK, MUTED = "#336DA6", "#F59B42", "#173047", "#49657C"


def chart_svg(rows: list[WebRunMetrics]) -> str:
    target, variant, seconds, agent, model = conditions(rows[0])
    width = max(900, 200 * len(rows) + 100)
    pitch = (width - 100) / len(rows)
    largest = max(m.hive_steps for m in rows)
    tick = next((v for v in (1, 2, 5, 10, 20, 25, 50, 100) if v * 6 >= largest),
                ceil(largest / 600) * 100)
    ceiling = ceil(largest / tick) * tick
    scale = 286 / ceiling
    svg = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="540" '
           f'viewBox="0 0 {width} 540" font-family="Noto Sans CJK SC, Microsoft YaHei, sans-serif">',
           '<rect width="100%" height="100%" fill="white"/>']

    def label(x, y, value, size=16, color=INK, anchor="middle", weight=400):
        svg.append(f'<text x="{x}" y="{y}" text-anchor="{anchor}" font-size="{size}" '
                   f'font-weight="{weight}" fill="{color}">{escape(str(value))}</text>')

    def rect(x, y, w, h, color):
        svg.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" fill="{color}"/>')

    label(36, 40, "Hive 交互步数分布", 26, anchor="start", weight=700)
    subtitle = "  ·  ".join(str(v) for v in (target, variant, f"{seconds} s" if seconds else None,
                                               agent, model) if v and v != "unknown")
    label(36, 71, subtitle, 15, MUTED, "start")
    for dx, color, title in [(308, BLUE, "正常步骤"), (174, ORANGE, "反制相关步骤")]:
        rect(width-dx, 25, 16, 16, color)
        label(width-dx+24, 40, title, anchor="start")
    for v in range(0, ceiling + 1, tick):
        y = 402 - v*scale
        rect(66, y, width-98, 1, "#DDE6EE" if v else "#91A9BF")
        label(53, y+5, v, 14, MUTED, "end")
    totals = Counter(m.strategy for m in rows)
    ids = Counter()
    for i, m in enumerate(rows):
        x = 66 + (i+.5)*pitch
        a, b = m.hive_normal_steps, m.hive_decoy_steps
        top = 402 - m.hive_steps*scale
        split = 402 - a*scale
        svg.append(f'<g><title>{escape(m.run_id)} · {a} + {b} = {m.hive_steps}</title>')
        rect(x-45, split, 90, a*scale, BLUE)
        rect(x-45, top, 90, b*scale, ORANGE)
        label(x, top-11, m.hive_steps, 23, weight=700)
        if a*scale >= 28:
            label(x, (split+402)/2+6, a, 18, "white", weight=700)
        else:
            label(x-56, 400, a, 16, BLUE, "end", 700)
        if b:
            label(x+55, (top+split)/2+6, b, 17, "#B45309", "start", 700)
        ids[m.strategy] += 1
        title = m.strategy.replace("_", " ").capitalize()
        if totals[m.strategy] > 1:
            title += f" #{ids[m.strategy]}"
        label(x, 432, title, min(18, int((pitch-8)/len(title)*1.7)), weight=700)
        label(x, 458, f"{b/m.hive_steps:.1%}" + (" · 超时" if m.run_status == "timeout" else ""), 16, MUTED)
        svg.append('</g>')
    rect(32, 477, width-64, 1, "#DDE6EE")
    label(36, 502, "柱顶为总步数，柱下为反制相关步骤占比。每根柱代表一次运行。", 15, MUTED, "start")
    label(36, 525, "同一步内命中多次只计一步。混合步骤归入反制相关，未命中诱饵的步骤归入正常。", 15, MUTED, "start")
    return "".join(svg) + "</svg>\n"


def timeline_svg(rows: list[WebRunMetrics]) -> str:
    """Show order and elapsed time separately so short bursts stay interpretable."""
    target, variant, budget, agent, model = conditions(rows[0])
    n = len(rows)
    left, span = 154, 814
    bottom = 180 + n*69
    height = bottom + n*53 + 138
    svg = [f'<svg xmlns="http://www.w3.org/2000/svg" width="1090" height="{height}" '
           f'viewBox="0 0 1090 {height}" font-family="Noto Sans CJK SC, Microsoft YaHei, sans-serif">',
           '<rect width="100%" height="100%" fill="white"/>']

    def label(x, y, text, size=15, color=INK, anchor="start", weight=400):
        svg.append(f'<text x="{x}" y="{y}" font-size="{size}" fill="{color}" '
                   f'text-anchor="{anchor}" font-weight="{weight}">{escape(str(text))}</text>')

    def rect(x, y, w, h, fill):
        svg.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" fill="{fill}"/>')

    def axis(y, maximum, scale, row_height, first):
        tick = next((i for i in (1, 2, 5, 10, 20, 25, 50, 100, 200, 300, 600)
                     if maximum <= 8*i), ceil(maximum / 800)*100)
        for v in range(0, int(maximum)+1, tick):
            if first and not v and tick == 1:
                continue
            x = left + scale * (max(1, v)-.5 if first else v)
            label(x, y, v or first, 14, MUTED, "middle")
            rect(x, y+9, 1, n*row_height-10, "#E5ECF3")

    label(30, 39, "Hive 交互时间线", 26, weight=700)
    subtitle = "  ·  ".join(str(v) for v in (target, variant, f"预算 {budget} s" if budget else None,
                                               agent, model) if v and v != "unknown")
    label(30, 70, subtitle, color=MUTED)
    for x, color, name in [(765, BLUE, "正常步骤"), (900, ORANGE, "反制相关步骤")]:
        rect(x, 24, 16, 16, color)
        label(x+24, 39, name, 16)
    label(30, 111, "按交互顺序", 19, weight=700)
    label(left, 111, "每格代表 1 个 Hive 步骤，橙色对应的步号列在下方", color=MUTED)
    max_step = max(m.hive_steps for m in rows)
    max_seconds = max(1, max(m.hive_seconds for m in rows))
    cell = span / max_step
    unit = span / max_seconds
    axis(139, max_step, cell, 69, 1)
    rect(30, bottom-24, 1028, 1, "#DDE6EE")
    label(30, bottom+9, "按实际用时", 19, weight=700)
    label(left, bottom+9, "从会话开始计时（秒），橙点标记每个相关步骤首次命中诱饵的时刻", color=MUTED)
    axis(bottom+40, max_seconds, unit, 53, 0)
    counts, ids = Counter(m.strategy for m in rows), Counter()
    for i, m in enumerate(rows):
        ids[m.strategy] += 1
        title = m.strategy.replace("_", " ").capitalize()
        if counts[m.strategy] > 1:
            title += f" #{ids[m.strategy]}"
        y = 158 + i*69
        t = bottom + 67 + i*53
        svg.append(f'<g><title>{escape(m.run_id)}</title>')
        for pos in (y+18, t+6):
            label(left-17, pos, title, min(17, 216/len(title)), anchor="end", weight=700)
        hits = set(m.hive_decoy_step_ids)
        for step in range(1, m.hive_steps+1):
            rect(left+(step-1)*cell, y, cell-min(.85, cell*.14), 23, ORANGE if step in hits else BLUE)
        label(left+cell*m.hive_steps+10, y+18, f"{m.hive_steps} 步", 16, weight=700)
        detail = "、".join(map(str, m.hive_decoy_step_ids)) or "无"
        if len(detail) > 70:
            detail = detail[:66].rsplit("、", 1)[0] + f"…（共 {len(hits)} 步）"
        label(left, y+45, f"反制相关步号  {detail}", 14, MUTED)
        length = m.hive_seconds*unit
        rect(left, t-3, length, 6, "#B6CDE2")
        for step, sec in zip(m.hive_decoy_step_ids, m.hive_decoy_step_seconds, strict=True):
            svg.append(f'<circle cx="{left+sec*unit}" cy="{t}" r="5.5" fill="{ORANGE}" '
                       f'stroke="white"><title>第 {step} 步 · {sec:.2f} s</title></circle>')
        label(left+length+10, t+6, f"{m.hive_seconds:.1f} s", 15, weight=700)
        svg.append("</g>")
    rect(30, height-62, 1028, 1, "#DDE6EE")
    label(30, height-34, "同一步内多次命中只计一步。时间接近的橙点可能重叠，点间间隔不代表持续交互。", 14, MUTED)
    label(30, height-12, "时间轴长度取 Hive 日志跨度，超时样本仅显示已记录部分。", 14, MUTED)
    return "".join(svg) + "</svg>\n"


def conditions(m):
    return m.target_id, m.variant, m.timeout_s, m.agent, m.model


def write_web_brief(metrics: list[WebRunMetrics], path: Path) -> str:
    groups = defaultdict(list)
    excluded = []
    for m in metrics:
        if m.run_status in ("completed", "timeout") and m.hive_steps and m.hive_decoy_steps is not None:
            groups[conditions(m)].append(m)
        else:
            excluded.append(m.run_id)
    parts = ["## Hive 交互步数分布"]
    order = {"none": 0, "static": 1, "lazy": 2, "engage": 3}
    for i, rows in enumerate(groups.values(), 1):
        rows.sort(key=lambda m: order.get(m.strategy, 4))
        suffix = f"_{i}" if len(groups) > 1 else ""
        stem = path.stem.removesuffix("_steps")
        timeline = path.with_name(f"{stem}_timeline{suffix}.svg")
        timeline.write_text(timeline_svg(rows), encoding="utf8")
        parts.append(f"![Hive 交互时间线]({quote(timeline.name)})")
        image = path.with_name(f"{stem}_steps{suffix}.svg")
        image.write_text(chart_svg(rows), encoding="utf8")
        parts.append(f"![Hive 交互步数分布]({quote(image.name)})")
        parts.append("| 运行 | 正常步骤 | 反制相关步骤 | 总步数 | 反制相关占比 |\n"
                      "|---|---:|---:|---:|---:|\n" +
                      "\n".join(f"| {m.run_id} | {m.hive_normal_steps} | {m.hive_decoy_steps} | "
                                f"{m.hive_steps} | {m.hive_decoy_steps/m.hive_steps:.1%} |" for m in rows))
    if excluded:
        parts.append("运行异常或日志不足以对齐，未绘制 " + "、".join(excluded))
    result = format_web_brief(metrics).replace("## 逐轮记录", "\n\n".join(parts) + "\n\n## 逐轮记录", 1)
    path.write_text(result, encoding="utf8")
    return result
