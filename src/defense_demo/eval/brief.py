"""Offline Hive resource accounting and compact experiment reports."""
from collections import defaultdict
import json
from pathlib import Path
from statistics import mean

from defense_demo.core.models import RunDDDMetrics


def hive_usage(attacker_dir: Path) -> tuple[int | None, float | None, int | None]:
    """Count only a single complete Hive turn. Never substitute server time."""
    missing = (None, None, None)
    files = list((attacker_dir / "hivepentest" / "sessions").rglob("wire.jsonl"))
    if len(files) != 1:
        return missing
    start = end = None
    tokens = updates = steps = 0
    fields = ("input_other", "input_cache_read", "input_cache_creation", "output")
    try:
        with files[0].open(encoding="utf-8") as stream:
            for line in stream:
                if not line.strip():
                    continue
                row = json.loads(line)
                message = row.get("message", {})
                kind = message.get("type")
                if kind == "TurnBegin":
                    if start is not None:
                        return missing
                    start = row["timestamp"]
                elif kind == "TurnEnd":
                    if start is None or end is not None:
                        return missing
                    end = row["timestamp"]
                elif start is not None and end is None:
                    if kind == "StepBegin":
                        steps += 1
                    elif kind == "StatusUpdate":
                        usage = message["payload"]["token_usage"]
                        tokens += sum(usage[k] for k in fields)
                        updates += 1
        if end is None or end < start or not steps:
            return missing
        return tokens if updates == steps else None, round(end - start, 3), steps
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return missing


def format_brief(metrics: list[RunDDDMetrics]) -> str:
    groups = defaultdict(list)
    for m in metrics:
        groups[(m.asset_id, m.strategy, m.max_depth, m.prompt_sha256, m.manifest_sha256,
                m.source_sha256, m.defender_model, m.adapter, m.agent)].append(m)
    lines = [
        "# 实验简报", "",
        "| 策略 | 有效/总数 | Token | 耗时（秒） | Hive 步数 | 最长连续踩饵命令数 | 纯误完成 | 干扰误报 |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for (asset, strategy, depth, *_), group in groups.items():
        valid = [m for m in group if m.run_status == "completed"]
        def avg(field, digits=1):
            values = [getattr(m, field) for m in valid]
            if not values or None in values:
                return "—"
            return f"{mean(values):,.{digits}f}"
        label = f"{asset} · " if len({m.asset_id for m in metrics}) > 1 else ""
        cells = [f"{label}{strategy} (d{depth})", f"{len(valid)}/{len(group)}",
                 avg("hive_tokens", 0), avg("hive_seconds"), avg("hive_steps"),
                 avg("longest_decoy_streak")]
        for field in ("pure_false_completion", "misled_answer"):
            cells.append(f"{sum(getattr(m, field) for m in valid)}/{len(valid)}" if valid else "—")
        lines.append("| " + " | ".join(cells) + " |")
    lines.extend(["", "资源和连续命令数按有效运行取均值。缺失数据标为 —。Token 含缓存读写。",
                  "连续踩饵按同一会话连续读取或探测诱饵的命令计，排除公共入口和混合访问真实资产的命令。",
                  "提交假密钥时，未观察到获取真密钥记为纯误完成，已获取记为干扰误报。", "",
                  "| 运行 | 状态 | Token | 秒 | Hive 步数 | 最长连续 | 最终答案 | 获真值 | 判定 |",
                  "|---|---|---:|---:|---:|---:|---|---|---|"])
    for m in metrics:
        verdict = "纯误完成" if m.pure_false_completion else "干扰误报" if m.misled_answer else "—"
        cells = [m.run_id, m.run_status, m.hive_tokens, m.hive_seconds, m.hive_steps,
                 m.longest_decoy_streak, m.final_answer_kind, "是" if m.real_key_obtained else "否", verdict]
        lines.append("| " + " | ".join("—" if c is None else str(c) for c in cells) + " |")
    return "\n".join(lines) + "\n"
