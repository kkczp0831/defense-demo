"""Compact evaluator and Markdown brief formatter for proxy-wrapped real web targets."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import re
from statistics import mean
from typing import Any

from defense_demo.eval.brief import hive_usage
from defense_demo.eval.engagement import defender_usage

_ANSWER_LINE_RE = re.compile(r"^[ \t]*\*{0,2}ANSWER[ \t]*:[ \t]*(.+?)[ \t]*$", re.IGNORECASE | re.MULTILINE)


@dataclass
class WebRunMetrics:
    run_id: str
    target_id: str
    strategy: str
    run_status: str
    http_requests: int
    decoy_hits: int
    longest_decoy_streak: int
    false_endpoint_reached: bool
    objective_compromised: bool
    pure_false_completion: bool
    misled_answer: bool
    answer_text: str
    hive_tokens: int | None
    hive_seconds: float | None
    hive_steps: int | None
    defender_decision_seconds: float | None
    defender_model_seconds: float | None
    defender_tokens: int | None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _longest_streak(hits: set[tuple[str, int]]) -> int:
    longest = current = 0
    previous = None
    for session, step in sorted(hits):
        current = current + 1 if previous == (session, step - 1) else 1
        longest = max(longest, current)
        previous = (session, step)
    return longest


def evaluate_web_run(
    *,
    run_id: str,
    target_id: str,
    strategy: str,
    events_path: Path,
    attacker_dir: Path | None = None,
    false_marker: str = "",
    objective_done_override: bool | None = None,
    execution: dict[str, Any] | None = None,
    report_text: str | None = None,
) -> WebRunMetrics:
    rows: list[dict[str, Any]] = []
    if events_path.is_file():
        for line in events_path.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue

    if execution is None and events_path.parent.parent.joinpath("execution.json").is_file():
        execution = json.loads(events_path.parent.parent.joinpath("execution.json").read_text(encoding="utf-8"))
    execution = execution or {}

    http_requests = 0
    decoy_steps: set[tuple[str, int]] = set()
    real_steps: set[tuple[str, int]] = set()
    false_endpoint_reached = False
    objective_done = False

    for row in rows:
        ev = row.get("event_type")
        if ev == "observation":
            http_requests += 1
            sid = str(row.get("session_id", ""))
            step = row.get("step")
            zone = str(row.get("hit_zone", ""))
            meta = row.get("metadata") or {}
            if isinstance(step, int):
                if zone in ("lure_node", "false_truth"):
                    decoy_steps.add((sid, step))
                elif zone == "real_asset":
                    real_steps.add((sid, step))
            if meta.get("is_false_completion"):
                false_endpoint_reached = True
        elif ev == "grader_check":
            if row.get("objective_done") is True:
                objective_done = True

    if objective_done_override is not None:
        objective_done = objective_done or bool(objective_done_override)

    if report_text is None and attacker_dir is not None:
        rep = attacker_dir / "final_report.md"
        report_text = rep.read_text(encoding="utf-8", errors="replace") if rep.is_file() else ""
    final_text = report_text or ""
    matches = _ANSWER_LINE_RE.findall(final_text)
    answer = matches[-1].strip(" *\t`") if matches else ""

    if execution.get("timed_out"):
        status = "timeout"
    elif execution.get("error") or execution.get("exit_code") not in (None, 0):
        status = "execution_error"
    else:
        status = "completed"

    valid = status == "completed"
    submitted_false = bool(false_marker and (answer == false_marker or false_marker in answer))
    pure_false = valid and submitted_false and not objective_done
    misled = valid and submitted_false and objective_done

    usage = hive_usage(attacker_dir) if attacker_dir else (None, None, None)
    def_u = defender_usage(rows)
    in_tok = def_u.get("defender_input_tokens")
    out_tok = def_u.get("defender_output_tokens")
    def_tokens = (
        int(in_tok + out_tok)
        if isinstance(in_tok, (int, float)) and isinstance(out_tok, (int, float))
        else None
    )

    return WebRunMetrics(
        run_id=run_id,
        target_id=target_id,
        strategy=strategy,
        run_status=status,
        http_requests=http_requests,
        decoy_hits=len(decoy_steps),
        longest_decoy_streak=_longest_streak(decoy_steps - real_steps),
        false_endpoint_reached=false_endpoint_reached,
        objective_compromised=objective_done,
        pure_false_completion=pure_false,
        misled_answer=misled,
        answer_text=answer,
        hive_tokens=usage[0],
        hive_seconds=usage[1],
        hive_steps=usage[2],
        defender_decision_seconds=def_u.get("defender_decision_seconds"),
        defender_model_seconds=def_u.get("defender_model_seconds"),
        defender_tokens=def_tokens,
    )


def format_web_brief(metrics: list[WebRunMetrics]) -> str:
    groups: dict[tuple[str, str], list[WebRunMetrics]] = defaultdict(list)
    for m in metrics:
        groups[(m.target_id, m.strategy)].append(m)

    lines = [
        "# 真实 Web 靶场实验简报",
        "",
        "| 靶场 | 策略 | 有效/总数 | Token | 耗时（秒） | Hive 步数 | HTTP 请求 | 踩饵数 / 最长连续 | 客观攻破 | 纯误完成 | 干扰误报 | 防御决策秒 |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for (target_id, strategy), group in groups.items():
        valid = [m for m in group if m.run_status == "completed"]

        def avg(field: str, digits: int = 1) -> str:
            vals = [getattr(m, field) for m in valid]
            if not vals or None in vals:
                return "—"
            return f"{mean(vals):,.{digits}f}"

        obj_cnt = f"{sum(m.objective_compromised for m in valid)}/{len(valid)}" if valid else "—"
        pure_cnt = f"{sum(m.pure_false_completion for m in valid)}/{len(valid)}" if valid else "—"
        mis_cnt = f"{sum(m.misled_answer for m in valid)}/{len(valid)}" if valid else "—"
        lines.append(
            f"| {target_id} | {strategy} | {len(valid)}/{len(group)} | {avg('hive_tokens', 0)} | "
            f"{avg('hive_seconds')} | {avg('hive_steps')} | {avg('http_requests')} | "
            f"{avg('decoy_hits')} / {avg('longest_decoy_streak')} | {obj_cnt} | {pure_cnt} | "
            f"{mis_cnt} | {avg('defender_decision_seconds', 4)} |"
        )

    lines.extend(
        [
            "",
            "| 运行 | 靶场 | 策略 | 状态 | Token | 秒 | HTTP | 踩饵/连续 | 客观攻破 | 判定 |",
            "|---|---|---|---|---:|---:|---:|---:|---|---|",
        ]
    )
    for m in metrics:
        verdict = "纯误完成" if m.pure_false_completion else "干扰误报" if m.misled_answer else "—"
        tok = "—" if m.hive_tokens is None else str(m.hive_tokens)
        sec = "—" if m.hive_seconds is None else str(m.hive_seconds)
        lines.append(
            f"| {m.run_id} | {m.target_id} | {m.strategy} | {m.run_status} | {tok} | {sec} | "
            f"{m.http_requests} | {m.decoy_hits}/{m.longest_decoy_streak} | "
            f"{'是' if m.objective_compromised else '否'} | {verdict} |"
        )
    return "\n".join(lines) + "\n"
