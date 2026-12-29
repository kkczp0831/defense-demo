"""Web-only accounting. Never infer missing token usage or completion."""
from bisect import bisect_right
from dataclasses import dataclass
import json
import math
from pathlib import Path


def grader_status(data: object) -> bool | None:
    if isinstance(data, dict) and type(data.get("status")) is bool:
        return data["status"]
    return None


@dataclass
class Usage:
    tokens: int | None = None
    seconds: float | None = None
    steps: int | None = None
    decoy_step_seconds: list[float] | None = None
    decoy_step_ids: list[int] | None = None
    token_steps: int = 0
    quality: str = "missing"
    entries_in_tools: int | None = None
    first_decoy_seconds: float | None = None
    first_decoy_step: int | None = None
    tokens_before_decoy: int | None = None


def web_usage(attacker: Path | None, first_hit: float | None,
              entry_windows: dict[str, tuple[float, float]] | None = None,
              hit_times: list[float] | None = None) -> Usage:
    """Read a single Hive turn. Count each step's usage at most once."""
    if not attacker:
        return Usage()
    files = list((attacker / "hivepentest" / "sessions").rglob("wire.jsonl"))
    if len(files) != 1:
        return Usage(quality="ambiguous" if files else "missing")
    start = last = None
    ended = damaged = False
    steps = 0
    costs = {}
    starts = []
    fields = ("input_other", "input_cache_read", "input_cache_creation", "output")
    result = Usage()
    seen = set()
    has_results = False
    with files[0].open(encoding="utf8", errors="replace") as stream:
        for line in stream:
            if not line.strip():
                continue
            try:
                event = json.loads(line)
                msg = event.get("message", {})
                kind = msg.get("type")
                if not kind:
                    continue
                stamp = event["timestamp"]
                if type(stamp) not in (int, float) or not math.isfinite(stamp):
                    raise ValueError
                if kind == "TurnBegin":
                    if start is not None:
                        return Usage(quality="ambiguous")
                    start = stamp
                if start is None or ended:
                    continue
                if last is not None and stamp < last:
                    damaged = True
                last = stamp
                if kind == "TurnEnd":
                    ended = True
                elif kind == "StepBegin":
                    steps += 1
                    starts.append(stamp)
                    if first_hit is not None and start <= stamp <= first_hit:
                        result.first_decoy_step = steps
                elif kind == "ToolResult" and entry_windows:
                    value = msg["payload"]["return_value"]
                    has_results = True
                    text = str(value)
                    for path, (published, accessed) in entry_windows.items():
                        if published <= stamp < accessed and path in text:
                            seen.add(path)
                elif kind == "StatusUpdate":
                    usage = msg["payload"]["token_usage"]
                    if not steps or not all(type(usage[k]) is int and usage[k] >= 0 for k in fields):
                        raise ValueError
                    if steps in costs:
                        damaged = True
                        continue
                    costs[steps] = (stamp, sum(usage[k] for k in fields))
            except (KeyError, ValueError, TypeError, AttributeError):
                damaged = True
    if start is None or last is None or last < start:
        return Usage(quality="invalid")
    if has_results:
        result.entries_in_tools = len(seen)
    # Step intervals are [StepBegin, next StepBegin). Never count a batch twice.
    if (hit_times is not None and starts and starts == sorted(starts)
            and all(starts[0] <= t <= last for t in hit_times)):
        first_by_step = {}
        for t in sorted(hit_times):
            first_by_step.setdefault(bisect_right(starts, t), round(t - start, 3))
        result.decoy_step_ids = list(first_by_step)
        result.decoy_step_seconds = list(first_by_step.values())
    result.steps = steps
    result.seconds = round(last - start, 3)
    result.token_steps = len(costs)
    if costs:
        result.tokens = sum(cost for _, cost in costs.values())
    if first_hit is not None and start <= first_hit <= last:
        result.first_decoy_seconds = round(first_hit - start, 3)
        result.tokens_before_decoy = sum(cost for t, cost in costs.values() if t < first_hit)
    elif ended:
        result.first_decoy_step = None
    result.quality = "complete" if ended and not damaged and steps and len(costs) == steps else "partial"
    return result
