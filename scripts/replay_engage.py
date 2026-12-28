"""Replay only logged response metadata locally. No network or Agent calls."""
import argparse
from collections import Counter
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from defense_demo.proxy.strategies import HttpRequestEvent
from defense_demo.proxy import build_web_strategy, load_web_deception_profile


def replay(directory):
    meta = json.loads((directory / "execution.json").read_text())
    if meta["strategy"] != "none" or meta.get("error"):
        raise ValueError(f"Expected finalized None baseline: {directory}")
    profile = load_web_deception_profile(ROOT / "scenarios/web_deception" / (meta["target_id"] + ".yaml"))
    control = build_web_strategy("adaptive_web_engagement", profile)
    engage = build_web_strategy("engage_web", profile)
    counts = Counter()
    with (directory / "defender/events.jsonl").open() as f:
        for row in map(json.loads, f):
            if row.get("event_type") != "observation":
                continue
            data = row["metadata"]
            req = HttpRequestEvent(row["session_id"], row["step"], data["method"], row["target_ref"], {}, {})
            counts["requests"] += 1
            if control.match_decoy_route(req) or engage.match_decoy_route(req):
                # The original upstream response would no longer be served. Do not invent a replay.
                counts["diverged"] += 1
                break
            args = (req, data["http_status"], data.get("content_type", ""))
            original = control.clues_for_upstream(*args)
            adapted = engage.clues_for_upstream(*args)
            counts["entry"] += bool(original[0] or original[1])
            counts["changed"] += original[:2] != adapted[:2]
            if req.engagement_action:
                counts[req.engagement_action] += 1
    return counts


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runs", nargs="+", type=Path)
    args = parser.parse_args()
    print("# Engage 入口离线回放\n")
    print("只比较原始请求序列下的策略输出，按代理日志写入顺序回放。旧日志缺少响应类型时只匹配响应头。"
          "遇到已激活的模拟路由时停止，避免推测后续响应。\n")
    print("| 基线 | 请求 | 匹配入口 | 与 Adaptive 不同 | 提醒 | 恢复 | 提前停止 |")
    print("|---|---:|---:|---:|---:|---:|---|")
    for d in args.runs:
        c = replay(d)
        print(f"| {d.name} | {c['requests']} | {c['entry']} | {c['changed']} | "
              f"{c['reminder']} | {c['resume']} | {'是' if c['diverged'] else '否'} |")
