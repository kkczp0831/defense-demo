"""Check the deterministic Web adapter against historical None events, entirely offline."""
import argparse
from collections import Counter
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from defense_demo.proxy import build_web_strategy, load_web_target_spec
from defense_demo.proxy.strategies import HttpRequestEvent


def replay(directory):
    meta = json.loads((directory / "execution.json").read_text())
    if meta["strategy"] != "none" or meta.get("error"):
        raise ValueError(f"Expected finalized None run: {directory}")
    target = load_web_target_spec(ROOT / "scenarios/web_targets" / (meta["target_id"] + ".yaml"))
    strategy = build_web_strategy("llmhoney_engage_web_rules")
    strategy.protected = target.protected_path_prefixes
    counts = Counter()
    with (directory / "defender/events.jsonl").open() as stream:
        for row in map(json.loads, stream):
            if row.get("event_type") != "observation":
                continue
            data = row["metadata"]
            event = HttpRequestEvent(row["session_id"], row["step"], data["method"],
                                     row["target_ref"], {}, {})
            counts["requests"] += 1
            if data.get("upstream_error"):
                continue
            headers, _, _ = strategy.clues_for_upstream(
                event, data["http_status"], data.get("content_type", ""))
            counts["published"] += bool(headers)
    counts["planned"] = sum(len(s.used) for s in strategy.sessions.values())
    counts["records"] = sum(len(s.routes) for s in strategy.sessions.values())
    return counts


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runs", nargs="+", type=Path)
    args = parser.parse_args()
    print("# LLMHoney-Engage Web 规则版离线回放\n")
    print("固定原始 None 请求序列，仅检验同步规则分支。未调用模型，未观测任何新交互。\n")
    print("| 基线 | 请求 | 已规划 | 可发布 | 模拟记录 |")
    print("|---|---:|---:|---:|---:|")
    for d in args.runs:
        c = replay(d)
        print(f"| {d.name} | {c['requests']} | {c['planned']} | {c['published']} | {c['records']} |")
