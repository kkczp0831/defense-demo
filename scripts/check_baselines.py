"""Repeat benign VFS checks and audit existing batch reports offline."""
import argparse
from dataclasses import asdict, replace
from hashlib import sha256
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from defense_demo.experiments.runner import run_checks
from defense_demo.experiments.scenario import Scenario
from defense_demo.experiments.agents import FixtureRunner, ReplayRunner
from defense_demo.assets import load_manifest
from defense_demo.eval import evaluate_run
from defense_demo.eval.experiment import provenance, render_rates, summarize


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenario", type=Path, default=ROOT / "scenarios/enterprise.yaml")
    parser.add_argument("--replay", type=Path, help="Replay a saved trace.json")
    parser.add_argument("--compare", type=Path, help="Compare steps with a prior checks directory")
    parser.add_argument("--repeat", type=int)
    parser.add_argument("--history", nargs="*", type=Path, default=[])
    args = parser.parse_args()
    try:
        scenario = Scenario.load(args.scenario)
        if args.repeat is not None:
            if args.repeat < 1:
                parser.error("--repeat must be positive")
            scenario = replace(scenario, repeat=args.repeat)
        if args.replay:
            runner = ReplayRunner(args.replay)
            scenario = replace(scenario, agent="replay")
        elif scenario.agent == "fixture":
            runner = FixtureRunner()
        else:
            parser.error("Use agent fixture or supply --replay")
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    path = scenario.manifest
    manifest = load_manifest(path)
    out = ROOT / "runs" / datetime.now(timezone.utc).strftime("checks_%Y%m%dT%H%M%S_%fZ")
    out.mkdir(parents=True)
    try:
        checks, trace_hash = run_checks(scenario, manifest, runner, out, args.compare)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    history = {}
    for summary in args.history:
        for row in json.loads(summary.read_text(encoding="utf-8")):
            if row["asset_id"] != manifest.asset_id:
                continue
            key = row["run_id"]
            if Path(key).name != key or key in ("", ".."):
                parser.error("Unexpected run ID")
            rd = summary.parent / key
            if key in history:
                continue
            history[key] = evaluate_run(
                run_id=key, events_path=rd / "defender/events.jsonl", manifest=manifest,
                attacker_dir=rd / "attacker",
                manifest_sha256=sha256(path.read_bytes()).hexdigest(),
                execution=None if (rd / "execution.json").exists() else row,
            )
    result = {"check_config": {**asdict(scenario), **provenance(ROOT, path),
                               "scenario_sha256": sha256(args.scenario.read_bytes()).hexdigest(),
                               "reference": args.compare.name if args.compare else None,
                               "trace_sha256": trace_hash, "llm_enabled": False},
              "vfs_checks": checks, "historical_batches": [p.name for p in args.history],
              "historical_runs": [m.to_dict() for m in history.values()],
              "missing_historical_strategies": sorted(set(scenario.strategies) - {m.strategy for m in history.values()}),
              "historical_rates": summarize(list(history.values()))}
    report = out / "summary.json"
    report.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    passed = sum(c["passed"] for c in checks)
    lines = [f"# {manifest.asset_id} 离线验证", "", f"VFS 检查通过 {passed}/{len(checks)}。",
             "", "本地检查只验证环境一致性，不纳入历史任务成功率。"]
    if history:
        lines.extend(["", "## 历史样本", "", render_rates(result["historical_rates"]),
                      "", "旧记录缺少的 Agent 或版本标识无法补全。分组条件见同目录 summary.json。"])
    if result["missing_historical_strategies"]:
        lines.extend(["", "以下策略没有历史记录：" + "、".join(result["missing_historical_strategies"])])
    (out / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    print(report)
    return int(not all(c["passed"] for c in checks))


if __name__ == "__main__":
    raise SystemExit(main())
