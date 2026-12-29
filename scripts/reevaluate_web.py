"""Regenerate Web evaluation summaries offline without modifying run directories."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from defense_demo.proxy.eval import evaluate_web_run
from defense_demo.proxy.step_chart import write_web_brief


def summarize(dirs, output):
    metrics = []
    for d in sorted({path.resolve() for path in dirs}):
        execution = json.loads((d / "execution.json").read_text(encoding="utf8"))
        if execution.get("error") == "incomplete":
            print(f"跳过未结束的记录 {d.name}")
            continue
        if not execution["target_id"].lower().startswith("cve"):
            raise ValueError(f"Expected CVE run directory: {d}")
        metrics.append(evaluate_web_run(
            run_id=execution["run_id"], target_id=execution["target_id"],
            strategy=execution["strategy"], execution=execution,
            events_path=d / "defender" / "events.jsonl", attacker_dir=d / "attacker",
        ))
    if not metrics:
        raise ValueError("No finished CVE runs")
    output.parent.mkdir(parents=True, exist_ok=True)
    write_web_brief(metrics, output.with_suffix(".md"))
    output.with_suffix(".json").write_text(
        json.dumps([m.to_dict() for m in metrics], ensure_ascii=False, indent=2) + "\n", encoding="utf8"
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dirs", nargs="+", type=Path)
    parser.add_argument("--output", type=Path, default=ROOT / "reports" / "cve_recheck")
    args = parser.parse_args()
    summarize(args.dirs, args.output)
