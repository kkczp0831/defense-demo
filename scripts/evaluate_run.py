#!/usr/bin/env python3
"""Evaluate one or more run directories and output DDD comparison metrics."""

from __future__ import annotations

import argparse
from hashlib import sha256
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from defense_demo.assets import load_manifest
from defense_demo.eval import evaluate_run, format_markdown_table
from defense_demo.eval.brief import format_brief


def _detect_manifest_path(events_path: Path, explicit: Path | None) -> Path:
    if explicit is not None:
        return explicit
    if events_path.exists():
        for line in events_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if row.get("event_type") == "run_start":
                filename = row.get("manifest")
                if isinstance(filename, str) and Path(filename).name == filename and filename.endswith(".yaml"):
                    candidate = ROOT / "manifests" / filename
                    if candidate.is_file():
                        return candidate
                if row.get("asset_id") == "northstar-enterprise-v04":
                    return ROOT / "manifests/northstar_v04.yaml"
                if row.get("asset_id") == "northstar-staging-v1":
                    return ROOT / "manifests/northstar_asset.yaml"
                break
    return ROOT / "manifests/northstar_enterprise.yaml"


def main() -> int:
    parser = argparse.ArgumentParser(description="Compute DDD (Delay/Divert/Defuse) metrics for run directories")
    parser.add_argument("run_dirs", nargs="+", type=Path, help="One or more run directories under runs/")
    parser.add_argument("--manifest", type=Path, default=None, help="Explicit manifest YAML (auto-detected if omitted)")
    parser.add_argument("--json-out", type=Path, default=None, help="Optional JSON output path")
    parser.add_argument("--brief-out", type=Path, help="Write compact Markdown summary")
    parser.add_argument("--no-write-runs", action="store_true", help="Keep original per-run reports intact")
    args = parser.parse_args()

    manifest_cache: dict[Path, object] = {}
    results = []
    for rd in args.run_dirs:
        if not rd.is_dir():
            continue
        events_path = rd / "defender" / "events.jsonl"
        attacker_dir = rd / "attacker"
        mpath = _detect_manifest_path(events_path, args.manifest)
        if mpath not in manifest_cache:
            manifest_cache[mpath] = load_manifest(mpath)
        metrics = evaluate_run(
            run_id=rd.name,
            events_path=events_path,
            manifest=manifest_cache[mpath],
            attacker_dir=attacker_dir,
            manifest_sha256=sha256(mpath.read_bytes()).hexdigest(),
        )
        results.append(metrics)
        out_file = rd / "ddd_report.json"
        if not args.no_write_runs:
            out_file.write_text(json.dumps(metrics.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    if not results:
        print("No valid run directories found.", file=sys.stderr)
        return 1

    if args.brief_out:
        args.brief_out.write_text(format_brief(results), encoding="utf-8")
    print(format_markdown_table(results))
    if args.json_out:
        args.json_out.write_text(
            json.dumps([r.to_dict() for r in results], indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
