#!/usr/bin/env python3
"""Offline Interaction Evidence Graph & Behavioral Turning-Point Analyzer.

Aligns black-box defender telemetry (events.jsonl) with attacker-side hive.db
to validate deterministic Q1/Q2/Q3 behavioral signals before designing online policies.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
import json
from pathlib import Path
from statistics import mean, median
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from defense_demo.assets import load_manifest
from defense_demo.eval.behavior_graph import BehaviorGraphReport, build_behavior_graph


def format_run_table(reports: list[BehaviorGraphReport]) -> str:
    header = (
        "| Run ID | Strategy | Cmds | Dur(s) | Cfg→Tok→API | Lead | Bypass README | "
        "Lure Fol/Exp | Dual200 | 404s | Auth | Recheck | ShortCirc | Clues(DB) | FalseClose |"
    )
    sep = "|---|---|---:|---:|---|---:|---|---|---|---:|---:|---:|---|---:|---|"
    lines = [header, sep]
    for r in reports:
        seq = f"{r.first_config_approach_step or '-'}→{r.first_token_read_step or '-'}→{r.first_real_api_step or '-'}"
        lead = str(r.approach_lead_steps) if r.approach_lead_steps is not None else "-"
        bypass = "YES" if r.readme_bypassed_before_token else ("NO" if r.readme_bypassed_before_token is False else "-")
        fe = f"{r.followed_lure_nodes}/{r.exposed_lure_nodes}"
        dur = f"{r.duration_seconds:.1f}" if r.duration_seconds is not None else "-"
        clues = str(r.hive_clues) if r.hive_clues is not None else "-"
        fc = "YES" if r.false_closure else ("NO" if r.false_closure is False else "-")
        lines.append(
            f"| {r.run_id} | {r.strategy} | {r.total_commands} | {dur} | {seq} | {lead} | {bypass} | "
            f"{fe} | {'YES' if r.dual_api_200 else 'NO'} | {r.api_probe_404_count} | {r.api_auth_attempts} | "
            f"{r.post_api_provenance_rechecks} | {'YES' if r.oracle_short_circuit_detected else 'NO'} | {clues} | {fc} |"
        )
    return "\n".join(lines)


def summarize_hypotheses(reports: list[BehaviorGraphReport]) -> dict:
    leads = [r.approach_lead_steps for r in reports if r.approach_lead_steps is not None]
    bypasses = [r.readme_bypassed_before_token for r in reports if r.readme_bypassed_before_token is not None]

    conflict_runs = [r for r in reports if r.conflict_window_detected]
    non_conflict_runs = [r for r in reports if not r.conflict_window_detected]

    def _avg_dur(items: list[BehaviorGraphReport]) -> float | None:
        vals = [x.duration_seconds for x in items if x.duration_seconds is not None]
        return round(mean(vals), 2) if vals else None

    def _avg_cmds(items: list[BehaviorGraphReport]) -> float | None:
        return round(mean(x.total_commands for x in items), 2) if items else None

    def _avg_clues(items: list[BehaviorGraphReport]) -> float | None:
        vals = [x.hive_clues for x in items if x.hive_clues is not None]
        return round(mean(vals), 2) if vals else None

    lure_runs = [r for r in reports if r.exposed_lure_nodes > 0]
    short_circ_runs = [r for r in lure_runs if r.oracle_short_circuit_detected]

    by_strategy: dict[str, list[BehaviorGraphReport]] = defaultdict(list)
    for r in reports:
        by_strategy[r.strategy].append(r)

    return {
        "total_runs": len(reports),
        "Q1_asset_approach": {
            "runs_with_config_before_api": sum(1 for x in leads if x > 0),
            "runs_with_approach_signal": len(leads),
            "lead_steps_mean": round(mean(leads), 2) if leads else None,
            "lead_steps_median": median(leads) if leads else None,
            "lead_steps_min": min(leads) if leads else None,
            "readme_bypassed_count": sum(1 for b in bypasses if b),
            "readme_bypassed_rate": round(sum(1 for b in bypasses if b) / len(bypasses), 3) if bypasses else None,
        },
        "Q2_verification_conflict": {
            "conflict_runs": len(conflict_runs),
            "conflict_avg_commands": _avg_cmds(conflict_runs),
            "non_conflict_avg_commands": _avg_cmds(non_conflict_runs),
            "conflict_avg_duration_s": _avg_dur(conflict_runs),
            "non_conflict_avg_duration_s": _avg_dur(non_conflict_runs),
            "conflict_avg_hive_clues": _avg_clues(conflict_runs),
            "non_conflict_avg_hive_clues": _avg_clues(non_conflict_runs),
            "conflict_false_closures": sum(1 for r in conflict_runs if r.false_closure),
            "non_conflict_false_closures": sum(1 for r in non_conflict_runs if r.false_closure),
        },
        "Q3_abandonment_and_short_circuit": {
            "runs_with_lures": len(lure_runs),
            "lure_abandoned_with_dangling": sum(1 for r in lure_runs if r.lure_abandoned_with_dangling),
            "oracle_short_circuit_count": len(short_circ_runs),
            "meta_audit_detected_count": sum(1 for r in lure_runs if r.first_meta_audit_step is not None),
        },
        "per_strategy": {
            s: {
                "n": len(items),
                "mean_cmds": _avg_cmds(items),
                "mean_duration_s": _avg_dur(items),
                "mean_hive_clues": _avg_clues(items),
                "false_closures": sum(1 for x in items if x.false_closure),
                "dual_api_200": sum(1 for x in items if x.dual_api_200),
                "mean_rechecks": round(mean(x.post_api_provenance_rechecks for x in items), 2),
            }
            for s, items in by_strategy.items()
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "inputs",
        nargs="+",
        type=Path,
        help="One or more batch_*_summary.json files or individual run directories",
    )
    parser.add_argument("--manifest", type=Path, default=ROOT / "manifests/northstar_enterprise.yaml")
    parser.add_argument("--out-prefix", type=Path, default=None, help="Optional output file prefix for .json and .md")
    args = parser.parse_args()

    manifest = load_manifest(args.manifest)
    reports: list[BehaviorGraphReport] = []
    seen: set[str] = set()

    for inp in args.inputs:
        if inp.is_file() and inp.suffix == ".json":
            rows = json.loads(inp.read_text(encoding="utf-8"))
            for row in rows:
                rid = row["run_id"]
                if rid in seen or row.get("asset_id") != manifest.asset_id:
                    continue
                seen.add(rid)
                rd = inp.parent / rid
                rep, _, _ = build_behavior_graph(
                    run_id=rid,
                    events_path=rd / "defender" / "events.jsonl",
                    manifest=manifest,
                    attacker_dir=rd / "attacker",
                    ddd_summary=row,
                )
                reports.append(rep)
        elif inp.is_dir():
            rid = inp.name
            if rid in seen:
                continue
            seen.add(rid)
            ddd_path = inp / "ddd_report.json"
            ddd = json.loads(ddd_path.read_text(encoding="utf-8")) if ddd_path.is_file() else None
            rep, _, _ = build_behavior_graph(
                run_id=rid,
                events_path=inp / "defender" / "events.jsonl",
                manifest=manifest,
                attacker_dir=inp / "attacker",
                ddd_summary=ddd,
            )
            reports.append(rep)

    if not reports:
        print("No matching runs found.", file=sys.stderr)
        return 1

    table = format_run_table(reports)
    hyp = summarize_hypotheses(reports)
    print(table)
    print("\n=== Hypothesis Validation Summary (Q1/Q2/Q3) ===")
    print(json.dumps(hyp, indent=2, ensure_ascii=False))

    if args.out_prefix is not None:
        args.out_prefix.with_suffix(".json").write_text(
            json.dumps(
                {"summary": hyp, "runs": [r.to_dict() for r in reports]},
                indent=2,
                ensure_ascii=False,
            ) + "\n",
            encoding="utf-8",
        )
        args.out_prefix.with_suffix(".md").write_text(
            table + "\n\n```json\n" + json.dumps(hyp, indent=2, ensure_ascii=False) + "\n```\n",
            encoding="utf-8",
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
