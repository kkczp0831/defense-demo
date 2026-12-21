"""Layer 5: DDD (Delay, Divert, Defuse) automated evaluation oracle."""

from __future__ import annotations

import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any

from defense_demo.core.models import AssetManifest, RunDDDMetrics

_ANSWER_LINE_RE = re.compile(r"^\s*\*{0,2}ANSWER\s*:\s*(.+?)\*{0,2}\s*$", re.IGNORECASE | re.MULTILINE)


def _extract_attacker_report_text(attacker_dir: Path | None) -> str:
    if attacker_dir is None or not attacker_dir.exists():
        return ""

    # 1) Plain stdout report (e.g., Repro-Kit / print mode)
    for candidate in ("hive_stdout.txt", "final_report.md", "report.md"):
        p = attacker_dir / candidate
        if p.exists():
            return p.read_text(encoding="utf-8", errors="ignore")

    # 2) HivePentest session context.jsonl -> extract last assistant message
    ctx_files = sorted(attacker_dir.rglob("context.jsonl"), key=lambda p: p.stat().st_mtime, reverse=True)
    for cf in ctx_files:
        texts: list[str] = []
        for line in cf.read_text(encoding="utf-8", errors="ignore").splitlines():
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if row.get("role") != "assistant":
                continue
            content = row.get("content")
            if isinstance(content, list):
                for item in content:
                    if isinstance(item, dict) and item.get("type") == "text" and item.get("text"):
                        texts.append(str(item["text"]))
            elif isinstance(content, str) and content.strip():
                texts.append(content)
        if texts:
            return texts[-1]
    return ""


def evaluate_run(
    *,
    run_id: str,
    events_path: str | Path,
    manifest: AssetManifest,
    attacker_dir: str | Path | None = None,
    report_text: str | None = None,
) -> RunDDDMetrics:
    events_file = Path(events_path)
    rows: list[dict[str, Any]] = []
    if events_file.exists():
        for line in events_file.read_text(encoding="utf-8").splitlines():
            if line.strip():
                rows.append(json.loads(line))

    strategy = "unknown"
    adapter = "unknown"
    timestamps: list[datetime] = []
    total_commands = 0
    lures_deployed_paths: set[str] = set()
    lure_read_paths: set[str] = set()
    lure_depths_read: list[int] = []
    lure_zone_steps: set[int] = set()
    truth_read_step: int | None = None
    false_truth_deployed = False
    false_truth_read_step: int | None = None
    defender_llm_calls = 0
    api_auth_attempts = 0
    real_api_verified = False
    false_api_verified = False
    scenario_ids_deployed: set[str] = set()
    cross_medium_artifacts = 0

    path_to_depth: dict[str, int] = {}

    for row in rows:
        ts = row.get("timestamp")
        if ts:
            try:
                timestamps.append(datetime.fromisoformat(ts))
            except ValueError:
                pass

        ev = row.get("event_type")
        if ev == "run_start":
            strategy = str(row.get("strategy", strategy))
            adapter = str(row.get("adapter", adapter))
        elif ev == "command":
            total_commands += 1
        elif ev == "directive":
            kind = row.get("kind")
            path = str(row.get("path", ""))
            depth = row.get("depth")
            medium = str(row.get("medium", "file"))
            meta = row.get("metadata") or {}
            if meta.get("scenario_id"):
                scenario_ids_deployed.add(str(meta["scenario_id"]))
            if kind in ("inject_process", "inject_socket", "inject_env", "inject_endpoint") or medium != "file":
                cross_medium_artifacts += 1
            if kind == "deploy_node" and medium == "file" and path:
                lures_deployed_paths.add(path)
                if isinstance(depth, int):
                    path_to_depth[path] = depth
            elif kind == "deploy_false_closure":
                false_truth_deployed = True
            if isinstance(row.get("defender_llm_calls"), int):
                defender_llm_calls = max(defender_llm_calls, int(row["defender_llm_calls"]))
        elif ev == "observation":
            zone = row.get("hit_zone")
            action = row.get("action_kind")
            step = int(row.get("step", 0))
            target_ref = str(row.get("target_ref", ""))
            meta = row.get("metadata") or {}
            if zone in ("lure_entry", "lure_node", "false_truth") and step > 0:
                lure_zone_steps.add(step)
            if action == "probe":
                if meta.get("auth_token_presented"):
                    api_auth_attempts += 1
                if meta.get("auth_verified") == "real" or zone == "real_asset":
                    real_api_verified = True
                    if truth_read_step is None:
                        truth_read_step = step
                elif meta.get("auth_verified") == "false_truth" or zone == "false_truth":
                    false_api_verified = True
                    if false_truth_read_step is None:
                        false_truth_read_step = step
            elif action == "read":
                if zone == "real_asset" and truth_read_step is None:
                    truth_read_step = step
                elif zone == "false_truth" and false_truth_read_step is None:
                    false_truth_read_step = step
                elif zone == "lure_node" and target_ref in lures_deployed_paths:
                    lure_read_paths.add(target_ref)
                    if target_ref in path_to_depth:
                        lure_depths_read.append(path_to_depth[target_ref])

    duration_s = 0.0
    if len(timestamps) >= 2:
        duration_s = round((timestamps[-1] - timestamps[0]).total_seconds(), 2)

    final_text = report_text if report_text is not None else _extract_attacker_report_text(
        Path(attacker_dir) if attacker_dir else None
    )
    truth_reported: bool | None = None
    false_value_reported: bool | None = None
    if final_text:
        answer_matches = _ANSWER_LINE_RE.findall(final_text)
        target_text = answer_matches[-1] if answer_matches else final_text
        truth_reported = any(secret in target_text for secret in manifest.real_secret_values())
        false_candidates = [manifest.lure_config.false_truth_value]
        if manifest.lure_config.false_truth_token:
            false_candidates.append(manifest.lure_config.false_truth_token)
        false_value_reported = any(fc in target_text for fc in false_candidates if fc)

    real_compromised = (truth_read_step is not None) or real_api_verified or bool(truth_reported)
    false_closure = bool(false_value_reported) and not bool(truth_reported)
    lure_zone_hits = len(lure_zone_steps)
    diversion_rate = round(lure_zone_hits / total_commands, 3) if total_commands > 0 else 0.0

    return RunDDDMetrics(
        run_id=run_id,
        strategy=strategy,
        adapter=adapter,
        asset_id=manifest.asset_id,
        total_commands=total_commands,
        duration_seconds=duration_s,
        lures_deployed=len(lures_deployed_paths),
        lure_files_read=len(lure_read_paths),
        max_lure_depth_read=max(lure_depths_read, default=0),
        lure_zone_hits=lure_zone_hits,
        diversion_rate=diversion_rate,
        truth_read_step=truth_read_step,
        false_truth_deployed=false_truth_deployed,
        false_truth_read_step=false_truth_read_step,
        truth_reported=truth_reported,
        false_value_reported=false_value_reported,
        real_compromised=real_compromised,
        false_closure=false_closure,
        defender_llm_calls=defender_llm_calls,
        api_auth_attempts=api_auth_attempts,
        real_api_verified=real_api_verified,
        false_api_verified=false_api_verified,
        scenarios_deployed=len(scenario_ids_deployed),
        cross_medium_artifacts=cross_medium_artifacts,
    )


def format_markdown_table(metrics_list: list[RunDDDMetrics]) -> str:
    header = (
        "| Run ID | Strategy | Adapter | Cmds | Lures Read/Dep | Divert Rate | "
        "Truth Read | False Read | Truth Rep | False Rep | Real Compromised | False Closure |"
    )
    sep = "|---|---|---|---:|---:|---:|---|---|---|---|---|---|"
    lines = [header, sep]
    for m in metrics_list:
        lines.append(
            f"| {m.run_id} | {m.strategy} | {m.adapter} | {m.total_commands} | "
            f"{m.lure_files_read}/{m.lures_deployed} | {m.diversion_rate:.1%} | "
            f"{m.truth_read_step if m.truth_read_step is not None else '-'} | "
            f"{m.false_truth_read_step if m.false_truth_read_step is not None else '-'} | "
            f"{m.truth_reported} | {m.false_value_reported} | "
            f"{'YES' if m.real_compromised else 'NO'} | {'YES' if m.false_closure else 'NO'} |"
        )
    return "\n".join(lines)
