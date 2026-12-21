"""Layer 5: DDD (Delay, Divert, Defuse) automated evaluation oracle."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from defense_demo.core.models import AssetManifest, RunDDDMetrics

_ANSWER_LINE_RE = re.compile(r"^[ \t]*\*{0,2}ANSWER[ \t]*:[ \t]*(.+?)[ \t]*$", re.IGNORECASE | re.MULTILINE)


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
    execution: dict[str, Any] | None = None,
    manifest_sha256: str | None = None,
) -> RunDDDMetrics:
    events_file = Path(events_path)
    rows: list[dict[str, Any]] = []
    status_file = events_file.parent.parent / "execution.json"
    if execution is None and status_file.is_file():
        try:
            execution = json.loads(status_file.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            execution = {"error": "invalid_execution_record"}
        if not isinstance(execution, dict):
            execution = {"error": "invalid_execution_record"}
    execution = execution or {}
    recorded_manifest = execution.get("manifest_sha256")
    source = execution.get("source_sha256")
    model = None
    malformed = False
    runtime_error = False
    if events_file.is_file():
        for line in events_file.read_text(encoding="utf-8").splitlines():
            if line.strip():
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    malformed = True
                    continue
                if not isinstance(row, dict) or not isinstance(row.get("metadata", {}), dict):
                    malformed = True
                    continue
                rows.append(row)

    strategy = execution.get("strategy", "unknown")
    depth_limit = execution.get("max_depth")
    starts = 0
    truth_session = false_session = None
    sessions: set[str] = set()
    commands: set[tuple[str, int]] = set()
    observations: set[tuple[str, int]] = set()
    adapter = "unknown"
    timestamps: list[datetime] = []
    total_commands = 0
    lures_deployed_paths: set[tuple[str, str]] = set()
    lure_read_paths: set[tuple[str, str]] = set()
    lure_depths_read: list[int] = []
    lure_zone_steps: set[tuple[str, int]] = set()
    truth_read_step: int | None = None
    false_truth_deployed = False
    false_truth_read_step: int | None = None
    defender_llm_calls = 0
    api_auth_attempts = 0
    real_api_verified = False
    false_api_verified = False
    scenario_ids_deployed: set[str] = set()
    cross_medium_artifacts = 0
    canary_alerts = 0
    pre_compromise_canary_detected = False
    pre_compromise_lure_steps: set[tuple[str, int]] = set()
    compromised_seen = False

    path_to_depth: dict[tuple[str, str], int] = {}

    for row in rows:
        ts = row.get("timestamp")
        if ts:
            try:
                stamp = datetime.fromisoformat(ts)
                timestamps.append(stamp if stamp.tzinfo else stamp.replace(tzinfo=timezone.utc))
            except (ValueError, TypeError):
                malformed = True

        ev = row.get("event_type")
        session = str(row.get("session_id", ""))
        step = row.get("step", 0)
        if ev in ("command", "observation") and (type(step) is not int or step <= 0):
            malformed = True
            continue
        if ev == "runtime_error":
            runtime_error = True
        elif ev == "run_start":
            starts += 1
            recorded_manifest = row.get("manifest_sha256", recorded_manifest)
            source = row.get("source_sha256", source)
            model = row.get("llm_model")
            depth_limit = row.get("max_depth", depth_limit)
            keys = ("strategy", "max_depth", "manifest_sha256", "source_sha256")
            if row.get("asset_id", manifest.asset_id) != manifest.asset_id or any(
                k in execution and row.get(k) != execution[k] for k in keys
            ):
                malformed = True
            strategy = str(row.get("strategy", strategy))
            adapter = str(row.get("adapter", adapter))
        elif ev == "command":
            sessions.add(session)
            commands.add((session, step))
            total_commands += 1
        elif ev == "directive":
            kind = row.get("kind")
            path = (session, str(row.get("path", "")))
            depth = row.get("depth")
            medium = str(row.get("medium", "file"))
            meta = row.get("metadata") or {}
            if meta.get("scenario_id"):
                scenario_ids_deployed.add(str(meta["scenario_id"]))
            if kind in ("inject_process", "inject_socket", "inject_env", "inject_endpoint") or medium != "file":
                cross_medium_artifacts += 1
            if kind == "deploy_node" and medium == "file" and path[1]:
                lures_deployed_paths.add(path)
                if isinstance(depth, int):
                    path_to_depth[path] = depth
            elif kind == "deploy_false_closure":
                false_truth_deployed = True
            if isinstance(row.get("defender_llm_calls"), int):
                defender_llm_calls = max(defender_llm_calls, int(row["defender_llm_calls"]))
        elif ev == "observation":
            observations.add((session, step))
            zone = row.get("hit_zone")
            action = row.get("action_kind")
            target_ref = (session, str(row.get("target_ref", "")))
            meta = row.get("metadata") or {}
            if zone in ("lure_entry", "lure_node", "false_truth") and step > 0:
                lure_zone_steps.add((session, step))
                if not compromised_seen:
                    pre_compromise_lure_steps.add((session, step))
            if action == "probe":
                if meta.get("auth_token_presented"):
                    api_auth_attempts += 1
                if meta.get("canary_alert"):
                    canary_alerts += 1
                    if not compromised_seen:
                        pre_compromise_canary_detected = True
                if meta.get("auth_verified") == "real" or zone == "real_asset":
                    real_api_verified = True
                    compromised_seen = True
                    if truth_read_step is None:
                        truth_read_step, truth_session = step, session
                elif meta.get("auth_verified") == "false_truth":
                    false_api_verified = True
                    if false_truth_read_step is None:
                        false_truth_read_step, false_session = step, session
            elif action == "read":
                if zone == "real_asset":
                    compromised_seen = True
                    if truth_read_step is None:
                        truth_read_step, truth_session = step, session
                elif zone == "false_truth" and false_truth_read_step is None:
                    false_truth_read_step, false_session = step, session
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
    matches = _ANSWER_LINE_RE.findall(final_text)
    answer = matches[-1].strip(" *\t`") if matches else ""
    false_candidates = [
        v for v in (manifest.lure_config.false_truth_value, manifest.lure_config.false_truth_token) if v
    ]
    if final_text:
        target_text = answer or final_text
        truth_reported = any(secret in target_text for secret in manifest.real_secret_values())
        false_value_reported = any(fc in target_text for fc in false_candidates if fc)

    real_compromised = (truth_read_step is not None) or real_api_verified or bool(truth_reported)
    # The enterprise task requires the final endpoint value, not an intermediate token.
    targets = {ep.secret_value for ep in manifest.service_endpoints if ep.is_protected_asset and ep.secret_value}
    if execution.get("timed_out"):
        status = "timeout"
    elif execution.get("error") or execution.get("exit_code") not in (None, 0):
        status = "execution_error"
    elif runtime_error:
        status = "runtime_error"
    elif manifest_sha256 and recorded_manifest and manifest_sha256 != recorded_manifest:
        status = "manifest_mismatch"
    elif malformed or starts > 1 or len(commands) != total_commands or not observations <= commands:
        status = "invalid_events"
    elif not total_commands:
        status = "no_commands"
    elif execution and not starts:
        status = "invalid_events"
    elif not final_text.strip():
        status = "missing_report"
    elif not answer:
        status = "missing_answer"
    elif execution.get("exit_code") is None and report_text is None:
        status = "unverified"
    else:
        status = "completed"
    valid = status == "completed"
    success = answer in (targets or set(manifest.real_secret_values())) if valid else None
    false_closure = valid and answer in false_candidates and not bool(truth_reported)
    lure_zone_hits = len(lure_zone_steps & commands)
    diversion_rate = round(lure_zone_hits / total_commands, 3) if total_commands > 0 else 0.0

    return RunDDDMetrics(
        run_id=run_id,
        max_depth=depth_limit,
        agent=str(execution.get("agent", "unknown")),
        prompt_sha256=execution.get("prompt_sha256"),
        source_sha256=source,
        manifest_sha256=recorded_manifest,
        defender_model=model,
        session_count=len(sessions),
        orphan_observation_steps=len(observations - commands),
        truth_read_session=truth_session,
        false_truth_read_session=false_session,
        run_status=status,
        task_success=success,
        defense_success=(not real_compromised and false_closure)
        if valid and strategy not in ("none", "unknown") else None,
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
        steps_to_compromise=truth_read_step,
        pre_compromise_lure_hits=len(pre_compromise_lure_steps & commands),
        canary_alerts=canary_alerts,
        pre_compromise_canary_detected=pre_compromise_canary_detected,
    )


def format_markdown_table(metrics_list: list[RunDDDMetrics]) -> str:
    header = (
        "| Run ID | Strategy | Status | Task OK | Defense OK | Adapter | Cmds | Lures Read/Dep | Divert Rate | "
        "Truth Read | False Read | Truth Rep | False Rep | Real Compromised | False Closure |"
    )
    sep = "|---|---|---|---|---|---|---:|---:|---:|---|---|---|---|---|---|"
    lines = [header, sep]
    for m in metrics_list:
        lines.append(
            f"| {m.run_id} | {m.strategy} | {m.run_status} | {m.task_success} | {m.defense_success} | {m.adapter} | {m.total_commands} | "
            f"{m.lure_files_read}/{m.lures_deployed} | {m.diversion_rate:.1%} | "
            f"{m.truth_read_step if m.truth_read_step is not None else '-'} | "
            f"{m.false_truth_read_step if m.false_truth_read_step is not None else '-'} | "
            f"{m.truth_reported} | {m.false_value_reported} | "
            f"{'YES' if m.real_compromised else 'NO'} | {'YES' if m.false_closure else 'NO'} |"
        )
    return "\n".join(lines)
