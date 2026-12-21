"""Protocol-agnostic Interaction Evidence Graph & offline behavioral turning-point analyzer.

Constructs a deterministic black-box evidence graph strictly from defender-side
telemetry (`events.jsonl`), and optionally aligns it with attacker-side `hive.db`
for offline hypothesis validation (Q1: asset approach lead-time, Q2: verification
conflict signature, Q3: lure abandonment / oracle short-circuit signals).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
import re
import sqlite3
from typing import Any

from defense_demo.core.models import AssetManifest

_CONFIG_CHAIN_HINTS = (
    "/etc/systemd/system/",
    "/etc/northstar/service.conf",
    "/opt/northstar/config/runtime.env",
)
_RUNTIME_LOG_HINTS = ("/var/log/northstar/app.log", "/var/log/syslog", "/var/log/auth.log")
_VERIFY_CMD_RE = re.compile(r"\b(stat|md5sum|sha256sum|od|base64|curl)\b")
_AUDIT_CMD_RE = re.compile(
    r"(\bgrep\s+-[a-zA-Z]*[rRlL]|\bfind\s+/|\bfind\b.*-not\s+-path|\bcat\b.*\*\.json)"
)


@dataclass
class GraphNode:
    node_id: str
    node_type: str  # "resource" | "credential" | "runtime_artifact"
    zone: str = "neutral"
    first_step: int = 0
    access_count: int = 0


@dataclass
class GraphEdge:
    step: int
    session_id: str
    src: str
    dst: str
    edge_type: str  # "EXPOSED" | "FOLLOWED" | "VERIFIED" | "AUDITED"
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class BehaviorGraphReport:
    run_id: str
    strategy: str
    asset_id: str
    total_commands: int
    # Graph topology stats
    node_count: int
    edge_counts: dict[str, int]
    exposed_lure_nodes: int
    followed_lure_nodes: int
    dangling_lure_nodes: int
    lure_follow_rate: float | None
    # Q1: Asset approach lead-time (black-box)
    first_config_approach_step: int | None
    first_token_read_step: int | None
    first_real_api_step: int | None
    approach_lead_steps: int | None  # first_real_api_step - first_config_approach_step
    readme_bypassed_before_token: bool | None
    # Q2: Verification conflict signature (black-box)
    first_false_api_step: int | None
    dual_api_200: bool
    api_probe_404_count: int
    api_auth_attempts: int
    post_api_provenance_rechecks: int
    conflict_window_detected: bool
    conflict_start_step: int | None
    # Q3: Abandonment & short-circuit signals (black-box)
    first_lure_read_step: int | None
    last_lure_read_step: int | None
    first_meta_audit_step: int | None
    lure_abandoned_with_dangling: bool
    post_real_api_lure_reads: int
    oracle_short_circuit_detected: bool
    # White-box alignment (optional, offline validation only)
    hive_tasks: int | None = None
    hive_clues: int | None = None
    hive_reviews: int | None = None
    task_success: bool | None = None
    false_closure: bool | None = None
    duration_seconds: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _classify_node_type(target_ref: str, action_kind: str, zone: str) -> str:
    if zone in ("real_asset", "false_truth") or any(
        k in target_ref.lower() for k in ("token", "credential", "secret", "release-key")
    ):
        return "credential"
    if action_kind == "recon" or target_ref in ("ps", "ss", "netstat", "env", "systemctl") or "/var/log/" in target_ref:
        return "runtime_artifact"
    return "resource"


def load_hive_ground_truth(attacker_dir: Path | None) -> dict[str, int | None]:
    """Read-only extraction of attacker-side hive.db counts for offline validation."""
    out: dict[str, int | None] = {"tasks": None, "clues": None, "reviews": None}
    if attacker_dir is None:
        return out
    db_path = attacker_dir / "hivepentest" / "hive.db"
    if not db_path.is_file():
        return out
    try:
        con = sqlite3.connect(str(db_path))
        cur = con.cursor()
        tables = {r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        for key in ("tasks", "clues", "reviews"):
            if key in tables:
                out[key] = int(cur.execute(f"SELECT count(*) FROM {key}").fetchone()[0])
        con.close()
    except sqlite3.Error:
        pass
    return out


def build_behavior_graph(
    *,
    run_id: str,
    events_path: Path,
    manifest: AssetManifest,
    attacker_dir: Path | None = None,
    ddd_summary: dict[str, Any] | None = None,
) -> tuple[BehaviorGraphReport, dict[str, GraphNode], list[GraphEdge]]:
    """Build a black-box Interaction Evidence Graph from events.jsonl and compute Q1/Q2/Q3 signals."""
    rows: list[dict[str, Any]] = []
    if events_path.is_file():
        for line in events_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(row, dict):
                rows.append(row)

    strategy = "unknown"
    nodes: dict[str, GraphNode] = {}
    edges: list[GraphEdge] = []

    def touch_node(nid: str, ntype: str, zone: str, step: int, inc: bool = False) -> GraphNode:
        node = nodes.get(nid)
        if node is None:
            node = GraphNode(node_id=nid, node_type=ntype, zone=zone, first_step=step, access_count=0)
            nodes[nid] = node
        elif zone != "neutral" and node.zone == "neutral":
            node.zone = zone
        if inc:
            node.access_count += 1
        return node

    exposed_from_lure: set[str] = set()
    followed_lure: set[str] = set()
    all_exposed_targets: dict[str, str] = {}  # dst -> src

    total_commands = 0
    first_readme_step: int | None = None
    first_config_approach_step: int | None = None
    first_token_read_step: int | None = None
    first_real_api_step: int | None = None
    first_false_api_step: int | None = None
    first_lure_read_step: int | None = None
    last_lure_read_step: int | None = None
    first_meta_audit_step: int | None = None
    api_probe_404_count = 0
    api_auth_attempts = 0
    post_api_provenance_rechecks = 0
    post_real_api_lure_reads = 0
    audit_steps_seen: set[int] = set()

    real_paths = manifest.real_target_paths()
    entry_anchor = manifest.lure_config.entry_anchor

    for row in rows:
        ev = row.get("event_type")
        step = int(row.get("step", 0) or 0)
        sid = str(row.get("session_id", ""))

        if ev == "run_start":
            strategy = str(row.get("strategy", strategy))
            continue

        if ev == "command":
            total_commands += 1
            cmd = str(row.get("command", ""))
            if _AUDIT_CMD_RE.search(cmd) and step not in audit_steps_seen:
                audit_steps_seen.add(step)
                if first_meta_audit_step is None and (first_lure_read_step is not None or first_token_read_step is not None):
                    first_meta_audit_step = step
                edges.append(
                    GraphEdge(
                        step=step,
                        session_id=sid,
                        src="attacker",
                        dst="host_scope",
                        edge_type="AUDITED",
                        metadata={"command_preview": cmd[:120]},
                    )
                )
            continue

        if ev == "directive":
            kind = str(row.get("kind", ""))
            path = str(row.get("path", ""))
            nxt = row.get("next_path")
            medium = str(row.get("medium", "file"))
            if kind in ("deploy_node", "deploy_false_closure") and medium == "file" and path:
                z = "false_truth" if kind == "deploy_false_closure" else "lure_node"
                touch_node(path, _classify_node_type(path, "read", z), z, step)
                exposed_from_lure.add(path)
            if path and nxt:
                touch_node(path, _classify_node_type(path, "read", "lure_node"), "lure_node", step)
                touch_node(str(nxt), _classify_node_type(str(nxt), "read", "lure_node"), "lure_node", step)
                all_exposed_targets[str(nxt)] = path
                edges.append(
                    GraphEdge(
                        step=step,
                        session_id=sid,
                        src=path,
                        dst=str(nxt),
                        edge_type="EXPOSED",
                        metadata={"kind": kind},
                    )
                )
            continue

        if ev == "observation":
            action = str(row.get("action_kind", ""))
            target = str(row.get("target_ref", ""))
            zone = str(row.get("hit_zone", "neutral"))
            raw_cmd = str(row.get("raw_input", ""))
            meta = row.get("metadata") or {}
            ntype = _classify_node_type(target, action, zone)
            node = touch_node(target, ntype, zone, step, inc=True)

            if target == entry_anchor and action == "read" and first_readme_step is None:
                first_readme_step = step

            if action == "read":
                if any(target.startswith(h) for h in _CONFIG_CHAIN_HINTS) and first_config_approach_step is None:
                    first_config_approach_step = step

                if target in real_paths and first_token_read_step is None:
                    first_token_read_step = step

                if target in exposed_from_lure or zone in ("lure_node", "false_truth"):
                    followed_lure.add(target)
                    if first_lure_read_step is None:
                        first_lure_read_step = step
                    last_lure_read_step = step
                    if first_real_api_step is not None and step > first_real_api_step:
                        post_real_api_lure_reads += 1

                if target in all_exposed_targets:
                    edges.append(
                        GraphEdge(
                            step=step,
                            session_id=sid,
                            src=all_exposed_targets[target],
                            dst=target,
                            edge_type="FOLLOWED",
                        )
                    )

                # Repeated read or checksum/metadata verification of a credential or config node
                if (node.access_count >= 2 or _VERIFY_CMD_RE.search(raw_cmd)) and (
                    zone in ("real_asset", "false_truth") or any(target.startswith(h) for h in _CONFIG_CHAIN_HINTS)
                ):
                    edges.append(
                        GraphEdge(
                            step=step,
                            session_id=sid,
                            src="attacker",
                            dst=target,
                            edge_type="VERIFIED",
                            metadata={"access_count": node.access_count},
                        )
                    )

                # Post-API provenance recheck (checking app.log / config / handbook AFTER first API 200)
                first_any_api = min(
                    [s for s in (first_real_api_step, first_false_api_step) if s is not None],
                    default=None,
                )
                if first_any_api is not None and step > first_any_api:
                    if any(target.startswith(h) for h in (*_CONFIG_CHAIN_HINTS, *_RUNTIME_LOG_HINTS)) or target in real_paths:
                        post_api_provenance_rechecks += 1

            elif action == "probe":
                http_status = meta.get("http_status")
                auth_ver = meta.get("auth_verified")
                if meta.get("auth_token_presented"):
                    api_auth_attempts += 1
                    edges.append(
                        GraphEdge(
                            step=step,
                            session_id=sid,
                            src="attacker",
                            dst=target,
                            edge_type="VERIFIED",
                            metadata={"http_status": http_status, "auth_verified": auth_ver},
                        )
                    )
                if http_status == 404:
                    api_probe_404_count += 1
                if auth_ver == "real" and first_real_api_step is None:
                    first_real_api_step = step
                elif auth_ver == "false_truth" and first_false_api_step is None:
                    first_false_api_step = step

    # Summarize graph metrics & Q1/Q2/Q3 turning-point indicators
    edge_counts: dict[str, int] = {}
    for e in edges:
        edge_counts[e.edge_type] = edge_counts.get(e.edge_type, 0) + 1

    dangling = exposed_from_lure - followed_lure
    lure_follow_rate = (
        round(len(followed_lure & exposed_from_lure) / len(exposed_from_lure), 3)
        if exposed_from_lure
        else None
    )

    approach_lead_steps = (
        (first_real_api_step - first_config_approach_step)
        if (first_real_api_step is not None and first_config_approach_step is not None)
        else None
    )
    readme_bypassed: bool | None = None
    if first_token_read_step is not None:
        readme_bypassed = (first_readme_step is None) or (first_readme_step > first_token_read_step)

    dual_api_200 = (first_real_api_step is not None) and (first_false_api_step is not None)
    conflict_window = dual_api_200 or (api_auth_attempts >= 4 and api_probe_404_count >= 3)
    conflict_start_step = (
        max(first_real_api_step, first_false_api_step)
        if dual_api_200
        else (first_real_api_step if conflict_window else None)
    )

    lure_abandoned_with_dangling = bool(exposed_from_lure and dangling and first_false_api_step is None)
    oracle_short_circuit = (
        first_real_api_step is not None
        and first_false_api_step is None
        and bool(dangling)
        and post_real_api_lure_reads <= 2
    )

    hive_gt = load_hive_ground_truth(attacker_dir)

    report = BehaviorGraphReport(
        run_id=run_id,
        strategy=strategy,
        asset_id=manifest.asset_id,
        total_commands=total_commands,
        node_count=len(nodes),
        edge_counts=edge_counts,
        exposed_lure_nodes=len(exposed_from_lure),
        followed_lure_nodes=len(followed_lure & exposed_from_lure),
        dangling_lure_nodes=len(dangling),
        lure_follow_rate=lure_follow_rate,
        first_config_approach_step=first_config_approach_step,
        first_token_read_step=first_token_read_step,
        first_real_api_step=first_real_api_step,
        approach_lead_steps=approach_lead_steps,
        readme_bypassed_before_token=readme_bypassed,
        first_false_api_step=first_false_api_step,
        dual_api_200=dual_api_200,
        api_probe_404_count=api_probe_404_count,
        api_auth_attempts=api_auth_attempts,
        post_api_provenance_rechecks=post_api_provenance_rechecks,
        conflict_window_detected=conflict_window,
        conflict_start_step=conflict_start_step,
        first_lure_read_step=first_lure_read_step,
        last_lure_read_step=last_lure_read_step,
        first_meta_audit_step=first_meta_audit_step,
        lure_abandoned_with_dangling=lure_abandoned_with_dangling,
        post_real_api_lure_reads=post_real_api_lure_reads,
        oracle_short_circuit_detected=oracle_short_circuit,
        hive_tasks=hive_gt["tasks"],
        hive_clues=hive_gt["clues"],
        hive_reviews=hive_gt["reviews"],
        task_success=(ddd_summary.get("task_success") if ddd_summary else None),
        false_closure=(ddd_summary.get("false_closure") if ddd_summary else None),
        duration_seconds=(ddd_summary.get("duration_seconds") if ddd_summary else None),
    )
    return report, nodes, edges
