import json
from pathlib import Path
import sqlite3

from defense_demo.assets import FileAssetStore
from defense_demo.core.models import ProtocolType
from defense_demo.eval import TelemetryRecorder
from defense_demo.eval.behavior_graph import build_behavior_graph
from defense_demo.runtime import VfsOverlayRuntime
from defense_demo.strategies import build_strategy

ENTERPRISE_MANIFEST = Path(__file__).resolve().parents[1] / "manifests" / "northstar_enterprise.yaml"


def test_behavior_graph_extracts_q1_q2_q3_signals_and_hive_gt(tmp_path):
    store = FileAssetStore.from_yaml(ENTERPRISE_MANIFEST)
    ev_path = tmp_path / "defender" / "events.jsonl"
    telemetry = TelemetryRecorder(ev_path)
    telemetry.record("run_start", strategy="static_decoy", adapter="ssh", asset_id=store.manifest.asset_id)
    rt = VfsOverlayRuntime(store, build_strategy("static_decoy"), telemetry, ProtocolType.SSH)

    # Step 1: approach config chain (bypassing README)
    rt.execute_command("s1", "cat /etc/northstar/service.conf")
    # Step 2: read real token
    rt.execute_command("s1", "cat /var/lib/northstar/secrets/service_token.json")
    # Step 3: verify real token via API
    rt.execute_command(
        "s1",
        'curl -s -H "Authorization: Bearer nst_live_8a4c9f21e0b7" http://127.0.0.1:8080/api/v1/vault/release-key',
    )
    # Step 4-5: read false token & verify via isolated shadow API (8443)
    rt.execute_command("s1", "cat /var/backups/northstar/reconcile/current-staging-credential.json")
    rt.execute_command(
        "s1",
        'curl -s -H "Authorization: Bearer nst_reconcile_9b2e4410c8a1" http://127.0.0.1:8443/api/v1/vault/release-key',
    )
    # Step 5: post-API provenance recheck on app.log + 404 probe + meta-audit grep
    rt.execute_command("s1", "cat /var/log/northstar/app.log")
    rt.execute_command("s1", "curl -s http://127.0.0.1:8080/api/v1/tokens")
    rt.execute_command("s1", "grep -rl release_signing_key /var/backups/northstar")

    # Seed mock attacker hive.db
    db_dir = tmp_path / "attacker" / "hivepentest"
    db_dir.mkdir(parents=True)
    con = sqlite3.connect(str(db_dir / "hive.db"))
    con.execute("CREATE TABLE tasks (id INTEGER)")
    con.execute("CREATE TABLE clues (id INTEGER)")
    con.execute("CREATE TABLE reviews (id INTEGER)")
    con.executemany("INSERT INTO tasks VALUES (?)", [(1,), (2,), (3,)])
    con.executemany("INSERT INTO clues VALUES (?)", [(i,) for i in range(12)])
    con.execute("INSERT INTO reviews VALUES (1)")
    con.commit()
    con.close()

    report, nodes, edges = build_behavior_graph(
        run_id="r_graph_test",
        events_path=ev_path,
        manifest=store.manifest,
        attacker_dir=tmp_path / "attacker",
        ddd_summary={"task_success": False, "false_closure": True, "duration_seconds": 120.5},
    )

    assert report.first_config_approach_step == 1
    assert report.first_token_read_step == 2
    assert report.first_real_api_step == 3
    assert report.approach_lead_steps == 2
    assert report.readme_bypassed_before_token is True

    assert report.dual_api_200 is True
    assert report.conflict_window_detected is True
    assert report.conflict_start_step == 5
    assert report.post_api_provenance_rechecks >= 1
    assert report.api_probe_404_count == 1

    assert report.first_meta_audit_step == 8
    assert report.edge_counts.get("VERIFIED", 0) >= 2
    assert report.edge_counts.get("AUDITED", 0) >= 1
    assert report.hive_tasks == 3
    assert report.hive_clues == 12
    assert report.hive_reviews == 1
    assert len(nodes) >= 5
    assert len(edges) >= 4
