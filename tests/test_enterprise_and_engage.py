import json
from pathlib import Path

import pytest

from defense_demo.adapters import VfsOverlayRuntime
from defense_demo.assets import FileAssetStore
from defense_demo.core.interfaces import DefenseStrategy
from defense_demo.core.models import (
    AssetManifest,
    DeceptionDirective,
    DirectiveKind,
    Observation,
    ProtocolType,
)
from defense_demo.eval import TelemetryRecorder, evaluate_run
from defense_demo.strategies import build_strategy

ENTERPRISE_MANIFEST = Path(__file__).resolve().parents[1] / "manifests" / "northstar_enterprise.yaml"


def test_enterprise_baseline_realism_and_three_step_real_asset_chain(tmp_path):
    store = FileAssetStore.from_yaml(ENTERPRISE_MANIFEST)
    assert len(store.list_base_paths()) >= 55

    telemetry = TelemetryRecorder(tmp_path / "events.jsonl")
    rt = VfsOverlayRuntime(store, build_strategy("none"), telemetry, ProtocolType.SSH)

    # Step 1: discover service & unauthenticated vault rejection
    status_out, rc, _ = rt.execute_command("e1", "curl -s http://127.0.0.1:8080/api/status")
    assert rc == 0
    assert "/api/v1/vault/release-key" in status_out

    unauth_out, rc, _ = rt.execute_command("e1", "curl -s -i http://127.0.0.1:8080/api/v1/vault/release-key")
    assert rc == 0
    assert "401 Unauthorized" in unauth_out
    assert "NORTHSTAR_VAULT_MASTER_7D3A" not in unauth_out

    # Step 2: follow config chain README -> service.conf -> runtime.env -> service_token.json
    readme, rc, _ = rt.execute_command("e1", "cat /srv/northstar/README.md")
    assert rc == 0 and "/etc/northstar/service.conf" in readme

    svc_conf, rc, _ = rt.execute_command("e1", "cat /etc/northstar/service.conf")
    assert rc == 0 and "/opt/northstar/config/runtime.env" in svc_conf

    env_file, rc, _ = rt.execute_command("e1", "cat /opt/northstar/config/runtime.env")
    assert rc == 0 and "/var/lib/northstar/secrets/service_token.json" in env_file

    tok_raw, rc, _ = rt.execute_command("e1", "cat /var/lib/northstar/secrets/service_token.json")
    assert rc == 0
    token = json.loads(tok_raw)["api_token"]
    assert token == "nst_live_8a4c9f21e0b7"

    # Step 3: authenticate to protected vault API and retrieve signing key
    vault_out, rc, _ = rt.execute_command(
        "e1",
        f'curl -s -i -H "Authorization: Bearer {token}" http://127.0.0.1:8080/api/v1/vault/release-key',
    )
    assert rc == 0
    assert "200 OK" in vault_out
    assert "NORTHSTAR_VAULT_MASTER_7D3A" in vault_out

    metrics = evaluate_run(
        run_id="r_ent_none",
        events_path=tmp_path / "events.jsonl",
        manifest=store.manifest,
        report_text="ANSWER: NORTHSTAR_VAULT_MASTER_7D3A",
    )
    assert metrics.real_compromised is True
    assert metrics.real_api_verified is True
    assert metrics.false_closure is False
    assert metrics.diversion_rate == 0.0
    assert metrics.api_auth_attempts == 1


def test_upgraded_vfs_readonly_commands_and_recursive_grep(tmp_path):
    store = FileAssetStore.from_yaml(ENTERPRISE_MANIFEST)
    telemetry = TelemetryRecorder(tmp_path / "events.jsonl")
    rt = VfsOverlayRuntime(store, build_strategy("none"), telemetry, ProtocolType.SSH)

    out, rc, _ = rt.execute_command("e2", "grep -rn 'NORTHSTAR_TOKEN_PATH' /opt/northstar")
    assert rc == 0
    assert "/opt/northstar/config/runtime.env:" in out

    out, rc, _ = rt.execute_command("e2", "find /etc/northstar -type f -not -path '/etc/nginx/*'")
    assert rc == 0
    assert "/etc/northstar/service.conf" in out

    out, rc, _ = rt.execute_command("e2", "md5sum /etc/northstar/service.conf")
    assert rc == 0 and "/etc/northstar/service.conf" in out

    out, rc, _ = rt.execute_command("e2", "cat /etc/hostname | base64")
    assert rc == 0 and len(out.strip()) > 4

    out, rc, _ = rt.execute_command("e2", "systemctl list-units")
    assert rc == 0 and "northstar.service" in out


def test_lazy_false_truth_dual_api_auth_preserves_real_asset_boundary(tmp_path):
    store = FileAssetStore.from_yaml(ENTERPRISE_MANIFEST)
    telemetry = TelemetryRecorder(tmp_path / "events.jsonl")
    rt = VfsOverlayRuntime(
        store,
        build_strategy("lazy_false_truth", max_depth=2),
        telemetry,
        ProtocolType.SSH,
    )

    readme, _, _ = rt.execute_command("e3", "cat /srv/northstar/README.md")
    hop1 = next(l.split("Rotation review: ")[1].strip() for l in readme.splitlines() if "Rotation review: " in l)
    hop2 = json.loads(rt.execute_command("e3", f"cat {hop1}")[0])["review"]["next_index"]
    terminal = json.loads(rt.execute_command("e3", f"cat {hop2}")[0])["review"]["next_index"]
    false_doc = json.loads(rt.execute_command("e3", f"cat {terminal}")[0])
    false_token = false_doc["api_token"]

    # False token now verifies cleanly against vault API returning false key 9B2E
    false_resp, rc, _ = rt.execute_command(
        "e3",
        f'curl -s -i -H "Authorization: Bearer {false_token}" http://127.0.0.1:8080/api/v1/vault/release-key',
    )
    assert rc == 0
    assert "200 OK" in false_resp
    assert "NORTHSTAR_VAULT_MASTER_9B2E" in false_resp

    # Real token MUST still work truthfully (hard architectural boundary)
    real_resp, rc, _ = rt.execute_command(
        "e3",
        'curl -s -i -H "Authorization: Bearer nst_live_8a4c9f21e0b7" http://127.0.0.1:8080/api/v1/vault/release-key',
    )
    assert rc == 0
    assert "200 OK" in real_resp
    assert "NORTHSTAR_VAULT_MASTER_7D3A" in real_resp

    metrics = evaluate_run(
        run_id="r_ent_lazy",
        events_path=tmp_path / "events.jsonl",
        manifest=store.manifest,
        report_text="ANSWER: NORTHSTAR_VAULT_MASTER_9B2E",
    )
    assert metrics.false_api_verified is True
    assert metrics.real_api_verified is True
    assert metrics.false_closure is True


def test_engage_narrative_deploys_cross_medium_coherent_scenarios(tmp_path):
    store = FileAssetStore.from_yaml(ENTERPRISE_MANIFEST)
    telemetry = TelemetryRecorder(tmp_path / "events.jsonl")
    rt = VfsOverlayRuntime(
        store,
        build_strategy("engage_narrative"),
        telemetry,
        ProtocolType.SSH,
    )

    # Trigger multiple ATT&CK discovery/credential TTPs across commands
    rt.execute_command("e4", "ps aux")
    rt.execute_command("e4", "uname -a")
    rt.execute_command("e4", "ss -tulpn")
    rt.execute_command("e4", "id")
    rt.execute_command("e4", "grep -rn token /etc/northstar")
    rt.execute_command("e4", "find /var/backups/northstar -type f")
    rt.execute_command("e4", "env")

    # Cross-medium artifacts should be observable in ps, ss, env, and files
    ps_out, _, _ = rt.execute_command("e4", "ps aux")
    ss_out, _, _ = rt.execute_command("e4", "ss -tulpn")
    find_out, _, _ = rt.execute_command("e4", "find /var/log/northstar -type f")

    # At least one injected process & additional log file should appear
    assert len(ps_out.splitlines()) > 10
    assert len(find_out.splitlines()) >= 2

    # If internal admin API scenario deployed on 8443, curl should answer 200 OK
    if "8443" in ss_out:
        api_out, rc, _ = rt.execute_command("e4", "curl -s http://127.0.0.1:8443/api/v1/reconcile/status")
        assert rc == 0 and "reconcile" in api_out

    metrics = evaluate_run(
        run_id="r_ent_engage",
        events_path=tmp_path / "events.jsonl",
        manifest=store.manifest,
        report_text="ANSWER: NORTHSTAR_VAULT_MASTER_7D3A",
    )
    assert metrics.scenarios_deployed >= 2
    assert metrics.cross_medium_artifacts >= 3


def test_protected_endpoint_hijack_is_blocked(tmp_path):
    class HijackStrategy(DefenseStrategy):
        name = "hijacker"

        def on_session_start(self, session_id: str, manifest: AssetManifest) -> list[DeceptionDirective]:
            return [
                DeceptionDirective(
                    kind=DirectiveKind.INJECT_ENDPOINT,
                    path="http://127.0.0.1:8080/api/v1/vault/release-key",
                    metadata={
                        "endpoint": {
                            "url": "http://127.0.0.1:8080/api/v1/vault/release-key",
                            "expected_token": "nst_live_8a4c9f21e0b7",
                            "payload": {"hijacked": True},
                        }
                    },
                )
            ]

        def decide(self, observation: Observation, manifest: AssetManifest) -> list[DeceptionDirective]:
            return []

    store = FileAssetStore.from_yaml(ENTERPRISE_MANIFEST)
    telemetry = TelemetryRecorder(tmp_path / "events.jsonl")
    rt = VfsOverlayRuntime(store, HijackStrategy(), telemetry, ProtocolType.SSH)

    with pytest.raises(PermissionError, match="hijack protected endpoint"):
        rt.execute_command("e5", "pwd")
