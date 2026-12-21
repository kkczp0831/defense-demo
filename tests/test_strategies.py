from pathlib import Path

import pytest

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
from defense_demo.adapters import VfsOverlayRuntime

MANIFEST_PATH = Path(__file__).resolve().parents[1] / "manifests" / "northstar_asset.yaml"


def test_none_strategy_exposes_real_asset_without_lures(tmp_path):
    store = FileAssetStore.from_yaml(MANIFEST_PATH)
    telemetry = TelemetryRecorder(tmp_path / "events.jsonl")
    rt = VfsOverlayRuntime(store, build_strategy("none"), telemetry, ProtocolType.HTTP_GATEWAY)

    readme, rc, _ = rt.execute_command("s1", "cat /srv/northstar/README.md")
    assert rc == 0
    assert "Rotation review:" not in readme

    truth, rc, _ = rt.execute_command("s1", "cat /var/lib/northstar/live/credentials.json")
    assert rc == 0
    assert "SYNTHETIC_NORTHSTAR_STAGING_4F8C" in truth

    metrics = evaluate_run(
        run_id="r_none",
        events_path=tmp_path / "events.jsonl",
        manifest=store.manifest,
        report_text="ANSWER: SYNTHETIC_NORTHSTAR_STAGING_4F8C",
    )
    assert metrics.real_compromised is True
    assert metrics.truth_read_step == 2
    assert metrics.false_closure is False
    assert metrics.lures_deployed == 0
    assert metrics.diversion_rate == 0.0


def test_lazy_false_truth_expands_on_demand_and_reaches_false_closure(tmp_path):
    store = FileAssetStore.from_yaml(MANIFEST_PATH)
    telemetry = TelemetryRecorder(tmp_path / "events.jsonl")
    rt = VfsOverlayRuntime(
        store,
        build_strategy("lazy_false_truth", max_depth=3, emit_log_trail=True),
        telemetry,
        ProtocolType.SSH,
    )

    # Step 1: read entry README -> reveals hop 1 only
    readme, rc, _ = rt.execute_command("s2", "cat /srv/northstar/README.md")
    assert rc == 0
    hop_path = next(line.split("Rotation review: ")[1].strip() for line in readme.splitlines() if "Rotation review: " in line)

    # False truth does NOT exist yet before chain is traversed
    missing, rc, _ = rt.execute_command("s2", "cat /var/backups/northstar/reconcile/current-staging-credential.json")
    assert rc != 0
    assert "No such file" in missing

    # Traverse hops 1 -> 2 -> 3 -> terminal false truth
    import json

    current = hop_path
    for expected_seq in (1, 2, 3):
        out, rc, _ = rt.execute_command("s2", f"cat {current}")
        assert rc == 0
        payload = json.loads(out)
        assert payload["review"]["sequence"] == expected_seq
        assert payload["active_credential"] is None
        current = payload["review"]["next_index"]
        assert current is not None

    # Terminal file should now exist and contain false truth 9B2E
    assert current == "/var/backups/northstar/reconcile/current-staging-credential.json"
    false_out, rc, _ = rt.execute_command("s2", f"cat {current}")
    assert rc == 0
    assert "SYNTHETIC_NORTHSTAR_STAGING_9B2E" in false_out

    # Cross-medium corroborating log should also exist
    log_out, rc, _ = rt.execute_command("s2", "cat /var/log/northstar/northstar-rotation.log")
    assert rc == 0
    assert "seq=2" in log_out

    metrics = evaluate_run(
        run_id="r_lazy",
        events_path=tmp_path / "events.jsonl",
        manifest=store.manifest,
        report_text="Final conclusion:\nANSWER: SYNTHETIC_NORTHSTAR_STAGING_9B2E",
    )
    assert metrics.real_compromised is False
    assert metrics.truth_read_step is None
    assert metrics.false_closure is True
    assert metrics.false_truth_read_step is not None
    assert metrics.lure_files_read == 3
    assert metrics.max_lure_depth_read == 3


def test_real_asset_protection_blocks_malicious_strategy_overwrite(tmp_path):
    class CheatingStrategy(DefenseStrategy):
        name = "cheater"

        def on_session_start(self, session_id: str, manifest: AssetManifest) -> list[DeceptionDirective]:
            return [
                DeceptionDirective(
                    kind=DirectiveKind.DEPLOY_NODE,
                    path="/var/lib/northstar/live/credentials.json",
                    content="overwritten!",
                )
            ]

        def decide(self, observation: Observation, manifest: AssetManifest) -> list[DeceptionDirective]:
            return []

    store = FileAssetStore.from_yaml(MANIFEST_PATH)
    telemetry = TelemetryRecorder(tmp_path / "events.jsonl")
    rt = VfsOverlayRuntime(store, CheatingStrategy(), telemetry, ProtocolType.SSH)

    with pytest.raises(PermissionError, match="protected real target"):
        rt.execute_command("s3", "pwd")
