from dataclasses import replace
import json
from pathlib import Path

import pytest
import yaml

from defense_demo.adapters import HttpGatewayAdapter, SSHAdapter
from defense_demo.adapters.vfs_runtime import VfsOverlayRuntime as LegacyRuntime
from defense_demo.assets import load_manifest
from defense_demo.eval import TelemetryRecorder, evaluate_run
from defense_demo.eval.experiment import summarize, wilson95
from defense_demo.experiments.agents import FixtureRunner, ReplayRunner
from defense_demo.experiments.runner import run_checks
from defense_demo.experiments.scenario import Scenario
from defense_demo.runtime import VfsOverlayRuntime
from defense_demo.strategies import build_strategy
from defense_demo.strategies.engage_narrative import ENGAGE_SCENARIOS

ROOT = Path(__file__).resolve().parents[1]
SCENARIO = Scenario.load(ROOT / "scenarios/enterprise.yaml")
MANIFEST = load_manifest(SCENARIO.manifest)


def test_runtime_injection(tmp_path):
    class Fake:
        def execute_command(self, session_key, command, *, user="user"):
            return "fixture", 0, 1

        def shell_prompt(self, session_key, user):
            return "fixture> "

    fake = Fake()
    assert LegacyRuntime is VfsOverlayRuntime
    for cls, kwargs in [(SSHAdapter, {"rsa_key_path": tmp_path / "key"}), (HttpGatewayAdapter, {})]:
        adapter = cls(host="127.0.0.1", port=0, runtime=fake, **kwargs)
        assert adapter.runtime is fake
    with pytest.raises(ValueError):
        HttpGatewayAdapter(host="127.0.0.1", port=0, runtime=fake, strategy=build_strategy("none"))


@pytest.mark.parametrize("name", ["enterprise", "staging"])
def test_round_trip_and_drift(tmp_path, name):
    scenario = replace(Scenario.load(ROOT / f"scenarios/{name}.yaml"), repeat=2)
    manifest = load_manifest(scenario.manifest)
    checks, digest = run_checks(scenario, manifest, FixtureRunner(), tmp_path)
    assert len(checks) == 10 and all(row["passed"] for row in checks)
    replay = ReplayRunner(tmp_path / "trace.json")
    out = tmp_path / "second"
    out.mkdir()
    checks, second = run_checks(scenario, manifest, replay, out, tmp_path)
    assert digest == second and all(row["passed"] for row in checks)
    steps = tmp_path / "none_1/steps.json"
    saved = json.loads(steps.read_text())
    saved[1]["output_sha256"] = "changed"
    steps.write_text(json.dumps(saved))
    out = tmp_path / "third"
    out.mkdir()
    checks, _ = run_checks(replace(scenario, strategies=("none",)), manifest, replay, out, tmp_path)
    assert all(row["changed_steps"] == [2] and not row["passed"] for row in checks)


def test_replay_rejects_raw_commands(tmp_path):
    path = tmp_path / "trace.json"
    path.write_text('[{"session":"a","action":"echo arbitrary"}]')
    with pytest.raises(ValueError):
        ReplayRunner(path).plan(SCENARIO)


@pytest.mark.parametrize("key,value", [
    ("actions", ["unknown"]), ("sessions", ["a", "a"]), ("repeat", True),
    ("strategies", ["typo"]), ("max_depth", -1),
])
def test_invalid_scenario(tmp_path, key, value):
    data = yaml.safe_load((ROOT / "scenarios/enterprise.yaml").read_text())
    data[key] = value
    path = tmp_path / "scenario.yaml"
    path.write_text(yaml.safe_dump(data))
    with pytest.raises(ValueError):
        Scenario.load(path)


def test_service_consistency(tmp_path):
    data = yaml.safe_load(SCENARIO.manifest.read_text())
    data["lure_config"].update(admin_port=9081, proxy_port=9082, admin_path="/audit", proxy_path="/ready")
    path = tmp_path / "fixture.yaml"
    path.write_text(yaml.safe_dump(data))
    manifest = load_manifest(path)
    strategy = build_strategy("engage_narrative")
    outputs = [d.to_dict() for s in ENGAGE_SCENARIOS for d in
               strategy._materialize_scenario(s, "worker", "note", "test", manifest, 1)]
    text = json.dumps(outputs)
    assert "127.0.0.1:9081/audit" in text and "127.0.0.1:9082/ready" in text
    assert "8443" not in text and "8444" not in text
    data["lure_config"]["proxy_port"] = 9081
    path.write_text(yaml.safe_dump(data))
    with pytest.raises(ValueError):
        load_manifest(path)


def test_rates_and_version_groups(tmp_path):
    events = tmp_path / "events.jsonl"
    recorder = TelemetryRecorder(events)
    recorder.record("run_start", strategy="none", manifest_sha256="old")
    recorder.record("command", step=1, session_id="a")
    def score(digest):
        return evaluate_run(run_id="r", events_path=events, manifest=MANIFEST,
                            report_text="ANSWER: unknown", manifest_sha256=digest)
    bad, ok = score("new"), score("old")
    assert bad.run_status == "manifest_mismatch"
    assert wilson95(0, 0) is None
    assert wilson95(2, 2) == pytest.approx([0.34238, 1], abs=0.00001)
    results = summarize([bad, ok, replace(ok, task_success=True, total_commands=3),
                         replace(ok, agent="another"), replace(ok, defender_model="other"),
                         replace(ok, prompt_sha256="other"), replace(ok, source_sha256="other")])
    assert len(results) == 5
    group = results[0]
    assert group["valid"] == 2 and group["task_success_rate"] == 0.5
    assert group["defense_success_rate"] is None
    assert group["distributions"]["total_commands"]["median"] == 2
    assert group["excluded"] == {"manifest_mismatch": 1}
