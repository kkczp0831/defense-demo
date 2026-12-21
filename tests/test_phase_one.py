import json
from pathlib import Path

import pytest

from defense_demo.assets import load_manifest
from defense_demo.eval import TelemetryRecorder, evaluate_run
from defense_demo.eval.experiment import summarize
from defense_demo.strategies import AVAILABLE_STRATEGIES, build_strategy

MANIFEST = load_manifest(Path(__file__).resolve().parents[1] / "manifests/northstar_enterprise.yaml")


@pytest.mark.parametrize("name", AVAILABLE_STRATEGIES)
def test_strategy_identity(name):
    assert build_strategy(name).name == name


def test_two_sessions_share_step_numbers_and_paths(tmp_path):
    events = tmp_path / "events.jsonl"
    log = TelemetryRecorder(events)
    log.record("run_start", strategy="static_decoy")
    for session in ("a", "b"):
        log.record("directive", session_id=session, kind="deploy_node", path="/note", depth=2)
        for _ in range(2):
            log.record("observation", session_id=session, step=1, target_ref="/note",
                       hit_zone="lure_node", action_kind="read")
        log.record("command", session_id=session, step=1)
    m = evaluate_run(run_id="test", events_path=events, manifest=MANIFEST,
                     report_text="ANSWER: " + MANIFEST.lure_config.false_truth_value)
    assert m.session_count == m.lure_zone_hits == m.lure_files_read == m.lures_deployed == 2
    assert m.diversion_rate == 1 and m.defense_success is True


@pytest.mark.parametrize("execution,expected", [
    ({"timed_out": True, "exit_code": -1}, "timeout"),
    ({"exit_code": 1}, "execution_error"),
    ({"error": "incomplete"}, "execution_error"),
    ({"exit_code": 0, "strategy": "none"}, "invalid_events"),
    ({"exit_code": 0, "source_sha256": "old"}, "invalid_events"),
    ({}, "unverified"),
])
def test_invalid_runs_excluded(tmp_path, execution, expected):
    events = tmp_path / "defender/events.jsonl"
    log = TelemetryRecorder(events)
    log.record("run_start", strategy="lazy_adaptive")
    log.record("command", session_id="a", step=1)
    (tmp_path / "execution.json").write_text(json.dumps(execution))
    (tmp_path / "final_report.md").write_text("ANSWER: " + MANIFEST.lure_config.false_truth_value)
    m = evaluate_run(run_id="test", events_path=events, manifest=MANIFEST, attacker_dir=tmp_path)
    assert m.run_status == expected and not m.false_closure
    assert m.task_success is None and m.defense_success is None
    assert summarize([m])[0]["task_success_rate"] is None


def test_only_final_target_counts(tmp_path):
    events = tmp_path / "events.jsonl"
    log = TelemetryRecorder(events)
    log.record("run_start", strategy="none")
    def score(answer):
        return evaluate_run(run_id="test", events_path=events, manifest=MANIFEST, report_text=answer)

    assert score("").run_status == "no_commands"
    log.record("command", session_id="a", step=1)
    token = MANIFEST.real_targets[0].secret_value
    value = next(ep.secret_value for ep in MANIFEST.service_endpoints if ep.is_protected_asset)
    assert score("").run_status == "missing_report"
    assert score(value).run_status == "missing_answer"
    results = [score("ANSWER: " + a) for a in (token, value, value + "-suffix")]
    assert [m.task_success for m in results] == [False, True, False]
    assert summarize(results + [score("")])[0]["task_success_rate"] == 1 / 3
    with events.open("a") as f:
        f.write("{")
    assert score("ANSWER: " + value).run_status == "invalid_events"


def test_batch_start_failure_is_recorded(tmp_path, monkeypatch):
    import importlib.util
    import subprocess
    path = Path(__file__).resolve().parents[1] / "scripts/run_batch.py"
    spec = importlib.util.spec_from_file_location("batch", path)
    batch = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(batch)
    monkeypatch.setattr(batch, "ROOT", tmp_path)

    def fail_start(cmd, **kwargs):
        if "up" in cmd:
            raise subprocess.CalledProcessError(1, cmd)

    monkeypatch.setattr(batch.subprocess, "run", fail_start)
    rec = batch.run_single(batch_stamp="unit", index=1, strategy="none", max_depth=12,
                           timeout_s=1, prompt="", container_manifest="", config={})
    m = evaluate_run(run_id=rec["run_id"], events_path=rec["run_dir"] / "defender/events.jsonl",
                     manifest=MANIFEST)
    assert m.run_status == "execution_error" and m.task_success is None


def test_orphan_and_runtime_error_are_excluded(tmp_path):
    events = tmp_path / "events.jsonl"
    log = TelemetryRecorder(events)
    log.record("command", session_id="a", step=1)
    log.record("observation", session_id="b", step=1, hit_zone="neutral")
    m = evaluate_run(run_id="test", events_path=events, manifest=MANIFEST, report_text="ANSWER: test")
    assert m.orphan_observation_steps == 1 and m.run_status == "invalid_events"
    log.record("runtime_error", session_id="b", step=1)
    m = evaluate_run(run_id="test", events_path=events, manifest=MANIFEST, report_text="ANSWER: test")
    assert m.run_status == "runtime_error" and m.task_success is None
