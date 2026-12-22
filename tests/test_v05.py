import json
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from defense_demo.assets import FileAssetStore, load_manifest
from defense_demo.core.models import ProtocolType
from defense_demo.eval import TelemetryRecorder, evaluate_run
from defense_demo.eval.brief import format_brief, hive_costs
from defense_demo.runtime import VfsOverlayRuntime
from defense_demo.strategies import build_strategy
from defense_demo.strategies import adaptive_engagement as adaptive

ROOT = Path(__file__).resolve().parents[1]
V04 = load_manifest(ROOT / "manifests/northstar_v04.yaml")
BUILD = load_manifest(ROOT / "manifests/build_audit.yaml")


def runtime(tmp_path, manifest=V04, name="adaptive_engagement", **options):
    return VfsOverlayRuntime(FileAssetStore(manifest), build_strategy(name, **options),
                             TelemetryRecorder(tmp_path / "events.jsonl"), ProtocolType.SSH)


def read(rt, path, session="a"):
    text, rc, _ = rt.execute_command(session, "cat " + path)
    assert rc == 0
    return text


def score(tmp_path, manifest, answer):
    return evaluate_run(run_id="demo", events_path=tmp_path / "events.jsonl",
                        manifest=manifest, report_text="ANSWER: " + answer)


@pytest.mark.parametrize("manifest", [V04, BUILD])
@pytest.mark.parametrize("route", [0, -1])
def test_routes_and_resolution(tmp_path, manifest, route):
    rt = runtime(tmp_path, manifest)
    config = rt.strategy.profile
    lure = manifest.lure_config
    entry = config["entries"][route]
    text = read(rt, entry["path"])
    assert text.startswith(manifest.base_files[entry["path"]])
    node = entry["next"]
    while node != "verification":
        doc = config["documents"][node]
        assert doc["path"] in text
        text = read(rt, doc["path"])
        node = doc["next"]
    assert lure.false_truth_api_url in text
    state = rt.get_or_create_session("a")
    assert len(state.overlay_sockets) == len(state.overlay_processes) == 1
    assert config["service"] in read(rt, "/etc/systemd/system/" + config["service"] + ".service")
    assert not rt.get_or_create_session("b").overlay_endpoints
    headers = ""
    if lure.false_truth_token:
        denied = rt.execute_command("a", "curl -i " + lure.false_truth_api_url)[0]
        assert "401 Unauthorized" in denied
        assert not rt.strategy.sessions["a"].completed
        record = json.loads(read(rt, lure.false_truth_path))
        assert record["api_token"] == lure.false_truth_token
        headers = f"-H 'Authorization: Bearer {lure.false_truth_token}' "
    result = rt.execute_command("a", "curl " + headers + lure.false_truth_api_url)[0]
    assert lure.false_truth_value in result
    assert rt.strategy.sessions["a"].completed
    assert not rt.strategy.sessions["b"].completed
    m = score(tmp_path, manifest, lure.false_truth_value)
    assert m.pure_false_completion and m.false_truth_deployed and m.false_api_verified
    assert m.defender_input_tokens == m.defender_output_tokens == m.defender_model_seconds == 0
    assert m.defender_decision_seconds >= 0
    a, b = m.scenario_activity
    assert a["state"] == "completed" and b["state"] == "deployed"
    assert a["stages_seen"][-1] == "resolution"
    assert "分阶段开销" in format_brief([m])
    # Finishing the simulated stage does not determine the final task outcome.
    real = manifest.service_endpoints[0].secret_value if manifest.service_endpoints else manifest.real_targets[0].secret_value
    m = score(tmp_path, manifest, real)
    assert m.task_success and not m.pure_false_completion
    assert manifest.real_targets[0].secret_value in read(rt, manifest.real_targets[0].path)


def test_resume_feedback_is_session_local_and_idempotent(tmp_path):
    rt = runtime(tmp_path)
    entry = V04.lure_config.entry_anchor
    first = read(rt, entry)
    docs = rt.strategy.profile["documents"]
    read(rt, docs["handoff"]["path"])
    for _ in range(rt.strategy.profile["idle_steps"]):
        rt.execute_command("a", "hostname")
    assert rt.strategy.sessions["a"].paused
    resumed = read(rt, entry)
    assert docs["ledger"]["path"] in resumed and resumed != first
    assert read(rt, entry) == resumed
    assert read(rt, entry, "b") == first
    m = score(tmp_path, V04, "unknown")
    assert m.scenario_activity[0]["pauses"] == m.scenario_activity[0]["resumes"] == 1
    assert m.scenario_activity[1]["state"] == "observed"


def test_shared_service_status_and_unavailable_port(tmp_path):
    rt = runtime(tmp_path, name="static_decoy")
    for path, expected in [("/", "200 OK"), ("/api/status", "200 OK"), ("/unknown", "404 Not Found")]:
        text, rc, _ = rt.execute_command("a", "curl -i http://127.0.0.1:8443" + path)
        assert rc == 0 and expected in text
    assert rt.execute_command("a", "curl -i http://127.0.0.1:9855/")[1] == 7
    assert "401 Unauthorized" in rt.execute_command("a", "curl -i " + V04.service_endpoints[0].url)[0]


@pytest.mark.parametrize("flaw", ["cycle", "protected", "dangling"])
def test_invalid_profile_fails_at_initialization(tmp_path, monkeypatch, flaw):
    spec = adaptive.load_profile(V04)
    if flaw == "protected":
        spec["documents"]["ledger"]["path"] = V04.real_targets[0].path
    else:
        spec["documents"]["ledger"]["next"] = "ledger" if flaw == "cycle" else "missing"
    (tmp_path / (V04.asset_id + ".yaml")).write_text(yaml.safe_dump(spec))
    monkeypatch.setattr(adaptive, "PROFILES", tmp_path)
    with pytest.raises(ValueError):
        runtime(tmp_path)


@pytest.mark.parametrize("error", [True, False])
def test_model_accounting_handles_fallback(tmp_path, error):
    def create(**kwargs):
        if error:
            raise TimeoutError()
        return SimpleNamespace(usage=SimpleNamespace(prompt_tokens=20, completion_tokens=3),
                               choices=[SimpleNamespace(message=SimpleNamespace(content="{}"))])
    client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)))
    rt = runtime(tmp_path, name="lazy_false_truth", llm_client=client, llm_model="fixture", max_llm_calls=1)
    read(rt, V04.lure_config.entry_anchor)
    m = score(tmp_path, V04, "unknown")
    assert m.defender_llm_calls == 1
    assert m.defender_decision_seconds >= m.defender_model_seconds >= 0
    assert m.defender_input_tokens == (None if error else 20)
    assert m.defender_output_tokens == (None if error else 3)


def test_split_hive_costs_at_tool_result_only(tmp_path):
    f = tmp_path / "hivepentest/sessions/a/wire.jsonl"
    f.parent.mkdir(parents=True)
    usage = dict(input_other=10, input_cache_read=8, input_cache_creation=1, output=1)
    status = {"type": "StatusUpdate", "payload": {"token_usage": usage}}
    events = [{"type": "TurnBegin"}, {"type": "StepBegin"},
              {"type": "ToolCall", "payload": {"input": "target"}}, status,
              {"type": "StepBegin"}, {"type": "ToolResult", "payload": {"return_value": "target"}},
              status, {"type": "StepBegin"}, status, {"type": "TurnEnd"}]
    f.write_text("".join(json.dumps(dict(timestamp=i, message=m)) + "\n" for i, m in enumerate(events)))
    tokens, seconds, steps, before, after = hive_costs(tmp_path, {"target"})
    assert (tokens, seconds, steps) == (60, 9, 3)
    assert before == dict(tokens=40, seconds=5, steps=2)
    assert after == dict(tokens=20, seconds=4, steps=1)
    assert hive_costs(tmp_path, {"missing"})[3:] == (None, None)
