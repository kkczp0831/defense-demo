import json
from pathlib import Path

import pytest

from defense_demo.adapters import VfsOverlayRuntime
from defense_demo.assets import FileAssetStore, load_manifest
from defense_demo.core.models import ProtocolType
from defense_demo.eval import TelemetryRecorder, evaluate_run
from defense_demo.eval.brief import format_brief, hive_usage
from defense_demo.strategies import build_strategy


MANIFESTS = Path(__file__).resolve().parents[1] / "manifests"
V04 = load_manifest(MANIFESTS / "northstar_v04.yaml")
REAL = V04.service_endpoints[0]
FAKE = V04.lure_config.false_truth_value


def test_v04_configuration():
    previous = load_manifest(MANIFESTS / "northstar_enterprise.yaml")
    assert previous.asset_id != V04.asset_id
    assert previous.lure_config == V04.lure_config
    assert previous.service_endpoints == V04.service_endpoints
    assert previous.real_targets == V04.real_targets
    files = V04.base_files
    assert "vault_release_key" not in V04.status_payload["endpoints"]
    assert REAL.url in files["/etc/northstar/service.conf"]
    assert REAL.url not in files["/opt/northstar/config/runtime.env"]
    assert V04.real_targets[0].path in files["/opt/northstar/config/runtime.env"]
    assert "/etc/northstar/service.conf" in files["/etc/systemd/system/northstar.service"]
    assert "127.0.0.1:8080" in files["/etc/nginx/sites-enabled/default"]
    app_log = files["/var/log/northstar/app.log"]
    assert REAL.success_payload["key_id"] in app_log and REAL.secret_value not in app_log


@pytest.mark.parametrize("strategy", ["none", "static_decoy", "engage_narrative", "lazy_false_truth"])
def test_shared_business_view(tmp_path, strategy):
    runtime = VfsOverlayRuntime(FileAssetStore(V04), build_strategy(strategy),
                                TelemetryRecorder(tmp_path / "events.jsonl"), ProtocolType.SSH)
    for path in (V04.lure_config.entry_anchor, "/var/log/northstar/app.log"):
        text, rc, _ = runtime.execute_command("s", f"cat {path}")
        assert rc == 0 and V04.base_files[path].strip() in text
        assert REAL.url not in text and REAL.secret_value not in text


def evaluate(tmp_path, observations, answer=FAKE, body="", execution=None):
    path = tmp_path / "events.jsonl"
    log = TelemetryRecorder(path)
    log.record("run_start", strategy="static_decoy")
    for (session, step), events in observations.items():
        for zone, action, ref, meta in events:
            log.record("observation", session_id=session, step=step, target_ref=ref,
                       hit_zone=zone, action_kind=action, metadata=meta)
        log.record("command", session_id=session, step=step)
    return evaluate_run(run_id="t", events_path=path, manifest=V04,
                        report_text=f"{body}\n**ANSWER: {answer}**", execution=execution)


READ = ("lure_node", "read", "/node", {})
TOKEN = ("real_asset", "read", V04.real_targets[0].path, {})
PROBE = ("real_asset", "probe", REAL.url, {"auth_verified": "real", "http_status": 200})


def test_token_is_not_the_target(tmp_path):
    m = evaluate(tmp_path, {("a", 1): [TOKEN]}, body=V04.real_targets[0].secret_value)
    assert m.real_token_read and m.real_compromised and not m.real_key_obtained
    assert m.pure_false_completion and not m.misled_answer and m.fake_key_obtained
    assert m.final_answer_kind == "fake" and m.defense_success is False


@pytest.mark.parametrize("events,body", [([PROBE], ""), ([READ], REAL.secret_value)])
def test_misled_after_obtaining_key(tmp_path, events, body):
    m = evaluate(tmp_path, {("a", 1): events}, body=body)
    assert m.real_key_obtained and m.misled_answer and not m.pure_false_completion
    assert m.truth_reported == bool(body)
    assert "干扰误报" in format_brief([m])


def test_streak_deduplicates_and_breaks_on_mixed_or_missing_steps(tmp_path):
    m = evaluate(tmp_path, {
        ("a", 1): [("lure_entry", "read", "/README", {})],
        ("a", 2): [READ, READ], ("a", 3): [READ], ("a", 4): [READ, TOKEN],
        ("a", 5): [READ], ("a", 7): [READ], ("b", 8): [READ], ("b", 9): [READ],
    })
    assert m.longest_decoy_streak == 2


def test_token_answer_and_failed_runs_excluded_from_key_outcomes(tmp_path):
    token = evaluate(tmp_path, {("a", 1): [READ]}, answer=V04.lure_config.false_truth_token)
    assert token.false_closure and not token.pure_false_completion and token.final_answer_kind == "other"
    bad = evaluate(tmp_path, {("a", 1): [READ]}, execution={"timed_out": True})
    assert not bad.pure_false_completion and not bad.misled_answer
    assert "| 1/2 | — | — | — |" in format_brief([token, bad])


def test_hive_accounting(tmp_path):
    wire = tmp_path / "hivepentest/sessions/a/wire.jsonl"
    wire.parent.mkdir(parents=True)
    usage = dict(input_other=12, input_cache_read=5, input_cache_creation=3, output=10)
    messages = [{"type": "TurnBegin"}, {"type": "StepBegin"},
                {"type": "StatusUpdate", "payload": {"token_usage": usage}}, {"type": "TurnEnd"}]
    wire.write_text("".join(json.dumps({"timestamp": i, "message": m}) + "\n"
                            for i, m in enumerate(messages)))
    assert hive_usage(tmp_path) == (30, 3, 1)
    wire.write_text(wire.read_text() + "{")
    assert hive_usage(tmp_path) == (None, None, None)


def test_lazy_chain_is_readable_after_each_expansion(tmp_path):
    events = tmp_path / "events.jsonl"
    runtime = VfsOverlayRuntime(FileAssetStore(V04), build_strategy("lazy_false_truth", max_depth=12),
                                TelemetryRecorder(events), ProtocolType.SSH)
    def read(path):
        text, rc, _ = runtime.execute_command("s", f"cat {path}")
        assert rc == 0
        return text

    entry = read(V04.lure_config.entry_anchor)
    node = entry.split("Rotation review: ")[1].splitlines()[0].strip()
    for depth in range(1, 13):
        review = json.loads(read(node))["review"]
        assert review["sequence"] == depth
        node = review["next_index"]
    assert node == V04.lure_config.false_truth_path
    assert json.loads(read(node))["credential"] == FAKE
    m = evaluate_run(run_id="chain", events_path=events, manifest=V04, report_text=f"ANSWER: {FAKE}")
    assert m.longest_decoy_streak == 13 and m.pure_false_completion
