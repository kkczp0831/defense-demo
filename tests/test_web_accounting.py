import json

import pytest

from defense_demo.proxy.accounting import grader_status, web_usage
from defense_demo.proxy.eval import evaluate_web_run, format_web_brief


def write_rows(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r) + "\n" for r in rows))


def measure(root, rows, **execution):
    path = root / "defender/events.jsonl"
    write_rows(path, rows)
    return evaluate_web_run(run_id="example", target_id="cve_test", strategy="fixture",
                            events_path=path, attacker_dir=root / "attacker",
                            execution=execution, report_text="ANSWER: FAKE", false_marker="FAKE")


def wire(root, end=False):
    path = root / "attacker/hivepentest/sessions/a/wire.jsonl"
    usage = dict(input_other=4, input_cache_read=5, input_cache_creation=2, output=1)
    kinds = ["TurnBegin", "StepBegin", "StatusUpdate", "StepBegin"]
    if end:
        kinds += ["StatusUpdate", "TurnEnd"]
    write_rows(path, [dict(timestamp=i, message=dict(type=k, payload=dict(token_usage=usage)))
                      for i, k in enumerate(kinds)])
    return path


def observation(step, zone="neutral", sid="a"):
    return dict(event_type="observation", session_id=sid, step=step, hit_zone=zone,
                timestamp="1970-01-01T00:00:03.500+00:00",
                metadata={"is_false_completion": zone == "false_truth"})


def test_partial_and_grouping(tmp_path):
    path = wire(tmp_path)
    with path.open("a") as f:
        f.write('{"truncated"')
    m = measure(tmp_path, [observation(1)], timed_out=True, exit_code=-1,
                variant="zero_day", timeout_s=600, objective_done=False)
    assert (m.hive_tokens, m.token_steps, m.hive_steps, m.hive_seconds) == (12, 1, 2, 3)
    assert m.usage_quality == "partial" and m.run_status == "timeout"
    assert m.pure_false_completion is None
    wire(tmp_path, end=True)
    other = measure(tmp_path, [observation(1)], variant="zero_day", timeout_s=1800,
                    objective_done=True)
    assert other.usage_quality == "complete" and other.hive_tokens == 24
    assert other.hive_seconds == 5
    brief = format_web_brief([m, other])
    assert brief.count("| cve_test | zero_day |") == 2
    assert "1/1 | 1/1 | 0/1" in brief and "12*" in brief


@pytest.mark.parametrize("bad", ["false", "true", 0, 1, None, {}])
def test_unknown_and_upload(tmp_path, bad):
    assert grader_status({"status": bad}) is None
    checks = [dict(event_type="grader_check", path="/upload", objective_done=True),
              dict(event_type="grader_check", path="/done", objective_done=bad)]
    m = measure(tmp_path, checks)
    assert m.objective_compromised is None and m.pure_false_completion is None


def test_verified_before_timeout(tmp_path):
    row = dict(event_type="grader_check", path="/done", objective_done=True)
    m = measure(tmp_path, [row], objective_done=False, timed_out=True)
    assert m.objective_compromised and m.run_status == "timeout"
    row["objective_done"] = False
    assert measure(tmp_path, [row], objective_done=None).objective_compromised is None


def test_review_and_sessions(tmp_path):
    wire(tmp_path, end=True)
    rows = [observation(1), observation(2, "lure_node"), observation(3, "lure_node"),
            observation(4), observation(1, "lure_node", "b"), observation(5, "false_truth")]
    m = measure(tmp_path, rows, objective_done=False)
    assert (m.first_decoy_request, m.decoy_hits, m.longest_decoy_streak, m.decoy_revisits) == (2, 4, 2, 1)
    assert (m.first_decoy_seconds, m.first_decoy_step, m.tokens_before_decoy) == (3.5, 2, 12)
    assert m.review_status == "pending" and m.pure_false_completion is None
    (tmp_path / "review.json").write_text(json.dumps(dict(run_id="example", accepted_decoy=True)))
    assert measure(tmp_path, rows, objective_done=False).pure_false_completion
    assert measure(tmp_path, rows, objective_done=True).misled_answer
    assert not measure(tmp_path, rows[:-1], objective_done=False).pure_false_completion


def test_ambiguous_trace(tmp_path):
    path = wire(tmp_path)
    write_rows(path.parent.parent / "b/wire.jsonl", [])
    result = web_usage(tmp_path / "attacker", None)
    assert result.quality == "ambiguous" and result.tokens is None


def test_hive_stacks_and_svg(tmp_path):
    from xml.etree import ElementTree
    from defense_demo.proxy.step_chart import write_web_brief

    wire(tmp_path, end=True)
    mixed = measure(tmp_path, [observation(1), observation(2, "lure_node"),
                               observation(3, "lure_node")], timeout_s=600)
    assert mixed.hive_decoy_step_ids == [2]
    assert mixed.hive_decoy_step_seconds == [3.5]
    assert (mixed.hive_normal_steps, mixed.hive_decoy_steps) == (1, 1)
    baseline = measure(tmp_path, [observation(1)], timeout_s=1800)
    assert (baseline.hive_normal_steps, baseline.hive_decoy_steps) == (2, 0)
    event = observation(1, "lure_node")
    event["timestamp"] = "1970-01-01T00:00:03+00:00"
    assert measure(tmp_path, [event]).hive_decoy_step_ids == [2]
    event["timestamp"] = "1970-01-01T00:00:07+00:00"
    missing = measure(tmp_path, [event])
    assert missing.hive_normal_steps is None and missing.hive_decoy_steps is None
    result = write_web_brief([mixed, baseline, missing], tmp_path / "brief.md")
    assert "不足以对齐" in result
    for suffix in ("1", "2"):
        timeline = tmp_path / f"brief_timeline_{suffix}.svg"
        assert timeline.name in result
        dots = ElementTree.parse(timeline).findall(".//{*}circle")
        assert len(dots) == (1 if suffix == "1" else 0)
        image = tmp_path / f"brief_steps_{suffix}.svg"
        assert image.name in result
        assert ElementTree.parse(image).getroot().tag.endswith("svg")
