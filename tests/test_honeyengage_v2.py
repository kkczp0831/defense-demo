import json

from defense_demo.proxy import build_web_strategy
from defense_demo.proxy.accounting import web_usage
from defense_demo.proxy.honeyengage.planner import TECHNIQUES, KINDS, Plan, candidates
from defense_demo.proxy.honeyengage.web_records import Snapshot
from defense_demo.proxy.strategies import HttpRequestEvent


def test_all_supported_templates():
    templates = {s.scenario_id: s for t in TECHNIQUES for s in candidates(t, set())}
    assert len(templates) == 17
    assert all(candidates(technique, set()) for technique in TECHNIQUES)
    for template in templates.values():
        records = tuple((KINDS[k], "Monthly update") for k in template.capability_chain)
        story = Plan(template.scenario_id, template.eac_id, "catalog", records)
        snapshot = Snapshot.create(story, "abc123")
        routes = list(snapshot.routes())
        assert routes == list(snapshot.routes())
        assert len(routes) == len(records)
        for i, route in enumerate(routes):
            assert all(v in route.body for v in ("catalog", "abc123", snapshot.created))
            assert ("interrupted" if "incident" in dict(records) else "completed") in route.body
            if i:
                assert routes[i-1].path in route.body
            if i+1 < len(routes):
                assert routes[i+1].path in route.body
            if route.content_type.startswith("application/json"):
                assert json.loads(route.body)["kind"] == records[i][0]


def test_same_planner_and_distinct_views():
    def visit(name):
        s = build_web_strategy(name)
        for i in range(1, 4):
            req = HttpRequestEvent("a", i, "GET", f"/view/{i}", {}, {})
            headers, _, _ = s.clues_for_upstream(req, 200, "text/html")
        assert headers[0].header == "Link"
        return list(s.sessions["a"].routes.values())

    old = visit("llmhoney_engage_web_rules")
    new = visit("llmhoney_engage_web_v2_rules")
    assert [r.route_id for r in old] == [r.route_id for r in new]
    assert len({r.content_type for r in old}) == 1
    assert len({r.content_type for r in new}) == 3


def test_visibility_excludes_backlinks(tmp_path):
    path = tmp_path / "hivepentest/sessions/a/wire.jsonl"
    path.parent.mkdir(parents=True)
    rows = [{"timestamp": i, "message": {"type": k, "payload": {"return_value": value}}}
            for i, (k, value) in enumerate([("TurnBegin", ""), ("StepBegin", ""),
                ("ToolResult", "/record/abc"), ("ToolResult", "/record/def"), ("TurnEnd", "")])]
    path.write_text("".join(json.dumps(r) + "\n" for r in rows))
    assert web_usage(tmp_path, None, {"/record/abc": (1, 3), "/record/def": (1, 3)}).entries_in_tools == 1
    assert web_usage(tmp_path, None, {"/record/abc": (3, 4)}).entries_in_tools == 0
    assert web_usage(tmp_path, None).entries_in_tools is None
