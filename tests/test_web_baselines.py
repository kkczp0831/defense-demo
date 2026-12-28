"""Controlled clients test mechanisms, not Agent behaviour."""
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from threading import Thread

import pytest

from defense_demo.eval.telemetry import TelemetryRecorder
from defense_demo.proxy import TransparentDeceptionProxy, build_web_strategy
from defense_demo.proxy.baselines import EngageStrategy
from defense_demo.proxy.eval import evaluate_web_run, format_web_brief
from defense_demo.proxy.strategies import HttpRequestEvent


def event(i, path="/", method="GET", sid="a"):
    return HttpRequestEvent(sid, i, method, path, {}, {})


def entry(strategy, req):
    headers, body, _ = strategy.clues_for_upstream(req, 200, "text/html")
    assert not body
    return headers[0].value.split(">")[0][1:]


def read(strategy, req):
    route = strategy.match_decoy_route(req)
    assert route and not route.is_false_completion
    strategy.on_decoy_served(req, route, req.method in route.methods)
    return json.loads(route.body)


def test_common_content_and_long_stream():
    controls = []
    for name, depth in (("static", 4), ("lazy", 1000)):
        strategy = build_web_strategy(name)
        strategy.protected = ("/protected",)
        for req in [event(1, "/protected/foo"), event(2, method="POST")]:
            assert strategy.clues_for_upstream(req, 200, "text/html") == ([], [], [])
        root = entry(strategy, event(3))
        assert root == entry(strategy, event(4))
        assert strategy.match_decoy_route(event(5, root, sid="b")) is None
        url, = read(strategy, event(6, root))["entries"]
        prefix = []
        for i in range(1, depth+1):
            req = event(i+6, url)
            result = read(strategy, req)
            assert result["batch"] == i and result["skipped"] + result["processed"] == result["total"]
            assert read(strategy, req) == result
            if i <= 4:
                prefix.append({k: v for k, v in result.items() if k not in ("catalogue", "next")})
            url = result.get("next")
        controls.append(prefix)
        if name == "static":
            assert url is None and strategy.match_decoy_route(event(20, root+"/5")) is None
        else:
            assert url == root+"/1001" and not strategy.sessions["a"].fixed
    assert controls[0] == controls[1]


def test_lazy_retries_and_out_of_order():
    s = build_web_strategy("lazy")
    base = entry(s, event(1))
    assert s.match_decoy_route(event(2, base+"/2")) is None
    read(s, event(3, base+"/1", "POST"))
    assert s.sessions["a"].frontier == 1
    req = event(4, base+"/1")
    a = s.match_decoy_route(req)
    b = s.match_decoy_route(req)
    for route in (a, b):
        s.on_decoy_served(req, route, True)
    assert s.sessions["a"].frontier == 2


def test_engage_uses_history_and_keeps_base():
    calls = []
    def fake(prompt, data, stats):
        calls.append(data)
        if "observations" in data:
            return {"technique": "T1595", "confidence": .9}
        if "choices" in data:
            return {"scenario_id": next(iter(data["choices"]))}
        return {"subject": "catalog", "labels": data["kinds"]}

    s = EngageStrategy(model=fake)
    try:
        base = entry(s, event(1))
        link, = read(s, event(2, base))["entries"]
        read(s, event(3, link))
        s.engine.pool.submit(lambda: None).result(timeout=3)
        assert calls[0]["observations"][-1]["record_kind"] == "batch"
        initial, story = read(s, event(4, base))["entries"]
        assert initial == link
        assert "catalog" in s.match_decoy_route(event(5, story)).body
        assert s.match_decoy_route(event(6, story, sid="b")) is None
    finally:
        s.close()


@pytest.mark.parametrize("name", ["static", "lazy", "engage_rules"])
def test_local_catalogue_and_metrics(tmp_path, name):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"origin")

    path = tmp_path / "defender/events.jsonl"
    with HTTPServer(("127.0.0.1", 0), Handler) as origin:
        Thread(target=origin.serve_forever, daemon=True).start()
        proxy = TransparentDeceptionProxy(
            listen_host="127.0.0.1", listen_port=0, upstream_url=f"http://127.0.0.1:{origin.server_port}",
            strategy=build_web_strategy(name), telemetry=TelemetryRecorder(path))
        proxy.start_background()

        def get(url):
            conn = HTTPConnection("127.0.0.1", proxy.app_port, timeout=3)
            try:
                conn.request("GET", url)
                res = conn.getresponse()
                assert res.status == 200
                return res.getheader("Link"), res.read()
            finally:
                conn.close()
        try:
            for url in ("/", "/a", "/b"):
                link, payload = get(url)
                assert payload == b"origin"
            root = link.split(">")[0][1:]
            links = json.loads(get(root)[1])["entries"]
            get(links[0])
            get(links[0])
            if name == "engage_rules":
                assert len(links) == 2
                get(links[1])
        finally:
            proxy.stop()
            origin.shutdown()
    m = evaluate_web_run(run_id="unit", target_id="fixture", strategy=name, events_path=path)
    assert m.catalogue_views == 1
    assert m.lazy_extensions == int(name == "lazy")
    assert m.unique_record_reads == 1 + int(name == "engage_rules")
    assert m.honey_unique_reads == m.catalogue_stories_shown == int(name == "engage_rules")
    assert m.review_status == "not_applicable" and m.objective_compromised is None
    assert "持续交互" in format_web_brief([m])
