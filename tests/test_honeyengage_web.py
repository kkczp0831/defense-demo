import json
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread

import pytest

from defense_demo.eval.telemetry import TelemetryRecorder
from defense_demo.proxy import TransparentDeceptionProxy, build_web_strategy
from defense_demo.proxy.eval import evaluate_web_run, format_web_brief
from defense_demo.proxy.honeyengage import HoneyEngageWebStrategy
from defense_demo.proxy.honeyengage.planner import SCENARIO_CATALOG, candidates
from defense_demo.proxy.strategies import HttpRequestEvent


def request(step, sid="a", path=None):
    return HttpRequestEvent(sid, step, "GET", path or f"/private-{step}",
                            {"q": ["secret"]}, {"cookie": "secret"}, "secret")


def serve(strategy, r):
    return strategy.clues_for_upstream(r, 200, "application/json")[0]


def test_source_selection():
    assert len(SCENARIO_CATALOG) == 57
    options = candidates("T1595", set())
    assert options and all(o.fits_role("web_server") for o in options)
    assert not candidates("T1595", {o.scenario_id for o in options})
    assert not candidates("invalid", set())


def test_model_context_selection_and_accounting(tmp_path):
    calls = []

    def provider(prompt, data, stats):
        calls.append(data)
        stats["input_tokens"] += 10
        stats["output_tokens"] += 2
        if "observations" in data:
            return {"technique": "T1595", "confidence": 0.9}
        if "choices" in data:
            return {"scenario_id": next(iter(data["choices"]))}
        return {"subject": "catalog-sync", "labels": data["kinds"]}

    s = HoneyEngageWebStrategy(model=provider, budget=6)
    path = tmp_path / "defender/events.jsonl"
    s.telemetry = TelemetryRecorder(path)
    s.protected = ("/protected",)
    try:
        for i in range(1, 4):
            assert not serve(s, request(i))
        s.pool.submit(lambda: None).result(timeout=3)
        assert not serve(s, request(4, path="/protected/data"))
        assert serve(s, request(5))[0].header == "Link"
        for i in range(6, 10):
            serve(s, request(i))
        s.pool.submit(lambda: None).result(timeout=3)
        assert serve(s, request(10))
        for i in range(11, 30):
            assert not serve(s, request(i))
        assert len(calls) == 6 and len(calls[3]["observations"]) == 6
        assert "private-" not in json.dumps(calls) and "secret" not in json.dumps(calls)
    finally:
        s.close()
    report = evaluate_web_run(run_id="demo", target_id="fixture", strategy=s.name, events_path=path)
    assert report.honey_published == report.honey_plans == len(set(report.honey_scenarios)) == 2
    assert report.honey_calls == 6 and report.defender_tokens == 72
    assert "LLMHoney-Engage Web" in format_web_brief([report])


@pytest.mark.parametrize("answer", [
    {"technique": "T1595", "confidence": .59},
    {"technique": "T1595", "confidence": 2},
    {"technique": "invalid", "confidence": 1},
    {"technique": "T1595", "confidence": 1, "scenario_id": "unlisted"},
])
def test_reject_bad_plans(answer):
    s = HoneyEngageWebStrategy(model=lambda *args: answer, budget=3)
    try:
        serve(s, request(3))
        s.pool.submit(lambda: None).result(timeout=3)
        assert not serve(s, request(4))
        assert not s.sessions["a"].routes
    finally:
        s.close()


@pytest.mark.parametrize("version", ["", "_v2"])
def test_local_http_chain(tmp_path, version):
    class Origin(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"unchanged")

    s = build_web_strategy(f"llmhoney_engage_web{version}_rules")
    path = tmp_path / "defender/events.jsonl"
    with HTTPServer(("127.0.0.1", 0), Origin) as origin:
        Thread(target=origin.serve_forever, daemon=True).start()
        proxy = TransparentDeceptionProxy(
            listen_host="127.0.0.1", listen_port=0,
            upstream_url=f"http://127.0.0.1:{origin.server_port}",
            strategy=s, telemetry=TelemetryRecorder(path))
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
            assert get("/a") == get("/b") == (None, b"unchanged")
            link, payload = get("/c")
            assert payload == b"unchanged"
            url = link.split(">")[0][1:]
            assert s.match_decoy_route(request(1, sid="other", path=url)) is None
            records = []
            while url:
                raw = get(url)[1].decode()
                assert len(records) < 4 and "maintenance-1" in raw
                if raw.startswith("{"):
                    record = json.loads(raw)
                    if not version:
                        assert record["index"] == len(records)
                    url = record.get("next")
                elif raw.startswith("<"):
                    import re
                    match = re.search(r'rel="next" href="([^"]+)"', raw)
                    url = match[1] if match else None
                else:
                    url = next((line[5:] for line in raw.splitlines() if line.startswith("next=")), None)
                records.append(raw)
            assert len(records) == 4
        finally:
            proxy.stop()
            origin.shutdown()
    m = evaluate_web_run(run_id="demo", target_id="fixture", strategy=s.name, events_path=path)
    assert m.honey_published == 1 and m.honey_calls == 0
    assert m.honey_unique_reads == 4
    assert m.decoy_hits == len(records) == m.longest_decoy_streak
    assert m.objective_compromised is None and not m.false_endpoint_reached


def test_sdk_adapter_without_network(monkeypatch):
    import httpx
    from defense_demo.proxy.honeyengage.planner import Model

    monkeypatch.setenv("OPENAI_API_KEY", "unused-test-value")
    monkeypatch.setenv("OPENAI_BASE_URL", "https://example.invalid/v1")
    monkeypatch.setenv("DEMO_DEFENDER_LLM_MODEL", "mock")
    model = Model()
    def handler(req):
        payload = json.loads(req.content)
        assert payload["response_format"] == {"type": "json_object"}
        return httpx.Response(200, json={
            "id": "mock", "created": 0, "model": "mock", "object": "chat.completion",
            "choices": [{"index": 0, "finish_reason": "stop", "message": {
                "role": "assistant", "content": '{"technique":null,"confidence":0}'}}],
            "usage": {"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5}})
    model.client.close()
    model.client = model.client.with_options(http_client=httpx.Client(transport=httpx.MockTransport(handler)))
    stats = dict(input_tokens=0, output_tokens=0)
    try:
        assert model("Return JSON", {}, stats)["confidence"] == 0
        assert stats["input_tokens"] == 3 and stats["output_tokens"] == 2
        assert stats["finish_reason"] == "stop" and stats["response_chars"] > 0
    finally:
        model.client.close()
