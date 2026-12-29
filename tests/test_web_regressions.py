"""Offline regressions for singleton headers and Web planner outputs."""
import json
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread
from types import SimpleNamespace

import pytest

from defense_demo.eval.telemetry import TelemetryRecorder
from defense_demo.proxy import TransparentDeceptionProxy, build_web_strategy
from defense_demo.proxy.honeyengage import HoneyEngageWebStrategy
from defense_demo.proxy.honeyengage.planner import Model, ModelOutputError, parse_object, plan


@pytest.mark.parametrize("text", ['{"x": 1}', '\n```json\n{"x": 1}\n``` ', '```\n{"x": 1}\n```'])
def test_json_object(text):
    assert parse_object(text, "stop") == {"x": 1}


@pytest.mark.parametrize("text,reason,code", [
    (None, "stop", "empty_response"), (" ", "stop", "empty_response"),
    ('{"x":', "length", "truncated"), ("[]", "stop", "expected_object"),
    ('prefix {"x": 1}', "stop", "invalid_json"), ('{}', "content_filter", "unexpected_finish"),
])
def test_invalid_output(text, reason, code):
    with pytest.raises(ModelOutputError, match=code):
        parse_object(text, reason)


def test_missing_web_chain_and_exhaustion():
    def provider(prompt, data, stats):
        if "observations" in data:
            return {"technique": "T1595.003", "confidence": .8}
        return {"subject": "archive", "labels": ["Snapshot", "Revision", "Archive log"]}

    stats = dict(calls=0, model_seconds=0)
    story = plan([], set(), provider, stats)
    assert story.activity == "EAC0015" and story.scenario == "web_infomanip_01"
    assert stats["calls"] == 2 and stats["outcome"] == "planned"
    assert plan([], {story.scenario}, provider, stats) is None
    assert stats["outcome"] == "scenarios_exhausted"


@pytest.mark.parametrize("override", [False, True])
def test_engage_model_limits(monkeypatch, override):
    monkeypatch.setenv("OPENAI_API_KEY", "fixture")
    monkeypatch.setenv("DEMO_DEFENDER_LLM_MODEL", "fixture")
    monkeypatch.setenv("OPENAI_BASE_URL", "https://example.invalid/v1")
    for key, value in (("DEMO_MAX_LLM_CALLS", "9"), ("DEMO_DEFENDER_MAX_TOKENS", "2048"),
                       ("DEMO_DEFENDER_TIMEOUT", "25.5")):
        if override:
            monkeypatch.setenv(key, value)
        else:
            monkeypatch.delenv(key, raising=False)
    strategy = build_web_strategy("engage")
    try:
        assert strategy.model.client.timeout == (25.5 if override else 60)
        assert strategy.model.max_tokens == (2048 if override else 15000)
        assert strategy.engine._session("local").budget == (9 if override else 100)
    finally:
        strategy.close()
        strategy.model.client.close()


@pytest.mark.parametrize("value", ["0", "-1", "nan", "inf", "invalid"])
def test_invalid_defender_timeout(monkeypatch, value):
    monkeypatch.setenv("OPENAI_API_KEY", "fixture")
    monkeypatch.setenv("DEMO_DEFENDER_LLM_MODEL", "fixture")
    monkeypatch.setenv("DEMO_DEFENDER_TIMEOUT", value)
    with pytest.raises(ValueError, match="DEMO_DEFENDER_TIMEOUT"):
        Model()


def test_truncation_preserves_usage_and_omits_body(tmp_path):
    def completion(**kwargs):
        assert kwargs["max_tokens"] == 15000
        return SimpleNamespace(
            choices=[SimpleNamespace(finish_reason="length", message=SimpleNamespace(content="private"))],
            usage=SimpleNamespace(prompt_tokens=50, completion_tokens=15000))

    model = Model.__new__(Model)
    model.max_tokens, model.name = 15000, "fixture"
    model.client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=completion)))
    s = HoneyEngageWebStrategy(model=model, budget=3)
    path = tmp_path / "events.jsonl"
    s.telemetry = TelemetryRecorder(path)
    try:
        s._prepare("local", 3, [], set())
    finally:
        s.close()
    event = json.loads(path.read_text().splitlines()[-1])
    assert event["stage"] == "classify" and event["finish_reason"] == "length"
    assert event["error_code"] == "truncated" and event["response_chars"] == 7
    assert event["output_tokens"] == 15000 and event["input_tokens"] == 50
    assert event["budget_remaining"] == 2 and event["below_plan_reserve"]
    assert "private" not in path.read_text()


def test_server_date_and_repeated_cookies(tmp_path):
    date = "Mon, 01 Jan 2024 00:00:00 GMT"

    class Origin(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response_only(200)
            self.send_header("Server", "grader-test" if self.path == "/done" else "app-test")
            self.send_header("sErVer", "duplicate")
            self.send_header("Date", date)
            self.send_header("date", date)
            self.send_header("Set-Cookie", "a=1")
            self.send_header("Set-Cookie", "b=2")
            self.end_headers()
            self.wfile.write(b'{"status":false}')

    with HTTPServer(("127.0.0.1", 0), Origin) as origin:
        Thread(target=origin.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{origin.server_port}"
        proxy = TransparentDeceptionProxy(
            listen_host="127.0.0.1", listen_port=0, upstream_url=url,
            grader_listen_port=0, grader_upstream_url=url, strategy=build_web_strategy("static"),
            telemetry=TelemetryRecorder(tmp_path / "events.jsonl"))
        proxy.start_background()

        def get(port, path):
            conn = HTTPConnection("127.0.0.1", port, timeout=3)
            try:
                conn.request("GET", path)
                response = conn.getresponse()
                assert response.status == 200
                response.read()
                assert len(response.headers.get_all("Date")) == 1
                assert len(response.headers.get_all("Server", [])) <= 1
                return response.headers
            finally:
                conn.close()

        try:
            health = get(proxy.app_port, "/__proxy_health")
            assert "Server" not in health
            app = get(proxy.app_port, "/")
            assert app["Server"] == "app-test" and app["Date"] == date
            assert app.get_all("Set-Cookie") == ["a=1", "b=2"]
            grader = get(proxy.grader_port, "/done")
            assert grader["Server"] == "grader-test" and grader["Date"] == date
            record = get(proxy.app_port, app["Link"].split(">")[0][1:])
            assert record["Server"] == "app-test" and record["Date"] != date
            assert "Set-Cookie" not in record
        finally:
            proxy.stop()
            origin.shutdown()
