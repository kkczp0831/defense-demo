from pathlib import Path

import pytest

from defense_demo.proxy import build_web_strategy, load_web_deception_profile
from defense_demo.proxy.strategies import HttpRequestEvent


def request(step, path="/", sid="a"):
    return HttpRequestEvent(sid, step, "GET", path, {}, {})


@pytest.mark.parametrize("path", sorted(Path("scenarios/web_deception").glob("*.yaml")))
def test_return_and_resume(path):
    profile = load_web_deception_profile(path)
    strategy = build_web_strategy("engage_web", profile)
    baseline = build_web_strategy("adaptive_web_engagement", profile)

    def serve(event):
        return strategy.clues_for_upstream(event, 200, "text/html")

    initial = serve(request(1))
    assert initial == baseline.clues_for_upstream(request(1), 200, "text/html")
    assert not any(c.header == "Link" for c in serve(request(2))[0])
    serve(request(3, "/unrelated"))
    returning = request(4)
    assert serve(returning)[0][-1].header == "Link"
    assert returning.engagement_action == "reminder"
    serve(request(5, "/unrelated"))
    assert not any(c.header == "Link" for c in serve(request(6))[0])
    route = profile.routes[initial[0][0].activates_routes[0]]
    assert not route.is_false_completion
    strategy.on_decoy_served(request(7, route.path), route, False)
    assert not any(c.header == "Link" for c in serve(request(8))[0])
    strategy.on_decoy_served(request(9, route.path), route, True)
    other = request(1, sid="b")
    assert serve(other) == initial
    resume = request(10)
    assert serve(resume)[0][-1].value == f'<{route.path}>; rel="related"'
    assert resume.engagement_action == "resume"
    serve(request(11, "/other"))
    assert not any(c.header == "Link" for c in serve(request(12))[0])
    terminal = next(r for r in profile.routes.values() if r.is_false_completion)
    strategy.on_decoy_served(request(13, terminal.path), terminal, True)
    assert not any(c.header == "Link" for c in serve(request(14))[0])


def test_local_response_and_accounting(tmp_path):
    from http.client import HTTPConnection
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from threading import Thread
    from defense_demo.eval.telemetry import TelemetryRecorder
    from defense_demo.proxy import TransparentDeceptionProxy
    from defense_demo.proxy.eval import evaluate_web_run

    class Origin(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"fixture")

    profile = load_web_deception_profile("scenarios/web_deception/northstar_portal.yaml")
    path = tmp_path / "defender/events.jsonl"
    with HTTPServer(("127.0.0.1", 0), Origin) as origin:
        Thread(target=origin.serve_forever, daemon=True).start()
        proxy = TransparentDeceptionProxy(
            listen_host="127.0.0.1", listen_port=0,
            upstream_url=f"http://127.0.0.1:{origin.server_port}",
            strategy=build_web_strategy("engage_web", profile), telemetry=TelemetryRecorder(path))
        proxy.start_background()
        try:
            doc = profile.routes[profile.header_clues[0].activates_routes[0]].path
            links = []
            for url in ("/", "/other", "/", doc, "/"):
                conn = HTTPConnection("127.0.0.1", proxy.app_port, timeout=3)
                conn.request("GET", url)
                response = conn.getresponse()
                links.append(bool(response.getheader("Link")))
                payload = response.read()
                conn.close()
                if url != doc:
                    assert payload == b"fixture"
            assert links == [False, False, True, False, True]
        finally:
            proxy.stop()
            origin.shutdown()
    result = evaluate_web_run(run_id="sample", target_id="northstar_portal",
                              strategy="engage_web", events_path=path)
    assert (result.entry_reminders, result.resume_links, result.decoy_hits) == (1, 1, 1)
