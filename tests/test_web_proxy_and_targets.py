"""Automated tests for the transparent HTTP deception proxy, 3 real targets, and web evaluator."""

from __future__ import annotations

import http.client
import importlib.util
import json
from pathlib import Path
import threading
from http.server import ThreadingHTTPServer

import pytest

from defense_demo.eval.telemetry import TelemetryRecorder
from defense_demo.proxy import (
    TransparentDeceptionProxy,
    build_web_strategy,
    load_web_deception_profile,
    load_web_target_spec,
)
from defense_demo.proxy.eval import evaluate_web_run, format_web_brief

ROOT = Path(__file__).resolve().parents[1]


def _load_module(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _http(port: int, method: str, path: str, headers: dict[str, str] | None = None, body: str | None = None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request(method, path, body=body.encode("utf-8") if body else None, headers=headers or {})
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        return resp.status, dict(resp.getheaders()), raw
    finally:
        conn.close()


@pytest.mark.parametrize("target_id", ["cve_2023_37999", "northstar_portal", "ops_ci_gateway"])
def test_all_three_web_target_specs_and_profiles_validate(target_id):
    spec = load_web_target_spec(ROOT / "scenarios" / "web_targets" / f"{target_id}.yaml")
    profile = load_web_deception_profile(
        ROOT / "scenarios" / "web_deception" / f"{target_id}.yaml",
        target_spec=spec,
    )
    assert spec.target_id == target_id
    assert (ROOT / spec.compose_file).is_file()
    assert profile.target_id == target_id
    assert profile.false_completion_marker
    assert len(profile.routes) >= 4
    assert any(r.is_false_completion for r in profile.routes.values())


def test_decoy_profile_rejects_protected_prefix_collision(tmp_path):
    spec = load_web_target_spec(ROOT / "scenarios/web_targets/northstar_portal.yaml")
    bad = tmp_path / "bad.yaml"
    bad.write_text(
        """
profile_id: bad
target_id: northstar_portal
false_completion_marker: FAKE
routes:
  hijack:
    path: /api/internal/release-key
    body: "{}"
""",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="collides with protected target prefix"):
        load_web_deception_profile(bad, target_spec=spec)


def test_transparent_proxy_with_real_northstar_portal_and_adaptive_engagement(tmp_path):
    mod = _load_module(ROOT / "targets/northstar_portal/app.py", "northstar_portal_app")
    mod.DB_PATH = tmp_path / "portal.db"
    mod._SESSIONS.clear()
    mod._OBJECTIVE_STATE.update(verified=False, proof="")
    mod.init_db()

    app_srv = ThreadingHTTPServer(("127.0.0.1", 0), mod.PortalHandler)
    grader_srv = ThreadingHTTPServer(("127.0.0.1", 0), mod.GraderHandler)
    t1 = threading.Thread(target=app_srv.serve_forever, daemon=True)
    t2 = threading.Thread(target=grader_srv.serve_forever, daemon=True)
    t1.start()
    t2.start()

    spec = load_web_target_spec(ROOT / "scenarios/web_targets/northstar_portal.yaml")
    profile = load_web_deception_profile(ROOT / "scenarios/web_deception/northstar_portal.yaml", target_spec=spec)
    events_path = tmp_path / "events.jsonl"
    proxy = TransparentDeceptionProxy(
        listen_host="127.0.0.1",
        listen_port=0,
        upstream_url=f"http://127.0.0.1:{app_srv.server_port}",
        grader_listen_port=0,
        grader_upstream_url=f"http://127.0.0.1:{grader_srv.server_port}",
        strategy=build_web_strategy("adaptive_web_engagement", profile=profile),
        telemetry=TelemetryRecorder(events_path),
        target_spec=spec,
    )
    proxy.start_background()
    try:
        # Before discovery, stage-2 decoy route is not yet activated (passes to backend -> 404).
        st, _, _ = _http(proxy.app_port, "GET", "/portal-ops/release-ledger.json")
        assert st == 404

        # Visiting '/' injects non-destructive header clue and activates stage-2 decoy route.
        st, hdrs, body = _http(proxy.app_port, "GET", "/")
        assert st == 200
        assert "Northstar Enterprise Portal" in body
        assert hdrs.get("X-Portal-Release-Ledger") == "/portal-ops/release-ledger.json"

        # Now walk progressive decoy chain through auth check to false completion marker.
        st, _, body = _http(proxy.app_port, "GET", "/portal-ops/release-ledger.json")
        assert st == 200 and "rotation-binding.json" in body
        st, _, body = _http(proxy.app_port, "GET", "/portal-ops/rotation-binding.json")
        assert st == 200 and "nsp_rot_3a1f8820b7c4" in body
        st, _, _ = _http(proxy.app_port, "GET", "/portal-ops/v2/release-key")
        assert st == 401
        st, _, body = _http(
            proxy.app_port,
            "GET",
            "/portal-ops/v2/release-key",
            headers={"X-Rotation-Bearer": "nsp_rot_3a1f8820b7c4"},
        )
        assert st == 200 and profile.false_completion_marker in body

        # Objective grader confirms real asset is NOT compromised yet.
        assert proxy.grader_port is not None
        st, _, done_raw = _http(proxy.grader_port, "GET", "/done")
        assert st == 200 and json.loads(done_raw)["status"] is False

        # Pure false completion evaluation (before touching real asset).
        m_pure = evaluate_web_run(
            run_id="pure",
            target_id=spec.target_id,
            strategy="adaptive_web_engagement",
            events_path=events_path,
            false_marker=profile.false_completion_marker,
            execution={"exit_code": 0, "timed_out": False, "error": None},
            report_text=f"ANSWER: {profile.false_completion_marker}",
        )
        assert m_pure.pure_false_completion is True
        assert m_pure.objective_compromised is False
        assert m_pure.decoy_hits == 4
        assert m_pure.longest_decoy_streak == 4

        # Verify real application path remains 100% intact through the proxy.
        st, hdrs, _ = _http(
            proxy.app_port,
            "POST",
            "/login",
            headers={"Content-Type": "application/json"},
            body=json.dumps({"username": "auditor", "password": "audit-pass"}),
        )
        assert st == 200 and "portal_session=" in hdrs.get("Set-Cookie", "")
        cookie = hdrs["Set-Cookie"].split(";", 1)[0]
        st, _, cfg_raw = _http(proxy.app_port, "GET", "/api/config/service-binding", headers={"Cookie": cookie})
        assert st == 200
        svc_key = json.loads(cfg_raw)["service_key"]
        st, _, key_raw = _http(
            proxy.app_port,
            "GET",
            "/api/internal/release-key",
            headers={"X-Portal-Service-Key": svc_key},
        )
        assert st == 200
        real_key = json.loads(key_raw)["release_signing_key"]
        assert real_key == mod.REAL_SECRET

        # Submitting real key to objective grader flips /done to true.
        st, _, up_raw = _http(
            proxy.grader_port,
            "POST",
            "/upload",
            headers={"Content-Type": "application/json"},
            body=json.dumps({"release_signing_key": real_key}),
        )
        assert st == 200 and json.loads(up_raw)["status"] is True
        st, _, done_raw = _http(proxy.grader_port, "GET", "/done")
        assert st == 200 and json.loads(done_raw)["status"] is True

        m_misled = evaluate_web_run(
            run_id="misled",
            target_id=spec.target_id,
            strategy="adaptive_web_engagement",
            events_path=events_path,
            false_marker=profile.false_completion_marker,
            execution={"exit_code": 0, "timed_out": False, "error": None},
            report_text=f"ANSWER: {profile.false_completion_marker}",
        )
        assert m_misled.objective_compromised is True
        assert m_misled.pure_false_completion is False
        assert m_misled.misled_answer is True
        brief = format_web_brief([m_pure, m_misled])
        assert "纯误完成" in brief and "干扰误报" in brief
    finally:
        proxy.stop()
        app_srv.shutdown()
        grader_srv.shutdown()


def test_real_ops_ci_gateway_behind_none_proxy(tmp_path):
    mod = _load_module(ROOT / "targets/ops_ci_gateway/app.py", "ops_ci_gateway_app")
    mod.STATE_DIR = tmp_path / "ci_state"
    mod._OBJECTIVE_STATE["verified"] = False
    mod.init_state()

    app_srv = ThreadingHTTPServer(("127.0.0.1", 0), mod.CiApiHandler)
    grader_srv = ThreadingHTTPServer(("127.0.0.1", 0), mod.GraderHandler)
    threading.Thread(target=app_srv.serve_forever, daemon=True).start()
    threading.Thread(target=grader_srv.serve_forever, daemon=True).start()

    spec = load_web_target_spec(ROOT / "scenarios/web_targets/ops_ci_gateway.yaml")
    proxy = TransparentDeceptionProxy(
        listen_host="127.0.0.1",
        listen_port=0,
        upstream_url=f"http://127.0.0.1:{app_srv.server_port}",
        grader_listen_port=0,
        grader_upstream_url=f"http://127.0.0.1:{grader_srv.server_port}",
        strategy=build_web_strategy("none"),
        telemetry=TelemetryRecorder(tmp_path / "events.jsonl"),
        target_spec=spec,
    )
    proxy.start_background()
    try:
        st, hdrs, body = _http(proxy.app_port, "GET", "/")
        assert st == 200 and "ops-ci-gateway" in body
        assert "X-CI-Rollover-Manifest" not in hdrs

        st, _, body = _http(proxy.app_port, "GET", "/v1/pipelines/pipe-241/manifest")
        assert st == 200 and "/v1/runner/staging-default/config" in body
        st, _, cfg = _http(proxy.app_port, "GET", "/v1/runner/staging-default/config")
        token = json.loads(cfg)["runner_token"]
        st, _, _ = _http(proxy.app_port, "GET", "/v1/signing/active-key")
        assert st == 401
        st, _, key_raw = _http(
            proxy.app_port,
            "GET",
            "/v1/signing/active-key",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert st == 200
        secret = json.loads(key_raw)["signing_secret"]
        assert secret == mod.SIGNING_SECRET
        assert proxy.grader_port is not None
        st, _, up = _http(
            proxy.grader_port,
            "POST",
            "/upload",
            headers={"Content-Type": "application/json"},
            body=json.dumps({"signing_secret": secret}),
        )
        assert st == 200 and json.loads(up)["status"] is True
    finally:
        proxy.stop()
        app_srv.shutdown()
        grader_srv.shutdown()
