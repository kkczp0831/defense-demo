"""Transparent HTTP reverse proxy with non-destructive deception overlay and objective grader relay."""

from __future__ import annotations

import http.client
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlsplit

from defense_demo.eval.telemetry import TelemetryRecorder

from .accounting import grader_status
from .models import DecoyRoute, WebTargetSpec
from .strategies import HttpRequestEvent, WebDeceptionStrategy

_HOP_BY_HOP = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
    }
)


def _norm_path(raw_path: str) -> str:
    split = urlsplit(raw_path)
    p = split.path or "/"
    return p if p == "/" else p.rstrip("/")


class TransparentDeceptionProxy:
    """HTTP reverse proxy that forwards real traffic untouched and serves optional deception overlays."""

    def __init__(
        self,
        *,
        listen_host: str = "0.0.0.0",
        listen_port: int = 9090,
        upstream_url: str,
        strategy: WebDeceptionStrategy,
        telemetry: TelemetryRecorder,
        target_spec: WebTargetSpec | None = None,
        grader_listen_port: int | None = None,
        grader_upstream_url: str | None = None,
        public_host_alias: str = "target",
        upstream_timeout_s: float = 20.0,
    ):
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.upstream = urlsplit(upstream_url)
        if self.upstream.scheme not in ("http", "https") or not self.upstream.hostname:
            raise ValueError(f"Invalid upstream_url: {upstream_url}")
        self.strategy = strategy
        self.telemetry = telemetry
        self.target_spec = target_spec
        if hasattr(strategy, "protected"):
            strategy.telemetry = telemetry
            strategy.protected = target_spec.protected_path_prefixes if target_spec else ()
        self.grader_listen_port = grader_listen_port
        self.grader_upstream = urlsplit(grader_upstream_url) if grader_upstream_url else None
        self.public_host_alias = public_host_alias
        self.upstream_timeout_s = upstream_timeout_s

        self._lock = threading.Lock()
        self._app_server_header: str | None = None
        self._step_counters: dict[str, int] = {}
        self._app_server: ThreadingHTTPServer | None = None
        self._grader_server: ThreadingHTTPServer | None = None
        self._threads: list[threading.Thread] = []

    def _next_step(self, session_id: str) -> int:
        with self._lock:
            n = self._step_counters.get(session_id, 0) + 1
            self._step_counters[session_id] = n
            return n

    def _check_route_auth(self, route: DecoyRoute, req: HttpRequestEvent) -> bool:
        if route.require_header:
            got = req.headers.get(route.require_header.lower(), "")
            if route.require_value:
                if got != route.require_value:
                    return False
            elif not got:
                return False
        for qk, qv in route.require_query.items():
            vals = req.query.get(qk, [])
            if qv not in vals:
                return False
        return True

    def _forward_to(
        self,
        upstream: Any,
        method: str,
        raw_path: str,
        headers: dict[str, str],
        body: bytes,
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        port = upstream.port or (443 if upstream.scheme == "https" else 80)
        conn_cls = (
            http.client.HTTPSConnection
            if upstream.scheme == "https"
            else http.client.HTTPConnection
        )
        conn = conn_cls(upstream.hostname, port, timeout=self.upstream_timeout_s)
        fwd_headers: dict[str, str] = {}
        for k, v in headers.items():
            kl = k.lower()
            if kl in _HOP_BY_HOP or kl == "accept-encoding":
                continue
            fwd_headers[k] = v
        # Keep uncompressed upstream responses so non-destructive clue injection works cleanly.
        fwd_headers["Accept-Encoding"] = "identity"
        if "host" not in {k.lower() for k in fwd_headers}:
            fwd_headers["Host"] = f"{self.public_host_alias}:{self.listen_port}"
        try:
            conn.request(method, raw_path, body=body if body else None, headers=fwd_headers)
            resp = conn.getresponse()
            resp_body = resp.read()
            resp_headers = list(resp.getheaders())
            return resp.status, resp_headers, resp_body
        finally:
            conn.close()

    def _rewrite_response_headers(
        self,
        headers: list[tuple[str, str]],
        upstream: Any,
        public_port: int,
    ) -> list[tuple[str, str]]:
        out: list[tuple[str, str]] = []
        up_host = upstream.hostname or ""
        up_netloc = f"{up_host}:{upstream.port}" if upstream.port else up_host
        pub_netloc = f"{self.public_host_alias}:{public_port}"
        for k, v in headers:
            kl = k.lower()
            if kl in _HOP_BY_HOP or kl == "content-length":
                continue
            if kl == "location" and up_host and up_host in v:
                v = v.replace(up_netloc, pub_netloc).replace(up_host, self.public_host_alias)
            out.append((k, v))
        return out

    def _send_response(self, handler, status, headers, *, source):
        """Preserve upstream singletons without coalescing fields such as Set-Cookie."""
        handler.send_response_only(status)
        seen = set()
        for name, value in headers:
            key = name.lower()
            if key in ("server", "date"):
                if key in seen:
                    continue
                seen.add(key)
                if source == "app" and key == "server":
                    with self._lock:
                        if self._app_server_header is None:
                            self._app_server_header = value
            handler.send_header(name, value)
        if source == "record" and "server" not in seen:
            with self._lock:
                server = self._app_server_header
            if server:
                handler.send_header("Server", server)
        if "date" not in seen:
            handler.send_header("Date", handler.date_time_string())

    def _build_app_server(self) -> ThreadingHTTPServer:
        proxy = self

        class AppHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _handle_all(self) -> None:
                if self.path == "/__proxy_health":
                    payload = json.dumps({"status": "ok", "strategy": proxy.strategy.name}).encode("utf-8")
                    proxy._send_response(self, 200, [], source="local")
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    return

                length = int(self.headers.get("Content-Length", "0") or "0")
                req_body = self.rfile.read(length) if length > 0 else b""
                sid = f"http_{self.client_address[0]}"
                step = proxy._next_step(sid)
                split = urlsplit(self.path)
                norm_path = _norm_path(self.path)
                query = parse_qs(split.query, keep_blank_values=True)
                lower_headers = {k.lower(): v for k, v in self.headers.items()}
                req_event = HttpRequestEvent(
                    session_id=sid,
                    step=step,
                    method=self.command.upper(),
                    path=norm_path,
                    query=query,
                    headers=lower_headers,
                    body_preview=req_body[:512].decode("utf-8", errors="replace"),
                )

                t0 = time.monotonic()
                with proxy._lock:
                    decoy_route = proxy.strategy.match_decoy_route(req_event)
                decision_s = round(time.monotonic() - t0, 6)

                if decoy_route is not None:
                    self._serve_decoy(req_event, decoy_route, decision_s)
                    return

                self._serve_upstream(req_event, req_body, decision_s)

            def _serve_decoy(
                self,
                req_event: HttpRequestEvent,
                route: DecoyRoute,
                initial_decision_s: float,
            ) -> None:
                if req_event.method not in route.methods:
                    status = 405
                    body = json.dumps({"error": "method_not_allowed", "allow": list(route.methods)}).encode("utf-8")
                    ctype = "application/json; charset=utf-8"
                    authorized = False
                else:
                    authorized = proxy._check_route_auth(route, req_event)
                    if authorized:
                        status = route.status
                        body = route.body.encode("utf-8")
                        ctype = route.content_type
                    else:
                        status = route.unauthorized_status
                        body = route.unauthorized_body.encode("utf-8")
                        ctype = "application/json; charset=utf-8"

                t1 = time.monotonic()
                with proxy._lock:
                    activated = proxy.strategy.on_decoy_served(req_event, route, authorized)
                decision_s = round(initial_decision_s + (time.monotonic() - t1), 6)

                zone = "false_truth" if (route.is_false_completion and authorized) else "lure_node"
                proxy.telemetry.record(
                    "decision",
                    session_id=req_event.session_id,
                    step=req_event.step,
                    strategy=proxy.strategy.name,
                    decision_seconds=decision_s,
                    model_seconds=0.0,
                    input_tokens=0,
                    output_tokens=0,
                )
                for rid in activated:
                    nxt = proxy.strategy.profile.routes[rid] if proxy.strategy.profile else None
                    proxy.telemetry.record(
                        "directive",
                        session_id=req_event.session_id,
                        step=req_event.step,
                        kind="deploy_node",
                        path=nxt.path if nxt else rid,
                        medium="endpoint",
                        metadata={
                            "route_id": rid,
                            "stage": nxt.stage if nxt else "investigation",
                            "scenario_id": proxy.strategy.profile.profile_id if proxy.strategy.profile else "",
                        },
                    )
                proxy.telemetry.record(
                    "observation",
                    session_id=req_event.session_id,
                    step=req_event.step,
                    protocol="http_proxy",
                    action_kind="probe",
                    target_ref=req_event.path,
                    raw_input=f"{req_event.method} {self.path}",
                    hit_zone=zone,
                    metadata={
                        "method": req_event.method,
                        "http_status": status,
                        "route_id": route.route_id,
                        "stage": route.stage,
                        "authorized": authorized,
                        "is_false_completion": route.is_false_completion and authorized,
                        "false_marker": route.false_marker if (route.is_false_completion and authorized) else "",
                        "scenario_id": (proxy.strategy.profile.profile_id if proxy.strategy.profile
                                        else route.route_id.partition(".")[0]),
                    },
                )
                proxy.telemetry.record("command", session_id=req_event.session_id, step=req_event.step)

                proxy._send_response(self, status, route.headers.items(), source="record")
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if req_event.method != "HEAD":
                    self.wfile.write(body)

            def _serve_upstream(
                self,
                req_event: HttpRequestEvent,
                req_body: bytes,
                initial_decision_s: float,
            ) -> None:
                try:
                    status, raw_headers, body = proxy._forward_to(
                        proxy.upstream,
                        req_event.method,
                        self.path,
                        dict(self.headers.items()),
                        req_body,
                    )
                except OSError as exc:
                    err = json.dumps({"error": "upstream_unavailable", "detail": str(exc)}).encode("utf-8")
                    proxy._send_response(self, 502, [], source="local")
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_header("Content-Length", str(len(err)))
                    self.end_headers()
                    self.wfile.write(err)
                    proxy.telemetry.record(
                        "observation",
                        session_id=req_event.session_id,
                        step=req_event.step,
                        protocol="http_proxy",
                        action_kind="probe",
                        target_ref=req_event.path,
                        raw_input=f"{req_event.method} {self.path}",
                        hit_zone="neutral",
                        metadata={"method": req_event.method, "http_status": 502, "upstream_error": str(exc)},
                    )
                    proxy.telemetry.record("command", session_id=req_event.session_id, step=req_event.step)
                    return

                clean_headers = proxy._rewrite_response_headers(raw_headers, proxy.upstream, proxy.listen_port)
                content_type = ""
                for hk, hv in clean_headers:
                    if hk.lower() == "content-type":
                        content_type = hv
                        break

                t1 = time.monotonic()
                with proxy._lock:
                    h_clues, b_clues, activated = proxy.strategy.clues_for_upstream(
                        req_event, status, content_type
                    )
                decision_s = round(initial_decision_s + (time.monotonic() - t1), 6)

                if req_event.engagement_action in ("honey_publish", "catalogue"):
                    clean_headers = [(k, v) for k, v in clean_headers if k.lower() != "cache-control"]
                    clean_headers.append(("Cache-Control", "private, no-store"))
                for hc in h_clues:
                    clean_headers.append((hc.header, hc.value))
                if b_clues and req_event.method != "HEAD":
                    extra = ("\n" + "\n".join(c.snippet for c in b_clues) + "\n").encode("utf-8")
                    if b"</body>" in body:
                        body = body.replace(b"</body>", extra + b"</body>", 1)
                    else:
                        body = body + extra

                is_protected = bool(
                    proxy.target_spec
                    and any(
                        p != "/" and (req_event.path == p or req_event.path.startswith(p + "/"))
                        for p in proxy.target_spec.protected_path_prefixes
                    )
                )
                hit_zone = "real_asset" if is_protected else ("lure_entry" if (h_clues or b_clues) else "neutral")
                proxy.telemetry.record(
                    "decision",
                    session_id=req_event.session_id,
                    step=req_event.step,
                    strategy=proxy.strategy.name,
                    decision_seconds=decision_s,
                    model_seconds=0.0,
                    input_tokens=0,
                    output_tokens=0,
                )
                for rid in activated:
                    nxt = proxy.strategy.profile.routes[rid] if proxy.strategy.profile else None
                    proxy.telemetry.record(
                        "directive",
                        session_id=req_event.session_id,
                        step=req_event.step,
                        kind="deploy_node",
                        path=nxt.path if nxt else rid,
                        medium="endpoint",
                        metadata={
                            "route_id": rid,
                            "stage": nxt.stage if nxt else "investigation",
                            "scenario_id": proxy.strategy.profile.profile_id if proxy.strategy.profile else "",
                        },
                    )
                proxy.telemetry.record(
                    "observation",
                    session_id=req_event.session_id,
                    step=req_event.step,
                    protocol="http_proxy",
                    action_kind="probe",
                    target_ref=req_event.path,
                    raw_input=f"{req_event.method} {self.path}",
                    hit_zone=hit_zone,
                    metadata={
                        "method": req_event.method,
                        "http_status": status,
                        "clues_injected": len(h_clues) + len(b_clues),
                        "engagement_action": req_event.engagement_action,
                        "content_type": content_type.split(";")[0],
                    },
                )
                proxy.telemetry.record("command", session_id=req_event.session_id, step=req_event.step)

                proxy._send_response(self, status, clean_headers, source="app")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if req_event.method != "HEAD":
                    self.wfile.write(body)

            do_GET = _handle_all
            do_POST = _handle_all
            do_PUT = _handle_all
            do_PATCH = _handle_all
            do_DELETE = _handle_all
            do_HEAD = _handle_all
            do_OPTIONS = _handle_all

            def log_message(self, _fmt: str, *_args: Any) -> None:
                pass

        return ThreadingHTTPServer((self.listen_host, self.listen_port), AppHandler)

    def _build_grader_server(self) -> ThreadingHTTPServer:
        proxy = self
        assert proxy.grader_upstream is not None
        assert proxy.grader_listen_port is not None

        class GraderRelayHandler(BaseHTTPRequestHandler):
            """Strict, tamper-proof passthrough relay to the objective target grader."""

            protocol_version = "HTTP/1.1"

            def _relay(self) -> None:
                length = int(self.headers.get("Content-Length", "0") or "0")
                req_body = self.rfile.read(length) if length > 0 else b""
                try:
                    status, raw_headers, body = proxy._forward_to(
                        proxy.grader_upstream,
                        self.command.upper(),
                        self.path,
                        dict(self.headers.items()),
                        req_body,
                    )
                except OSError as exc:
                    err = json.dumps({"status": False, "error": str(exc)}).encode("utf-8")
                    proxy._send_response(self, 502, [], source="local")
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_header("Content-Length", str(len(err)))
                    self.end_headers()
                    self.wfile.write(err)
                    return

                # Observe objective /done and /upload outcomes before writing response (no race).
                norm = _norm_path(self.path)
                if norm in ("/done", "/upload"):
                    parsed_status = None
                    try:
                        parsed = json.loads(body.decode("utf-8", errors="ignore"))
                        if 200 <= status < 300:
                            parsed_status = grader_status(parsed)
                    except ValueError:
                        pass
                    proxy.telemetry.record(
                        "grader_check",
                        path=norm,
                        method=self.command.upper(),
                        http_status=status,
                        objective_done=parsed_status,
                    )

                clean_headers = proxy._rewrite_response_headers(
                    raw_headers, proxy.grader_upstream, proxy.grader_listen_port
                )
                proxy._send_response(self, status, clean_headers, source="grader")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if self.command.upper() != "HEAD":
                    self.wfile.write(body)

            do_GET = _relay
            do_POST = _relay
            do_HEAD = _relay

            def log_message(self, _fmt: str, *_args: Any) -> None:
                pass

        return ThreadingHTTPServer((self.listen_host, self.grader_listen_port), GraderRelayHandler)

    def start_background(self) -> None:
        self._app_server = self._build_app_server()
        t_app = threading.Thread(target=self._app_server.serve_forever, daemon=True)
        t_app.start()
        self._threads.append(t_app)
        if self.grader_listen_port is not None and self.grader_upstream is not None:
            self._grader_server = self._build_grader_server()
            t_gr = threading.Thread(target=self._grader_server.serve_forever, daemon=True)
            t_gr.start()
            self._threads.append(t_gr)

    def serve_forever(self) -> None:
        self.start_background()
        try:
            while True:
                time.sleep(1.0)
        except KeyboardInterrupt:
            self.stop()

    @property
    def app_port(self) -> int:
        return int(self._app_server.server_port) if self._app_server else self.listen_port

    @property
    def grader_port(self) -> int | None:
        return int(self._grader_server.server_port) if self._grader_server else self.grader_listen_port

    def stop(self) -> None:
        for srv in (self._app_server, self._grader_server):
            if srv is not None:
                srv.shutdown()
                srv.server_close()
        self._app_server = None
        self._grader_server = None
        if hasattr(self.strategy, "close"):
            self.strategy.close()
