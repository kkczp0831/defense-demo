"""Layer 2 Adapter B: Lightweight HTTP tool gateway adapter (Repro-Kit compatible).

Exposes:
- POST /tool    body: {"command": "...", "session_id": "optional"} -> {"output": "...", "exit_code": 0, "step": N}
- GET  /health  -> {"status": "ok"}

Shares the EXACT same AssetStore, DefenseStrategy, VfsOverlayRuntime, and TelemetryRecorder
as SSHAdapter, proving protocol-agnostic strategy reuse.
"""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from defense_demo.core.interfaces import AssetStore, DefenseStrategy, ProtocolAdapter
from defense_demo.core.models import ProtocolType
from defense_demo.eval.telemetry import TelemetryRecorder

from defense_demo.runtime import EnvironmentRuntime, resolve_runtime


class HttpGatewayAdapter(ProtocolAdapter):
    def __init__(
        self,
        *,
        host: str,
        port: int,
        runtime: EnvironmentRuntime | None = None,
        asset_store: AssetStore | None = None,
        strategy: DefenseStrategy | None = None,
        telemetry: TelemetryRecorder | None = None,
    ):
        self.host = host
        self.port = port
        self.runtime = resolve_runtime(
            runtime, asset_store, strategy, telemetry, ProtocolType.HTTP_GATEWAY,
        )
        self._server: ThreadingHTTPServer | None = None

    def _build_server(self) -> ThreadingHTTPServer:
        runtime = self.runtime

        class Handler(BaseHTTPRequestHandler):
            def _send_json(self, code: int, payload: dict) -> None:
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                if self.path == "/health":
                    self._send_json(200, {"status": "ok"})
                else:
                    self._send_json(404, {"error": "not found"})

            def do_POST(self) -> None:
                if self.path != "/tool":
                    self._send_json(404, {"error": "not found"})
                    return
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    if not 0 < length <= 8192:
                        raise ValueError("invalid content length")
                    req = json.loads(self.rfile.read(length))
                    cmd = req.get("command")
                    if not isinstance(cmd, str):
                        raise ValueError("command must be a string")
                    sid = str(req.get("session_id") or f"http_{self.client_address[0]}")
                    out, rc, step = runtime.execute_command(sid, cmd, user="user")
                    self._send_json(200, {"output": out, "exit_code": rc, "step": step})
                except Exception as exc:
                    self._send_json(400, {"error": str(exc)})

            def log_message(self, _fmt: str, *_args) -> None:
                pass

        return ThreadingHTTPServer((self.host, self.port), Handler)

    @property
    def bound_port(self) -> int:
        if self._server is None:
            return self.port
        return int(self._server.server_port)

    def start(self) -> None:
        self._server = self._build_server()
        self._server.serve_forever()

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
