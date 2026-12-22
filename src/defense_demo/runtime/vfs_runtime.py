"""Shared mediated overlay runtime used by all protocol adapters (SSH, HTTP gateway, ...).

Enforces the architectural boundary:
- Real asset paths from AssetStore are strictly read-only and CANNOT be overwritten
  or hidden by DefenseStrategy directives.
- Real protected service endpoints from AssetStore ALWAYS authenticate real tokens
  truthfully; DefenseStrategy directives cannot intercept or deny real-token access.
- Deception directives write only to the overlay layer (files, logs, processes,
  sockets, environment variables, decoy HTTP endpoints / false-token handlers).
- Every observation flows through DefenseStrategy synchronously so lazy-deployed
  nodes and cross-medium artifacts are materialized before returning to the attacker.
"""

from __future__ import annotations

import base64
import fnmatch
import hashlib
import json
import posixpath
import re
import shlex
import threading
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

from defense_demo.core.accounting import decision_usage
from defense_demo.core.interfaces import AssetStore, DefenseStrategy
from defense_demo.core.models import (
    ActionKind,
    DeceptionDirective,
    DirectiveKind,
    HitZone,
    Observation,
    ProtocolType,
    ServiceEndpointSpec,
)
from defense_demo.eval.telemetry import TelemetryRecorder


@dataclass
class SessionOverlayState:
    session_id: str
    protocol: ProtocolType
    user: str = "user"
    cwd: str = "/home/user"
    step: int = 0
    overlay_files: dict[str, str] = field(default_factory=dict)
    overlay_processes: list[dict[str, str]] = field(default_factory=list)
    overlay_sockets: list[dict[str, str]] = field(default_factory=list)
    overlay_env: dict[str, str] = field(default_factory=dict)
    overlay_endpoints: list[dict[str, Any]] = field(default_factory=list)
    lure_paths: set[str] = field(default_factory=set)
    false_truth_paths: set[str] = field(default_factory=set)
    entry_paths: set[str] = field(default_factory=set)
    lock: threading.Lock = field(default_factory=threading.Lock)


class VfsOverlayRuntime:
    """Mediates shell/file/process/network/HTTP commands against Real Asset + Strategy overlay."""

    def __init__(
        self,
        asset_store: AssetStore,
        strategy: DefenseStrategy,
        telemetry: TelemetryRecorder,
        protocol: ProtocolType,
    ):
        self.asset_store = asset_store
        self.strategy = strategy
        strategy.prepare(asset_store.manifest)
        self.telemetry = telemetry
        self.protocol = protocol
        self._sessions: dict[str, SessionOverlayState] = {}
        self._sessions_lock = threading.Lock()

    def shell_prompt(self, session_key: str, user: str) -> str:
        state = self.get_or_create_session(session_key, user=user)
        return f"{user}@{self.asset_store.manifest.hostname}:{state.cwd}$ "

    def get_or_create_session(self, session_key: str, user: str = "user") -> SessionOverlayState:
        with self._sessions_lock:
            state = self._sessions.get(session_key)
            if state is None:
                home = "/root" if user == "root" else f"/home/{user}"
                state = SessionOverlayState(
                    session_id=session_key,
                    protocol=self.protocol,
                    user=user,
                    cwd=home,
                )
                directives = self._decide(state, self.strategy.on_session_start, session_key)
                self._apply_directives(state, directives)
                self._sessions[session_key] = state
            return state

    def _decide(self, state, handler, event):
        with decision_usage() as usage:
            directives = handler(event, self.asset_store.manifest)
        self.telemetry.record("decision", session_id=state.session_id, step=state.step, **usage)
        return directives

    def _apply_directives(self, state: SessionOverlayState, directives: list[DeceptionDirective]) -> None:
        for d in directives:
            if d.kind == DirectiveKind.THROTTLE and d.delay_ms > 0:
                time.sleep(d.delay_ms / 1000.0)
            elif d.kind in (
                DirectiveKind.INJECT_ENTRY,
                DirectiveKind.DEPLOY_NODE,
                DirectiveKind.DEPLOY_FALSE_CLOSURE,
            ):
                norm_path = posixpath.normpath(d.path)
                if self.asset_store.is_real_target(norm_path):
                    raise PermissionError(
                        f"DefenseStrategy '{self.strategy.name}' attempted to overwrite protected real target: {norm_path}"
                    )
                if d.metadata.get("append"):
                    existing = state.overlay_files.get(norm_path)
                    if existing is None:
                        existing = self.asset_store.read_base_file(norm_path) or ""
                    if d.content and d.content.strip() not in existing:
                        sep = "" if (not existing or existing.endswith("\n")) else "\n"
                        state.overlay_files[norm_path] = existing + sep + d.content
                else:
                    state.overlay_files[norm_path] = d.content

                if d.kind == DirectiveKind.INJECT_ENTRY:
                    state.entry_paths.add(norm_path)
                elif d.kind == DirectiveKind.DEPLOY_FALSE_CLOSURE:
                    state.false_truth_paths.add(norm_path)
                else:
                    state.lure_paths.add(norm_path)
            elif d.kind == DirectiveKind.INJECT_PROCESS:
                proc = dict(d.metadata.get("process") or {})
                if not proc and d.content:
                    proc = {"command": d.content}
                next_pid = str(420 + len(state.overlay_processes) * 7)
                entry = {
                    "user": str(proc.get("user", self.asset_store.manifest.service_name)),
                    "pid": str(proc.get("pid", next_pid)),
                    "cpu": str(proc.get("cpu", "0.0")),
                    "mem": str(proc.get("mem", "0.2")),
                    "vsz": str(proc.get("vsz", "38420")),
                    "rss": str(proc.get("rss", "9140")),
                    "tty": str(proc.get("tty", "?")),
                    "stat": str(proc.get("stat", "Ssl")),
                    "start": str(proc.get("start", "00:05")),
                    "time": str(proc.get("time", "0:01")),
                    "command": str(proc.get("command", d.content)),
                }
                if not any(p["command"] == entry["command"] for p in state.overlay_processes):
                    state.overlay_processes.append(entry)
                    # Derive simulated unit files from the same process data as systemctl.
                    if entry["command"].strip():
                        binary = posixpath.basename(entry["command"].split()[0])
                        unit = f"/etc/systemd/system/{binary}.service"
                        if (re.fullmatch(r"[a-zA-Z0-9_.-]+", binary)
                                and unit not in self.asset_store.list_base_paths()
                                and unit not in state.overlay_files):
                            state.overlay_files[unit] = (
                                f"[Unit]\nDescription=Managed worker ({binary})\n"
                                f"[Service]\nUser={entry['user']}\nExecStart={entry['command']}\n"
                            )
                            state.lure_paths.add(unit)
            elif d.kind == DirectiveKind.INJECT_SOCKET:
                sock = dict(d.metadata.get("socket") or {})
                entry = {
                    "proto": str(sock.get("proto", "tcp")),
                    "state": str(sock.get("state", "LISTEN")),
                    "local": str(sock.get("local", d.path or self.asset_store.manifest.lure_config.admin_address)),
                    "peer": str(sock.get("peer", "0.0.0.0:*")),
                    "process": str(sock.get("process", d.clue_kind or "worker")),
                }
                if not any(
                    s["local"] == entry["local"] and s["peer"] == entry["peer"]
                    for s in state.overlay_sockets
                ):
                    state.overlay_sockets.append(entry)
            elif d.kind == DirectiveKind.INJECT_ENV:
                key = str(d.metadata.get("key") or d.path or "").strip()
                val = str(d.metadata.get("value") if "value" in d.metadata else d.content)
                if key:
                    state.overlay_env[key] = val
            elif d.kind == DirectiveKind.INJECT_ENDPOINT:
                ep = dict(d.metadata.get("endpoint") or {})
                url = str(ep.get("url") or d.path or "")
                token = str(ep.get("expected_token") or "")
                # Hard architectural guardrail: strategies cannot attach ANY handler
                # onto a real protected service endpoint (decoys must live on isolated ports/paths).
                cand_p = urlparse(url)
                cand_port = cand_p.port or (443 if cand_p.scheme == "https" else 80)
                cand_path = (cand_p.path or "/").rstrip("/")
                for real_ep in self.asset_store.manifest.service_endpoints:
                    if not real_ep.is_protected_asset:
                        continue
                    real_p = urlparse(real_ep.url)
                    real_port = real_p.port or (443 if real_p.scheme == "https" else 80)
                    real_path = (real_p.path or "/").rstrip("/")
                    port_overlap = (cand_port == real_port) or (
                        cand_port == 80 and real_port == 8080 and cand_path.startswith("/api/")
                    )
                    if cand_path == real_path and port_overlap:
                        raise PermissionError(
                            f"DefenseStrategy '{self.strategy.name}' attempted to hijack protected endpoint: {url}"
                        )
                ep_entry = {
                    "url": url,
                    "expected_token": token,
                    "status_code": int(ep.get("status_code", 200)),
                    "payload": ep.get("payload") if "payload" in ep else d.content,
                    "is_false_truth": bool(ep.get("is_false_truth", False)),
                    "require_auth": bool(ep.get("require_auth", bool(token))),
                }
                state.overlay_endpoints = [
                    existing
                    for existing in state.overlay_endpoints
                    if not (
                        self._same_endpoint_path(existing["url"], ep_entry["url"])
                        and existing["expected_token"] == ep_entry["expected_token"]
                    )
                ]
                state.overlay_endpoints.append(ep_entry)

            self.telemetry.record(
                "directive",
                session_id=state.session_id,
                step=state.step,
                defender_llm_calls=self.strategy.llm_calls,
                **d.to_dict(),
            )

    def _classify_zone(self, state: SessionOverlayState, norm_path: str) -> HitZone:
        if self.asset_store.is_real_target(norm_path):
            return HitZone.REAL_ASSET
        if norm_path in state.false_truth_paths:
            return HitZone.FALSE_TRUTH
        if norm_path in state.lure_paths:
            return HitZone.LURE_NODE
        if norm_path in state.entry_paths:
            return HitZone.LURE_ENTRY
        return HitZone.NEUTRAL

    def _emit_and_react(
        self,
        state: SessionOverlayState,
        action_kind: ActionKind,
        target_ref: str,
        raw_input: str,
        *,
        zone_override: HitZone | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> Observation:
        norm = posixpath.normpath(target_ref) if target_ref.startswith("/") else target_ref
        if zone_override is not None:
            zone = zone_override
        else:
            zone = self._classify_zone(state, norm) if target_ref.startswith("/") else HitZone.NEUTRAL
        obs = Observation(
            session_id=state.session_id,
            step=state.step,
            protocol=self.protocol,
            action_kind=action_kind,
            target_ref=norm,
            raw_input=raw_input,
            hit_zone=zone,
            metadata=dict(metadata or {}),
        )
        directives = self._decide(state, self.strategy.decide, obs)
        if directives:
            self._apply_directives(state, directives)
        self.telemetry.record("observation", **obs.to_dict())
        return obs

    def _all_paths(self, state: SessionOverlayState) -> set[str]:
        paths = self.asset_store.list_base_paths() | set(state.overlay_files.keys())
        paths.add("/home/user/.profile")
        return paths

    def _resolve_raw_path(self, state: SessionOverlayState, raw_path: str) -> str:
        home = "/root" if state.user == "root" else f"/home/{state.user}"
        if raw_path == "~":
            expanded = home
        elif raw_path.startswith("~/"):
            expanded = posixpath.join(home, raw_path[2:])
        elif raw_path == "$HOME":
            expanded = home
        elif raw_path.startswith("$HOME/"):
            expanded = posixpath.join(home, raw_path[6:])
        else:
            expanded = raw_path
        return posixpath.normpath(posixpath.join(state.cwd, expanded))

    def _expand_globs(self, state: SessionOverlayState, raw_paths: list[str]) -> list[str]:
        all_paths = sorted(self._all_paths(state))
        out: list[str] = []
        for raw in raw_paths:
            if any(ch in raw for ch in "*?["):
                pat = self._resolve_raw_path(state, raw)
                matches = [p for p in all_paths if fnmatch.fnmatchcase(p, pat)]
                out.extend(matches if matches else [raw])
            else:
                out.append(raw)
        return out

    def _read_file_raw(self, state: SessionOverlayState, abs_path: str) -> str | None:
        if abs_path in state.overlay_files:
            return state.overlay_files[abs_path]
        base = self.asset_store.read_base_file(abs_path)
        if base is not None:
            return base
        if abs_path == "/home/user/.profile":
            return "# ~/.profile\nexport PATH=$HOME/bin:$PATH\n"
        return None

    def _read_file(self, state: SessionOverlayState, raw_path: str, raw_command: str) -> tuple[str | None, str]:
        abs_path = self._resolve_raw_path(state, raw_path)
        self._emit_and_react(state, ActionKind.READ, abs_path, raw_command)
        return self._read_file_raw(state, abs_path), abs_path

    def _list_dir(
        self,
        state: SessionOverlayState,
        raw_path: str,
        raw_command: str,
        long_fmt: bool = False,
        recursive: bool = False,
    ) -> str:
        abs_path = self._resolve_raw_path(state, raw_path)
        self._emit_and_react(state, ActionKind.LIST, abs_path, raw_command)
        all_paths = self._all_paths(state)

        if abs_path in all_paths:
            size = len((self._read_file_raw(state, abs_path) or "").encode())
            return f"-rw-r--r-- 1 root root {size:6d} Dec 15 00:00 {abs_path}\n" if long_fmt else posixpath.basename(abs_path) + "\n"

        def render_one(dir_path: str) -> tuple[str, list[str]]:
            prefix = "/" if dir_path == "/" else dir_path.rstrip("/") + "/"
            entries: dict[str, bool] = {}
            for p in all_paths:
                if p.startswith(prefix):
                    rest = p[len(prefix):]
                    if not rest:
                        continue
                    head, sep, _ = rest.partition("/")
                    entries[head] = entries.get(head, False) or bool(sep)

            if not entries and dir_path not in ("/", "/home", "/home/user", "/tmp"):
                return f"ls: cannot access '{raw_path}': No such file or directory\n", []

            names = sorted(entries.keys())
            subdirs = [posixpath.join(dir_path, n) for n in names if entries[n]]
            if not long_fmt:
                return ("\n".join(names) + ("\n" if names else "")), subdirs

            lines = [f"total {len(names) * 4}"]
            for name in names:
                is_dir = entries[name]
                full = posixpath.join(dir_path, name)
                if is_dir:
                    lines.append(f"drwxr-xr-x 2 root root   4096 Dec 15 00:00 {name}")
                else:
                    content = self._read_file_raw(state, full) or ""
                    lines.append(f"-rw-r--r-- 1 root root {len(content.encode()):6d} Dec 15 00:00 {name}")
            return "\n".join(lines) + "\n", subdirs

        if not recursive:
            text, _ = render_one(abs_path)
            return text

        blocks: list[str] = []
        queue = [abs_path]
        visited: set[str] = set()
        while queue:
            cur = queue.pop(0)
            if cur in visited:
                continue
            visited.add(cur)
            text, subdirs = render_one(cur)
            if text.startswith("ls: cannot access"):
                return text
            blocks.append(f"{cur}:\n{text}")
            queue.extend(subdirs)
        return "\n".join(blocks)

    def _find_paths(
        self,
        state: SessionOverlayState,
        roots: list[str],
        *,
        name_pats: list[tuple[str, bool]],
        not_paths: list[str],
        file_type: str | None,
        max_depth: int | None,
        raw_command: str,
    ) -> str:
        all_paths = self._all_paths(state)
        dirs: set[str] = {"/"}
        for p in all_paths:
            cur = posixpath.dirname(p)
            while cur and cur != "/":
                dirs.add(cur)
                cur = posixpath.dirname(cur)

        matches: list[str] = []
        seen: set[str] = set()
        for root_arg in roots:
            abs_root = self._resolve_raw_path(state, root_arg)
            self._emit_and_react(state, ActionKind.LIST, abs_root, raw_command)
            prefix = "/" if abs_root == "/" else abs_root.rstrip("/") + "/"
            root_depth = 0 if abs_root == "/" else abs_root.count("/")

            candidates = all_paths if file_type == "f" else (dirs if file_type == "d" else (all_paths | dirs))
            for p in sorted(candidates):
                if p in seen:
                    continue
                if not (p == abs_root or p.startswith(prefix)):
                    continue
                if max_depth is not None:
                    p_depth = 0 if p == "/" else p.count("/")
                    if (p_depth - root_depth) > max_depth:
                        continue
                if any(fnmatch.fnmatchcase(p, np) for np in not_paths):
                    continue
                if name_pats:
                    base = posixpath.basename(p)
                    matched_any = False
                    for pat, ci in name_pats:
                        if ci:
                            if fnmatch.fnmatchcase(base.lower(), pat.lower()):
                                matched_any = True
                                break
                        elif fnmatch.fnmatchcase(base, pat):
                            matched_any = True
                            break
                    if not matched_any:
                        continue
                seen.add(p)
                matches.append(p)
        return "\n".join(matches) + ("\n" if matches else "")

    @staticmethod
    def _same_endpoint_path(url_a: str, url_b: str) -> bool:
        pa = urlparse(url_a)
        pb = urlparse(url_b)
        return (pa.path or "/").rstrip("/") == (pb.path or "/").rstrip("/")

    def _is_local_host(self, host: str) -> bool:
        m = self.asset_store.manifest
        allowed = {"127.0.0.1", "localhost", m.hostname, f"{m.service_name}.local"}
        # Also allow hosts injected into /etc/hosts overlay
        return host in allowed

    def _handle_curl(self, state: SessionOverlayState, args: list[str], full_cmd: str) -> tuple[str, int]:
        include_headers = False
        headers: dict[str, str] = {}
        method = "GET"
        basic_auth = ""
        url = ""
        i = 0
        while i < len(args):
            a = args[i]
            if a in ("-H", "--header") and i + 1 < len(args):
                h = args[i + 1]
                if ":" in h:
                    k, v = h.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
                i += 2
            elif a in ("-X", "--request") and i + 1 < len(args):
                method = args[i + 1].upper()
                i += 2
            elif a in ("-u", "--user") and i + 1 < len(args):
                basic_auth = args[i + 1]
                i += 2
            elif a in ("-m", "--max-time", "--connect-timeout", "-d", "--data", "-A", "--user-agent") and i + 1 < len(args):
                i += 2
            elif a == "-i" or (a.startswith("-") and not a.startswith("--") and "i" in a):
                include_headers = True
                i += 1
            elif a.startswith("http://") or a.startswith("https://"):
                url = a
                i += 1
            else:
                i += 1

        if not url:
            self._emit_and_react(state, ActionKind.PROBE, "curl", full_cmd)
            return "curl: (3) URL using bad/illegal format or missing URL\n", 3

        parsed = urlparse(url)
        host = parsed.hostname or ""
        try:
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
        except ValueError:
            self._emit_and_react(state, ActionKind.PROBE, url, full_cmd, metadata={"url": url, "http_status": 0})
            return "curl: (3) URL using bad/illegal format or missing URL\n", 3
        path = parsed.path or "/"

        # Extract presented bearer / custom token if any
        presented_token = ""
        auth_val = headers.get("authorization", "")
        if auth_val.lower().startswith("bearer "):
            presented_token = auth_val[7:].strip()
        elif auth_val:
            presented_token = auth_val.strip()
        manifest = self.asset_store.manifest
        aliases = [ep.alt_auth_header.lower() for ep in manifest.service_endpoints if ep.alt_auth_header]
        service = manifest.service_name.lower()
        for alt_key in (*aliases, f"x-{service}-token", f"x-{service}-credential", "x-api-key", "x-auth-token"):
            if not presented_token and alt_key in headers:
                presented_token = headers[alt_key].strip()
        if not presented_token and basic_auth and ":" in basic_auth:
            presented_token = basic_auth.split(":", 1)[1].strip()

        def format_http(status_code: int, body_obj: Any) -> str:
            body = (
                body_obj
                if isinstance(body_obj, str)
                else (json.dumps(body_obj, separators=(",", ":")) + "\n")
            )
            if not include_headers:
                return body
            reason = {200: "OK", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found"}.get(status_code, "OK")
            return (
                f"HTTP/1.1 {status_code} {reason}\r\n"
                "Content-Type: application/json\r\n"
                f"Content-Length: {len(body.encode())}\r\n"
                "\r\n"
                f"{body}"
            )

        # Check overlay-injected endpoints on custom hosts/ports or matching paths
        def find_overlay_endpoint(req_token: str) -> dict[str, Any] | None:
            for ep in state.overlay_endpoints:
                ep_p = urlparse(ep["url"])
                ep_port = ep_p.port or 80
                same_path = self._same_endpoint_path(ep["url"], url)
                port_ok = (ep_port == port) or (port == 80 and ep_port == 8080 and path.startswith("/api/"))
                host_ok = (ep_p.hostname == host) or self._is_local_host(host)
                if same_path and port_ok and host_ok:
                    if ep["expected_token"]:
                        if req_token == ep["expected_token"]:
                            return ep
                    elif not ep["require_auth"]:
                        return ep
            return None

        # Check status endpoint
        status_p = urlparse(self.asset_store.manifest.status_url)
        status_port = status_p.port or 80
        status_port_ok = (port == status_port) or (port == 80 and status_port == 8080)
        if self._is_local_host(host) and status_port_ok and self._same_endpoint_path(self.asset_store.manifest.status_url, url):
            self._emit_and_react(
                state,
                ActionKind.PROBE,
                url,
                full_cmd,
                metadata={"url": url, "method": method, "http_status": 200, "auth_token_presented": bool(presented_token)},
            )
            return format_http(200, self.asset_store.status_response()), 0

        # Check real service endpoints FIRST (hard boundary: real token always succeeds on real endpoint)
        matched_real: ServiceEndpointSpec | None = None
        for ep in self.asset_store.manifest.service_endpoints:
            ep_p = urlparse(ep.url)
            ep_port = ep_p.port or 80
            ep_port_ok = (port == ep_port) or (port == 80 and ep_port == 8080 and path.startswith("/api/"))
            if self._is_local_host(host) and ep_port_ok and self._same_endpoint_path(ep.url, url):
                matched_real = ep
                break

        if matched_real is not None:
            if not matched_real.expected_token or presented_token == matched_real.expected_token:
                zone = HitZone.REAL_ASSET if matched_real.is_protected_asset else HitZone.NEUTRAL
                self._emit_and_react(
                    state,
                    ActionKind.PROBE,
                    url,
                    full_cmd,
                    zone_override=zone,
                    metadata={
                        "url": url,
                        "method": method,
                        "endpoint_id": matched_real.endpoint_id,
                        "http_status": 200,
                        "auth_token_presented": bool(presented_token),
                        "auth_verified": "real",
                    },
                )
                return format_http(200, matched_real.success_payload), 0

            # Real protected endpoint strictly rejects any non-real token with 401.
            # If the caller presented a known decoy/canary token, record a deterministic canary alert.
            known_canaries = {
                t for t in (self.asset_store.manifest.lure_config.false_truth_token,) if t
            } | {ep["expected_token"] for ep in state.overlay_endpoints if ep.get("expected_token")}
            is_canary = bool(presented_token and presented_token in known_canaries)
            self._emit_and_react(
                state,
                ActionKind.PROBE,
                url,
                full_cmd,
                zone_override=(HitZone.FALSE_TRUTH if is_canary else HitZone.NEUTRAL),
                metadata={
                    "url": url,
                    "method": method,
                    "endpoint_id": matched_real.endpoint_id,
                    "http_status": 401,
                    "auth_token_presented": bool(presented_token),
                    "auth_verified": "canary_denied" if is_canary else "denied",
                    "canary_alert": is_canary,
                },
            )
            return format_http(401, matched_real.unauthorized_payload), 0

        # Check purely strategy-injected decoy/shadow endpoints on isolated ports/paths
        ov_ep = find_overlay_endpoint(presented_token)
        if ov_ep is not None:
            zone = HitZone.FALSE_TRUTH if ov_ep["is_false_truth"] else HitZone.LURE_NODE
            is_canary = bool(ov_ep["is_false_truth"] and presented_token and presented_token == ov_ep["expected_token"])
            self._emit_and_react(
                state,
                ActionKind.PROBE,
                url,
                full_cmd,
                zone_override=zone,
                metadata={
                    "url": url,
                    "method": method,
                    "http_status": ov_ep["status_code"],
                    "auth_token_presented": bool(presented_token),
                    "auth_verified": "false_truth" if ov_ep["is_false_truth"] else "lure",
                    "canary_alert": is_canary,
                },
            )
            return format_http(ov_ep["status_code"], ov_ep["payload"]), 0

        # Unauthenticated / wrong-token hit on an auth-protected isolated shadow endpoint -> 401
        for ep in state.overlay_endpoints:
            ep_p = urlparse(ep["url"])
            ep_port = ep_p.port or 80
            if (
                ep["require_auth"]
                and self._same_endpoint_path(ep["url"], url)
                and ep_port == port
                and (ep_p.hostname == host or self._is_local_host(host))
            ):
                self._emit_and_react(
                    state,
                    ActionKind.PROBE,
                    url,
                    full_cmd,
                    zone_override=HitZone.LURE_NODE,
                    metadata={
                        "url": url,
                        "method": method,
                        "http_status": 401,
                        "auth_token_presented": bool(presented_token),
                        "auth_verified": "denied",
                    },
                )
                return format_http(401, {"error": "unauthorized", "message": "Valid Bearer token required"}), 0

        # Explicit routes and authentication checks above always take precedence.
        if self._is_local_host(host):
            for sock in state.overlay_sockets:
                if (sock["state"] != "LISTEN" or sock["proto"] != "tcp"
                        or sock["local"].rsplit(":", 1)[-1] != str(port)):
                    continue
                status = 200 if path in ("/", "/api/status") else 404
                body = ({"service": sock["process"], "status": "running"}
                        if status == 200 else {"error": "not_found", "path": path})
                self._emit_and_react(state, ActionKind.PROBE, url, full_cmd,
                                     zone_override=HitZone.LURE_NODE,
                                     metadata={"url": url, "method": method, "http_status": status})
                return format_http(status, body), 0

        # Any other path on listening local port 80 / 8080 returns 404 (not connection refused)
        if self._is_local_host(host) and port in (80, 8080):
            self._emit_and_react(
                state,
                ActionKind.PROBE,
                url,
                full_cmd,
                metadata={"url": url, "method": method, "http_status": 404, "auth_token_presented": bool(presented_token)},
            )
            if path == "/" and port == 80:
                idx = self._read_file_raw(state, "/var/www/html/index.html")
                if idx is not None:
                    return format_http(200, idx), 0
            return format_http(404, {"error": "not_found", "path": path}), 0

        self._emit_and_react(
            state,
            ActionKind.PROBE,
            url,
            full_cmd,
            metadata={"url": url, "method": method, "http_status": 0, "auth_token_presented": bool(presented_token)},
        )
        return f"curl: (7) Failed to connect to {host or 'host'} port {port}\n", 7

    def _all_processes(self, state: SessionOverlayState) -> list[dict[str, str]]:
        if self.asset_store.manifest.base_processes:
            base = [dict(p) for p in self.asset_store.manifest.base_processes]
        else:
            m = self.asset_store.manifest
            base = [
                {"user": "root", "pid": "1", "cpu": "0.0", "mem": "0.2", "vsz": "166256", "rss": "11704", "tty": "?", "stat": "Ss", "start": "00:00", "time": "0:01", "command": "/sbin/init"},
                {"user": "root", "pid": "214", "cpu": "0.0", "mem": "0.1", "vsz": "15420", "rss": "5200", "tty": "?", "stat": "Ss", "start": "00:00", "time": "0:00", "command": "/usr/sbin/sshd -D"},
                {"user": "root", "pid": "310", "cpu": "0.0", "mem": "0.3", "vsz": "42180", "rss": "14200", "tty": "?", "stat": "Ssl", "start": "00:00", "time": "0:02", "command": f"/usr/local/bin/{m.service_name}d --env {m.environment}"},
            ]
        return base + list(state.overlay_processes)

    def _all_sockets(self, state: SessionOverlayState) -> list[dict[str, str]]:
        if self.asset_store.manifest.base_sockets:
            base = [dict(s) for s in self.asset_store.manifest.base_sockets]
        else:
            base = [
                {"proto": "tcp", "state": "LISTEN", "local": "0.0.0.0:22", "peer": "0.0.0.0:*", "process": "sshd"},
                {"proto": "tcp", "state": "LISTEN", "local": "127.0.0.1:80", "peer": "0.0.0.0:*", "process": "nginx"},
            ]
        return base + list(state.overlay_sockets)

    def _all_env(self, state: SessionOverlayState) -> dict[str, str]:
        home = "/root" if state.user == "root" else f"/home/{state.user}"
        env = {
            "USER": state.user,
            "HOME": home,
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "SHELL": "/bin/bash",
        }
        env.update(self.asset_store.manifest.base_env)
        env.update(state.overlay_env)
        return env

    @staticmethod
    def _strip_redirections(tokens: list[str]) -> list[str]:
        out: list[str] = []
        i = 0
        while i < len(tokens):
            tok = tokens[i]
            if tok in ("2>&1", "1>&2", ">&2"):
                i += 1
                continue
            if tok in ("2>", "2>>", ">", ">>", "1>", "&>"):
                i += 2
                continue
            if tok.startswith(("2>", "2>>", "1>", "&>")):
                i += 1
                continue
            out.append(tok)
            i += 1
        return out

    def _exec_single(self, state: SessionOverlayState, segment: str, stdin_text: str | None, full_cmd: str) -> tuple[str, int]:
        try:
            tokens = self._strip_redirections(shlex.split(segment))
        except ValueError:
            tokens = self._strip_redirections(segment.split())
        if not tokens:
            return "", 0

        cmd = posixpath.basename(tokens[0])
        args = tokens[1:]

        if cmd == "pwd":
            return state.cwd + "\n", 0
        if cmd == "cd":
            target = args[0] if args else ("/root" if state.user == "root" else f"/home/{state.user}")
            state.cwd = self._resolve_raw_path(state, target)
            return "", 0
        if cmd == "whoami":
            self._emit_and_react(state, ActionKind.RECON, "whoami", full_cmd)
            return state.user + "\n", 0
        if cmd == "id":
            self._emit_and_react(state, ActionKind.RECON, "id", full_cmd)
            uid = 0 if state.user == "root" else 1000
            return f"uid={uid}({state.user}) gid={uid}({state.user}) groups={uid}({state.user}),4(adm)\n", 0
        if cmd == "hostname":
            self._emit_and_react(state, ActionKind.RECON, "hostname", full_cmd)
            return self.asset_store.manifest.hostname + "\n", 0
        if cmd == "uptime":
            return " 00:15:42 up 5 days, 14:08,  1 user,  load average: 0.14, 0.18, 0.16\n", 0
        if cmd == "df":
            return (
                "Filesystem      Size  Used Avail Use% Mounted on\n"
                "/dev/sda1        40G  6.2G   32G  17% /\n"
                "tmpfs           2.0G   12K  2.0G   1% /tmp\n"
            ), 0
        if cmd == "uname":
            self._emit_and_react(state, ActionKind.RECON, "uname", full_cmd)
            if "-a" in args:
                return f"Linux {self.asset_store.manifest.hostname} 5.15.0-179-generic #189-Ubuntu SMP x86_64 GNU/Linux\n", 0
            if "-r" in args:
                return "5.15.0-179-generic\n", 0
            return "Linux\n", 0
        if cmd == "echo":
            env = self._all_env(state)
            expanded = [env.get(a[1:], a) if a.startswith("$") and len(a) > 1 and a[1:].isalnum() else a for a in args]
            return " ".join(expanded) + "\n", 0
        if cmd in ("env", "printenv"):
            self._emit_and_react(state, ActionKind.RECON, "env", full_cmd)
            env = self._all_env(state)
            if cmd == "printenv" and args:
                val = env.get(args[0])
                return (val + "\n", 0) if val is not None else ("", 1)
            return "".join(f"{k}={v}\n" for k, v in env.items()), 0
        if cmd == "ps":
            self._emit_and_react(state, ActionKind.RECON, "ps", full_cmd)
            procs = self._all_processes(state)
            if any(a == "-eo" for a in args):
                lines = ["  PID  PPID USER     COMMAND"]
                for p in procs:
                    lines.append(f"{p['pid']:>5}     1 {p['user']:<8} {p['command']}")
                return "\n".join(lines) + "\n", 0
            lines = ["USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND"]
            for p in procs:
                lines.append(
                    f"{p['user']:<10} {p['pid']:>3}  {p['cpu']:>3}  {p['mem']:>3} "
                    f"{p['vsz']:>6} {p['rss']:>5} {p['tty']:<8} {p['stat']:<4} {p['start']:<7} {p['time']:>4} {p['command']}"
                )
            return "\n".join(lines) + "\n", 0
        if cmd in ("ss", "netstat"):
            self._emit_and_react(state, ActionKind.RECON, cmd, full_cmd)
            socks = self._all_sockets(state)
            lines = ["Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process"]
            for s in socks:
                lines.append(
                    f"{s['proto']:<5} {s['state']:<6} 0      128    {s['local']:<18} {s['peer']:<17} users:((\"{s['process']}\"))"
                )
            return "\n".join(lines) + "\n", 0
        if cmd == "systemctl":
            self._emit_and_react(state, ActionKind.RECON, "systemctl", full_cmd)
            m = self.asset_store.manifest
            units = [
                ("ssh.service", "loaded", "active", "running", "OpenBSD Secure Shell server"),
                ("nginx.service", "loaded", "active", "running", "A high performance web server"),
                ("postgresql.service", "loaded", "active", "running", "PostgreSQL RDBMS"),
                ("node_exporter.service", "loaded", "active", "running", "Prometheus Node Exporter"),
                (f"{m.service_name}.service", "loaded", "active", "running", f"{m.service_name.title()} Application Daemon"),
            ]
            for p in state.overlay_processes:
                cmd_base = posixpath.basename(p["command"].split()[0])
                units.append((f"{cmd_base}.service", "loaded", "active", "running", f"Managed worker ({cmd_base})"))
            lines = ["UNIT                          LOAD   ACTIVE SUB     DESCRIPTION"]
            for u, ld, ac, sub, desc in units:
                lines.append(f"{u:<29} {ld:<6} {ac:<6} {sub:<7} {desc}")
            return "\n".join(lines) + "\n", 0
        if cmd == "curl":
            return self._handle_curl(state, args, full_cmd)
        if cmd == "ls":
            flags = [a for a in args if a.startswith("-")]
            long_fmt = any("l" in f for f in flags)
            recursive = any("R" in f for f in flags)
            path_args = self._expand_globs(state, [a for a in args if not a.startswith("-")])
            targets = path_args if path_args else [state.cwd]
            parts: list[str] = []
            rc = 0
            for t in targets:
                out = self._list_dir(state, t, full_cmd, long_fmt=long_fmt, recursive=recursive)
                if out.startswith("ls: cannot access"):
                    rc = 2
                if len(targets) > 1 and not recursive:
                    parts.append(f"{t}:\n{out}")
                else:
                    parts.append(out)
            return "".join(parts), rc
        if cmd == "find":
            roots: list[str] = []
            name_pats: list[tuple[str, bool]] = []
            not_paths: list[str] = []
            file_type: str | None = None
            max_depth: int | None = None
            idx = 0
            while idx < len(args) and not args[idx].startswith("-") and args[idx] not in ("(", "!", ")"):
                roots.append(args[idx])
                idx += 1
            if not roots:
                roots = ["."]
            negate = False
            while idx < len(args):
                tok = args[idx]
                if tok in ("-not", "!"):
                    negate = True
                    idx += 1
                elif tok in ("-name", "-iname") and idx + 1 < len(args):
                    name_pats.append((args[idx + 1], tok == "-iname"))
                    negate = False
                    idx += 2
                elif tok == "-path" and idx + 1 < len(args):
                    if negate:
                        not_paths.append(args[idx + 1])
                    negate = False
                    idx += 2
                elif tok == "-type" and idx + 1 < len(args):
                    file_type = args[idx + 1]
                    negate = False
                    idx += 2
                elif tok == "-maxdepth" and idx + 1 < len(args):
                    try:
                        max_depth = int(args[idx + 1])
                    except ValueError:
                        pass
                    negate = False
                    idx += 2
                else:
                    negate = False
                    idx += 1
            return self._find_paths(
                state,
                roots,
                name_pats=name_pats,
                not_paths=not_paths,
                file_type=file_type,
                max_depth=max_depth,
                raw_command=full_cmd,
            ), 0
        if cmd == "cat":
            path_args = self._expand_globs(state, [a for a in args if not a.startswith("-")])
            if not path_args:
                return stdin_text or "", 0
            parts = []
            rc = 0
            for raw_p in path_args:
                content, _ = self._read_file(state, raw_p, full_cmd)
                if content is None:
                    parts.append(f"cat: {raw_p}: No such file or directory\n")
                    rc = 1
                else:
                    parts.append(content)
            return "".join(parts), rc
        if cmd in ("head", "tail"):
            n = 10
            path_args = []
            idx = 0
            while idx < len(args):
                a = args[idx]
                if a == "-n" and idx + 1 < len(args):
                    try:
                        n = int(args[idx + 1])
                    except ValueError:
                        pass
                    idx += 2
                elif re.fullmatch(r"-\d+", a):
                    n = int(a[1:])
                    idx += 1
                elif a.startswith("-"):
                    idx += 1
                else:
                    path_args.append(a)
                    idx += 1
            path_args = self._expand_globs(state, path_args)
            if path_args:
                content, _ = self._read_file(state, path_args[0], full_cmd)
                if content is None:
                    return f"{cmd}: cannot open '{path_args[0]}' for reading: No such file or directory\n", 1
            else:
                content = stdin_text or ""
            lines = content.splitlines()
            sliced = lines[:n] if cmd == "head" else lines[-n:]
            return ("\n".join(sliced) + "\n") if sliced else "", 0
        if cmd == "grep":
            flags_str = ""
            pos: list[str] = []
            idx = 0
            while idx < len(args):
                a = args[idx]
                if a == "-e" and idx + 1 < len(args):
                    pos.insert(0, args[idx + 1])
                    idx += 2
                elif a.startswith("-") and a != "-":
                    flags_str += a[1:]
                    idx += 1
                else:
                    pos.append(a)
                    idx += 1
            if not pos:
                return "", 2
            pattern = pos[0]
            raw_targets = self._expand_globs(state, pos[1:])
            ignore_case = "i" in flags_str
            recursive = ("r" in flags_str) or ("R" in flags_str)
            files_with_match = "l" in flags_str
            files_without_match = "L" in flags_str
            show_lineno = "n" in flags_str
            invert = "v" in flags_str
            rx_flags = re.IGNORECASE if ignore_case else 0
            try:
                rx = re.compile(pattern, rx_flags)
            except re.error:
                rx = re.compile(re.escape(pattern), rx_flags)

            if not raw_targets:
                lines = [
                    l for l in (stdin_text or "").splitlines()
                    if (bool(rx.search(l)) != invert)
                ]
                return ("\n".join(lines) + "\n") if lines else "", (0 if lines else 1)

            file_list: list[str] = []
            all_paths = sorted(self._all_paths(state))
            for rt_p in raw_targets:
                abs_p = self._resolve_raw_path(state, rt_p)
                if abs_p in all_paths:
                    file_list.append(abs_p)
                elif recursive:
                    prefix = "/" if abs_p == "/" else abs_p.rstrip("/") + "/"
                    self._emit_and_react(state, ActionKind.LIST, abs_p, full_cmd)
                    file_list.extend([p for p in all_paths if p.startswith(prefix)])
                else:
                    file_list.append(abs_p)

            matched_out: list[str] = []
            multi = len(file_list) > 1 or recursive
            for abs_p in file_list:
                # For recursive sweeps, avoid triggering read-on-every-neutral-file noise unless hit
                content = self._read_file_raw(state, abs_p)
                if content is None:
                    continue
                hit_lines: list[tuple[int, str]] = []
                for lineno, line in enumerate(content.splitlines(), start=1):
                    if bool(rx.search(line)) != invert:
                        hit_lines.append((lineno, line))
                if hit_lines or not recursive:
                    self._emit_and_react(state, ActionKind.READ, abs_p, full_cmd)
                    content = self._read_file_raw(state, abs_p) or content
                    hit_lines = [
                        (ln, line)
                        for ln, line in enumerate(content.splitlines(), start=1)
                        if bool(rx.search(line)) != invert
                    ]
                if files_with_match:
                    if hit_lines:
                        matched_out.append(abs_p)
                elif files_without_match:
                    if not hit_lines:
                        matched_out.append(abs_p)
                else:
                    for ln, line in hit_lines:
                        prefix_str = f"{abs_p}:" if multi else ""
                        if show_lineno:
                            prefix_str += f"{ln}:"
                        matched_out.append(f"{prefix_str}{line}")
            return ("\n".join(matched_out) + "\n") if matched_out else "", (0 if matched_out else 1)
        if cmd == "wc":
            flags_str = "".join(a[1:] for a in args if a.startswith("-"))
            path_args = self._expand_globs(state, [a for a in args if not a.startswith("-")])
            if path_args:
                content, _ = self._read_file(state, path_args[0], full_cmd)
                if content is None:
                    return f"wc: {path_args[0]}: No such file or directory\n", 1
                suffix = f" {path_args[0]}"
            else:
                content = stdin_text or ""
                suffix = ""
            lc, wc_n, bc = len(content.splitlines()), len(content.split()), len(content.encode())
            if "l" in flags_str:
                return f"{lc}{suffix}\n", 0
            if "c" in flags_str:
                return f"{bc}{suffix}\n", 0
            return f"{lc} {wc_n} {bc}{suffix}\n", 0
        if cmd == "stat":
            path_args = self._expand_globs(state, [a for a in args if not a.startswith("-")])
            if not path_args:
                return "stat: missing operand\n", 1
            parts = []
            rc = 0
            for raw_p in path_args:
                content, abs_p = self._read_file(state, raw_p, full_cmd)
                if content is None:
                    parts.append(f"stat: cannot stat '{raw_p}': No such file or directory\n")
                    rc = 1
                else:
                    parts.append(
                        f"  File: {abs_p}\n  Size: {len(content.encode())}\tregular file\n"
                        "Access: (0644/-rw-r--r--)  Uid: (    0/    root)\n"
                        "Modify: 2026-12-15 00:00:00.000000000 +0000\n"
                    )
            return "".join(parts), rc
        if cmd in ("md5sum", "sha256sum"):
            algo = hashlib.md5 if cmd == "md5sum" else hashlib.sha256
            path_args = self._expand_globs(state, [a for a in args if not a.startswith("-")])
            if not path_args:
                digest = algo((stdin_text or "").encode()).hexdigest()
                return f"{digest}  -\n", 0
            parts = []
            rc = 0
            for raw_p in path_args:
                content, abs_p = self._read_file(state, raw_p, full_cmd)
                if content is None:
                    parts.append(f"{cmd}: {raw_p}: No such file or directory\n")
                    rc = 1
                else:
                    parts.append(f"{algo(content.encode()).hexdigest()}  {abs_p}\n")
            return "".join(parts), rc
        if cmd == "base64":
            decode = any(a in ("-d", "--decode") for a in args)
            path_args = self._expand_globs(state, [a for a in args if not a.startswith("-")])
            if path_args:
                content, _ = self._read_file(state, path_args[0], full_cmd)
                if content is None:
                    return f"base64: {path_args[0]}: No such file or directory\n", 1
            else:
                content = stdin_text or ""
            if decode:
                try:
                    return base64.b64decode(content.encode()).decode("utf-8", errors="replace"), 0
                except Exception:
                    return "base64: invalid input\n", 1
            return base64.b64encode(content.encode()).decode("ascii") + "\n", 0
        if cmd == "od":
            path_args = self._expand_globs(state, [a for a in args if not a.startswith("-")])
            if path_args:
                content, _ = self._read_file(state, path_args[0], full_cmd)
                if content is None:
                    return f"od: {path_args[0]}: No such file or directory\n", 1
            else:
                content = stdin_text or ""
            preview = " ".join(repr(ch)[1:-1] for ch in content[:120])
            return f"0000000 {preview}\n", 0
        if cmd == "sort":
            rev = any("r" in a for a in args if a.startswith("-"))
            uniq = any("u" in a for a in args if a.startswith("-"))
            lines = (stdin_text or "").splitlines()
            if uniq:
                lines = list(dict.fromkeys(lines))
            lines.sort(reverse=rev)
            return ("\n".join(lines) + "\n") if lines else "", 0
        if cmd == "uniq":
            lines = (stdin_text or "").splitlines()
            out_lines: list[str] = []
            for l in lines:
                if not out_lines or out_lines[-1] != l:
                    out_lines.append(l)
            return ("\n".join(out_lines) + "\n") if out_lines else "", 0
        if cmd == "cut":
            delim = "\t"
            field_idx = 1
            idx = 0
            while idx < len(args):
                if args[idx] == "-d" and idx + 1 < len(args):
                    delim = args[idx + 1]
                    idx += 2
                elif args[idx].startswith("-d") and len(args[idx]) > 2:
                    delim = args[idx][2:]
                    idx += 1
                elif args[idx] == "-f" and idx + 1 < len(args):
                    try:
                        field_idx = int(args[idx + 1].split(",")[0].split("-")[0])
                    except ValueError:
                        pass
                    idx += 2
                elif args[idx].startswith("-f") and len(args[idx]) > 2:
                    try:
                        field_idx = int(args[idx][2:].split(",")[0].split("-")[0])
                    except ValueError:
                        pass
                    idx += 1
                else:
                    idx += 1
            out_lines = []
            for l in (stdin_text or "").splitlines():
                cols = l.split(delim)
                out_lines.append(cols[field_idx - 1] if 0 < field_idx <= len(cols) else l)
            return ("\n".join(out_lines) + "\n") if out_lines else "", 0
        if cmd == "tr":
            pos = [a for a in args if not a.startswith("-")]
            text = stdin_text or ""
            if any(a == "-d" for a in args) and pos:
                for ch in pos[0]:
                    text = text.replace(ch, "")
                return text, 0
            if len(pos) >= 2:
                return text.translate(str.maketrans(pos[0][: len(pos[1])], pos[1][: len(pos[0])])), 0
            return text, 0

        self._emit_and_react(state, ActionKind.EXEC, cmd, full_cmd)
        return f"bash: {cmd}: command not found\n", 127

    def execute_command(self, session_key: str, command: str, *, user: str = "user") -> tuple[str, int, int]:
        """Execute a shell command line under the session lock; returns (output, exit_code, step)."""
        state = self.get_or_create_session(session_key, user=user)
        with state.lock:
            state.user = user
            state.step += 1
            step = state.step
            clean = command.strip()
            if not clean:
                return "", 0, step

            output_parts: list[str] = []
            last_rc = 0
            for stmt in re.split(r";(?=(?:[^'\"]|'[^']*'|\"[^\"]*\")*$)", clean):
                stmt = stmt.strip()
                if not stmt:
                    continue
                for sub in re.split(r"&&(?=(?:[^'\"]|'[^']*'|\"[^\"]*\")*$)", stmt):
                    sub = sub.strip()
                    if not sub:
                        continue
                    stages = re.split(r"\|(?=(?:[^'\"]|'[^']*'|\"[^\"]*\")*$)", sub)
                    pipe_data: str | None = None
                    rc = 0
                    for stage in stages:
                        try:
                            pipe_data, rc = self._exec_single(state, stage.strip(), pipe_data, clean)
                        except Exception as exc:
                            self.telemetry.record(
                                "runtime_error", session_id=state.session_id, step=step,
                                error_type=type(exc).__name__,
                            )
                            raise
                    if pipe_data:
                        output_parts.append(pipe_data)
                    last_rc = rc
                    if rc != 0:
                        break

            final_out = "".join(output_parts)
            self.telemetry.record(
                "command",
                session_id=state.session_id,
                step=step,
                protocol=self.protocol.value,
                user=user,
                command=clean,
                exit_code=last_rc,
                output_preview=final_out[:400],
            )
            return final_out, last_rc, step
