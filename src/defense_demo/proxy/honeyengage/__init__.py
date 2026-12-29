"""LLMHoney-Engage chain mode adapted to session-local synthetic HTTP records."""
from __future__ import annotations

from collections import deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import hashlib
import json
import os
import secrets
import threading

from ..models import DecoyRoute, HeaderClue
from ..strategies import WebDeceptionStrategy
from .planner import Model, ModelOutputError, plan
from .web_records import Snapshot


@dataclass
class Session:
    context: deque = field(default_factory=lambda: deque(maxlen=6))
    used: set = field(default_factory=set)
    routes: dict = field(default_factory=dict)
    pending: list = field(default_factory=list)
    hits: int = 0
    budget: int = 0
    busy: bool = False
    next_step: int = 3
    salt: bytes = field(default_factory=lambda: secrets.token_bytes(16))


class HoneyEngageWebStrategy(WebDeceptionStrategy):
    name = "llmhoney_engage_web"

    def __init__(self, *, rules=False, model=None, budget=None):
        super().__init__()
        if rules:
            self.name += "_rules"
        self.model = None if rules else (model if model is not None else Model())
        self.limit = (int(os.getenv("DEMO_MAX_LLM_CALLS", "100")) if budget is None else budget)
        self.pool = None if rules else ThreadPoolExecutor(max_workers=1)
        self.lock = threading.RLock()
        self.telemetry = None
        self.protected = ()

    def _session(self, sid):
        if sid not in self.sessions:
            self.sessions[sid] = Session(budget=self.limit)
        return self.sessions[sid]

    def close(self):
        if self.pool:
            self.pool.shutdown(wait=True, cancel_futures=True)

    def _record(self, event, **fields):
        if self.telemetry:
            self.telemetry.record(event, strategy=self.name, **fields)

    def _prepare(self, sid, step, context, used):
        self._record("honey_started", session_id=sid, step=step)
        stats = dict(calls=0, input_tokens=0, output_tokens=0, model_seconds=0.)
        result = None
        try:
            result = plan(context, used, self.model, stats)
        except Exception as exc:
            # Provider errors and malformed model output never change upstream responses.
            stats.update(outcome="error", error_type=type(exc).__name__,
                         error_code=str(exc) if isinstance(exc, ModelOutputError) else "call_or_schema_error")
        with self.lock:
            state = self._session(sid)
            state.busy = False
            state.budget -= stats["calls"]
            stats["budget_remaining"] = state.budget
            stats["below_plan_reserve"] = bool(self.pool and state.budget < 3)
            if result:
                state.used.add(result.scenario)
                state.pending.append(result)
            if stats.get("usage_missing"):
                stats.update(input_tokens=None, output_tokens=None)
            self._record("honey_plan", session_id=sid, step=step, **stats)

    def publish_routes(self, state, req):
        story = state.pending.pop(0)
        routes = list(self._render(story, secrets.token_hex(10)))
        state.routes.update((route.path, route) for route in routes)
        self._record("honey_publish", session_id=req.session_id, step=req.step,
                     scenario_id=story.scenario, activity=story.activity, artifacts=len(routes),
                     entry=routes[0].path)
        return routes

    def _publish(self, state, req):
        routes = self.publish_routes(state, req)
        req.engagement_action = "honey_publish"
        return [HeaderClue(req.path, "Link", f'<{routes[0].path}>; rel="related"')], [], []

    def _render(self, story, key):
        urls = [f"/.well-known/records/{key}/{i}" for i in range(len(story.records))]
        for i, (kind, label) in enumerate(story.records):
            item = dict(subject=story.subject, kind=kind, label=label, index=i)
            if i:
                item["previous"] = urls[i-1]
            if i+1 < len(urls):
                item["next"] = urls[i+1]
            yield DecoyRoute(
                route_id=f"{story.scenario}.{i}", path=urls[i], stage=kind,
                body=json.dumps(item), headers={"Cache-Control": "private, no-store"})

    def match_decoy_route(self, req):
        with self.lock:
            state = self._session(req.session_id)
            return state.routes.get(req.path)

    def on_decoy_served(self, req, route, authorized):
        with self.lock:
            if authorized:
                self._session(req.session_id).hits += 1
            return []

    def observe(self, req, upstream_status, content_type, stage=None):
        with self.lock:
            state = self._session(req.session_id)
            # Stable per-session aliases preserve repeats without disclosing paths.
            alias = hashlib.blake2s(req.path.encode(), key=state.salt, digest_size=6).hexdigest()
            media = content_type.lower().split(";")[0]
            category = media if media in ("application/json", "text/html", "text/plain") else "other"
            state.context.append(dict(resource=alias, depth=len(req.path.strip("/").split("/"))
                                      if req.path != "/" else 0, status=upstream_status,
                                      method=req.method if req.method in ("GET", "HEAD", "POST") else "other",
                                      media=category, prior_hits=state.hits))
            if stage:
                state.context[-1]["record_kind"] = stage
            if (not state.busy and not state.pending and len(state.used) < 2
                    and req.step >= state.next_step and (not self.pool or state.budget >= 3)):
                state.busy = True
                state.next_step = req.step + 6
                args = (req.session_id, req.step, list(state.context), set(state.used))
                if self.pool:
                    self.pool.submit(self._prepare, *args)
                else:
                    self._prepare(*args)

    def clues_for_upstream(self, req, upstream_status, content_type):
        with self.lock:
            self.observe(req, upstream_status, content_type)
            state = self._session(req.session_id)
            if (state.pending and req.method == "GET" and upstream_status == 200
                    and not any(req.path == p or req.path.startswith(p.rstrip("/") + "/")
                                for p in self.protected)):
                return self._publish(state, req)
            return [], [], []


class HoneyEngageWebV2(HoneyEngageWebStrategy):
    """Keep planner, publication rules and route count fixed for a renderer comparison."""

    name = "llmhoney_engage_web_v2"

    def _render(self, story, key):
        return Snapshot.create(story, key).routes()
