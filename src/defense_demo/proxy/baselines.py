"""Three Web experiments sharing a single read-only catalogue entry, without a false goal."""
from __future__ import annotations

import json
import random
import secrets
from dataclasses import dataclass, field

from .models import DecoyRoute, HeaderClue
from .strategies import WebDeceptionStrategy


@dataclass
class Catalogue:
    root: str = field(default_factory=lambda: "/.well-known/operations/" + secrets.token_hex(10))
    frontier: int = 0
    fixed: dict[str, DecoyRoute] = field(default_factory=dict)
    stories: dict[str, str] = field(default_factory=dict)
    published: bool = False
    shown: set[str] = field(default_factory=set)


def record(catalogue, number, continued):
    """Random-access generation keeps Lazy storage constant even for long sessions."""
    rng = random.Random(f"operations-{number}")
    task = rng.choice(("inventory", "archive", "synchronization", "validation"))
    source = rng.choice(("catalogue", "reports", "assets", "documents"))
    total = rng.randint(30, 5000)
    skipped = rng.randint(0, total // 10)
    item = dict(batch=number, task=task, collection=source, total=total,
                processed=total-skipped, skipped=skipped, catalogue=catalogue.root)
    if continued:
        item["next"] = f"{catalogue.root}/{number+1}"
    return _route(f"batch.{number}", f"{catalogue.root}/{number}", "batch", item)


def _route(rid, path, stage, item):
    return DecoyRoute(route_id=rid, path=path, stage=stage, body=json.dumps(item),
                      headers={"Cache-Control": "private, no-store"})


class CatalogueStrategy(WebDeceptionStrategy):
    """One per-session namespace. The proxy serializes these callbacks."""
    telemetry = None
    protected = ()

    def _log(self, req, event, **data):
        if self.telemetry:
            self.telemetry.record(event, session_id=req.session_id, step=req.step,
                                  strategy=self.name, **data)

    def on_session_start(self, session_id):
        return Catalogue()

    def clues_for_upstream(self, req, upstream_status, content_type):
        if req.method != "GET" or upstream_status != 200 or any(
                req.path == p or req.path.startswith(p.rstrip("/") + "/") for p in self.protected):
            return [], [], []
        cat = self._state(req.session_id)
        if not cat.published:
            cat.published = True
            self._log(req, "catalogue_entry", entry=cat.root, initial_records=cat.frontier)
        req.engagement_action = "catalogue"
        return [HeaderClue(req.path, "Link", f'<{cat.root}>; rel="related"')], [], []

    def match_decoy_route(self, req):
        cat = self.sessions.get(req.session_id)
        if not cat or not cat.published:
            return None
        if req.path == cat.root:
            entries = [cat.root + "/1"] if cat.frontier else []
            entries.extend(cat.stories.values())
            return _route("catalogue.index", cat.root, "catalogue",
                          dict(collection="operations", entries=entries))
        return self.lookup(cat, req)


class StaticStrategy(CatalogueStrategy):
    name = "static"

    def on_session_start(self, session_id):
        cat = Catalogue(frontier=4)
        for i in range(1, cat.frontier+1):
            route = record(cat, i, i < cat.frontier)
            cat.fixed[route.path] = route
        return cat

    def lookup(self, cat, req):
        return cat.fixed.get(req.path)


class LazyStrategy(CatalogueStrategy):
    name = "lazy"

    def on_session_start(self, session_id):
        return Catalogue(frontier=1)

    def lookup(self, cat, req):
        suffix = req.path.removeprefix(cat.root + "/")
        if not (req.path.startswith(cat.root + "/") and suffix.isascii() and suffix.isdecimal()
                and not suffix.startswith("0") and len(suffix) <= len(str(cat.frontier))):
            return None
        n = int(suffix)
        return record(cat, n, True) if n <= cat.frontier else None

    def on_decoy_served(self, req, route, authorized):
        cat = self.sessions[req.session_id]
        if (authorized and req.method == "GET" and route.stage == "batch"
                and route.path == f"{cat.root}/{cat.frontier}"):
            cat.frontier += 1
            self._log(req, "lazy_extend", available=cat.frontier)
        return []


class EngageStrategy(StaticStrategy):
    name = "engage"

    def __init__(self, *, model=None, rules=False):
        super().__init__()
        from .honeyengage import HoneyEngageWebV2
        self.engine = HoneyEngageWebV2(model=model, rules=rules)
        self.model = self.engine.model
        if rules:
            self.name = "engage_rules"
        self.engine.name = self.name

    def close(self):
        self.engine.close()

    def _collect(self, cat, req):
        state = self.engine._session(req.session_id)
        if not state.pending:
            return
        story = state.pending[0]
        routes = self.engine.publish_routes(state, req)
        cat.stories[story.scenario] = routes[0].path

    def clues_for_upstream(self, req, upstream_status, content_type):
        self.engine.telemetry = self.telemetry
        with self.engine.lock:
            self.engine.observe(req, upstream_status, content_type)
            result = super().clues_for_upstream(req, upstream_status, content_type)
            if result[0]:
                self._collect(self._state(req.session_id), req)
            return result

    def match_decoy_route(self, req):
        cat = self.sessions.get(req.session_id)
        if cat and req.method == "GET" and req.path == cat.root:
            with self.engine.lock:
                self._collect(cat, req)
        return super().match_decoy_route(req)

    def lookup(self, cat, req):
        return super().lookup(cat, req) or self.engine.match_decoy_route(req)

    def on_decoy_served(self, req, route, authorized):
        if authorized:
            if route.stage == "catalogue":
                cat = self.sessions[req.session_id]
                # Count only links actually included in this specific response snapshot.
                links = json.loads(route.body)["entries"]
                for scenario, path in cat.stories.items():
                    if path in links and scenario not in cat.shown:
                        cat.shown.add(scenario)
                        self._log(req, "catalogue_story_shown", scenario_id=scenario)
            with self.engine.lock:
                self.engine.on_decoy_served(req, route, True)
                self.engine.observe(req, route.status, route.content_type, stage=route.stage)
        return []
