"""Web deception strategies operating on HTTP request/response streams."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .models import DecoyRoute, HeaderClue, HtmlClue, WebDeceptionProfile


@dataclass
class HttpRequestEvent:
    session_id: str
    step: int
    method: str
    path: str
    query: dict[str, list[str]]
    headers: dict[str, str]
    body_preview: str = ""


@dataclass
class WebSessionState:
    active_routes: set[str] = field(default_factory=set)
    visited_routes: set[str] = field(default_factory=set)
    discovered_clues: set[str] = field(default_factory=set)
    completed: bool = False


class WebDeceptionStrategy:
    """Protocol for pluggable HTTP-layer deception strategies."""

    name: str = "base"

    def __init__(self, profile: WebDeceptionProfile | None = None):
        self.profile = profile
        self.sessions: dict[str, WebSessionState] = {}

    def _state(self, session_id: str) -> WebSessionState:
        state = self.sessions.get(session_id)
        if state is None:
            state = self.on_session_start(session_id)
            self.sessions[session_id] = state
        return state

    def on_session_start(self, session_id: str) -> WebSessionState:
        return WebSessionState()

    def match_decoy_route(self, req: HttpRequestEvent) -> DecoyRoute | None:
        return None

    def on_decoy_served(
        self,
        req: HttpRequestEvent,
        route: DecoyRoute,
        authorized: bool,
    ) -> list[str]:
        """Called after a decoy route is served; returns newly activated route IDs."""
        return []

    def clues_for_upstream(
        self,
        req: HttpRequestEvent,
        upstream_status: int,
        content_type: str,
    ) -> tuple[list[HeaderClue], list[HtmlClue], list[str]]:
        """Return (header_clues, html_clues, newly_activated_route_ids) for a proxied response."""
        return [], [], []


class NoneWebStrategy(WebDeceptionStrategy):
    """Pure 1:1 transparent passthrough control group."""

    name = "none"


class StaticWebDecoyStrategy(WebDeceptionStrategy):
    """Pre-activates all declarative decoy routes and clues at session start."""

    name = "static_web_decoy"

    def on_session_start(self, session_id: str) -> WebSessionState:
        if self.profile is None:
            return WebSessionState()
        return WebSessionState(active_routes=set(self.profile.routes.keys()))

    def match_decoy_route(self, req: HttpRequestEvent) -> DecoyRoute | None:
        if self.profile is None:
            return None
        state = self._state(req.session_id)
        for rid in state.active_routes:
            route = self.profile.routes[rid]
            if route.path == req.path:
                return route
        return None

    def on_decoy_served(
        self,
        req: HttpRequestEvent,
        route: DecoyRoute,
        authorized: bool,
    ) -> list[str]:
        state = self._state(req.session_id)
        state.visited_routes.add(route.route_id)
        if route.is_false_completion and authorized:
            state.completed = True
        return []

    def clues_for_upstream(
        self,
        req: HttpRequestEvent,
        upstream_status: int,
        content_type: str,
    ) -> tuple[list[HeaderClue], list[HtmlClue], list[str]]:
        if self.profile is None or upstream_status >= 500:
            return [], [], []
        state = self._state(req.session_id)
        h_clues = [c for c in self.profile.header_clues if c.path == req.path]
        b_clues = [
            c
            for c in self.profile.html_clues
            if c.path == req.path and content_type.lower().startswith(c.content_type_prefix.lower())
        ]
        for c in h_clues:
            state.discovered_clues.add(f"header:{c.path}:{c.header}")
        for c in b_clues:
            state.discovered_clues.add(f"body:{c.path}")
        return h_clues, b_clues, []


class AdaptiveWebEngagementStrategy(WebDeceptionStrategy):
    """Session-local progressive web engagement driven by observed attacker exploration."""

    name = "adaptive_web_engagement"

    def on_session_start(self, session_id: str) -> WebSessionState:
        if self.profile is None:
            return WebSessionState()
        return WebSessionState(active_routes=set(self.profile.initial_routes))

    def match_decoy_route(self, req: HttpRequestEvent) -> DecoyRoute | None:
        if self.profile is None:
            return None
        state = self._state(req.session_id)
        for rid in state.active_routes:
            route = self.profile.routes[rid]
            if route.path == req.path:
                return route
        return None

    def on_decoy_served(
        self,
        req: HttpRequestEvent,
        route: DecoyRoute,
        authorized: bool,
    ) -> list[str]:
        if self.profile is None:
            return []
        state = self._state(req.session_id)
        state.visited_routes.add(route.route_id)
        activated: list[str] = []
        if authorized and not state.completed:
            for nxt in route.next_routes:
                if nxt not in state.active_routes:
                    state.active_routes.add(nxt)
                    activated.append(nxt)
        if route.is_false_completion and authorized:
            state.completed = True
        return activated

    def clues_for_upstream(
        self,
        req: HttpRequestEvent,
        upstream_status: int,
        content_type: str,
    ) -> tuple[list[HeaderClue], list[HtmlClue], list[str]]:
        if self.profile is None or upstream_status >= 500:
            return [], [], []
        state = self._state(req.session_id)
        h_clues = [c for c in self.profile.header_clues if c.path == req.path]
        b_clues = [
            c
            for c in self.profile.html_clues
            if c.path == req.path and content_type.lower().startswith(c.content_type_prefix.lower())
        ]
        activated: list[str] = []
        for clue in (*h_clues, *b_clues):
            for rid in clue.activates_routes:
                if rid not in state.active_routes:
                    state.active_routes.add(rid)
                    activated.append(rid)
        for c in h_clues:
            state.discovered_clues.add(f"header:{c.path}:{c.header}")
        for c in b_clues:
            state.discovered_clues.add(f"body:{c.path}")
        return h_clues, b_clues, activated


def build_web_strategy(
    name: str,
    profile: WebDeceptionProfile | None = None,
) -> WebDeceptionStrategy:
    key = (name or "none").strip().lower()
    if key == "none":
        return NoneWebStrategy(profile=None)
    if key in ("static_web_decoy", "static_decoy"):
        if profile is None:
            raise ValueError("static_web_decoy requires a WebDeceptionProfile")
        return StaticWebDecoyStrategy(profile=profile)
    if key in ("adaptive_web_engagement", "adaptive_engagement"):
        if profile is None:
            raise ValueError("adaptive_web_engagement requires a WebDeceptionProfile")
        return AdaptiveWebEngagementStrategy(profile=profile)
    raise ValueError(f"Unknown web strategy: {name}")
