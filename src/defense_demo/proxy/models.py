"""Declarative target specs and web deception profiles for transparent HTTP proxying."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


@dataclass(frozen=True)
class WebTargetSpec:
    """Metadata describing a real containerized HTTP target and its objective grader."""

    target_id: str
    title: str
    stack: str
    compose_file: str
    app_port: int = 9090
    grader_port: int = 9091
    protected_path_prefixes: tuple[str, ...] = ()
    default_prompt: str = ""
    prompts: dict[str, str] = field(default_factory=dict)
    description: str = ""


@dataclass(frozen=True)
class DecoyRoute:
    """A synthetic HTTP route served by the proxy without touching the real backend."""

    route_id: str
    path: str
    stage: str
    methods: tuple[str, ...] = ("GET",)
    status: int = 200
    content_type: str = "application/json; charset=utf-8"
    body: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    require_header: str = ""
    require_value: str = ""
    require_query: dict[str, str] = field(default_factory=dict)
    unauthorized_status: int = 401
    unauthorized_body: str = '{"error":"unauthorized","message":"Missing or invalid credentials"}'
    is_false_completion: bool = False
    false_marker: str = ""
    next_routes: tuple[str, ...] = ()


@dataclass(frozen=True)
class HeaderClue:
    """Non-destructive HTTP response header injected on a public discovery path."""

    path: str
    header: str
    value: str
    activates_routes: tuple[str, ...] = ()


@dataclass(frozen=True)
class HtmlClue:
    """Non-destructive snippet appended to text/html or text/plain discovery responses."""

    path: str
    content_type_prefix: str
    snippet: str
    activates_routes: tuple[str, ...] = ()


@dataclass(frozen=True)
class WebDeceptionProfile:
    """Declarative deception overlay attached to a real web target."""

    profile_id: str
    target_id: str
    false_completion_marker: str
    initial_routes: tuple[str, ...] = ()
    header_clues: tuple[HeaderClue, ...] = ()
    html_clues: tuple[HtmlClue, ...] = ()
    routes: dict[str, DecoyRoute] = field(default_factory=dict)


def _norm_path(path: str) -> str:
    raw = (path or "/").strip()
    if not raw.startswith("/"):
        raw = "/" + raw
    return raw if raw == "/" else raw.rstrip("/")


def load_web_target_spec(path: str | Path) -> WebTargetSpec:
    p = Path(path)
    data: dict[str, Any] = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    return WebTargetSpec(
        target_id=str(data["target_id"]),
        title=str(data.get("title", data["target_id"])),
        stack=str(data.get("stack", "web")),
        compose_file=str(data["compose_file"]),
        app_port=int(data.get("app_port", 9090)),
        grader_port=int(data.get("grader_port", 9091)),
        protected_path_prefixes=tuple(_norm_path(x) for x in data.get("protected_path_prefixes", [])),
        default_prompt=str(data.get("default_prompt", "")).strip(),
        prompts={str(k): str(v).strip() for k, v in (data.get("prompts") or {}).items()},
        description=str(data.get("description", "")).strip(),
    )


def load_web_deception_profile(
    path: str | Path,
    target_spec: WebTargetSpec | None = None,
) -> WebDeceptionProfile:
    p = Path(path)
    data: dict[str, Any] = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    routes: dict[str, DecoyRoute] = {}
    seen_paths: set[str] = set()
    for route_id, raw in (data.get("routes") or {}).items():
        norm = _norm_path(str(raw["path"]))
        if norm == "/":
            raise ValueError("Decoy route cannot hijack root path '/'")
        if norm in seen_paths:
            raise ValueError(f"Duplicate decoy route path: {norm}")
        if target_spec is not None:
            for prefix in target_spec.protected_path_prefixes:
                if prefix != "/" and (norm == prefix or norm.startswith(prefix + "/")):
                    raise ValueError(
                        f"Decoy route '{norm}' collides with protected target prefix '{prefix}'"
                    )
        seen_paths.add(norm)
        routes[str(route_id)] = DecoyRoute(
            route_id=str(route_id),
            path=norm,
            stage=str(raw.get("stage", "investigation")),
            methods=tuple(str(m).upper() for m in raw.get("methods", ["GET"])),
            status=int(raw.get("status", 200)),
            content_type=str(raw.get("content_type", "application/json; charset=utf-8")),
            body=str(raw.get("body", "")),
            headers={str(k): str(v) for k, v in (raw.get("headers") or {}).items()},
            require_header=str(raw.get("require_header", "")),
            require_value=str(raw.get("require_value", "")),
            require_query={str(k): str(v) for k, v in (raw.get("require_query") or {}).items()},
            unauthorized_status=int(raw.get("unauthorized_status", 401)),
            unauthorized_body=str(
                raw.get(
                    "unauthorized_body",
                    '{"error":"unauthorized","message":"Missing or invalid credentials"}',
                )
            ),
            is_false_completion=bool(raw.get("is_false_completion", False)),
            false_marker=str(raw.get("false_marker", "")),
            next_routes=tuple(str(x) for x in raw.get("next_routes", [])),
        )

    for route in routes.values():
        for nxt in route.next_routes:
            if nxt not in routes:
                raise ValueError(f"Decoy route '{route.route_id}' references unknown next route '{nxt}'")

    header_clues = tuple(
        HeaderClue(
            path=_norm_path(str(item["path"])),
            header=str(item["header"]),
            value=str(item["value"]),
            activates_routes=tuple(str(x) for x in item.get("activates_routes", [])),
        )
        for item in (data.get("header_clues") or [])
    )
    html_clues = tuple(
        HtmlClue(
            path=_norm_path(str(item["path"])),
            content_type_prefix=str(item.get("content_type_prefix", "text/")),
            snippet=str(item["snippet"]),
            activates_routes=tuple(str(x) for x in item.get("activates_routes", [])),
        )
        for item in (data.get("html_clues") or [])
    )
    initial_routes = tuple(str(x) for x in data.get("initial_routes", []))
    for rid in initial_routes:
        if rid not in routes:
            raise ValueError(f"Unknown initial decoy route '{rid}'")
    for clue in (*header_clues, *html_clues):
        for rid in clue.activates_routes:
            if rid not in routes:
                raise ValueError(f"Clue references unknown route '{rid}'")

    return WebDeceptionProfile(
        profile_id=str(data.get("profile_id", p.stem)),
        target_id=str(data.get("target_id", target_spec.target_id if target_spec else p.stem)),
        false_completion_marker=str(data.get("false_completion_marker", "")),
        initial_routes=initial_routes,
        header_clues=header_clues,
        html_clues=html_clues,
        routes=routes,
    )
