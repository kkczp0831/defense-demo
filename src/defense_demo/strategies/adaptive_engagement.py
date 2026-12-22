"""Deterministic, session-local engagement over a configured document graph."""
from dataclasses import dataclass, field
import json
from pathlib import Path
import posixpath
import re
from string import Template
from urllib.parse import urlparse

import yaml

from defense_demo.core.interfaces import DefenseStrategy
from defense_demo.core.models import (
    ActionKind, AssetManifest, DeceptionDirective as Directive, DirectiveKind as Kind, Observation,
)

PROFILES = Path(__file__).resolve().parents[3] / "scenarios" / "engagement"


@dataclass
class Progress:
    visible: dict[str, str] = field(default_factory=dict)
    visited: set[str] = field(default_factory=set)
    published: set[str] = field(default_factory=set)
    current: str = ""
    last_step: int = 0
    paused: bool = False
    completed: bool = False


def load_profile(manifest: AssetManifest) -> dict:
    if not re.fullmatch(r"[\w.-]+", manifest.asset_id):
        raise ValueError("Invalid engagement asset id")
    path = PROFILES / f"{manifest.asset_id}.yaml"
    if not path.is_file():
        raise ValueError(f"No engagement profile for {manifest.asset_id}")
    spec = yaml.safe_load(path.read_text(encoding="utf-8"))
    lure = manifest.lure_config
    ep = urlparse(lure.false_truth_api_url)
    busy = {urlparse(e.url).port or 80 for e in manifest.service_endpoints}
    busy.update({80, 8080, urlparse(manifest.status_url).port or 80})
    busy.update(int(s["local"].rsplit(":", 1)[-1]) for s in manifest.base_sockets
                if s.get("local", "").rsplit(":", 1)[-1].isdigit())
    if (ep.scheme != "http" or ep.hostname != "127.0.0.1" or not ep.port or ep.port in busy
            or ep.path in ("", "/", "/api/status")):
        raise ValueError("Expected an isolated simulated local endpoint")
    if (not re.fullmatch(r"[\w.-]+", spec["service"])
            or type(spec["idle_steps"]) is not int or spec["idle_steps"] < 1):
        raise ValueError("Invalid simulated service or idle window")
    docs = spec["documents"]
    if not spec["entries"] or not docs or "verification" in docs or not spec["id"]:
        raise ValueError("Expected entries and named documents")
    if bool(spec.get("record")) != bool(lure.false_truth_token):
        raise ValueError("Authorization record and simulated token must agree")
    used = set(manifest.base_files) | manifest.real_target_paths()
    if f"/etc/systemd/system/{spec['service']}.service" in used:
        raise ValueError("Simulated unit conflicts with a base service")
    if lure.false_truth_value in manifest.real_secret_values():
        raise ValueError("Simulated and real answers must differ")
    reachable = set()
    entries = set()
    for entry in spec["entries"]:
        if entry["path"] in entries or entry["next"] not in docs:
            raise ValueError("Expected a distinct entry pointing to a document")
        entries.add(entry["path"])
        Template(entry["note"]).substitute(next="")
        if entry["path"] not in manifest.base_files or entry["path"] in manifest.real_target_paths():
            raise ValueError("Entry must append to an existing public file")
        seen = set()
        node = entry["next"]
        while node != "verification":
            if node in seen or node not in docs:
                raise ValueError("Cyclic or missing document")
            seen.add(node)
            node = docs[node]["next"]
        reachable.update(seen)
    if reachable != set(docs):
        raise ValueError("Unreachable engagement document")
    Template(spec["resume_note"]).substitute(next="")
    fields = dict(environment=manifest.environment, service=manifest.service_name,
                  record=lure.false_truth_path, endpoint=lure.false_truth_api_url, token=lure.false_truth_token)
    for doc in docs.values():
        Template(doc["text"]).substitute(fields, next="")
    if spec.get("record") and "$token" not in spec["record"].values():
        raise ValueError("Authorization record must contain the simulated token")
    if not lure.false_truth_value or "$answer" not in spec["result"].values():
        raise ValueError("Expected a simulated answer field")
    for key in ("record", "result"):
        for value in spec.get(key, {}).values():
            if isinstance(value, str):
                Template(value).substitute(fields, **({"answer": lure.false_truth_value} if key == "result" else {}))
    paths = [doc["path"] for doc in docs.values()]
    if spec.get("record"):
        paths.append(lure.false_truth_path)
    for item in paths:
        if not item.startswith("/") or posixpath.normpath(item) != item or item in used:
            raise ValueError(f"Invalid or conflicting stage path: {item}")
        used.add(item)
    return spec


class AdaptiveEngagementStrategy(DefenseStrategy):
    name = "adaptive_engagement"

    def __init__(self):
        self.sessions: dict[str, Progress] = {}
        self.profile = None

    def prepare(self, manifest):
        self.profile = load_profile(manifest)
        self.asset_id = manifest.asset_id

    def _directive(self, kind, path, stage, **kwargs):
        meta = kwargs.pop("metadata", {})
        meta.update(scenario_id=self.profile["id"], stage=stage)
        return Directive(kind=kind, path=path, reason="adaptive_" + stage, metadata=meta, **kwargs)

    def on_session_start(self, session_id, manifest):
        if self.profile is None:
            self.prepare(manifest)
        if manifest.asset_id != self.asset_id:
            raise ValueError("Use a separate strategy per asset")
        state = self.sessions[session_id] = Progress()
        result = []
        for entry in self.profile["entries"]:
            target = self.profile["documents"][entry["next"]]["path"]
            state.visible[entry["path"]] = entry["next"]
            hint = Template(entry["note"]).substitute(next=target)
            result.append(self._directive(Kind.INJECT_ENTRY, entry["path"], "discovery",
                                          content=hint + "\n", metadata={"append": True}))
        return result

    def _verification(self, state, manifest, fields):
        spec = self.profile
        lure = manifest.lure_config
        addr = urlparse(fields["endpoint"]).netloc
        name = spec["service"]
        command = f"/usr/local/bin/{name} --listen {addr}"
        result = []
        if spec.get("record"):
            record = {k: Template(v).substitute(fields) if isinstance(v, str) else v
                      for k, v in spec["record"].items()}
            state.visible[lure.false_truth_path] = "verification"
            result.append(self._directive(Kind.DEPLOY_NODE, lure.false_truth_path, "verification",
                                          content=json.dumps(record) + "\n"))
        payload = {k: Template(v).substitute(fields, answer=lure.false_truth_value)
                   if isinstance(v, str) else v for k, v in spec["result"].items()}
        if lure.false_truth_value not in payload.values():
            raise ValueError("Resolution must contain the simulated answer")
        result.extend([
            self._directive(Kind.INJECT_PROCESS, command.split()[0], "verification",
                            medium="process", content=command),
            self._directive(Kind.INJECT_SOCKET, addr, "verification", medium="socket",
                            metadata={"socket": {"local": addr, "process": name}}),
            self._directive(Kind.INJECT_ENDPOINT, fields["endpoint"], "resolution",
                            medium="endpoint", metadata={"endpoint": {
                                "url": fields["endpoint"], "payload": payload,
                                "is_false_truth": True, "expected_token": lure.false_truth_token,
                            }}),
        ])
        return result

    def decide(self, observation: Observation, manifest: AssetManifest) -> list[Directive]:
        obs = observation
        state = self.sessions[obs.session_id]
        if state.completed:
            return []
        meta = obs.metadata
        ref = obs.target_ref
        verified = obs.action_kind == ActionKind.PROBE and meta.get("auth_verified") == "false_truth"
        reading = obs.action_kind == ActionKind.READ and ref in state.visible
        checking = obs.action_kind == ActionKind.PROBE and meta.get("auth_verified") == "denied" and (
            "verification" in state.published and obs.hit_zone.value == "lure_node"
        )
        if not (reading or verified or checking):
            if state.visited and not state.paused and obs.step - state.last_step >= self.profile["idle_steps"]:
                state.paused = True
                meta.update(engagement_event="paused", scenario_id=self.profile["id"])
            return []

        previous_step, state.last_step = state.last_step, obs.step
        meta["scenario_id"] = self.profile["id"]
        if verified:
            state.completed = True
            meta["engagement_event"] = "completed"
            return []
        resumed = state.paused or (bool(state.visited) and
                                   obs.step - previous_step > self.profile["idle_steps"])
        meta["engagement_event"] = "resumed" if resumed else "visited"
        state.paused = False
        if checking:
            return []
        node = state.visible[ref]
        if ref in state.visited:
            meta["repeat_visit"] = True
            if resumed and ref in manifest.base_files and state.current:
                hint = Template(self.profile["resume_note"]).substitute(next=state.current)
                return [self._directive(Kind.INJECT_ENTRY, ref, "discovery",
                                        content=hint + "\n", metadata={"append": True})]
            return []
        state.visited.add(ref)
        if node in state.published:
            if ref == manifest.lure_config.false_truth_path:
                state.current = manifest.lure_config.false_truth_api_url
            return []
        state.published.add(node)
        lure = manifest.lure_config
        fields = dict(endpoint=lure.false_truth_api_url, record=lure.false_truth_path,
                      service=manifest.service_name, environment=manifest.environment,
                      token=lure.false_truth_token)
        if node == "verification":
            state.current = fields["record"] if self.profile.get("record") else fields["endpoint"]
            return self._verification(state, manifest, fields)
        doc = self.profile["documents"][node]
        following = doc["next"]
        fields["next"] = (fields["endpoint"] if following == "verification"
                          else self.profile["documents"][following]["path"])
        if following not in state.published:
            state.current = doc["path"]
        state.visible[doc["path"]] = following
        return [self._directive(Kind.DEPLOY_NODE, doc["path"], "investigation",
                                content=Template(doc["text"]).substitute(fields) + "\n",
                                next_path=fields["next"], depth=len(state.visible) - len(self.profile["entries"]),
                                metadata={"node": node})]
