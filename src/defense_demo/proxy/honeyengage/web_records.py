"""Render one session-local operations snapshot as different read-only HTTP views."""
from dataclasses import dataclass
from datetime import datetime, timezone
from html import escape
import json

from ..models import DecoyRoute
from .planner import Plan


@dataclass(frozen=True)
class Snapshot:
    plan: Plan
    key: str
    created: str

    @classmethod
    def create(cls, plan, key):
        return cls(plan, key, datetime.now(timezone.utc).isoformat(timespec="seconds"))

    def routes(self):
        incident = any(k == "incident" for k, _ in self.plan.records)
        state = "interrupted" if incident else "completed"
        urls = [f"/.well-known/records/{self.key}/{i}" for i in range(len(self.plan.records))]
        common = dict(operation=self.key, subject=self.plan.subject, recorded_at=self.created, state=state)
        kinds = [k for k, _ in self.plan.records]
        for i, (kind, label) in enumerate(self.plan.records):
            links = {}
            if i:
                links["previous"] = urls[i-1]
            if i+1 < len(urls):
                links["next"] = urls[i+1]
            headers = {"Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff"}
            if kind in ("document", "application", "change", "incident"):
                media = "text/html"
                headers["Content-Security-Policy"] = "default-src 'none'; base-uri 'none'; form-action 'none'"
                fields = "".join(f"<dt>{k}</dt><dd>{escape(v)}</dd>" for k, v in common.items())
                nav = " ".join(f'<a rel="{rel}" href="{url}">{rel}</a>' for rel, url in links.items())
                body = (f'<!doctype html><html lang="en"><meta charset="utf-8"><title>{escape(label)}</title>'
                        f'<main><h1>{escape(label)}</h1><p>{kind}</p><dl>{fields}</dl><nav>{nav}</nav></main></html>')
            elif kind == "log":
                media = "text/plain"
                body = (f"{self.created} operation={self.key} subject={self.plan.subject} "
                        f"state={state} event={label}\n")
                body += "".join(f"{rel}={url}\n" for rel, url in links.items())
            else:
                media = "application/json"
                details = {
                    "temporary-export": dict(part=kinds[:i].count(kind)+1,
                                             parts=kinds.count(kind), ready=not incident),
                    "job": dict(concluded_at=self.created, result=state),
                    "revision": dict(document=self.plan.subject, recorded=self.created),
                    "service-link": dict(service=self.plan.subject, transport="http"),
                    "interface": dict(service=self.plan.subject, scope="internal"),
                    "preferences": dict(scope="application"),
                    "setting": dict(scope="operation"),
                }[kind]
                body = json.dumps(dict(**common, kind=kind, label=label, details=details, **links))
            yield DecoyRoute(route_id=f"{self.plan.scenario}.{i}", path=urls[i], stage=kind,
                             content_type=media+"; charset=utf-8", body=body, headers=headers)
