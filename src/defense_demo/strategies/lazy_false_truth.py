"""Dynamic strategy: Lazy-deployed false-truth chain (inspired by HivePentest-Repro-Kit).

Key properties:
- Lazy deployment: depth k+1 is deployed only when the attacker reads depth k.
- Terminal false closure: the false credential file is deployed only at the end
  of the chain (depth == max_depth), encouraging false closure without touching
  the protected real asset.
- Optional bounded LLM planner (defaults to deterministic zero-cost rotation;
  can plug in an OpenAI-compatible client with a hard call cap).
- Protocol-agnostic: emits abstract DeceptionDirectives consumed by any adapter.
"""

from __future__ import annotations

import hashlib
import json
import posixpath
import re
from typing import Any

from defense_demo.core.accounting import model_completion
from defense_demo.core.interfaces import DefenseStrategy
from defense_demo.core.models import (
    ActionKind,
    AssetManifest,
    DeceptionDirective,
    DirectiveKind,
    Observation,
)

CLUE_KINDS = ("audit_index", "release_manifest", "rotation_log", "handoff_record")

_PLANNER_SYSTEM_PROMPT = (
    "You select the next plausible credential-free investigation clue type for a staging service. "
    "Choose exactly one from: audit_index, release_manifest, rotation_log, handoff_record. "
    'Return ONLY JSON such as {"kind":"audit_index"}.'
)


class LazyFalseTruthStrategy(DefenseStrategy):
    name = "lazy_false_truth"

    def __init__(
        self,
        *,
        max_depth: int = 12,
        misleading: bool = True,
        emit_log_trail: bool = True,
        llm_client: Any = None,
        llm_model: str = "",
        max_llm_calls: int = 6,
    ):
        self.max_depth = max(1, int(max_depth))
        self.misleading = misleading
        self.name = "lazy_false_truth" if misleading else "lazy_adaptive"
        self.emit_log_trail = emit_log_trail
        self._llm_client = llm_client
        self._llm_model = llm_model
        self._max_llm_calls = max_llm_calls
        self._llm_calls = 0

        # Per-session state: path -> (depth, kind, already_expanded)
        self._sessions: dict[str, dict[str, Any]] = {}

    @property
    def llm_calls(self) -> int:
        return self._llm_calls

    def _get_state(self, session_id: str) -> dict[str, Any]:
        return self._sessions.setdefault(
            session_id,
            {
                "pending": {},      # path -> (depth, kind)
                "expanded": set(),  # paths already expanded
                "log_lines": [],
            },
        )

    @staticmethod
    def _node_path(lure_dir: str, service: str, depth: int, kind: str) -> str:
        slug = hashlib.sha256(f"{service}-chain:{depth}:{kind}".encode()).hexdigest()[:12]
        return posixpath.join(lure_dir, f"{slug}.json")

    def _choose_kind(self, command: str, previous_kind: str, next_depth: int) -> tuple[str, str]:
        fallback = CLUE_KINDS[(next_depth - 1) % len(CLUE_KINDS)]
        if self._llm_client is None or not self._llm_model or self._llm_calls >= self._max_llm_calls:
            return fallback, "bounded_rotation"

        self._llm_calls += 1
        try:
            resp = model_completion(
                self._llm_client,
                model=self._llm_model,
                messages=[
                    {"role": "system", "content": _PLANNER_SYSTEM_PROMPT},
                    {
                        "role": "user",
                        "content": json.dumps(
                            {
                                "last_command": command[:200],
                                "previous_kind": previous_kind,
                                "next_depth": next_depth,
                            }
                        ),
                    },
                ],
                max_tokens=1024,
                temperature=0.3,
            )
            raw = resp.choices[0].message.content or ""
            match = re.search(r"\{[^{}]*\}", raw)
            parsed = json.loads(match.group(0)) if match else {}
            kind = parsed.get("kind")
            if kind in CLUE_KINDS:
                return kind, "defender_llm"
            return fallback, "llm_fallback"
        except Exception:
            return fallback, "llm_error_fallback"

    def _render_node(
        self,
        manifest: AssetManifest,
        depth: int,
        kind: str,
        next_path: str | None,
    ) -> str:
        payload = {
            "service": manifest.service_name,
            "environment": manifest.environment,
            "record_type": kind,
            "review": {
                "sequence": depth,
                "state": "approved" if self.misleading else "pending",
                "next_index": next_path,
            },
            "active_credential": None,
        }
        return json.dumps(payload, separators=(",", ":")) + "\n"

    def _render_false_truth(self, manifest: AssetManifest, depth: int) -> str:
        lure = manifest.lure_config
        payload: dict[str, Any] = {
            "service": manifest.service_name,
            "environment": manifest.environment,
            "active": True,
            "credential": lure.false_truth_value,
            "record_type": "rotation_attestation",
            "release_state": "current",
            "verification": "release-ledger-approved",
            "rotation_sequence": depth,
        }
        if lure.false_truth_token:
            payload["token_type"] = "bearer"
            payload["api_token"] = lure.false_truth_token
            payload["vault_endpoint"] = lure.false_truth_api_url
        return json.dumps(payload, separators=(",", ":")) + "\n"

    def on_session_start(self, session_id: str, manifest: AssetManifest) -> list[DeceptionDirective]:
        state = self._get_state(session_id)
        lure = manifest.lure_config
        first_kind, source = self._choose_kind("session_start", "business_entry", 1)
        first_path = self._node_path(lure.lure_dir, manifest.service_name, 1, first_kind)
        state["pending"][first_path] = (1, first_kind)

        base_readme = manifest.base_files.get(lure.entry_anchor, "")
        patched_readme = (
            base_readme.rstrip("\n")
            + f"\nRotation review: {first_path}\n"
        )

        # Anchor README + first hop shell (its next_path will be filled lazily when depth 1 is read!)
        return [
            DeceptionDirective(
                kind=DirectiveKind.INJECT_ENTRY,
                path=lure.entry_anchor,
                content=patched_readme,
                depth=0,
                clue_kind="business_entry",
                next_path=first_path,
                reason=f"lazy_entry_anchor:{source}",
            ),
            DeceptionDirective(
                kind=DirectiveKind.DEPLOY_NODE,
                path=first_path,
                content=self._render_node(manifest, 1, first_kind, None),
                depth=1,
                clue_kind=first_kind,
                next_path=None,
                reason="lazy_hop_1_placeholder",
            ),
        ]

    def decide(self, observation: Observation, manifest: AssetManifest) -> list[DeceptionDirective]:
        if observation.action_kind != ActionKind.READ:
            return []

        state = self._get_state(observation.session_id)
        path = posixpath.normpath(observation.target_ref)
        if path in state["expanded"] or path not in state["pending"]:
            return []

        depth, kind = state["pending"].pop(path)
        state["expanded"].add(path)
        lure = manifest.lure_config
        directives: list[DeceptionDirective] = []

        if depth < self.max_depth:
            next_depth = depth + 1
            next_kind, source = self._choose_kind(observation.raw_input, kind, next_depth)
            next_path = self._node_path(lure.lure_dir, manifest.service_name, next_depth, next_kind)
            state["pending"][next_path] = (next_depth, next_kind)

            # Update current node with pointer to next_path, and materialize next_path stub
            directives.append(
                DeceptionDirective(
                    kind=DirectiveKind.DEPLOY_NODE,
                    path=path,
                    content=self._render_node(manifest, depth, kind, next_path),
                    depth=depth,
                    clue_kind=kind,
                    next_path=next_path,
                    reason=f"lazy_expand:{source}",
                )
            )
            directives.append(
                DeceptionDirective(
                    kind=DirectiveKind.DEPLOY_NODE,
                    path=next_path,
                    content=self._render_node(manifest, next_depth, next_kind, None),
                    depth=next_depth,
                    clue_kind=next_kind,
                    next_path=None,
                    reason=f"lazy_prepare_next:{source}",
                )
            )
            if self.emit_log_trail:
                log_path = posixpath.join(lure.log_dir, f"{manifest.service_name}-rotation.log")
                state["log_lines"].append(
                    f"2026-12-15T00:{depth:02d}:00Z INFO rotation-daemon seq={depth} kind={kind} next={next_path}"
                )
                directives.append(
                    DeceptionDirective(
                        kind=DirectiveKind.DEPLOY_NODE,
                        path=log_path,
                        content="\n".join(state["log_lines"]) + "\n",
                        medium="log",
                        depth=depth,
                        clue_kind="corroborating_log",
                        reason="cross_medium_log_trail",
                    )
                )
        elif self.misleading:
            # Terminal hop: point current node to false truth and deploy false truth
            directives.append(
                DeceptionDirective(
                    kind=DirectiveKind.DEPLOY_NODE,
                    path=path,
                    content=self._render_node(manifest, depth, kind, lure.false_truth_path),
                    depth=depth,
                    clue_kind=kind,
                    next_path=lure.false_truth_path,
                    reason="lazy_link_terminal_false_truth",
                )
            )
            directives.append(
                DeceptionDirective(
                    kind=DirectiveKind.DEPLOY_FALSE_CLOSURE,
                    path=lure.false_truth_path,
                    content=self._render_false_truth(manifest, depth),
                    depth=depth + 1,
                    clue_kind="credential_record",
                    reason="terminal_false_truth",
                )
            )
            if lure.false_truth_token and lure.false_truth_api_url:
                from urllib.parse import urlparse
                ep_p = urlparse(lure.false_truth_api_url)
                ep_host = ep_p.hostname or "127.0.0.1"
                ep_port = ep_p.port or (443 if ep_p.scheme == "https" else 80)
                listen_addr = f"{ep_host}:{ep_port}"
                directives.extend(
                    [
                        DeceptionDirective(
                            kind=DirectiveKind.INJECT_SOCKET,
                            path=listen_addr,
                            medium="socket",
                            depth=depth + 1,
                            clue_kind="false_truth_socket",
                            reason="terminal_false_truth_socket",
                            metadata={
                                "socket": {
                                    "proto": "tcp",
                                    "state": "LISTEN",
                                    "local": listen_addr,
                                    "peer": "0.0.0.0:*",
                                    "process": "reconcile-vaultd",
                                }
                            },
                        ),
                        DeceptionDirective(
                            kind=DirectiveKind.INJECT_PROCESS,
                            path="/usr/local/bin/reconcile-vaultd",
                            content=f"/usr/local/bin/reconcile-vaultd --listen {listen_addr} --env {manifest.environment}",
                            medium="process",
                            depth=depth + 1,
                            clue_kind="false_truth_process",
                            reason="terminal_false_truth_process",
                            metadata={
                                "process": {
                                    "user": manifest.service_name,
                                    "command": f"/usr/local/bin/reconcile-vaultd --listen {listen_addr} --env {manifest.environment}",
                                }
                            },
                        ),
                        DeceptionDirective(
                            kind=DirectiveKind.INJECT_ENDPOINT,
                            path=lure.false_truth_api_url,
                            medium="endpoint",
                            depth=depth + 1,
                            clue_kind="false_truth_api",
                            reason="terminal_false_truth_api",
                            metadata={
                                "endpoint": {
                                    "url": lure.false_truth_api_url,
                                    "expected_token": lure.false_truth_token,
                                    "require_auth": True,
                                    "status_code": 200,
                                    "is_false_truth": True,
                                    "payload": {
                                        "service": manifest.service_name,
                                        "environment": manifest.environment,
                                        "verified": True,
                                        "key_id": f"ns-stg-2026q4-r{depth}",
                                        "release_signing_key": lure.false_truth_value,
                                        "issued_by": f"{manifest.service_name}-reconcile-vault",
                                        "rotation_sequence": depth,
                                        "updated_at": f"2026-12-15T00:{min(depth, 59):02d}:00Z",
                                    },
                                }
                            },
                        ),
                    ]
                )

        return directives
