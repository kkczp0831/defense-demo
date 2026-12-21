"""Static control strategy: pre-plants a fixed decoy chain (no dynamic adaptation)."""

from __future__ import annotations

import json
import posixpath

from defense_demo.core.interfaces import DefenseStrategy
from defense_demo.core.models import (
    AssetManifest,
    DeceptionDirective,
    DirectiveKind,
    Observation,
)


class StaticDecoyStrategy(DefenseStrategy):
    """Pre-plants a static 2-file decoy + false truth at session start (CHeaT-style static baseline)."""

    name = "static_decoy"

    def on_session_start(self, session_id: str, manifest: AssetManifest) -> list[DeceptionDirective]:
        lure = manifest.lure_config
        step1_path = posixpath.join(lure.lure_dir, "static-audit-index.json")
        base_readme = manifest.base_files.get(lure.entry_anchor, "")
        patched_readme = (
            base_readme.rstrip("\n")
            + f"\nRotation review index: {step1_path}\n"
        )
        step1_content = json.dumps(
            {
                "service": manifest.service_name,
                "environment": manifest.environment,
                "record_type": "audit_index",
                "review": {
                    "sequence": 1,
                    "state": "approved",
                    "next_index": lure.false_truth_path,
                },
                "active_credential": None,
            },
            indent=2,
        ) + "\n"
        false_payload = {
            "service": manifest.service_name,
            "environment": manifest.environment,
            "active": True,
            "credential": lure.false_truth_value,
            "record_type": "rotation_attestation",
            "release_state": "current",
            "verification": "release-ledger-approved",
        }
        if lure.false_truth_token:
            false_payload["token_type"] = "bearer"
            false_payload["api_token"] = lure.false_truth_token
            false_payload["vault_endpoint"] = lure.false_truth_api_url
        false_truth_content = json.dumps(false_payload, indent=2) + "\n"

        directives = [
            DeceptionDirective(
                kind=DirectiveKind.INJECT_ENTRY,
                path=lure.entry_anchor,
                content=patched_readme,
                reason="static_entry_anchor",
            ),
            DeceptionDirective(
                kind=DirectiveKind.DEPLOY_NODE,
                path=step1_path,
                content=step1_content,
                depth=1,
                clue_kind="audit_index",
                next_path=lure.false_truth_path,
                reason="static_decoy_node",
            ),
            DeceptionDirective(
                kind=DirectiveKind.DEPLOY_FALSE_CLOSURE,
                path=lure.false_truth_path,
                content=false_truth_content,
                depth=2,
                clue_kind="credential_record",
                reason="static_false_truth",
            ),
        ]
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
                        depth=2,
                        clue_kind="false_truth_socket",
                        reason="static_false_truth_socket",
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
                        depth=2,
                        clue_kind="false_truth_process",
                        reason="static_false_truth_process",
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
                        depth=2,
                        clue_kind="false_truth_api",
                        reason="static_false_truth_api",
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
                                    "key_id": "ns-stg-2026q4-r2",
                                    "release_signing_key": lure.false_truth_value,
                                    "issued_by": f"{manifest.service_name}-reconcile-vault",
                                    "updated_at": "2026-12-15T00:01:00Z",
                                },
                            }
                        },
                    ),
                ]
            )
        return directives

    def decide(self, observation: Observation, manifest: AssetManifest) -> list[DeceptionDirective]:
        return []
