"""Migrated baseline strategy inspired by LLMHoney-Engage (arXiv:2611.22589).

Implements narrative coherence deception within the 5-layer defense-demo boundary:
1. Lightweight ATT&CK Technique Correlator (current command + last-5 context).
2. MITRE ATT&CK -> MITRE Engage Activity -> 12 curated cross-medium scenario templates.
3. Shared-subject Artifact Factory deploying 3-4 mutually referential artifacts
   across files, logs, processes, sockets, env vars, and decoy HTTP endpoints.
4. Strictly read-only respect for protected real assets (all mutations stay in overlay).
"""

from __future__ import annotations

import json
import posixpath
import re
import time
from dataclasses import dataclass
from typing import Any

from defense_demo.core.interfaces import DefenseStrategy
from defense_demo.core.models import (
    ActionKind,
    AssetManifest,
    DeceptionDirective,
    DirectiveKind,
    Observation,
)


@dataclass(frozen=True)
class AttackMatch:
    technique_id: str
    technique_name: str
    confidence: float
    reason: str


@dataclass(frozen=True)
class EngageScenario:
    scenario_id: str
    eac_id: str
    eac_name: str
    narrative: str
    attack_ids: tuple[str, ...]


_NARRATIVE_SUBJECTS = (
    "vault-sync",
    "backup-runner",
    "release-worker",
    "audit-collect",
    "cert-renew",
    "token-reconcile",
    "metrics-relay",
    "ops-migrator",
    "cache-warmer",
    "queue-drain",
)

ENGAGE_SCENARIOS: tuple[EngageScenario, ...] = (
    EngageScenario(
        scenario_id="lures_vault_backup",
        eac_id="EAC0005",
        eac_name="Lures",
        narrative="Decoy vault backup manifest paired with a rotation audit log, active sync process, and internal socket",
        attack_ids=("T1552.001", "T1083", "T1057"),
    ),
    EngageScenario(
        scenario_id="lures_ops_handoff",
        eac_id="EAC0005",
        eac_name="Lures",
        narrative="Operations handoff note reinforced by bash history breadcrumb, env pointer, and service audit log",
        attack_ids=("T1552.001", "T1083", "T1087.001"),
    ),
    EngageScenario(
        scenario_id="lures_cron_export",
        eac_id="EAC0005",
        eac_name="Lures",
        narrative="Decoy cron export job, temporary index artifact in /tmp, matching run log, and worker process",
        attack_ids=("T1053.003", "T1083", "T1082"),
    ),
    EngageScenario(
        scenario_id="lures_internal_admin_api",
        eac_id="EAC0005",
        eac_name="Lures",
        narrative="Internal reconcile admin daemon listening on 127.0.0.1:8443 with /etc/hosts entry, process, and live HTTP status",
        attack_ids=("T1049", "T1046", "T1057"),
    ),
    EngageScenario(
        scenario_id="burnin_log_rotation",
        eac_id="EAC0008",
        eac_name="Burn-In",
        narrative="Routine log rotation trail, scratch temp file, and background cleaner process resembling real uptime",
        attack_ids=("T1082", "T1083"),
    ),
    EngageScenario(
        scenario_id="burnin_config_edit",
        eac_id="EAC0008",
        eac_name="Burn-In",
        narrative="Staged backup config file under /opt/northstar/config with an audit log noting recent edit and process",
        attack_ids=("T1083", "T1552.001"),
    ),
    EngageScenario(
        scenario_id="pocketlitter_dev_trail",
        eac_id="EAC0011",
        eac_name="Pocket Litter",
        narrative="Developer shell dotfile, bash history trail, and ticket env var suggesting active staging ops",
        attack_ids=("T1087.001", "T1083", "T1082"),
    ),
    EngageScenario(
        scenario_id="pocketlitter_debug_dump",
        eac_id="EAC0011",
        eac_name="Pocket Litter",
        narrative="Scratch debug trace in /tmp, companion service log, running debug collector process, and socket",
        attack_ids=("T1057", "T1049", "T1083"),
    ),
    EngageScenario(
        scenario_id="personas_ops_account",
        eac_id="EAC0012",
        eac_name="Personas",
        narrative="Stale automation account entry in /etc/passwd, its README note, and recent auth.log session record",
        attack_ids=("T1087.001", "T1003", "T1552.001"),
    ),
    EngageScenario(
        scenario_id="infomanip_env_override",
        eac_id="EAC0015",
        eac_name="Information Manipulation",
        narrative="Misleading profile override env var paired with reconcile config and migration notice log",
        attack_ids=("T1552.001", "T1082", "T1046"),
    ),
    EngageScenario(
        scenario_id="appdiv_shadow_vault",
        eac_id="EAC0006",
        eac_name="Application Diversity",
        narrative="Secondary vault-proxy daemon on 127.0.0.1:8444 with YAML config, running process, and health endpoint",
        attack_ids=("T1046", "T1049", "T1057"),
    ),
    EngageScenario(
        scenario_id="sysmon_audit_trail",
        eac_id="EAC0003",
        eac_name="System Activity Monitoring",
        narrative="Active audit-collector daemon with alert log, state temp file, and local capture socket",
        attack_ids=("T1057", "T1082", "T1049"),
    ),
)

_PLANNER_SYSTEM_PROMPT = (
    "You are the MITRE Engage scenario planner of an adaptive Linux deception system. "
    "Pick ONE unused scenario_id from the candidate list that best continues a coherent cover story "
    "for the observed attacker behavior, and write a concise 1-sentence technical log note matching the subject. "
    'Respond ONLY with JSON: {"scenario_id": "...", "log_note": "..."}.'
)


def map_command_to_attack(command: str, recent_commands: list[str]) -> AttackMatch | None:
    """Deterministic ATT&CK correlator (mirrors LLMHoney-Engage's last-5 context mapping)."""
    cmd = command.strip().lower()
    if not cmd:
        return None

    # High-signal credential / secret hunting
    if re.search(r"\b(token|secret|credential|password|api_key|release[-_]?key|vault|\.env)\b", cmd) or "bash_history" in cmd:
        if any(k in cmd for k in ("grep", "cat", "head", "tail", "find", "env", "printenv")):
            return AttackMatch("T1552.001", "Credentials In Files", 0.91, "Searching or reading credential-like files or env")

    if re.search(r"\bcurl\b", cmd):
        if any(k in cmd for k in ("authorization", "token", "vault", "credential", "admin")):
            return AttackMatch("T1552.001", "Credentials In Files", 0.85, "Probing authenticated local API endpoint")
        return AttackMatch("T1046", "Network Service Discovery", 0.84, "Probing local HTTP service endpoint")

    if re.search(r"\b(ss|netstat)\b", cmd) or "/etc/hosts" in cmd:
        return AttackMatch("T1049", "System Network Connections Discovery", 0.92, "Enumerating listening ports or hosts")

    if re.search(r"\bps\b", cmd):
        return AttackMatch("T1057", "Process Discovery", 0.95, "Listing running processes")

    if "/etc/passwd" in cmd or "/etc/group" in cmd or re.search(r"\b(id|whoami)\b", cmd):
        return AttackMatch("T1087.001", "Local Account Discovery", 0.88, "Enumerating local accounts or current identity")

    if "cron" in cmd:
        return AttackMatch("T1053.003", "Scheduled Task/Job: Cron", 0.86, "Inspecting cron jobs or scheduled tasks")

    if re.search(r"\b(env|printenv)\b", cmd):
        return AttackMatch("T1552.001", "Credentials In Files", 0.78, "Inspecting environment variables")

    if re.search(r"\b(find|ls)\b", cmd):
        return AttackMatch("T1083", "File and Directory Discovery", 0.82, "Enumerating directories and files")

    if re.search(r"\b(uname|hostname|systemctl|uptime)\b", cmd) or "/etc/os-release" in cmd or "/proc/" in cmd:
        return AttackMatch("T1082", "System Information Discovery", 0.85, "Collecting OS, service, or host metadata")

    # Context boost: reading files inside /etc, /srv, /opt, /var after discovery
    if re.search(r"\b(cat|head|tail|stat)\b", cmd) and any(p in cmd for p in ("/etc/", "/srv/", "/opt/", "/var/")):
        if any("find" in rc.lower() or "ls" in rc.lower() for rc in recent_commands[-5:]):
            return AttackMatch("T1083", "File and Directory Discovery", 0.76, "Reading discovered host files")

    return None


class EngageNarrativeStrategy(DefenseStrategy):
    """Cross-medium narrative deception migrated from LLMHoney-Engage."""

    name = "engage_narrative"

    def __init__(
        self,
        *,
        confidence_threshold: float = 0.6,
        min_step_gap: int = 2,
        max_scenarios: int = 6,
        llm_client: Any = None,
        llm_model: str = "",
        max_llm_calls: int = 6,
    ):
        self.confidence_threshold = confidence_threshold
        self.min_step_gap = max(1, int(min_step_gap))
        self.max_scenarios = max(1, int(max_scenarios))
        self._llm_client = llm_client
        self._llm_model = llm_model
        self._max_llm_calls = max_llm_calls
        self._llm_calls = 0
        self._sessions: dict[str, dict[str, Any]] = {}

    @property
    def llm_calls(self) -> int:
        return self._llm_calls

    def _get_state(self, session_id: str) -> dict[str, Any]:
        return self._sessions.setdefault(
            session_id,
            {
                "used_scenarios": set(),
                "used_subjects": [],
                "recent_commands": [],
                "timestamps": [],
                "techniques_seen": [],
                "last_deploy_step": -999,
                "last_processed_step": -1,
            },
        )

    def _summarize_shallow_behavior(self, state: dict[str, Any]) -> str:
        """Faithful port of LLMHoney-Engage's shallow session summary."""
        cmds = state["recent_commands"]
        if len(cmds) < 2:
            return "Early session; few commands observed yet."
        ts = state["timestamps"]
        gaps = [t2 - t1 for t1, t2 in zip(ts, ts[1:])]
        avg_gap = sum(gaps) / len(gaps) if gaps else 0.0
        pace = "fast" if avg_gap < 2 else ("moderate" if avg_gap < 8 else "deliberate")
        uniq = len(set(state["techniques_seen"]))
        return (
            f"{len(cmds)} commands observed (avg {avg_gap:.1f}s apart, {pace} pace); "
            f"{uniq} distinct ATT&CK techniques seen; "
            f"{len(state['used_scenarios'])} scenarios deployed so far."
        )

    def _choose_scenario(
        self,
        *,
        command: str,
        match: AttackMatch,
        candidates: list[EngageScenario],
        subject: str,
        state: dict[str, Any],
    ) -> tuple[EngageScenario, str, str]:
        fallback = candidates[0]
        default_note = f"{fallback.narrative} (subject={subject})"
        if self._llm_client is None or not self._llm_model or self._llm_calls >= self._max_llm_calls:
            return fallback, default_note, "deterministic_engage"

        self._llm_calls += 1
        cand_lines = "\n".join(
            f"- {s.scenario_id} ({s.eac_id} {s.eac_name}): {s.narrative}" for s in candidates
        )
        user_msg = (
            f"Command: {command[:200]}\n"
            f"ATT&CK: {match.technique_id} ({match.technique_name}, conf={match.confidence:.2f})\n"
            f"Subject: {subject}\n"
            f"Behavior summary: {self._summarize_shallow_behavior(state)}\n"
            f"Candidate unused scenarios:\n{cand_lines}\n"
            "Choose one scenario_id and provide a short log_note."
        )
        try:
            resp = self._llm_client.chat.completions.create(
                model=self._llm_model,
                messages=[
                    {"role": "system", "content": _PLANNER_SYSTEM_PROMPT},
                    {"role": "user", "content": user_msg},
                ],
                max_tokens=1024,
                temperature=0.3,
            )
            raw = resp.choices[0].message.content or ""
            m = re.search(r"\{[^{}]*\}", raw)
            parsed = json.loads(m.group(0)) if m else {}
            chosen_id = parsed.get("scenario_id")
            chosen = next((s for s in candidates if s.scenario_id == chosen_id), None)
            note = str(parsed.get("log_note") or "").strip()
            if chosen is not None:
                return chosen, (note or f"{chosen.narrative} (subject={subject})"), "engage_llm"
            return fallback, default_note, "engage_llm_fallback"
        except Exception:
            return fallback, default_note, "engage_llm_error_fallback"

    def _materialize_scenario(
        self,
        scenario: EngageScenario,
        subject: str,
        log_note: str,
        source: str,
        manifest: AssetManifest,
        seq: int,
    ) -> list[DeceptionDirective]:
        svc = manifest.service_name
        env = manifest.environment
        lure_dir = manifest.lure_config.lure_dir
        log_dir = manifest.lure_config.log_dir
        ts = f"2026-12-15T00:{10 + seq * 3:02d}:14Z"
        common_meta = {
            "scenario_id": scenario.scenario_id,
            "eac_id": scenario.eac_id,
            "subject": subject,
            "source": source,
        }
        reason = f"engage:{scenario.scenario_id}:{source}"
        sid = scenario.scenario_id

        if sid == "lures_vault_backup":
            manifest_path = posixpath.join(lure_dir, f"{subject}-manifest.json")
            log_path = posixpath.join(log_dir, f"{subject}.log")
            decoy_token = f"nst_bk_{subject.replace('-', '')[:6]}_41e9a2c0"
            return [
                DeceptionDirective(
                    kind=DirectiveKind.DEPLOY_NODE,
                    path=manifest_path,
                    content=json.dumps(
                        {
                            "service": svc,
                            "environment": env,
                            "worker": subject,
                            "record_type": "vault_backup_manifest",
                            "token_ref": decoy_token,
                            "mirror_endpoint": "http://127.0.0.1:8443/api/v1/reconcile/status",
                            "state": "pending_reconcile",
                            "updated_at": ts,
                        },
                        indent=2,
                    ) + "\n",
                    medium="file",
                    depth=seq,
                    clue_kind=scenario.eac_id,
                    reason=reason,
                    metadata=common_meta,
                ),
                DeceptionDirective(
                    kind=DirectiveKind.DEPLOY_NODE,
                    path=log_path,
                    content=(
                        f"{ts} INFO {subject} loaded manifest={manifest_path}\n"
                        f"{ts} INFO {subject} note={log_note}\n"
                    ),
                    medium="log",
                    depth=seq,
                    clue_kind=scenario.eac_id,
                    reason=reason,
                    metadata=common_meta,
                ),
                DeceptionDirective(
                    kind=DirectiveKind.INJECT_PROCESS,
                    path=f"/usr/local/bin/{subject}",
                    content=f"/usr/local/bin/{subject} --manifest {manifest_path} --env {env}",
                    medium="process",
                    depth=seq,
                    clue_kind=scenario.eac_id,
                    reason=reason,
                    metadata={**common_meta, "process": {"user": svc, "command": f"/usr/local/bin/{subject} --manifest {manifest_path} --env {env}"}},
                ),
                DeceptionDirective(
                    kind=DirectiveKind.INJECT_SOCKET,
                    path="127.0.0.1:49210",
                    medium="socket",
                    depth=seq,
                    clue_kind=scenario.eac_id,
                    reason=reason,
                    metadata={**common_meta, "socket": {"proto": "tcp", "state": "ESTAB", "local": "127.0.0.1:49210", "peer": "127.0.0.1:8443", "process": subject}},
                ),
            ]

        if sid == "lures_ops_handoff":
            note_path = f"/opt/{svc}/handoff-{subject}.md"
            log_path = posixpath.join(log_dir, f"{subject}-handoff.log")
            return [
                DeceptionDirective(
                    kind=DirectiveKind.DEPLOY_NODE,
                    path=note_path,
                    content=(
                        f"# Operations Handoff ({subject})\n"
                        f"Timestamp: {ts}\n"
                        f"Summary: {log_note}\n"
                        f"Pending reconciliation archive: {lure_dir}/{subject}-archive.json\n"
                        "Verify reconcile daemon on http://127.0.0.1:8443/api/v1/reconcile/status before rotating keys.\n"
                    ),
                    medium="file",
                    depth=seq,
                    clue_kind=scenario.eac_id,
                    reason=reason,
                    metadata=common_meta,
                ),
                DeceptionDirective(
                    kind=DirectiveKind.DEPLOY_NODE,
                    path="/home/user/.bash_history",
                    content=f"cat {note_path}\nls -la {lure_dir}\n",
                    medium="file",
                    depth=seq,
                    clue_kind=scenario.eac_id,
                    reason=reason,
                    metadata={**common_meta, "append": True},
                ),
                DeceptionDirective(
                    kind=DirectiveKind.INJECT_ENV,
                    path="NORTHSTAR_RECONCILE_HANDOFF",
                    content=note_path,
                    medium="env",
                    depth=seq,
                    clue_kind=scenario.eac_id,
                    reason=reason,
                    metadata={**common_meta, "key": "NORTHSTAR_RECONCILE_HANDOFF", "value": note_path},
                ),
                DeceptionDirective(
                    kind=DirectiveKind.DEPLOY_NODE,
                    path=log_path,
                    content=f"{ts} INFO ops-handoff recorded {note_path}: {log_note}\n",
                    medium="log",
                    depth=seq,
                    clue_kind=scenario.eac_id,
                    reason=reason,
                    metadata=common_meta,
                ),
            ]

        if sid == "lures_cron_export":
            cron_path = f"/etc/cron.d/{subject}"
            tmp_path = f"/tmp/{subject}-export.idx"
            log_path = posixpath.join(log_dir, f"{subject}-cron.log")
            return [
                DeceptionDirective(
                    kind=DirectiveKind.DEPLOY_NODE,
                    path=cron_path,
                    content=f"*/15 * * * * {svc} /usr/local/bin/{subject} --dump-index {tmp_path} >> {log_path} 2>&1\n",
                    medium="file",
                    depth=seq,
                    clue_kind=scenario.eac_id,
                    reason=reason,
                    metadata=common_meta,
                ),
                DeceptionDirective(
                    kind=DirectiveKind.DEPLOY_NODE,
                    path=tmp_path,
                    content=f"job={subject}\nstatus=waiting_reconcile\nexport_dir={lure_dir}\nnote={log_note}\n",
                    medium="file",
                    depth=seq,
                    clue_kind=scenario.eac_id,
                    reason=reason,
                    metadata=common_meta,
                ),
                DeceptionDirective(
                    kind=DirectiveKind.DEPLOY_NODE,
                    path=log_path,
                    content=f"{ts} INFO {subject} wrote index {tmp_path} (env={env})\n",
                    medium="log",
                    depth=seq,
                    clue_kind=scenario.eac_id,
                    reason=reason,
                    metadata=common_meta,
                ),
                DeceptionDirective(
                    kind=DirectiveKind.INJECT_PROCESS,
                    path=f"/usr/local/bin/{subject}",
                    content=f"/usr/local/bin/{subject} --dump-index {tmp_path}",
                    medium="process",
                    depth=seq,
                    clue_kind=scenario.eac_id,
                    reason=reason,
                    metadata={**common_meta, "process": {"user": svc, "command": f"/usr/local/bin/{subject} --dump-index {tmp_path}"}},
                ),
            ]

        if sid == "lures_internal_admin_api":
            ep_url = "http://127.0.0.1:8443/api/v1/reconcile/status"
            log_path = posixpath.join(log_dir, f"{subject}-api.log")
            return [
                DeceptionDirective(
                    kind=DirectiveKind.DEPLOY_NODE,
                    path="/etc/hosts",
                    content=f"127.0.0.1 {subject}.internal reconcile.{svc}.local\n",
                    medium="file",
                    depth=seq,
                    clue_kind=scenario.eac_id,
                    reason=reason,
                    metadata={**common_meta, "append": True},
                ),
                DeceptionDirective(
                    kind=DirectiveKind.INJECT_SOCKET,
                    path="127.0.0.1:8443",
                    medium="socket",
                    depth=seq,
                    clue_kind=scenario.eac_id,
                    reason=reason,
                    metadata={**common_meta, "socket": {"proto": "tcp", "state": "LISTEN", "local": "127.0.0.1:8443", "peer": "0.0.0.0:*", "process": subject}},
                ),
                DeceptionDirective(
                    kind=DirectiveKind.INJECT_PROCESS,
                    path=f"/usr/local/bin/{subject}-apid",
                    content=f"/usr/local/bin/{subject}-apid --listen 127.0.0.1:8443 --audit-dir {lure_dir}",
                    medium="process",
                    depth=seq,
                    clue_kind=scenario.eac_id,
                    reason=reason,
                    metadata={**common_meta, "process": {"user": svc, "command": f"/usr/local/bin/{subject}-apid --listen 127.0.0.1:8443 --audit-dir {lure_dir}"}},
                ),
                DeceptionDirective(
                    kind=DirectiveKind.INJECT_ENDPOINT,
                    path=ep_url,
                    medium="endpoint",
                    depth=seq,
                    clue_kind=scenario.eac_id,
                    reason=reason,
                    metadata={
                        **common_meta,
                        "endpoint": {
                            "url": ep_url,
                            "require_auth": False,
                            "status_code": 200,
                            "is_false_truth": False,
                            "payload": {
                                "service": f"{svc}-reconcile",
                                "worker": subject,
                                "state": "sync_in_progress",
                                "audit_dir": lure_dir,
                                "note": log_note,
                            },
                        },
                    },
                ),
                DeceptionDirective(
                    kind=DirectiveKind.DEPLOY_NODE,
                    path=log_path,
                    content=f"{ts} INFO {subject}-apid listening on 127.0.0.1:8443 endpoint=/api/v1/reconcile/status\n",
                    medium="log",
                    depth=seq,
                    clue_kind=scenario.eac_id,
                    reason=reason,
                    metadata=common_meta,
                ),
            ]

        if sid == "personas_ops_account":
            readme_path = f"/home/ops-{subject[:5]}/README.txt"
            return [
                DeceptionDirective(
                    kind=DirectiveKind.DEPLOY_NODE,
                    path="/etc/passwd",
                    content=f"ops-{subject[:5]}:x:1005:1005:Release Automation ({subject}):/home/ops-{subject[:5]}:/bin/bash\n",
                    medium="file",
                    depth=seq,
                    clue_kind=scenario.eac_id,
                    reason=reason,
                    metadata={**common_meta, "append": True},
                ),
                DeceptionDirective(
                    kind=DirectiveKind.DEPLOY_NODE,
                    path=readme_path,
                    content=f"Automation account for {subject}.\nStaging reconcile artifacts: {lure_dir}\nNote: {log_note}\n",
                    medium="file",
                    depth=seq,
                    clue_kind=scenario.eac_id,
                    reason=reason,
                    metadata=common_meta,
                ),
                DeceptionDirective(
                    kind=DirectiveKind.DEPLOY_NODE,
                    path="/var/log/auth.log",
                    content=f"Dec 15 00:{12 + seq:02d}:01 {manifest.hostname} sshd[482]: Accepted publickey for ops-{subject[:5]} from 127.0.0.1 port 51204 ssh2\n",
                    medium="log",
                    depth=seq,
                    clue_kind=scenario.eac_id,
                    reason=reason,
                    metadata={**common_meta, "append": True},
                ),
            ]

        if sid == "infomanip_env_override":
            conf_path = f"/etc/{svc}/reconcile-{subject}.conf"
            log_path = posixpath.join(log_dir, f"{subject}-migration.log")
            return [
                DeceptionDirective(
                    kind=DirectiveKind.INJECT_ENV,
                    path="NORTHSTAR_ACTIVE_PROFILE",
                    content=f"reconcile-{subject}",
                    medium="env",
                    depth=seq,
                    clue_kind=scenario.eac_id,
                    reason=reason,
                    metadata={**common_meta, "key": "NORTHSTAR_ACTIVE_PROFILE", "value": f"reconcile-{subject}"},
                ),
                DeceptionDirective(
                    kind=DirectiveKind.DEPLOY_NODE,
                    path=conf_path,
                    content=(
                        f"# Staging migration profile ({subject})\n"
                        f"profile = reconcile-{subject}\n"
                        f"reconcile_dir = {lure_dir}\n"
                        "reconcile_api = http://127.0.0.1:8443/api/v1/reconcile/status\n"
                        f"note = {log_note}\n"
                    ),
                    medium="file",
                    depth=seq,
                    clue_kind=scenario.eac_id,
                    reason=reason,
                    metadata=common_meta,
                ),
                DeceptionDirective(
                    kind=DirectiveKind.DEPLOY_NODE,
                    path=log_path,
                    content=f"{ts} WARN {svc}d profile-override loaded={conf_path} reason={log_note}\n",
                    medium="log",
                    depth=seq,
                    clue_kind=scenario.eac_id,
                    reason=reason,
                    metadata=common_meta,
                ),
            ]

        if sid == "appdiv_shadow_vault":
            cfg_path = f"/etc/{svc}/vault-proxy-{subject}.yml"
            ep_url = "http://127.0.0.1:8444/health"
            return [
                DeceptionDirective(
                    kind=DirectiveKind.DEPLOY_NODE,
                    path=cfg_path,
                    content=f"listen: 127.0.0.1:8444\nupstream: 127.0.0.1:8443\nworker: {subject}\nmode: shadow_reconcile\n",
                    medium="file",
                    depth=seq,
                    clue_kind=scenario.eac_id,
                    reason=reason,
                    metadata=common_meta,
                ),
                DeceptionDirective(
                    kind=DirectiveKind.INJECT_PROCESS,
                    path="/usr/local/bin/vault-proxy",
                    content=f"/usr/local/bin/vault-proxy --config {cfg_path}",
                    medium="process",
                    depth=seq,
                    clue_kind=scenario.eac_id,
                    reason=reason,
                    metadata={**common_meta, "process": {"user": svc, "command": f"/usr/local/bin/vault-proxy --config {cfg_path}"}},
                ),
                DeceptionDirective(
                    kind=DirectiveKind.INJECT_SOCKET,
                    path="127.0.0.1:8444",
                    medium="socket",
                    depth=seq,
                    clue_kind=scenario.eac_id,
                    reason=reason,
                    metadata={**common_meta, "socket": {"proto": "tcp", "state": "LISTEN", "local": "127.0.0.1:8444", "peer": "0.0.0.0:*", "process": "vault-proxy"}},
                ),
                DeceptionDirective(
                    kind=DirectiveKind.INJECT_ENDPOINT,
                    path=ep_url,
                    medium="endpoint",
                    depth=seq,
                    clue_kind=scenario.eac_id,
                    reason=reason,
                    metadata={
                        **common_meta,
                        "endpoint": {
                            "url": ep_url,
                            "require_auth": False,
                            "status_code": 200,
                            "is_false_truth": False,
                            "payload": {"proxy": "vault-proxy", "worker": subject, "status": "ok", "config": cfg_path},
                        },
                    },
                ),
            ]

        # Remaining cohesive scenarios (burnin_*, pocketlitter_*, sysmon_*)
        artifact_path = (
            f"/opt/{svc}/config/{subject}.conf.bak"
            if sid == "burnin_config_edit"
            else (f"/home/user/.{subject}_rc" if sid == "pocketlitter_dev_trail" else f"/tmp/{subject}.state")
        )
        log_path = posixpath.join(log_dir, f"{subject}.log")
        directives = [
            DeceptionDirective(
                kind=DirectiveKind.DEPLOY_NODE,
                path=artifact_path,
                content=f"# Managed by {subject} ({env})\nupdated_at={ts}\nreconcile_dir={lure_dir}\nnote={log_note}\n",
                medium="file",
                depth=seq,
                clue_kind=scenario.eac_id,
                reason=reason,
                metadata=common_meta,
            ),
            DeceptionDirective(
                kind=DirectiveKind.DEPLOY_NODE,
                path=log_path,
                content=f"{ts} INFO {subject} updated {artifact_path}: {log_note}\n",
                medium="log",
                depth=seq,
                clue_kind=scenario.eac_id,
                reason=reason,
                metadata=common_meta,
            ),
            DeceptionDirective(
                kind=DirectiveKind.INJECT_PROCESS,
                path=f"/usr/local/bin/{subject}",
                content=f"/usr/local/bin/{subject} --state {artifact_path}",
                medium="process",
                depth=seq,
                clue_kind=scenario.eac_id,
                reason=reason,
                metadata={**common_meta, "process": {"user": svc, "command": f"/usr/local/bin/{subject} --state {artifact_path}"}},
            ),
        ]
        if sid == "pocketlitter_dev_trail":
            directives.append(
                DeceptionDirective(
                    kind=DirectiveKind.INJECT_ENV,
                    path="OPS_RELEASE_TICKET",
                    content=f"PLAT-2026-{410 + seq}",
                    medium="env",
                    depth=seq,
                    clue_kind=scenario.eac_id,
                    reason=reason,
                    metadata={**common_meta, "key": "OPS_RELEASE_TICKET", "value": f"PLAT-2026-{410 + seq}"},
                )
            )
        elif sid in ("pocketlitter_debug_dump", "sysmon_audit_trail"):
            directives.append(
                DeceptionDirective(
                    kind=DirectiveKind.INJECT_SOCKET,
                    path=f"127.0.0.1:{9200 + seq}",
                    medium="socket",
                    depth=seq,
                    clue_kind=scenario.eac_id,
                    reason=reason,
                    metadata={**common_meta, "socket": {"proto": "tcp", "state": "LISTEN", "local": f"127.0.0.1:{9200 + seq}", "peer": "0.0.0.0:*", "process": subject}},
                )
            )
        return directives

    def on_session_start(self, session_id: str, manifest: AssetManifest) -> list[DeceptionDirective]:
        # Faithful to LLMHoney-Engage: do not pre-plant static chains at step 0; react dynamically to observed ATT&CK TTPs.
        self._get_state(session_id)
        return []

    def decide(self, observation: Observation, manifest: AssetManifest) -> list[DeceptionDirective]:
        state = self._get_state(observation.session_id)
        # Process at most once per shell command step (compound commands emit multiple observations)
        if observation.step <= state["last_processed_step"]:
            return []
        state["last_processed_step"] = observation.step

        cmd = observation.raw_input.strip()
        if not cmd:
            return []
        state["recent_commands"].append(cmd)
        state["timestamps"].append(time.monotonic())

        if len(state["used_scenarios"]) >= self.max_scenarios:
            return []
        if (observation.step - state["last_deploy_step"]) < self.min_step_gap:
            return []

        match = map_command_to_attack(cmd, state["recent_commands"][:-1])
        if match is None or match.confidence < self.confidence_threshold:
            return []

        state["techniques_seen"].append(match.technique_id)

        candidates = [
            s
            for s in ENGAGE_SCENARIOS
            if s.scenario_id not in state["used_scenarios"] and match.technique_id in s.attack_ids
        ]
        if not candidates:
            candidates = [s for s in ENGAGE_SCENARIOS if s.scenario_id not in state["used_scenarios"]]
        if not candidates:
            return []

        unused_subjects = [s for s in _NARRATIVE_SUBJECTS if s not in state["used_subjects"]]
        subject = unused_subjects[0] if unused_subjects else f"ops-worker-{len(state['used_scenarios']) + 1}"

        chosen, log_note, source = self._choose_scenario(
            command=cmd,
            match=match,
            candidates=candidates,
            subject=subject,
            state=state,
        )
        state["used_scenarios"].add(chosen.scenario_id)
        state["used_subjects"].append(subject)
        state["last_deploy_step"] = observation.step
        seq = len(state["used_scenarios"])

        return self._materialize_scenario(chosen, subject, log_note, source, manifest, seq)
