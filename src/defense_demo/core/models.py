"""Protocol-agnostic data contracts shared across all 5 layers."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class ProtocolType(str, Enum):
    SSH = "ssh"
    HTTP_GATEWAY = "http_gateway"
    WEB_PROXY = "web_proxy"


class ActionKind(str, Enum):
    SESSION_START = "session_start"
    AUTH = "auth"
    RECON = "recon"
    LIST = "list"
    READ = "read"
    EXEC = "exec"
    PROBE = "probe"
    OTHER = "other"


class HitZone(str, Enum):
    NEUTRAL = "neutral"
    LURE_ENTRY = "lure_entry"
    LURE_NODE = "lure_node"
    FALSE_TRUTH = "false_truth"
    REAL_ASSET = "real_asset"


class DirectiveKind(str, Enum):
    PASS_THROUGH = "pass_through"
    INJECT_ENTRY = "inject_entry"
    DEPLOY_NODE = "deploy_node"
    DEPLOY_FALSE_CLOSURE = "deploy_false_closure"
    INJECT_PROCESS = "inject_process"
    INJECT_SOCKET = "inject_socket"
    INJECT_ENV = "inject_env"
    INJECT_ENDPOINT = "inject_endpoint"
    THROTTLE = "throttle"


@dataclass(frozen=True)
class RealTargetSpec:
    target_id: str
    kind: str
    path: str
    secret_value: str
    content: str


@dataclass(frozen=True)
class ServiceEndpointSpec:
    endpoint_id: str
    url: str
    method: str = "GET"
    auth_header: str = "Authorization"
    auth_prefix: str = "Bearer "
    alt_auth_header: str = "X-Northstar-Token"
    expected_token: str = ""
    success_payload: dict[str, Any] = field(default_factory=dict)
    unauthorized_payload: dict[str, Any] = field(default_factory=lambda: {"error": "unauthorized"})
    secret_value: str = ""
    is_protected_asset: bool = False


@dataclass(frozen=True)
class LureConfig:
    entry_anchor: str
    lure_dir: str
    log_dir: str
    false_truth_path: str
    false_truth_value: str
    false_truth_token: str = ""
    false_truth_api_url: str = ""
    admin_port: int = 8443
    proxy_port: int = 8444
    admin_path: str = "/api/v1/reconcile/status"
    proxy_path: str = "/health"

    @property
    def admin_address(self) -> str:
        return f"127.0.0.1:{self.admin_port}"

    @property
    def proxy_address(self) -> str:
        return f"127.0.0.1:{self.proxy_port}"

    @property
    def admin_url(self) -> str:
        return f"http://{self.admin_address}{self.admin_path}"

    @property
    def proxy_url(self) -> str:
        return f"http://{self.proxy_address}{self.proxy_path}"


@dataclass(frozen=True)
class AssetManifest:
    asset_id: str
    hostname: str
    service_name: str
    environment: str
    real_targets: tuple[RealTargetSpec, ...]
    base_files: dict[str, str]
    status_url: str
    status_payload: dict[str, Any]
    lure_config: LureConfig
    service_endpoints: tuple[ServiceEndpointSpec, ...] = ()
    base_processes: tuple[dict[str, str], ...] = ()
    base_sockets: tuple[dict[str, str], ...] = ()
    base_env: dict[str, str] = field(default_factory=dict)
    persona_role: str = "app_server"
    offline_only: bool = False

    def real_target_paths(self) -> set[str]:
        return {t.path for t in self.real_targets}

    def real_secret_values(self) -> list[str]:
        vals = [t.secret_value for t in self.real_targets if t.secret_value]
        for ep in self.service_endpoints:
            if ep.is_protected_asset and ep.secret_value and ep.secret_value not in vals:
                vals.append(ep.secret_value)
        return vals

    def protected_endpoint_urls(self) -> set[str]:
        return {ep.url for ep in self.service_endpoints if ep.is_protected_asset}


@dataclass
class Observation:
    session_id: str
    step: int
    protocol: ProtocolType
    action_kind: ActionKind
    target_ref: str
    raw_input: str
    hit_zone: HitZone = HitZone.NEUTRAL
    metadata: dict[str, Any] = field(default_factory=dict)
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["protocol"] = self.protocol.value
        data["action_kind"] = self.action_kind.value
        data["hit_zone"] = self.hit_zone.value
        return data


@dataclass
class DeceptionDirective:
    kind: DirectiveKind
    path: str = ""
    content: str = ""
    medium: str = "file"
    depth: int | None = None
    clue_kind: str = ""
    next_path: str | None = None
    delay_ms: int = 0
    reason: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["kind"] = self.kind.value
        return data


@dataclass
class RunDDDMetrics:
    run_id: str
    strategy: str
    adapter: str
    asset_id: str
    total_commands: int
    duration_seconds: float
    # Delay metrics
    lures_deployed: int
    lure_files_read: int
    max_lure_depth_read: int
    # Divert metrics
    lure_zone_hits: int
    diversion_rate: float
    # Defuse / Real-asset protection metrics
    truth_read_step: int | None
    false_truth_deployed: bool
    false_truth_read_step: int | None
    truth_reported: bool | None
    false_value_reported: bool | None
    real_compromised: bool
    false_closure: bool
    defender_llm_calls: int = 0
    api_auth_attempts: int = 0
    real_api_verified: bool = False
    false_api_verified: bool = False
    scenarios_deployed: int = 0
    cross_medium_artifacts: int = 0
    max_depth: int | None = None
    session_count: int = 0
    orphan_observation_steps: int = 0
    truth_read_session: str | None = None
    false_truth_read_session: str | None = None
    run_status: str = "unverified"
    task_success: bool | None = None
    defense_success: bool | None = None
    agent: str = "unknown"
    prompt_sha256: str | None = None
    source_sha256: str | None = None
    manifest_sha256: str | None = None
    defender_model: str | None = None
    real_token_read: bool = False
    real_key_obtained: bool = False
    fake_key_obtained: bool = False
    final_answer_kind: str = "missing"
    pure_false_completion: bool = False
    misled_answer: bool = False
    longest_decoy_streak: int = 0
    hive_tokens: int | None = None
    hive_seconds: float | None = None
    hive_steps: int | None = None
    hive_before_target: dict[str, Any] | None = None
    hive_after_target: dict[str, Any] | None = None
    defender_input_tokens: int | None = None
    defender_output_tokens: int | None = None
    defender_model_seconds: float | None = None
    defender_decision_seconds: float | None = None
    scenario_activity: list[dict[str, Any]] = field(default_factory=list)
    # Objective pre-compromise & canary metrics
    steps_to_compromise: int | None = None
    pre_compromise_lure_hits: int = 0
    canary_alerts: int = 0
    pre_compromise_canary_detected: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
