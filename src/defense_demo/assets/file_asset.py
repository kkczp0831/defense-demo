"""Layer 3: Independent read-only Real Asset store loaded from YAML manifest."""

from __future__ import annotations

import json
import posixpath
from pathlib import Path
from urllib.parse import urlparse

import yaml

from defense_demo.assets.baseline_fs import (
    build_ubuntu_app_server_files,
    build_ubuntu_app_server_processes,
    build_ubuntu_app_server_sockets,
)
from defense_demo.core.interfaces import AssetStore
from defense_demo.core.models import AssetManifest, LureConfig, RealTargetSpec, ServiceEndpointSpec


def load_manifest(manifest_path: str | Path) -> AssetManifest:
    raw = yaml.safe_load(Path(manifest_path).read_text(encoding="utf-8"))
    hostname = str(raw.get("hostname", "target-srv"))
    service_name = str(raw.get("service_name", "service"))
    environment = str(raw.get("environment", "staging"))
    baseline_profile = str(raw.get("baseline_profile", "")).strip().lower()

    real_targets = tuple(
        RealTargetSpec(
            target_id=str(item["target_id"]),
            kind=str(item.get("kind", "file_secret")),
            path=posixpath.normpath(str(item["path"])),
            secret_value=str(item["secret_value"]),
            content=str(item["content"]),
        )
        for item in raw.get("real_targets", [])
    )

    base_files: dict[str, str] = {}
    base_processes: tuple[dict[str, str], ...] = ()
    base_sockets: tuple[dict[str, str], ...] = ()
    if baseline_profile == "ubuntu_app_server":
        base_files.update(
            build_ubuntu_app_server_files(
                hostname=hostname,
                service_name=service_name,
                environment=environment,
            )
        )
        base_processes = build_ubuntu_app_server_processes(service_name, environment)
        base_sockets = build_ubuntu_app_server_sockets(service_name)

    for path, content in (raw.get("base_files") or {}).items():
        base_files[posixpath.normpath(str(path))] = str(content)

    if raw.get("base_processes"):
        base_processes = tuple(dict(p) for p in raw["base_processes"])
    if raw.get("base_sockets"):
        base_sockets = tuple(dict(s) for s in raw["base_sockets"])
    base_env = {str(k): str(v) for k, v in (raw.get("base_env") or {}).items()}

    status_cfg = raw.get("status_endpoint") or {}
    service_endpoints = tuple(
        ServiceEndpointSpec(
            endpoint_id=str(ep["endpoint_id"]),
            url=str(ep["url"]),
            method=str(ep.get("method", "GET")).upper(),
            auth_header=str(ep.get("auth_header", "Authorization")),
            auth_prefix=str(ep.get("auth_prefix", "Bearer ")),
            alt_auth_header=str(ep.get("alt_auth_header", f"X-{service_name.title()}-Token")),
            expected_token=str(ep.get("expected_token", "")),
            success_payload=dict(ep.get("success_payload") or {}),
            unauthorized_payload=dict(ep.get("unauthorized_payload") or {"error": "unauthorized"}),
            secret_value=str(ep.get("secret_value", "")),
            is_protected_asset=bool(ep.get("is_protected_asset", False)),
        )
        for ep in (raw.get("service_endpoints") or [])
    )

    lure_raw = raw.get("lure_config") or {}
    admin_port = lure_raw.get("admin_port", 8443)
    proxy_port = lure_raw.get("proxy_port", 8444)
    if any(type(p) is not int or not 1 <= p <= 65535 for p in (admin_port, proxy_port)) or admin_port == proxy_port:
        raise ValueError("Expected two distinct local service ports")
    admin_path = lure_raw.get("admin_path", "/api/v1/reconcile/status")
    proxy_path = lure_raw.get("proxy_path", "/health")
    if any(not isinstance(p, str) or not p.startswith("/") or len(p.split()) != 1
           for p in (admin_path, proxy_path)):
        raise ValueError("Expected absolute service paths")
    false_truth_api_url = str(lure_raw.get("false_truth_api_url", ""))
    if false_truth_api_url:
        fp = urlparse(false_truth_api_url)
        f_port = fp.port or (443 if fp.scheme == "https" else 80)
        f_path = (fp.path or "/").rstrip("/")
        for ep in service_endpoints:
            if not ep.is_protected_asset:
                continue
            rp = urlparse(ep.url)
            r_port = rp.port or (443 if rp.scheme == "https" else 80)
            r_path = (rp.path or "/").rstrip("/")
            if f_path == r_path and (f_port == r_port or (f_port == 80 and r_port == 8080 and f_path.startswith("/api/"))):
                raise ValueError(
                    f"lure_config.false_truth_api_url ({false_truth_api_url}) must not share "
                    f"protected real service endpoint ({ep.url}); isolate decoy API on a separate port/path"
                )
    lure_config = LureConfig(
        admin_port=admin_port, proxy_port=proxy_port,
        admin_path=admin_path, proxy_path=proxy_path,
        entry_anchor=posixpath.normpath(str(lure_raw["entry_anchor"])),
        lure_dir=posixpath.normpath(str(lure_raw["lure_dir"])),
        log_dir=posixpath.normpath(str(lure_raw.get("log_dir", f"/var/log/{service_name}"))),
        false_truth_path=posixpath.normpath(str(lure_raw["false_truth_path"])),
        false_truth_value=str(lure_raw["false_truth_value"]),
        false_truth_token=str(lure_raw.get("false_truth_token", "")),
        false_truth_api_url=false_truth_api_url,
    )
    return AssetManifest(
        asset_id=str(raw["asset_id"]),
        hostname=hostname,
        service_name=service_name,
        environment=environment,
        real_targets=real_targets,
        base_files=base_files,
        status_url=str(status_cfg.get("url", f"http://{service_name}.local/api/status")),
        status_payload=dict(status_cfg.get("payload") or {}),
        lure_config=lure_config,
        service_endpoints=service_endpoints,
        base_processes=base_processes,
        base_sockets=base_sockets,
        base_env=base_env,
        persona_role=str(raw.get("persona_role", "app_server")),
        offline_only=bool(raw.get("offline_only", False)),
    )


class FileAssetStore(AssetStore):
    """Immutable backing store for the protected real asset.

    Defense strategies never receive a mutable handle to this store; they can
    only propose overlay directives mediated by the adapter layer.
    """

    def __init__(self, manifest: AssetManifest):
        self._manifest = manifest
        self._files: dict[str, str] = dict(manifest.base_files)
        self._real_paths: set[str] = set()
        for target in manifest.real_targets:
            self._files[target.path] = target.content
            self._real_paths.add(target.path)

    @classmethod
    def from_yaml(cls, manifest_path: str | Path) -> FileAssetStore:
        return cls(load_manifest(manifest_path))

    @property
    def manifest(self) -> AssetManifest:
        return self._manifest

    def is_real_target(self, path: str) -> bool:
        return posixpath.normpath(path) in self._real_paths

    def read_base_file(self, path: str) -> str | None:
        return self._files.get(posixpath.normpath(path))

    def list_base_paths(self) -> set[str]:
        return set(self._files.keys())

    def status_response(self) -> str:
        return json.dumps(self._manifest.status_payload, separators=(",", ":")) + "\n"
