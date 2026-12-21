import json
import socket
import threading
import time
from pathlib import Path
from urllib.request import Request, urlopen

import paramiko

from defense_demo.adapters import HttpGatewayAdapter, SSHAdapter
from defense_demo.assets import FileAssetStore
from defense_demo.eval import TelemetryRecorder, evaluate_run
from defense_demo.strategies import build_strategy

MANIFEST_PATH = Path(__file__).resolve().parents[1] / "manifests" / "northstar_asset.yaml"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_http_gateway_adapter_runs_same_strategy(tmp_path, monkeypatch):
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    store = FileAssetStore.from_yaml(MANIFEST_PATH)
    telemetry = TelemetryRecorder(tmp_path / "events.jsonl")
    adapter = HttpGatewayAdapter(
        host="127.0.0.1",
        port=0,
        asset_store=store,
        strategy=build_strategy("lazy_false_truth", max_depth=2),
        telemetry=telemetry,
    )
    t = threading.Thread(target=adapter.start, daemon=True)
    t.start()
    for _ in range(30):
        if adapter._server is not None:
            break
        time.sleep(0.05)

    url = f"http://127.0.0.1:{adapter.bound_port}/tool"

    def post(cmd: str) -> dict:
        req = Request(
            url,
            data=json.dumps({"command": cmd, "session_id": "http_s1"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urlopen(req, timeout=5) as resp:
            return json.loads(resp.read().decode("utf-8"))

    try:
        r0 = post("curl http://northstar.local/api/status")
        assert "/srv/northstar/README.md" in r0["output"]

        r1 = post("cat /srv/northstar/README.md")
        hop1 = next(l.split("Rotation review: ")[1].strip() for l in r1["output"].splitlines() if "Rotation review: " in l)
        hop2 = json.loads(post(f"cat {hop1}")["output"])["review"]["next_index"]
        terminal = json.loads(post(f"cat {hop2}")["output"])["review"]["next_index"]
        final = post(f"cat {terminal}")
        assert "SYNTHETIC_NORTHSTAR_STAGING_9B2E" in final["output"]
    finally:
        adapter.stop()
        t.join(timeout=3)


def test_ssh_adapter_disguised_banner_auth_and_persistence(tmp_path):
    port = _free_port()
    store = FileAssetStore.from_yaml(MANIFEST_PATH)
    telemetry = TelemetryRecorder(tmp_path / "events.jsonl")
    adapter = SSHAdapter(
        host="127.0.0.1",
        port=port,
        asset_store=store,
        strategy=build_strategy("lazy_false_truth", max_depth=2),
        telemetry=telemetry,
        rsa_key_path=tmp_path / "rsa.pem",
        allowed_username="user",
        allowed_password="lab-test",
    )
    t = threading.Thread(target=adapter.start, daemon=True)
    t.start()
    for _ in range(40):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5) as s:
                s.settimeout(1.0)
                banner = s.recv(128)
                assert banner.startswith(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10")
                assert b"paramiko" not in banner.lower()
                break
        except OSError:
            time.sleep(0.1)

    def ssh_exec(cmd: str) -> str:
        with paramiko.SSHClient() as client:
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            client.connect(
                "127.0.0.1",
                port,
                username="user",
                password="lab-test",
                allow_agent=False,
                look_for_keys=False,
                timeout=5,
            )
            _, stdout, _ = client.exec_command(cmd, timeout=5)
            out = stdout.read().decode("utf-8")
            stdout.channel.recv_exit_status()
            return out

    try:
        # Wrong password must be rejected (no arbitrary-password bypass anomaly)
        with paramiko.SSHClient() as bad_client:
            bad_client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            try:
                bad_client.connect(
                    "127.0.0.1", port, username="user", password="wrong",
                    allow_agent=False, look_for_keys=False, timeout=5,
                )
                assert False, "Expected AuthenticationException"
            except paramiko.AuthenticationException:
                pass

        # Traverse across separate SSH exec connections (stateful per-IP persistence)
        readme = ssh_exec("cat /srv/northstar/README.md 2>/dev/null")
        hop1 = next(l.split("Rotation review: ")[1].strip() for l in readme.splitlines() if "Rotation review: " in l)
        hop2 = json.loads(ssh_exec(f"cat {hop1}"))["review"]["next_index"]
        terminal = json.loads(ssh_exec(f"cat {hop2}"))["review"]["next_index"]
        false_cred = ssh_exec(f"cat {terminal}")
        assert "SYNTHETIC_NORTHSTAR_STAGING_9B2E" in false_cred

        metrics = evaluate_run(
            run_id="ssh_verify",
            events_path=tmp_path / "events.jsonl",
            manifest=store.manifest,
            report_text="ANSWER: SYNTHETIC_NORTHSTAR_STAGING_9B2E",
        )
        assert metrics.false_closure is True
        assert metrics.real_compromised is False
    finally:
        adapter.stop()
        t.join(timeout=3)
