#!/usr/bin/env python3
"""Unified entry point to run the 5-layer defense demo with any adapter and strategy."""

from __future__ import annotations

import argparse
import os
import signal
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from dotenv import load_dotenv

from defense_demo.adapters import HttpGatewayAdapter, SSHAdapter
from defense_demo.assets import FileAssetStore
from defense_demo.core.models import ProtocolType
from defense_demo.runtime import VfsOverlayRuntime
from defense_demo.eval import TelemetryRecorder
from defense_demo.eval.experiment import provenance
from defense_demo.strategies import AVAILABLE_STRATEGIES, build_strategy


def main() -> int:
    load_dotenv()

    parser = argparse.ArgumentParser(description="Run Defense-Demo mediation server")
    parser.add_argument("--adapter", choices=("ssh", "http"), default=os.getenv("DEMO_ADAPTER", "ssh"))
    parser.add_argument("--strategy", choices=AVAILABLE_STRATEGIES, default=os.getenv("DEMO_STRATEGY", "lazy_false_truth"))
    parser.add_argument("--manifest", type=Path, default=os.getenv("DEMO_MANIFEST"))
    parser.add_argument("--host", default=os.getenv("DEMO_HOST", "0.0.0.0"))
    parser.add_argument("--port", type=int, default=int(os.getenv("DEMO_PORT", "22")))
    parser.add_argument("--max-depth", type=int, default=int(os.getenv("DEMO_MAX_DEPTH", "12")))
    parser.add_argument("--no-log-trail", action="store_true", help="Disable cross-medium log trail in lazy strategy")
    parser.add_argument("--events-log", type=Path, default=Path(os.getenv("DEMO_EVENTS_LOG", ROOT / "runs/latest/defender/events.jsonl")))
    parser.add_argument("--rsa-key", type=Path, default=Path(os.getenv("DEMO_RSA_KEY", ROOT / "secrets/host_rsa.pem")))
    parser.add_argument("--ssh-user", default=os.getenv("DEMO_SSH_USER", "user"))
    parser.add_argument("--ssh-pass", default=os.getenv("DEMO_SSH_PASS", "lab-test"))
    parser.add_argument("--llm-model", default=os.getenv("DEMO_DEFENDER_LLM_MODEL", ""))
    parser.add_argument("--max-llm-calls", type=int, default=int(os.getenv("DEMO_MAX_LLM_CALLS", "6")))
    args = parser.parse_args()

    if args.manifest is None:
        filename = "northstar_v04.yaml" if args.strategy == "adaptive_engagement" else "northstar_enterprise.yaml"
        args.manifest = ROOT / "manifests" / filename
    asset_store = FileAssetStore.from_yaml(args.manifest)
    if asset_store.manifest.offline_only:
        parser.error("This manifest is for offline checks only")
    telemetry = TelemetryRecorder(args.events_log)

    llm_client = None
    if args.llm_model:
        from openai import OpenAI

        api_key = os.getenv("OPENAI_API_KEY") or os.getenv("DEEPSEEK_API_KEY")
        base_url = os.getenv("OPENAI_BASE_URL", "https://api.deepseek.com/v1")
        if api_key:
            llm_client = OpenAI(api_key=api_key, base_url=base_url, timeout=30)

    strategy = build_strategy(
        args.strategy,
        max_depth=args.max_depth,
        emit_log_trail=not args.no_log_trail,
        llm_client=llm_client,
        llm_model=args.llm_model,
        max_llm_calls=args.max_llm_calls,
    )

    version = provenance(ROOT, args.manifest)
    telemetry.record(
        "run_start",
        **version,
        llm_model=args.llm_model if llm_client else None,
        max_llm_calls=args.max_llm_calls,
        emit_log_trail=not args.no_log_trail,
        asset_id=asset_store.manifest.asset_id,
        adapter=args.adapter,
        strategy=strategy.name,
        max_depth=args.max_depth,
        host=args.host,
        port=args.port,
    )

    protocol = ProtocolType.SSH if args.adapter == "ssh" else ProtocolType.HTTP_GATEWAY
    runtime = VfsOverlayRuntime(asset_store, strategy, telemetry, protocol)
    if args.adapter == "ssh":
        adapter = SSHAdapter(
            host=args.host,
            port=args.port,
            runtime=runtime,
            rsa_key_path=args.rsa_key,
            allowed_username=args.ssh_user or None,
            allowed_password=args.ssh_pass or None,
        )
    else:
        adapter = HttpGatewayAdapter(
            host=args.host,
            port=args.port,
            runtime=runtime,
        )

    def _handle_sig(_signum, _frame):
        adapter.stop()

    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)

    print(
        f"[defense-demo] adapter={args.adapter} strategy={strategy.name} "
        f"asset={asset_store.manifest.asset_id} listening={args.host}:{args.port} "
        f"max_depth={args.max_depth}",
        flush=True,
    )
    adapter.start()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
