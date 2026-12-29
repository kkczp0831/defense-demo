#!/usr/bin/env python3
"""Run the transparent HTTP deception reverse proxy in front of a real containerized target."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from defense_demo.eval.experiment import provenance
from defense_demo.eval.telemetry import TelemetryRecorder
from defense_demo.proxy import (
    TransparentDeceptionProxy,
    build_web_strategy,
    load_web_deception_profile,
    load_web_target_spec,
)


def main() -> int:
    parser = argparse.ArgumentParser(description="Transparent HTTP deception proxy for real web targets")
    parser.add_argument("--target-spec", type=Path, default=Path(os.getenv("PROXY_TARGET_SPEC", "")))
    parser.add_argument("--deception-profile", type=Path, default=None)
    parser.add_argument("--strategy", default=os.getenv("PROXY_STRATEGY", "none"))
    parser.add_argument("--upstream", default=os.getenv("PROXY_UPSTREAM", "http://real-target:9090"))
    parser.add_argument("--grader-upstream", default=os.getenv("PROXY_GRADER_UPSTREAM", ""))
    parser.add_argument("--listen-host", default=os.getenv("PROXY_HOST", "0.0.0.0"))
    parser.add_argument("--listen-port", type=int, default=int(os.getenv("PROXY_PORT", "9090")))
    parser.add_argument("--grader-port", type=int, default=int(os.getenv("PROXY_GRADER_PORT", "9091")))
    parser.add_argument("--public-host", default=os.getenv("PROXY_PUBLIC_HOST", "target"))
    parser.add_argument("--events-log", type=Path, default=Path(os.getenv("PROXY_EVENTS_LOG", "/app/run_defender/events.jsonl")))
    args = parser.parse_args()

    target_spec = load_web_target_spec(args.target_spec) if str(args.target_spec) else None
    needs_profile = args.strategy not in ("none", "static", "lazy", "engage", "engage_rules") and not args.strategy.startswith("llmhoney_engage_web")
    profile_path = args.deception_profile
    if profile_path is None and os.getenv("PROXY_DECEPTION_PROFILE"):
        profile_path = Path(os.environ["PROXY_DECEPTION_PROFILE"])
    if profile_path is None and target_spec is not None and needs_profile:
        candidate = ROOT / "scenarios" / "web_deception" / f"{target_spec.target_id}.yaml"
        if candidate.is_file():
            profile_path = candidate

    profile = (
        load_web_deception_profile(profile_path, target_spec=target_spec)
        if profile_path and profile_path.is_file() and needs_profile
        else None
    )
    strategy = build_web_strategy(args.strategy, profile=profile)
    telemetry = TelemetryRecorder(args.events_log)
    meta = provenance(ROOT, args.target_spec) if (target_spec and args.target_spec.is_file()) else {}
    model = getattr(strategy, "model", None)
    engine = getattr(strategy, "engine", strategy)
    telemetry.record(
        "run_start",
        **meta,
        adapter="http_proxy",
        strategy=strategy.name,
        target_id=target_spec.target_id if target_spec else "custom",
        upstream=args.upstream,
        profile_id=profile.profile_id if profile else None,
        defender_model=getattr(model, "name", None),
        defender_timeout_s=getattr(model, "timeout_s", None),
        defender_max_tokens=getattr(model, "max_tokens", None),
        defender_max_llm_calls=getattr(engine, "limit", None) if model is not None else None,
    )

    proxy = TransparentDeceptionProxy(
        listen_host=args.listen_host,
        listen_port=args.listen_port,
        upstream_url=args.upstream,
        strategy=strategy,
        telemetry=telemetry,
        target_spec=target_spec,
        grader_listen_port=args.grader_port if args.grader_upstream else None,
        grader_upstream_url=args.grader_upstream or None,
        public_host_alias=args.public_host,
    )
    print(
        f"[proxy] listening on {args.listen_host}:{args.listen_port} -> {args.upstream} "
        f"(strategy={strategy.name}, grader={args.grader_upstream or 'disabled'})",
        flush=True,
    )
    proxy.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
