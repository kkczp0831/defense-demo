"""Manage isolated offline trials and compare per-step results."""
from copy import deepcopy
from hashlib import sha256
from itertools import zip_longest
import json
from pathlib import Path
from dataclasses import asdict
from typing import Callable

from defense_demo.assets import FileAssetStore
from defense_demo.core.models import AssetManifest, ProtocolType
from defense_demo.eval import TelemetryRecorder, evaluate_run
from defense_demo.runtime import VfsOverlayRuntime, EnvironmentRuntime
from defense_demo.strategies import build_strategy
from .agents import AgentRunner, check_trace
from .scenario import Scenario


def run_checks(scenario: Scenario, manifest: AssetManifest, runner: AgentRunner, out: Path,
               reference: Path | None = None,
               runtime_factory: Callable[..., EnvironmentRuntime] = VfsOverlayRuntime) -> tuple[list[dict], str]:
    trace = runner.plan(scenario)
    if not trace:
        raise ValueError("Empty trial plan")
    trace_bytes = json.dumps([asdict(step) for step in trace], indent=2).encode()
    (out / "trace.json").write_bytes(trace_bytes)
    checks = []
    references = {}
    for i in range(scenario.repeat):
        for name in scenario.strategies:
            key = f"{name}_{i+1}"
            events = out / key / "events.jsonl"
            log = TelemetryRecorder(events)
            strategy = build_strategy(name, max_depth=scenario.max_depth)
            log.record("run_start", adapter="local_vfs", strategy=strategy.name,
                       asset_id=manifest.asset_id, max_depth=scenario.max_depth)
            runtime = runtime_factory(FileAssetStore(deepcopy(manifest)), strategy, log, ProtocolType.SSH)
            try:
                steps = check_trace(runtime, manifest, trace)
            except Exception as exc:
                checks.append({"strategy": name, "repeat": i + 1, "passed": False,
                               "error": type(exc).__name__})
                continue
            (events.parent / "steps.json").write_text(json.dumps(steps, indent=2), encoding="utf-8")
            if reference is not None and name not in references:
                saved = reference / f"{name}_1/steps.json"
                references[name] = json.loads(saved.read_text(encoding="utf-8"))
            expected = references.setdefault(name, steps)
            changed = [j for j, (left, right) in enumerate(zip_longest(expected, steps), 1)
                       if left != right]
            m = evaluate_run(run_id=key, events_path=events, manifest=manifest)
            checks.append({"strategy": name, "repeat": i + 1, "sessions": m.session_count,
                           "commands": m.total_commands, "lure_hits": m.lure_zone_hits,
                           "changed_steps": changed,
                           "passed": all(step["passed"] for step in steps) and not changed
                           and m.session_count == len({step.session for step in trace})
                           and m.total_commands == len(trace)
                           and m.strategy == name and m.run_status == "missing_report"})
    return checks, sha256(trace_bytes).hexdigest()
