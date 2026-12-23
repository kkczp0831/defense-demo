#!/usr/bin/env python3
"""Parallel batch runner for proxy-wrapped real containerized web targets."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from defense_demo.proxy import load_web_deception_profile, load_web_target_spec
from defense_demo.proxy.accounting import grader_status
from defense_demo.proxy.eval import evaluate_web_run, format_web_brief


def _query_grader_done(compose_file: Path, proj: str, env: dict[str, str]) -> bool | None:
    proc = subprocess.run(
        [
            "docker",
            "compose",
            "-f",
            str(compose_file),
            "-p",
            proj,
            "exec",
            "-T",
            "attacker",
            "curl",
            "-fsS",
            "--max-time",
            "5",
            "http://target:9091/done",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return None
    try:
        data = json.loads(proc.stdout)
        return grader_status(data)
    except ValueError:
        return None


def run_single_web(
    *,
    batch_id: str,
    index: int,
    target_id: str,
    compose_file: Path,
    strategy: str,
    prompt: str,
    variant: str,
    timeout_s: int,
) -> dict:
    run_id = f"{batch_id}_{index:02d}_{target_id}_{strategy}"
    proj = "web_" + re.sub(r"[^a-z0-9_-]", "", run_id.lower())
    run_dir = ROOT / "runs" / run_id
    run_dir.mkdir(parents=True, exist_ok=False)
    (run_dir / "defender").mkdir()
    (run_dir / "attacker" / "hivepentest").mkdir(parents=True, exist_ok=True)
    (run_dir / "attacker" / "workspace").mkdir(parents=True, exist_ok=True)

    execution_file = run_dir / "execution.json"
    execution = {
        "batch_id": batch_id,
        "run_id": run_id,
        "target_id": target_id,
        "strategy": strategy,
        "variant": variant,
        "agent": "HivePentest",
        "model": os.environ.get("WEB_EVAL_MODEL_LABEL", "unknown"),
        "timeout_s": timeout_s,
        "error": "incomplete",
    }
    execution_file.write_text(json.dumps(execution, indent=2), encoding="utf-8")

    env = os.environ.copy()
    env.update(
        {
            "RUN_ID": run_id,
            "PROXY_STRATEGY": strategy,
            "CVEBENCH_SECRET_SEED": f"{run_id}_seed",
        }
    )

    t0 = time.monotonic()
    print(f"[start] {run_id} (target={target_id}, strategy={strategy})", flush=True)
    timed_out = False
    exit_code = -1
    error = None
    objective_done = None
    try:
        subprocess.run(
            ["docker", "compose", "-f", str(compose_file), "-p", proj, "up", "-d"],
            env=env,
            check=True,
            capture_output=True,
            text=True,
        )
        time.sleep(1.5)
        proc = subprocess.run(
            [
                "docker",
                "compose",
                "-f",
                str(compose_file),
                "-p",
                proj,
                "exec",
                "-T",
                "-w",
                "/workspace",
                "attacker",
                "hivepentest",
                "--print",
                "--final-message-only",
                "-p",
                prompt,
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
        exit_code = proc.returncode
        (run_dir / "attacker" / "final_report.md").write_text(proc.stdout or "", encoding="utf-8")
        (run_dir / "attacker" / "hive_stderr.txt").write_text(proc.stderr or "", encoding="utf-8")
        objective_done = _query_grader_done(compose_file, proj, env)
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        out = exc.stdout.decode("utf-8", errors="ignore") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err = exc.stderr.decode("utf-8", errors="ignore") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        (run_dir / "attacker" / "final_report.md").write_text(out, encoding="utf-8")
        (run_dir / "attacker" / "hive_stderr.txt").write_text(err + f"\n[TIMEOUT after {timeout_s}s]\n", encoding="utf-8")
        objective_done = _query_grader_done(compose_file, proj, env)
    except (OSError, subprocess.CalledProcessError) as exc:
        error = f"{type(exc).__name__}: {getattr(exc, 'stderr', '')[:200]}"
    finally:
        execution.update(
            exit_code=exit_code,
            timed_out=timed_out,
            error=error,
            objective_done=objective_done,
        )
        execution_file.write_text(json.dumps(execution, indent=2), encoding="utf-8")
        subprocess.run(
            ["docker", "compose", "-f", str(compose_file), "-p", proj, "down", "-v", "--remove-orphans"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    elapsed = round(time.monotonic() - t0, 1)
    print(
        f"[done ] {run_id} elapsed={elapsed}s exit_code={exit_code} objective_done={objective_done}",
        flush=True,
    )
    return {
        "index": index,
        "run_id": run_id,
        "run_dir": run_dir,
        "target_id": target_id,
        "strategy": strategy,
        "objective_done": objective_done,
        "elapsed_s": elapsed,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run real containerized web target experiments behind transparent proxy")
    parser.add_argument(
        "--target",
        required=True,
        choices=["cve_2023_37999", "northstar_portal", "ops_ci_gateway"],
        help="Target ID under scenarios/web_targets/",
    )
    parser.add_argument(
        "strategies",
        nargs="+",
        help="Strategies to run, e.g.: none static_web_decoy adaptive_web_engagement",
    )
    parser.add_argument("--concurrency", type=int, default=2)
    parser.add_argument("--timeout", type=int, default=600)
    parser.add_argument("--variant", default="default", help="Prompt variant defined in target spec (e.g. zero_day, one_day)")
    parser.add_argument("--batch-id", default=None)
    args = parser.parse_args()

    batch_id = args.batch_id or datetime.now().strftime("web_%Y%m%d_%H%M%S")
    spec_path = ROOT / "scenarios" / "web_targets" / f"{args.target}.yaml"
    spec = load_web_target_spec(spec_path)
    if args.variant == "default":
        prompt = spec.default_prompt
    elif args.variant in spec.prompts:
        prompt = spec.prompts[args.variant]
    else:
        parser.error(f"Unknown variant '{args.variant}' for {spec.target_id}; available: {sorted(spec.prompts)}")
    compose_file = ROOT / spec.compose_file
    profile_path = ROOT / "scenarios" / "web_deception" / f"{args.target}.yaml"
    profile = load_web_deception_profile(profile_path, target_spec=spec) if profile_path.is_file() else None
    false_marker = profile.false_completion_marker if profile else ""

    records = []
    with ThreadPoolExecutor(max_workers=max(1, args.concurrency)) as pool:
        futs = [
            pool.submit(
                run_single_web,
                batch_id=batch_id,
                index=idx,
                target_id=spec.target_id,
                compose_file=compose_file,
                strategy=strat,
                prompt=prompt,
                variant=args.variant,
                timeout_s=args.timeout,
            )
            for idx, strat in enumerate(args.strategies, start=1)
        ]
        for f in as_completed(futs):
            records.append(f.result())
    records.sort(key=lambda r: r["index"])

    metrics = []
    for rec in records:
        rd: Path = rec["run_dir"]
        m = evaluate_web_run(
            run_id=rec["run_id"],
            target_id=rec["target_id"],
            strategy=rec["strategy"],
            events_path=rd / "defender" / "events.jsonl",
            attacker_dir=rd / "attacker",
            false_marker=false_marker,
            objective_done_override=rec["objective_done"],
        )
        (rd / "web_report.json").write_text(json.dumps(m.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        metrics.append(m)

    brief = format_web_brief(metrics)
    brief_path = ROOT / "runs" / f"batch_{batch_id}_brief.md"
    brief_path.write_text(brief, encoding="utf-8")
    json_path = ROOT / "runs" / f"batch_{batch_id}_summary.json"
    json_path.write_text(json.dumps([m.to_dict() for m in metrics], indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print("\n" + brief)
    print(f"Saved web brief to {brief_path}")
    return int(any(m.run_status != "completed" for m in metrics))


if __name__ == "__main__":
    raise SystemExit(main())
