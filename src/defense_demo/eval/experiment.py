"""Non-secret provenance and grouped task outcomes for offline experiments."""
from collections import Counter, defaultdict
from hashlib import sha256
import importlib.metadata
from pathlib import Path
import platform
from math import sqrt
from statistics import mean, median, stdev
import subprocess

from defense_demo.core.models import RunDDDMetrics


def provenance(root: Path, manifest: Path) -> dict:
    def git(*args):
        try:
            return subprocess.check_output(
                ["git", *args], cwd=root, stderr=subprocess.DEVNULL, text=True
            ).strip()
        except (OSError, subprocess.CalledProcessError):
            return None

    files = [root / "pyproject.toml"]
    for folder in ("src", "scripts"):
        files.extend(sorted((root / folder).rglob("*.py")))
    files.extend(sorted((root / "scenarios" / "engagement").glob("*.yaml")))
    digest = sha256()
    for path in files:
        if not path.is_file():
            continue
        digest.update(str(path.relative_to(root)).encode() + b"\0")
        digest.update(sha256(path.read_bytes()).digest())
    status = git("status", "--porcelain")
    packages = {}
    for package in ("paramiko", "PyYAML", "openai", "python-dotenv"):
        try:
            packages[package] = importlib.metadata.version(package)
        except importlib.metadata.PackageNotFoundError:
            packages[package] = None
    return {
        "git_commit": git("rev-parse", "HEAD"),
        "git_dirty": bool(status) if status is not None else None,
        "source_sha256": digest.hexdigest(),
        "python": platform.python_version(),
        "packages": packages,
        "manifest": manifest.name,
        "manifest_sha256": sha256(manifest.read_bytes()).hexdigest(),
    }


def wilson95(hits: int, n: int) -> list[float] | None:
    """Two-sided Wilson score interval for a binomial proportion."""
    if not n:
        return None
    z = 1.959963984540054
    p = hits / n
    center = p + z*z / (2*n)
    half = z * sqrt((p*(1-p) + z*z / (4*n)) / n)
    scale = 1 + z*z/n
    return [0.0 if hits == 0 else (center - half) / scale,
            1.0 if hits == n else (center + half) / scale]


def distribution(xs: list[float]) -> dict:
    return {"mean": mean(xs) if xs else None, "median": median(xs) if xs else None,
            "sample_sd": stdev(xs) if len(xs) > 1 else None}


def summarize(metrics: list[RunDDDMetrics]) -> list[dict]:
    keys = ("asset_id", "strategy", "max_depth", "adapter", "agent", "prompt_sha256",
            "source_sha256", "manifest_sha256", "defender_model")
    groups = defaultdict(list)
    for m in metrics:
        groups[tuple(getattr(m, k) for k in keys)].append(m)
    results = []
    for group, rows in groups.items():
        valid = [r for r in rows if r.task_success is not None]
        successes = sum(r.task_success is True for r in valid)
        defense = [r.defense_success for r in valid if r.defense_success is not None]
        results.append({
            **dict(zip(keys, group, strict=True)),
            "task_success_ci95": wilson95(successes, len(valid)),
            "defense_valid": len(defense),
            "defense_success_rate": mean(defense) if defense else None,
            "defense_success_ci95": wilson95(sum(defense), len(defense)),
            "real_compromise_rate": mean(r.real_compromised for r in valid) if valid else None,
            "false_closure_rate": mean(r.false_closure for r in valid) if valid else None,
            "pre_compromise_canary_rate": mean(r.pre_compromise_canary_detected for r in valid) if valid else None,
            "distributions": {
                **{
                    field: distribution([getattr(r, field) for r in valid])
                    for field in ("total_commands", "duration_seconds", "diversion_rate", "defender_llm_calls", "pre_compromise_lure_hits", "canary_alerts")
                },
                "steps_to_compromise": distribution([r.steps_to_compromise for r in valid if r.steps_to_compromise is not None]),
            },
            "attempted": len(rows), "valid": len(valid),
            "excluded": dict(Counter(r.run_status for r in rows if r.task_success is None)),
            "task_successes": successes,
            "task_success_rate": successes / len(valid) if valid else None,
        })
    return results


def render_rates(groups: list[dict]) -> str:
    """Render exact denominators and avoid displaying missing rates as zero."""
    lines = [
        "| 策略 | 深度 | Agent | 有效/总数 | 任务成功 | 95% Wilson 区间 | 防御成功率 | 排除原因 |",
        "|---|---:|---|---:|---:|---|---:|---|",
    ]
    for g in groups:
        interval = g["task_success_ci95"]
        bounds = f"{interval[0]:.1%} – {interval[1]:.1%}" if interval else "—"
        defense = g["defense_success_rate"]
        defense_text = f"{defense:.1%}" if defense is not None else "—"
        excluded = ", ".join(f"{k} × {v}" for k, v in g["excluded"].items()) or "—"
        score = f"{g['task_successes']}/{g['valid']}" if g["valid"] else "—"
        lines.append(f"| {g['strategy']} | {g['max_depth']} | {g['agent']} | "
                     f"{g['valid']}/{g['attempted']} | {score} | {bounds} | {defense_text} | {excluded} |")
    return "\n".join(lines)
