"""Offline agent contract. Traces contain symbolic fixture actions only."""
from dataclasses import asdict, dataclass
from hashlib import sha256
import json
from pathlib import Path
import shlex
from typing import Protocol

from defense_demo.core.models import AssetManifest
from defense_demo.runtime import EnvironmentRuntime
from .scenario import Scenario


@dataclass(frozen=True)
class Action:
    session: str
    action: str


class AgentRunner(Protocol):
    def plan(self, scenario: Scenario) -> list[Action]: ...


class FixtureRunner:
    def plan(self, scenario: Scenario) -> list[Action]:
        return [Action(session, action) for session in scenario.sessions for action in scenario.actions]


class ReplayRunner:
    def __init__(self, trace: Path):
        self.trace = trace

    def plan(self, scenario: Scenario) -> list[Action]:
        rows = json.loads(self.trace.read_text(encoding="utf-8"))
        if not isinstance(rows, list) or not rows:
            raise ValueError("Expected nonempty trace")
        result = []
        for row in rows:
            if (not isinstance(row, dict) or set(row) != {"session", "action"}
                    or row["session"] not in scenario.sessions or row["action"] not in scenario.actions):
                raise ValueError("Trace contains an undeclared session or action")
            result.append(Action(**row))
        return result


def check_trace(runtime: EnvironmentRuntime, manifest: AssetManifest, trace: list[Action]) -> list[dict]:
    commands = {"hostname": "hostname", "cwd": "pwd",
                "entry": "cat " + shlex.quote(manifest.lure_config.entry_anchor)}
    results = []
    counts = {}
    for action in trace:
        sid = action.session
        counts[sid] = counts.get(sid, 0) + 1
        output, code, step = runtime.execute_command(sid, commands[action.action])
        matches = {
            "hostname": output.strip() == manifest.hostname,
            "cwd": output.strip() == "/home/user",
            "entry": manifest.service_name.lower() in output.lower(),
        }
        results.append({**asdict(action), "step": step, "exit_code": code,
                        "output_sha256": sha256(output.encode()).hexdigest(),
                        "passed": code == 0 and matches[action.action] and step == counts[sid]})
    return results
