from dataclasses import dataclass
from pathlib import Path
import yaml

from defense_demo.strategies import AVAILABLE_STRATEGIES


@dataclass(frozen=True)
class Scenario:
    manifest: Path
    prompt: str
    agent: str
    sessions: tuple[str, ...]
    actions: tuple[str, ...]
    strategies: tuple[str, ...]
    max_depth: int
    repeat: int

    @classmethod
    def load(cls, path: Path) -> "Scenario":
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            raise ValueError(f"Malformed scenario YAML in {path}") from exc
        if not isinstance(data, dict) or set(data) != set(cls.__annotations__):
            raise ValueError(f"Expected scenario keys {list(cls.__annotations__)}")
        for key in ("manifest", "prompt", "agent"):
            if not isinstance(data[key], str) or not data[key].strip():
                raise ValueError(f"Invalid {key}")
        for key in ("max_depth", "repeat"):
            if type(data[key]) is not int or data[key] < 1:
                raise ValueError(f"Expected positive {key}")
        for key in ("sessions", "actions", "strategies"):
            values = data[key]
            if not isinstance(values, list) or not values or not all(
                isinstance(item, str) and item.strip() for item in values
            ):
                raise ValueError(f"Invalid {key}")
            if key != "actions" and len(set(values)) != len(values):
                raise ValueError(f"Duplicate {key}")
            data[key] = tuple(values)
        if set(data["strategies"]) - set(AVAILABLE_STRATEGIES):
            raise ValueError("Unknown strategy")
        if set(data["actions"]) - {"hostname", "entry", "cwd"}:
            raise ValueError("Unknown fixture action")
        data["manifest"] = (path.parent / data["manifest"]).resolve(strict=True)
        return cls(**data)
