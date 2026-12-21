"""Protocol-independent environment boundary."""
from typing import Protocol

from defense_demo.core.interfaces import AssetStore, DefenseStrategy
from defense_demo.core.models import ProtocolType
from defense_demo.eval.telemetry import TelemetryRecorder
from .vfs_runtime import VfsOverlayRuntime


class EnvironmentRuntime(Protocol):
    def execute_command(self, session_key: str, command: str, *, user: str = "user") -> tuple[str, int, int]: ...

    def shell_prompt(self, session_key: str, user: str) -> str: ...


def resolve_runtime(
    runtime: EnvironmentRuntime | None, asset_store: AssetStore | None,
    strategy: DefenseStrategy | None, telemetry: TelemetryRecorder | None,
    protocol: ProtocolType,
) -> EnvironmentRuntime:
    """Accept a runtime or the original three VFS dependencies, never both."""
    if runtime is not None:
        if any(x is not None for x in (asset_store, strategy, telemetry)):
            raise ValueError("Specify either runtime or VFS dependencies")
        return runtime
    if asset_store is None or strategy is None or telemetry is None:
        raise ValueError("Missing runtime or VFS dependencies")
    return VfsOverlayRuntime(asset_store, strategy, telemetry, protocol)
