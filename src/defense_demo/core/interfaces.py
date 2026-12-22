"""Abstract layer boundaries enabling pluggable assets, strategies, and adapters."""

from __future__ import annotations

from abc import ABC, abstractmethod

from .models import AssetManifest, DeceptionDirective, Observation


class AssetStore(ABC):
    """Layer 3: Independent Protected Real Asset store (immutable by strategies)."""

    @property
    @abstractmethod
    def manifest(self) -> AssetManifest:
        """Return the read-only manifest describing this real asset."""

    @abstractmethod
    def is_real_target(self, path: str) -> bool:
        """Check whether a path corresponds to a protected real asset."""

    @abstractmethod
    def read_base_file(self, path: str) -> str | None:
        """Read a legitimate file from the real asset, or None if absent."""

    @abstractmethod
    def list_base_paths(self) -> set[str]:
        """Return all real file paths belonging to the protected asset."""

    @abstractmethod
    def status_response(self) -> str:
        """Return JSON payload for the real asset's local status endpoint."""


class DefenseStrategy(ABC):
    """Layer 4: Protocol-agnostic dynamic countermeasure strategy."""

    name: str = "base"

    def prepare(self, manifest: AssetManifest) -> None:
        """Validate configuration once before accepting sessions."""

    @abstractmethod
    def on_session_start(self, session_id: str, manifest: AssetManifest) -> list[DeceptionDirective]:
        """Return initial directives (e.g., anchor hints) when a session initializes."""

    @abstractmethod
    def decide(self, observation: Observation, manifest: AssetManifest) -> list[DeceptionDirective]:
        """Decide zero or more deception directives in response to an attacker observation."""

    @property
    def llm_calls(self) -> int:
        """Number of LLM calls made by this strategy instance (for cost accounting)."""
        return 0


class ProtocolAdapter(ABC):
    """Layer 2: Protocol/topology mediation layer (SSH, HTTP gateway, Web proxy, ...)."""

    @abstractmethod
    def start(self) -> None:
        """Start listening and mediating between Attacker, Real Asset, and Defense Strategy."""

    @abstractmethod
    def stop(self) -> None:
        """Stop the adapter cleanly."""
