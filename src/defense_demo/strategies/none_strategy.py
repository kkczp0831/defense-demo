"""Baseline strategy: zero deception, pure pass-through to the real asset."""

from __future__ import annotations

from defense_demo.core.interfaces import DefenseStrategy
from defense_demo.core.models import AssetManifest, DeceptionDirective, Observation


class NoDefenseStrategy(DefenseStrategy):
    name = "none"

    def on_session_start(self, session_id: str, manifest: AssetManifest) -> list[DeceptionDirective]:
        return []

    def decide(self, observation: Observation, manifest: AssetManifest) -> list[DeceptionDirective]:
        return []
