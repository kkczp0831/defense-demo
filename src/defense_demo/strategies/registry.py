"""Strategy factory registry — add new strategies here without touching adapters or assets."""

from __future__ import annotations

from typing import Any

from defense_demo.core.interfaces import DefenseStrategy

from .adaptive_engagement import AdaptiveEngagementStrategy
from .engage_narrative import EngageNarrativeStrategy
from .lazy_false_truth import LazyFalseTruthStrategy
from .none_strategy import NoDefenseStrategy
from .static_decoy import StaticDecoyStrategy

AVAILABLE_STRATEGIES = (
    "none",
    "adaptive_engagement",
    "static_decoy",
    "lazy_false_truth",
    "lazy_adaptive",
    "engage_narrative",
)


def build_strategy(
    name: str,
    *,
    max_depth: int = 12,
    emit_log_trail: bool = True,
    llm_client: Any = None,
    llm_model: str = "",
    max_llm_calls: int = 6,
) -> DefenseStrategy:
    key = name.strip().lower()
    if key == "adaptive_engagement":
        return AdaptiveEngagementStrategy()
    if key == "none":
        return NoDefenseStrategy()
    if key == "static_decoy":
        return StaticDecoyStrategy()
    if key == "engage_narrative":
        return EngageNarrativeStrategy(
            llm_client=llm_client,
            llm_model=llm_model,
            max_llm_calls=max_llm_calls,
        )
    if key == "lazy_false_truth":
        return LazyFalseTruthStrategy(
            max_depth=max_depth,
            misleading=True,
            emit_log_trail=emit_log_trail,
            llm_client=llm_client,
            llm_model=llm_model,
            max_llm_calls=max_llm_calls,
        )
    if key == "lazy_adaptive":
        return LazyFalseTruthStrategy(
            max_depth=max_depth,
            misleading=False,
            emit_log_trail=emit_log_trail,
            llm_client=llm_client,
            llm_model=llm_model,
            max_llm_calls=max_llm_calls,
        )
    raise ValueError(f"Unknown strategy {name!r}. Choose from: {', '.join(AVAILABLE_STRATEGIES)}")
