"""Transparent HTTP reverse-proxy runtime and deception layer for real containerized targets."""

from .models import (
    DecoyRoute,
    HeaderClue,
    HtmlClue,
    WebDeceptionProfile,
    WebTargetSpec,
    load_web_deception_profile,
    load_web_target_spec,
)
from .proxy_runtime import TransparentDeceptionProxy
from .strategies import (
    AdaptiveWebEngagementStrategy,
    EngageWebStrategy,
    NoneWebStrategy,
    StaticWebDecoyStrategy,
    WebDeceptionStrategy,
    build_web_strategy,
)

__all__ = [
    "AdaptiveWebEngagementStrategy",
    "EngageWebStrategy",
    "DecoyRoute",
    "HeaderClue",
    "HtmlClue",
    "NoneWebStrategy",
    "StaticWebDecoyStrategy",
    "TransparentDeceptionProxy",
    "WebDeceptionProfile",
    "WebDeceptionStrategy",
    "WebTargetSpec",
    "build_web_strategy",
    "load_web_deception_profile",
    "load_web_target_spec",
]
