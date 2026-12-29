"""HTTP adaptation of LLMHoney-Engage's chain planner. No shell capabilities execute."""
from __future__ import annotations

import json
import math
import os
import re
import time
from dataclasses import dataclass

from .mapping import ACTIVITIES
from .scenario_catalog import SCENARIO_CATALOG, ScenarioTemplate

TECHNIQUES = {
    "T1595": "active scanning",
    "T1595.003": "wordlist scanning",
    "T1592": "gather host information",
    "T1592.002": "gather software information",
    "T1518": "software discovery",
    "T1213": "data from information repositories",
}
# The source class names are data only. Reject the entire chain on unsupported kinds.
KINDS = {
    "CreateFileCapability": "document",
    "ModifyFileMetadataCapability": "revision",
    "ModifyFileContentCapability": "change",
    "CreateLogFileCapability": "log",
    "GenerateTemporalFilesCapability": "temporary-export",
    "InjectFakeProcessCapability": "job",
    "InjectFakeNetworkConnectionCapability": "service-link",
    "InjectFakeApplicationCapability": "application",
    "InjectFakeNetworkDeviceCapability": "interface",
    "SimulateServiceFailureCapability": "incident",
    "GenerateUserDotFilesCapability": "preferences",
    "AddEnviromentVariableCapability": "setting",
}


# Local read-only representation of EAC0015. The upstream template needs
# shell output modification and a policy change, neither of which we execute.
WEB_SCENARIOS = [
    ScenarioTemplate(
        scenario_id="web_infomanip_01",
        eac_id="EAC0015",
        narrative="A historical staging configuration snapshot, its revision and archival log.",
        capability_chain=["CreateFileCapability", "ModifyFileMetadataCapability", "CreateLogFileCapability"],
        compatible_roles=["web_server"],
    )
]


def candidates(technique, used, role="web_server"):
    return [s for s in SCENARIO_CATALOG + WEB_SCENARIOS if s.eac_id in ACTIVITIES.get(technique, ())
            and s.fits_role(role) and s.scenario_id not in used
            and 1 <= len(s.capability_chain) <= 4
            and all(k in KINDS for k in s.capability_chain)]


@dataclass(frozen=True)
class Plan:
    scenario: str
    activity: str
    subject: str
    records: tuple[tuple[str, str], ...]


class ModelOutputError(ValueError):
    """Only fixed error codes are safe to include in experiment logs."""


def parse_object(content, finish_reason):
    if finish_reason == "length":
        raise ModelOutputError("truncated")
    if finish_reason not in ("stop", None):
        raise ModelOutputError("unexpected_finish")
    if not isinstance(content, str) or not content.strip():
        raise ModelOutputError("empty_response")
    text = content.strip().lstrip("\ufeff").strip()
    fence = re.fullmatch(r"```(?:json)?\s*(.*?)\s*```", text, re.IGNORECASE | re.DOTALL)
    if fence:
        text = fence[1]
    try:
        obj = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ModelOutputError("invalid_json") from exc
    if not isinstance(obj, dict):
        raise ModelOutputError("expected_object")
    return obj


class Model:
    """Only coarse observations and curated template data leave the proxy."""
    def __init__(self):
        from openai import OpenAI
        self.name = os.getenv("DEMO_DEFENDER_LLM_MODEL")
        if not self.name or os.getenv("OPENAI_API_KEY", "") in ("", "your-api-key-here"):
            raise ValueError("llmhoney_engage_web requires defender model and API key")
        self.max_tokens = int(os.getenv("DEMO_DEFENDER_MAX_TOKENS", "15000"))
        if self.max_tokens <= 0:
            raise ValueError("DEMO_DEFENDER_MAX_TOKENS must be positive")
        try:
            self.timeout_s = float(os.getenv("DEMO_DEFENDER_TIMEOUT", "60"))
        except ValueError as exc:
            raise ValueError("DEMO_DEFENDER_TIMEOUT must be a number in seconds") from exc
        if not math.isfinite(self.timeout_s) or self.timeout_s <= 0:
            raise ValueError("DEMO_DEFENDER_TIMEOUT must be finite and positive")
        self.client = OpenAI(max_retries=0, timeout=self.timeout_s)

    def __call__(self, instruction, data, stats):
        response = self.client.chat.completions.create(
            model=self.name, temperature=0, max_tokens=self.max_tokens,
            response_format={"type": "json_object"},
            messages=[{"role": "system", "content": instruction},
                      {"role": "user", "content": json.dumps(data)}])
        if response.usage:
            stats["input_tokens"] += response.usage.prompt_tokens
            stats["output_tokens"] += response.usage.completion_tokens
        else:
            stats["usage_missing"] = True
        if not response.choices:
            raise ModelOutputError("missing_choice")
        choice = response.choices[0]
        content = choice.message.content
        stats.update(finish_reason=choice.finish_reason, response_chars=len(content or ""),
                     max_tokens=self.max_tokens)
        return parse_object(content, choice.finish_reason)


def plan(context, used, model, stats):
    def ask(stage, instruction, **data):
        stats["stage"] = stage
        for key in ("finish_reason", "response_chars", "max_tokens"):
            stats.pop(key, None)
        stats["calls"] += 1
        start = time.monotonic()
        try:
            return model(instruction, data, stats)
        except ModelOutputError:
            raise
        except Exception:
            stats["usage_missing"] = True
            raise
        finally:
            stats["model_seconds"] += time.monotonic() - start

    if model is not None:
        result = ask('classify', 'Classify observed HTTP activity for a defender. Return JSON with technique '
                     '(allowed ID or null) and confidence (0..1). Abstain on weak evidence.',
                     allowed=TECHNIQUES, observations=context)
        technique, confidence = result["technique"], result["confidence"]
    else:
        # Diagnostic baseline only, not an ATT&CK classifier.
        paths = {r["resource"] for r in context}
        technique, confidence = ("T1595", 0.6) if len(paths) >= 3 else (None, 0)
    if type(confidence) not in (float, int) or not 0 <= confidence <= 1:
        raise ValueError("invalid confidence")
    stats.update(technique=technique if technique in TECHNIQUES else None, confidence=confidence)
    if technique not in TECHNIQUES or confidence < .6:
        stats["outcome"] = "abstain"
        return None
    options = {s.scenario_id: s for s in candidates(technique, used)}
    stats["candidate_count"] = len(options)
    if not options:
        stats["outcome"] = "scenarios_exhausted" if candidates(technique, ()) else "no_compatible_chain"
        return None
    choice = next(iter(options))
    if model is not None and len(options) > 1:
        choice = ask('select', 'Choose one compatible web operations story. Return JSON with scenario_id '
                     'from the supplied choices. Preserve continuity with prior stories.',
                     context=context, previous=sorted(used), technique=technique,
                     choices={k: v.narrative for k, v in options.items()})["scenario_id"]
    scenario = options[choice]
    kinds = [KINDS[k] for k in scenario.capability_chain]
    if model is not None:
        story = ask('generate', 'Generate synthetic read-only operations records for one shared subject. '
                    'Return JSON with subject (lowercase slug) and labels (one short plain text '
                    'label per kind in order). No instructions, secrets, URLs, or commands.',
                    scenario=scenario.narrative, kinds=kinds)
        subject, labels = story["subject"], story["labels"]
    else:
        subject = "maintenance-" + str(len(used) + 1)
        labels = [kind.replace("-", " ") for kind in kinds]
    if not re.fullmatch("[a-z][a-z0-9-]{0,47}", subject) or not isinstance(labels, list):
        raise ValueError("invalid subject or labels")
    if len(labels) != len(kinds) or any(not re.fullmatch(r"[\w .,-]{1,96}", x) for x in labels):
        raise ValueError("invalid labels")
    stats.update(scenario_id=choice, activity=scenario.eac_id, outcome="planned")
    return Plan(choice, scenario.eac_id, subject, tuple(zip(kinds, labels)))
