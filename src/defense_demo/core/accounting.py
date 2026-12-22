"""Collect per-decision model usage without retaining request or response bodies."""
from contextlib import contextmanager
from contextvars import ContextVar
from time import perf_counter

_active = ContextVar("decision_usage", default=None)


@contextmanager
def decision_usage():
    data = {"model_calls": 0, "model_seconds": 0.0, "input_tokens": 0, "output_tokens": 0}
    token = _active.set(data)
    start = perf_counter()
    try:
        yield data
    finally:
        data["decision_seconds"] = perf_counter() - start
        _active.reset(token)


def model_completion(client, **kwargs):
    data = _active.get()
    start = perf_counter()
    usage = None
    try:
        response = client.chat.completions.create(**kwargs)
        usage = getattr(response, "usage", None)
        return response
    finally:
        if data is not None:
            data["model_calls"] += 1
            data["model_seconds"] += perf_counter() - start
            for key, attr in (("input_tokens", "prompt_tokens"), ("output_tokens", "completion_tokens")):
                amount = usage.get(attr) if isinstance(usage, dict) else getattr(usage, attr, None)
                if type(amount) is int and amount >= 0 and data[key] is not None:
                    data[key] += amount
                else:
                    data[key] = None
