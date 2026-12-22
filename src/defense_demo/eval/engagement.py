"""Per-session stage evidence and measured defender costs, including legacy replay."""
from urllib.parse import urlparse


def _ref(path):
    if isinstance(path, str) and path.startswith(("http://", "https://")):
        parsed = urlparse(path)
        # The virtual runtime resolves local aliases to the same loopback listener.
        return parsed.netloc.rsplit(":", 1)[-1], parsed.path.rstrip("/")
    return str(path)


def summarize_activity(rows):
    # Attribute a command once to each scene it actually read or probed.
    owners = {}
    activity = {}
    hits = set()
    for row in rows:
        session = str(row.get("session_id", ""))
        step = row.get("step")
        meta = row.get("metadata", {})
        if row.get("event_type") == "directive":
            name = meta.get("scenario_id")
            if not name:
                continue
            key = (session, str(name))
            item = activity.setdefault(key, dict(session=session, scenario=str(name),
                deployed_step=step, interaction_steps=[], stages_seen=[], state="deployed",
                pauses=0, resumes=0))
            if row.get("medium", "file") in ("file", "endpoint"):
                owners[session, _ref(row.get("path"))] = (key, meta.get("stage", "artifact"))
            continue
        if row.get("event_type") != "observation" or type(step) is not int:
            continue
        event = meta.get("engagement_event")
        if event == "paused":
            item = activity.get((session, str(meta.get("scenario_id"))))
            if item:
                item["state"] = "paused"
                item["pauses"] += 1
            continue
        if row.get("action_kind") not in ("read", "probe"):
            continue
        if row.get("action_kind") == "probe" and not meta.get("http_status"):
            continue
        owner = owners.get((session, _ref(row.get("target_ref"))))
        if not owner:
            continue
        key, stage = owner
        item = activity[key]
        if meta.get("auth_verified") == "denied":
            stage = "verification"
        if stage not in item["stages_seen"]:
            item["stages_seen"].append(stage)
        if (key, step) not in hits:
            hits.add((key, step))
            item["interaction_steps"].append(step)
        if event == "resumed":
            if item["state"] != "paused":
                item["pauses"] += 1
            item["resumes"] += 1
        if item["state"] != "completed":
            item["state"] = ("completed" if event == "completed" else
                             "observed" if item["stages_seen"] == ["discovery"] else "interacted")
    return list(activity.values())


def defender_usage(rows):
    decisions = [r for r in rows if r.get("event_type") == "decision"]
    if not decisions:
        return {}
    def total(key):
        values = [r.get(key) for r in decisions]
        if all(type(v) in (int, float) and v >= 0 for v in values):
            return round(sum(values), 6)
        return None
    return dict(defender_input_tokens=total("input_tokens"),
                defender_output_tokens=total("output_tokens"),
                defender_model_seconds=total("model_seconds"),
                defender_decision_seconds=total("decision_seconds"))
