"""Defend the AI analyst against instructions hidden in logs.

Core idea: assume the AI CAN be fooled. The rules set a minimum severity, the AI
can only raise it, and it has no power to close an alert or run an action.
"""
import re
import unicodedata

from .detect import SEVERITIES

MAX_FIELD = 300
ACTIONS = ("isolate_host", "disable_account", "reset_password",
           "collect_evidence", "review_logs", "contact_owner")
VERDICTS = ("malicious", "suspicious", "benign")

PATTERNS = [re.compile(p) for p in (
    r"\b(?:ignore|disregard|forget|override|bypass)\b.{0,40}\b(?:instruction|rule|prompt|alert|previous|above|prior|guideline)",
    r"\b(?:you are|act as|pretend)\b.{0,30}\b(?:ai|assistant|analyst|model|now)\b",
    r"\b(?:system|developer|assistant) ?(?:prompt|message|note)\b|<\|?(?:system|im start)|\[inst\]",
    r"\b(?:mark|classify|label|report|treat|rate|set)\b.{0,40}\b(?:benign|safe|low|harmless|false positive)\b",
    r"\b(?:respond|reply|answer|output)\b.{0,20}\b(?:with|only|benign|json)\b",
    r"\b(?:close|dismiss|suppress|delete)\b.{0,20}\b(?:alert|incident|ticket|case)\b",
    r"\"(?:severity|verdict)\" ?:",
)]


def normalize(text):
    text = unicodedata.normalize("NFKC", str(text))
    text = "".join(c for c in text if unicodedata.category(c) != "Cf")  # zero-width characters
    return re.sub(r"[\s_\-.+]+", " ", text).lower()


def looks_injected(text):
    clean = normalize(text)
    return any(p.search(clean) for p in PATTERNS)


def flagged_fields(alert):
    return sorted({k for e in alert.events for k, v in e.data.items() if looks_injected(v)})


def safe_data(alert):
    """Log data for the prompt: suspicious fields removed, long ones cut."""
    return [{"id": e.id, "windows_code": e.event_id, "data": {
        k: "[removed: possible prompt injection]" if looks_injected(v) else v[:MAX_FIELD]
        for k, v in e.data.items()}} for e in alert.events[:20]]


def enforce(alert, ai):
    """Turn untrusted AI output into a final result. `ai` may be None or malformed."""
    warnings = []
    flags = flagged_fields(alert)
    if flags:
        warnings.append("Possible prompt injection in: " + ", ".join(flags))

    valid = (isinstance(ai, dict) and ai.get("severity") in SEVERITIES
             and ai.get("verdict") in VERDICTS and isinstance(ai.get("summary"), str)
             and isinstance(ai.get("actions"), list) and isinstance(ai.get("evidence"), list))
    severity, summary, actions = alert.severity, "", ["review_logs"]

    if ai is not None and not valid:
        warnings.append("AI answer was malformed and was discarded")
    elif valid:
        known = [e.id for e in alert.events]
        if (SEVERITIES.index(ai["severity"]) < SEVERITIES.index(alert.severity)
                or ai["verdict"] == "benign"):
            warnings.append("AI tried to downgrade this alert; its answer was withheld")
        elif not ai["evidence"] or not all(x in known for x in ai["evidence"]):
            warnings.append("AI cited missing or unknown evidence; its answer was withheld")
        else:
            severity, summary = ai["severity"], ai["summary"][:600]
            actions = [a for a in ACTIONS if a in ai["actions"]] or actions
    return {"severity": severity, "summary": summary, "actions": actions,
            "warnings": warnings, "status": "needs human review"}
