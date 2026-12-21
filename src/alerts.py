"""Reading simulated alerts (JSON lines) with validation. Bad lines are reported, never fatal."""
import json
from datetime import datetime

from .knowledge import ALERT_FIELDS, SIGNATURES


def parse_ts(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def parse_alerts(lines):
    """Return (alerts, errors). An alert is a dict with a validated schema and a derived 'tag'."""
    alerts, errors, seen = [], [], set()
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            a = json.loads(line)
            if not isinstance(a, dict):
                raise ValueError("not a JSON object")
            missing = ALERT_FIELDS - a.keys()
            if missing:
                raise ValueError(f"missing fields {sorted(missing)}")
            if not isinstance(a["severity"], (int, float)) or not 0 <= a["severity"] <= 10:
                raise ValueError("severity must be a number from 0 to 10")
            parse_ts(a["ts"])
            if a["id"] in seen:
                errors.append({"line": number, "error": f"duplicate alert id {a['id']} ignored"})
                continue
            seen.add(a["id"])
            a.setdefault("user", None)
            a.setdefault("details", {})
            a["tag"], a["technique"] = SIGNATURES.get(a["signature"], ("generic_anomaly", ""))
            alerts.append(a)
        except (ValueError, TypeError, KeyError) as error:   # json errors are ValueError subclasses
            errors.append({"line": number, "error": f"{type(error).__name__}: {error}"})
    return alerts, errors
