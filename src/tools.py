"""The tools the agents call. Every call goes through ToolBox, which logs it and retries transient failures.

Tools are plain deterministic functions over local simulated data. `faults` lets tests and the evaluation
inject failures to prove the error handling works.
"""
import json
import time
from collections import defaultdict
from pathlib import Path

from .alerts import parse_alerts as _parse_alerts, parse_ts
from .knowledge import ATTACK_NAMES, CONSEQUENTIAL, PRIORITY_NAMES

DATA = Path(__file__).resolve().parent.parent / "data"
WINDOW_HOURS = 6
BASES = {"ransomware": 90, "data_exfiltration": 80, "account_compromise": 72, "malware": 62,
         "phishing": 48, "credential_attack": 40, "reconnaissance": 22, "benign_activity": 0}


class ToolError(Exception):
    """A tool failed (possibly transiently)."""


# ---------------------------------------------------------------- the tools
def parse_alerts(lines):
    return _parse_alerts(lines)


def lookup_threat_intel(kind, value, table):
    entry = table.get(kind, {}).get(value)
    return entry or {"label": "unknown", "note": "not in the simulated intelligence list"}


def lookup_asset(host, table):
    if host not in table:
        raise KeyError(host)
    return table[host]


def correlate_events(alerts):
    """Group alerts that share a host, user or external address within a 6-hour chain."""
    order = sorted(range(len(alerts)), key=lambda i: parse_ts(alerts[i]["ts"]))
    parent = list(range(len(alerts)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    last_seen = {}
    for i in order:
        a = alerts[i]
        keys = [("host", a["host"])]
        if a.get("user"):
            keys.append(("user", a["user"]))
        for field in ("src_ip", "dest_ip"):
            if a["details"].get(field):
                keys.append(("ip", a["details"][field]))
        for key in keys:
            prev = last_seen.get(key)
            if prev is not None and (parse_ts(a["ts"]) - parse_ts(alerts[prev]["ts"])).total_seconds() <= WINDOW_HOURS * 3600:
                parent[find(i)] = find(prev)
            last_seen[key] = i
    groups = defaultdict(list)
    for i in order:
        groups[find(i)].append(alerts[i]["id"])
    return list(groups.values())


def lookup_attack_mapping(technique):
    return {"technique": technique, "name": ATTACK_NAMES.get(technique, "")} if technique else None


def score_priority(category, confidence, criticality, host_count, stages, unprotected, contained, candidate, exposed=False):
    """Return (score 0-100, P1..P4, explanation list). Transparent arithmetic, no learned weights."""
    base = BASES[category] if category != "needs_review" else 45
    if category == "needs_review" and candidate:
        base = int(0.8 * BASES[candidate])
    parts = [f"base {base} for {category}" + (f" (80% of the {candidate} base, unconfirmed)" if category == "needs_review" and candidate else "")]
    score = base
    if category != "benign_activity":
        delta = (criticality - 3) * 8
        score += delta
        parts.append(f"asset criticality {criticality}: {delta:+d}")
        if host_count > 1:
            score += 8
            parts.append(f"{host_count} hosts involved: +8")
        if stages >= 3:
            score += 8
            parts.append(f"{stages} attack stages seen: +8")
        if unprotected:
            score += 6
            parts.append("threat was not blocked by a control: +6")
        if contained:
            score -= 10
            parts.append("already blocked or no user interaction: -10")
        if exposed:
            score += 20
            parts.append("credentials exposed to an attacker: +20")
        if confidence < 0.7:
            score -= 8
            parts.append(f"confidence {confidence:.2f} below 0.70: -8")
    score = max(0, min(100, score))
    level = 1 if score >= 85 else 2 if score >= 65 else 3 if score >= 40 else 4
    if category == "benign_activity":
        level = 4
    return score, level, parts


def suggest_actions(category, level, hosts, users, src_ips, dest_ips, domains, flags):
    """Propose containment actions. Nothing here executes anything."""
    acts, add = [], lambda a, t, why, rev=True: acts.append({"action": a, "target": t, "reason": why, "reversible": rev})
    if category == "benign_activity" or (category == "needs_review" and level == 4):
        return acts
    if category == "ransomware":
        for h in hosts: add("isolate_host", h, "encryption activity seen on this host")
        for u in users: add("disable_account", u, "account was active on the affected host")
    elif category == "data_exfiltration":
        for ip in dest_ips: add("block_ip", ip, "destination of the suspicious transfer")
        for h in hosts: add("isolate_host", h, "source of the transfer")
    elif category == "account_compromise":
        for u in users: add("disable_account", u, "login succeeded after a burst of failures")
        for ip in src_ips: add("block_ip", ip, "source of the login attempts")
    elif category == "malware":
        if "blocked_by_control" not in flags:
            for h in hosts: add("isolate_host", h, "malware ran and was not blocked")
    elif category == "phishing":
        if "credentials_entered" in flags:
            for u in users: add("reset_credentials", u, "credentials were typed into a lookalike site")
        for d in domains: add("block_domain", d, "phishing site")
    elif category == "credential_attack":
        for ip in src_ips: add("block_ip", ip, "source of repeated failed logins")
    elif category == "reconnaissance":
        if level <= 3:
            for ip in src_ips: add("block_ip", ip, "source of the scan")
    return acts


def render_report(state_view):
    """Produce the markdown triage report from structured findings only."""
    v = state_view
    lines = ["# Incident triage report", "",
             f"Alerts read: {v['n_alerts']}  |  lines rejected: {v['n_errors']}  |  incidents found: {len(v['incidents'])}", ""]
    if v["warnings"]:
        lines += ["## Warnings", ""] + [f"- {w}" for w in v["warnings"]] + [""]
    for inc in v["incidents"]:
        lines += [f"## {inc['id']}: {inc['category'].replace('_', ' ')} ({PRIORITY_NAMES[inc['priority']]}, score {inc['score']})", "",
                  f"- Confidence: {inc['confidence']:.2f}. Hosts: {', '.join(inc['hosts'])}. Users: {', '.join(inc['users']) or 'none'}.",
                  f"- Evidence (alert ids): {', '.join(inc['alert_ids'])}",
                  "- Why this classification: " + "; ".join(inc["evidence"]),
                  "- ATT&CK techniques: " + (", ".join(f"{t['technique']} {t['name']}" for t in inc["techniques"]) or "none mapped"),
                  "- Priority arithmetic: " + "; ".join(inc["score_parts"])]
        if inc["needs_human_review"]:
            lines.append("- **Needs a human analyst: the evidence is ambiguous or conflicting.**")
        for p in inc["proposals"]:
            status = p.get("decision", "pending")
            lines.append(f"- Proposed: {p['action']} {p['target']} ({p['reason']}). Decision: {status}.")
        if not inc["proposals"]:
            lines.append("- No containment action proposed.")
        lines.append("")
    lines += ["## Actions", "", "Nothing was executed by this program. Approved actions below are recorded as"
              " SIMULATED and must be carried out by a person.", ""]
    ex = v["executed"]
    lines += [f"- {e['action']} {e['target']} approved by {e['approved_by']} (SIMULATED)" for e in ex] or ["- none"]
    return "\n".join(lines)


# ---------------------------------------------------------------- the wrapper
TOOLS = {"parse_alerts": parse_alerts, "lookup_threat_intel": lookup_threat_intel, "lookup_asset": lookup_asset,
         "correlate_events": correlate_events, "lookup_attack_mapping": lookup_attack_mapping,
         "score_priority": score_priority, "suggest_actions": suggest_actions, "render_report": render_report}


class ToolBox:
    """Calls tools, records every call in `trace`, retries ToolError up to `retries` times."""

    def __init__(self, faults=None, retries=2):
        self.faults, self.retries = dict(faults or {}), retries
        self.data = {"assets": json.loads((DATA / "assets.json").read_text()),
                     "intel": json.loads((DATA / "threat_intel.json").read_text())}
        self.calls = defaultdict(int)

    def call(self, agent, name, *args, trace):
        fault = self.faults.get(name)
        for attempt in range(1, self.retries + 2):
            self.calls[name] += 1
            started = time.perf_counter()
            entry = {"agent": agent, "tool": name, "attempt": attempt, "args": summarise(args)}
            try:
                if fault and (fault == "always" or self.calls[name] <= fault.get("fail_first", 0)):
                    raise ToolError(f"{name} is unavailable (injected fault)")
                result = TOOLS[name](*args)
                entry.update(status="ok", result=summarise(result))
                entry["ms"] = round((time.perf_counter() - started) * 1000, 2)
                trace.append(entry)
                return result
            except ToolError as error:
                entry.update(status="error", result=str(error), ms=round((time.perf_counter() - started) * 1000, 2))
                trace.append(entry)
                if attempt > self.retries:
                    raise
            except KeyError as error:                       # a lookup that found nothing: not retried
                entry.update(status="not_found", result=f"no entry for {error}", ms=0)
                trace.append(entry)
                raise


def summarise(value, limit=140):
    text = json.dumps(value, default=str) if not isinstance(value, str) else value
    return text if len(text) <= limit else text[:limit] + "..."
