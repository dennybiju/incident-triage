"""The four agents. Each is a function from workflow state to a state update, and each does its work by
calling tools through the ToolBox. They differ in responsibility, in which tools they may call and in what
they are allowed to change."""
from collections import Counter

from .tools import ToolError

STAGES = {"delivery": {"email_phishing_link", "email_malicious_attachment", "user_clicked_link"},
          "execution": {"attachment_executed", "edr_malware"},
          "persistence": {"persistence_created"},
          "credential": {"auth_failed_burst", "auth_success_after_failures", "auth_unusual_geo",
                         "credentials_submitted"},
          "impact": {"mass_file_rename", "shadow_copy_deleted", "ransom_note"},
          "exfiltration": {"large_outbound_transfer", "db_bulk_export"}}
RULE_ORDER = ["ransomware", "data_exfiltration", "account_compromise", "malware", "phishing",
              "credential_attack", "reconnaissance", "benign_activity"]
REVIEW_BELOW = 0.65


def step(state, node):
    return {"transitions": [{"step": len(state.get("transitions", [])) + 1, "node": node}]}


# ============================================================== 1. Log analysis agent
def log_analysis_ingest(state, box):
    trace, warns = [], []
    alerts, errors = box.call("log_analysis", "parse_alerts", state["raw_lines"], trace=trace)
    for e in errors:
        warns.append(f"line {e['line']} rejected: {e['error']}")
    return {"alerts": alerts, "parse_errors": errors, "trace": trace, "warnings": warns,
            **step(state, "ingest")}


def log_analysis_correlate(state, box):
    trace, warns = [], []
    alerts = {a["id"]: a for a in state["alerts"]}
    groups = box.call("log_analysis", "correlate_events", state["alerts"], trace=trace)
    groups.sort(key=lambda ids: min(alerts[i]["ts"] for i in ids))
    degraded_intel, incidents = False, []
    for n, ids in enumerate(groups, 1):
        members = [alerts[i] for i in ids]
        hosts = sorted({a["host"] for a in members})
        users = sorted({a["user"] for a in members if a.get("user")})
        ips = {"src": sorted({a["details"]["src_ip"] for a in members if a["details"].get("src_ip")}),
               "dest": sorted({a["details"]["dest_ip"] for a in members if a["details"].get("dest_ip")})}
        domains = sorted({a["details"]["url_domain"] for a in members if a["details"].get("url_domain")})
        labels = {}
        for kind, values in (("ip", ips["src"] + ips["dest"]), ("domain", domains)):
            for v in values:
                try:
                    labels[v] = box.call("log_analysis", "lookup_threat_intel", kind, v, box.data["intel"], trace=trace)["label"]
                except ToolError:
                    labels[v] = "unknown"
                    degraded_intel = True
        crit = {}
        for h in hosts:
            try:
                crit[h] = box.call("log_analysis", "lookup_asset", h, box.data["assets"], trace=trace)["criticality"]
            except (KeyError, ToolError) as error:
                crit[h] = 3
                warns.append(f"INC-{n}: asset {h} not found or lookup failed ({type(error).__name__}); "
                             "default criticality 3 used")
        incidents.append({"id": f"INC-{n}", "alert_ids": sorted(ids), "hosts": hosts, "users": users,
                          "src_ips": ips["src"], "dest_ips": ips["dest"], "domains": domains,
                          "labels": labels, "criticality": crit, "degraded_intel": degraded_intel})
    if degraded_intel:
        warns.append("threat-intelligence lookup failed after retries; affected indicators treated as unknown "
                     "and confidence lowered")
    return {"incidents": incidents, "trace": trace, "warnings": warns, **step(state, "correlate")}


# ============================================================== 2. Classification agent
def classify_one(inc, members):
    tags = Counter(a["tag"] for a in members)
    by_tag = {}
    for a in members:
        by_tag.setdefault(a["tag"], []).append(a)
    labels, degraded = inc["labels"], inc["degraded_intel"]
    has = lambda *t: all(x in tags for x in t)
    cands = {}      # category -> (confidence, evidence, flags)

    if has("mass_file_rename") and (has("shadow_copy_deleted") or has("ransom_note")) or has("ransom_note"):
        cands["ransomware"] = (0.95, ["files were mass-renamed and recovery was tampered with or a ransom note appeared"], set())
    elif has("mass_file_rename"):
        cands["ransomware"] = (0.55, ["mass file rename on its own; could also be a legitimate bulk operation"], set())
    if has("large_outbound_transfer"):
        t = by_tag["large_outbound_transfer"][0]
        dest = labels.get(t["details"].get("dest_ip"), "unknown")
        off = bool(t["details"].get("off_hours"))
        if dest == "known-benign":
            cands["benign_activity"] = (0.85, ["large transfer to an approved provider"], set())
        elif dest == "malicious":
            cands["data_exfiltration"] = (0.9, [f"{t['details'].get('mb', '?')} MB sent to a destination flagged malicious"], set())
        else:
            conf = 0.7 + (0.1 if off else 0) + (0.1 if has("db_bulk_export") else 0)
            cands["data_exfiltration"] = (min(conf, 0.9), ["large transfer to a destination with no reputation"
                                          + (", outside working hours" if off else "")
                                          + (", after a database export" if has("db_bulk_export") else "")], set())
    elif has("db_bulk_export"):
        cands["data_exfiltration"] = (0.5, ["database bulk export with no transfer seen; could be routine reporting"], set())
    if has("auth_success_after_failures"):
        geo = has("auth_unusual_geo")
        bad = any(labels.get(a["details"].get("src_ip")) == "malicious" for a in members)
        cands["account_compromise"] = (0.95 if geo or bad else 0.9,
                                       ["login succeeded after repeated failures"
                                        + (" from an unusual country" if geo else "")
                                        + (" from an address flagged malicious" if bad else "")], set())
    elif has("auth_failed_burst", "auth_unusual_geo"):
        cands["account_compromise"] = (0.75, ["failed-login burst plus a login from an unusual country"], set())
    elif has("auth_unusual_geo"):
        cands["account_compromise"] = (0.5, ["login from an unusual country only; could be travel or a VPN"], set())
    elif has("admin_maintenance") and not any(a["details"].get("change_ticket") for a in by_tag["admin_maintenance"]):
        cands["account_compromise"] = (0.45, ["administrator login with no change ticket"], set())
    if has("attachment_executed") or has("edr_malware"):
        flags, why = set(), []
        edr = [a["details"].get("action") for a in by_tag.get("edr_malware", [])]
        if edr and all(x in ("quarantined", "blocked") for x in edr) and not has("attachment_executed", "persistence_created"):
            flags.add("blocked_by_control"); why.append("endpoint agent quarantined or blocked it")
        elif edr and "allowed" in edr:
            why.append("endpoint agent detected it but did not block it")
        if has("attachment_executed"):
            why.append("a user opened and ran an attachment")
        if has("persistence_created"):
            why.append("a persistence mechanism was created")
        conf = 0.95 if (has("attachment_executed") and has("edr_malware")) or has("persistence_created") else 0.85
        cands["malware"] = (conf, why or ["malware detected"], flags)
    if has("email_phishing_link") or has("email_malicious_attachment"):
        domain_bad = any(labels.get(d) == "malicious" for d in inc["domains"])
        if has("credentials_submitted"):
            cands["phishing"] = (0.95, ["credentials were typed into a lookalike site"], {"credentials_entered"})
        elif has("user_clicked_link"):
            cands["phishing"] = (0.85, ["a user clicked a phishing link"], {"clicked"})
        else:
            cands["phishing"] = (0.85 if domain_bad else 0.8, ["phishing email delivered, no user interaction seen"], {"no_interaction"})
    if has("auth_failed_burst") and "account_compromise" not in cands:
        src = [a["details"].get("src_ip") for a in by_tag["auth_failed_burst"]]
        bad = any(labels.get(s) == "malicious" for s in src)
        cands["credential_attack"] = (0.9 if bad else 0.8, ["repeated failed logins" + (" from an address flagged malicious" if bad else "")], set())
    if has("port_scan"):
        lab = labels.get(by_tag["port_scan"][0]["details"].get("src_ip"), "unknown")
        if lab == "authorised-scanner":
            cands["benign_activity"] = (0.95, ["scan came from the approved internal scanner"], set())
        elif lab in ("malicious", "suspicious"):
            cands["reconnaissance"] = (0.85, [f"port scan from a source flagged {lab}"], set())
        else:
            cands["reconnaissance"] = (0.7, ["port scan from an unknown source"], set())
    if has("admin_maintenance") and any(a["details"].get("change_ticket") for a in by_tag["admin_maintenance"]):
        cands["benign_activity"] = (0.9, ["administrator login matches a change ticket"], set())

    if degraded and cands:
        cands = {k: (max(0.1, c - 0.1), e, f) for k, (c, e, f) in cands.items()}
    chosen = next((c for c in RULE_ORDER if c in cands), None)
    if chosen is None:
        return {"category": "needs_review", "candidate": None, "confidence": 0.3, "evidence": ["no rule matched these alerts"],
                "flags": [], "secondary": [], "needs_human_review": True}
    conf, evidence, flags = cands[chosen]
    secondary = [c for c in RULE_ORDER if c in cands and c != chosen]
    if conf < REVIEW_BELOW:
        return {"category": "needs_review", "candidate": chosen, "confidence": conf,
                "evidence": evidence + [f"too uncertain to call it {chosen.replace('_', ' ')}"],
                "flags": sorted(flags), "secondary": secondary, "needs_human_review": True}
    return {"category": chosen, "candidate": None, "confidence": conf, "evidence": evidence,
            "flags": sorted(flags), "secondary": secondary, "needs_human_review": False}


def classification_agent(state, box):
    trace, alerts = [], {a["id"]: a for a in state["alerts"]}
    out = []
    for inc in state["incidents"]:
        members = [alerts[i] for i in inc["alert_ids"]]
        result = classify_one(inc, members)
        techniques, seen = [], set()
        for a in members:
            if a["technique"] and a["technique"] not in seen:
                seen.add(a["technique"])
                techniques.append(box.call("classification", "lookup_attack_mapping", a["technique"], trace=trace))
        out.append({**inc, **result, "techniques": techniques})
    return {"incidents": out, "trace": trace, **step(state, "classify")}


# ============================================================== 3. Prioritisation and response agent
def prioritisation_agent(state, box):
    trace, alerts = [], {a["id"]: a for a in state["alerts"]}
    out = []
    for inc in state["incidents"]:
        members = [alerts[i] for i in inc["alert_ids"]]
        tags = {a["tag"] for a in members}
        stages = sum(bool(tags & t) for t in STAGES.values())
        flags = set(inc["flags"])
        unprotected = inc["category"] in ("malware",) and "blocked_by_control" not in flags
        contained = bool({"blocked_by_control", "no_interaction"} & flags)
        crit = max(inc["criticality"].values())
        score, level, parts = box.call("prioritisation", "score_priority", inc["category"], inc["confidence"], crit,
                                       len(inc["hosts"]), stages, unprotected, contained, inc["candidate"],
                                       "credentials_entered" in flags, trace=trace)
        category_for_actions = inc["category"] if inc["category"] != "needs_review" else (inc["candidate"] or "needs_review")
        acts = box.call("prioritisation", "suggest_actions", category_for_actions, level, inc["hosts"], inc["users"],
                        inc["src_ips"], inc["dest_ips"], inc["domains"], inc["flags"], trace=trace)
        proposals = [{"id": f"{inc['id']}-A{k}", **a, "incident": inc["id"]} for k, a in enumerate(acts, 1)]
        out.append({**inc, "score": score, "priority": level, "score_parts": parts, "stages": stages,
                    "proposals": proposals})
    proposals = [p for i in out for p in i["proposals"]]
    return {"incidents": out, "proposals": proposals, "trace": trace, **step(state, "prioritise")}


# ============================================================== 4. Report agent
def report_agent(state, box, llm=None):
    trace, warns = [], []
    decisions = state.get("decisions") or {}
    incidents = []
    for inc in state.get("incidents", []):
        incidents.append({**inc, "proposals": [{**p, "decision": decisions.get(p["id"], "pending" if not state.get("approval_done") else "denied")}
                                               for p in inc["proposals"]]})
    view = {"n_alerts": len(state.get("alerts", [])), "n_errors": len(state.get("parse_errors", [])),
            "incidents": incidents, "warnings": state.get("warnings", []), "executed": state.get("executed", [])}
    report = box.call("report", "render_report", view, trace=trace)
    if llm is not None and incidents:
        try:
            note = llm.summarise(incidents)
            known = {i for inc in incidents for i in inc["alert_ids"]}
            import re
            bad = [x for x in re.findall(r"\bA-\d+\b", note) if x not in known]
            if bad:
                warns.append(f"language-model summary discarded: it mentioned unknown alert ids {bad}")
            else:
                report += "\n\n## Narrative summary (written by a language model, facts above take precedence)\n\n" + note
        except Exception as error:   # the narrative is optional, never fatal
            warns.append(f"language-model summary skipped: {error}")
    return {"report": report, "trace": trace, "warnings": warns, "status": "complete", **step(state, "report")}
