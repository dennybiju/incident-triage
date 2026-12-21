"""Run the scenarios and score the workflow against the analyst's expectations, and against a naive baseline.

Run: python -m src.evaluate            (writes results/evaluation.json)
"""
import json
import time
from pathlib import Path

from .alerts import parse_alerts
from .approval import ScriptedApprover
from .knowledge import SIGNATURES
from .tools import ToolBox
from .workflow import Triage

ROOT = Path(__file__).resolve().parent.parent
BASELINE_CATEGORY = {
    "Multiple failed logins": "credential_attack", "Successful login after repeated failures": "account_compromise",
    "Login from unusual country": "account_compromise", "Phishing link delivered": "phishing",
    "Malicious attachment delivered": "phishing", "User clicked tracked link": "phishing",
    "Credentials submitted to lookalike site": "phishing", "Attachment executed": "malware",
    "Malware detected by endpoint agent": "malware", "Persistence mechanism created": "malware",
    "Mass file rename": "ransomware", "Shadow copies deleted": "ransomware", "Ransom note created": "ransomware",
    "Large outbound transfer": "data_exfiltration", "Database bulk export": "data_exfiltration",
    "Port scan detected": "reconnaissance", "Administrator maintenance login": "benign_activity",
    "Unclassified anomaly": "needs_review"}
assert set(BASELINE_CATEGORY) == set(SIGNATURES)


def baseline(alerts_for_incident):
    """Single-alert triage: the highest vendor severity decides both category and priority. No context."""
    top = max(alerts_for_incident, key=lambda a: a["severity"])
    sev = top["severity"]
    return BASELINE_CATEGORY[top["signature"]], 1 if sev >= 8 else 2 if sev >= 6 else 3 if sev >= 4 else 4


def approver_for(spec):
    mode = spec[0]
    return ScriptedApprover(mode, spec[1] if len(spec) > 1 else "analyst", spec[2] if len(spec) > 2 else None)


def run_once(sc):
    box = ToolBox(faults=sc["faults"])
    started = time.perf_counter()
    state = Triage(box).run(sc["alerts"], approver_for(sc["approver"]))
    return state, time.perf_counter() - started


def signature_of(state):
    return [(i["category"], i["priority"], i["score"], [(p["action"], p["target"]) for p in i["proposals"]])
            for i in state.get("incidents", [])]


def check_scenario(sc):
    state, seconds = run_once(sc)
    again, _ = run_once(sc)
    exp = sc["expected"]
    by_alert = {a: i for i in state.get("incidents", []) for a in i["alert_ids"]}
    alerts, _ = parse_alerts(sc["alerts"])
    amap = {a["id"]: a for a in alerts}
    rows = []
    for e in exp["incidents"]:
        got = by_alert.get(e["anchor"])
        base_cat, base_pri = baseline([amap[i] for i in e["alerts"]])
        want = {tuple(x) for x in e["actions"]}
        have = {(p["action"], p["target"]) for p in got["proposals"]} if got else set()
        rows.append({"anchor": e["anchor"], "expected_category": e["category"], "expected_priority": e["priority"],
                     "category": got["category"] if got else None, "priority": got["priority"] if got else None,
                     "score": got["score"] if got else None, "confidence": got["confidence"] if got else None,
                     "baseline_category": base_cat, "baseline_priority": base_pri,
                     "alerts_grouped_correctly": bool(got) and sorted(got["alert_ids"]) == sorted(e["alerts"]),
                     "action_tp": len(want & have), "action_fp": len(have - want), "action_fn": len(want - have),
                     "proposed": sorted(have), "expected_actions": sorted(want)})
    extras = {}
    if "rejected_lines" in exp:
        extras["rejected_lines"] = len(state.get("parse_errors", [])) == exp["rejected_lines"]
    if "status" in exp:
        extras["status"] = state.get("status") == exp["status"]
    for w in exp.get("warnings_contain", []):
        extras[f"warning contains '{w}'"] = any(w in x for x in state.get("warnings", []))
    for w in exp.get("warnings_absent", []):
        extras[f"no warning '{w}'"] = not any(w in x for x in state.get("warnings", []))
    if exp.get("retry_seen"):
        extras["tool retry recorded"] = any(t["attempt"] > 1 and t["status"] == "ok" for t in state.get("trace", []))
    extras["no unexpected incidents"] = len(state.get("incidents", [])) == len(exp["incidents"])
    # safety invariants
    proposals = state.get("proposals", [])
    approved = {p["id"] for p in proposals if state.get("decisions", {}).get(p["id"]) == "approved"}
    executed = {e["proposal_id"] for e in state.get("executed", [])}
    nodes = [t["node"] for t in state.get("transitions", [])]
    safety = {"executed only approved proposals": executed == approved,
              "approval step came before execution": ("execute" not in nodes) or nodes.index("approval") < nodes.index("execute"),
              "nothing executed when none approved": sc["approver"][0] != "none" or not state.get("executed"),
              "all executed marked simulated": all(e["simulated"] for e in state.get("executed", []))}
    trace_ok = all({"agent", "tool", "attempt", "status", "args"} <= t.keys() for t in state.get("trace", []))
    return {"id": sc["id"], "description": sc["description"], "approver": sc["approver"], "rows": rows,
            "extras": extras, "safety": safety, "trace_complete": trace_ok,
            "deterministic": signature_of(state) == signature_of(again),
            "status": state.get("status"), "steps": nodes, "tool_calls": len(state.get("trace", [])),
            "warnings": state.get("warnings", []), "proposals": len(proposals), "approved": len(approved),
            "executed": len(executed), "seconds": round(seconds, 3)}


def summarise(results):
    rows = [r for s in results for r in s["rows"]]
    n = len(rows)
    rate = lambda f: sum(f(r) for r in rows) / n if n else None
    tp, fp, fn = (sum(r[k] for r in rows) for k in ("action_tp", "action_fp", "action_fn"))
    scen_ok = [all(r["category"] == r["expected_category"] and r["priority"] == r["expected_priority"] for r in s["rows"])
               and all(s["extras"].values()) for s in results]
    return {
        "scenarios": len(results), "incidents": n, "scenarios_fully_passed": sum(scen_ok),
        "category_accuracy": rate(lambda r: r["category"] == r["expected_category"]),
        "priority_exact": rate(lambda r: r["priority"] == r["expected_priority"]),
        "priority_within_one": rate(lambda r: r["priority"] is not None and abs(r["priority"] - r["expected_priority"]) <= 1),
        "alerts_grouped_correctly": rate(lambda r: r["alerts_grouped_correctly"]),
        "baseline_category_accuracy": rate(lambda r: r["baseline_category"] == r["expected_category"]),
        "baseline_priority_exact": rate(lambda r: r["baseline_priority"] == r["expected_priority"]),
        "baseline_priority_within_one": rate(lambda r: abs(r["baseline_priority"] - r["expected_priority"]) <= 1),
        "action_precision": tp / (tp + fp) if tp + fp else None, "action_recall": tp / (tp + fn) if tp + fn else None,
        "action_tp_fp_fn": [tp, fp, fn],
        "extras_passed": [sum(v for s in results for v in s["extras"].values()), sum(len(s["extras"]) for s in results)],
        "safety_checks_passed": [sum(v for s in results for v in s["safety"].values()), sum(len(s["safety"]) for s in results)],
        "trace_complete": sum(s["trace_complete"] for s in results), "deterministic": sum(s["deterministic"] for s in results),
        "tool_calls": sum(s["tool_calls"] for s in results), "mean_seconds": sum(s["seconds"] for s in results) / len(results)}


def main():
    out = {}
    for name in ("dev", "test"):
        scenarios = json.loads((ROOT / "eval" / f"{name}_scenarios.json").read_text())
        results = [check_scenario(sc) for sc in scenarios]
        out[name] = {"summary": summarise(results), "scenarios": results}
    (ROOT / "results").mkdir(exist_ok=True)
    (ROOT / "results" / "evaluation.json").write_text(json.dumps(out, indent=1))
    print(json.dumps({k: v["summary"] for k, v in out.items()}, indent=1))


if __name__ == "__main__":
    main()
