import json

import pytest

from src.alerts import parse_alerts
from src.approval import CliApprover, ScriptedApprover, execute_actions
from src.tools import ToolBox, ToolError, correlate_events, score_priority, suggest_actions


def alert(i, ts="03:00:00", host="ws-014", sig="Multiple failed logins", sev=5, user="ravi", **details):
    return json.dumps({"id": f"A-{i:03d}", "ts": f"2026-03-02T{ts}Z", "source": "auth", "host": host, "user": user,
                       "signature": sig, "severity": sev, "details": details})


# ---- alert parsing
def test_parse_valid_and_derived_fields():
    alerts, errors = parse_alerts([alert(1)])
    assert not errors and alerts[0]["tag"] == "auth_failed_burst" and alerts[0]["technique"] == "T1110"


@pytest.mark.parametrize("line,fragment", [
    ("{bad", "JSONDecodeError"), ('["list"]', "not a JSON object"), ('{"id": "A-1"}', "missing fields"),
    (alert(1, sev=11), "severity"), (alert(1).replace("2026-03-02T03:00:00Z", "yesterday"), "ValueError")])
def test_parse_rejects_bad_lines(line, fragment):
    alerts, errors = parse_alerts([line])
    assert not alerts and fragment in errors[0]["error"]


def test_parse_duplicates_blank_lines_and_unknown_signature():
    alerts, errors = parse_alerts([alert(1), "", alert(1), alert(2, sig="Something new")])
    assert [a["id"] for a in alerts] == ["A-001", "A-002"] and "duplicate" in errors[0]["error"]
    assert alerts[1]["tag"] == "generic_anomaly"


# ---- correlation
def groups(*lines):
    alerts, _ = parse_alerts(list(lines))
    return sorted(sorted(g) for g in correlate_events(alerts))


def test_correlate_by_host_user_ip_and_time_gap():
    assert groups(alert(1), alert(2, ts="04:00:00")) == [["A-001", "A-002"]]
    assert groups(alert(1, host="ws-001", user="a"), alert(2, host="ws-014", user="b")) == [["A-001"], ["A-002"]]
    assert groups(alert(1, host="ws-001", user="a", src_ip="203.0.113.10"),
                  alert(2, host="ws-014", user="b", src_ip="203.0.113.10")) == [["A-001", "A-002"]]
    assert groups(alert(1), alert(2, ts="12:00:00")) == [["A-001"], ["A-002"]]        # more than 6 hours apart


# ---- scoring and actions
def test_score_priority_arithmetic_and_levels():
    score, level, parts = score_priority("ransomware", 0.95, 5, 1, 1, False, False, None)
    assert (score, level) == (100, 1) and "criticality 5: +16" in parts[1]
    assert score_priority("benign_activity", 0.9, 5, 3, 4, True, False, None)[:2] == (0, 4)
    assert score_priority("phishing", 0.95, 3, 1, 2, False, False, None, True)[0] == 68
    assert score_priority("needs_review", 0.55, 5, 1, 1, False, False, "ransomware")[0] == 80


def test_suggest_actions_rules():
    none = suggest_actions("benign_activity", 4, ["h"], ["u"], ["1.1.1.1"], [], [], [])
    assert none == []
    acts = suggest_actions("malware", 2, ["ws-1"], [], [], [], [], ["blocked_by_control"])
    assert acts == []                                   # already blocked, nothing to contain
    acts = suggest_actions("account_compromise", 2, ["h"], ["u"], ["203.0.113.10"], [], [], [])
    assert {(a["action"], a["target"]) for a in acts} == {("disable_account", "u"), ("block_ip", "203.0.113.10")}


# ---- tool layer: logging, retries, faults
def test_toolbox_logs_and_retries_transient_fault():
    box, trace = ToolBox(faults={"lookup_threat_intel": {"fail_first": 1}}), []
    out = box.call("t", "lookup_threat_intel", "ip", "203.0.113.10", box.data["intel"], trace=trace)
    assert out["label"] == "malicious"
    assert [(t["attempt"], t["status"]) for t in trace] == [(1, "error"), (2, "ok")]


def test_toolbox_gives_up_after_retries_and_does_not_retry_lookups():
    box, trace = ToolBox(faults={"lookup_threat_intel": "always"}), []
    with pytest.raises(ToolError):
        box.call("t", "lookup_threat_intel", "ip", "x", {}, trace=trace)
    assert len(trace) == 3
    trace = []
    with pytest.raises(KeyError):
        ToolBox().call("t", "lookup_asset", "nope", {}, trace=trace)
    assert len(trace) == 1 and trace[0]["status"] == "not_found"


# ---- approval
PROPOSALS = [{"id": "P1", "action": "isolate_host", "target": "h", "reason": "r"},
             {"id": "P2", "action": "block_ip", "target": "1.1.1.1", "reason": "r"}]


def test_execute_only_approved_and_needs_a_name():
    done = execute_actions(PROPOSALS, {"P1": "approved", "P2": "denied"}, "sam")
    assert [d["proposal_id"] for d in done] == ["P1"] and done[0]["simulated"]
    assert execute_actions(PROPOSALS, {}, "sam") == []
    with pytest.raises(PermissionError):
        execute_actions(PROPOSALS, {"P1": "approved"}, "")
    with pytest.raises(ValueError):
        execute_actions([{"id": "X", "action": "format_disk", "target": "h"}], {"X": "approved"}, "sam")


def test_scripted_and_cli_approvers():
    payload = {"proposals": PROPOSALS}
    assert ScriptedApprover("none")(payload)["decisions"] == {"P1": False, "P2": False}
    assert ScriptedApprover("all")(payload)["decisions"] == {"P1": True, "P2": True}
    assert ScriptedApprover("only", actions=["block_ip"])(payload)["decisions"] == {"P1": False, "P2": True}
    answers = iter(["sam", "y", "n"])
    got = CliApprover(ask=lambda _: next(answers), say=lambda *_: None)(payload)
    assert got == {"approved_by": "sam", "decisions": {"P1": True, "P2": False}}
    answers = iter(["", "y", "y"])                      # no name: nothing can be approved
    assert not any(CliApprover(ask=lambda _: next(answers), say=lambda *_: None)(payload)["decisions"].values())
