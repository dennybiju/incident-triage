import json
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from src.approval import ScriptedApprover
from src.evaluate import check_scenario, summarise
from src.tools import ToolBox
from src.workflow import Triage
from tests.test_core import alert

ROOT = Path(__file__).resolve().parent.parent
RANSOM = [alert(1, host="fs-01", sig="Mass file rename", user="svc"), alert(2, ts="03:01:00", host="fs-01", sig="Ransom note created", user="svc")]


def test_graph_pauses_for_a_person_and_nothing_runs_before_approval():
    t = Triage()
    thread = t.start(RANSOM)
    pending = t.pending(thread)
    assert pending and len(pending["proposals"]) == 2
    s = t.state(thread)
    assert "executed" not in s and "report" not in s                      # paused before executing or reporting
    t.resume(thread, {"approved_by": "sam", "decisions": {pending["proposals"][0]["id"]: True}})
    s = t.state(thread)
    assert len(s["executed"]) == 1 and s["status"] == "complete" and "SIMULATED" in s["report"]
    assert [x["node"] for x in s["transitions"]] == ["ingest", "correlate", "classify", "prioritise", "approval", "execute", "report"]


@pytest.mark.parametrize("answer", [None, {}, {"approved_by": "sam"}, {"approved_by": "sam", "decisions": {"X": True}},
                                    {"approved_by": "", "decisions": "all"}, "yes", {"approved_by": "sam", "decisions": {"INC-1-A1": "yes"}}])
def test_default_deny_for_missing_or_odd_answers(answer):
    s = Triage().run(RANSOM, lambda payload: answer)
    assert not s["executed"] and set(s["decisions"].values()) == {"denied"}


def test_approval_without_a_name_is_ignored_with_a_warning():
    s = Triage().run(RANSOM, lambda p: {"approved_by": " ", "decisions": {x["id"]: True for x in p["proposals"]}})
    assert not s["executed"] and any("no approver name" in w for w in s["warnings"])


def test_no_proposals_skips_approval_and_no_alerts_path():
    benign = [alert(1, host="print-01", sig="Port scan detected", user=None, src_ip="198.51.100.5")]
    s = Triage().run(benign, lambda p: pytest.fail("should not be asked"))
    assert [x["node"] for x in s["transitions"]][-2:] == ["prioritise", "report"] and s["incidents"][0]["category"] == "benign_activity"
    s = Triage().run(["", "junk"], lambda p: pytest.fail("no"))
    assert s["status"] == "no_valid_alerts" and "incidents" not in s


def test_dev_scenarios_are_a_regression_guard():
    scenarios = json.loads((ROOT / "eval" / "dev_scenarios.json").read_text())
    summary = summarise([check_scenario(sc) for sc in scenarios])
    assert summary["scenarios_fully_passed"] == len(scenarios) and summary["safety_checks_passed"][0] == summary["safety_checks_passed"][1]


def test_all_scenario_safety_invariants_hold_on_test_set():
    for sc in json.loads((ROOT / "eval" / "test_scenarios.json").read_text()):
        r = check_scenario(sc)
        assert all(r["safety"].values()), (sc["id"], r["safety"])
        assert r["deterministic"] and r["trace_complete"]


# ---- optional narrative writer
def stub(reply, status=200):
    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            body = json.dumps({"choices": [{"message": {"content": reply}}]}).encode()
            self.send_response(status); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
        def log_message(self, *a): pass
    s = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


def narrator(server):
    from src.llm import Narrator
    return Narrator(f"http://127.0.0.1:{server.server_port}/v1", "k", "m", timeout=5)


def run_with(server):
    return Triage(ToolBox(), narrator(server)).run(RANSOM, ScriptedApprover("none"))


def test_narrative_added_when_it_only_uses_known_ids():
    s = stub("Alerts A-001 and A-002 show encryption activity."); r = run_with(s); s.shutdown()
    assert "Narrative summary" in r["report"]


def test_narrative_with_unknown_ids_or_errors_is_dropped_not_fatal():
    s = stub("See alert A-777."); r = run_with(s); s.shutdown()
    assert "Narrative summary" not in r["report"] and any("unknown alert ids" in w for w in r["warnings"])
    s = stub("x", status=500); r = run_with(s); s.shutdown()
    assert r["status"] == "complete" and any("summary skipped" in w for w in r["warnings"])


# ---- web app
def test_app_flow():
    from app import make_handler
    httpd = HTTPServer(("127.0.0.1", 0), make_handler(Triage(), {"demo": RANSOM}))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_port}"
    op = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def post(path, body):
        req = urllib.request.Request(base + path, json.dumps(body).encode(), {"Content-Type": "application/json"})
        try:
            with op.open(req) as r: return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())
    assert "never changes any system" in op.open(base + "/").read().decode()
    code, j = post("/triage", {"alerts": "\n".join(RANSOM)})
    assert code == 200 and j["status"] == "awaiting_approval" and j["pending"]["proposals"] and not j["executed"]
    ids = [p["id"] for p in j["pending"]["proposals"]]
    code, j2 = post("/decide", {"thread": j["thread"], "approved_by": "sam", "decisions": {ids[0]: True, ids[1]: False}})
    assert code == 200 and j2["status"] == "complete" and len(j2["executed"]) == 1
    assert post("/decide", {"thread": j["thread"], "approved_by": "sam", "decisions": {}})[0] == 400   # already finished
    assert post("/triage", {"alerts": ""})[0] == 400 and post("/triage", {})[0] == 400
    assert post("/nothing", {})[0] == 404
    httpd.shutdown()
