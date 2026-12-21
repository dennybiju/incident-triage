"""Writes eval/dev_scenarios.json and data/samples/*.jsonl. (The test scenarios are in make_test_scenarios.py.)
All alerts are SIMULATED. Expected values are an analyst's judgement written independently of the code, using
this rubric: P1 = active damage or ongoing compromise needing action now; P2 = confirmed compromise of an
account or host, or exposed credentials, no confirmed damage; P3 = attempted or unconfirmed attack to look at
within a day; P4 = blocked, benign or noise."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def A(i, ts, source, host, sig, sev, user=None, **details):
    return {"id": f"A-{i:03d}", "ts": f"2026-03-02T{ts}Z", "source": source, "host": host, "user": user,
            "signature": sig, "severity": sev, "details": details}


def S(sid, description, alerts, incidents, approver=("none",), faults=None, **extra):
    lines = [json.dumps(a) if isinstance(a, dict) else a for a in alerts]
    return {"id": sid, "description": description, "alerts": lines, "faults": faults or {},
            "approver": list(approver), "expected": {"incidents": incidents, **extra}}


def inc(anchor, alerts, category, priority, actions=()):
    return {"anchor": anchor, "alerts": alerts, "category": category, "priority": priority,
            "actions": [list(a) for a in actions]}


DEV = [
    S("D1", "Ransomware on the patient file server", [
        A(1, "01:10:00", "fileserver", "fs-01", "Mass file rename", 6, "svc-backup", files=4200, extension=".locked"),
        A(2, "01:11:00", "edr", "fs-01", "Shadow copies deleted", 5, "svc-backup"),
        A(3, "01:12:00", "fileserver", "fs-01", "Ransom note created", 7, "svc-backup")],
      [inc("A-001", ["A-001", "A-002", "A-003"], "ransomware", 1, [("isolate_host", "fs-01"), ("disable_account", "svc-backup")])],
      ("all", "dev-analyst")),
    S("D2", "Failed logins against the VPN from a flagged address, no success", [
        A(1, "03:00:00", "auth", "vpn-gw", "Multiple failed logins", 5, "ravi", src_ip="203.0.113.10", count=60),
        A(2, "03:05:00", "auth", "vpn-gw", "Multiple failed logins", 5, "meera", src_ip="203.0.113.10", count=75)],
      [inc("A-001", ["A-001", "A-002"], "credential_attack", 3, [("block_ip", "203.0.113.10")])]),
    S("D3", "Phishing email, link clicked, credentials typed into a lookalike site", [
        A(1, "09:00:00", "email", "ws-014", "Phishing link delivered", 4, "asha", url_domain="login-clinic-portal.example"),
        A(2, "09:07:00", "proxy", "ws-014", "User clicked tracked link", 4, "asha", url_domain="login-clinic-portal.example"),
        A(3, "09:08:00", "proxy", "ws-014", "Credentials submitted to lookalike site", 6, "asha", url_domain="login-clinic-portal.example")],
      [inc("A-001", ["A-001", "A-002", "A-003"], "phishing", 2, [("reset_credentials", "asha"), ("block_domain", "login-clinic-portal.example")])]),
    S("D4", "Approved internal vulnerability scan", [
        A(1, "22:00:00", "firewall", "print-01", "Port scan detected", 7, src_ip="198.51.100.5", ports=1024)],
      [inc("A-001", ["A-001"], "benign_activity", 4)]),
    S("D5", "Malware quarantined by the endpoint agent on a reception PC", [
        A(1, "10:30:00", "edr", "ws-001", "Malware detected by endpoint agent", 6, "frontdesk", family="trojan-sim", action="quarantined")],
      [inc("A-001", ["A-001"], "malware", 3)]),
    S("D6", "Database export followed by a large off-hours transfer to a flagged server", [
        A(1, "02:10:00", "db", "db-01", "Database bulk export", 4, "dbadmin", rows=380000),
        A(2, "02:25:00", "firewall", "db-01", "Large outbound transfer", 6, "dbadmin", dest_ip="203.0.113.77", mb=2400, off_hours=True)],
      [inc("A-001", ["A-001", "A-002"], "data_exfiltration", 1, [("block_ip", "203.0.113.77"), ("isolate_host", "db-01")])],
      ("only", "dev-analyst", ["block_ip"])),
]

if __name__ == "__main__":
    (ROOT / "eval").mkdir(exist_ok=True)
    (ROOT / "eval" / "dev_scenarios.json").write_text(json.dumps(DEV, indent=1))
    names = {"D1": "ransomware_fileserver", "D3": "phishing_credentials", "D4": "authorised_scan",
             "D6": "exfiltration_database"}
    for s in DEV:
        if s["id"] in names:
            (ROOT / "data" / "samples" / f"{names[s['id']]}.jsonl").write_text("\n".join(s["alerts"]) + "\n")
    print(len(DEV), "dev scenarios written")
