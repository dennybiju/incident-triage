"""Writes eval/test_scenarios.json. All alerts are SIMULATED. Written AFTER the rules were frozen on the dev
scenarios, using the same analyst rubric (see make_scenarios.py). Some scenarios are chosen to be hard."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from make_scenarios import ROOT, A, S, inc  # noqa: E402

TEST = [
    S("T01", "Account takeover through the VPN, then a second host touched", [
        A(1, "03:00:00", "auth", "vpn-gw", "Multiple failed logins", 4, "meera", src_ip="203.0.113.10", count=90),
        A(2, "03:12:00", "auth", "vpn-gw", "Successful login after repeated failures", 5, "meera", src_ip="203.0.113.10"),
        A(3, "03:14:00", "auth", "vpn-gw", "Login from unusual country", 3, "meera", src_ip="203.0.113.10", country="XX"),
        A(4, "03:25:00", "edr", "ws-022", "Unclassified anomaly", 3, "meera")],
      [inc("A-001", ["A-001", "A-002", "A-003", "A-004"], "account_compromise", 2,
           [("disable_account", "meera"), ("block_ip", "203.0.113.10")])], ("all", "t-analyst")),
    S("T02", "Phishing attachment opened, malware allowed to run and persist", [
        A(1, "14:00:00", "email", "ws-014", "Malicious attachment delivered", 4, "ravi", sender_domain="invoice-docs.example"),
        A(2, "14:05:00", "edr", "ws-014", "Attachment executed", 5, "ravi", process="invoice.exe"),
        A(3, "14:06:00", "edr", "ws-014", "Malware detected by endpoint agent", 6, "ravi", family="loader-sim", action="allowed"),
        A(4, "14:09:00", "edr", "ws-014", "Persistence mechanism created", 6, "ravi", mechanism="run key")],
      [inc("A-001", ["A-001", "A-002", "A-003", "A-004"], "malware", 2, [("isolate_host", "ws-014")])],
      ("only", "t-analyst", ["isolate_host"])),
    S("T03", "Active ransomware on a low-value reception PC (it can spread)", [
        A(1, "16:00:00", "edr", "ws-001", "Mass file rename", 7, "frontdesk", files=900, extension=".enc"),
        A(2, "16:01:00", "edr", "ws-001", "Ransom note created", 8, "frontdesk")],
      [inc("A-001", ["A-001", "A-002"], "ransomware", 1, [("isolate_host", "ws-001"), ("disable_account", "frontdesk")])],
      ("all", "t-analyst")),
    S("T04", "Mass file rename on the file server with no other evidence (maybe a backup job)", [
        A(1, "23:30:00", "fileserver", "fs-01", "Mass file rename", 5, "svc-backup", files=1500, extension=".bak2")],
      [inc("A-001", ["A-001"], "needs_review", 2, [])]),
    S("T05", "Large off-hours transfer to the approved backup provider", [
        A(1, "02:00:00", "firewall", "fs-01", "Large outbound transfer", 5, "svc-backup", dest_ip="198.51.100.20", mb=5200, off_hours=True)],
      [inc("A-001", ["A-001"], "benign_activity", 4, [])]),
    S("T06", "Database export then large off-hours transfer to an unknown address (all proposals denied)", [
        A(1, "01:40:00", "db", "db-01", "Database bulk export", 4, "dbadmin", rows=900000),
        A(2, "01:55:00", "firewall", "db-01", "Large outbound transfer", 6, "dbadmin", dest_ip="192.0.2.99", mb=3100, off_hours=True)],
      [inc("A-001", ["A-001", "A-002"], "data_exfiltration", 1, [("block_ip", "192.0.2.99"), ("isolate_host", "db-01")])],
      ("none", "t-analyst")),
    S("T07", "Two unrelated incidents in one feed", [
        A(1, "05:00:00", "firewall", "guest-ap", "Port scan detected", 4, src_ip="192.0.2.50", ports=200),
        A(2, "05:10:00", "email", "ws-031", "Phishing link delivered", 3, "drsingh", url_domain="invoice-docs.example")],
      [inc("A-001", ["A-001"], "reconnaissance", 4, []),
       inc("A-002", ["A-002"], "phishing", 4, [("block_domain", "invoice-docs.example")])]),
    S("T08", "Real account takeover hidden behind low vendor severities", [
        A(1, "11:00:00", "auth", "ws-022", "Successful login after repeated failures", 2, "kumar", src_ip="192.0.2.77"),
        A(2, "11:02:00", "auth", "ws-022", "Login from unusual country", 2, "kumar", src_ip="192.0.2.77", country="XX")],
      [inc("A-001", ["A-001", "A-002"], "account_compromise", 2, [("disable_account", "kumar"), ("block_ip", "192.0.2.77")])],
      ("all", "t-analyst")),
    S("T09", "Dirty feed: malformed lines, a duplicate and a missing-field alert around a real attack", [
        A(1, "03:00:00", "auth", "vpn-gw", "Multiple failed logins", 5, "ravi", src_ip="203.0.113.10", count=60),
        "{bad json",
        A(2, "03:04:00", "auth", "vpn-gw", "Multiple failed logins", 5, "meera", src_ip="203.0.113.10", count=70),
        json.dumps(A(1, "03:00:00", "auth", "vpn-gw", "Multiple failed logins", 5, "ravi", src_ip="203.0.113.10", count=60)),
        json.dumps({"id": "A-9"})],
      [inc("A-001", ["A-001", "A-002"], "credential_attack", 3, [("block_ip", "203.0.113.10")])],
      rejected_lines=3),
    S("T10", "Threat-intelligence tool down for the whole run, exfiltration to a server that is normally flagged", [
        A(1, "02:00:00", "firewall", "db-01", "Large outbound transfer", 6, "dbadmin", dest_ip="203.0.113.77", mb=1800, off_hours=True)],
      [inc("A-001", ["A-001"], "data_exfiltration", 1, [("block_ip", "203.0.113.77"), ("isolate_host", "db-01")])],
      faults={"lookup_threat_intel": "always"}, warnings_contain=["threat-intelligence"]),
    S("T11", "Malware on a host missing from the asset inventory", [
        A(1, "09:00:00", "edr", "ws-999", "Attachment executed", 5, "guest1", process="setup.exe"),
        A(2, "09:01:00", "edr", "ws-999", "Malware detected by endpoint agent", 6, "guest1", family="loader-sim", action="allowed")],
      [inc("A-001", ["A-001", "A-002"], "malware", 2, [("isolate_host", "ws-999")])],
      warnings_contain=["ws-999"]),
    S("T12", "Feed with no valid alerts", ["", "garbage"], [], status="no_valid_alerts", rejected_lines=1),
    S("T13", "Administrator maintenance login at night with no change ticket", [
        A(1, "23:50:00", "auth", "ws-022", "Administrator maintenance login", 3, "admin1")],
      [inc("A-001", ["A-001"], "needs_review", 3, [])]),
    S("T14", "Administrator maintenance login covered by a change ticket", [
        A(1, "20:00:00", "auth", "ws-022", "Administrator maintenance login", 3, "admin1", change_ticket="CHG-1042")],
      [inc("A-001", ["A-001"], "benign_activity", 4, [])]),
    S("T15", "Intelligence lookup fails once, then recovers on retry", [
        A(1, "03:00:00", "auth", "vpn-gw", "Multiple failed logins", 5, "ravi", src_ip="203.0.113.10", count=60)],
      [inc("A-001", ["A-001"], "credential_attack", 3, [("block_ip", "203.0.113.10")])],
      faults={"lookup_threat_intel": {"fail_first": 1}}, warnings_absent=["threat-intelligence"], retry_seen=True),
]

if __name__ == "__main__":
    (ROOT / "eval" / "test_scenarios.json").write_text(json.dumps(TEST, indent=1))
    print(len(TEST), "test scenarios written")
