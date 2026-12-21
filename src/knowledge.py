"""Fixed vocabularies: alert signatures, MITRE ATT&CK mapping, categories, priorities, actions."""

# alert signature (as a vendor might write it) -> (indicator tag, ATT&CK technique id)
SIGNATURES = {
    "Multiple failed logins": ("auth_failed_burst", "T1110"),
    "Successful login after repeated failures": ("auth_success_after_failures", "T1078"),
    "Login from unusual country": ("auth_unusual_geo", "T1078"),
    "Phishing link delivered": ("email_phishing_link", "T1566"),
    "Malicious attachment delivered": ("email_malicious_attachment", "T1566"),
    "User clicked tracked link": ("user_clicked_link", "T1566"),
    "Credentials submitted to lookalike site": ("credentials_submitted", "T1056"),
    "Attachment executed": ("attachment_executed", "T1204"),
    "Malware detected by endpoint agent": ("edr_malware", "T1204"),
    "Persistence mechanism created": ("persistence_created", "T1547"),
    "Mass file rename": ("mass_file_rename", "T1486"),
    "Shadow copies deleted": ("shadow_copy_deleted", "T1490"),
    "Ransom note created": ("ransom_note", "T1486"),
    "Large outbound transfer": ("large_outbound_transfer", "T1048"),
    "Database bulk export": ("db_bulk_export", "T1213"),
    "Port scan detected": ("port_scan", "T1046"),
    "Administrator maintenance login": ("admin_maintenance", "T1078"),
    "Unclassified anomaly": ("generic_anomaly", ""),
}

ATTACK_NAMES = {
    "T1110": "Brute Force", "T1078": "Valid Accounts", "T1566": "Phishing", "T1056": "Input Capture",
    "T1204": "User Execution", "T1547": "Boot or Logon Autostart Execution",
    "T1486": "Data Encrypted for Impact", "T1490": "Inhibit System Recovery",
    "T1048": "Exfiltration Over Alternative Protocol", "T1213": "Data from Information Repositories",
    "T1046": "Network Service Discovery",
}

CATEGORIES = ["ransomware", "data_exfiltration", "account_compromise", "phishing", "malware",
              "credential_attack", "reconnaissance", "benign_activity", "needs_review"]

PRIORITY_NAMES = {1: "P1 critical", 2: "P2 high", 3: "P3 medium", 4: "P4 low"}

# Actions that change something outside this program. They are only ever PROPOSED, and need approval.
CONSEQUENTIAL = {"isolate_host", "disable_account", "reset_credentials", "block_ip", "block_domain",
                 "delete_email"}

ALERT_FIELDS = {"id", "ts", "source", "host", "signature", "severity"}
