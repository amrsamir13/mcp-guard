"""Event -> risk/control mapping + remediation ownership + SLAs.
Mapping is illustrative: validate against your own Statement of Applicability / control library."""

SEV_ORDER = ["info", "low", "medium", "high", "critical"]
SLA_DAYS = {"critical": 7, "high": 30, "medium": 90, "low": 180, "info": 365}

C_ACCESS = {"ISO27001:2022": ["A.5.15 Access control", "A.5.18 Access rights", "A.8.3 Information access restriction"],
            "NIST CSF 2.0": ["PR.AA-05 Access permissions / least privilege"],
            "OWASP LLM 2025": ["LLM06 Excessive Agency"],
            "COBIT 2019": ["DSS05.04 Manage user identity and logical access"]}
C_PRIV = {"ISO27001:2022": ["A.8.2 Privileged access rights", "A.5.18 Access rights"],
          "NIST CSF 2.0": ["PR.AA-05 Access permissions / least privilege"],
          "OWASP LLM 2025": ["LLM06 Excessive Agency"],
          "COBIT 2019": ["DSS05.04 Manage user identity and logical access"]}
C_INTEGRITY = {"ISO27001:2022": ["A.8.32 Change management", "A.8.9 Configuration management", "A.5.21 ICT supply chain"],
               "NIST CSF 2.0": ["PR.PS-01 Configuration management", "GV.SC-07 Supplier risk monitoring"],
               "OWASP LLM 2025": ["LLM01 Prompt Injection", "LLM03 Supply Chain"],
               "COBIT 2019": ["BAI10 Manage configuration"]}
C_SECRET = {"ISO27001:2022": ["A.5.17 Authentication information", "A.8.24 Use of cryptography"],
            "NIST CSF 2.0": ["PR.AA-01 Identities and credentials managed", "PR.DS-01 Data-at-rest protected"],
            "OWASP LLM 2025": ["LLM02 Sensitive Information Disclosure"],
            "COBIT 2019": ["DSS05.04 Manage user identity and logical access"]}
C_NETAUTH = {"ISO27001:2022": ["A.8.5 Secure authentication", "A.8.20 Networks security"],
             "NIST CSF 2.0": ["PR.AA-03 Users, services and hardware authenticated", "PR.IR-01 Networks protected"],
             "OWASP LLM 2025": ["LLM06 Excessive Agency"],
             "COBIT 2019": ["DSS05.02 Manage network and connectivity security"]}
C_DLP = {"ISO27001:2022": ["A.8.12 Data leakage prevention"],
         "NIST CSF 2.0": ["PR.DS-02 Data-in-transit protected"],
         "OWASP LLM 2025": ["LLM02 Sensitive Information Disclosure"],
         "COBIT 2019": ["DSS05.01 Protect against malicious software / data loss"]}
C_SUPPLY = {"ISO27001:2022": ["A.5.21 ICT supply chain", "A.8.9 Configuration management"],
            "NIST CSF 2.0": ["GV.SC-07 Supplier risk monitoring"],
            "OWASP LLM 2025": ["LLM03 Supply Chain"], "COBIT 2019": ["BAI10 Manage configuration"]}
C_LOG = {"ISO27001:2022": ["A.8.15 Logging", "A.5.33 Protection of records"],
         "NIST CSF 2.0": ["PR.PS-04 Log records generated"], "OWASP LLM 2025": [],
         "COBIT 2019": ["MEA01 Performance and conformance monitoring"]}

# event / finding type -> (title, controls, default severity, default owner role)
CATALOG = {
    "TOOL_CALL_BLOCKED":      ("Tool call blocked by policy", C_ACCESS, "high", "Application / Agent Owner"),
    "TOOL_HASH_MISMATCH":     ("Tool definition changed after approval (possible rug-pull / tool poisoning)", C_INTEGRITY, "critical", "MCP Server Owner + Security Operations"),
    "TOOL_UNPINNED":          ("Unapproved tool offered by server (quarantined)", C_INTEGRITY, "medium", "MCP Server Owner"),
    "TOOL_SUSPICIOUS_DESCRIPTION": ("Tool description contains injection indicators", C_INTEGRITY, "high", "MCP Server Owner + Security Operations"),
    "OUTPUT_SECRET_REDACTED": ("Secret found in tool output and redacted", C_DLP, "high", "MCP Server Owner"),
    "AUDIT_TAMPER_DETECTED":  ("Audit log integrity failure", C_LOG, "critical", "Security Operations"),
    "HARDCODED_SECRET":       ("Hardcoded secret / credential", C_SECRET, "high", "Repository Owner"),
    "ENV_NOT_GITIGNORED":     (".env file not excluded from version control", C_SECRET, "medium", "Repository Owner"),
    "WILDCARD_SCOPE":         ("Wildcard / over-broad scope or permission", C_PRIV, "high", "IAM / Platform Owner"),
    "WILDCARD_IAM":           ("Wildcard IAM action or resource", C_PRIV, "high", "IAM / Platform Owner"),
    "PRIV_ESCALATION_PATH":   ("IAM permission enabling privilege escalation", C_PRIV, "critical", "IAM / Platform Owner"),
    "PUBLIC_PRINCIPAL":       ("Policy trusts any principal ('*')", C_PRIV, "critical", "IAM / Platform Owner"),
    "AUTO_APPROVE":           ("Tool auto-approval enabled (no human-in-the-loop)", C_ACCESS, "high", "Agent Owner"),
    "UNAUTH_ENDPOINT":        ("MCP/tool endpoint without authentication", C_NETAUTH, "high", "MCP Server Owner"),
    "WEAK_TRANSPORT":         ("Endpoint uses cleartext / weak transport", C_NETAUTH, "medium", "MCP Server Owner"),
    "TLS_VERIFY_DISABLED":    ("TLS verification disabled", C_NETAUTH, "high", "MCP Server Owner"),
    "UNPINNED_PACKAGE":       ("MCP server package not version-pinned", C_SUPPLY, "medium", "Agent Owner"),
    "SHELL_COMMAND_SERVER":   ("MCP server launched through a shell", C_SUPPLY, "medium", "Agent Owner"),
    "OVERBROAD_FILESYSTEM":   ("MCP filesystem server exposes broad path", C_PRIV, "high", "Agent Owner"),
}
CONTROL_DEFAULT = ("Security event", C_LOG, "info", "Security Engineering")


def lookup(kind):
    return CATALOG.get(kind, CONTROL_DEFAULT)


def sev_max(a, b):
    return a if SEV_ORDER.index(a) >= SEV_ORDER.index(b) else b


def flat_controls(ctrls):
    return [f"{fw}: {c}" for fw, cs in ctrls.items() for c in cs]
