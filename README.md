# mcpguard — MCP / Agent Permission-Boundary Guard + Shadow-Secret Scanner

Pure-stdlib Python (3.10+, no dependencies). A local stdio proxy that sits between an AI agent client and any MCP server,
plus a static scanner and a hash-chained audit trail that feeds a compliance exception report.

```
 agent client ──stdio──▶ [ mcpguard proxy ] ──stdio──▶ MCP server
                          │ 1 re-verify tool hashes (guard-issued tools/list before every call)
                          │ 2 identity-bound RBAC (agent ∩ on-behalf-of user), arg constraints, approvals
                          │ 3 output DLP (secrets redacted)      └─▶ audit.jsonl (hash-chained)
 scanner (configs/.env/IAM) ───────────────────────────────────────▶ audit.jsonl ─▶ report (md/html/json)
```

## Quick start
```bash
python3 demo.py                      # full scenario through the real proxy, writes demo_out/
python3 -m unittest discover -s tests
python3 -m mcpguard approve --server-name tickets --approver you@corp --pins pins.json --audit audit.jsonl -- python3 servers/ticket_server.py
python3 -m mcpguard proxy --server-name tickets --policy policy.json --pins pins.json --audit audit.jsonl \
        --agent agent:helpdesk-bot --user user:alice -- python3 servers/ticket_server.py      # point your MCP client at this command
python3 -m mcpguard scan ./repo --owners samples/owners.json --audit audit.jsonl [--fail-on-high]
python3 -m mcpguard verify --audit audit.jsonl [--expect-head <hash>]
python3 -m mcpguard report --audit audit.jsonl --out report/
export MCPGUARD_AUDIT_KEY=...        # optional: HMAC-chain the log (recommended)
```

## What it does
| Problem | Mechanism | Where |
|---|---|---|
| Tool poisoning / rug-pull | SHA-256 over name+title+description+inputSchema+outputSchema+annotations pinned at approval; re-checked **before every tools/call**; mutated or unapproved tools are quarantined (hidden + blocked), diff + injection heuristics logged | `integrity.py`, `gateway.py` |
| Confused deputy / over-privilege | Default-deny RBAC; effective permission = agent roles **∩** acting user's roles; per-tool/per-action allow+deny, argument constraints (enum/regex/max), just-in-time approvals with expiry for critical tools; unauthorized tools hidden from `tools/list` | `policy.py` |
| Secret leakage in responses | Tool output scanned/redacted before reaching the model | `gateway.py`, `scanner.redact_text` |
| Static secrets & over-privilege | Token regexes + entropy/key-name heuristics; MCP config checks (literal env/header/argv secrets, unauth/cleartext endpoints, 0.0.0.0, TLS off, auto-approve, wildcard scopes, unpinned `npx`, shell launch, `/` filesystem); AWS IAM (`*`, `iam:PassRole *`, `Principal:*`) and Azure/Entra (`actions:*`, root scope, `Directory.ReadWrite.All`…) | `scanner.py` |
| Tamper-evident evidence | JSONL, each record = seq + prev-hash + hash (SHA-256 or HMAC); detects edit/delete/insert/reorder; `--expect-head` anchor detects tail truncation | `audit.py` |
| Audit/exception report | Built only from the verified log: severity, why, ISO 27001:2022 / NIST CSF 2.0 / OWASP LLM / COBIT mapping, remediation owner, SLA due date, counts, access-review evidence | `report.py`, `controls.py` |

## Policy (policy.json)
`tools` (action, risk, owner, requires_approval) · `roles` (allow/deny rules by `tool` glob or `action`, with `args` constraints) ·
`identities` (roles, owner) · `approvals` (change ticket, tool, agent, optional user, expiry).
Evaluation order: unknown tool → deny; explicit deny (agent or user) → deny; each principal must be allowed (an approval may elevate the *agent* only);
`requires_approval` tools additionally need a valid approval.

## Honest limitations (read before using as a control)
- Transport: MCP **stdio** only. The `Guard` core is transport-agnostic — a Streamable-HTTP/SSE adapter is the natural next step.
- Identity is **session-bound by the operator** (`--agent/--user`), not derived from a verified token. In production bind it to an OIDC/Entra token or mTLS identity; never trust identity fields sent by the agent.
- Hash pinning detects *change*, not *malice*: a malicious tool pinned on day one passes. Heuristics help at approval time, a human must review.
- The audit file protects against editing, not against an attacker with write access who re-chains **without** the HMAC key and removes the tail: use `MCPGUARD_AUDIT_KEY`, ship the head hash off-box (WORM / SIEM), and run `verify --expect-head`.
- Scanner is regex/heuristic (false positives/negatives expected); inline `mcpguard:ignore` suppresses a line.
- Control mappings are illustrative — reconcile with your own SoA/control library.

## Note 
This is a local stdio proxy prototype. For production, you need to bind identity to OIDC/Entra tokens, use an HMAC audit key, ship the head hash off-box, and add support for Streamable HTTP/SSE MCP transports.
