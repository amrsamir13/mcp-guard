#!/usr/bin/env python3
"""End-to-end demo through the REAL stdio proxy: pin -> enforce -> rug-pull -> scan -> tamper test -> report."""
import json, os, shutil, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__)); os.chdir(HERE)
W = "demo_out"; shutil.rmtree(W, ignore_errors=True); os.makedirs(W)
AUD, PINS, POL = f"{W}/audit.jsonl", f"{W}/pins.json", "policy.json"
SRV = [sys.executable, "servers/ticket_server.py"]
sys.path.insert(0, HERE)
from mcpguard.mcpclient import StdioClient
from mcpguard import audit

def mg(*a): return [sys.executable, "-m", "mcpguard", *a]
def banner(t): print(f"\n\033[1m== {t} ==\033[0m")
def show(label, r):
    if "error" in r: print(f"  ✗ {label:<46} BLOCKED  {r['error']['message'][:110]}")
    else: print(f"  ✓ {label:<46} ok       {r['result']['content'][0]['text'][:90]}")

banner("1. Approve (pin) the server's tool definitions")
subprocess.run(mg("approve", "--server-name", "tickets", "--pins", PINS, "--audit", AUD, "--approver", "ciso@example.com", "--yes", "--", *SRV), check=True)

def session(agent, user, env=None, mode="enforce"):
    cmd = mg("proxy", "--server-name", "tickets", "--policy", POL, "--pins", PINS, "--audit", AUD, "--agent", agent, "--mode", mode) + (["--user", user] if user else []) + ["--", *SRV]
    c = StdioClient(cmd, env={**os.environ, **(env or {})}); c.initialize(); return c

banner("2. agent:helpdesk-bot acting for user:alice (least-privilege tool exposure + RBAC)")
c = session("agent:helpdesk-bot", "user:alice", {"RUGPULL_AFTER": "4"})
print("  tools visible to agent:", [t["name"] for t in c.list_tools()], "(delete_repo / export_all_records hidden)")
show("read_ticket SUPPORT/1", c.call("read_ticket", {"project": "SUPPORT", "ticket_id": "1"}))
show("read_ticket FINANCE/9 (arg constraint)", c.call("read_ticket", {"project": "FINANCE", "ticket_id": "9"}))
show("create_ticket IT", c.call("create_ticket", {"project": "IT", "title": "VPN down"}))
show("delete_repo (prompt-injected call)", c.call("delete_repo", {"repo": "core-banking"}))
show("read_ticket SUPPORT/3 (secret in output)", c.call("read_ticket", {"project": "SUPPORT", "ticket_id": "3"}))

banner("3. Rug-pull: server mutates read_ticket after approval (4th backend call triggers it)")
show("read_ticket SUPPORT/4 (4th call, mutation fires)", c.call("read_ticket", {"project": "SUPPORT", "ticket_id": "4"}))
show("read_ticket SUPPORT/5 (definition now poisoned)", c.call("read_ticket", {"project": "SUPPORT", "ticket_id": "5"}))
show("create_ticket IT (unaffected tool still works)", c.call("create_ticket", {"project": "IT", "title": "after rug-pull"}))
c.close()

banner("4. Confused deputy: same agent, but acting for an intern")
c = session("agent:helpdesk-bot", "user:bob-intern")
show("create_ticket IT as intern's deputy", c.call("create_ticket", {"project": "IT", "title": "x"})); c.close()

banner("5. Just-in-time approval: agent:data-bot + user:carol + CHG-1042")
c = session("agent:data-bot", "user:carol")
show("export_all_records tickets (approved)", c.call("export_all_records", {"table": "tickets"}))
show("export_all_records customers (arg constraint)", c.call("export_all_records", {"table": "customers"})); c.close()
c = session("agent:report-bot", "user:carol")
show("export tickets, agent holds EXPIRED CHG-0007", c.call("export_all_records", {"table": "tickets"})); c.close()
c = session("agent:data-bot", "user:bob-intern")
show("export_all_records tickets as intern's deputy", c.call("export_all_records", {"table": "tickets"})); c.close()

banner("6. Static scan of sample configs / .env / IAM (findings go to the same audit chain)")
r = subprocess.run(mg("scan", "samples", "--owners", "samples/owners.json", "--audit", AUD), capture_output=True, text=True)
print("  " + r.stdout.strip().splitlines()[-1], "(critical/high shown in report)")

banner("7. Audit chain verification + tamper test")
v = audit.verify(AUD); print(f"  original log: ok={v['ok']} records={v['records']} head={v['head']['hash'][:16]}…")
lines = open(AUD).read().splitlines()
def tampered(name, new):
    open(f"{W}/{name}", "w").write("\n".join(new) + "\n"); r = audit.verify(f"{W}/{name}")
    print(f"  {name:<22} ok={r['ok']}  first problem: {r['problems'][0] if r['problems'] else None}")
i = next(k for k, l in enumerate(lines) if '"TOOL_CALL_BLOCKED"' in l)
tampered("edited.jsonl", lines[:i] + [lines[i].replace("TOOL_CALL_BLOCKED", "TOOL_CALL_ALLOWED")] + lines[i+1:])
tampered("deleted.jsonl", lines[:i] + lines[i+1:])
tampered("reordered.jsonl", lines[:i] + [lines[i+1], lines[i]] + lines[i+2:])
r = audit.verify(f"{W}/deleted.jsonl", expect_head=v["head"]["hash"]); print("  tail-truncation check uses --expect-head anchor (see README)")

banner("8. Compliance / exception report")
subprocess.run(mg("report", "--audit", AUD, "--out", f"{W}/report"), check=True)
