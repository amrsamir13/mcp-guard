"""Audit / exception report generated ONLY from the hash-chained log (single source of truth)."""
import html, json
from collections import Counter, OrderedDict
from datetime import datetime, timedelta
from . import audit, controls

RUNTIME_EXC = {"TOOL_CALL_BLOCKED", "TOOL_HASH_MISMATCH", "TOOL_UNPINNED", "TOOL_SUSPICIOUS_DESCRIPTION", "OUTPUT_SECRET_REDACTED"}


def _due(ts, sev):
    d = datetime.fromisoformat(ts.replace("Z", "+00:00")) + timedelta(days=controls.SLA_DAYS[sev])
    return d.date().isoformat()


def build(path, key=None, expect_head=None):
    ver = audit.verify(path, key, expect_head)
    recs = [r for r in audit.read_records(path) if "_corrupt_line" not in r]
    allowed, sessions = Counter(), []
    groups: OrderedDict = OrderedDict()
    for r in recs:
        t, d, ts = r["type"], r["data"], r["ts"]
        if t == "PROXY_START":
            sessions.append({"ts": ts, **{k: d.get(k) for k in ("agent", "user", "server", "mode")}})
        elif t == "TOOL_CALL_ALLOWED":
            allowed[(d["agent"], d.get("user") or "-", d["tool"], d.get("action") or "-")] += 1
        elif t in RUNTIME_EXC or t == "SCAN_FINDING":
            ftype = d.get("finding_type", t)
            title, ctrls, dsev, owner_role = controls.lookup(ftype)
            if t == "TOOL_CALL_BLOCKED":
                sev = d.get("risk") if d.get("risk") in controls.SEV_ORDER else dsev
                if str(d.get("code", "")).startswith("INTEGRITY"): sev = controls.sev_max(sev, "high")
                key_ = (t, d["agent"], d.get("user"), d["tool"], d.get("code"), d.get("reason"))
                subject = f"{d['agent']}" + (f" on behalf of {d['user']}" if d.get("user") else "") + f" → {d['tool']}"
                what, why, owner = "Blocked tool call", d.get("reason"), d.get("owner") or owner_role
            elif t in ("TOOL_HASH_MISMATCH", "TOOL_UNPINNED", "TOOL_SUSPICIOUS_DESCRIPTION"):
                sev = dsev
                key_ = (t, d.get("server"), d["tool"], d.get("current_hash") or json.dumps(d.get("indicators")))
                subject = f"{d.get('server')}/{d['tool']}"
                what = title
                why = ("changed: " + ", ".join(d.get("changed_parts", [])) + (" | diff: " + d["description_diff"].replace("\n", " ⏎ ")[:300] if d.get("description_diff") else "")) if t == "TOOL_HASH_MISMATCH" else ("; ".join(d.get("indicators") or []) or "tool not in approved snapshot")
                owner = d.get("tool_owner") or owner_role
            elif t == "OUTPUT_SECRET_REDACTED":
                sev, key_ = dsev, (t, d["tool"], d["agent"])
                subject, what = f"{d['server']}/{d['tool']}", title
                why = f"{len(d['secrets'])} secret(s) in output: " + ", ".join(sorted({s['kind'] for s in d["secrets"]}))
                owner = owner_role
            else:  # scan finding
                sev, key_ = d["severity"], (t, d["id"])
                subject, what = f"{d['file']}:{d['line']}", d["title"]
                why = f"evidence: {d['evidence']} | fix: {d['recommendation']}"
                owner = d["owner"]
            g = groups.setdefault(key_, {"type": ftype, "category": "Runtime" if t != "SCAN_FINDING" else "Static scan", "severity": sev,
                                         "subject": subject, "what": what, "why": why, "owner": owner, "count": 0,
                                         "first": ts, "last": ts, "controls": controls.flat_controls(ctrls)})
            g["count"] += 1; g["last"] = ts
    exc = sorted(groups.values(), key=lambda g: (-controls.SEV_ORDER.index(g["severity"]), g["first"]))
    for i, g in enumerate(exc, 1):
        g["id"] = f"EXC-{i:03d}"; g["due"] = _due(g["first"], g["severity"]); g["status"] = "Open"
    cov = Counter(c for g in exc for c in g["controls"])
    return {"generated": audit.now_iso(), "log": path, "integrity": ver, "records": len(recs), "sessions": sessions,
            "allowed": [{"agent": a, "user": u, "tool": t, "action": ac, "count": n} for (a, u, t, ac), n in sorted(allowed.items())],
            "exceptions": exc, "sev_counts": dict(Counter(g["severity"] for g in exc)),
            "blocked_total": sum(g["count"] for g in exc if g["type"] == "TOOL_CALL_BLOCKED"),
            "allowed_total": sum(allowed.values()), "coverage": cov.most_common()}


def to_json(rep): return json.dumps(rep, indent=2)


def to_markdown(rep):
    v, L = rep["integrity"], []
    status = "✅ VERIFIED" if v["ok"] else "❌ TAMPERING / INTEGRITY FAILURE"
    L += ["# MCP Guard — Audit & Exception Report", "", f"Generated: {rep['generated']}  ", f"Log: `{rep['log']}` ({rep['records']} records)  ",
          f"**Audit-chain integrity: {status}** — head seq {v['head']['seq']}, hash `{str(v['head']['hash'])[:16]}…`", ""]
    for p in v["problems"]: L.append(f"- ⚠ seq {p['seq']}: {p['problem']}")
    L += ["", "## 1. Summary", "", f"- Tool calls allowed: **{rep['allowed_total']}**; blocked: **{rep['blocked_total']}**",
          f"- Open exceptions: **{len(rep['exceptions'])}** — " + (", ".join(f"{n} {s}" for s, n in sorted(rep['sev_counts'].items(), key=lambda x: -controls.SEV_ORDER.index(x[0]))) or "none"),
          f"- Proxy sessions observed: {len(rep['sessions'])}", "", "## 2. Exception register", "",
          "| ID | Sev | Category | Subject | What | Why | Control mapping | Owner | Due | Count |", "|---|---|---|---|---|---|---|---|---|---|"]
    esc = lambda s: str(s).replace("|", "\\|").replace("\n", " ")
    for g in rep["exceptions"]:
        L.append(f"| {g['id']} | {g['severity'].upper()} | {g['category']} | {esc(g['subject'])} | {esc(g['what'])} | {esc(g['why'])[:260]} | " +
                 "<br>".join(esc(c) for c in g["controls"]) + f" | {esc(g['owner'])} | {g['due']} | {g['count']} |")
    L += ["", "## 3. Allowed tool calls (access-review evidence)", "", "| Agent | On behalf of | Tool | Action | Calls |", "|---|---|---|---|---|"]
    L += [f"| {a['agent']} | {a['user']} | {a['tool']} | {a['action']} | {a['count']} |" for a in rep["allowed"]] or ["| – | – | – | – | 0 |"]
    L += ["", "## 4. Control coverage (exceptions per control)", "", "| Control | Exceptions |", "|---|---|"] + [f"| {esc(c)} | {n} |" for c, n in rep["coverage"]]
    L += ["", "## 5. Method & limits", "",
          "- Every record is hash-chained (`prev` + `hash`); any edit, deletion, insertion or reorder breaks verification. Use `MCPGUARD_AUDIT_KEY` (HMAC) and store the head hash externally to also detect tail truncation / full rewrite.",
          "- Severity for blocked calls follows the tool's risk rating in policy; SLA: critical 7d, high 30d, medium 90d, low 180d. Owners come from policy (`identities.*.owner`, `tools.*.owner`) and `owners.json` for static findings.",
          "- Control mappings are illustrative; reconcile against your SoA / control library before using as audit evidence.",
          "- Scanner findings contain redacted previews + SHA-256 fingerprints only; no secret values are stored."]
    return "\n".join(L) + "\n"


def to_html(rep):
    v, e = rep["integrity"], html.escape
    col = {"critical": "#b42318", "high": "#d9480f", "medium": "#b7791f", "low": "#2b6cb0", "info": "#718096"}
    rows = "".join(f"<tr><td>{g['id']}</td><td><b style='color:{col[g['severity']]}'>{g['severity'].upper()}</b></td><td>{e(g['category'])}</td><td>{e(g['subject'])}</td>"
                   f"<td>{e(g['what'])}</td><td>{e(str(g['why'])[:300])}</td><td>{'<br>'.join(e(c) for c in g['controls'])}</td><td>{e(g['owner'])}</td><td>{g['due']}</td><td>{g['count']}</td></tr>" for g in rep["exceptions"])
    al = "".join(f"<tr><td>{e(a['agent'])}</td><td>{e(a['user'])}</td><td>{e(a['tool'])}</td><td>{e(a['action'])}</td><td>{a['count']}</td></tr>" for a in rep["allowed"])
    cov = "".join(f"<tr><td>{e(c)}</td><td>{n}</td></tr>" for c, n in rep["coverage"])
    ok = f"<span style='color:#1a7f37'>✅ VERIFIED</span>" if v["ok"] else "<span style='color:#b42318'>❌ INTEGRITY FAILURE</span>"
    probs = "".join(f"<li>seq {p['seq']}: {e(p['problem'])}</li>" for p in v["problems"])
    sev = " · ".join(f"{n} {s}" for s, n in rep["sev_counts"].items())
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>MCP Guard Audit Report</title><style>
body{{font:14px/1.45 system-ui,sans-serif;margin:24px;max-width:1300px}}table{{border-collapse:collapse;width:100%;margin:8px 0 24px;display:block;overflow-x:auto}}
th,td{{border:1px solid #d0d7de;padding:6px 8px;text-align:left;vertical-align:top;font-size:12.5px}}th{{background:#f6f8fa}}h1,h2{{margin:.6em 0 .3em}}</style></head><body>
<h1>MCP Guard — Audit &amp; Exception Report</h1><p>Generated {rep['generated']} · {rep['records']} records · chain head seq {v['head']['seq']} <code>{str(v['head']['hash'])[:16]}…</code></p>
<p><b>Audit-chain integrity: {ok}</b></p><ul>{probs}</ul>
<h2>Summary</h2><p>Allowed calls <b>{rep['allowed_total']}</b> · blocked <b>{rep['blocked_total']}</b> · open exceptions <b>{len(rep['exceptions'])}</b> ({e(sev)})</p>
<h2>Exception register</h2><table><tr><th>ID</th><th>Severity</th><th>Category</th><th>Subject</th><th>What</th><th>Why</th><th>Control mapping</th><th>Remediation owner</th><th>Due</th><th>Count</th></tr>{rows}</table>
<h2>Allowed tool calls (access-review evidence)</h2><table><tr><th>Agent</th><th>On behalf of</th><th>Tool</th><th>Action</th><th>Calls</th></tr>{al}</table>
<h2>Control coverage</h2><table><tr><th>Control</th><th>Exceptions</th></tr>{cov}</table>
<p style="color:#57606a">Hash-chained log is the single source of truth. Mappings are illustrative; reconcile with your SoA. Scanner evidence is redacted.</p></body></html>"""
