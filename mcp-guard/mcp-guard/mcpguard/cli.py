import argparse, json, os, sys
from . import audit, scanner, report, controls
from .audit import AuditLog
from .gateway import Guard, run_stdio_proxy
from .integrity import PinStore, analyze_description, file_sha256, tool_hash
from .mcpclient import StdioClient
from .policy import Policy, Session


def split_cmd(argv):
    return (argv[:argv.index("--")], argv[argv.index("--") + 1:]) if "--" in argv else (argv, [])


def cmd_approve(a, srv):
    if not srv: sys.exit("usage: mcpguard approve ... -- <server command>")
    c = StdioClient(srv); c.initialize(); tools = c.list_tools(); c.close()
    print(f"Server '{a.server_name}' offers {len(tools)} tools:")
    for t in tools:
        flags = analyze_description(t.get("description"))
        print(f"  - {t['name']:<22} {tool_hash(t)[:12]}  {'⚠ ' + '; '.join(flags) if flags else ''}")
    bad = any(analyze_description(t.get("description")) for t in tools)
    if bad and not a.force:
        sys.exit("Refusing to pin tools with suspicious descriptions (use --force after manual review).")
    if not a.yes and input("Pin these definitions as the approved baseline? [y/N] ").lower() != "y":
        sys.exit("aborted")
    PinStore(a.pins).pin(a.server_name, tools, a.approver)
    AuditLog(a.audit).log("TOOLS_PINNED", server=a.server_name, approver=a.approver,
                          tools={t["name"]: tool_hash(t) for t in tools}, suspicious={t["name"]: analyze_description(t.get("description")) for t in tools if analyze_description(t.get("description"))})
    print("pinned ->", a.pins)


def cmd_proxy(a, srv):
    if not srv: sys.exit("usage: mcpguard proxy ... -- <server command>")
    pol = Policy.load(a.policy)
    g = Guard(pol, PinStore(a.pins), AuditLog(a.audit), Session(a.agent, a.user, a.server_name), a.mode,
              revalidate=not a.no_revalidate, extra_hashes={"policy_sha256": file_sha256(a.policy), "pins_sha256": file_sha256(a.pins)})
    run_stdio_proxy(g, srv)


def cmd_scan(a, _):
    owners = json.load(open(a.owners)) if a.owners else {}
    fs = scanner.scan_path(a.path, owners)
    log = AuditLog(a.audit) if a.audit else None
    if log: log.log("SCAN_START", path=os.path.abspath(a.path))
    for f in fs:
        d = dict(vars(f), finding_type=f.type)
        if log: log.log("SCAN_FINDING", **d)
        print(f"[{f.severity.upper():8}] {f.type:<22} {f.file}:{f.line}  {f.title}  ({f.evidence})  owner={f.owner}")
    if log: log.log("SCAN_COMPLETE", findings=len(fs))
    print(f"\n{len(fs)} finding(s)")
    sys.exit(1 if any(f.severity in ("critical", "high") for f in fs) and a.fail_on_high else 0)


def cmd_verify(a, _):
    v = audit.verify(a.audit, expect_head=a.expect_head)
    print(json.dumps(v, indent=2)); sys.exit(0 if v["ok"] else 2)


def cmd_report(a, _):
    rep = report.build(a.audit, expect_head=a.expect_head)
    os.makedirs(a.out, exist_ok=True)
    for ext, fn in (("md", report.to_markdown), ("html", report.to_html), ("json", report.to_json)):
        open(os.path.join(a.out, f"audit_report.{ext}"), "w").write(fn(rep))
    print(f"report written to {a.out}/ (integrity ok={rep['integrity']['ok']}, exceptions={len(rep['exceptions'])})")


def main(argv=None):
    argv, srv = split_cmd(argv if argv is not None else sys.argv[1:])
    ap = argparse.ArgumentParser(prog="mcpguard"); sp = ap.add_subparsers(dest="cmd", required=True)
    def add(name, fn, *opts):
        p = sp.add_parser(name); p.set_defaults(fn=fn)
        for o, kw in opts: p.add_argument(o, **kw)
        return p
    A = ("--audit", dict(default="audit.jsonl"))
    add("approve", cmd_approve, ("--server-name", dict(required=True)), ("--pins", dict(default="pins.json")), A, ("--approver", dict(required=True)),
        ("--yes", dict(action="store_true")), ("--force", dict(action="store_true")))
    add("proxy", cmd_proxy, ("--server-name", dict(required=True)), ("--policy", dict(required=True)), ("--pins", dict(default="pins.json")), A,
        ("--agent", dict(required=True)), ("--user", dict(default=None)), ("--mode", dict(choices=["enforce", "monitor"], default="enforce")),
        ("--no-revalidate", dict(action="store_true")))
    add("scan", cmd_scan, ("path", dict()), A, ("--owners", dict()), ("--fail-on-high", dict(action="store_true")))
    add("verify", cmd_verify, A, ("--expect-head", dict()))
    add("report", cmd_report, A, ("--out", dict(default="report")), ("--expect-head", dict()))
    a = ap.parse_args(argv); a.fn(a, srv)

if __name__ == "__main__":
    main()
