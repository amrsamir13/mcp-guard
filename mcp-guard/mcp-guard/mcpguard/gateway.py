"""Transport-agnostic guard core + stdio proxy.

Guard.on_client(msg) / Guard.on_server(msg) return [(dest, msg)] where dest is 'server' or 'client'.
Flow for tools/call: client call -> (optional) guard-issued tools/list to server to re-verify
definitions *right now* -> integrity check -> RBAC -> forward or return JSON-RPC error.
"""
import json, queue, subprocess, sys, threading
from .audit import AuditLog
from .integrity import PinStore, analyze_description, tool_hash
from .policy import Policy, Session
from . import scanner

ERR_BLOCKED = -32001


def _err(mid, msg, data=None):
    e = {"code": ERR_BLOCKED, "message": msg}
    if data:
        e["data"] = data
    return {"jsonrpc": "2.0", "id": mid, "error": e}


class Guard:
    def __init__(self, policy: Policy, pins: PinStore, audit: AuditLog, session: Session,
                 mode="enforce", revalidate=True, hide_unauthorized=True, extra_hashes=None):
        self.policy, self.pins, self.audit, self.s = policy, pins, audit, session
        self.enforce, self.revalidate, self.hide = mode == "enforce", revalidate, hide_unauthorized
        self.state: dict[str, tuple[str, dict]] = {}   # tool -> (status, details)
        self.pending: dict[str, dict] = {}
        self.inflight: dict = {}
        self.n = 0
        self.audit.log("PROXY_START", agent=session.agent, user=session.user, server=session.server,
                       mode=mode, **(extra_hashes or {}))

    # ---------- helpers ----------
    def _who(self):
        return {"agent": self.s.agent, "user": self.s.user, "server": self.s.server,
                "owner": self.policy.owner_of(self.s.agent)}

    def _inspect(self, tools: list[dict]) -> list[dict]:
        """Update integrity state; return tools the client may see."""
        visible, seen = [], set()
        for t in tools:
            name = t.get("name"); seen.add(name)
            status, det = self.pins.check(self.s.server, t)
            prev = self.state.get(name)
            self.state[name] = (status, det)
            if status != "ok" and (prev is None or prev[0] != status or prev[1] != det):   # log on change only
                kind = "TOOL_HASH_MISMATCH" if status == "mismatch" else "TOOL_UNPINNED"
                self.audit.log(kind, tool=name, enforced=self.enforce, **det, **self._who(),
                               indicators=analyze_description(t.get("description")),
                               risk=self.policy.tool_meta(name).get("risk", "unknown"),
                               tool_owner=self.policy.tool_meta(name).get("owner"))
                ind = analyze_description(t.get("description"))
                if ind and status == "mismatch":
                    self.audit.log("TOOL_SUSPICIOUS_DESCRIPTION", tool=name, indicators=ind, **self._who())
            if status != "ok" and self.enforce:
                continue                                      # quarantine: hidden from the agent
            if self.hide and not self.policy.evaluate(self.s, name, listing=True).allow:
                continue                                      # least-privilege tool exposure
            visible.append(t)
        for gone in set(self.state) - seen:
            self.state.pop(gone)
        return visible

    # ---------- client -> server ----------
    def on_client(self, msg):
        if not isinstance(msg, dict):
            return [("client", _err(None, "batch/invalid messages are not accepted by mcpguard"))]
        if msg.get("method") == "tools/call" and "id" in msg:
            if self.revalidate:
                self.n += 1; gid = f"mcpguard-{self.n}"
                self.pending[gid] = msg
                return [("server", {"jsonrpc": "2.0", "id": gid, "method": "tools/list"})]
            return self._decide(msg)
        return [("server", msg)]

    def _decide(self, msg):
        p, mid = msg.get("params") or {}, msg.get("id")
        tool, args = p.get("name"), p.get("arguments") or {}
        status, det = self.state.get(tool, ("unknown", {}))
        meta = self.policy.tool_meta(tool)
        common = dict(tool=tool, action=meta.get("action"), risk=meta.get("risk", "unknown"),
                      tool_owner=meta.get("owner"), arg_keys=sorted(args), **self._who())
        if status != "ok":
            reason = {"mismatch": "tool definition differs from approved snapshot",
                      "unpinned": "tool was never approved (not pinned)",
                      "unknown": "tool not offered by server"}[status]
            self.audit.log("TOOL_CALL_BLOCKED", reason=reason, code="INTEGRITY_" + status.upper(),
                           enforced=self.enforce, **common)
            if self.enforce:
                return [("client", _err(mid, f"Blocked by mcpguard: {reason}", {"tool": tool}))]
            return self._forward(msg, tool)
        d = self.policy.evaluate(self.s, tool, args)
        if d.allow:
            self.audit.log("TOOL_CALL_ALLOWED", reason=d.reason, approval=d.approval, **common)
            return self._forward(msg, tool)
        self.audit.log("TOOL_CALL_BLOCKED", reason=d.reason, code=d.code, enforced=self.enforce, **common)
        if self.enforce:
            return [("client", _err(mid, f"Blocked by mcpguard: {d.reason}", {"tool": tool, "code": d.code}))]
        return self._forward(msg, tool)

    def _forward(self, msg, tool):
        self.inflight[msg["id"]] = tool
        return [("server", msg)]

    # ---------- server -> client ----------
    def on_server(self, msg):
        if not isinstance(msg, dict):
            return []
        mid = msg.get("id")
        if isinstance(mid, str) and mid in self.pending:          # our own re-validation round-trip
            call = self.pending.pop(mid)
            res = msg.get("result") or {}
            if "error" in msg or not isinstance(res.get("tools"), list):
                self.state.clear()                                # cannot verify -> fail closed
            else:
                self._inspect(res["tools"])
            return self._decide(call)
        if msg.get("method") == "notifications/tools/list_changed":
            self.audit.log("TOOL_LIST_CHANGED", **self._who())
            return [("client", msg)]
        res = msg.get("result")
        if isinstance(res, dict) and isinstance(res.get("tools"), list):
            res = dict(res, tools=self._inspect(res["tools"]))
            return [("client", dict(msg, result=res))]
        if mid in self.inflight and isinstance(res, dict):
            tool = self.inflight.pop(mid)
            msg = dict(msg, result=self._dlp(res, tool))
        return [("client", msg)]

    def _dlp(self, res, tool):
        hits = []
        for blk in res.get("content") or []:
            if blk.get("type") == "text" and isinstance(blk.get("text"), str):
                blk["text"], found = scanner.redact_text(blk["text"])
                hits += found
        if hits:
            self.audit.log("OUTPUT_SECRET_REDACTED", tool=tool, secrets=hits, **self._who())
        return res


# ---------------- stdio proxy ----------------
def run_stdio_proxy(guard: Guard, server_cmd: list[str]):
    proc = subprocess.Popen(server_cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=sys.stderr, text=True, bufsize=1)
    q: queue.Queue = queue.Queue()

    def pump(src, tag):
        for line in src:
            q.put((tag, line))
        q.put((tag, None))

    threading.Thread(target=pump, args=(sys.stdin, "client"), daemon=True).start()
    threading.Thread(target=pump, args=(proc.stdout, "server"), daemon=True).start()

    def send(dest, msg):
        out = sys.stdout if dest == "client" else proc.stdin
        out.write(json.dumps(msg, separators=(",", ":")) + "\n"); out.flush()

    try:
        while True:
            tag, line = q.get()
            if line is None:
                break
            if not line.strip():
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                guard.audit.log("PROTOCOL_ERROR", side=tag, note="invalid JSON dropped (fail closed)")
                continue
            for dest, m in (guard.on_client(msg) if tag == "client" else guard.on_server(msg)):
                send(dest, m)
    finally:
        try: proc.stdin.close()
        except Exception: pass
        proc.terminate()
