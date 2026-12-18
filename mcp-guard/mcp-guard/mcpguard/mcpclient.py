"""Tiny MCP stdio client used for tool approval/pinning and by the demo."""
import json, subprocess

class StdioClient:
    def __init__(self, cmd, env=None):
        self.p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1, env=env)
        self.i = 0

    def send(self, method, params=None, notify=False):
        m = {"jsonrpc": "2.0", "method": method}
        if params is not None: m["params"] = params
        if not notify:
            self.i += 1; m["id"] = self.i
        self.p.stdin.write(json.dumps(m) + "\n"); self.p.stdin.flush()
        return m.get("id")

    def recv_until(self, mid):
        while True:
            line = self.p.stdout.readline()
            if not line: raise EOFError("server closed")
            m = json.loads(line)
            if m.get("id") == mid: return m

    def request(self, method, params=None):
        return self.recv_until(self.send(method, params))

    def initialize(self):
        r = self.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                        "clientInfo": {"name": "mcpguard-client", "version": "1"}})
        self.send("notifications/initialized", notify=True)
        return r

    def list_tools(self):
        tools, cursor = [], None
        while True:
            r = self.request("tools/list", {"cursor": cursor} if cursor else {})
            res = r.get("result", {}); tools += res.get("tools", [])
            cursor = res.get("nextCursor")
            if not cursor: return tools

    def call(self, name, args=None):
        return self.request("tools/call", {"name": name, "arguments": args or {}})

    def close(self):
        try: self.p.stdin.close()
        except Exception: pass
        try: self.p.wait(timeout=3)
        except Exception: self.p.kill()
