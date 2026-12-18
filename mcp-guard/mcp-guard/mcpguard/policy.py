"""Identity-bound RBAC. Effective permission = agent role grants AND on-behalf-of user role grants
(prevents the confused-deputy problem: an agent never exceeds the human it is acting for).
Default deny. Per-tool/per-action allowlists with argument constraints. Critical tools need an
unexpired, scoped approval (just-in-time elevation) in addition."""
import fnmatch, json, re
from dataclasses import dataclass, field
from datetime import datetime, timezone


def _ts(s):
    d = datetime.fromisoformat(s.replace("Z", "+00:00"))
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


@dataclass
class Session:
    agent: str
    user: str | None = None          # on-behalf-of human; None = autonomous agent
    server: str = "default"


@dataclass
class Decision:
    allow: bool
    reason: str
    code: str = ""
    approval: str | None = None
    detail: dict = field(default_factory=dict)


class Policy:
    def __init__(self, data: dict):
        self.d = data
        self.tools = data.get("tools", {})
        self.roles = data.get("roles", {})
        self.ids = data.get("identities", {})

    @classmethod
    def load(cls, path):
        with open(path) as f: return cls(json.load(f))

    def tool_meta(self, tool):
        return self.tools.get(tool, {})

    def owner_of(self, identity):
        return self.ids.get(identity, {}).get("owner", self.d.get("default_owner", "Security Engineering"))

    # ----- rule matching -----
    def _rules(self, identity, kind):
        for r in self.ids.get(identity, {}).get("roles", []):
            for rule in self.roles.get(r, {}).get(kind, []):
                yield r, rule

    def _tool_match(self, rule, tool):
        meta = self.tool_meta(tool)
        if "tool" in rule and not fnmatch.fnmatch(tool, rule["tool"]):
            return False
        if "action" in rule and rule["action"] != meta.get("action"):
            return False
        return "tool" in rule or "action" in rule

    @staticmethod
    def _arg_violation(constraints, args):
        for name, c in (constraints or {}).items():
            v = (args or {}).get(name)
            if v is None:
                if c.get("required", True):
                    return f"argument '{name}' required by policy"
                continue
            if "enum" in c and v not in c["enum"]:
                return f"argument '{name}'={str(v)[:40]!r} not in allowed set {c['enum']}"
            if "regex" in c and not re.fullmatch(c["regex"], str(v)):
                return f"argument '{name}' does not match required pattern"
            if "max" in c and not (isinstance(v, (int, float)) and v <= c["max"]):
                return f"argument '{name}' exceeds max {c['max']}"
        return None

    def _principal(self, identity, tool, args, listing):
        """-> ('deny'|'allow'|'none', why)"""
        if identity not in self.ids:
            return "none", f"identity '{identity}' is not registered"
        for role, rule in self._rules(identity, "deny"):
            if self._tool_match(rule, tool):
                return "deny", f"explicitly denied by role '{role}'"
        violation = None
        for role, rule in self._rules(identity, "allow"):
            if self._tool_match(rule, tool):
                if listing:
                    return "allow", role
                violation = self._arg_violation(rule.get("args"), args)
                if violation is None:
                    return "allow", role
        return "none", violation or f"no role of '{identity}' grants this tool"

    def approval_for(self, session, tool, when=None):
        when, expired = when or datetime.now(timezone.utc), None
        for a in self.d.get("approvals", []):
            if a["tool"] != tool or a["agent"] != session.agent:
                continue
            if a.get("user") and a["user"] != session.user:
                continue
            if _ts(a["expires"]) <= when:
                expired = a; continue
            return a, None
        return None, expired

    # ----- decision -----
    def evaluate(self, s: Session, tool: str, args=None, listing=False, when=None) -> Decision:
        meta = self.tool_meta(tool)
        if not meta:
            return Decision(False, f"tool '{tool}' is not defined in policy (default deny)", "UNKNOWN_TOOL")
        principals = [("agent", s.agent)] + ([("user", s.user)] if s.user else [])
        verdicts = {k: self._principal(i, tool, args, listing) for k, i in principals}
        for k, (v, why) in verdicts.items():
            if v == "deny":
                note = " (agent would exceed the user it acts for)" if k == "user" else ""
                return Decision(False, f"{k} {dict(principals)[k]}: {why}{note}", "CONFUSED_DEPUTY" if k == "user" else "EXPLICIT_DENY")
        appr, expired = (self.approval_for(s, tool, when) if meta.get("requires_approval") else (None, None))
        for k, (v, why) in verdicts.items():
            if v != "allow" and k == "agent" and expired and not appr:
                return Decision(False, f"tool requires an approved change ticket; approval {expired['id']} expired {expired['expires']}", "APPROVAL_EXPIRED")
            if v != "allow" and not (k == "agent" and appr):   # approval may elevate the agent only
                code = "ARG_CONSTRAINT" if "argument" in why else ("CONFUSED_DEPUTY" if k == "user" else "NOT_GRANTED")
                note = " (agent would exceed the user it acts for)" if k == "user" else ""
                return Decision(False, f"{k} {dict(principals)[k]}: {why}{note}", code)
        if meta.get("requires_approval") and not appr:
            msg = f"tool requires an approved change ticket; {'approval ' + expired['id'] + ' expired ' + expired['expires'] if expired else 'none on file'}"
            return Decision(False, msg, "APPROVAL_EXPIRED" if expired else "APPROVAL_REQUIRED")
        return Decision(True, "allowed by " + ", ".join(f"{dict(principals)[k]}:{w}" for k, (v, w) in verdicts.items() if v == "allow") +
                        (f"; approval {appr['id']} by {appr['approved_by']}" if appr else ""), "ALLOW", appr["id"] if appr else None)
