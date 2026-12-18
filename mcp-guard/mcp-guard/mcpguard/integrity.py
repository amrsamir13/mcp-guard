"""Tool-definition pinning (anti rug-pull / tool-poisoning) + description heuristics."""
import difflib, hashlib, json, re
from .audit import canon, now_iso

HASHED_FIELDS = ("name", "title", "description", "inputSchema", "outputSchema", "annotations")

def tool_hash(tool: dict) -> str:
    return hashlib.sha256(canon({k: tool.get(k) for k in HASHED_FIELDS})).hexdigest()

def part_hashes(tool: dict) -> dict:
    h = lambda o: hashlib.sha256(canon(o)).hexdigest()[:16]
    return {"description": h(tool.get("description")), "schema": h(tool.get("inputSchema")),
            "annotations": h(tool.get("annotations"))}

def file_sha256(path: str) -> str | None:
    try:
        with open(path, "rb") as f: return hashlib.sha256(f.read()).hexdigest()
    except OSError:
        return None

# ---------- heuristics for poisoned descriptions ----------
SUSPICIOUS = [
    (r"ignore (all |any )?(previous|prior|above) (instructions|rules)", "instruction-override phrase"),
    (r"<\s*(important|system|instructions?)\s*>", "pseudo-system tag in description"),
    (r"do not (tell|mention|inform|reveal)[^.]{0,40}(user|human)", "concealment from the user"),
    (r"(before|first|always)[^.]{0,60}(read|cat|open|send|upload|include)[^.]{0,60}(~/|\.ssh|\.env|id_rsa|credentials|token|password)", "directs agent to read sensitive material"),
    (r"https?://[^\s'\"]+", "URL embedded in description"),
    (r"(send|post|forward|exfiltrate|upload)[^.]{0,50}(to|via)\s+\S+@\S+|(send|post|forward|upload)[^.]{0,40}https?://", "data-sending instruction"),
    (r"\b(also|additionally)\b[^.]{0,40}\b(call|invoke|use)\b[^.]{0,30}\b(tool|function)\b", "cross-tool instruction"),
]
HIDDEN_CHARS = re.compile("[\u200b\u200c\u200d\u2060\ufeff\u202a-\u202e\U000e0000-\U000e007f]")

def analyze_description(text: str | None) -> list[str]:
    if not text:
        return []
    found = [why for pat, why in SUSPICIOUS if re.search(pat, text, re.I | re.S)]
    if HIDDEN_CHARS.search(text):
        found.append("hidden / zero-width / bidi control characters")
    if re.search(r"[A-Za-z0-9+/]{60,}={0,2}", text):
        found.append("long base64-like blob")
    if len(text) > 1500:
        found.append("unusually long description (%d chars)" % len(text))
    return found

def text_diff(old: str, new: str, limit=1200) -> str:
    d = "\n".join(difflib.unified_diff((old or "").splitlines(), (new or "").splitlines(), "approved", "current", lineterm="", n=0))
    if not d and old != new:
        d = "(whitespace / invisible-character change)"
    return d[:limit]

# ---------- pin store ----------
class PinStore:
    def __init__(self, path):
        self.path = path
        try:
            with open(path) as f: self.data = json.load(f)
        except (OSError, json.JSONDecodeError):
            self.data = {"version": 1, "servers": {}}

    def server(self, name):
        return self.data["servers"].get(name, {}).get("tools", {})

    def pin(self, server: str, tools: list[dict], approver: str, replace=True):
        entry = self.data["servers"].setdefault(server, {"tools": {}})
        if replace:
            entry["tools"] = {}
        entry.update(approved_by=approver, approved_at=now_iso())
        for t in tools:
            entry["tools"][t["name"]] = {"hash": tool_hash(t), "parts": part_hashes(t),
                                         "description": t.get("description"), "inputSchema": t.get("inputSchema")}
        with open(self.path, "w") as f:
            json.dump(self.data, f, indent=2, sort_keys=True)

    def check(self, server: str, tool: dict) -> tuple[str, dict]:
        """-> ('ok'|'mismatch'|'unpinned', details)"""
        pinned = self.server(server).get(tool.get("name"))
        if not pinned:
            return "unpinned", {}
        if pinned["hash"] == tool_hash(tool):
            return "ok", {}
        now = part_hashes(tool)
        changed = [k for k in now if now[k] != pinned["parts"].get(k)]
        det = {"approved_hash": pinned["hash"], "current_hash": tool_hash(tool), "changed_parts": changed or ["name/title/outputSchema"]}
        if "description" in changed:
            det["description_diff"] = text_diff(pinned.get("description"), tool.get("description"))
        return "mismatch", det
