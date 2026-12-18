"""Static secret + over-privilege scanner for MCP configs, .env/repo files and IAM role definitions.
Secrets are never stored in clear: findings carry a redacted preview + sha256 fingerprint."""
import fnmatch, hashlib, json, math, os, re
from dataclasses import dataclass, field, asdict
from . import controls

SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", ".idea", "dist", "build"}
MAX_BYTES = 1_000_000

TOKEN_PATTERNS = [
    ("AWS access key ID", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("GitHub token", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    ("GitHub fine-grained PAT", r"\bgithub_pat_[A-Za-z0-9_]{50,}\b"),
    ("Slack token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    ("Stripe live key", r"\b[sr]k_live_[A-Za-z0-9]{16,}\b"),
    ("Anthropic API key", r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"),
    ("OpenAI-style API key", r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b"),
    ("Google API key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ("Private key block", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),
    ("JSON Web Token", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ("Azure storage / SAS secret", r"(?:AccountKey|SharedAccessSignature|sig)=[A-Za-z0-9+/%=]{30,}"),
    ("Password in connection URL", r"\b[a-z][a-z0-9+.-]*://[^\s:/@]+:(?![$<{%])[^\s@/]{6,}@[^\s'\"]+"),
    ("Azure AD client secret", r"\b[A-Za-z0-9_~.-]{3}8Q~[A-Za-z0-9_~.-]{30,}"),
]
SENSITIVE_KEY = re.compile(r"(api[_-]?key|secret|token|passwd|password|pwd|private[_-]?key|client[_-]?secret|access[_-]?key|auth|bearer|credential)", re.I)
ASSIGN = re.compile(r"""(?P<k>[A-Za-z0-9_.\-]*(?:api[_-]?key|secret|token|passwd|password|pwd|private[_-]?key|access[_-]?key|credential)[A-Za-z0-9_.\-]*)["']?\s*[:=]\s*["']?(?P<v>[^\s"'`,;}{]{8,})""", re.I)
PLACEHOLDER = re.compile(r"^(\$\{?[A-Za-z_]|<.*>|%.*%|\{\{.*\}\}|x{4,}|\*{4,}|changeme|change-me|example|your[_-]|test|dummy|placeholder|none|null|true|false|os\.environ|process\.env|getenv|env\()", re.I)
DANGEROUS_GRAPH = re.compile(r"\b(?:Directory\.ReadWrite\.All|RoleManagement\.ReadWrite\.Directory|Application\.ReadWrite\.All|AppRoleAssignment\.ReadWrite\.All|User\.ReadWrite\.All|Group\.ReadWrite\.All|Files\.ReadWrite\.All|Mail\.ReadWrite|full_access_as_app|Policy\.ReadWrite\.\w+|Sites\.FullControl\.All)\b")
PRIVESC_ACTIONS = re.compile(r"^(iam:(PassRole|CreateAccessKey|CreatePolicyVersion|AttachUserPolicy|AttachRolePolicy|PutUserPolicy|PutRolePolicy|UpdateAssumeRolePolicy|CreateLoginProfile|\*)|sts:AssumeRole|lambda:UpdateFunctionCode)$", re.I)


@dataclass
class Finding:
    type: str
    severity: str
    file: str
    line: int
    title: str
    evidence: str
    recommendation: str
    fingerprint: str = ""
    owner: str = ""
    id: str = ""
    controls: list = field(default_factory=list)

    def finalize(self, owners):
        t = controls.lookup(self.type)
        self.controls = controls.flat_controls(t[1])
        self.owner = owner_for(self.file, owners) or t[3]
        self.id = hashlib.sha256(f"{self.type}|{self.file}|{self.line}|{self.title}|{self.fingerprint}".encode()).hexdigest()[:12]
        return self


def owner_for(path, owners):
    for pat, who in (owners or {}).items():
        if fnmatch.fnmatch(path, pat):
            return who
    return None


def redact(v: str) -> str:
    return v[:4] + "…" + v[-2:] + f" (len {len(v)})" if len(v) > 10 else "…redacted…"


def fp(v: str) -> str:
    return hashlib.sha256(v.encode()).hexdigest()[:12]


def entropy(s: str) -> float:
    if not s: return 0.0
    return -sum(c / len(s) * math.log2(c / len(s)) for c in (s.count(x) for x in set(s)))


def looks_secret(v: str, key_hint=False) -> bool:
    if PLACEHOLDER.match(v) or len(v) < 8 or v.startswith("[REDACTED"):
        return False
    if key_hint:
        return entropy(v) >= 2.8 or len(v) >= 20 or bool(re.search(r"\d", v) and re.search(r"[A-Za-z]", v))
    return entropy(v) >= 3.6 and len(v) >= 20


def _line_findings(text, rel, ignore_marker="mcpguard:ignore"):
    out, seen = [], set()
    for no, line in enumerate(text.splitlines(), 1):
        if ignore_marker in line:
            continue
        for name, pat in TOKEN_PATTERNS:
            for m in re.finditer(pat, line):
                v = m.group(0)
                if PLACEHOLDER.match(v) or (rel, no, fp(v)) in seen: continue
                seen.add((rel, no, fp(v)))
                out.append(Finding("HARDCODED_SECRET", "critical" if "Private" in name or "live" in name or "AWS" in name else "high", rel, no,
                                   f"{name} committed in file", redact(v), "Revoke/rotate now, remove from history, load from a secret manager or env var at runtime.", fp(v)))
        for m in ASSIGN.finditer(line):
            v = m.group("v")
            if (rel, no, fp(v)) in seen or not looks_secret(v, True): continue
            seen.add((rel, no, fp(v)))
            out.append(Finding("HARDCODED_SECRET", "high", rel, no, f"Credential assigned to '{m.group('k')}'", redact(v),
                               "Move to a secret manager / injected env var; rotate the exposed value.", fp(v)))
    return out


def redact_text(text: str):
    """Used by the gateway for output DLP. -> (redacted_text, [{kind, fingerprint}])"""
    hits = []
    def sub(name):
        def f(m):
            v = m.group(0)
            if PLACEHOLDER.match(v): return v
            hits.append({"kind": name, "fingerprint": fp(v)}); return f"[REDACTED:{name}]"
        return f
    for name, pat in TOKEN_PATTERNS:
        text = re.sub(pat, sub(name), text)
    def asg(m):
        v = m.group("v")
        if not looks_secret(v, True): return m.group(0)
        hits.append({"kind": "credential-assignment", "fingerprint": fp(v)})
        return m.group(0).replace(v, "[REDACTED:credential]")
    return ASSIGN.sub(asg, text), hits


# ---------------- structured checks ----------------
def _is_local(url): return bool(re.match(r"https?://(localhost|127\.0\.0\.1|\[::1\])", url or "", re.I))

def _json_line(raw, needle, default=1):
    for no, l in enumerate(raw.splitlines(), 1):
        if needle and needle in l: return no
    return default

def check_mcp_config(cfg: dict, rel: str, raw: str):
    out = []
    servers = cfg.get("mcpServers") or cfg.get("servers") or {}
    if not isinstance(servers, dict): return out
    for name, s in servers.items():
        ln = _json_line(raw, f'"{name}"')
        cmd, args = s.get("command", ""), [str(a) for a in s.get("args", [])]
        full = " ".join([cmd] + args)
        for k, v in (s.get("env") or {}).items():
            v = str(v)
            if (SENSITIVE_KEY.search(k) or any(re.search(p, v) for _, p in TOKEN_PATTERNS)) and looks_secret(v, True):
                out.append(Finding("HARDCODED_SECRET", "high", rel, _json_line(raw, f'"{k}"', ln), f"MCP server '{name}': literal secret in env '{k}'", redact(v),
                                   "Reference an env var / secret store (e.g. ${VAR}) instead of a literal.", fp(v)))
        for a in args:
            m = re.match(r"--?(?:[\w-]*(?:token|key|secret|password)[\w-]*)[= ](.+)", a, re.I)
            if m and looks_secret(m.group(1), True):
                out.append(Finding("HARDCODED_SECRET", "high", rel, ln, f"MCP server '{name}': secret passed on command line (visible in process list)", redact(m.group(1)),
                                   "Pass credentials via env/secret store, never argv.", fp(m.group(1))))
        for k, v in (s.get("headers") or {}).items():
            if re.search(r"authorization|api-?key|token", k, re.I) and not str(v).startswith("${") and looks_secret(str(v).split()[-1], True):
                out.append(Finding("HARDCODED_SECRET", "high", rel, _json_line(raw, f'"{k}"', ln), f"MCP server '{name}': literal credential in header '{k}'", redact(str(v).split()[-1]),
                                   "Inject at runtime from a secret store.", fp(str(v))))
        url = s.get("url", "")
        if url:
            if url.startswith("http://") and not _is_local(url):
                out.append(Finding("WEAK_TRANSPORT", "medium", rel, ln, f"MCP server '{name}': cleartext HTTP endpoint", url, "Use HTTPS with modern TLS."))
            hdrs = {k.lower() for k in (s.get("headers") or {})}
            if not (hdrs & {"authorization", "x-api-key"}) and not s.get("auth") and not s.get("oauth"):
                sev_url = "critical" if not _is_local(url) else "medium"
                out.append(Finding("UNAUTH_ENDPOINT", "high" if sev_url == "critical" else "medium", rel, ln,
                                   f"MCP server '{name}': remote endpoint configured with no authentication", url, "Require OAuth 2.1 / bearer auth with audience-bound, short-lived tokens."))
        if re.search(r"(0\.0\.0\.0|--host[= ]0\.0\.0\.0)", full + json.dumps(s.get("env", {}))):
            out.append(Finding("UNAUTH_ENDPOINT", "high", rel, ln, f"MCP server '{name}': binds to all interfaces", "0.0.0.0", "Bind to 127.0.0.1 or put behind an authenticated gateway."))
        if str(s.get("env", {}).get("NODE_TLS_REJECT_UNAUTHORIZED")) == "0" or s.get("verify_ssl") is False or "--insecure" in args:
            out.append(Finding("TLS_VERIFY_DISABLED", "high", rel, ln, f"MCP server '{name}': TLS verification disabled", "NODE_TLS_REJECT_UNAUTHORIZED=0 / verify_ssl=false", "Remove; fix certificate trust instead."))
        if cmd in ("npx", "uvx", "pipx", "bunx") or "npx" in cmd:
            pkgs = [a for a in args if not a.startswith("-")]
            if pkgs and (not re.search(r"@[~^]?\d", pkgs[0].lstrip("@")) or "@latest" in pkgs[0]):
                out.append(Finding("UNPINNED_PACKAGE", "medium", rel, ln, f"MCP server '{name}': package '{pkgs[0]}' runs unpinned", full[:120], "Pin an exact version (and ideally a lockfile / integrity hash)."))
        if cmd in ("sh", "bash", "zsh", "cmd", "powershell", "pwsh") and any(x in args for x in ("-c", "/c", "-Command")):
            out.append(Finding("SHELL_COMMAND_SERVER", "medium", rel, ln, f"MCP server '{name}': launched via shell string", full[:120], "Exec the binary directly with an argv list."))
        if "filesystem" in (name + full).lower():
            for a in args:
                if a in ("/", "~", "C:\\", "C:/", "/home", "/Users", "/etc") or a.rstrip("/") in ("/home", "/Users"):
                    out.append(Finding("OVERBROAD_FILESYSTEM", "high", rel, ln, f"MCP server '{name}': filesystem root '{a}' exposed to the agent", a, "Mount only the specific project directory, read-only where possible."))
        if s.get("autoApprove") not in (None, False, []) or s.get("alwaysAllow") not in (None, False, []):
            out.append(Finding("AUTO_APPROVE", "high", rel, ln, f"MCP server '{name}': tools auto-approved without human confirmation", str(s.get("autoApprove") or s.get("alwaysAllow"))[:80], "Require approval for write/delete/export tools; allowlist only read-only tools."))
        for key in ("scopes", "scope", "allowedTools", "permissions"):
            v = s.get(key)
            vals = v if isinstance(v, list) else str(v or "").replace(",", " ").split()
            if any(str(x).strip() in ("*", "admin", "all", "full_access") or str(x).endswith(":*") for x in vals):
                out.append(Finding("WILDCARD_SCOPE", "high", rel, _json_line(raw, f'"{key}"', ln), f"MCP server '{name}': wildcard/admin '{key}'", str(vals)[:80], "Grant the minimum scopes the agent's tasks require."))
    return out


def check_iam(doc: dict, rel: str, raw: str):
    out = []
    # AWS-style policy documents / trust policies
    stmts = doc.get("Statement") if isinstance(doc, dict) else None
    if stmts is not None:
        for st in (stmts if isinstance(stmts, list) else [stmts]):
            ln = _json_line(raw, '"Effect"')
            if st.get("Effect") == "Allow":
                acts = st.get("Action", []); acts = [acts] if isinstance(acts, str) else acts
                res = st.get("Resource", []); res = [res] if isinstance(res, str) else res
                if "NotAction" in st:
                    out.append(Finding("WILDCARD_IAM", "high", rel, ln, "Allow + NotAction grants everything except a list", str(st["NotAction"])[:80], "Enumerate allowed actions explicitly."))
                for a in acts:
                    if a == "*" or a.endswith(":*"):
                        sev = "critical" if a == "*" and "*" in res else "high"
                        out.append(Finding("WILDCARD_IAM", sev, rel, _json_line(raw, '"Action"', ln), f"Wildcard action '{a}'" + (" on Resource '*'" if "*" in res else ""), f"Action={a} Resource={res}", "Replace with the specific actions and resource ARNs needed (least privilege)."))
                    if PRIVESC_ACTIONS.match(a) and "*" in res and a != "*":
                        out.append(Finding("PRIV_ESCALATION_PATH", "critical", rel, _json_line(raw, a, ln), f"'{a}' on all resources allows privilege escalation", f"{a} on *", "Scope to specific role ARNs; add permission boundary + condition keys."))
                if "*" in res and acts and not any(a == "*" or a.endswith(":*") for a in acts):
                    out.append(Finding("WILDCARD_IAM", "medium", rel, _json_line(raw, '"Resource"', ln), "Allow on Resource '*'", f"Resource={res}", "Restrict to specific resource ARNs."))
            pr = st.get("Principal")
            if pr == "*" or (isinstance(pr, dict) and "*" in (pr.get("AWS") if isinstance(pr.get("AWS"), list) else [pr.get("AWS")])):
                if "Condition" not in st:
                    out.append(Finding("PUBLIC_PRINCIPAL", "critical", rel, _json_line(raw, '"Principal"', ln), "Policy allows any principal ('*') with no condition", json.dumps(pr), "Name exact principals or add aws:PrincipalOrgID / SourceArn conditions."))
    # Azure custom role definitions
    for perm in (doc.get("permissions") or doc.get("properties", {}).get("permissions", []) if isinstance(doc, dict) else []):
        if isinstance(perm, dict) and any(a == "*" for a in perm.get("actions", [])):
            out.append(Finding("WILDCARD_IAM", "critical", rel, _json_line(raw, '"actions"'), "Azure role definition grants actions '*'", str(perm.get("actions")), "List explicit resource-provider actions; use notActions sparingly."))
    scopes = (doc.get("assignableScopes") or doc.get("properties", {}).get("assignableScopes", [])) if isinstance(doc, dict) else []
    if any(s in ("/", "/providers/Microsoft.Management/managementGroups") or s.count("/") <= 1 for s in scopes if isinstance(s, str)):
        out.append(Finding("WILDCARD_SCOPE", "high", rel, _json_line(raw, '"assignableScopes"'), "Azure role assignable at root/tenant scope", str(scopes), "Limit assignableScopes to specific subscriptions / resource groups."))
    # Entra / Graph permissions by name anywhere in the doc
    for no, line in enumerate(raw.splitlines(), 1):
        m = DANGEROUS_GRAPH.search(line)
        if m:
            out.append(Finding("WILDCARD_SCOPE", "high", rel, no, f"High-privilege Graph/Entra permission '{m.group(0)}'", m.group(0), "Use narrower delegated permissions, or scoped RSC / app-access-policies; require admin-consent review."))
    return out


def scan_file(path, rel, text):
    out = []
    name = os.path.basename(path).lower()
    doc = None
    if name.endswith((".json", ".jsonc")):
        try: doc = json.loads(text)
        except json.JSONDecodeError: doc = None
    if isinstance(doc, dict):
        out += check_mcp_config(doc, rel, text)
        out += check_iam(doc, rel, text)
    out += _line_findings(text, rel)
    return out


def scan_path(root, owners=None, rules_exclude=()):
    findings, root = [], os.path.abspath(root)
    base = root if os.path.isdir(root) else os.path.dirname(root)
    gitignore = ""
    gi = os.path.join(base, ".gitignore")
    if os.path.exists(gi):
        with open(gi, errors="ignore") as fh: gitignore = fh.read()
    walk = [(root, [], [os.path.basename(root)])] if os.path.isfile(root) else os.walk(root)
    for d, dirs, files in walk:
        dirs[:] = [x for x in dirs if x not in SKIP_DIRS]
        for fn in files:
            p = os.path.join(d if os.path.isdir(root) else base, fn)
            rel = os.path.relpath(p, base)
            if any(fnmatch.fnmatch(rel, x) for x in rules_exclude): continue
            try:
                if os.path.getsize(p) > MAX_BYTES: continue
                with open(p, "rb") as fh: raw = fh.read()
                if b"\0" in raw[:2048]: continue
                text = raw.decode("utf-8", "ignore")
            except OSError:
                continue
            fs = scan_file(p, rel, text)
            if fn.startswith(".env") and not fn.endswith((".example", ".sample", ".template")):
                if not re.search(r"(^|/)\.env(\*|\b)", gitignore, re.M):
                    fs.append(Finding("ENV_NOT_GITIGNORED", "medium", rel, 1, f"'{fn}' present but not excluded by .gitignore", fn, "Add '.env*' to .gitignore, purge from history if committed."))
            findings += fs
    uniq = {}
    for f in findings:                      # first (most specific, structured) finding wins per file:line:secret
        f.finalize(owners)
        uniq.setdefault((f.file, f.line, f.fingerprint) if f.fingerprint else f.id, f)
    return sorted(uniq.values(), key=lambda f: (-controls.SEV_ORDER.index(f.severity), f.file, f.line))
