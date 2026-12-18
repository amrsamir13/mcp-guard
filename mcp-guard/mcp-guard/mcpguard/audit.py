"""Tamper-evident audit log: JSONL, each record hash-chained to the previous one.

hash = HMAC-SHA256(key, canonical(record without 'hash'))   if MCPGUARD_AUDIT_KEY is set
       SHA256(canonical(record without 'hash'))             otherwise (detects edits, but an
       attacker who can rewrite the whole file could recompute; use the key + external anchor).
Each record carries seq + prev hash, so edit / delete / insert / reorder / truncate-in-the-middle
are all detected. Tail truncation is detected only against an externally stored anchor (--expect-head).
"""
import hashlib, hmac, json, os, threading, time
from datetime import datetime, timezone
try:
    import fcntl
except ImportError:  # non-POSIX
    fcntl = None

GENESIS = "0" * 64


def canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _digest(body: dict, key: bytes | None) -> str:
    if key:
        return hmac.new(key, canon(body), hashlib.sha256).hexdigest()
    return hashlib.sha256(canon(body)).hexdigest()


def _key():
    k = os.environ.get("MCPGUARD_AUDIT_KEY")
    return k.encode() if k else None


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class AuditLog:
    def __init__(self, path: str, key: bytes | None = None):
        self.path, self.key = path, key if key is not None else _key()
        self._lock = threading.Lock()
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        if not os.path.exists(path) or os.path.getsize(path) == 0:
            self._append_raw("AUDIT_START", {"alg": "HMAC-SHA256" if self.key else "SHA256",
                                             "tool": "mcpguard"})

    def _last(self):
        last = None
        with open(self.path, "rb") as f:
            for line in f:
                if line.strip():
                    last = line
        return json.loads(last) if last else None

    def _append_raw(self, etype: str, data: dict) -> dict:
        with self._lock:
            with open(self.path, "a+b") as f:
                if fcntl:
                    fcntl.flock(f, fcntl.LOCK_EX)  # safe for several proxy processes
                try:
                    f.seek(0)
                    last = None
                    for line in f:
                        if line.strip():
                            last = line
                    prev = json.loads(last) if last else None
                    body = {"seq": (prev["seq"] + 1) if prev else 0, "ts": now_iso(),
                            "type": etype, "data": data, "prev": prev["hash"] if prev else GENESIS}
                    rec = dict(body, hash=_digest(body, self.key))
                    f.write(canon(rec) + b"\n")
                    f.flush(); os.fsync(f.fileno())
                finally:
                    if fcntl:
                        fcntl.flock(f, fcntl.LOCK_UN)
            return rec

    def log(self, etype: str, **data) -> dict:
        return self._append_raw(etype, data)

    def head(self):
        r = self._last()
        return {"seq": r["seq"], "hash": r["hash"]} if r else None


def read_records(path):
    out = []
    with open(path, "rb") as f:
        for n, line in enumerate(f, 1):
            if line.strip():
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    out.append({"_corrupt_line": n})
    return out


def verify(path: str, key: bytes | None = None, expect_head: str | None = None) -> dict:
    """Return {ok, records, head, problems:[{seq, problem}]}."""
    key = key if key is not None else _key()
    problems, prev_hash, prev_seq, count = [], GENESIS, -1, 0
    recs = read_records(path)
    for r in recs:
        if "_corrupt_line" in r:
            problems.append({"seq": None, "problem": f"line {r['_corrupt_line']} is not valid JSON"}); continue
        count += 1
        body = {k: r.get(k) for k in ("seq", "ts", "type", "data", "prev")}
        if r.get("seq") != prev_seq + 1:
            problems.append({"seq": r.get("seq"), "problem": f"sequence gap/reorder (expected {prev_seq + 1})"})
        if r.get("prev") != prev_hash:
            problems.append({"seq": r.get("seq"), "problem": "prev-hash does not match previous record (deleted/inserted/reordered)"})
        if _digest(body, key) != r.get("hash"):
            problems.append({"seq": r.get("seq"), "problem": "record hash mismatch (content modified, or wrong key)"})
        prev_hash, prev_seq = r.get("hash"), r.get("seq") if isinstance(r.get("seq"), int) else prev_seq + 1
    head = {"seq": prev_seq, "hash": prev_hash}
    if expect_head and expect_head != prev_hash:
        problems.append({"seq": prev_seq, "problem": "head hash differs from external anchor (tail truncated or appended)"})
    return {"ok": not problems and count > 0, "records": count, "head": head, "problems": problems}
