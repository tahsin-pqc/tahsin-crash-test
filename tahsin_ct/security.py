"""Upload validation, secret redaction, private-key refusal (spec 13)."""
import re, json
MAX_UPLOAD = 5 * 1024 * 1024
PRIVATE_KEY_RE = re.compile(r"-----BEGIN (?:[A-Z0-9 ]*)PRIVATE KEY-----")
SECRET_PATTERNS = [
    (re.compile(r"(?i)(password|passwd|secret|api[_-]?key|token)\s*[\"']?\s*[:=]\s*[\"']?([^\s\"',}]{4,})"), r"\1=[REDACTED]"),
    (re.compile(r"(?i)bearer\s+[a-z0-9._\-]{10,}"), "Bearer [REDACTED]"),
    (re.compile(r"-----BEGIN (?:[A-Z0-9 ]*)PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9 ]*)PRIVATE KEY-----"), "[PRIVATE KEY REMOVED]"),
]
class UploadRejected(Exception): pass

def contains_private_key(data: bytes) -> bool:
    return bool(PRIVATE_KEY_RE.search(data.decode("utf-8", "ignore")))

def validate_upload(name: str, data: bytes, allowed_ext=(".json", ".txt", ".log", ".cnf", ".xml", ".spdx")):
    if len(data) > MAX_UPLOAD: raise UploadRejected(f"file too large ({len(data)} > {MAX_UPLOAD})")
    if not any(name.lower().endswith(e) for e in allowed_ext): raise UploadRejected(f"extension not allowed: {name}")
    if "/" in name or "\\" in name or ".." in name: raise UploadRejected("path characters in filename")
    if b"\x00" in data: raise UploadRejected("binary content")
    if contains_private_key(data): raise UploadRejected("file contains private key material; refused and not stored")

def redact(text: str) -> str:
    for rx, rep in SECRET_PATTERNS: text = rx.sub(rep, text)
    return text
def redact_obj(o):
    if isinstance(o, str): return redact(o)
    if isinstance(o, dict): return {k: ("[REDACTED]" if re.search(r"(?i)password|secret|privatekey|private_key|token|api[_-]?key", str(k)) else redact_obj(v)) for k, v in o.items()}
    if isinstance(o, list): return [redact_obj(v) for v in o]
    return o
