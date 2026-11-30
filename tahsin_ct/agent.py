"""Local Test Agent (spec 11): runs in the customer environment. Read-only discovery, approved-job execution only, offline by default,
local hash-chained audit log, no private keys / passwords collected, never modifies production configuration."""
import argparse, hashlib, hmac, json, os, re, socket, sys, time
from . import security
from .compat import Engine
from .runner import Tool
from .evidence import EvidenceLog
from .model import now, sha256

ALLOWED_TESTS = {"algorithm_availability", "tls_handshake", "library_runtime", "cert_compat", "config_compat", "hsm_check"}  # all are read-only / loopback-only
DENY_PATH_RE = re.compile(r"(\.key$|\.p12$|\.pfx$|\.jks$|id_rsa|id_ed25519|\.env$|shadow$|secrets?)", re.I)
class Refused(Exception): pass

def canon(o): return json.dumps(o, sort_keys=True, separators=(",", ":"))
def sign_job(job: dict, key: bytes) -> dict:
    """Used by the approver (customer's change system), not by the agent."""
    j = {k: v for k, v in job.items() if k != "signature"}; j["signature"] = hmac.new(key, canon(j).encode(), hashlib.sha256).hexdigest(); return j

class Agent:
    def __init__(self, tool: Tool, out_dir, approval_key: bytes, staging_allowlist=("127.0.0.1", "localhost"), allow_root=False, euid=None, peer=None):
        self.tool = tool; self.out = out_dir; self.key = approval_key; self.allow = set(staging_allowlist); os.makedirs(out_dir, exist_ok=True)
        if (os.geteuid() if euid is None else euid) == 0 and not allow_root: raise Refused("refusing to run as root (least privilege); run as an unprivileged user")
        self.audit = EvidenceLog(os.path.join(out_dir, "agent-audit.db")); self.seen = os.path.join(out_dir, "used-nonces.txt"); self.peer = peer
        self.audit.append("decision", {"event": "agent_start", "openssl": tool.version(), "network": "none (offline by default)"})
    # ---- read-only discovery ----
    def discover(self, config_paths=(), list_dirs=()):
        """Collects: crypto library version, supported algorithms, crypto directives from named OpenSSL config files, certificate file NAMES+public metadata. Never opens key/secret files."""
        found = {"collected_at": now(), "openssl": self.tool.version(), "algorithms": {}, "config_directives": [], "skipped_sensitive_paths": [], "certificates": []}
        for kind, flag in (("kem", "-kem-algorithms"), ("signature", "-signature-algorithms"), ("tls_groups", "-tls-groups")):
            r = self.tool.run(["list", flag]); found["algorithms"][kind] = sorted({t for t in re.findall(r"(ML-KEM-\d+|ML-DSA-\d+|SLH-DSA-[\w-]+|X25519MLKEM768|SecP\d+r1MLKEM\d+|X25519|RSA)", r["stdout"])})
        for p in config_paths:
            if DENY_PATH_RE.search(os.path.basename(p)): found["skipped_sensitive_paths"].append(p); continue
            try: text = open(p, errors="ignore").read(2_000_000)
            except OSError as e: found.setdefault("errors", []).append(f"{p}: {e.strerror}"); continue
            if security.PRIVATE_KEY_RE.search(text): found["skipped_sensitive_paths"].append(p); continue
            for i, line in enumerate(text.splitlines(), 1):
                m = re.match(r"\s*(Groups|Curves|MinProtocol|MaxProtocol|CipherString|Ciphersuites|SignatureAlgorithms)\s*=\s*(.+?)\s*$", line)
                if m: found["config_directives"].append({"file": p, "line": i, "key": m.group(1), "value": m.group(2)})  # only whitelisted directives are kept
        for d in list_dirs:
            for fn in sorted(os.listdir(d)):
                full = os.path.join(d, fn)
                if DENY_PATH_RE.search(fn): found["skipped_sensitive_paths"].append(full); continue
                if fn.endswith((".crt", ".cer", ".pem")):
                    try: head = open(full, errors="ignore").read(200_000)
                    except OSError: continue
                    if security.PRIVATE_KEY_RE.search(head): found["skipped_sensitive_paths"].append(full); continue   # file mixes cert and key: skip entirely
                    x = self.tool.run(["x509", "-in", full, "-noout", "-subject", "-issuer", "-enddate", "-text"]); t = x["stdout"]
                    sig = re.search(r"Signature Algorithm: (\S+)", t); found["certificates"].append({"file": full, "subject": re.search(r"subject=(.*)", t).group(1).strip() if "subject=" in t else None, "signature_algorithm": sig.group(1) if sig else None, "not_after": (re.search(r"notAfter=(.*)", t) or [None, None])[1]})
        self.audit.append("decision", {"event": "discovery", "configs": list(config_paths), "dirs": list(list_dirs), "skipped": len(found["skipped_sensitive_paths"])})
        return self._write("discovery.json", found)
    # ---- approved test jobs ----
    def verify_job(self, job: dict):
        sig = job.get("signature", ""); j = {k: v for k, v in job.items() if k != "signature"}
        if not hmac.compare_digest(sig, hmac.new(self.key, canon(j).encode(), hashlib.sha256).hexdigest()): raise Refused("job signature invalid (not approved by key holder)")
        if not job.get("approved_by"): raise Refused("job has no approver")
        if job.get("expires_at", 0) < time.time(): raise Refused("job approval expired")
        if job.get("environment") != "staging": raise Refused("only environment=staging jobs are accepted; production is never touched")
        if os.path.exists(self.seen) and job["job_id"] in open(self.seen).read().split(): raise Refused("job already executed (replay)")
        for t in job.get("tests", []):
            if t["method"] not in ALLOWED_TESTS: raise Refused(f"test method not allowed: {t['method']}")
            host = t.get("kwargs", {}).get("target_host", "127.0.0.1")
            if host not in self.allow: raise Refused(f"target {host} not in staging allowlist")
    def run_job(self, job: dict):
        try: self.verify_job(job)
        except Refused as e: self.audit.append("decision", {"event": "job_refused", "job": job.get("job_id"), "reason": str(e)}); raise
        open(self.seen, "a").write(job["job_id"] + "\n"); self.audit.append("approval", {"job": job["job_id"], "approved_by": job["approved_by"], "tests": [t["method"] for t in job["tests"]]})
        e = Engine(self.tool, os.path.join(self.out, "evidence-" + job["job_id"]), self.peer); res = []
        for t in job["tests"]:
            kw = {k: v for k, v in t.get("kwargs", {}).items() if k != "target_host"}
            r = getattr(e, t["method"])(**kw); d = security.redact_obj(r.to_dict()); res.append(d); self.audit.append("test_result", {"job": job["job_id"], "test_id": r.test_id, "status": r.status, "evidence_sha256": r.evidence_ref["sha256"]})
        return self._write(f"results-{job['job_id']}.json", {"job_id": job["job_id"], "approved_by": job["approved_by"], "agent_audit_head": self.audit.head(), "results": res})
    def _write(self, name, obj):
        text = json.dumps(security.redact_obj(obj), indent=1, default=str)
        if security.PRIVATE_KEY_RE.search(text): raise Refused("output contained private key material; not written")
        p = os.path.join(self.out, name); open(p, "w").write(text); self.audit.append("decision", {"event": "output_written", "file": name, "sha256": sha256(text.encode())}); return p

def main(argv=None):
    ap = argparse.ArgumentParser(prog="tahsin-agent"); ap.add_argument("--openssl", default="openssl"); ap.add_argument("--openssl-lib"); ap.add_argument("--out", default="agent-out"); ap.add_argument("--approval-key-file", required=True)
    sub = ap.add_subparsers(dest="cmd", required=True); d = sub.add_parser("discover"); d.add_argument("--config", action="append", default=[]); d.add_argument("--certs-dir", action="append", default=[])
    r = sub.add_parser("run-job"); r.add_argument("job_file"); a = ap.parse_args(argv)
    ag = Agent(Tool(a.openssl, a.openssl_lib), a.out, open(a.approval_key_file, "rb").read().strip())
    try: print(ag.discover(a.config, a.certs_dir) if a.cmd == "discover" else ag.run_job(json.load(open(a.job_file))))
    except Refused as e: print("REFUSED:", e, file=sys.stderr); return 2
if __name__ == "__main__": sys.exit(main())
