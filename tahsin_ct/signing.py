"""Report signing: SHA-256 manifest of report files signed with Ed25519 (classical) and ML-DSA-65 (post-quantum, via OpenSSL >= 3.5). Verification needs only the public keys."""
import json, os, hashlib, sys, tempfile, subprocess
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization as ser
from cryptography.exceptions import InvalidSignature
from .model import now

def canon(o): return json.dumps(o, sort_keys=True, separators=(",", ":")).encode()
def sha(path): return hashlib.sha256(open(path, "rb").read()).hexdigest()

def gen_keys(key_dir, tool=None, signer="tahsin"):
    """Creates ed25519.key (private, 0600) and, if an OpenSSL >= 3.5 tool is given, mldsa65.key. Public keys are written next to them."""
    os.makedirs(key_dir, exist_ok=True); k = Ed25519PrivateKey.generate(); pr = os.path.join(key_dir, "ed25519.key")
    open(pr, "wb").write(k.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption())); os.chmod(pr, 0o600)
    open(os.path.join(key_dir, "ed25519.pub"), "wb").write(k.public_key().public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo))
    if tool:
        r = tool.run(["genpkey", "-algorithm", "ML-DSA-65", "-out", os.path.join(key_dir, "mldsa65.key")]); assert r["rc"] == 0, r["stderr"]; os.chmod(os.path.join(key_dir, "mldsa65.key"), 0o600)
        r = tool.run(["pkey", "-in", os.path.join(key_dir, "mldsa65.key"), "-pubout", "-out", os.path.join(key_dir, "mldsa65.pub")]); assert r["rc"] == 0, r["stderr"]
    return key_dir

def sign_dir(report_dir, key_dir, files, evidence_head, tool=None, tool_versions=()):
    manifest = {"signed_at": now(), "files": {f: sha(os.path.join(report_dir, f)) for f in sorted(files)}, "evidence_head": evidence_head, "tool_versions": list(tool_versions), "algorithms": ["Ed25519"] + (["ML-DSA-65"] if os.path.exists(os.path.join(key_dir, "mldsa65.key")) and tool else [])}
    mp = os.path.join(report_dir, "manifest.json"); open(mp, "wb").write(canon(manifest))
    k = ser.load_pem_private_key(open(os.path.join(key_dir, "ed25519.key"), "rb").read(), None); open(mp + ".ed25519", "wb").write(k.sign(canon(manifest)))
    open(os.path.join(report_dir, "ed25519.pub"), "wb").write(open(os.path.join(key_dir, "ed25519.pub"), "rb").read())
    if "ML-DSA-65" in manifest["algorithms"]:
        r = tool.run(["pkeyutl", "-sign", "-inkey", os.path.join(key_dir, "mldsa65.key"), "-rawin", "-in", mp, "-out", mp + ".mldsa65"]); assert r["rc"] == 0, r["stderr"]
        open(os.path.join(report_dir, "mldsa65.pub"), "wb").write(open(os.path.join(key_dir, "mldsa65.pub"), "rb").read())
    return manifest

def verify_dir(report_dir, pub_dir, tool=None, require_pq=False):
    """pub_dir holds the trusted public keys (obtained out of band, NOT taken from the report folder). Returns {ok, checks[], errors[]}."""
    res = {"ok": False, "checks": [], "errors": []}; mp = os.path.join(report_dir, "manifest.json")
    try: manifest = json.load(open(mp)); raw = open(mp, "rb").read()
    except Exception as e: res["errors"].append(f"manifest unreadable: {e}"); return res
    if raw != canon(manifest): res["errors"].append("manifest is not in canonical form (modified)"); 
    try:
        Ed25519PublicKey.from_public_bytes  # noqa
        pub = ser.load_pem_public_key(open(os.path.join(pub_dir, "ed25519.pub"), "rb").read()); pub.verify(open(mp + ".ed25519", "rb").read(), raw); res["checks"].append("Ed25519 signature valid")
    except InvalidSignature: res["errors"].append("Ed25519 signature INVALID")
    except Exception as e: res["errors"].append(f"Ed25519 check failed: {e}")
    if "ML-DSA-65" in manifest.get("algorithms", []) or require_pq:
        if not tool or not os.path.exists(mp + ".mldsa65") or not os.path.exists(os.path.join(pub_dir, "mldsa65.pub")): res["errors"].append("ML-DSA-65 signature or key or tool missing")
        else:
            r = tool.run(["pkeyutl", "-verify", "-pubin", "-inkey", os.path.join(pub_dir, "mldsa65.pub"), "-rawin", "-in", mp, "-sigfile", mp + ".mldsa65"])
            (res["checks"] if r["rc"] == 0 else res["errors"]).append("ML-DSA-65 signature valid" if r["rc"] == 0 else "ML-DSA-65 signature INVALID")
    for f, h in manifest.get("files", {}).items():
        p = os.path.join(report_dir, f)
        if not os.path.exists(p): res["errors"].append(f"missing file {f}")
        elif sha(p) != h: res["errors"].append(f"file modified after signing: {f}")
        else: res["checks"].append(f"hash ok: {f}")
    res["ok"] = not res["errors"]; res["manifest"] = manifest; return res

def main(argv=None):
    a = argv or sys.argv[1:]
    if len(a) < 3 or a[0] != "verify": print("usage: python -m tahsin_ct.signing verify REPORT_DIR PUBKEY_DIR [--openssl PATH --lib DIR]"); return 2
    from .runner import Tool
    tool = Tool(a[a.index("--openssl") + 1], a[a.index("--lib") + 1] if "--lib" in a else None) if "--openssl" in a else None
    r = verify_dir(a[1], a[2], tool); print(json.dumps({k: r[k] for k in ("ok", "checks", "errors")}, indent=1)); return 0 if r["ok"] else 1
if __name__ == "__main__": sys.exit(main())
