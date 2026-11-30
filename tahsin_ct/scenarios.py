"""Module 5: Migration Scenario Builder. Immutable versions in SQLite; purpose validation."""
import sqlite3, json, copy
from .model import now

REGISTRY = {  # algorithm -> (family, purpose)
  "rsa": ("RSA", None),  # RSA is dual-use: purpose must be given by the scenario
  "ecdh": ("ECC", "key_establishment"), "x25519": ("ECC", "key_establishment"), "secp256r1": ("ECC", "key_establishment"), "x448": ("ECC", "key_establishment"),
  "ecdsa": ("ECC", "signature"), "ed25519": ("ECC", "signature"),
  "ml-kem-512": ("ML-KEM", "key_establishment"), "ml-kem-768": ("ML-KEM", "key_establishment"), "ml-kem-1024": ("ML-KEM", "key_establishment"),
  "mlkem768": ("ML-KEM", "key_establishment"), "x25519mlkem768": ("HYBRID", "key_establishment"), "secp256r1mlkem768": ("HYBRID", "key_establishment"),
  "ml-dsa-44": ("ML-DSA", "signature"), "ml-dsa-65": ("ML-DSA", "signature"), "ml-dsa-87": ("ML-DSA", "signature"),
  "aes-256-gcm": ("AES", "encryption"), "sha-256": ("SHA2", "hash"), "sha-384": ("SHA2", "hash"),
}
def norm(n): return n.strip().lower().replace("_", "-")
def lookup(n):
    k = norm(n)
    if k.startswith("rsa"): return REGISTRY["rsa"]
    return REGISTRY.get(k)

TYPES = {  # type -> (from family, to families, purpose)
  "rsa_to_mlkem": ("RSA", ("ML-KEM",), "key_establishment"),
  "ecc_to_mlkem": ("ECC", ("ML-KEM",), "key_establishment"),
  "rsa_sig_to_mldsa": ("RSA", ("ML-DSA",), "signature"),
  "hybrid_deployment": (None, ("HYBRID",), "key_establishment"),
  "tls_config_migration": (None, None, "key_establishment"),
  "library_upgrade": (None, None, None),
}

def validate(sc):
    """Returns list of {level: error|warning, msg}. Errors block saving."""
    out = []; t = sc.get("type")
    if t not in TYPES: return [{"level": "error", "msg": f"unknown scenario type {t}"}]
    ff, tf, purpose = TYPES[t]
    if t == "library_upgrade":
        for k in ("library", "from_version", "to_version"):
            if not sc.get("params", {}).get(k): out.append({"level": "error", "msg": f"library_upgrade needs params.{k}"})
        return out
    if t == "tls_config_migration":
        g = sc.get("params", {}).get("groups")
        if not g or not isinstance(g, list): out.append({"level": "error", "msg": "tls_config_migration needs params.groups (list)"})
        else:
            for x in g:
                r = lookup(x)
                if r is None: out.append({"level": "warning", "msg": f"group {x} not in registry; purpose unverified"})
                elif r[1] != "key_establishment": out.append({"level": "error", "msg": f"{x} is {r[1]}, not key establishment; cannot be a TLS group"})
        return out
    if not sc.get("changes"): return [{"level": "error", "msg": "no changes defined"}]
    for i, ch in enumerate(sc["changes"]):
        f, to = lookup(ch.get("from", "")), lookup(ch.get("to", ""))
        if f is None: out.append({"level": "error", "msg": f"change {i}: unknown source algorithm {ch.get('from')}"}); continue
        if to is None: out.append({"level": "error", "msg": f"change {i}: unknown target algorithm {ch.get('to')}"}); continue
        want = ch.get("purpose") or purpose
        if f[1] and f[1] != want: out.append({"level": "error", "msg": f"change {i}: {ch['from']} is {f[1]}, scenario needs {want}"})
        if to[1] != want: out.append({"level": "error", "msg": f"change {i}: {ch['to']} is {to[1]}, scenario needs {want}; purposes are not interchangeable"})
        if ff and f[0] != ff: out.append({"level": "error", "msg": f"change {i}: source family {f[0]} does not match scenario type {t} (needs {ff})"})
        if tf and to[0] not in tf: out.append({"level": "error", "msg": f"change {i}: target family {to[0]} not allowed for {t} (needs {tf})"})
        if t == "rsa_to_mlkem" and ch.get("protocol", "").upper().startswith("TLS1.3"):
            out.append({"level": "warning", "msg": "TLS 1.3 has no RSA key exchange; the comparison baseline will be a classical ECDHE group, not RSA"})
        if to[0] == "ML-KEM" and ch.get("purpose") == "encryption": out.append({"level": "error", "msg": "ML-KEM is a KEM, not an encryption primitive"})
    return out

class ScenarioStore:
    def __init__(self, path=":memory:"):
        self.db = sqlite3.connect(path); self.db.execute("CREATE TABLE IF NOT EXISTS scenario_versions(scenario_id TEXT, version INT, created_at TEXT, parent TEXT, body TEXT, PRIMARY KEY(scenario_id, version))")
    def save(self, scenario_id, sc, parent=None):
        errs = [v for v in validate(sc) if v["level"] == "error"]
        if errs: raise ValueError(errs)
        r = self.db.execute("SELECT COALESCE(MAX(version),0) FROM scenario_versions WHERE scenario_id=?", (scenario_id,)).fetchone()[0] + 1
        self.db.execute("INSERT INTO scenario_versions VALUES(?,?,?,?,?)", (scenario_id, r, now(), parent, json.dumps(sc, sort_keys=True))); self.db.commit(); return r
    def get(self, scenario_id, version=None):
        q = "SELECT version, body FROM scenario_versions WHERE scenario_id=? " + ("AND version=?" if version else "ORDER BY version DESC LIMIT 1")
        row = self.db.execute(q, (scenario_id, version) if version else (scenario_id,)).fetchone()
        if not row: raise KeyError((scenario_id, version))
        return row[0], json.loads(row[1])
    def versions(self, scenario_id): return [r[0] for r in self.db.execute("SELECT version FROM scenario_versions WHERE scenario_id=? ORDER BY version", (scenario_id,))]
    def clone(self, scenario_id, new_id, version=None):
        v, sc = self.get(scenario_id, version); sc = copy.deepcopy(sc); sc["name"] = sc.get("name", scenario_id) + " (clone)"
        return self.save(new_id, sc, parent=f"{scenario_id}@{v}")
    def compare(self, a, b):
        """a, b = (scenario_id, version). Returns field-level diff."""
        _, x = self.get(*a); _, y = self.get(*b); diff = {}
        for k in sorted(set(x) | set(y)):
            if x.get(k) != y.get(k): diff[k] = {"a": x.get(k), "b": y.get(k)}
        return diff

def rsa_to_mlkem(name="RSA to ML-KEM-768", target="ML-KEM-768", protocol="TLS1.3"):
    return {"type": "rsa_to_mlkem", "name": name, "changes": [{"from": "RSA-2048", "to": target, "purpose": "key_establishment", "protocol": protocol}]}
