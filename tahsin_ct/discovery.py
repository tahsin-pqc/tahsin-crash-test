"""Module 3: Cryptographic Asset Discovery."""
import json, re
from .model import *
from . import security

CONFIDENCE = {"cbom": 0.95, "sbom": 0.6, "tls_report": 0.9, "openssl_output": 0.85, "scanner": 0.7, "manual": 0.8}

ALG_PURPOSE = [  # (regex on lowercase name, purpose) ; order matters. Used only when source gives no primitive -> status inferred
    (r"ml-?kem|kyber|x25519|ecdh|\bdh\b|ffdhe", "key_establishment"),
    (r"ml-?dsa|dilithium|slh-?dsa|ecdsa|ed25519|ed448|rsa.*(pss|sign|pkcs1)|\brsa\b|\bdsa\b", "signature"),
    (r"aes|chacha|3des|camellia", "encryption"),
    (r"sha|md5|blake|sm3", "hash"), (r"hkdf|pbkdf|scrypt|argon", "kdf"), (r"hmac|cmac|poly1305", "mac"),
]
PRIM_PURPOSE = {"key-agree":"key_establishment","kem":"key_establishment","signature":"signature","ae":"encryption","block-cipher":"encryption",
                "stream-cipher":"encryption","hash":"hash","kdf":"kdf","mac":"mac","drbg":"rng","pke":"encryption"}

class Inventory:
    def __init__(self): self.sources = {}; self.assets = {}; self.unsupported = []; self.duplicates_merged = 0; self.refs = {}; self.declared_deps = []; self.manual_edges = []
    def add(self, a: Asset):
        ex = self.assets.get(a.id)
        if ex:  # dedup: merge provenance, keep strongest confidence, confirmed wins over inferred
            ex.provenance.extend(a.provenance); self.duplicates_merged += 1
            if a.status == "confirmed" and ex.status == "inferred": ex.status = "confirmed"
            ex.confidence = max(ex.confidence, a.confidence)
            if ex.purpose == "unknown" and a.purpose != "unknown": ex.purpose = a.purpose
        else: self.assets[a.id] = a
    def keep_unsupported(self, source, locator, raw, reason):
        self.unsupported.append({"source_id": source["id"], "locator": locator, "reason": reason, "raw": security.redact_obj(raw)})

def _src(inv, name, data: bytes, fmt):
    sid = "S%03d" % (len(inv.sources) + 1)
    rec = {"id": sid, "file": name, "sha256": sha256(data), "format": fmt, "bytes": len(data), "imported_at": now()}
    inv.sources[sid] = rec; return rec

def _prov(src, loc): return Provenance(src["id"], src["file"], src["sha256"], src["format"], loc)

def _purpose(name, prim):
    if prim in PRIM_PURPOSE: return PRIM_PURPOSE[prim], "confirmed"
    low = (name or "").lower()
    for rx, p in ALG_PURPOSE:
        if re.search(rx, low): return p, "inferred"
    return "unknown", "inferred"

def import_cyclonedx(inv: Inventory, name: str, data: bytes, fmt="cbom"):
    security.validate_upload(name, data)
    try: d = json.loads(data)
    except Exception as e: raise ValueError(f"not valid JSON: {e}")
    if d.get("bomFormat") != "CycloneDX": raise ValueError("not a CycloneDX document")
    src = _src(inv, name, data, f"cyclonedx-{d.get('specVersion','?')}-{fmt}")
    n_before = len(inv.assets)
    for i, c in enumerate(d.get("components", [])):
        loc = f"components[{i}]"; cp = c.get("cryptoProperties") or {}; at = cp.get("assetType"); nm = c.get("name", "")
        if at == "algorithm":
            ap = cp.get("algorithmProperties") or {}; prim = ap.get("primitive")
            purpose, st = _purpose(nm, prim)
            params = {k: ap.get(k) for k in ("curve", "parameterSetIdentifier", "mode") if ap.get(k)}
            a = Asset(asset_key("algorithm", nm, params), "algorithm", nm, purpose, params, st, CONFIDENCE["cbom"] * (1 if st == "confirmed" else .8), [_prov(src, loc)], c)
        elif at == "certificate":
            p = cp.get("certificateProperties") or {}
            params = {k: p.get(k) for k in ("subjectName", "issuerName", "signatureAlgorithmRef", "subjectPublicKeyRef") if p.get(k)}
            a = Asset(asset_key("certificate", nm, params), "certificate", nm, "signature", params, "confirmed", CONFIDENCE["cbom"], [_prov(src, loc)], c)
        elif at == "protocol":
            p = cp.get("protocolProperties") or {}; params = {k: p.get(k) for k in ("type", "version") if p.get(k)}
            a = Asset(asset_key("protocol", nm, params), "protocol", nm, "unknown", params, "confirmed", CONFIDENCE["cbom"], [_prov(src, loc)], c)
        elif at == "related-crypto-material":
            # metadata only; never store key values
            params = {k: (cp.get("relatedCryptoMaterialProperties") or {}).get(k) for k in ("type", "size", "algorithmRef")}
            a = Asset(asset_key("key_material_ref", nm, params), "key_material_ref", nm, "unknown", params, "confirmed", CONFIDENCE["cbom"], [_prov(src, loc)], security.redact_obj(c))
        elif c.get("type") == "library" or c.get("type") == "framework":
            params = {"version": c.get("version")}
            a = Asset(asset_key("library", nm, params), "library", nm, "unknown", params, "confirmed" , CONFIDENCE["sbom"] if fmt == "sbom" else CONFIDENCE["cbom"], [_prov(src, loc)], {k: c.get(k) for k in ("name", "version", "purl", "type")})
        elif c.get("type") == "application":
            a = Asset(asset_key("application", nm, {}), "application", nm, "unknown", {}, "confirmed", CONFIDENCE["sbom"], [_prov(src, loc)], {k: c.get(k) for k in ("name", "version", "type")})
        else:
            inv.keep_unsupported(src, loc, {k: c.get(k) for k in ("type", "name", "version", "purl")}, f"unsupported component type {c.get('type')!r} / assetType {at!r}")
            continue
        inv.add(a)
        if c.get("bom-ref"): inv.refs[(src["id"], c["bom-ref"])] = a.id
    for dep in d.get("dependencies", []):
        for t in dep.get("dependsOn", []) or []: inv.declared_deps.append({"source_id": src["id"], "from": dep.get("ref"), "to": t})
    return {"source": src, "assets_new": len(inv.assets) - n_before}

def import_sbom(inv, name, data): return import_cyclonedx(inv, name, data, "sbom")

_TLS = [(r"Protocol\s*:\s*(TLSv[\d.]+)", "protocol_version"), (r"Negotiated TLS1\.3 group:\s*(\S+)", "group"), (r"Peer Temp Key:\s*([\w-]+)", "group_inferred"),
        (r"Peer signature type:\s*(\S+)", "sig"), (r"Cipher\s*(?:is|:)\s*(\S+)", "cipher"), (r"Server public key is (\d+) bit", "server_key_bits"),
        (r"Peer certificate:.*?\n", None)]
def import_tls_report(inv, name, data: bytes):
    """Parses `openssl s_client` style text. Facts printed by the tool are confirmed; none is invented."""
    security.validate_upload(name, data); text = data.decode("utf-8", "ignore"); src = _src(inv, name, data, "openssl-s_client-text")
    found = 0
    for rx, key in _TLS:
        if not key: continue
        for m in re.finditer(rx, text):
            line = text.count("\n", 0, m.start()) + 1; v = m.group(1)
            if key == "protocol_version": a = Asset(asset_key("protocol", "TLS", {"version": v}), "protocol", "TLS", "unknown", {"version": v}, "confirmed", CONFIDENCE["tls_report"], [_prov(src, f"line {line}")], {"match": m.group(0)})
            elif key in ("group", "group_inferred"):
                if v.upper() == "ECDH": v = "ECDH(curve not printed)"
                a = Asset(asset_key("algorithm", v, {}), "algorithm", v, "key_establishment", {}, "confirmed", CONFIDENCE["tls_report"], [_prov(src, f"line {line}")], {"match": m.group(0)})
            elif key == "sig": a = Asset(asset_key("algorithm", v, {}), "algorithm", v, "signature", {}, "confirmed", CONFIDENCE["tls_report"], [_prov(src, f"line {line}")], {"match": m.group(0)})
            elif key == "cipher":
                if v in ("(NONE)", "0000"): continue
                a = Asset(asset_key("algorithm", v, {}), "algorithm", v, "encryption", {}, "confirmed", CONFIDENCE["tls_report"], [_prov(src, f"line {line}")], {"match": m.group(0)})
            elif key == "server_key_bits": a = Asset(asset_key("certificate", "server-cert", {"bits": v}), "certificate", "server-cert", "signature", {"bits": v}, "confirmed", CONFIDENCE["tls_report"], [_prov(src, f"line {line}")], {"match": m.group(0)})
            else: continue
            inv.add(a); found += 1
    if not found: inv.keep_unsupported(src, "file", {"head": security.redact(text[:200])}, "no recognizable TLS facts found")
    return {"source": src, "facts": found}

def import_openssl_config(inv, name, data: bytes):
    """openssl.cnf: only crypto-relevant settings (Groups, MinProtocol, CipherString, Ciphersuites). Inferred from config text, not from runtime."""
    security.validate_upload(name, data); text = data.decode("utf-8", "ignore"); src = _src(inv, name, data, "openssl-config"); n = 0
    for i, line in enumerate(text.splitlines(), 1):
        m = re.match(r"\s*(Groups|Curves|MinProtocol|MaxProtocol|CipherString|Ciphersuites|SignatureAlgorithms)\s*=\s*(.+?)\s*$", line)
        if not m: continue
        key, val = m.groups()
        if key in ("Groups", "Curves"):
            for g in val.split(":"): inv.add(Asset(asset_key("algorithm", g, {}), "algorithm", g, "key_establishment", {"config_key": key}, "inferred", CONFIDENCE["openssl_output"] * .8, [_prov(src, f"line {i}")], {"line": line.strip()})); n += 1
        elif key == "SignatureAlgorithms":
            for g in val.split(":"): inv.add(Asset(asset_key("algorithm", g, {}), "algorithm", g, "signature", {"config_key": key}, "inferred", CONFIDENCE["openssl_output"] * .8, [_prov(src, f"line {i}")], {"line": line.strip()})); n += 1
        else:
            inv.add(Asset(asset_key("protocol", f"openssl-config:{key}", {"value": val}), "protocol", f"openssl-config:{key}", "unknown", {"value": val}, "inferred", CONFIDENCE["openssl_output"] * .8, [_prov(src, f"line {i}")], {"line": line.strip()})); n += 1
    if not n: inv.keep_unsupported(src, "file", {}, "no crypto-relevant OpenSSL config directives found")
    return {"source": src, "facts": n}

def import_scanner_report(inv, name, data: bytes):
    """Generic approved-scanner JSON: {"scanner":..,"findings":[{"type","name","location",...}]}. Unknown shapes are retained, not dropped."""
    security.validate_upload(name, data)
    try: d = json.loads(data)
    except Exception as e: raise ValueError(f"not valid JSON: {e}")
    src = _src(inv, name, data, "scanner-json")
    for i, f in enumerate(d.get("findings", []) if isinstance(d, dict) else []):
        loc = f"findings[{i}]"; t = f.get("type"); nm = f.get("name", "")
        if t in ("algorithm", "certificate", "library", "protocol"):
            purpose = _purpose(nm, None)[0] if t == "algorithm" else ("signature" if t == "certificate" else "unknown")
            inv.add(Asset(asset_key(t, nm, {}), t, nm, purpose, {}, "inferred", CONFIDENCE["scanner"], [_prov(src, loc)], security.redact_obj(f)))
        else: inv.keep_unsupported(src, loc, f, f"unknown finding type {t!r}")
    return {"source": src}

def add_manual(inv, kind, name, purpose="unknown", params=None, note=""):
    if kind not in KINDS: raise ValueError(f"unknown kind {kind}")
    if purpose not in PURPOSES: raise ValueError(f"unknown purpose {purpose}")
    data = json.dumps({"kind": kind, "name": name, "purpose": purpose, "params": params or {}, "note": note}, sort_keys=True).encode()
    src = _src(inv, "manual-entry", data, "manual")
    inv.add(Asset(asset_key(kind, name, params or {}), kind, name, purpose, params or {}, "confirmed", CONFIDENCE["manual"], [_prov(src, "manual")], {"note": note}))
