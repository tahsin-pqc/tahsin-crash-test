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
    if data.lstrip()[:1] == b"<": return _nmap(inv, name, data)
    try: d = json.loads(data)
    except Exception as e: raise ValueError(f"not valid JSON: {e}")
    if isinstance(d, list) and d and all(isinstance(x, dict) and "id" in x and "finding" in x for x in d): return _testssl(inv, name, data, d)
    if isinstance(d, dict) and "server_scan_results" in d and "sslyze_version" in d: return _sslyze(inv, name, data, d)
    src = _src(inv, name, data, "scanner-json")
    for i, f in enumerate(d.get("findings", []) if isinstance(d, dict) else []):
        loc = f"findings[{i}]"; t = f.get("type"); nm = f.get("name", "")
        if t in ("algorithm", "certificate", "library", "protocol"):
            purpose = _purpose(nm, None)[0] if t == "algorithm" else ("signature" if t == "certificate" else "unknown")
            inv.add(Asset(asset_key(t, nm, {}), t, nm, purpose, {}, "inferred", CONFIDENCE["scanner"], [_prov(src, loc)], security.redact_obj(f)))
        else: inv.keep_unsupported(src, loc, f, f"unknown finding type {t!r}")
    return {"source": src}

def _nmap(inv, name, data: bytes):
    """nmap -oX XML. A port is a TLS service when tunnel="ssl" or the service name is https/ssl-like (inferred, version unknown). ssl-enum-ciphers script output is tool-reported (confirmed). Other ports are not crypto assets and stay in the source file. ENTITY declarations / DOCTYPE internal subsets are refused (XXE and entity-expansion defence); the plain <!DOCTYPE nmaprun> real nmap emits is accepted."""
    import xml.etree.ElementTree as ET
    if re.search(rb"<!ENTITY|<!DOCTYPE[^>]*\[", data, re.I): raise ValueError("XML with ENTITY declarations or a DOCTYPE internal subset is refused")
    try: root = ET.fromstring(data)
    except ET.ParseError as e: raise ValueError(f"not valid XML: {e}")
    if root.tag != "nmaprun": raise ValueError("XML is not an nmap report (root is not nmaprun)")
    src = _src(inv, name, data, "nmap-xml"); hosts = set(); tlsver = {"TLSv1.0": "1.0", "TLSv1.1": "1.1", "TLSv1.2": "1.2", "TLSv1.3": "1.3", "SSLv3": "SSLv3"}
    for hi, h in enumerate(root.iter("host")):
        a = h.find("address"); addr = a.get("addr") if a is not None else "?"
        for pt in h.iter("port"):
            st = pt.find("state"); sv = pt.find("service"); port = pt.get("portid"); loc = f"host[{hi}] {addr}:{port}"
            if st is None or st.get("state") != "open": continue
            hosts.add(f"{addr}:{port}"); nm_ = sv.get("name", "") if sv is not None else ""
            enum = [sc for sc in pt.findall("script") if sc.get("id") == "ssl-enum-ciphers"]
            if (sv is not None and (sv.get("tunnel") == "ssl" or nm_ in ("https", "ssl"))) or enum:
                inv.add(Asset(asset_key("protocol", "TLS", {"endpoint": f"{addr}:{port}"}), "protocol", "TLS", "unknown", {"type": "tls", "endpoint": f"{addr}:{port}", "version": "unknown"}, "inferred", CONFIDENCE["scanner"], [_prov(src, loc)], {"service": dict(sv.attrib) if sv is not None else {}}))
            elif nm_ == "ssh":
                inv.add(Asset(asset_key("protocol", "SSH", {"endpoint": f"{addr}:{port}"}), "protocol", "SSH", "unknown", {"type": "ssh", "endpoint": f"{addr}:{port}"}, "inferred", CONFIDENCE["scanner"], [_prov(src, loc)], {"service": dict(sv.attrib)}))
            for sc in enum:
                for vt in sc.findall("table"):
                    v = tlsver.get(vt.get("key", ""))
                    if v is None: inv.keep_unsupported(src, loc, {"key": vt.get("key")}, "unknown protocol table in ssl-enum-ciphers"); continue
                    inv.add(Asset(asset_key("protocol", "TLS", {"version": v, "endpoint": f"{addr}:{port}"}), "protocol", "TLS", "unknown", {"version": v, "type": "tls", "endpoint": f"{addr}:{port}"}, "confirmed", CONFIDENCE["scanner"] + .15, [_prov(src, loc)], {"table": vt.get("key")}))
                    for ci in vt.iter("table"):
                        if ci.get("key") != "ciphers": continue
                        for c in ci.findall("table"):
                            f = {e.get("key"): (e.text or "") for e in c.findall("elem")}
                            if not f.get("name"): inv.keep_unsupported(src, loc, f, "cipher entry without name"); continue
                            inv.add(Asset(asset_key("algorithm", f["name"], {"tls": vt.get("key")}), "algorithm", f["name"], "encryption", {"tls": vt.get("key"), "kex_info": f.get("kex_info"), "strength": f.get("strength")}, "confirmed", CONFIDENCE["scanner"] + .15, [_prov(src, loc)], f))
    return {"source": src, "hosts": sorted(hosts)}

def add_manual(inv, kind, name, purpose="unknown", params=None, note=""):
    if kind not in KINDS: raise ValueError(f"unknown kind {kind}")
    if purpose not in PURPOSES: raise ValueError(f"unknown purpose {purpose}")
    data = json.dumps({"kind": kind, "name": name, "purpose": purpose, "params": params or {}, "note": note}, sort_keys=True).encode()
    src = _src(inv, "manual-entry", data, "manual")
    inv.add(Asset(asset_key(kind, name, params or {}), kind, name, purpose, params or {}, "confirmed", CONFIDENCE["manual"], [_prov(src, "manual")], {"note": note}))


def _spdx_tagvalue(data: bytes) -> dict:
    """SPDX 2.x tag-value -> the same dict shape as 2.x JSON. Only package-level tags and relationships are read; files and licences are ignored (not imported)."""
    try: text = data.decode("utf-8")
    except UnicodeDecodeError: raise ValueError("tag-value file is not UTF-8")
    d = {"packages": [], "relationships": []}; cur = None
    for ln in text.splitlines():
        ln = ln.strip()
        if not ln or ln.startswith("#") or ":" not in ln: continue
        k, v = (x.strip() for x in ln.split(":", 1))
        if k == "SPDXVersion": d["spdxVersion"] = v
        elif k == "PackageName": cur = {"name": v, "externalRefs": []}; d["packages"].append(cur)
        elif k == "FileName": cur = None
        elif k == "SPDXID" and cur is not None and "SPDXID" not in cur: cur["SPDXID"] = v
        elif k == "PackageVersion" and cur is not None: cur["versionInfo"] = v
        elif k == "PrimaryPackagePurpose" and cur is not None: cur["primaryPackagePurpose"] = v
        elif k == "ExternalRef" and cur is not None:
            parts = v.split(None, 2)
            if len(parts) == 3: cur["externalRefs"].append({"referenceCategory": parts[0], "referenceType": parts[1], "referenceLocator": parts[2]})
        elif k == "Relationship":
            parts = v.split()
            if len(parts) == 3: d["relationships"].append({"spdxElementId": parts[0], "relationshipType": parts[1], "relatedSpdxElement": parts[2]})
    if "spdxVersion" not in d: raise ValueError("not an SPDX tag-value document (no SPDXVersion)")
    return d

def _camel_to_upper(t: str) -> str:
    return "".join("_" + c if c.isupper() else c for c in t).upper()
def _spdx3_to_2(g: dict) -> dict:
    """SPDX 3.0 JSON-LD -> 2.x-shaped dict. software_Package becomes a package; Relationship (one from, many to) becomes 2.x relationships. Other element types are not imported."""
    d = {"spdxVersion": "SPDX-3.0", "packages": [], "relationships": []}
    for x in g.get("@graph", []):
        t = x.get("type")
        if t == "software_Package" and x.get("name"):
            pk = {"name": x["name"], "SPDXID": x["spdxId"], "versionInfo": x.get("software_packageVersion"), "externalRefs": []}
            if x.get("software_packageUrl"): pk["externalRefs"].append({"referenceType": "purl", "referenceLocator": x["software_packageUrl"]})
            if x.get("software_primaryPurpose"): pk["primaryPackagePurpose"] = str(x["software_primaryPurpose"]).upper()
            d["packages"].append(pk)
        elif t in ("Relationship", "LifecycleScopedRelationship") and x.get("from"):
            for to in x.get("to", []): d["relationships"].append({"spdxElementId": x["from"], "relationshipType": _camel_to_upper(x.get("relationshipType", "")), "relatedSpdxElement": to})
    return d

SPDX_FWD = {"DEPENDS_ON", "DYNAMIC_LINK", "STATIC_LINK", "CONTAINS", "BUILD_DEPENDENCY_OF_REV", "RUNTIME_DEPENDENCY_OF_REV"}
SPDX_REV = {"DEPENDENCY_OF", "CONTAINED_BY", "BUILD_DEPENDENCY_OF", "RUNTIME_DEPENDENCY_OF"}
def import_spdx(inv, name, data: bytes):
    """SPDX 2.x JSON. Packages become library/application assets; relationships become declared dependency edges. Unknown content is retained."""
    security.validate_upload(name, data)
    head = data.lstrip()[:1]
    if head not in (b"{", b"["):
        d = _spdx_tagvalue(data)
    else:
        try: d = json.loads(data)
        except Exception as e: raise ValueError(f"not valid JSON: {e}")
        if isinstance(d, dict) and "@graph" in d: d = _spdx3_to_2(d)
    if not str(d.get("spdxVersion", "")).startswith("SPDX-"): raise ValueError("not an SPDX 2.x/3.0 document")
    src = _src(inv, name, data, d["spdxVersion"].lower() + ("-tagvalue" if head not in (b"{", b"[") else "") + "-sbom"); n0 = len(inv.assets)
    described = {r["relatedSpdxElement"] for r in d.get("relationships", []) if r.get("relationshipType") == "DESCRIBES"}
    for i, p in enumerate(d.get("packages", [])):
        loc = f"packages[{i}]"; nm = p.get("name"); sid = p.get("SPDXID")
        if not nm or not sid: inv.keep_unsupported(src, loc, {"keys": sorted(p)}, "package without name or SPDXID"); continue
        purl = next((r.get("referenceLocator") for r in p.get("externalRefs", []) if r.get("referenceType") == "purl"), None)
        ver = p.get("versionInfo")
        if p.get("primaryPackagePurpose") == "APPLICATION" or (sid in described and not purl):
            a = Asset(asset_key("application", nm, {"version": ver}), "application", nm, "unknown", {"version": ver}, "confirmed", CONFIDENCE["sbom"], [_prov(src, loc)], {"name": nm, "version": ver, "spdx_id": sid})
        else:
            a = Asset(asset_key("library", nm, {"version": ver}), "library", nm, "unknown", {"version": ver}, "confirmed", CONFIDENCE["sbom"], [_prov(src, loc)], {"name": nm, "version": ver, "purl": purl, "spdx_id": sid})
        inv.add(a); inv.refs[(src["id"], sid)] = a.id
    for i, r in enumerate(d.get("relationships", [])):
        t = r.get("relationshipType"); a, b = r.get("spdxElementId"), r.get("relatedSpdxElement")
        if t in SPDX_FWD: inv.declared_deps.append({"source_id": src["id"], "from": a, "to": b})
        elif t in SPDX_REV: inv.declared_deps.append({"source_id": src["id"], "from": b, "to": a})
        elif t != "DESCRIBES": inv.keep_unsupported(src, f"relationships[{i}]", r, f"relationship type {t} not mapped")
    return {"source": src, "assets_new": len(inv.assets) - n0}

TLS_VER = {"TLS1": "1.0", "TLS1_1": "1.1", "TLS1_2": "1.2", "TLS1_3": "1.3", "SSLv2": "SSLv2", "SSLv3": "SSLv3"}
def _testssl(inv, name, data, rows):
    """testssl.sh --jsonfile output. Protocol rows say offered / not offered; cipher rows carry the KEX, cipher, hex id. Everything is tool-reported (confirmed)."""
    src = _src(inv, name, data, "testssl.sh-json"); hosts = set()
    for i, r in enumerate(rows):
        loc = f"[{i}] id={r['id']}"; rid, fnd = r["id"], r["finding"]; hosts.add(f"{r.get('ip')}:{r.get('port')}")
        if rid in TLS_VER:
            if fnd.startswith("offered"): inv.add(Asset(asset_key("protocol", "TLS", {"version": TLS_VER[rid]}), "protocol", "TLS", "unknown", {"version": TLS_VER[rid], "type": "tls"}, "confirmed", CONFIDENCE["scanner"] + .15, [_prov(src, loc)], r))
            elif fnd.startswith("not offered"): pass
            else: inv.keep_unsupported(src, loc, r, "unrecognized protocol finding")
        elif rid.startswith("cipher-"):
            m = re.match(r"\s*(TLSv[\d.]+)\s+(x[0-9a-f]+)\s+(\S+)\s+(\S+(?: \d+)?)\s+(\S+)", fnd)
            if not m: inv.keep_unsupported(src, loc, r, "cipher row not parseable"); continue
            ver, hexid, suite, kex, enc = m.groups(); kex_name = kex.split()[0]
            inv.add(Asset(asset_key("algorithm", suite, {"hex": hexid}), "algorithm", suite, "encryption", {"hex": hexid, "tls": ver, "kex": kex, "bulk": enc}, "confirmed", CONFIDENCE["scanner"] + .15, [_prov(src, loc)], r))
            inv.add(Asset(asset_key("algorithm", kex_name, {}), "algorithm", kex_name, "key_establishment", {"as_reported_by": "testssl.sh"}, "confirmed", CONFIDENCE["scanner"] + .15, [_prov(src, loc)], r))
        elif rid in ("service", "scanTime", "engine_problem", "pre_128cipher", "NPN", "ALPN") or rid.startswith(("cipher_order", "supportedciphers")): continue   # known, not crypto assets; originals remain in the source file
        else: inv.keep_unsupported(src, loc, r, f"testssl id {rid!r} not mapped")
    return {"source": src, "hosts": sorted(hosts)}

def _sslyze(inv, name, data, d):
    src = _src(inv, name, data, f"sslyze-{d.get('sslyze_version')}-json")
    for si, sr in enumerate(d.get("server_scan_results", [])):
        base = f"server_scan_results[{si}]"
        if sr.get("scan_status") != "COMPLETED": inv.keep_unsupported(src, base, {"scan_status": sr.get("scan_status"), "error": sr.get("connectivity_error_trace")}, "scan did not complete"); continue
        res = sr["scan_result"]
        for key, ver in (("tls_1_0_cipher_suites", "1.0"), ("tls_1_1_cipher_suites", "1.1"), ("tls_1_2_cipher_suites", "1.2"), ("tls_1_3_cipher_suites", "1.3"), ("ssl_2_0_cipher_suites", "SSLv2"), ("ssl_3_0_cipher_suites", "SSLv3")):
            r = (res.get(key) or {}).get("result") or {}
            if not r.get("accepted_cipher_suites"): continue
            inv.add(Asset(asset_key("protocol", "TLS", {"version": ver}), "protocol", "TLS", "unknown", {"version": ver, "type": "tls"}, "confirmed", CONFIDENCE["scanner"] + .15, [_prov(src, f"{base}.{key}")], {"accepted": len(r["accepted_cipher_suites"])}))
            for j, a in enumerate(r["accepted_cipher_suites"]):
                cs = a["cipher_suite"]["name"]; loc = f"{base}.{key}.accepted_cipher_suites[{j}]"
                inv.add(Asset(asset_key("algorithm", cs, {}), "algorithm", cs, "encryption", {"tls": ver}, "confirmed", CONFIDENCE["scanner"] + .15, [_prov(src, loc)], {"cipher_suite": a["cipher_suite"]}))
                ek = a.get("ephemeral_key")
                if ek and (ek.get("curve_name") or ek.get("type_name")):
                    nm = ek.get("curve_name") or ek["type_name"]; inv.add(Asset(asset_key("algorithm", nm, {"bits": ek.get("size")}), "algorithm", nm, "key_establishment", {"bits": ek.get("size"), "type": ek.get("type_name")}, "confirmed", CONFIDENCE["scanner"] + .15, [_prov(src, loc)], {"type_name": ek.get("type_name"), "curve_name": ek.get("curve_name"), "size": ek.get("size")}))
        ci = (res.get("certificate_info") or {}).get("result")
        for dep in (ci or {}).get("certificate_deployments", []):
            for k, c in enumerate(dep.get("received_certificate_chain", [])):
                loc = f"{base}.certificate_info.chain[{k}]"; pk = c.get("public_key") or {}; sig = (c.get("signature_algorithm_oid") or {}).get("name")
                params = {"fingerprint_sha256": c.get("fingerprint_sha256"), "public_key": pk.get("algorithm"), "key_bits": pk.get("key_size"), "signature_algorithm": sig, "not_after": c.get("not_valid_after")}
                inv.add(Asset(asset_key("certificate", (c.get("subject") or {}).get("rfc4514_string", "cert"), params), "certificate", (c.get("subject") or {}).get("rfc4514_string", "cert"), "signature", params, "confirmed", CONFIDENCE["scanner"] + .15, [_prov(src, loc)], {k: v for k, v in c.items() if k != "pem_as_string" and k != "as_pem"}))
        for cn in ((res.get("elliptic_curves") or {}).get("result") or {}).get("supported_curves", []) or []:
            nm = cn.get("name") if isinstance(cn, dict) else str(cn); inv.add(Asset(asset_key("algorithm", nm, {}), "algorithm", nm, "key_establishment", {}, "confirmed", CONFIDENCE["scanner"] + .15, [_prov(src, base + ".elliptic_curves")], {}))
    return {"source": src}
