import os, json
from tahsin_ct.discovery import *
from tahsin_ct.analyzer import analyze
from tahsin_ct.graph import DepGraph
S = os.path.join(os.path.dirname(__file__), "..", "samples")
def rd(n): return open(os.path.join(S, n), "rb").read()
def test_testssl_real_output():
    inv = Inventory(); r = import_scanner_report(inv, "t.json", rd("scanner-testssl-3.2-localhost.json")); names = {a.name for a in inv.assets.values()}
    assert r["source"]["format"] == "testssl.sh-json" and "localhost/127.0.0.1:4443" in r["hosts"]
    assert {"TLS", "TLS_AES_256_GCM_SHA384", "ECDHE-RSA-AES256-GCM-SHA384", "ECDH", "DH", "RSA"} <= names
    vers = {a.params["version"] for a in inv.assets.values() if a.kind == "protocol"}; assert vers == {"1.2", "1.3"}   # TLS1.0/1.1/SSLv3 'not offered' must not appear
    assert not inv.unsupported or all("not mapped" in u["reason"] or "not parseable" in u["reason"] for u in inv.unsupported)
    assert all(a.provenance[0].source_sha256 == inv.sources["S001"]["sha256"] and a.status == "confirmed" for a in inv.assets.values())
def test_sslyze_real_output():
    inv = Inventory(); r = import_scanner_report(inv, "s.json", rd("scanner-sslyze-6.3.1-localhost.json")); assert r["source"]["format"] == "sslyze-6.3.1-json"
    certs = [a for a in inv.assets.values() if a.kind == "certificate"]; assert certs and certs[0].params["public_key"] == "RSAPublicKey" and certs[0].params["key_bits"] == 2048 and "RSA" in certs[0].params["signature_algorithm"].upper()
    assert any(a.name == "X25519" and a.purpose == "key_establishment" for a in inv.assets.values()) and any(a.kind == "protocol" and a.params["version"] == "1.3" for a in inv.assets.values())
    assert all("as_pem" not in a.raw for a in certs)
def test_sslyze_failed_scan_retained():
    d = {"sslyze_version": "6.3.1", "server_scan_results": [{"scan_status": "ERROR", "connectivity_error_trace": "boom", "scan_result": None}]}
    inv = Inventory(); import_scanner_report(inv, "x.json", json.dumps(d).encode()); assert len(inv.unsupported) == 1 and not inv.assets
def test_unknown_testssl_ids_retained():
    inv = Inventory(); import_scanner_report(inv, "x.json", json.dumps([{"id": "heartbleed", "ip": "a", "port": "1", "severity": "OK", "finding": "not vulnerable"}]).encode()); assert inv.unsupported[0]["reason"].startswith("testssl id")
def test_generic_scanner_json_still_works():
    inv = Inventory(); import_scanner_report(inv, "g.json", json.dumps({"findings": [{"type": "algorithm", "name": "RSA-2048"}]}).encode()); assert len(inv.assets) == 1
def test_scan_data_feeds_graph_and_analysis():
    inv = Inventory(); import_scanner_report(inv, "t.json", rd("scanner-testssl-3.2-localhost.json")); g = DepGraph(inv).build(); assert g.export()["nodes"]; analyze(inv, g, None, [])
