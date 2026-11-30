import json, pytest, glob, os
from tahsin_ct.discovery import *
from tahsin_ct import security
S = os.path.join(os.path.dirname(__file__), "..", "samples")
def rd(n): return open(os.path.join(S, n), "rb").read()

def test_cbom_import_normalizes_and_keeps_source():
    inv = Inventory(); r = import_cyclonedx(inv, "synthetic-webapp-cbom.json", rd("synthetic-webapp-cbom.json"))
    assert r["assets_new"] == 5
    a = [x for x in inv.assets.values() if x.name == "X25519"][0]
    assert a.purpose == "key_establishment" and a.status == "confirmed"
    assert a.provenance[0].source_sha256 == inv.sources["S001"]["sha256"] and a.raw["name"] == "X25519"
    assert a.provenance[0].discovered_at

def test_dedup_across_imports_merges_provenance():
    inv = Inventory(); d = rd("synthetic-webapp-cbom.json")
    import_cyclonedx(inv, "a.json", d); n = len(inv.assets); import_cyclonedx(inv, "b.json", d)
    assert len(inv.assets) == n and inv.duplicates_merged == n
    assert all(len(a.provenance) == 2 for a in inv.assets.values())

def test_unsupported_components_never_discarded():
    inv = Inventory(); bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"type": "data", "name": "weird"}, {"type": "library", "name": "openssl", "version": "3.5.0"}]}
    import_sbom(inv, "s.json", json.dumps(bom).encode())
    assert len(inv.unsupported) == 1 and inv.unsupported[0]["raw"]["name"] == "weird" and len(inv.assets) == 1

def test_inferred_vs_confirmed():
    inv = Inventory(); bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"type": "cryptographic-asset", "name": "RSA-2048", "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {}}}]}
    import_cyclonedx(inv, "x.json", json.dumps(bom).encode()); a = list(inv.assets.values())[0]
    assert a.status == "inferred" and a.confidence < .95

def test_real_open_source_fixtures_import():
    inv = Inventory()
    # The 331 KB cdxgen fixture is not in the public repo (see README); the test uses whichever fixtures are present.
    present = [f for f in ("cdxgen-bom-cbom-js-fixture.json", "valid-cryptography-full-1.6.json", "valid-cryptography-implementation-1.6.json") if os.path.exists(os.path.join(os.path.dirname(__file__), "..", "samples", f))]
    for f in present: import_cyclonedx(inv, f, rd(f))
    assert len(present) >= 2 and len(inv.sources) == len(present) and len(inv.assets) > 0

def test_tls_report_import_from_real_openssl_output():
    inv = Inventory(); t = b"Protocol: TLSv1.3\nNegotiated TLS1.3 group: X25519MLKEM768\nPeer signature type: mldsa65\n"
    r = import_tls_report(inv, "t.txt", t); names = {a.name for a in inv.assets.values()}
    assert {"TLS", "X25519MLKEM768", "mldsa65"} <= names and r["facts"] == 3

def test_openssl_config_is_inferred():
    inv = Inventory(); import_openssl_config(inv, "o.cnf", b"[system_default_sect]\nGroups = X25519MLKEM768:X25519\nMinProtocol = TLSv1.2\n")
    assert all(a.status == "inferred" for a in inv.assets.values()) and len(inv.assets) == 3

def test_scanner_unknown_retained():
    inv = Inventory(); import_scanner_report(inv, "s.json", json.dumps({"findings": [{"type": "algorithm", "name": "RSA-2048"}, {"type": "mystery", "name": "?"}]}).encode())
    assert len(inv.assets) == 1 and len(inv.unsupported) == 1

def test_manual_entry_and_validation():
    inv = Inventory(); add_manual(inv, "hsm", "Thales Luna", "unknown", {"fw": "7.8"}); assert len(inv.assets) == 1
    with pytest.raises(ValueError): add_manual(inv, "nonsense", "x")

def test_private_key_upload_refused_and_not_stored():
    inv = Inventory(); pk = b"-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"
    with pytest.raises(security.UploadRejected): import_tls_report(inv, "k.txt", pk)
    assert not inv.sources and not inv.assets

def test_bad_uploads():
    for n, d in (("a.exe", b"x"), ("../a.json", b"{}"), ("a.json", b"x" * (security.MAX_UPLOAD + 1))):
        with pytest.raises(security.UploadRejected): security.validate_upload(n, d)

def test_secret_redaction_in_retained_raw():
    inv = Inventory(); bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"type": "data", "name": "cfg", "version": "password=hunter22"}]}
    import_cyclonedx(inv, "r.json", json.dumps(bom).encode()); assert "hunter22" not in json.dumps(inv.unsupported)
