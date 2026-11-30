import json, pytest
from tahsin_ct.analyzer import *
from tahsin_ct.discovery import *
from tahsin_ct.graph import DepGraph
from tahsin_ct.scenarios import rsa_to_mlkem
from tahsin_ct.compat import Engine

def inv_graph(extra=()):
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
        {"type": "application", "bom-ref": "app", "name": "shop"},
        {"type": "library", "bom-ref": "o1", "name": "openssl", "version": "3.0.13"}, {"type": "library", "bom-ref": "o2", "name": "openssl", "version": "1.1.1w"},
        {"type": "cryptographic-asset", "bom-ref": "rsa", "name": "RSA-2048", "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "signature"}}},
        {"type": "cryptographic-asset", "bom-ref": "c1", "name": "c1", "cryptoProperties": {"assetType": "certificate", "certificateProperties": {"signatureAlgorithmRef": "rsa"}}},
        {"type": "cryptographic-asset", "bom-ref": "c2", "name": "c2", "cryptoProperties": {"assetType": "certificate", "certificateProperties": {"signatureAlgorithmRef": "rsa"}}}],
        "dependencies": [{"ref": "app", "dependsOn": ["o1", "o2", "luna-hsm"]}]}
    inv = Inventory(); import_cyclonedx(inv, "b.json", json.dumps(bom).encode()); return inv, DepGraph(inv).build()

def test_every_finding_complete_and_classed(engine):
    inv, g = inv_graph(); rs = [engine.tls_handshake("X25519MLKEM768", cert="dsa").to_dict(), engine.tls_handshake("MLKEM768", server_groups="X25519", name="fixture").to_dict(), engine.algorithm_availability("FrodoKEM").to_dict(), engine.hsm_check().to_dict()]
    F = analyze(inv, g, rsa_to_mlkem(), rs); assert F
    for f in F: d = f.to_dict(); assert d["severity"] and d["affected_assets"] and d["evidence"] and d["explanation"] and d["remediation"]
    cats = {f.category for f in F}
    assert {"test_failure", "unsupported_algorithm", "missing_evidence", "library_limitation", "dependency_conflict", "unverified_assumption", "shared_failure_point", "message_size", "protocol_combination"} <= cats, cats
def test_probabilistic_never_confirmed(engine):
    inv, g = inv_graph(); rs = [engine.tls_handshake("X25519MLKEM768", cert="dsa").to_dict()]
    for f in analyze(inv, g, rsa_to_mlkem(), rs):
        if f.evidence_class in ("theoretical", "inferred", "unverified"): assert f.confirmed is False
    assert any(f.category == "message_size" and f.evidence_class == "theoretical" for f in analyze(inv, g, rsa_to_mlkem(), rs))
def test_cannot_construct_confirmed_theoretical():
    with pytest.raises(ValueError): Finding("x", "c", "low", ["a"], [{"s": 1}], "e", "r", "theoretical", True)
def test_incomplete_finding_rejected():
    with pytest.raises(ValueError): Finding("x", "c", "low", ["a"], [], "e", "r", "static")
def test_no_pass_means_scenario_not_safe():
    inv, g = inv_graph(); F = analyze(inv, g, rsa_to_mlkem(), []); assert any(f.category == "missing_evidence" and f.severity == "high" for f in F)
def test_library_finding_cites_source_hash():
    inv, g = inv_graph(); f = [x for x in analyze(inv, g, None, []) if x.category == "library_limitation"][0]; assert f.evidence[0]["sha256"] == inv.sources["S001"]["sha256"] and f.confirmed and f.evidence_class == "static"
