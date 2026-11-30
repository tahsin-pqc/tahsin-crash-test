import json, pytest
from tahsin_ct.discovery import *
from tahsin_ct.graph import DepGraph

def bom():
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
      {"type": "application", "bom-ref": "app", "name": "shop"},
      {"type": "cryptographic-asset", "bom-ref": "tls", "name": "TLS", "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls", "version": "1.3"}}},
      {"type": "cryptographic-asset", "bom-ref": "rsa", "name": "RSA-2048", "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "signature"}}},
      {"type": "cryptographic-asset", "bom-ref": "cert", "name": "leaf", "cryptoProperties": {"assetType": "certificate", "certificateProperties": {"signatureAlgorithmRef": "rsa"}}},
      {"type": "cryptographic-asset", "bom-ref": "cert2", "name": "leaf2", "cryptoProperties": {"assetType": "certificate", "certificateProperties": {"signatureAlgorithmRef": "rsa"}}},
      {"type": "library", "bom-ref": "ossl", "name": "openssl", "version": "3.0.2"}],
     "dependencies": [{"ref": "app", "dependsOn": ["tls", "ossl", "hsm-missing"]}, {"ref": "tls", "dependsOn": ["cert", "cert2"]}]}

def mk():
    inv = Inventory(); import_cyclonedx(inv, "b.json", json.dumps(bom()).encode()); return inv, DepGraph(inv).build()
def idof(inv, name): return [a.id for a in inv.assets.values() if a.name == name][0]

def test_declared_edges_have_source_and_confidence():
    inv, g = mk(); ex = g.export()
    assert ex["edges"] and all(e["source"] and "confidence" in e and e["basis"] in ("declared", "inferred") for e in ex["edges"])
def test_unknown_dependency_visible():
    inv, g = mk(); u = g.unknowns()
    assert len(u) == 1 and u[0]["name"] == "hsm-missing" and u[0]["depended_by"] == ["shop"]
def test_impact_analysis_rsa_change():
    inv, g = mk(); names = {r["name"] for r in g.impact(idof(inv, "RSA-2048"))}
    assert {"leaf", "leaf2", "TLS", "shop"} <= names
def test_impact_marks_inferred_hops():
    inv, g = mk(); r = [x for x in g.impact(idof(inv, "RSA-2048")) if x["name"] == "shop"][0]; assert r["min_confidence"] <= 0.9
def test_shared_dependency_failure_point():
    inv, g = mk(); assert any(s["name"] == "RSA-2048" and s["dependents"] >= 2 for s in g.shared_dependencies())
def test_edge_without_source_rejected():
    inv, g = mk()
    with pytest.raises(ValueError): g.add_edge(idof(inv, "leaf"), idof(inv, "RSA-2048"), "uses", "", 0.5, "declared")
def test_heuristic_edges_are_inferred_and_low_confidence():
    inv = Inventory(); import_cyclonedx(inv, "s.json", open("samples/synthetic-webapp-cbom.json", "rb").read()); g = DepGraph(inv).build()
    he = [e for e in g.export()["edges"] if e["source"] == "heuristic:same-source"]
    assert he and all(e["basis"] == "inferred" and e["confidence"] <= 0.4 for e in he)
