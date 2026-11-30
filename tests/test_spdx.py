import os, json, pytest
from tahsin_ct.discovery import *
from tahsin_ct.graph import DepGraph
from tahsin_ct.analyzer import analyze
S = os.path.join(os.path.dirname(__file__), "..", "samples")
def rd(n): return open(os.path.join(S, n), "rb").read()
def test_real_spdx_acme_sample():
    inv = Inventory(); r = import_spdx(inv, "acme.json", rd("spdx-example-ACME-v2.3.json")); names = {a.name: a for a in inv.assets.values()}
    assert r["source"]["format"] == "spdx-2.3-sbom" and names["OpenSSL"].params["version"] == "3.0.4" and names["Acme Applcation"].kind == "application"
    g = DepGraph(inv).build(); ex = g.export(); assert sum(1 for e in ex["edges"] if e["basis"] == "declared") == 3 and all(e["source"].startswith("S001") for e in ex["edges"] if e["basis"] == "declared")
    f = analyze(inv, g, None, []); assert any(x.category == "library_limitation" and x.evidence[0]["sha256"] == inv.sources["S001"]["sha256"] for x in f)   # OpenSSL 3.0.4 < 3.5
def test_real_spdx_dependency_sample_and_link_relationship():
    inv = Inventory(); import_spdx(inv, "d.json", rd("spdx-example-03-SBOMwDependency.json")); g = DepGraph(inv).build()
    assert len(inv.assets) == 2 and any(e["relation"] == "depends_on" for e in g.export()["edges"])
def test_unmapped_relationships_and_bad_docs():
    inv = Inventory(); d = {"spdxVersion": "SPDX-2.3", "packages": [{"SPDXID": "SPDXRef-a", "name": "a"}, {"foo": 1}], "relationships": [{"spdxElementId": "SPDXRef-a", "relationshipType": "GENERATED_FROM", "relatedSpdxElement": "SPDXRef-x"}]}
    import_spdx(inv, "x.json", json.dumps(d).encode()); assert len(inv.unsupported) == 2
    with pytest.raises(ValueError): import_spdx(Inventory(), "n.json", b'{"bomFormat":"CycloneDX"}')
def test_unresolved_spdx_ref_becomes_unknown():
    inv = Inventory(); d = {"spdxVersion": "SPDX-2.3", "packages": [{"SPDXID": "SPDXRef-a", "name": "a", "versionInfo": "1"}], "relationships": [{"spdxElementId": "SPDXRef-a", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-missing"}]}
    import_spdx(inv, "x.json", json.dumps(d).encode()); assert [u["name"] for u in DepGraph(inv).build().unknowns()] == ["SPDXRef-missing"]

def test_spdx_tagvalue_real_sample():
    inv = Inventory(); r = import_spdx(inv, "e.spdx", rd("spdx22-tagvalue-example1.spdx"))
    assert r["source"]["format"] == "spdx-2.2-tagvalue-sbom" and [a.name for a in inv.assets.values()] == ["hello"]
def test_spdx3_real_sample_packages_and_dependencies():
    inv = Inventory(); r = import_spdx(inv, "s.json", rd("spdx30-example11-sbom.spdx3.json"))
    assert r["source"]["format"] == "spdx-3.0-sbom" and {a.name for a in inv.assets.values()} == {"hello-server-src", "hyper", "tokio", "pretty_env_logger"}
    assert len(inv.declared_deps) >= 3 and len(inv.unsupported) > 0   # licence relationships are retained as unsupported, not dropped
def test_spdx_tagvalue_rejects_garbage():
    import pytest
    with pytest.raises(ValueError): import_spdx(Inventory(), "x.txt", b"hello world: not spdx\n")
