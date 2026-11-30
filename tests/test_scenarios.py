import pytest
from tahsin_ct.scenarios import *
def errs(sc): return [v for v in validate(sc) if v["level"] == "error"]
def test_valid_rsa_to_mlkem_has_tls13_warning():
    v = validate(rsa_to_mlkem()); assert not errs(rsa_to_mlkem()) and any(x["level"] == "warning" and "TLS 1.3" in x["msg"] for x in v)
def test_signature_to_kem_rejected():
    sc = {"type": "rsa_sig_to_mldsa", "changes": [{"from": "RSA-2048", "to": "ML-KEM-768"}]}; assert any("purposes are not interchangeable" in e["msg"] for e in errs(sc))
def test_hash_as_key_establishment_rejected():
    sc = {"type": "ecc_to_mlkem", "changes": [{"from": "SHA-256", "to": "ML-KEM-768"}]}; assert errs(sc)
def test_ecc_sig_not_valid_for_ecc_to_mlkem():
    sc = {"type": "ecc_to_mlkem", "changes": [{"from": "ECDSA", "to": "ML-KEM-768"}]}; assert errs(sc)
def test_mldsa_target_ok():
    assert not errs({"type": "rsa_sig_to_mldsa", "changes": [{"from": "RSA-2048", "to": "ML-DSA-65", "purpose": "signature"}]})
def test_tls_groups_must_be_kex():
    assert errs({"type": "tls_config_migration", "params": {"groups": ["X25519MLKEM768", "ML-DSA-65"]}}) and not errs({"type": "tls_config_migration", "params": {"groups": ["X25519MLKEM768", "x25519"]}})
def test_library_upgrade_needs_fields(): assert len(errs({"type": "library_upgrade", "params": {}})) == 3
def test_unknown_type_and_algs(): assert errs({"type": "foo"}) and errs({"type": "rsa_to_mlkem", "changes": [{"from": "RSA-2048", "to": "NOPE"}]})
def test_versioning_clone_compare():
    s = ScenarioStore(); assert s.save("s1", rsa_to_mlkem()) == 1
    sc2 = rsa_to_mlkem(target="ML-KEM-1024"); assert s.save("s1", sc2) == 2 and s.versions("s1") == [1, 2]
    assert s.get("s1", 1)[1]["changes"][0]["to"] == "ML-KEM-768"   # old version immutable
    d = s.compare(("s1", 1), ("s1", 2)); assert list(d) == ["changes"]
    assert s.clone("s1", "s2", 1) == 1 and s.get("s2")[1]["name"].endswith("(clone)")
def test_invalid_scenario_not_saved():
    s = ScenarioStore()
    with pytest.raises(ValueError): s.save("bad", {"type": "rsa_to_mlkem", "changes": [{"from": "RSA-2048", "to": "ML-DSA-65"}]})
    assert s.versions("bad") == []
