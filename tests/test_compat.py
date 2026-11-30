import os, json, hashlib
from tahsin_ct.compat import *
from tahsin_ct.runner import Tool

def test_alg_available_pass_and_not_supported(engine):
    assert engine.algorithm_availability("ML-KEM-768").status == "PASS"
    assert engine.algorithm_availability("ML-DSA-65", "signature").status == "PASS"
    r = engine.algorithm_availability("FrodoKEM-640"); assert r.status == "NOT_SUPPORTED" and "not listed" in r.error
def test_alg_on_old_openssl_is_not_supported(engine, peer):
    e2 = Engine(peer, engine.dir); r = e2.algorithm_availability("ML-KEM-768"); assert r.status == "NOT_SUPPORTED" and "3.0" in r.tool_version
def test_blocked_when_tool_missing(tmp_path):
    e = Engine(Tool("/nonexistent/openssl"), str(tmp_path)); r = e.algorithm_availability("ML-KEM-768"); assert r.status == "BLOCKED"
def test_handshake_classical_and_hybrid_pass(engine):
    a = engine.tls_handshake("X25519"); b = engine.tls_handshake("X25519MLKEM768")
    assert a.status == "PASS" and b.status == "PASS" and b.details["negotiated_group"] == "X25519MLKEM768"
    assert b.details["sizes_bytes"]["client_hello"] > 5 * a.details["sizes_bytes"]["client_hello"]
def test_failed_handshake_has_diagnostics(engine):
    r = engine.tls_handshake("MLKEM768", server_groups="X25519", name="fixture"); assert r.status == "FAIL" and "alert 40" in r.error and r.details["alert"] == 40
def test_mldsa_certificate_handshake_and_cert_compat(engine):
    assert engine.tls_handshake("X25519MLKEM768", cert="dsa").status == "PASS"
    c = engine.cert_compat("dsa"); assert c.status == "PASS" and "ML-DSA" in c.details["signature_algorithm"].upper().replace("MLDSA", "ML-DSA")
def test_size_limit_enforced(engine):
    r = engine.tls_handshake("X25519MLKEM768", max_client_hello=1200); assert r.status == "FAIL" and "exceeds" in r.error
def test_interop_with_old_peer_server(engine):
    ok = engine.tls_handshake("X25519MLKEM768:X25519", server_groups="X25519", name="interop-fallback")  # same tool; control
    r = engine.tls_handshake("X25519MLKEM768:X25519", server_groups="X25519:secp256r1", peer=True, name="interop-old-server")
    assert r.status in ("PASS", "FAIL") and r.tool_version.startswith("OpenSSL 3.5")
    assert r.status == "PASS" and r.details["negotiated_group"].lower().startswith("x25519") and "mlkem" not in r.details["negotiated_group"].lower()
def test_pq_only_client_vs_old_server_fails(engine):
    r = engine.tls_handshake("MLKEM768", server_groups="X25519:secp256r1", peer=True, name="interop-pq-only"); assert r.status == "FAIL" and r.error
def test_library_runtime_gate(engine, peer):
    assert engine.library_runtime("3.5.0").status == "PASS"
    e2 = Engine(peer, engine.dir); assert e2.library_runtime("3.5.0").status == "FAIL"
def test_config_compat(engine):
    r = engine.config_compat("X25519MLKEM768:X25519"); assert r.status == "PASS"
def test_hsm_never_pass(engine): assert engine.hsm_check().status == "NOT_TESTED"
def test_result_record_fields_and_evidence_hash(engine):
    r = engine.tls_handshake("X25519"); d = r.to_dict()
    for k in ("test_id", "target_asset", "environment", "input", "tool", "tool_version", "executed_at", "status", "error", "evidence_ref"): assert k in d
    data = open(d["evidence_ref"]["path"], "rb").read(); assert hashlib.sha256(data).hexdigest() == d["evidence_ref"]["sha256"]
def test_statuses_enumerated(): assert {s.value for s in Status} == {"PASS", "FAIL", "BLOCKED", "NOT_SUPPORTED", "NOT_TESTED", "INCONCLUSIVE"}

def test_server_that_cannot_start_is_blocked_not_pass(engine):
    r = engine.tls_handshake("MLKEM768", peer=True, name="old-server-cannot-take-pq-group"); assert r.status == "BLOCKED" and "failed to start" in r.error
