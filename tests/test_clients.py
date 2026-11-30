import shutil, os, pytest
CL = os.path.join(os.path.dirname(__file__), "..", "clients")
need = lambda rt: pytest.mark.skipif((rt == "go" and not os.path.exists(os.path.join(CL, "goclient"))) or (rt == "node" and not shutil.which("node")) or (rt == "java" and not shutil.which("java")), reason=f"{rt} not available")
@need("go")
def test_go_hybrid_default_and_fallback(engine):
    a = engine.client_compat("go", "X25519MLKEM768:X25519"); assert a.status == "PASS" and a.details["negotiated_group"] == "X25519MLKEM768" and a.details["pq_group_negotiated"] and a.tool_version.startswith("go")
    b = engine.client_compat("go", "X25519"); assert b.status == "PASS" and not b.details["pq_group_negotiated"]
@need("go")
def test_go_limits(engine):
    assert engine.client_compat("go", "MLKEM768", "MLKEM768").status == "NOT_SUPPORTED"
    r = engine.client_compat("go", "X25519MLKEM768:X25519", cert="dsa"); assert r.status == "FAIL" and r.error   # Go cannot do ML-DSA certificates
    assert engine.client_compat("go", "MLKEM768").status == "FAIL"   # server pure-PQ only; Go default offer lacks pure ML-KEM
@need("node")
def test_node_pq(engine):
    r = engine.client_compat("node", "X25519MLKEM768:X25519"); assert r.status == "PASS" and r.details["pq_group_negotiated"] and "openssl 3.5" in r.tool_version
    assert engine.client_compat("node", "MLKEM768", "MLKEM768").details["negotiated_group"] == "MLKEM768"
    assert engine.client_compat("node", "X25519MLKEM768:X25519", cert="dsa").status == "PASS"
@need("java")
def test_java11_classical_only(engine):
    r = engine.client_compat("java", "X25519MLKEM768:X25519"); assert r.status == "PASS" and not r.details["pq_group_negotiated"] and r.details["negotiated_group"] == "ecdh_x25519"
    assert engine.client_compat("java", "MLKEM768").status == "FAIL" and engine.client_compat("java", "X25519MLKEM768:X25519", cert="dsa").status == "FAIL"
def test_unknown_runtime_blocked(engine): assert engine.client_compat("cobol", "X25519").status == "BLOCKED"
