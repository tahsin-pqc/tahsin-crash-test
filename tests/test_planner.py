import json, pytest
from tahsin_ct.planner import *
from tahsin_ct.analyzer import analyze
from tahsin_ct.scenarios import rsa_to_mlkem
from tests.test_analyzer import inv_graph

def mkplan(engine):
    inv, g = inv_graph(); rs = [engine.tls_handshake("MLKEM768", server_groups="X25519", name="fixture").to_dict(), engine.hsm_check().to_dict()]
    F = analyze(inv, g, rsa_to_mlkem(), rs); return build_plan(rsa_to_mlkem(), F, {"id": "s1", "version": 1}), F
def test_plan_has_required_elements(engine):
    p, F = mkplan(engine)
    for t in p["tasks"]:
        for k in ("priority", "prerequisites", "depends_on", "team", "effort_days", "effort_assumptions", "validation_criteria"): assert k in t
        assert t["team_is_suggestion"] and t["effort_assumptions"]
    assert p["rollback"]["steps"] and len(p["approvals"]) == 2 and p["effort_disclaimer"]
    assert [t["priority"] for t in p["tasks"]][:-1] == sorted(t["priority"] for t in p["tasks"][:-1])
def test_dependencies_library_first(engine):
    p, _ = mkplan(engine); lib = [t["id"] for t in p["tasks"] if t["title"].startswith("library_limitation")]; assert lib
    assert any(set(lib) <= set(t["depends_on"]) for t in p["tasks"] if t["priority"] > 1)
def test_modify_is_versioned_and_logged(engine):
    p, _ = mkplan(engine); p2 = modify(p, "T01", team="Platform team B", effort_days=5)
    assert p2["version"] == 2 and p["version"] == 1 and p2["tasks"][0]["team"] == "Platform team B" and len(p2["history"]) == 2
    with pytest.raises(KeyError): modify(p, "T01", id="x")
def test_approvals_required(engine):
    p, _ = mkplan(engine); assert not can_proceed(p)
    p = approve(approve(p, 0, "alice"), 1, "bob"); assert can_proceed(p)
    with pytest.raises(ValueError): approve(p, 0, "")
def test_rerun_after_change_validates_only_on_real_pass(engine):
    p, _ = mkplan(engine)
    p = modify(p, "T01", validation_tests=[{"method": "tls_handshake", "kwargs": {"client_groups": "X25519MLKEM768"}}])
    p = rerun(p, engine, "T01"); assert p["tasks"][0]["status"] == "validated" and p["history"][-1]["rerun"][0]["status"] == "PASS"
    p = modify(p, "T01", validation_tests=[{"method": "tls_handshake", "kwargs": {"client_groups": "MLKEM768", "server_groups": "X25519", "name": "fix"}}])
    assert rerun(p, engine, "T01")["tasks"][0]["status"] == "retest_failed"
    p = modify(p, "T01", validation_tests=[]); assert rerun(p, engine, "T01")["tasks"][0]["status"] == "no_tests_defined"
