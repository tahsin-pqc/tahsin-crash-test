import json, sqlite3, os, shutil, subprocess, pytest
from tahsin_ct.evidence import *
from tahsin_ct.analyzer import analyze
from tahsin_ct.planner import build_plan
from tahsin_ct.scenarios import rsa_to_mlkem
from tests.test_analyzer import inv_graph

def mk(tmp_path):
    p = str(tmp_path / "e.db"); l = EvidenceLog(p)
    for i in range(5): l.append("test_result", {"i": i, "status": "PASS"}, "p1")
    return l, p
def test_chain_verifies(tmp_path): l, _ = mk(tmp_path); assert l.verify()["ok"] and l.verify()["entries"] == 5
def test_modification_detected(tmp_path):
    l, p = mk(tmp_path)
    with pytest.raises(sqlite3.DatabaseError): l.db.execute("UPDATE log SET payload='{}' WHERE seq=2")
    l.db.rollback()  # trigger blocks normal tampering
    raw = sqlite3.connect(p); raw.execute("DROP TRIGGER no_update"); raw.execute("UPDATE log SET payload='{\"i\":99,\"status\":\"PASS\"}' WHERE seq=3"); raw.commit()
    v = EvidenceLog(p).verify(); assert not v["ok"] and "seq 3" in v["error"]
def test_deletion_and_truncation_detected(tmp_path):
    l, p = mk(tmp_path); anchor = l.head()
    raw = sqlite3.connect(p); raw.execute("DROP TRIGGER no_delete"); raw.execute("DELETE FROM log WHERE seq=5"); raw.commit()
    l2 = EvidenceLog(p); assert l2.verify()["ok"]; assert not l2.verify(anchored_head=anchor)["ok"]   # tail truncation caught only with an external anchor
    raw.execute("DROP TRIGGER IF EXISTS no_delete"); raw.execute("DELETE FROM log WHERE seq=2"); raw.commit(); assert not EvidenceLog(p).verify()["ok"]
def test_types_validated(tmp_path):
    with pytest.raises(ValueError): EvidenceLog().append("bogus", {})
def test_reports_contain_evidence_and_versions(tmp_path, engine):
    inv, g = inv_graph(); rs = [engine.tls_handshake("X25519MLKEM768").to_dict(), engine.tls_handshake("MLKEM768", server_groups="X25519", name="fixture").to_dict()]
    F = analyze(inv, g, rsa_to_mlkem(), rs); plan = build_plan(rsa_to_mlkem(), F, {"id": "s1", "version": 1}); log = EvidenceLog()
    for r in rs: log.append("test_result", r, "p1")
    out = reports(log, "p1", inv, F, plan, rs, None, str(tmp_path))
    d = json.load(open(out["json"])); assert d["tool_versions"] and d["chain_verified"]["ok"] and d["results"][0]["evidence_ref"]["sha256"] and d["sources"]["S001"]["sha256"]
    assert "NOT" in d["verdict"] and "safe" not in d["verdict"].replace("NOT SHOWN SAFE", "")
    for k in ("technical_pdf", "executive_pdf"): assert os.path.getsize(out[k]) > 1500
    txt = subprocess.run(["pdftotext", out["executive_pdf"], "-"], capture_output=True, text=True).stdout
    assert "OpenSSL 3.5.0" in txt and "does not show" in txt
    tx = subprocess.run(["pdftotext", out["technical_pdf"], "-"], capture_output=True, text=True).stdout; assert d["sources"]["S001"]["sha256"][:20] in tx.replace("\n", "")
