import json, os, pytest, tempfile
from fastapi.testclient import TestClient
from tahsin_ct.api import create_app
S = os.path.join(os.path.dirname(__file__), "..", "samples")
PW = "correct-horse-battery"
@pytest.fixture
def c(tmp_path, tool):
    app = create_app(str(tmp_path / "t.db"), str(tmp_path / "t.key"), tool.binary, tool.lib, str(tmp_path / "work")); return TestClient(app)
def H(t): return {"Authorization": "Bearer " + t}
def mkorg(c, name="Acme", email="a@acme.test"):
    c.post("/orgs", json={"name": name, "admin_email": email, "admin_password": PW}); return c.post("/auth/login", json={"email": email, "password": PW}).json()["token"]
def adduser(c, admin, email, role): assert c.post("/users", headers=H(admin), json={"email": email, "password": PW, "role": role}).status_code == 200; return c.post("/auth/login", json={"email": email, "password": "correct-horse-battery"}).json()["token"]
def up(c, t, pid, name="synthetic-webapp-cbom.json", fmt="cbom", data=None):
    return c.post(f"/projects/{pid}/imports", params={"fmt": fmt}, headers=H(t), files={"file": (name, data if data is not None else open(os.path.join(S, name), "rb").read())})

def test_auth_required_and_bad_password(c):
    assert c.get("/projects").status_code == 401; mkorg(c); assert c.post("/auth/login", json={"email": "a@acme.test", "password": "wrongwrongwrong"}).status_code == 401
    assert c.post("/orgs", json={"name": "x", "admin_email": "weak@x.test", "admin_password": "short"}).status_code == 422
def test_project_import_inventory_graph(c):
    t = mkorg(c); pid = c.post("/projects", headers=H(t), json={"name": "p"}).json()["project_id"]; r = up(c, t, pid); assert r.status_code == 200 and r.json()["assets"] == 5
    up(c, t, pid, name="copy.json", data=open(os.path.join(S, "synthetic-webapp-cbom.json"), "rb").read())  # same content again: dedup
    a = c.get(f"/projects/{pid}/assets", headers=H(t)).json(); assert len(a["assets"]) == 5 and a["duplicates_merged"] == 5
    g = c.get(f"/projects/{pid}/graph", headers=H(t)).json(); assert g["edges"]
def test_tenant_isolation(c):
    t1 = mkorg(c, "A", "a@a.test"); t2 = mkorg(c, "B", "b@b.test"); pid = c.post("/projects", headers=H(t1), json={"name": "secret"}).json()["project_id"]; up(c, t1, pid)
    assert c.get("/projects", headers=H(t2)).json() == []
    for path in (f"/projects/{pid}/assets", f"/projects/{pid}/graph", f"/projects/{pid}/report", f"/projects/{pid}/audit/verify"): assert c.get(path, headers=H(t2)).status_code == 404, path
    assert up(c, t2, pid).status_code == 404 and c.delete(f"/projects/{pid}", headers=H(t2)).status_code == 404
def test_rbac(c):
    ad = mkorg(c); v = adduser(c, ad, "v@a.test", "viewer"); an = adduser(c, ad, "an@a.test", "analyst"); ap = adduser(c, ad, "ap@a.test", "approver")
    pid = c.post("/projects", headers=H(an), json={"name": "p"}).json()["project_id"]
    assert c.post("/projects", headers=H(v), json={"name": "x"}).status_code == 403 and up(c, v, pid).status_code == 403 and c.get("/projects", headers=H(v)).status_code == 200
    assert c.post(f"/projects/{pid}/jobs", headers=H(ap), json={"type": "compat_suite"}).status_code == 403 and c.post("/users", headers=H(an), json={"email": "z@a.test", "password": PW, "role": "admin"}).status_code == 403
    assert c.delete(f"/projects/{pid}", headers=H(an)).status_code == 403
def test_upload_validation_and_private_key_refused(c):
    t = mkorg(c); pid = c.post("/projects", headers=H(t), json={"name": "p"}).json()["project_id"]
    assert up(c, t, pid, "k.json", "cbom", b"-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----").status_code == 422
    assert up(c, t, pid, "x.exe", "cbom", b"{}").status_code == 422 and up(c, t, pid, "bad.json", "cbom", b"not json").status_code == 422
    assert c.get(f"/projects/{pid}/assets", headers=H(t)).json()["assets"] == []
    assert any(a["action"] == "upload.rejected" for a in c.get("/audit", headers=H(t)).json())
def test_uploads_encrypted_at_rest(c):
    t = mkorg(c); pid = c.post("/projects", headers=H(t), json={"name": "p"}).json()["project_id"]; up(c, t, pid)
    blob = c.app.state.st.db.execute("SELECT blob FROM uploads").fetchone()[0]; assert b"X25519" not in blob and b"CycloneDX" not in blob
def test_scenario_versioning_via_api(c):
    t = mkorg(c); pid = c.post("/projects", headers=H(t), json={"name": "p"}).json()["project_id"]
    sc = {"type": "rsa_to_mlkem", "changes": [{"from": "RSA-2048", "to": "ML-KEM-768", "purpose": "key_establishment"}]}
    assert c.post(f"/projects/{pid}/scenarios/s1", headers=H(t), json=sc).json()["version"] == 1; assert c.post(f"/projects/{pid}/scenarios/s1", headers=H(t), json=sc).json()["version"] == 2
    bad = {"type": "rsa_to_mlkem", "changes": [{"from": "RSA-2048", "to": "ML-DSA-65"}]}; assert c.post(f"/projects/{pid}/scenarios/s2", headers=H(t), json=bad).status_code == 422
def test_job_requires_approval_by_someone_else_and_runs_real_tests(c):
    ad = mkorg(c); an = adduser(c, ad, "an@a.test", "analyst"); ap = adduser(c, ad, "ap@a.test", "approver")
    pid = c.post("/projects", headers=H(an), json={"name": "p"}).json()["project_id"]; up(c, an, pid)
    c.post(f"/projects/{pid}/scenarios/s1", headers=H(an), json={"type": "rsa_to_mlkem", "changes": [{"from": "RSA-2048", "to": "ML-KEM-768", "purpose": "key_establishment"}]})
    jid = c.post(f"/projects/{pid}/jobs", headers=H(an), json={"type": "compat_suite"}).json()["job_id"]
    assert c.get(f"/projects/{pid}/jobs/{jid}", headers=H(an)).json()["status"] == "pending_approval"
    assert c.post(f"/projects/{pid}/jobs/{jid}/approve", headers=H(an)).status_code == 403
    assert c.post(f"/projects/{pid}/jobs/{jid}/approve", headers=H(ap)).json()["status"] == "done"
    res = c.get(f"/projects/{pid}/jobs/{jid}", headers=H(an)).json()["result"]["results"]; st = {r["name"] + ":" + r["status"] for r in res}
    assert "tls_handshake:PASS" in st and any(r["status"] == "FAIL" for r in res) and "hsm_capability:NOT_TESTED" in st
    assert c.post(f"/projects/{pid}/jobs/{jid}/approve", headers=H(ap)).status_code == 409
    v = c.get(f"/projects/{pid}/audit/verify", headers=H(an)).json(); assert v["ok"] and v["entries"] >= 5
    rep = c.get(f"/projects/{pid}/report", headers=H(an)).json(); assert os.path.exists(rep["executive_pdf"]) and "NOT" in rep["verdict"]
def test_retention_and_delete(c):
    ad = mkorg(c); pid = c.post("/projects", headers=H(ad), json={"name": "p"}).json()["project_id"]; up(c, ad, pid)
    assert c.put("/org/retention", headers=H(ad), json={"retention_days": 30}).json()["retention_days"] == 30
    r = c.delete(f"/projects/{pid}", headers=H(ad)).json(); assert r["uploads_deleted"] == 1 and c.get(f"/projects/{pid}/assets", headers=H(ad)).status_code == 404
    assert c.app.state.st.db.execute("SELECT count(*) FROM uploads").fetchone()[0] == 0
