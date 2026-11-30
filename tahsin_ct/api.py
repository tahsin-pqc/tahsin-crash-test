"""Module: Organization & Project Management + HTTP API (FastAPI). Tenant isolation by org_id on every query; RBAC; explicit job approval."""
import json, os, secrets, time, uuid, tempfile, shutil
from fastapi import FastAPI, Depends, HTTPException, UploadFile, File, Header
from pydantic import BaseModel
from . import db as D, discovery, security, graph as G, scenarios as S, analyzer, planner, evidence, bench as B
from .compat import Engine
from .runner import Tool
from .model import now

ROLES = {"admin": {"project:create", "project:delete", "import", "scenario:write", "job:request", "job:approve", "plan:approve", "read", "user:create", "retention"},
         "analyst": {"import", "scenario:write", "job:request", "read", "project:create"}, "approver": {"read", "job:approve", "plan:approve"}, "viewer": {"read"}}
SESSION_TTL = 3600

class State:
    def __init__(self, dbpath, key_path, ossl, ossl_lib, workdir):
        self.db = D.connect(dbpath); self.f = D.fernet(key_path); self.tool = Tool(ossl, ossl_lib); self.work = workdir; self.cache = {}; self.logs = {}
        os.makedirs(workdir, exist_ok=True)
    def audit(self, org, user, action, detail=""): self.db.execute("INSERT INTO audit(ts,org_id,user_id,action,detail) VALUES(?,?,?,?,?)", (now(), org, user, action, detail[:500])); self.db.commit()
    def log(self, pid):
        if pid not in self.logs: self.logs[pid] = evidence.EvidenceLog(os.path.join(self.work, f"evidence-{pid}.db"))
        return self.logs[pid]

class Cred(BaseModel): email: str; password: str
class OrgIn(BaseModel): name: str; admin_email: str; admin_password: str
class UserIn(BaseModel): email: str; password: str; role: str
class ProjIn(BaseModel): name: str
class JobIn(BaseModel): type: str; params: dict = {}
class Retention(BaseModel): retention_days: int

def create_app(dbpath="tahsin.db", key_path="tahsin.key", ossl="openssl", ossl_lib=None, workdir="work"):
    st = State(dbpath, key_path, ossl, ossl_lib, workdir); app = FastAPI(title="Tahsin Crash-Test Engine", version="0.1-spike"); app.state.st = st

    def user(authorization: str = Header(None)):
        if not authorization or not authorization.lower().startswith("bearer "): raise HTTPException(401, "missing bearer token")
        r = st.db.execute("SELECT u.id,u.org_id,u.role,s.expires_at FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?", (D.tok_hash(authorization[7:]),)).fetchone()
        if not r or r[3] < time.time(): raise HTTPException(401, "invalid or expired token")
        return {"id": r[0], "org": r[1], "role": r[2]}
    def need(u, perm):
        if perm not in ROLES[u["role"]]: st.audit(u["org"], u["id"], "denied", perm); raise HTTPException(403, f"role {u['role']} lacks {perm}")
    def proj(u, pid):  # tenant isolation: another org's project is indistinguishable from a missing one
        r = st.db.execute("SELECT id,name FROM projects WHERE id=? AND org_id=? AND deleted_at IS NULL", (pid, u["org"])).fetchone()
        if not r: raise HTTPException(404, "project not found")
        return r
    def inventory(u, pid):
        inv = discovery.Inventory(); fn = {"cbom": discovery.import_cyclonedx, "sbom": discovery.import_sbom, "tls": discovery.import_tls_report, "openssl_config": discovery.import_openssl_config, "scanner": discovery.import_scanner_report}
        for fnm, fmt, blob in st.db.execute("SELECT filename,fmt,blob FROM uploads WHERE project_id=? AND org_id=? ORDER BY uploaded_at,rowid", (pid, u["org"])): fn[fmt](inv, fnm, st.f.decrypt(blob))
        return inv

    @app.post("/orgs")
    def create_org(o: OrgIn):
        oid = "org-" + uuid.uuid4().hex[:8]; uid = "u-" + uuid.uuid4().hex[:8]; s, h = D.hash_pw(o.admin_password)
        if len(o.admin_password) < 12: raise HTTPException(422, "password must be at least 12 characters")
        try:
            st.db.execute("INSERT INTO orgs VALUES(?,?,?,365)", (oid, o.name, now())); st.db.execute("INSERT INTO users VALUES(?,?,?,?,?,?,?)", (uid, oid, o.admin_email.lower(), "admin", s, h, now())); st.db.commit()
        except Exception: st.db.rollback(); raise HTTPException(409, "email already registered")
        st.audit(oid, uid, "org.create", o.name); return {"org_id": oid, "admin_user_id": uid}
    @app.post("/auth/login")
    def login(c: Cred):
        r = st.db.execute("SELECT id,org_id,pwd_salt,pwd_hash FROM users WHERE email=?", (c.email.lower(),)).fetchone()
        if not r or not D.check_pw(c.password, r[2], r[3]): st.audit(None, None, "login.fail", c.email); raise HTTPException(401, "bad credentials")
        t = secrets.token_urlsafe(32); st.db.execute("INSERT INTO sessions VALUES(?,?,?)", (D.tok_hash(t), r[0], time.time() + SESSION_TTL)); st.db.commit(); st.audit(r[1], r[0], "login"); return {"token": t, "expires_in": SESSION_TTL}
    @app.post("/users")
    def add_user(i: UserIn, u=Depends(user)):
        need(u, "user:create")
        if i.role not in ROLES: raise HTTPException(422, "bad role")
        if len(i.password) < 12: raise HTTPException(422, "password must be at least 12 characters")
        s, h = D.hash_pw(i.password); uid = "u-" + uuid.uuid4().hex[:8]
        try: st.db.execute("INSERT INTO users VALUES(?,?,?,?,?,?,?)", (uid, u["org"], i.email.lower(), i.role, s, h, now())); st.db.commit()
        except Exception: st.db.rollback(); raise HTTPException(409, "email already registered")
        st.audit(u["org"], u["id"], "user.create", f"{i.email}:{i.role}"); return {"user_id": uid}
    @app.post("/projects")
    def new_project(p: ProjIn, u=Depends(user)):
        need(u, "project:create"); pid = "p-" + uuid.uuid4().hex[:8]; st.db.execute("INSERT INTO projects VALUES(?,?,?,?,?,NULL)", (pid, u["org"], p.name, u["id"], now())); st.db.commit()
        st.audit(u["org"], u["id"], "project.create", pid); return {"project_id": pid}
    @app.get("/projects")
    def list_projects(u=Depends(user)):
        need(u, "read"); return [{"id": r[0], "name": r[1]} for r in st.db.execute("SELECT id,name FROM projects WHERE org_id=? AND deleted_at IS NULL", (u["org"],))]
    @app.post("/projects/{pid}/imports")
    async def upload(pid: str, fmt: str, file: UploadFile = File(...), u=Depends(user)):
        need(u, "import"); proj(u, pid); data = await file.read(security.MAX_UPLOAD + 1)
        try: security.validate_upload(file.filename or "", data)
        except security.UploadRejected as e: st.audit(u["org"], u["id"], "upload.rejected", str(e)); raise HTTPException(422, str(e))
        if fmt not in ("cbom", "sbom", "tls", "openssl_config", "scanner"): raise HTTPException(422, "unknown fmt")
        trial = discovery.Inventory()
        try: {"cbom": discovery.import_cyclonedx, "sbom": discovery.import_sbom, "tls": discovery.import_tls_report, "openssl_config": discovery.import_openssl_config, "scanner": discovery.import_scanner_report}[fmt](trial, file.filename, data)
        except ValueError as e: raise HTTPException(422, str(e))
        st.db.execute("INSERT INTO uploads VALUES(?,?,?,?,?,?,?,?,?)", (uuid.uuid4().hex[:10], pid, u["org"], file.filename, fmt, __import__("hashlib").sha256(data).hexdigest(), st.f.encrypt(data), u["id"], now())); st.db.commit()
        src = list(trial.sources.values())[0]; st.log(pid).append("source_import", {"file": file.filename, "sha256": src["sha256"], "format": src["format"]}, pid); st.audit(u["org"], u["id"], "import", f"{pid}:{file.filename}")
        return {"source": src, "assets": len(trial.assets), "unsupported_retained": len(trial.unsupported)}
    @app.get("/projects/{pid}/assets")
    def assets(pid: str, u=Depends(user)):
        need(u, "read"); proj(u, pid); inv = inventory(u, pid); return {"sources": inv.sources, "assets": [a.to_dict() for a in inv.assets.values()], "duplicates_merged": inv.duplicates_merged, "unsupported": inv.unsupported}
    @app.get("/projects/{pid}/graph")
    def graph(pid: str, u=Depends(user)):
        need(u, "read"); proj(u, pid); g = G.DepGraph(inventory(u, pid)).build(); return {**g.export(), "unknowns": g.unknowns()}
    @app.get("/projects/{pid}/impact/{asset_id}")
    def impact(pid: str, asset_id: str, u=Depends(user)):
        need(u, "read"); proj(u, pid); g = G.DepGraph(inventory(u, pid)).build()
        try: return g.impact(asset_id)
        except KeyError: raise HTTPException(404, "asset not found")
    @app.post("/projects/{pid}/scenarios/{sid}")
    def save_scenario(pid: str, sid: str, body: dict, u=Depends(user)):
        need(u, "scenario:write"); proj(u, pid); v = S.validate(body)
        if any(x["level"] == "error" for x in v): raise HTTPException(422, v)
        ver = st.db.execute("SELECT COALESCE(MAX(version),0)+1 FROM scenario_versions WHERE project_id=? AND scenario_id=?", (pid, sid)).fetchone()[0]
        st.db.execute("INSERT INTO scenario_versions VALUES(?,?,?,?,?,?)", (pid, sid, ver, now(), None, json.dumps(body, sort_keys=True))); st.db.commit()
        st.log(pid).append("scenario_version", {"scenario": sid, "version": ver, "body": body}, pid); return {"version": ver, "warnings": [x for x in v if x["level"] == "warning"]}
    @app.get("/projects/{pid}/scenarios/{sid}")
    def get_scenario(pid: str, sid: str, version: int = None, u=Depends(user)):
        need(u, "read"); proj(u, pid)
        r = st.db.execute("SELECT version,body FROM scenario_versions WHERE project_id=? AND scenario_id=? " + ("AND version=?" if version else "ORDER BY version DESC LIMIT 1"), (pid, sid) + ((version,) if version else ())).fetchone()
        if not r: raise HTTPException(404, "scenario not found")
        return {"version": r[0], "scenario": json.loads(r[1])}
    @app.post("/projects/{pid}/jobs")
    def request_job(pid: str, j: JobIn, u=Depends(user)):
        need(u, "job:request"); proj(u, pid)
        if j.type not in ("compat_suite", "benchmark"): raise HTTPException(422, "unknown job type")
        jid = "j-" + uuid.uuid4().hex[:8]; st.db.execute("INSERT INTO jobs VALUES(?,?,?,?,?,?,?,NULL,?,NULL,NULL)", (jid, pid, u["org"], j.type, json.dumps(j.params), "pending_approval", u["id"], now())); st.db.commit()
        st.audit(u["org"], u["id"], "job.request", jid); return {"job_id": jid, "status": "pending_approval"}
    @app.post("/projects/{pid}/jobs/{jid}/approve")
    def approve_job(pid: str, jid: str, u=Depends(user)):
        need(u, "job:approve"); proj(u, pid); r = st.db.execute("SELECT status,requested_by,type,params FROM jobs WHERE id=? AND project_id=? AND org_id=?", (jid, pid, u["org"])).fetchone()
        if not r: raise HTTPException(404, "job not found")
        if r[0] != "pending_approval": raise HTTPException(409, f"job is {r[0]}")
        if r[1] == u["id"]: raise HTTPException(403, "requester cannot approve their own job")
        st.db.execute("UPDATE jobs SET status='running', approved_by=? WHERE id=?", (u["id"], jid)); st.db.commit(); st.audit(u["org"], u["id"], "job.approve", jid)
        try: res = _run_job(st, pid, r[2], json.loads(r[3])); status = "done"
        except Exception as e: res = {"error": str(e)}; status = "failed"
        st.db.execute("UPDATE jobs SET status=?, finished_at=?, result=? WHERE id=?", (status, now(), json.dumps(res, default=str), jid)); st.db.commit(); st.log(pid).append("test_config" if r[2] == "compat_suite" else "benchmark", {"job": jid, "approved_by": u["id"], "type": r[2], "params": json.loads(r[3])}, pid)
        return {"job_id": jid, "status": status}
    @app.get("/projects/{pid}/jobs/{jid}")
    def job(pid: str, jid: str, u=Depends(user)):
        need(u, "read"); proj(u, pid); r = st.db.execute("SELECT id,type,status,requested_by,approved_by,result FROM jobs WHERE id=? AND project_id=? AND org_id=?", (jid, pid, u["org"])).fetchone()
        if not r: raise HTTPException(404, "job not found")
        return {"id": r[0], "type": r[1], "status": r[2], "requested_by": r[3], "approved_by": r[4], "result": json.loads(r[5]) if r[5] else None}
    @app.get("/projects/{pid}/audit/verify")
    def verify(pid: str, u=Depends(user)):
        need(u, "read"); proj(u, pid); return st.log(pid).verify()
    @app.get("/audit")
    def audit(u=Depends(user)):
        need(u, "user:create"); return [dict(zip(("seq", "ts", "user", "action", "detail"), r)) for r in st.db.execute("SELECT seq,ts,user_id,action,detail FROM audit WHERE org_id=? ORDER BY seq", (u["org"],))]
    @app.put("/org/retention")
    def retention(r: Retention, u=Depends(user)):
        need(u, "retention")
        if r.retention_days < 1: raise HTTPException(422, "retention_days must be >= 1")
        st.db.execute("UPDATE orgs SET retention_days=? WHERE id=?", (r.retention_days, u["org"])); st.db.commit(); st.audit(u["org"], u["id"], "retention.set", str(r.retention_days)); return {"retention_days": r.retention_days}
    @app.delete("/projects/{pid}")
    def delete_project(pid: str, u=Depends(user)):
        need(u, "project:delete"); proj(u, pid)
        n = st.db.execute("DELETE FROM uploads WHERE project_id=?", (pid,)).rowcount; st.db.execute("UPDATE projects SET deleted_at=? WHERE id=?", (now(), pid)); st.db.commit()
        st.audit(u["org"], u["id"], "project.delete", f"{pid} uploads_deleted={n}"); return {"deleted": True, "uploads_deleted": n, "note": "uploaded source files removed; hash-chained evidence log kept per retention policy"}
    @app.get("/projects/{pid}/report")
    def report(pid: str, u=Depends(user)):
        need(u, "read"); proj(u, pid); return _report(st, u, pid, inventory(u, pid))
    return app

def _suite(st, pid, params):
    e = Engine(st.tool, os.path.join(st.work, f"ev-{pid}-{uuid.uuid4().hex[:6]}"), Tool("/usr/bin/openssl")); out = []
    for alg, kind in (("ML-KEM-768", "kem"), ("ML-DSA-65", "signature")): out.append(e.algorithm_availability(alg, kind))
    out.append(e.library_runtime("3.5.0"))
    for g, c in params.get("handshakes", [["X25519", "ec"], ["X25519MLKEM768", "ec"], ["X25519MLKEM768", "dsa"]]): out.append(e.tls_handshake(g, cert=c))
    out.append(e.tls_handshake("MLKEM768", server_groups="X25519", name="fixture-pq-client-vs-classical-server"))
    out.append(e.hsm_check()); return [r.to_dict() for r in out]
def _run_job(st, pid, typ, params):
    if typ == "compat_suite":
        rs = _suite(st, pid, params)
        for r in rs: st.log(pid).append("test_result", r, pid)
        return {"results": rs}
    b = B.Bench(st.tool, iterations=params.get("iterations", 20), warmup=2, conditions=params.get("conditions", {}))
    e = Engine(st.tool, os.path.join(st.work, "ev-bench")); res = b.run_suite(certdir=e.certs(), handshakes=[("X25519", "ec"), ("X25519MLKEM768", "ec")]); st.log(pid).append("benchmark", {"summary": [(r["op"], r["wall_ms"]) for r in res["results"]], "env": res["environment"]}, pid); return res
def _report(st, u, pid, inv):
    rows = st.db.execute("SELECT type,result FROM jobs WHERE project_id=? AND org_id=? AND status='done' ORDER BY created_at", (pid, u["org"])).fetchall()
    results = [r for t, res in rows if t == "compat_suite" for r in json.loads(res)["results"]]; bench = next((json.loads(res) for t, res in reversed(rows) if t == "benchmark"), None)
    sc = st.db.execute("SELECT body FROM scenario_versions WHERE project_id=? ORDER BY created_at DESC LIMIT 1", (pid,)).fetchone(); sc = json.loads(sc[0]) if sc else None
    g = G.DepGraph(inv).build(); F = analyzer.analyze(inv, g, sc, results); plan = planner.build_plan(sc or {}, F, {"project": pid})
    for f in F: st.log(pid).append("finding", f.to_dict(), pid)
    out = evidence.reports(st.log(pid), pid, inv, F, plan, results, bench, os.path.join(st.work, f"report-{pid}")); return {"json_path": out["json"], "executive_pdf": out["executive_pdf"], "technical_pdf": out["technical_pdf"], "verdict": out["doc"]["verdict"], "chain": out["doc"]["chain_verified"]}
