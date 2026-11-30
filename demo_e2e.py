"""End-to-end demo: org -> project -> import 3 CBOM/SBOM/TLS files -> scenario -> approved jobs (compat + benchmark) -> report."""
import json, os, tempfile, shutil
from fastapi.testclient import TestClient
from tahsin_ct.api import create_app
W = "/tmp/t2/ct/demo_out"; shutil.rmtree(W, ignore_errors=True); os.makedirs(W)
c = TestClient(create_app(W + "/t.db", W + "/t.key", "/tmp/t2/ossl/bin/openssl", "/tmp/t2/ossl/lib", W + "/work")); H = lambda t: {"Authorization": "Bearer " + t}; PW = "correct-horse-battery"
c.post("/orgs", json={"name": "DemoCo (SYNTHETIC)", "admin_email": "admin@demo.test", "admin_password": PW}); ad = c.post("/auth/login", json={"email": "admin@demo.test", "password": PW}).json()["token"]
for e, r in (("an@demo.test", "analyst"), ("ap@demo.test", "approver")): c.post("/users", headers=H(ad), json={"email": e, "password": PW, "role": r})
an = c.post("/auth/login", json={"email": "an@demo.test", "password": PW}).json()["token"]; ap = c.post("/auth/login", json={"email": "ap@demo.test", "password": PW}).json()["token"]
pid = c.post("/projects", headers=H(an), json={"name": "web-tier migration (synthetic sample)"}).json()["project_id"]
sbom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"type": "application", "bom-ref": "app", "name": "shop-frontend"}, {"type": "library", "bom-ref": "o", "name": "openssl", "version": "3.0.13"}, {"type": "library", "bom-ref": "n", "name": "nginx", "version": "1.24.0"}], "dependencies": [{"ref": "app", "dependsOn": ["o", "n", "hsm-unknown"]}]}
for name, fmt, data in (("synthetic-webapp-cbom.json", "cbom", open("samples/synthetic-webapp-cbom.json", "rb").read()), ("synthetic-sbom.json", "sbom", json.dumps(sbom).encode()), ("cdxgen-bom-cbom-js-fixture.json", "cbom", open("samples/cdxgen-bom-cbom-js-fixture.json", "rb").read())):
    print("import", name, c.post(f"/projects/{pid}/imports", params={"fmt": fmt}, headers=H(an), files={"file": (name, data)}).json().get("assets"))
print("scenario", c.post(f"/projects/{pid}/scenarios/rsa-to-mlkem", headers=H(an), json={"type": "rsa_to_mlkem", "name": "RSA to ML-KEM-768", "changes": [{"from": "RSA-2048", "to": "ML-KEM-768", "purpose": "key_establishment", "protocol": "TLS1.3"}]}).json())
for typ, params in (("compat_suite", {}), ("benchmark", {"iterations": 20, "conditions": {"note": "idle sandbox"}})):
    j = c.post(f"/projects/{pid}/jobs", headers=H(an), json={"type": typ, "params": params}).json()["job_id"]; print(typ, c.post(f"/projects/{pid}/jobs/{j}/approve", headers=H(ap)).json())
rep = c.get(f"/projects/{pid}/report", headers=H(an)).json(); print(json.dumps(rep, indent=1)); d = json.load(open(rep["json_path"]))
print("tests", d["test_counts"], "findings", d["finding_counts"])
json.dump(c.app.openapi(), open("docs/openapi.json", "w"), indent=1)
