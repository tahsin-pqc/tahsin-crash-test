import json, os, socket, time, pytest, subprocess, sys
from tahsin_ct.agent import *
KEY = b"approval-key-held-by-customer-change-board"
def job(**kw):
    j = {"job_id": "J1", "approved_by": "change-board@customer", "approved_at": now(), "expires_at": time.time() + 600, "environment": "staging", "tests": [{"method": "tls_handshake", "kwargs": {"client_groups": "X25519MLKEM768"}}, {"method": "hsm_check"}]}; j.update(kw); return j
@pytest.fixture
def ag(tmp_path, tool): return Agent(tool, str(tmp_path / "out"), KEY)

def test_signed_job_runs_and_is_audited(ag):
    p = ag.run_job(sign_job(job(), KEY)); d = json.load(open(p)); assert [r["status"] for r in d["results"]] == ["PASS", "NOT_TESTED"] and d["approved_by"]
    assert ag.audit.verify()["ok"] and any(e["type"] == "approval" for e in ag.audit.entries())
def test_unsigned_or_tampered_job_refused(ag):
    j = sign_job(job(), KEY)
    with pytest.raises(Refused, match="signature"): ag.run_job({k: v for k, v in j.items() if k != "signature"})
    j["tests"].append({"method": "hsm_check"})
    with pytest.raises(Refused, match="signature"): ag.run_job(j)
    with pytest.raises(Refused): ag.run_job(sign_job(job(), b"wrong-key"))
def test_expired_replay_and_production_refused(ag):
    with pytest.raises(Refused, match="expired"): ag.run_job(sign_job(job(expires_at=time.time() - 1), KEY))
    with pytest.raises(Refused, match="staging"): ag.run_job(sign_job(job(environment="production"), KEY))
    ag.run_job(sign_job(job(job_id="J2"), KEY))
    with pytest.raises(Refused, match="replay"): ag.run_job(sign_job(job(job_id="J2"), KEY))
    assert any(e["payload"].get("event") == "job_refused" for e in ag.audit.entries("decision"))
def test_disallowed_method_and_target_refused(ag):
    with pytest.raises(Refused, match="not allowed"): ag.run_job(sign_job(job(tests=[{"method": "certs", "kwargs": {}}]), KEY))
    with pytest.raises(Refused, match="allowlist"): ag.run_job(sign_job(job(job_id="J3", tests=[{"method": "tls_handshake", "kwargs": {"client_groups": "X25519", "target_host": "prod.example.com"}}]), KEY))
def test_refuses_root(tmp_path, tool):
    with pytest.raises(Refused, match="root"): Agent(tool, str(tmp_path / "o"), KEY, euid=0)
def test_discovery_skips_secrets_and_never_leaks_them(ag, tmp_path):
    d = tmp_path / "certs"; d.mkdir(); (d / "server.key").write_text("-----BEGIN PRIVATE KEY-----\nSUPERSECRETKEYMATERIAL\n-----END PRIVATE KEY-----")
    (d / "bundle.pem").write_text("-----BEGIN CERTIFICATE-----\nxx\n-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\nSUPERSECRETKEYMATERIAL\n-----END PRIVATE KEY-----")
    (d / "app.env").write_text("DB_PASSWORD=hunter2"); cfg = tmp_path / "o.cnf"; cfg.write_text("Groups = X25519MLKEM768\npassword = hunter2\nMinProtocol = TLSv1.3\n")
    cert = tmp_path / "x"; subprocess.run([ag.tool.binary, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", str(d / "tmp.keyfile"), "-out", str(d / "leaf.crt"), "-subj", "/CN=x", "-days", "2"], env=ag.tool.env(), capture_output=True)
    os.remove(d / "tmp.keyfile")
    p = ag.discover([str(cfg)], [str(d)]); txt = open(p).read()
    assert "SUPERSECRET" not in txt and "hunter2" not in txt and "PRIVATE KEY" not in txt
    sk = json.loads(txt)["skipped_sensitive_paths"]; assert any(s.endswith("server.key") for s in sk) and any(s.endswith("bundle.pem") for s in sk) and any(s.endswith("app.env") for s in sk)
    j = json.loads(txt); assert [c["file"].endswith("leaf.crt") for c in j["certificates"]] == [True] and {x["key"] for x in j["config_directives"]} == {"Groups", "MinProtocol"}
    assert "ML-KEM-768" in j["algorithms"]["kem"]
def test_no_outbound_network(ag, monkeypatch):
    real = socket.socket.connect
    def guard(self, addr):
        if addr[0] not in ("127.0.0.1", "localhost", "::1"): raise AssertionError(f"outbound connection attempted to {addr}")
        return real(self, addr)
    monkeypatch.setattr(socket.socket, "connect", guard); ag.discover(); ag.run_job(sign_job(job(job_id="J9"), KEY))
def test_cli_refuses_bad_job(tmp_path, tool):
    kf = tmp_path / "k"; kf.write_bytes(KEY); jf = tmp_path / "j.json"; jf.write_text(json.dumps(job()))
    r = subprocess.run([sys.executable, "-m", "tahsin_ct.agent", "--openssl", tool.binary, "--openssl-lib", tool.lib, "--out", str(tmp_path / "o"), "--approval-key-file", str(kf), "run-job", str(jf)], capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), ".."))
    assert r.returncode == 2 and "REFUSED" in r.stderr
