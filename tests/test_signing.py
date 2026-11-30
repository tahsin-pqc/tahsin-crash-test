import os, shutil, json, subprocess, sys
from tahsin_ct import signing
from tahsin_ct.evidence import EvidenceLog, reports
from tahsin_ct.analyzer import analyze
from tahsin_ct.planner import build_plan
from tahsin_ct.scenarios import rsa_to_mlkem
from tests.test_analyzer import inv_graph
def signed(tmp_path, tool, engine):
    kd = signing.gen_keys(str(tmp_path / "keys"), tool); inv, g = inv_graph(); rs = [engine.tls_handshake("X25519MLKEM768").to_dict()]; F = analyze(inv, g, rsa_to_mlkem(), rs)
    out = reports(EvidenceLog(), "p", inv, F, build_plan(rsa_to_mlkem(), F, {}), rs, None, str(tmp_path / "rep"), sign=(kd, tool)); pub = tmp_path / "pub"; pub.mkdir()
    for f in ("ed25519.pub", "mldsa65.pub"): shutil.copy(os.path.join(kd, f), pub / f)   # simulates out-of-band key distribution
    return str(tmp_path / "rep"), str(pub), kd
def test_sign_and_verify_both_algorithms(tmp_path, tool, engine):
    rep, pub, _ = signed(tmp_path, tool, engine); r = signing.verify_dir(rep, pub, tool)
    assert r["ok"] and "Ed25519 signature valid" in r["checks"] and "ML-DSA-65 signature valid" in r["checks"] and sum(c.startswith("hash ok") for c in r["checks"]) == 3
def test_private_keys_never_in_report_dir(tmp_path, tool, engine):
    rep, _, _ = signed(tmp_path, tool, engine)
    for f in os.listdir(rep): assert b"PRIVATE KEY" not in open(os.path.join(rep, f), "rb").read(), f
def test_modified_pdf_and_json_detected(tmp_path, tool, engine):
    rep, pub, _ = signed(tmp_path, tool, engine); p = os.path.join(rep, "report_executive.pdf"); b = bytearray(open(p, "rb").read()); b[-10] ^= 1; open(p, "wb").write(b)
    r = signing.verify_dir(rep, pub, tool); assert not r["ok"] and any("report_executive.pdf" in e for e in r["errors"])
    j = os.path.join(rep, "report.json"); d = json.load(open(j)); d["verdict"] = "SAFE"; json.dump(d, open(j, "w")); assert any("report.json" in e for e in signing.verify_dir(rep, pub, tool)["errors"])
def test_modified_manifest_detected_by_both_signatures(tmp_path, tool, engine):
    rep, pub, _ = signed(tmp_path, tool, engine); mp = os.path.join(rep, "manifest.json"); m = json.load(open(mp)); m["evidence_head"] = {"seq": 99, "hash": "f" * 64}; open(mp, "wb").write(signing.canon(m))
    r = signing.verify_dir(rep, pub, tool); assert not r["ok"] and "Ed25519 signature INVALID" in r["errors"] and "ML-DSA-65 signature INVALID" in r["errors"]
def test_wrong_public_key_rejected(tmp_path, tool, engine):
    rep, pub, _ = signed(tmp_path, tool, engine); other = signing.gen_keys(str(tmp_path / "other"), tool)
    for f in ("ed25519.pub", "mldsa65.pub"): shutil.copy(os.path.join(other, f), os.path.join(pub, f))
    r = signing.verify_dir(rep, pub, tool); assert not r["ok"] and len(r["errors"]) >= 2
def test_missing_pq_signature_fails_when_required(tmp_path, tool, engine):
    rep, pub, _ = signed(tmp_path, tool, engine); os.remove(os.path.join(rep, "manifest.json.mldsa65")); assert not signing.verify_dir(rep, pub, tool)["ok"]
def test_cli_verify(tmp_path, tool, engine):
    rep, pub, _ = signed(tmp_path, tool, engine); cwd = os.path.join(os.path.dirname(__file__), "..")
    ok = subprocess.run([sys.executable, "-m", "tahsin_ct.signing", "verify", rep, pub, "--openssl", tool.binary, "--lib", tool.lib], capture_output=True, text=True, cwd=cwd); assert ok.returncode == 0
    open(os.path.join(rep, "report.json"), "a").write(" "); bad = subprocess.run([sys.executable, "-m", "tahsin_ct.signing", "verify", rep, pub, "--openssl", tool.binary, "--lib", tool.lib], capture_output=True, text=True, cwd=cwd); assert bad.returncode == 1
