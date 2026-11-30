import json, tempfile, copy
from tahsin_ct.bench import *
from tahsin_ct.compat import Engine

def test_suite_runs_real_ops_and_records_everything(tool, engine):
    b = Bench(tool, iterations=8, warmup=1, conditions={"load": "idle"}); certs = engine.certs()
    r = b.run_suite(certdir=certs, handshakes=[("X25519", "ec"), ("X25519MLKEM768", "ec")])
    ops = {x["op"] for x in r["results"]}
    for need in ("keygen:ML-KEM-768", "encaps:ML-KEM-768", "decaps:ML-KEM-768", "sign:ML-DSA-65", "verify:ML-DSA-65", "sign:RSA", "tls_handshake:X25519+ec", "tls_handshake:X25519MLKEM768+ec"): assert need in ops, ops
    for x in r["results"]:
        assert x["failures"] == 0 and x["wall_ms"]["median"] > 0 and x["cpu_ms"] and x["rss_kb_max"] > 0 and x["iterations"] == 8
    e = r["environment"]; assert e["cpu_model"] is not None and e["library"].startswith("OpenSSL 3.5") and e["conditions"] == {"load": "idle"}
    sig = [x for x in r["results"] if x["op"] == "verify:ML-DSA-65"][0]; assert sig["signature_bytes"] == 3309  # FIPS 204 ML-DSA-65 signature size
    json.dump(r, open("/tmp/bench_run1.json", "w"))
def test_failure_rate_recorded(tool):
    b = Bench(tool, iterations=4, warmup=0); r = b.measure("bad", ["pkeyutl", "-encap", "-inkey", "/nonexistent"])
    assert r["failure_rate"] == 1.0 and r["wall_ms"] is None
def _fake(cpu="cpuA", lib="OpenSSL 3.5.0", mean=10, sd=1, op=20):
    return {"environment": {"cpu_model": cpu, "cpus": 1, "mem_mb": 2000, "os": "x", "library": lib, "binary": "o", "conditions": {}}, "baseline": {"wall_ms": {"median": mean, "mean": mean, "stdev": sd}}, "results": [{"op": "k", "wall_ms": {"median": op}}]}
def test_compare_refuses_different_hardware():
    c = compare(_fake(), _fake(cpu="cpuB")); assert c["comparable"] is False and c["ratios"] is None and "cpu_model" in c["reasons"][0]
def test_compare_refuses_noisy_runs(): assert compare(_fake(), _fake(sd=9))["comparable"] is False
def test_compare_ok_when_same_env():
    c = compare(_fake(op=20), _fake(op=40)); assert c["comparable"] and c["ratios"]["k"] == 3.0   # (40-10)/(20-10)
def test_repeatable(tool):
    a = Bench(tool, iterations=15, warmup=2).measure("v", ["version"]); b = Bench(tool, iterations=15, warmup=2).measure("v", ["version"])
    ratio = a["wall_ms"]["median"] / b["wall_ms"]["median"]; assert 0.5 < ratio < 2.0, (a["wall_ms"], b["wall_ms"])
