"""Module 7: Performance Benchmark Engine. Each measurement is a real child process; CPU and peak RSS come from wait4() rusage of that child."""
import os, subprocess, statistics, tempfile, time, socket, platform, re, json, shutil
from .model import now, sha256
from .runner import Tool

def hw_env(tool: Tool, conditions=None):
    cpu = ""; 
    try: cpu = next(l.split(":", 1)[1].strip() for l in open("/proc/cpuinfo") if l.startswith("model name"))
    except Exception: pass
    mem = 0
    try: mem = int(next(l for l in open("/proc/meminfo") if l.startswith("MemTotal")).split()[1]) // 1024
    except Exception: pass
    return {"cpu_model": cpu, "cpus": os.cpu_count(), "mem_mb": mem, "os": platform.platform(), "python": platform.python_version(),
            "library": tool.version(), "binary": tool.binary, "loadavg_start": os.getloadavg()[0], "conditions": conditions or {}}

def timed(argv, env, cwd, stdin_bytes=b"", timeout=30):
    """Run once; return dict(wall_ms, cpu_ms, rss_kb, rc)."""
    t = time.perf_counter()
    p = subprocess.Popen(argv, env=env, cwd=cwd, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try: p.stdin.write(stdin_bytes); p.stdin.close()
    except BrokenPipeError: pass
    _, status, ru = os.wait4(p.pid, 0); p.returncode = os.waitstatus_to_exitcode(status)
    return {"wall_ms": (time.perf_counter() - t) * 1000, "cpu_ms": (ru.ru_utime + ru.ru_stime) * 1000, "rss_kb": ru.ru_maxrss, "rc": p.returncode}

def stats(samples, key):
    v = sorted(s[key] for s in samples if s["rc"] == 0)
    if not v: return None
    return {"median": round(statistics.median(v), 3), "mean": round(statistics.mean(v), 3), "stdev": round(statistics.pstdev(v), 3), "p90": round(v[int(len(v) * .9) - 1 if len(v) > 1 else 0], 3), "min": round(v[0], 3), "max": round(v[-1], 3)}

class Bench:
    def __init__(self, tool: Tool, workdir=None, iterations=30, warmup=3, conditions=None):
        self.t = tool; self.dir = workdir or tempfile.mkdtemp(prefix="bench-", dir="/tmp"); self.n = iterations; self.warm = warmup
        self.env = tool.env(); self.conditions = conditions or {}; self.msg = os.path.join(self.dir, "msg.bin"); open(self.msg, "wb").write(b"tahsin benchmark message")
    def _run(self, argv): return timed([self.t.binary] + argv, self.env, self.dir)
    def measure(self, name, argv, setup=None, workload="single-op"):
        for _ in range(self.warm): self._run(argv)
        samples = [self._run(argv) for _ in range(self.n)]
        fails = sum(1 for s in samples if s["rc"] != 0)
        return {"op": name, "workload": workload, "iterations": self.n, "warmup": self.warm, "failures": fails, "failure_rate": fails / self.n,
                "wall_ms": stats(samples, "wall_ms"), "cpu_ms": stats(samples, "cpu_ms"), "rss_kb_max": max(s["rss_kb"] for s in samples),
                "note": "wall includes process start; subtract baseline_spawn for net"}
    def baseline_spawn(self): return self.measure("baseline_spawn(openssl version)", ["version"])
    def _g(self, alg, out, extra=()):
        r = self.t.run(["genpkey", "-algorithm", alg, *extra, "-out", os.path.join(self.dir, out)], cwd=self.dir); assert r["rc"] == 0, r["stderr"]
        pub = os.path.join(self.dir, out + ".pub"); r = self.t.run(["pkey", "-in", os.path.join(self.dir, out), "-pubout", "-out", pub], cwd=self.dir); assert r["rc"] == 0, r["stderr"]
    def kem(self, alg):
        d = self.dir; tag = alg.lower()
        res = [self.measure(f"keygen:{alg}", ["genpkey", "-algorithm", alg, "-out", f"{d}/kg_{tag}.pem"])]
        self._g(alg, f"k_{tag}.pem"); k, pub = f"{d}/k_{tag}.pem", f"{d}/k_{tag}.pem.pub"
        res.append(self.measure(f"encaps:{alg}", ["pkeyutl", "-encap", "-pubin", "-inkey", pub, "-out", f"{d}/ct_{tag}", "-secret", f"{d}/ss1_{tag}"]))
        self._run(["pkeyutl", "-encap", "-pubin", "-inkey", pub, "-out", f"{d}/ct_{tag}", "-secret", f"{d}/ss1_{tag}"])
        res.append(self.measure(f"decaps:{alg}", ["pkeyutl", "-decap", "-inkey", k, "-in", f"{d}/ct_{tag}", "-secret", f"{d}/ss2_{tag}"]))
        return res
    def ecdh(self, alg="X25519"):
        d = self.dir; tag = alg.lower(); res = [self.measure(f"keygen:{alg}", ["genpkey", "-algorithm", alg, "-out", f"{d}/kg_{tag}.pem"])]
        self._g(alg, f"a_{tag}.pem"); self._g(alg, f"b_{tag}.pem")
        res.append(self.measure(f"derive:{alg}", ["pkeyutl", "-derive", "-inkey", f"{d}/a_{tag}.pem", "-peerkey", f"{d}/b_{tag}.pem.pub", "-out", f"{d}/dv_{tag}"]))
        return res
    def sig(self, alg, extra=(), digest=()):
        d = self.dir; tag = alg.lower().replace(":", "_") ; res = [self.measure(f"keygen:{alg}", ["genpkey", "-algorithm", alg, *extra, "-out", f"{d}/kg_{tag}.pem"])]
        self._g(alg, f"s_{tag}.pem", extra); k, pub = f"{d}/s_{tag}.pem", f"{d}/s_{tag}.pem.pub"; sigf = f"{d}/sig_{tag}"
        sign = ["pkeyutl", "-sign", "-inkey", k, "-rawin", "-in", self.msg, "-out", sigf, *digest]
        res.append(self.measure(f"sign:{alg}", sign)); self._run(sign)
        res.append(self.measure(f"verify:{alg}", ["pkeyutl", "-verify", "-pubin", "-inkey", pub, "-rawin", "-in", self.msg, "-sigfile", sigf, *digest]))
        res[-1]["signature_bytes"] = os.path.getsize(sigf); return res
    def handshake(self, groups, cert_prefix, certdir, server_groups=None):
        c = os.path.join(certdir, cert_prefix); s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
        srv = subprocess.Popen([self.t.binary, "s_server", "-accept", str(port), "-cert", c + ".crt", "-key", c + ".key", "-tls1_3", "-groups", server_groups or groups, "-www", "-quiet"], env=self.env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for _ in range(100):
                try: socket.create_connection(("127.0.0.1", port), .2).close(); break
                except OSError: time.sleep(.05)
            argv = ["s_client", "-connect", f"127.0.0.1:{port}", "-tls1_3", "-groups", groups, "-CAfile", c + ".crt"]
            r = self.measure(f"tls_handshake:{groups}+{cert_prefix}", argv); return r
        finally: srv.terminate(); srv.wait()
    def run_suite(self, certdir=None, kems=("ML-KEM-768",), ecdh=("X25519",), sigs=(("ML-DSA-65", (), ("",)),), handshakes=()):
        out = {"started_at": now(), "environment": hw_env(self.t, self.conditions), "config": {"iterations": self.n, "warmup": self.warm}, "baseline": self.baseline_spawn(), "results": []}
        for a in kems: out["results"] += self.kem(a)
        for a in ecdh: out["results"] += self.ecdh(a)
        out["results"] += self.sig("ML-DSA-65"); out["results"] += self.sig("RSA", ("-pkeyopt", "rsa_keygen_bits:2048"), ("-digest", "sha256"))
        for g, cp in handshakes: out["results"].append(self.handshake(g, cp, certdir))
        out["finished_at"] = now(); out["loadavg_end"] = os.getloadavg()[0]; return out

def comparable(a_env, b_env, a_base=None, b_base=None, max_cv=0.25):
    """Before/after comparison is only allowed when environments match and baseline noise is low."""
    why = []
    for k in ("cpu_model", "cpus", "mem_mb", "os", "library", "binary"):
        if a_env.get(k) != b_env.get(k): why.append(f"{k} differs: {a_env.get(k)!r} vs {b_env.get(k)!r}")
    if a_env.get("conditions") != b_env.get("conditions"): why.append("test conditions differ")
    for nm, b in (("before", a_base), ("after", b_base)):
        if b and b["wall_ms"] and b["wall_ms"]["mean"] and b["wall_ms"]["stdev"] / b["wall_ms"]["mean"] > max_cv: why.append(f"{nm} run too noisy (CV {b['wall_ms']['stdev']/b['wall_ms']['mean']:.2f} > {max_cv})")
    return (not why), why

def compare(before, after, max_cv=0.25):
    ok, why = comparable(before["environment"], after["environment"], before.get("baseline"), after.get("baseline"), max_cv)
    if not ok: return {"comparable": False, "reasons": why, "ratios": None}
    bb = before["baseline"]["wall_ms"]["median"]; ab = after["baseline"]["wall_ms"]["median"]; ratios = {}
    bm = {r["op"]: r for r in before["results"]}
    for r in after["results"]:
        if r["op"] in bm and r["wall_ms"] and bm[r["op"]]["wall_ms"]:
            nb = max(bm[r["op"]]["wall_ms"]["median"] - bb, 0.001); na = max(r["wall_ms"]["median"] - ab, 0.001); ratios[r["op"]] = round(na / nb, 2)
    return {"comparable": True, "reasons": [], "ratios": ratios, "note": "ratios of (median wall - baseline spawn); includes process-start noise"}
