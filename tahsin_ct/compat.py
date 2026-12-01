"""Module 6: Compatibility Test Engine."""
import enum, json, os, re, socket, subprocess, tempfile, time, uuid, hashlib, shutil
from dataclasses import dataclass, asdict, field
from .model import now, sha256
from .runner import Tool, environment

class Status(str, enum.Enum):
    PASS = "PASS"; FAIL = "FAIL"; BLOCKED = "BLOCKED"; NOT_SUPPORTED = "NOT_SUPPORTED"; NOT_TESTED = "NOT_TESTED"; INCONCLUSIVE = "INCONCLUSIVE"

@dataclass
class TestResult:
    __test__ = False
    test_id: str; name: str; target_asset: str; environment: dict; input: dict; tool: str; tool_version: str
    executed_at: str; status: str; error: str = ""; evidence_ref: dict = field(default_factory=dict); details: dict = field(default_factory=dict)
    def to_dict(self): return asdict(self)

class Engine:
    def __init__(self, tool: Tool, evidence_dir, peer_tool: Tool = None):
        self.tool = tool; self.peer = peer_tool; self.dir = evidence_dir; os.makedirs(evidence_dir, exist_ok=True); self.results = []; self._ver = None; self._certs = None
    def ver(self):
        if self._ver is None: self._ver = self.tool.version()
        return self._ver
    def _evidence(self, test_id, text):
        p = os.path.join(self.dir, test_id + ".txt"); open(p, "w").write(text); return {"path": p, "sha256": sha256(text.encode()), "bytes": len(text)}
    def _record(self, name, target, inp, status, evidence_text="", error="", details=None, tool=None):
        tid = f"{name}-{uuid.uuid4().hex[:8]}"
        r = TestResult(tid, name, target, environment(), inp, (tool or self.tool).binary, (tool or self.tool).version(), now(), Status(status).value, error, self._evidence(tid, evidence_text), details or {})
        self.results.append(r); return r
    def _blocked(self, name, target, inp, why): return self._record(name, target, inp, "BLOCKED", "", why)
    def certs(self):
        if self._certs: return self._certs
        d = tempfile.mkdtemp(prefix="ct-certs-", dir="/tmp"); T = self.tool
        T.run(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", d + "/ec.key", "-out", d + "/ec.crt", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1", "-days", "2"])
        T.run(["req", "-x509", "-newkey", "ML-DSA-65", "-nodes", "-keyout", d + "/dsa.key", "-out", d + "/dsa.crt", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1", "-days", "2"])
        T.run(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", d + "/rsa.key", "-out", d + "/rsa.crt", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1", "-days", "2"])
        self._certs = d; return d   # test-only throwaway keys in tmp, never exported or reported

    # ---- tests ----
    def algorithm_availability(self, alg, kind="kem"):
        flag = {"kem": "-kem-algorithms", "signature": "-signature-algorithms", "group": "-tls-groups"}[kind]
        inp = {"algorithm": alg, "kind": kind}
        if not self.tool.available(): return self._blocked("algorithm_availability", alg, inp, "openssl binary not available")
        r = self.tool.run(["list", flag]); out = r["stdout"] + r["stderr"]
        tokens = {t.lower() for t in re.split(r"[\s,{}:@]+", out) if t}
        ok = alg.lower() in tokens
        return self._record("algorithm_availability", alg, inp, "PASS" if ok else "NOT_SUPPORTED", out, "" if ok else f"{alg} not listed by {self.ver()}")

    def tls_handshake(self, client_groups, server_groups=None, cert="ec", name="tls_handshake", max_client_hello=None, peer=False):
        """peer=True runs the server on the peer tool (different OpenSSL) for interoperability."""
        server = (self.peer if peer else self.tool); inp = {"client_groups": client_groups, "server_groups": server_groups or client_groups, "cert": cert, "server_tool": server.binary}
        if not server or not server.available(): return self._blocked(name, client_groups, inp, "server tool not available")
        d = self.certs(); c = os.path.join(d, cert); port = self._port()
        sg = server_groups or client_groups
        srv = subprocess.Popen([server.binary, "s_server", "-accept", str(port), "-cert", c + ".crt", "-key", c + ".key", "-tls1_3", "-groups", sg, "-www", "-quiet"], env=server.env(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, cwd=tempfile.gettempdir())
        try:
            try: self._wait_port(port)
            except TimeoutError:
                srv.kill(); out = srv.communicate()[0]
                return self._record(name, client_groups, inp, "BLOCKED", out, "test server failed to start (server tool rejected its configuration, e.g. unsupported group): " + out.strip()[-200:], tool=server)
            r = self.tool.run(["s_client", "-connect", f"127.0.0.1:{port}", "-tls1_3", "-groups", client_groups, "-CAfile", c + ".crt", "-msg"], stdin="", timeout=20)
        finally:
            srv.terminate()
            try: srv_out = srv.communicate(timeout=5)[0]
            except Exception: srv.kill(); srv_out = ""
        o = r["stdout"] + r["stderr"]
        g = re.search(r"Negotiated TLS1.3 group: (\S+)", o) or re.search(r"Peer Temp Key: ([\w-]+)", o)
        sizes = {}
        for k, pat in [("client_hello", "ClientHello"), ("server_hello", "ServerHello"), ("certificate", "Certificate$"), ("cert_verify", "CertificateVerify")]:
            m = re.search(r"Handshake \[length ([0-9a-f]+)\], " + pat, o, re.M); sizes[k] = int(m.group(1), 16) if m else None
        alert = re.search(r"alert number (\d+)", o); ok = "Verification: OK" in o and "Protocol: TLSv1.3" in o and not alert
        det = {"negotiated_group": g.group(1) if g else None, "sizes_bytes": sizes, "alert": int(alert.group(1)) if alert else None, "server_stderr_tail": srv_out[-300:]}
        status, err = ("PASS", "") if ok else ("FAIL", self._diagnose(o, alert))
        if ok and max_client_hello and sizes["client_hello"] and sizes["client_hello"] > max_client_hello:
            status, err = "FAIL", f"ClientHello {sizes['client_hello']} B exceeds configured limit {max_client_hello} B"
        if not ok and r["rc"] == 124: status = "INCONCLUSIVE"
        return self._record(name, client_groups, inp, status, o, err, det)

    def _diagnose(self, o, alert):
        if alert and alert.group(1) == "40": return "TLS alert 40 handshake_failure: peer and client share no acceptable group/signature algorithm (check server group support)"
        if "unsupported" in o and "group" in o.lower(): return "client tool does not support the requested group"
        if "Connection refused" in o: return "server not reachable (connection refused)"
        if "certificate verify failed" in o: return "certificate verification failed"
        return "handshake did not complete: " + " | ".join(l for l in o.splitlines() if "error" in l.lower())[:300]

    def library_runtime(self, min_version):
        inp = {"min_version": min_version}
        if not self.tool.available(): return self._blocked("library_runtime", "openssl", inp, "openssl not available")
        v = self.ver(); m = re.search(r"OpenSSL (\d+)\.(\d+)\.(\d+)", v)
        if not m: return self._record("library_runtime", "openssl", inp, "INCONCLUSIVE", v, "could not parse version")
        have = tuple(map(int, m.groups())); need = tuple(map(int, min_version.split(".")))
        return self._record("library_runtime", "openssl", inp, "PASS" if have >= need else "FAIL", v, "" if have >= need else f"found {have}, need >= {need}", {"found": ".".join(map(str, have))})

    def cert_compat(self, cert="dsa"):
        d = self.certs(); inp = {"cert": cert}; c = os.path.join(d, cert)
        r = self.tool.run(["verify", "-CAfile", c + ".crt", c + ".crt"]); o = r["stdout"] + r["stderr"]
        x = self.tool.run(["x509", "-in", c + ".crt", "-noout", "-text"])
        sig = re.search(r"Signature Algorithm: (\S+)", x["stdout"]); size = os.path.getsize(c + ".crt")
        return self._record("cert_compat", cert, inp, "PASS" if r["rc"] == 0 and "OK" in o else "FAIL", o + "\n" + x["stdout"][:600], "" if r["rc"] == 0 else o.strip(), {"signature_algorithm": sig.group(1) if sig else None, "pem_bytes": size})

    def config_compat(self, groups):
        """Server configured through an openssl.cnf Groups directive instead of CLI flags."""
        d = tempfile.mkdtemp(prefix="ct-cfg-", dir="/tmp"); cfg = d + "/o.cnf"
        open(cfg, "w").write(f"openssl_conf = o\n[o]\nssl_conf = s\n[s]\nsystem_default = sd\n[sd]\nGroups = {groups}\nMinProtocol = TLSv1.3\n")
        inp = {"config_groups": groups}; c = os.path.join(self.certs(), "ec"); port = self._port()
        env = self.tool.env(); env["OPENSSL_CONF"] = cfg
        srv = subprocess.Popen([self.tool.binary, "s_server", "-accept", str(port), "-cert", c + ".crt", "-key", c + ".key", "-www", "-quiet"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            self._wait_port(port); r = self.tool.run(["s_client", "-connect", f"127.0.0.1:{port}", "-tls1_3", "-groups", groups.split(":")[0], "-CAfile", c + ".crt"], stdin="")
        finally: srv.terminate(); srv.wait()
        o = r["stdout"] + r["stderr"]; g = re.search(r"Negotiated TLS1.3 group: (\S+)", o) or re.search(r"Peer Temp Key: ([\w-]+)", o)
        ok = "Verification: OK" in o
        return self._record("config_compat", groups, inp, "PASS" if ok else "FAIL", o, "" if ok else self._diagnose(o, re.search(r"alert number (\d+)", o)), {"negotiated_group": g.group(1) if g else None})

    CLIENT_DIR = os.path.join(os.path.dirname(__file__), "..", "clients")
    def client_compat(self, runtime, server_groups, client_groups="", cert="ec", name=None):
        """Interop of a non-OpenSSL client runtime (go | node | java) against the OpenSSL server. Runtime versions are recorded from the client's own output."""
        name = name or f"client_compat_{runtime}"; inp = {"runtime": runtime, "server_groups": server_groups, "client_groups": client_groups, "cert": cert}
        d = self.certs(); c = os.path.join(d, cert); cdir = self.CLIENT_DIR; port = self._port(); env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": tempfile.gettempdir(), "SSL_CERT_FILE": c + ".crt"}
        if runtime == "go":
            exe = os.path.join(cdir, "goclient")
            if not os.path.exists(exe): return self._blocked(name, runtime, inp, "go client not built (run `go build` in clients/)")
            cmd = [exe, "127.0.0.1", str(port), c + ".crt", client_groups]
        elif runtime == "node":
            if not shutil.which("node"): return self._blocked(name, runtime, inp, "node not installed")
            cmd = ["node", os.path.join(cdir, "client.js"), "127.0.0.1", str(port), c + ".crt", client_groups]
        elif runtime == "java":
            if not shutil.which("java") or not shutil.which("keytool"): return self._blocked(name, runtime, inp, "java/keytool not installed")
            ts = os.path.join(d, "ts-" + cert + ".jks")
            if not os.path.exists(ts): subprocess.run(["keytool", "-importcert", "-noprompt", "-alias", "ca", "-file", c + ".crt", "-keystore", ts, "-storepass", "changeit"], capture_output=True)
            cmd = ["java", f"-Djavax.net.ssl.trustStore={ts}", "-Djavax.net.ssl.trustStorePassword=changeit"] + ([f"-Djdk.tls.namedGroups={client_groups}"] if client_groups else []) + [os.path.join(cdir, "Client.java"), "127.0.0.1", str(port)]
        else: return self._blocked(name, runtime, inp, f"unknown runtime {runtime}")
        slog = os.path.join(self.dir, f"srv-{uuid.uuid4().hex[:6]}.trace")
        srv = subprocess.Popen([self.tool.binary, "s_server", "-accept", str(port), "-cert", c + ".crt", "-key", c + ".key", "-tls1_3", "-groups", server_groups, "-www", "-trace"], env=self.tool.env(), stdout=open(slog, "w"), stderr=subprocess.STDOUT)
        try:
            self._wait_port(port); p = subprocess.run(cmd, capture_output=True, text=True, timeout=60, env=env, cwd=tempfile.gettempdir())
        except subprocess.TimeoutExpired: return self._record(name, runtime, inp, "INCONCLUSIVE", "", "client timed out")
        finally: srv.terminate(); srv.wait()
        out = (p.stdout + p.stderr).strip(); line = next((l for l in out.splitlines() if l.startswith("{")), None)
        trace = open(slog, errors="ignore").read(); m = re.search(r"ServerHello, Length=.*?NamedGroup: (\S+) \((\d+)\)", trace, re.S); server_seen_group = None
        if m: server_seen_group = {"512": "MLKEM512", "513": "MLKEM768", "514": "MLKEM1024"}.get(m.group(2), m.group(1)) if m.group(1) == "UNKNOWN" else m.group(1)
        if not line: return self._record(name, runtime, inp, "INCONCLUSIVE", out, "client produced no result: " + out[-200:])
        r = json.loads(line); rt = Tool(runtime if runtime != "go" else "go")
        det = {"client_runtime": r.get("runtime"), "negotiated_group": server_seen_group or r.get("group"), "group_source": "server ServerHello key_share (OpenSSL trace)" if server_seen_group else "client-reported", "version": r.get("version"), "cipher": r.get("cipher"),
               "pq_group_negotiated": "mlkem" in str(server_seen_group or r.get("group") or "").lower()}
        if r.get("ok"): return self._record(name, runtime, inp, "PASS", out, "", det, tool=_Ver(r.get("runtime", runtime)))
        err = r.get("error", "")
        status = "NOT_SUPPORTED" if "not supported by this client" in err else "FAIL"
        return self._record(name, runtime, inp, status, out, err, det, tool=_Ver(r.get("runtime", runtime)))

    def hsm_check(self):
        # No HSM or PKCS#11 provider is available to this engine; never claim PASS.
        return self._record("hsm_capability", "hsm", {}, "NOT_TESTED", "", "no HSM / PKCS#11 provider available in this environment")

    def _port(self):
        s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p
    def _wait_port(self, port, t=8):
        end = time.time() + t
        while time.time() < end:
            try: socket.create_connection(("127.0.0.1", port), 0.2).close(); return
            except OSError: time.sleep(0.05)
        raise TimeoutError("server did not start")

class _Ver:
    """Stand-in tool descriptor so records carry the client runtime's own reported version."""
    def __init__(self, v): self.binary = v.split()[0] if v else "client"; self._v = v
    def version(self): return self._v
