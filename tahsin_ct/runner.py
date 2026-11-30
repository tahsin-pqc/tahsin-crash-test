"""Process-level sandbox: tempdir cwd, scrubbed env, rlimits, timeout. (Container isolation is planned; not available in the authoring sandbox.)"""
import subprocess, resource, os, tempfile, platform, shutil, time

class Tool:
    def __init__(self, binary, lib=None): self.binary = binary; self.lib = lib
    def env(self):
        e = {"PATH": "/usr/bin:/bin", "HOME": tempfile.gettempdir(), "LC_ALL": "C"}
        if self.lib: e["LD_LIBRARY_PATH"] = self.lib
        return e
    def version(self):
        try: return self.run(["version"], timeout=10)["stdout"].strip()
        except Exception as e: return f"unavailable: {e}"
    def available(self): return shutil.which(self.binary) is not None or os.path.exists(self.binary)
    def run(self, args, stdin="", timeout=30, cwd=None, mem_mb=512):
        def lim():
            resource.setrlimit(resource.RLIMIT_CPU, (timeout + 5, timeout + 5)); resource.setrlimit(resource.RLIMIT_AS, (mem_mb * 2 ** 20 * 4,) * 2)
        t = time.perf_counter()
        p = subprocess.run([self.binary] + args, input=stdin, capture_output=True, text=True, timeout=timeout, env=self.env(), cwd=cwd or tempfile.gettempdir(), preexec_fn=lim)
        return {"rc": p.returncode, "stdout": p.stdout, "stderr": p.stderr, "seconds": time.perf_counter() - t}

def environment():
    return {"os": platform.platform(), "machine": platform.machine(), "python": platform.python_version(), "cpus": os.cpu_count(),
            "isolation": "process-level (tempdir, scrubbed env, rlimits, timeout); not a container"}
