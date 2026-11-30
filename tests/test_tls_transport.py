import subprocess, sys, time, socket, os, httpx, pytest
def test_api_served_over_tls(tmp_path, tool):
    d = str(tmp_path); subprocess.run([tool.binary, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", d + "/k.pem", "-out", d + "/c.pem", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost", "-days", "2"], env=tool.env(), check=True, capture_output=True)
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
    code = f"import uvicorn; from tahsin_ct.api import create_app; uvicorn.run(create_app({d+'/t.db'!r},{d+'/t.key'!r},{tool.binary!r},{tool.lib!r},{d+'/w'!r}), host='127.0.0.1', port={port}, ssl_keyfile={d+'/k.pem'!r}, ssl_certfile={d+'/c.pem'!r}, log_level='error')"
    p = subprocess.Popen([sys.executable, "-c", code], cwd=os.path.join(os.path.dirname(__file__), ".."), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(60):
            try: r = httpx.get(f"https://localhost:{port}/projects", verify=d + "/c.pem"); break
            except Exception: time.sleep(.2)
        assert r.status_code == 401   # reached over verified TLS; auth still required
        with pytest.raises(Exception): httpx.get(f"http://localhost:{port}/projects", timeout=3)  # plain HTTP is not served
    finally: p.terminate(); p.wait()
