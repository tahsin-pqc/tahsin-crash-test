import os, pytest, shutil, tempfile
from tahsin_ct.runner import Tool
OSSL = os.environ.get("OSSL", "/tmp/t2/ossl/bin/openssl"); LIB = os.environ.get("OSSL_LIB", "/tmp/t2/ossl/lib")
@pytest.fixture(scope="session")
def tool(): 
    t = Tool(OSSL, LIB)
    if not t.available(): pytest.skip("OpenSSL 3.5 not available")
    return t
@pytest.fixture(scope="session")
def peer(): return Tool("/usr/bin/openssl")
@pytest.fixture
def engine(tool, peer):
    from tahsin_ct.compat import Engine
    return Engine(tool, tempfile.mkdtemp(prefix="ev-", dir="/tmp"), peer)


# Optional backends: TAHSIN_TEST_PG=postgresql://... runs every API test on a fresh PostgreSQL schema; TAHSIN_TEST_REDIS=redis://... swaps in the Redis limiter.
import os, uuid, pytest
@pytest.fixture(autouse=True)
def _backends(monkeypatch):
    pg, rd = os.environ.get("TAHSIN_TEST_PG"), os.environ.get("TAHSIN_TEST_REDIS")
    if pg:
        import psycopg
        from tahsin_ct import db as D
        real = D.connect_pg
        def fresh(path):
            if not str(path).startswith("postgres"): return orig(path)
            sch = "t_" + uuid.uuid4().hex[:10]
            with psycopg.connect(pg, autocommit=True) as c: c.execute(f"CREATE SCHEMA {sch}")
            return real(pg + ("&" if "?" in pg else "?") + f"options=-csearch_path%3D{sch}")
        orig = D.connect
        monkeypatch.setattr("tahsin_ct.api.D.connect", lambda path: fresh("postgresql://x") if not str(path).startswith("postgres") else fresh(path))
    if rd:
        from tahsin_ct import mfa
        pre = "test:" + uuid.uuid4().hex[:8] + ":"
        monkeypatch.setattr("tahsin_ct.api.M.Limiter", lambda: mfa.RedisLimiter(rd, pre))
