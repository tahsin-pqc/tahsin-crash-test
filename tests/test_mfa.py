import hashlib, time, pytest
from fastapi.testclient import TestClient
from tahsin_ct import mfa as M
from tahsin_ct.api import create_app
from tests.test_api import H, PW, mkorg
def test_rfc6238_vectors():
    import base64
    s1 = base64.b32encode(b"12345678901234567890").decode(); s256 = base64.b32encode(b"12345678901234567890123456789012").decode()
    for t, exp in ((59, "94287082"), (1111111109, "07081804"), (1234567890, "89005924"), (20000000000, "65353130")): assert M.totp(s1, t, digits=8) == exp
    assert M.totp(s256, 59, digits=8, algo=hashlib.sha256) == "46119246"
def test_verify_window_and_replay():
    s = M.new_secret(); t = 1_700_000_000; c = M.totp(s, t); step = M.verify(s, c, 0, t); assert step == t // 30
    assert M.verify(s, c, step, t) is None and M.verify(s, M.totp(s, t), 0, t + 30) == step and M.verify(s, c, 0, t + 120) is None and M.verify(s, "abc", 0, t) is None
def test_limiter():
    l = M.Limiter(); assert [l.hit("k", 3, 10, now=1)[0] for _ in range(4)] == [True, True, True, False] and l.hit("k", 3, 10, now=12)[0]
    l.lock_out("z", 100, now=0); assert l.hit("z", 5, 10, now=50) == (False, 51)
@pytest.fixture
def c(tmp_path, tool): return TestClient(create_app(str(tmp_path / "t.db"), str(tmp_path / "t.key"), tool.binary, tool.lib, str(tmp_path / "w"), limits={"login_fail_limit": 3, "api_per_min": 40, "heavy_per_min": 2}))
def login(c, **kw): return c.post("/auth/login", json={"email": "a@acme.test", "password": PW, **kw})
def test_mfa_flow(c):
    t = mkorg(c); s = c.post("/auth/mfa/setup", headers=H(t)).json()["secret"]
    assert login(c).status_code == 200   # not enabled yet
    assert c.post("/auth/mfa/enable", headers=H(t), json={"code": "000000"}).status_code == 422
    rec = c.post("/auth/mfa/enable", headers=H(t), json={"code": M.totp(s)}).json()["recovery_codes"]; assert len(rec) == 8
    r = login(c); assert r.status_code == 401 and r.json()["detail"] == "mfa_required"
    st = c.app.state.st.db.execute("SELECT mfa_secret FROM users").fetchone()[0]; assert s.encode() not in st   # secret encrypted at rest
    # same code as used at enable cannot be reused; next step's code works
    assert login(c, totp=M.totp(s)).status_code == 401
    assert login(c, totp=M.totp(s, time.time() + 30)).status_code == 200
    assert login(c, recovery_code=rec[0]).status_code == 200 and login(c, recovery_code=rec[0]).status_code == 401   # single use
def test_lockout_after_failures(c):
    mkorg(c)
    assert [login(c, password="wrong-wrong-wrong").status_code for _ in range(4)] == [401] * 4   # 4th failure exceeds the limit of 3 and locks the account
    r = login(c); assert r.status_code == 429 and int(r.headers["Retry-After"]) > 0   # even the correct password is refused while locked
def test_api_rate_limit(c):
    t = mkorg(c); codes = [c.get("/projects", headers=H(t)).status_code for _ in range(45)]; assert 429 in codes and codes.index(429) <= 40
    r = c.get("/projects", headers=H(t)); assert r.status_code == 429 and "Retry-After" in r.headers
def test_heavy_endpoint_limit(c):
    t = mkorg(c); pid = c.post("/projects", headers=H(t), json={"name": "p"}).json()["project_id"]
    codes = [c.post(f"/projects/{pid}/jobs", headers=H(t), json={"type": "compat_suite"}).status_code for _ in range(4)]; assert codes[:2] == [200, 200] and codes[2] == 429
