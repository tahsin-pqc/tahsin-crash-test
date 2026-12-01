import sqlite3, os, glob, hashlib, hmac, secrets, time, base64
from cryptography.fernet import Fernet
MIG = os.path.join(os.path.dirname(__file__), "..", "migrations")
def connect(path):
    if str(path).startswith(("postgresql://", "postgres://")): return connect_pg(path)
    db = sqlite3.connect(path, check_same_thread=False); db.execute("PRAGMA foreign_keys=ON"); db.execute("CREATE TABLE IF NOT EXISTS schema_migrations(name TEXT PRIMARY KEY, applied_at REAL)")
    done = {r[0] for r in db.execute("SELECT name FROM schema_migrations")}
    for f in sorted(glob.glob(os.path.join(MIG, "*.sql"))):
        n = os.path.basename(f)
        if n not in done: db.executescript(open(f).read()); db.execute("INSERT INTO schema_migrations VALUES(?,?)", (n, time.time())); db.commit()
    return db
def hash_pw(pw, salt=None):
    salt = salt or secrets.token_hex(16); return salt, hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 310_000).hex()
def check_pw(pw, salt, h): return hmac.compare_digest(hash_pw(pw, salt)[1], h)
def tok_hash(t): return hashlib.sha256(t.encode()).hexdigest()
def fernet(key_path):
    if not os.path.exists(key_path):
        open(key_path, "wb").write(Fernet.generate_key()); os.chmod(key_path, 0o600)
    return Fernet(open(key_path, "rb").read())

class PgDb:
    """Thin DB-API adapter so the app's sqlite-style code (? placeholders, db.execute) runs on PostgreSQL. One shared connection guarded by a lock; a failed statement rolls back so the connection stays usable."""
    def __init__(self, url):
        import psycopg, threading
        self.c = psycopg.connect(url, autocommit=False); self.lock = threading.RLock()
    @staticmethod
    def _sql(q): return q.replace("%", "%%").replace("?", "%s")
    def execute(self, q, params=()):
        with self.lock:
            try:
                cur = self.c.execute(self._sql(q), params)
                return _Cur(cur)
            except Exception: self.c.rollback(); raise
    def executemany(self, q, rows):
        with self.lock:
            try:
                cur = self.c.cursor(); cur.executemany(self._sql(q), rows); return _Cur(cur)
            except Exception: self.c.rollback(); raise
    def commit(self):
        with self.lock: self.c.commit()
    def rollback(self):
        with self.lock: self.c.rollback()
class _Cur:
    def __init__(self, cur): self.cur = cur; self.rowcount = cur.rowcount
    @staticmethod
    def _row(r): return tuple(bytes(x) if isinstance(x, memoryview) else x for x in r)
    def fetchone(self):
        r = self.cur.fetchone(); return None if r is None else self._row(r)
    def fetchall(self): return [self._row(r) for r in self.cur.fetchall()]
    def __iter__(self): return iter(self.fetchall())
def _pg_ddl(sql):
    return sql.replace("INTEGER PRIMARY KEY AUTOINCREMENT", "BIGSERIAL PRIMARY KEY").replace(" BLOB", " BYTEA").replace(" REAL", " DOUBLE PRECISION")
def connect_pg(url):
    db = PgDb(url); db.execute("CREATE TABLE IF NOT EXISTS schema_migrations(name TEXT PRIMARY KEY, applied_at DOUBLE PRECISION)"); db.commit()
    done = {r[0] for r in db.execute("SELECT name FROM schema_migrations")}
    for f in sorted(glob.glob(os.path.join(MIG, "*.sql"))):
        n = os.path.basename(f)
        if n not in done:
            for stmt in _pg_ddl(open(f).read()).split(";"):
                if stmt.strip(): db.execute(stmt)
            db.execute("INSERT INTO schema_migrations VALUES(?,?)", (n, time.time())); db.commit()
    return db
