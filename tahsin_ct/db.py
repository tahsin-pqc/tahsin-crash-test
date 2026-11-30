import sqlite3, os, glob, hashlib, hmac, secrets, time, base64
from cryptography.fernet import Fernet
MIG = os.path.join(os.path.dirname(__file__), "..", "migrations")
def connect(path):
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
