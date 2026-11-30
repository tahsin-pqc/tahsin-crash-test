"""TOTP (RFC 6238, HMAC-SHA1, 30 s, 6 digits) with stdlib only, plus rate limiting primitives."""
import os, base64, hmac, hashlib, struct, time, secrets, threading, collections
def new_secret(): return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")
def hotp(secret_b32, counter, digits=6, algo=hashlib.sha1):
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8)); mac = hmac.new(key, struct.pack(">Q", counter), algo).digest(); o = mac[-1] & 15
    return str((struct.unpack(">I", mac[o:o + 4])[0] & 0x7fffffff) % 10 ** digits).zfill(digits)
def totp(secret_b32, t=None, step=30, digits=6, algo=hashlib.sha1): return hotp(secret_b32, int((time.time() if t is None else t) // step), digits, algo)
def verify(secret_b32, code, last_step=0, t=None, window=1, step=30):
    """Returns the accepted time step (so the caller can store it and refuse reuse) or None."""
    now = int((time.time() if t is None else t) // step); code = str(code).strip()
    if not (code.isdigit() and len(code) == 6): return None
    for s in range(now - window, now + window + 1):
        if s > last_step and hmac.compare_digest(hotp(secret_b32, s), code): return s
    return None
def otpauth_uri(secret, account, issuer="Tahsin"): return f"otpauth://totp/{issuer}:{account}?secret={secret}&issuer={issuer}&algorithm=SHA1&digits=6&period=30"
def recovery_codes(n=8): return [secrets.token_hex(5) for _ in range(n)]

class Limiter:
    """Sliding-window counter. check() returns (allowed, retry_after_seconds)."""
    def __init__(self): self.h = collections.defaultdict(collections.deque); self.lock = threading.Lock(); self.locked = {}
    def hit(self, key, limit, window, now=None):
        now = time.time() if now is None else now
        with self.lock:
            until = self.locked.get(key, 0)
            if until > now: return False, int(until - now) + 1
            q = self.h[key]
            while q and q[0] <= now - window: q.popleft()
            if len(q) >= limit: return False, int(q[0] + window - now) + 1
            q.append(now); return True, 0
    def locked_until(self, key): return self.locked.get(key, 0)
    def lock_out(self, key, seconds, now=None):
        with self.lock: self.locked[key] = (time.time() if now is None else now) + seconds
    def reset(self, key):
        with self.lock: self.h.pop(key, None); self.locked.pop(key, None)


class RedisLimiter:
    """Same interface as Limiter, state in Redis (shared across processes, survives app restarts). Sliding window in a sorted set, checked atomically by a Lua script."""
    LUA = """local now=tonumber(ARGV[1]); local window=tonumber(ARGV[2]); local limit=tonumber(ARGV[3])
local lk=redis.call('GET', KEYS[2]); if lk and tonumber(lk) > now then return {0, math.floor(tonumber(lk)-now)+1} end
redis.call('ZREMRANGEBYSCORE', KEYS[1], 0, now-window)
if redis.call('ZCARD', KEYS[1]) >= limit then local o=redis.call('ZRANGE', KEYS[1], 0, 0, 'WITHSCORES'); return {0, math.floor(tonumber(o[2])+window-now)+1} end
redis.call('ZADD', KEYS[1], now, ARGV[4]); redis.call('EXPIRE', KEYS[1], window+1); return {1, 0}"""
    def __init__(self, url, prefix="tahsin:rl:"):
        import redis; self.r = redis.Redis.from_url(url); self.p = prefix; self.r.ping(); self.script = self.r.register_script(self.LUA)
    def hit(self, key, limit, window, now=None):
        now = time.time() if now is None else now
        ok, ra = self.script(keys=[self.p + "h:" + key, self.p + "l:" + key], args=[now, window, limit, f"{now}-{os.urandom(4).hex()}"]); return bool(ok), int(ra)
    def locked_until(self, key):
        v = self.r.get(self.p + "l:" + key); return float(v) if v else 0
    def lock_out(self, key, seconds, now=None):
        until = (time.time() if now is None else now) + seconds; self.r.set(self.p + "l:" + key, until, ex=int(seconds) + 1)
    def reset(self, key): self.r.delete(self.p + "h:" + key, self.p + "l:" + key)
