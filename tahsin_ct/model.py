"""Common internal model (spec 3). Stdlib only."""
from dataclasses import dataclass, field, asdict
import hashlib, json, datetime

KINDS = ("algorithm","certificate","protocol","library","application","service","hsm","external","key_material_ref","unclassified")
PURPOSES = ("key_establishment","signature","encryption","hash","kdf","mac","rng","unknown")
CONF = ("confirmed","inferred")  # confirmed = stated by the source; inferred = derived by Tahsin

def now(): return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
def sha256(b: bytes) -> str: return hashlib.sha256(b).hexdigest()

@dataclass
class Provenance:
    source_id: str          # id of the imported source record
    source_file: str
    source_sha256: str
    source_format: str
    locator: str            # e.g. components[3] / line 12
    discovered_at: str = field(default_factory=now)

@dataclass
class Asset:
    id: str                 # stable id from normalized key
    kind: str
    name: str
    purpose: str = "unknown"
    params: dict = field(default_factory=dict)   # e.g. {"curve":"x25519","bits":2048}
    status: str = "confirmed"        # confirmed | inferred
    confidence: float = 1.0          # 0..1 as assigned by importer, see discovery.CONFIDENCE
    provenance: list = field(default_factory=list)  # list[Provenance] (dedup merges)
    raw: dict = field(default_factory=dict)         # original source record, preserved
    def to_dict(self): return asdict(self)

def asset_key(kind, name, params):
    n = (name or "").strip().lower().replace("_","-").replace(" ","")
    p = json.dumps({k: str(v).lower() for k, v in sorted((params or {}).items()) if v not in (None, "")}, sort_keys=True)
    return hashlib.sha1(f"{kind}|{n}|{p}".encode()).hexdigest()[:12]
