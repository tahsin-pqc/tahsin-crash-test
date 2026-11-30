"""Module 8: Failure and Impact Analyzer. Every finding: severity, affected assets, evidence, explanation, remediation, evidence_class.
evidence_class: tested (executed test result) | static (read from imported data) | inferred (Tahsin heuristic) | theoretical (generic risk, not shown here) | unverified (assumption without evidence).
Only 'tested' and 'static' findings may be marked confirmed."""
import re, itertools
from dataclasses import dataclass, asdict, field
SEV = ("critical", "high", "medium", "low", "info"); CLASSES = ("tested", "static", "inferred", "theoretical", "unverified")

@dataclass
class Finding:
    id: str; category: str; severity: str; affected_assets: list; evidence: list; explanation: str; remediation: str; evidence_class: str; confirmed: bool = False
    def __post_init__(self):
        assert self.severity in SEV and self.evidence_class in CLASSES
        if not (self.affected_assets and self.explanation and self.remediation): raise ValueError("finding incomplete")
        if not self.evidence: raise ValueError("finding needs evidence references (use the source/missing-evidence marker)")
        if self.confirmed and self.evidence_class not in ("tested", "static"): raise ValueError("only tested/static findings can be confirmed")
    def to_dict(self): return asdict(self)

def analyze(inv, graph, scenario, results, version_floor=(3, 5, 0)):
    """results: list of TestResult dicts. Returns list[Finding]."""
    F = []; n = itertools.count(1); nid = lambda: f"F{next(n):03d}"
    byname = {}
    for r in results: byname.setdefault(r["name"], []).append(r)
    ev = lambda r: {"test_id": r["test_id"], "evidence_sha256": r["evidence_ref"].get("sha256"), "tool_version": r["tool_version"]}
    for r in results:
        st = r["status"]
        if st == "FAIL":
            F.append(Finding(nid(), "test_failure", "high", [r["target_asset"]], [ev(r)], f"Test {r['name']} failed on {r['tool_version']}: {r['error']}", "Do not deploy this configuration. Fix the cause shown in the diagnostics (group/algorithm support on both ends) and re-run the test.", "tested", True))
        elif st == "NOT_SUPPORTED":
            F.append(Finding(nid(), "unsupported_algorithm", "high", [r["target_asset"]], [ev(r)], f"{r['target_asset']} is not supported by {r['tool_version']}.", "Upgrade the library/runtime to a version that provides the algorithm (OpenSSL >= 3.5.0 for ML-KEM/ML-DSA) or choose another algorithm.", "tested", True))
        elif st in ("BLOCKED", "NOT_TESTED", "INCONCLUSIVE"):
            F.append(Finding(nid(), "missing_evidence", "medium", [r["target_asset"]], [ev(r)], f"Test {r['name']} has no usable result ({st}): {r['error']}. Nothing can be said about this area.", "Provide the missing prerequisite (server, HSM, tool) and re-run; until then treat this area as unverified.", "unverified", False))
        elif st == "PASS":
            sz = (r.get("details") or {}).get("sizes_bytes") or {}
            ch = sz.get("client_hello"); cert = sz.get("certificate")
            if ch and ch > 1400:
                F.append(Finding(nid(), "message_size", "low", [r["target_asset"]], [ev(r)], f"Measured ClientHello is {ch} bytes (this test passed on loopback). On real networks, a message near or above one 1500-byte MTU packet can be split; some middleboxes mishandle that. Whether it fails in the target network is not shown by this test.", "Test through the actual network path (firewalls, load balancers, proxies) before rollout.", "theoretical", False))
            if cert and cert > 4000:
                F.append(Finding(nid(), "message_size", "low", [r["target_asset"]], [ev(r)], f"Measured Certificate message is {cert} bytes versus a few hundred for ECDSA P-256 (loopback test passed). Larger handshakes add round-trips on slow links; impact on the target environment is not measured.", "Measure on the real link; consider certificate chain size limits in clients and devices.", "theoretical", False))
    # library limitations from static inventory (declared versions)
    libs = {}
    for a in inv.assets.values():
        if a.kind == "library":
            libs.setdefault(a.name.lower(), []).append(a)
            m = re.match(r"(\d+)\.(\d+)(?:\.(\d+))?", str(a.params.get("version") or ""))
            if "openssl" in a.name.lower() and m:
                v = tuple(int(x or 0) for x in m.groups())
                if v < version_floor:
                    F.append(Finding(nid(), "library_limitation", "high", [a.id], [{"source": a.provenance[0].source_file, "sha256": a.provenance[0].source_sha256, "locator": a.provenance[0].locator}], f"Imported inventory declares {a.name} {a.params['version']}; ML-KEM/ML-DSA need OpenSSL >= {'.'.join(map(str, version_floor))}. (Static data from the inventory; not executed.)", "Upgrade OpenSSL (or the container/base image carrying it) and re-run compatibility tests.", "static", True))
    for name, lst in libs.items():
        vs = {str(a.params.get("version")) for a in lst if re.match(r"\d", str(a.params.get("version") or ""))}  # placeholder versions like "latest" are not comparable
        if len(vs) > 1: F.append(Finding(nid(), "dependency_conflict", "medium", [a.id for a in lst if re.match(r"\d", str(a.params.get("version") or ""))], [{"source": "inventory", "versions": sorted(vs)}], f"Multiple versions of {name} are declared: {sorted(vs)}. Different components may behave differently during migration.", "Consolidate to one version or test each version separately.", "static", True))
    # unknown dependencies, shared points, inferred links
    for u in graph.unknowns():
        F.append(Finding(nid(), "unverified_assumption", "medium", [u["id"]], [{"source": "graph", "note": u["note"] or "unknown dependency"}], f"'{u['name']}' is depended on by {u['depended_by']} but is not identified. Impact of the migration on it is unknown.", "Identify the dependency (owner, algorithm, version) and add it to the inventory.", "unverified", False))
    for s in graph.shared_dependencies():
        a = inv.assets.get(s["asset"])
        if a and a.purpose in ("signature", "key_establishment"):
            F.append(Finding(nid(), "shared_failure_point", "medium", [s["asset"]], [{"source": "graph", "dependents": s["dependents"]}], f"{a.name} is used by {s['dependents']} dependents in the graph; a failed migration of it affects all of them (some links may be inferred).", "Migrate and test this asset first; stage dependents behind it.", "inferred", False))
    for a in inv.assets.values():
        if a.status == "inferred" and a.purpose in ("signature", "key_establishment"):
            F.append(Finding(nid(), "unverified_assumption", "low", [a.id], [{"source": a.provenance[0].source_file, "locator": a.provenance[0].locator}], f"{a.name} was classified (purpose={a.purpose}) by Tahsin, not stated by the source.", "Confirm the algorithm purpose with the system owner.", "inferred", False))
    # scenario level: tested coverage
    if scenario:
        ok_hs = [r for r in byname.get("tls_handshake", []) if r["status"] == "PASS"]
        if not ok_hs:
            F.append(Finding(nid(), "missing_evidence", "high", ["scenario:" + scenario.get("name", "?")], [{"source": "results", "note": "no passing TLS handshake test"}], "No passing handshake test exists for this scenario, so the migration cannot be called safe.", "Run the compatibility tests for the target configuration.", "unverified", False))
        for w in ([] if not scenario.get("changes") else [c for c in scenario["changes"] if str(c.get("protocol", "")).upper().startswith("TLS1.3") and str(c.get("from", "")).upper().startswith("RSA")]):
            F.append(Finding(nid(), "protocol_combination", "info", ["scenario:" + scenario.get("name", "?")], [{"source": "scenario", "change": w}], "RSA key exchange does not exist in TLS 1.3; the baseline for this scenario is an ECDHE group, so a before/after comparison against RSA is not a TLS 1.3 comparison.", "Use X25519 vs X25519MLKEM768 as baseline/target for TLS 1.3, or test RSA key transport only in TLS 1.2.", "static", True))
    return F
