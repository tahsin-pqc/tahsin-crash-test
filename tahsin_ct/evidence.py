"""Module 10: Evidence and Audit Engine. Append-only SQLite log, SHA-256 hash chain; JSON + PDF reports (technical and executive)."""
import sqlite3, json, hashlib, os, threading
from .model import now, sha256

def canon(o): return json.dumps(o, sort_keys=True, separators=(",", ":"), default=str)
GENESIS = "0" * 64
TYPES = ("source_import", "scenario_version", "test_config", "tool_version", "test_result", "finding", "approval", "decision", "retest", "benchmark", "plan_version")

class EvidenceLog:
    def __init__(self, path=":memory:"):
        self.path = path; self.lock = threading.RLock(); self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.execute("CREATE TABLE IF NOT EXISTS log(seq INTEGER PRIMARY KEY, ts TEXT, type TEXT, project TEXT, payload TEXT, prev_hash TEXT, hash TEXT)")
        self.db.executescript("CREATE TRIGGER IF NOT EXISTS no_update BEFORE UPDATE ON log BEGIN SELECT RAISE(ABORT,'evidence log is append-only'); END; CREATE TRIGGER IF NOT EXISTS no_delete BEFORE DELETE ON log BEGIN SELECT RAISE(ABORT,'evidence log is append-only'); END;")
    def head(self):
        r = self.db.execute("SELECT seq, hash FROM log ORDER BY seq DESC LIMIT 1").fetchone(); return {"seq": r[0], "hash": r[1]} if r else {"seq": 0, "hash": GENESIS}
    def append(self, type_, payload, project="default"):
        if type_ not in TYPES: raise ValueError(type_)
        with self.lock: return self._append(type_, payload, project)
    def _append(self, type_, payload, project):
        h = self.head(); ts = now(); body = canon({"ts": ts, "type": type_, "project": project, "payload": payload})
        hh = hashlib.sha256((h["hash"] + body).encode()).hexdigest()
        self.db.execute("INSERT INTO log(seq,ts,type,project,payload,prev_hash,hash) VALUES(?,?,?,?,?,?,?)", (h["seq"] + 1, ts, type_, project, canon(payload), h["hash"], hh)); self.db.commit(); return h["seq"] + 1, hh
    def entries(self, type_=None, project=None):
        q = "SELECT seq,ts,type,project,payload,prev_hash,hash FROM log WHERE 1=1" + (" AND type=?" if type_ else "") + (" AND project=?" if project else "") + " ORDER BY seq"
        a = [x for x in (type_, project) if x]
        return [{"seq": r[0], "ts": r[1], "type": r[2], "project": r[3], "payload": json.loads(r[4]), "prev_hash": r[5], "hash": r[6]} for r in self.db.execute(q, a)]
    def verify(self, anchored_head=None):
        """Recompute the chain. anchored_head = {'seq','hash'} saved earlier outside the log; detects tail truncation too."""
        prev = GENESIS; n = 0
        for e in self.entries():
            n += 1
            if e["seq"] != n: return {"ok": False, "error": f"sequence gap at {n}"}
            body = canon({"ts": e["ts"], "type": e["type"], "project": e["project"], "payload": e["payload"]})
            if e["prev_hash"] != prev or hashlib.sha256((prev + body).encode()).hexdigest() != e["hash"]: return {"ok": False, "error": f"hash mismatch at seq {e['seq']}"}
            prev = e["hash"]
        if anchored_head and (n < anchored_head["seq"] or (n >= anchored_head["seq"] and self.entry_hash(anchored_head["seq"]) != anchored_head["hash"])): return {"ok": False, "error": "log does not match anchored head (truncated or rewritten)"}
        return {"ok": True, "entries": n, "head": self.head()}
    def entry_hash(self, seq):
        r = self.db.execute("SELECT hash FROM log WHERE seq=?", (seq,)).fetchone(); return r[0] if r else None

def reports(log, project, inv, findings, plan, results, bench, out_dir, scenario_versions=None, sign=None):
    """sign = (key_dir, tool) to also write a signed manifest."""
    """Writes report.json (technical, full) and report_technical.pdf / report_executive.pdf. Returns paths and the evidence head hash they embed."""
    os.makedirs(out_dir, exist_ok=True); head = log.head(); ver = log.verify()
    tool_versions = sorted({r["tool_version"] for r in results})
    counts = {s: sum(1 for r in results if r["status"] == s) for s in ("PASS", "FAIL", "BLOCKED", "NOT_SUPPORTED", "NOT_TESTED", "INCONCLUSIVE")}
    sev = {s: sum(1 for f in findings if f.severity == s) for s in ("critical", "high", "medium", "low", "info")}
    tested_high = [f for f in findings if f.severity in ("critical", "high")]
    verdict = ("NOT READY: unresolved high-severity findings" if tested_high else "NOT SHOWN SAFE: no high findings, but lab tests do not prove production safety") if counts["PASS"] else "NO EVIDENCE: no test passed"
    doc = {"project": project, "generated_at": now(), "evidence_head": head, "chain_verified": ver, "tool_versions": tool_versions, "test_counts": counts, "finding_counts": sev, "verdict": verdict,
           "sources": inv.sources, "assets": [a.to_dict() for a in inv.assets.values()], "unsupported_components": inv.unsupported, "scenario_versions": scenario_versions or [], "results": results,
           "findings": [f.to_dict() for f in findings], "plan": plan, "benchmark": bench,
           "limitations": ["Lab tests on loopback with process-level isolation; not production.", "Timings include process start and are relative only.", "Effort and team assignments are default planning assumptions."]}
    jp = os.path.join(out_dir, "report.json"); json.dump(doc, open(jp, "w"), indent=1, default=str)
    out = {"json": jp, "doc": doc, **_pdfs(doc, out_dir)}
    if sign:
        from . import signing
        out["manifest"] = signing.sign_dir(out_dir, sign[0], ["report.json", "report_executive.pdf", "report_technical.pdf"], head, sign[1], tool_versions)
    return out

def _pdfs(doc, out):
    from reportlab.lib.pagesizes import A4; from reportlab.lib.styles import getSampleStyleSheet; from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak; from reportlab.lib import colors
    from xml.sax.saxutils import escape as E
    st = getSampleStyleSheet(); P = lambda t, s="BodyText": Paragraph(E(str(t)), st[s]); paths = {}
    def tbl(rows, widths=None):
        small = st["BodyText"].clone("small", fontSize=7.5, leading=9); n = len(rows[0]); widths = widths or [451 / n] * n; t = Table([[Paragraph(E(str(c)), small) for c in r] for r in rows], colWidths=widths, repeatRows=1); t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), .4, colors.grey), ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey), ("VALIGN", (0, 0), (-1, -1), "TOP")])); return t
    # executive
    s = [P("Tahsin Crash-Test Report: Executive Summary", "Title"), P(f"Project: {doc['project']}   Generated: {doc['generated_at']}"), Spacer(1, 10), P("Verdict", "Heading2"), P(doc["verdict"]), Spacer(1, 6),
         P("What was actually executed", "Heading2"), P(f"{doc['test_counts']['PASS']} tests passed, {doc['test_counts']['FAIL']} failed, {doc['test_counts']['NOT_SUPPORTED']} not supported, {doc['test_counts']['BLOCKED'] + doc['test_counts']['NOT_TESTED'] + doc['test_counts']['INCONCLUSIVE']} had no usable result. Tool versions: {', '.join(doc['tool_versions'])}."),
         P("Findings by severity", "Heading2"), tbl([["Severity", "Count"]] + [[k, v] for k, v in doc["finding_counts"].items()]), Spacer(1, 6), P("Top issues", "Heading2")]
    for f in [f for f in doc["findings"] if f["severity"] in ("critical", "high")][:6]: s.append(P(f"[{f['severity']}] ({f['evidence_class']}) {f['explanation']}"))
    s += [P("What this report does not show", "Heading2")] + [P("- " + l) for l in doc["limitations"]] + [P(f"Evidence chain head: {doc['evidence_head']['hash']} (entries: {doc['evidence_head']['seq']}); chain verified: {doc['chain_verified'].get('ok')}")]
    SimpleDocTemplate(os.path.join(out, "report_executive.pdf"), pagesize=A4).build(s); paths["executive_pdf"] = os.path.join(out, "report_executive.pdf")
    # technical
    s = [P("Tahsin Crash-Test Report: Technical", "Title"), P(f"Project {doc['project']}  |  {doc['generated_at']}  |  chain head {doc['evidence_head']['hash'][:16]}... seq {doc['evidence_head']['seq']}"), P("Sources (imported files and SHA-256)", "Heading2"),
         tbl([["ID", "File", "Format", "SHA-256"]] + [[v["id"], v["file"], v["format"], v["sha256"][:24] + "..."] for v in doc["sources"].values()]), P("Tests", "Heading2"),
         tbl([["Test", "Target", "Status", "Tool", "Executed", "Error", "Evidence sha"]] + [[r["test_id"], r["target_asset"], r["status"], r["tool_version"].split(" (")[0], r["executed_at"][:19], r["error"][:100], (r["evidence_ref"].get("sha256") or "")[:12]] for r in doc["results"]], [90, 55, 45, 55, 55, 100, 51]), P("Findings", "Heading2"),
         tbl([["ID", "Sev", "Class", "Explanation", "Remediation"]] + [[f["id"], f["severity"], f["evidence_class"] + (" (confirmed)" if f["confirmed"] else ""), f["explanation"], f["remediation"]] for f in doc["findings"]], [38, 44, 55, 170, 144])]
    if doc.get("benchmark"):
        s += [P("Benchmarks (relative only)", "Heading2"), P("Environment: " + json.dumps({k: doc["benchmark"]["environment"].get(k) for k in ("cpu_model", "cpus", "os", "library")}))]
        s.append(tbl([["Op", "median ms", "cpu ms", "rss MB", "fail"]] + [[r["op"], r["wall_ms"]["median"] if r["wall_ms"] else None, r["cpu_ms"]["median"] if r["cpu_ms"] else None, round(r["rss_kb_max"] / 1024, 1), r["failure_rate"]] for r in doc["benchmark"]["results"]]))
    if doc.get("plan"): s += [P("Plan", "Heading2"), tbl([["Task", "Team (suggested)", "Days", "Depends", "Status"]] + [[t["title"][:90], t["team"], t["effort_days"], ",".join(t["depends_on"])[:20], t["status"]] for t in doc["plan"]["tasks"]])]
    s += [P("Limitations", "Heading2")] + [P("- " + l) for l in doc["limitations"]]
    SimpleDocTemplate(os.path.join(out, "report_technical.pdf"), pagesize=A4).build(s); paths["technical_pdf"] = os.path.join(out, "report_technical.pdf")
    return paths
