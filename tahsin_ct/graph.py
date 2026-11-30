"""Module 4: Cryptographic Dependency Mapper (NetworkX). Every edge carries source + confidence; unknowns are explicit nodes."""
import networkx as nx
from .model import now

class DepGraph:
    def __init__(self, inv):
        self.g = nx.MultiDiGraph(); self.inv = inv
        for a in inv.assets.values(): self.g.add_node(a.id, kind=a.kind, name=a.name, purpose=a.purpose, status=a.status, unknown=False)
    def add_edge(self, u, v, relation, source, confidence, basis):
        """basis: 'declared' (stated by a source) or 'inferred' (Tahsin heuristic). Edge without a source is rejected."""
        if not source: raise ValueError("edge requires a source")
        if basis not in ("declared", "inferred"): raise ValueError("basis must be declared|inferred")
        for n in (u, v):
            if n not in self.g: raise KeyError(f"unknown node {n}")
        self.g.add_edge(u, v, relation=relation, source=source, confidence=confidence, basis=basis)
    def add_unknown(self, label, depended_by, source, note=""):
        """Explicit unknown dependency node ('something we know exists but cannot identify')."""
        uid = "UNKNOWN:" + label
        if uid not in self.g: self.g.add_node(uid, kind="unknown", name=label, purpose="unknown", status="unknown", unknown=True, note=note)
        self.add_edge(depended_by, uid, "depends_on", source, 0.0, "inferred")
        return uid
    def build(self):
        inv = self.inv
        for dp in inv.declared_deps:  # from CycloneDX dependencies[] (declared)
            u = inv.refs.get((dp["source_id"], dp["from"])); v = inv.refs.get((dp["source_id"], dp["to"]))
            if u and v: self.add_edge(u, v, "depends_on", f"{dp['source_id']}:dependencies", 0.9, "declared")
            elif u and not v: self.add_unknown(dp["to"], u, f"{dp['source_id']}:dependencies", "referenced ref not present as a component")
        for a in inv.assets.values():  # certificate -> algorithm refs (declared in CBOM raw)
            cp = (a.raw or {}).get("cryptoProperties") or {}
            cprops = cp.get("certificateProperties") or {}
            for k in ("signatureAlgorithmRef", "subjectPublicKeyRef"):
                ref = cprops.get(k)
                if ref:
                    sid = a.provenance[0].source_id; t = inv.refs.get((sid, ref))
                    if t: self.add_edge(a.id, t, "uses", f"{sid}:{k}", 0.9, "declared")
                    else: self.add_unknown(ref, a.id, f"{sid}:{k}", "dangling reference")
        for (u, v, rel, src, conf, basis) in inv.manual_edges: self.add_edge(u, v, rel, src, conf, basis)
        # heuristic (inferred, low confidence): a protocol in the same source uses key-establishment/signature algorithms from that source
        for p in [a for a in inv.assets.values() if a.kind == "protocol" and a.params.get("type") in ("tls", "TLS") or (a.kind == "protocol" and a.name == "TLS")]:
            psrc = {pv.source_id for pv in p.provenance}
            for a in inv.assets.values():
                if a.kind == "algorithm" and a.purpose in ("key_establishment", "signature") and psrc & {pv.source_id for pv in a.provenance} and not self.g.has_edge(p.id, a.id):
                    self.add_edge(p.id, a.id, "uses", "heuristic:same-source", 0.4, "inferred")
        return self
    def impact(self, asset_id):
        """Assets that (transitively) depend on asset_id = what is affected if it changes. Each with the path's weakest confidence and whether any hop is inferred."""
        if asset_id not in self.g: raise KeyError(asset_id)
        res = []
        for anc in nx.ancestors(self.g, asset_id):
            best = None
            for path in nx.all_simple_paths(self.g, anc, asset_id):
                confs = []; inferred = False
                for x, y in zip(path, path[1:]):
                    e = max(self.g.get_edge_data(x, y).values(), key=lambda d: d["confidence"]); confs.append(e["confidence"]); inferred |= e["basis"] == "inferred"
                cand = {"asset": anc, "name": self.g.nodes[anc]["name"], "path": path, "min_confidence": min(confs), "any_inferred_hop": inferred}
                if best is None or cand["min_confidence"] > best["min_confidence"]: best = cand
            res.append(best)
        return sorted(res, key=lambda r: -r["min_confidence"])
    def unknowns(self): return [{"id": n, "name": d["name"], "depended_by": [self.g.nodes[u]["name"] for u, _ in self.g.in_edges(n)], "note": d.get("note", "")} for n, d in self.g.nodes(data=True) if d.get("unknown")]
    def shared_dependencies(self):
        return [{"asset": n, "name": d["name"], "dependents": self.g.in_degree(n)} for n, d in self.g.nodes(data=True) if self.g.in_degree(n) >= 2 and not d.get("unknown")]
    def export(self):
        return {"nodes": [{"id": n, **d} for n, d in self.g.nodes(data=True)], "edges": [{"from": u, "to": v, **d} for u, v, d in self.g.edges(data=True)]}
