#!/usr/bin/env python3
"""Export a FORSe case (case.db) into a graph JSON for the interactive timeline-map viewer.

Usage: export_graph.py <case-dir> <out.json> [--focus]

Output shape:
  meta   : case name, counts, time range
  lanes  : [{id, label, host}]   (vector per LogonSession, plus per-host and 'net'/'fs' lanes)
  nodes  : [{id, k, l, t, lane, f}]  f = finding ids touching the node (via its facts)
  edges  : [{s, d, r, h, t}]
  findings: [{id, sev, title, rule, attack, facts, t}]
"""
import json
import os
import sqlite3
import sys


def load(case_dir):
    db = sqlite3.connect(os.path.join(case_dir, "case.db"))
    db.row_factory = sqlite3.Row
    c = db.cursor()
    return db, c


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return 1
    case_dir, out_path = sys.argv[1], sys.argv[2]
    focus_only = "--focus" in sys.argv

    db, c = load(case_dir)

    ents = {r["id"]: dict(r) for r in c.execute("SELECT id, kind, key, label, host FROM entities")}
    edge_rows = [dict(r) for r in c.execute(
        "SELECT id, src, dst, relation, support, rule, confidence, hard, t_ns FROM edges")]
    finding_rows = [dict(r) for r in c.execute(
        "SELECT id, severity, title, attack, rule, facts, edges, t_ns FROM findings ORDER BY id")]
    vec_rows = [dict(r) for r in c.execute("SELECT id, label, host_id FROM vectors")]
    ve_rows = [dict(r) for r in c.execute("SELECT vector_id, entity_id FROM vector_entities")]
    fact_rows = {r["id"]: dict(r) for r in c.execute(
        "SELECT f.id, f.kind, f.locator, f.time_ns, e.sha256, e.path FROM facts f JOIN evidence e ON e.id=f.evidence_id")}

    # entity -> lane
    lane_of = {}
    for v in vec_rows:
        pass
    vec_by_ent = {}
    for ve in ve_rows:
        vec_by_ent.setdefault(ve["entity_id"], ve["vector_id"])

    lanes = []
    lane_index = {}

    def lane_id_for(name, label, host=None):
        if name in lane_index:
            return lane_index[name]
        i = len(lanes)
        lane_index[name] = i
        lanes.append({"id": i, "name": name, "label": label, "host": host})
        return i

    # Pre-create lanes: vectors that actually own entities (skip SYSTEM/0x3e7 noise? keep, but collapse)
    for v in vec_rows:
        lane_id_for("v:%d" % v["id"], v["label"], v["host_id"])

    # entity times from edges
    etime = {}
    for e in edge_rows:
        t = e["t_ns"]
        if t is None:
            continue
        for side in (e["src"], e["dst"]):
            cur = etime.get(side)
            if cur is None or t < cur:
                etime[side] = t

    # finding <-> entity via fact support of edges is indirect; use facts' entity keys when present
    # Build: finding -> facts; entity <- edge.support facts; also findings.facts
    fact_to_edges = {}
    for e in edge_rows:
        try:
            for fid in json.loads(e["support"] or "[]"):
                fact_to_edges.setdefault(fid, []).append(e)
        except Exception:
            pass

    node_findings = {}
    for f in finding_rows:
        try:
            fl = json.loads(f["facts"] or "[]")
        except Exception:
            fl = []
        for fid in fl:
            for e in fact_to_edges.get(fid, []):
                for side in (e["src"], e["dst"]):
                    node_findings.setdefault(side, set()).add(f["id"])

    # focus set: nodes touching findings + 1 hop
    focus_nodes = set(node_findings.keys())
    if focus_only:
        for e in edge_rows:
            if e["src"] in focus_nodes or e["dst"] in focus_nodes:
                focus_nodes.add(e["src"])
                focus_nodes.add(e["dst"])

    keep_edges = []
    used = set()
    for e in edge_rows:
        if focus_only and not (e["src"] in focus_nodes or e["dst"] in focus_nodes):
            continue
        keep_edges.append(e)
        used.add(e["src"])
        used.add(e["dst"])

    # assign lanes for kept nodes
    for nid in used:
        ent = ents.get(nid)
        if ent is None:
            continue
        vid = vec_by_ent.get(nid)
        if vid is not None:
            lane_of[nid] = lane_index["v:%d" % vid]
        elif ent["host"] is not None and ent["host"] in ents:
            hl = ents[ent["host"]]
            lane_of[nid] = lane_id_for("h:%d" % ent["host"], "host %s" % (hl["label"] or ""), ent["host"])
        else:
            lane_of[nid] = lane_id_for("misc", "network / filesystem")

    nodes = []
    for nid in used:
        ent = ents.get(nid)
        if ent is None:
            continue
        nodes.append({
            "id": nid,
            "k": ent["kind"],
            "l": ent["label"] or "",
            "t": etime.get(nid),
            "lane": lane_of.get(nid, 0),
            "f": sorted(node_findings.get(nid, [])),
            "key": ent["key"],
        })

    findings = [{
        "id": f["id"], "sev": f["severity"], "title": f["title"], "rule": f["rule"],
        "attack": f["attack"], "t": f["t_ns"],
        "facts": json.loads(f["facts"] or "[]"),
    } for f in finding_rows]

    # fact details for the inspector (limited set: facts referenced by findings + edges' support)
    need_facts = set()
    for f in findings:
        need_facts.update(f["facts"])
    for e in keep_edges:
        try:
            need_facts.update(json.loads(e["support"] or "[]"))
        except Exception:
            pass
    facts = {}
    for fid in list(need_facts)[:20000]:
        fr = fact_rows.get(fid)
        if fr:
            facts[str(fid)] = {
                "k": fr["kind"], "loc": fr["locator"], "t": fr["time_ns"],
                "sha": fr["sha256"][:12] if fr["sha256"] else "", "path": fr["path"],
            }

    out = {
        "meta": {
            "case": os.path.basename(os.path.abspath(case_dir)),
            "nodes": len(nodes), "edges": len(keep_edges), "findings": len(findings),
            "focus_only": focus_only,
        },
        "lanes": lanes,
        "nodes": nodes,
        "edges": [{"s": e["src"], "d": e["dst"], "r": e["relation"], "h": e["hard"],
                   "t": e["t_ns"], "sup": e["support"]} for e in keep_edges],
        "findings": findings,
        "facts": facts,
    }
    with open(out_path, "w") as fh:
        json.dump(out, fh, ensure_ascii=False)
    print("nodes=%d edges=%d lanes=%d findings=%d facts=%d -> %s" % (
        len(nodes), len(keep_edges), len(lanes), len(findings), len(facts), out_path))
    return 0


if __name__ == "__main__":
    sys.exit(main())
