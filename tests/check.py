#!/usr/bin/env python3
"""FORSe real-corpus regression: metric collection + snapshot checks.

Usage:
  check.py collect --scenario NAME --case CASEDIR [--out FILE]   # print metrics JSON
  check.py check   --scenario NAME --case CASEDIR --snapshot F   # exit 0/1
  check.py update  --scenario NAME --case CASEDIR --snapshot F   # refresh stored metrics

Snapshot format:
{
  "scenario": "...",
  "checks": {"metric": {"op": "exact|gte|lte|approx_pct", "value": N,
                        "pct": <for approx_pct>, "desc": "..."}},
  "metrics": { ...last collected... }
}

Ops:
  exact      actual == expected
  gte        actual >= expected
  lte        actual <= expected
  approx_pct |actual-expected|/expected*100 <= pct
"""
import argparse
import json
import os
import re
import sqlite3
import sys


def facts_count(db, where, args=()):
    return db.execute("SELECT COUNT(*) FROM facts WHERE " + where, args).fetchone()[0]


def attrs_has(db, kind, pat):
    return db.execute(
        "SELECT COUNT(*) FROM facts WHERE kind = ? AND attrs LIKE ?", (kind, "%" + pat + "%")
    ).fetchone()[0]


def findings_list(db):
    return db.execute("SELECT severity, title, rule, facts FROM findings").fetchall()


def is_corr(rule):
    return rule.startswith("corr.")


def is_sigma(rule):
    # sigma findings are stored as "sigma@0.1.0/<rule_name>"
    return "/sigma" in rule or rule.startswith("sigma")


def facts_by_kind(db):
    return {r["kind"]: r["c"] for r in
            db.execute("SELECT kind, COUNT(*) c FROM facts GROUP BY kind")}


def collect(scenario, case):
    db = sqlite3.connect(os.path.join(case, "case.db"))
    db.row_factory = sqlite3.Row
    m = {}
    if scenario == "szechuan-mem":
        m["procs"] = facts_count(db, "kind = 'mem.win.pslist'")
        m["facts_cmdline"] = facts_count(db, "kind = 'mem.win.cmdline'")
        m["facts_netscan"] = facts_count(db, "kind = 'mem.win.netscan'")
        m["facts_vad"] = facts_count(db, "kind = 'mem.win.vad'")
        # full C2 flow fact: 10.42.85.10:62613 -> 203.78.103.109:443 ESTABLISHED
        m["c2_coreupdate_flow"] = attrs_has(
            db, "mem.win.netscan",
            '"laddr":"10.42.85.10","lport":62613,"raddr":"203.78.103.109","rport":443,"state":"ESTABLISHED"')
        # loopback DNS listener 127.0.0.1:53
        m["dns_loopback_53"] = attrs_has(
            db, "mem.win.netscan", '"laddr":"127.0.0.1","lport":53')
        # malfind-style candidates: private, PAGE_EXECUTE_READWRITE, commit > 0
        m["malfind_candidates"] = facts_count(
            db,
            "kind='mem.win.vad' AND attrs LIKE '%\"private\":1%' "
            "AND attrs LIKE '%PAGE_EXECUTE_READWRITE%' AND attrs NOT LIKE '%\"commit\":0%'")
        m["findings_mem_injected_vad"] = sum(
            1 for f in findings_list(db) if f[2] == "corr.mem_injected_vad")
        pids = set()
        for f in findings_list(db):
            if f[2] == "corr.mem_injected_vad":
                mt = re.search(r"pid (\d+)", f[1])
                if mt:
                    pids.add(int(mt.group(1)))
        m["injected_pids"] = sorted(pids)
    elif scenario == "szechuan-e01":
        m["facts_total"] = db.execute("SELECT COUNT(*) FROM facts").fetchone()[0]
        m["facts_by_kind"] = facts_by_kind(db)
        m["facts_evtx_4624"] = m["facts_by_kind"].get("win.evtx.4624", 0)
        m["facts_shimcache"] = m["facts_by_kind"].get("win.reg.shimcache", 0)
        m["facts_lnk"] = m["facts_by_kind"].get("win.lnk.entry", 0)
        m["facts_usn"] = m["facts_by_kind"].get("win.usn.file", 0)
        m["facts_reg_service"] = m["facts_by_kind"].get("win.reg.service", 0)
        m["findings_reg_run_key_coreupdate"] = 0
        m["findings_usn_service_link_coreupdater"] = 0
        for f in findings_list(db):
            blob = f[1] + " " + f[3]
            if f[2] == "corr.reg_run_key_suspicious" and "coreupdate" in blob.lower():
                m["findings_reg_run_key_coreupdate"] += 1
            if f[2] == "corr.usn_service_link" and "coreupdater" in blob.lower():
                m["findings_usn_service_link_coreupdater"] += 1
    elif scenario == "sigma-oracle":
        m["facts_total"] = db.execute("SELECT COUNT(*) FROM facts").fetchone()[0]
        m["facts_by_kind"] = facts_by_kind(db)
        m["facts_evtx_1102"] = m["facts_by_kind"].get("win.evtx.1102", 0)
        m["facts_evtx_4624"] = m["facts_by_kind"].get("win.evtx.4624", 0)
        m["facts_evtx_4732"] = m["facts_by_kind"].get("win.evtx.4732", 0)
        fl = findings_list(db)
        m["findings_corr"] = sum(1 for f in fl if is_corr(f[2]))
        m["findings_sigma"] = sum(1 for f in fl if is_sigma(f[2]))
        m["findings_by_rule"] = {}
        for f in fl:
            m["findings_by_rule"][f[2]] = m["findings_by_rule"].get(f[2], 0) + 1
    elif scenario == "linux-ext4":
        m["facts_ssh"] = facts_count(db, "kind = 'linux.auth.ssh'")
        m["facts_passwd"] = facts_count(db, "kind = 'linux.passwd.entry'")
        m["findings_bruteforce_medium"] = sum(
            1 for f in findings_list(db)
            if f[2] == "corr.linux_ssh_bruteforce" and f[0] == "medium")
        m["findings_extra_uid0_high"] = sum(
            1 for f in findings_list(db)
            if f[2] == "corr.linux_extra_uid0" and f[0] == "high")
    elif scenario == "pcap-case001":
        m["facts_flow"] = facts_count(db, "kind = 'net.flow'")
        m["facts_dns"] = facts_count(db, "kind = 'net.dns'")
        m["facts_tls_hello"] = facts_count(db, "kind = 'pcap.tls.client_hello'")
    elif scenario == "dc-ntfs":
        m["evidence_registered"] = db.execute("SELECT COUNT(*) FROM evidence").fetchone()[0]
        m["facts_total"] = db.execute("SELECT COUNT(*) FROM facts").fetchone()[0]
        m["facts_by_kind"] = facts_by_kind(db)
        m["coverage_ntfs_error"] = db.execute(
            "SELECT COUNT(*) FROM coverage WHERE status = 'error'").fetchone()[0]
        m["coverage_ntfs_ok"] = db.execute(
            "SELECT COUNT(*) FROM coverage WHERE status = 'ok' AND detail LIKE '%ntfs_volumes=1%'").fetchone()[0]
    elif scenario == "kitchen-sink":
        m["facts_total"] = db.execute("SELECT COUNT(*) FROM facts").fetchone()[0]
        m["evidence_formats"] = db.execute(
            "SELECT COUNT(DISTINCT format) FROM evidence").fetchone()[0]
        m["evidence_hosts"] = db.execute(
            "SELECT COUNT(DISTINCT host_hint) FROM evidence "
            "WHERE host_hint IS NOT NULL AND host_hint != ''").fetchone()[0]
        fk = facts_by_kind(db)
        m["facts_evtx_4624"] = fk.get("win.evtx.4624", 0)
        m["facts_usn"] = fk.get("win.usn.file", 0)
        m["facts_lnk"] = fk.get("win.lnk.entry", 0)
        m["facts_prefetch"] = fk.get("win.prefetch.run", 0)
        m["facts_pcap_flow"] = fk.get("net.flow", 0)
        m["facts_mem_pslist"] = fk.get("mem.win.pslist", 0)
        m["facts_mem_netscan"] = fk.get("mem.win.netscan", 0)
        m["facts_mem_vad"] = fk.get("mem.win.vad", 0)
        m["facts_linux_ssh"] = fk.get("linux.auth.ssh", 0)
        m["facts_linux_passwd"] = fk.get("linux.passwd.entry", 0)
        m["facts_autoruns"] = fk.get("win.autoruns.entry", 0)
        fl = findings_list(db)
        # host attribution: findings reference fact ids -> facts carry host in attrs
        fact_host = {}
        for f in fl:
            for fid in json.loads(f[3] or "[]"):
                if fid not in fact_host:
                    row = db.execute(
                        "SELECT attrs FROM facts WHERE id = ?", (fid,)).fetchone()
                    if row:
                        try:
                            fact_host[fid] = json.loads(row[0]).get("host", "")
                        except (ValueError, TypeError):
                            fact_host[fid] = ""
        m["findings_total"] = len(fl)
        m["findings_coreupdate_dc01"] = sum(
            1 for f in fl
            if "coreupdate" in (f[1] + " " + f[3]).lower()
            and any(fact_host.get(i) == "CITADEL-DC01"
                    for i in json.loads(f[3] or "[]")))
        m["findings_mem_injected_vad"] = sum(1 for f in fl if f[2] == "corr.mem_injected_vad")
        m["findings_linux"] = sum(
            1 for f in fl if f[2] in ("corr.linux_ssh_bruteforce", "corr.linux_extra_uid0"))
        m["findings_desktop"] = sum(
            1 for f in fl
            if any(fact_host.get(i) == "DESKTOP-SDN1RPT"
                   for i in json.loads(f[3] or "[]")))
        m["findings_sigma"] = sum(1 for f in fl if is_sigma(f[2]))
        m["findings_autoruns"] = sum(1 for f in fl if f[2] == "corr.autoruns_suspicious")
        m["vectors"] = db.execute("SELECT COUNT(*) FROM vectors").fetchone()[0]
        # report + graph artifacts written next to the case db
        m["report_html_ok"] = 0
        try:
            html = open(os.path.join(case, "report.html"), encoding="utf-8",
                        errors="replace").read()
            if "Timeline" in html and "Findings" in html:
                m["report_html_ok"] = 1
        except OSError:
            pass
        m["graph_nodes"] = 0
        try:
            g = json.load(open(os.path.join(case, "graph.json"), encoding="utf-8"))
            m["graph_nodes"] = len(g.get("nodes", []))
        except (OSError, ValueError):
            pass
    else:
        raise SystemExit("unknown scenario: " + scenario)
    db.close()
    return m


OPS = {
    "exact": lambda a, e, p: a == e,
    "gte": lambda a, e, p: a >= e,
    "lte": lambda a, e, p: a <= e,
    "approx_pct": lambda a, e, p: (abs(a - e) / max(e, 1)) * 100.0 <= p,
}


def do_check(snapshot, metrics):
    fails = []
    for name, chk in snapshot["checks"].items():
        op = chk["op"]
        expected = chk["value"]
        if name not in metrics:
            print(f"  [FAIL] {name}: metric missing from collection")
            fails.append(name)
            continue
        actual = metrics[name]
        ok = OPS[op](actual, expected, chk.get("pct", 0))
        status = "PASS" if ok else "FAIL"
        print(f"  [{status}] {name}: actual={actual} op={op} expected={expected}")
        if not ok:
            fails.append(name)
    return fails


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["collect", "check", "update"])
    ap.add_argument("--scenario", required=True)
    ap.add_argument("--case", required=True)
    ap.add_argument("--snapshot")
    ap.add_argument("--out")
    a = ap.parse_args()

    m = collect(a.scenario, a.case)
    if a.cmd == "collect":
        if a.out and a.out != "-":
            with open(a.out, "w") as f:
                json.dump(m, f, indent=2, sort_keys=True)
        else:
            print(json.dumps(m, indent=2, sort_keys=True))
        return 0

    with open(a.snapshot) as f:
        snap = json.load(f)
    if a.cmd == "update":
        snap["metrics"] = m
        with open(a.snapshot, "w") as f:
            json.dump(snap, f, indent=2, sort_keys=True)
        print(f"  [update] {a.snapshot} metrics refreshed")
        return 0

    fails = do_check(snap, m)
    if fails:
        print(f"  FAILED checks: {', '.join(fails)}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
