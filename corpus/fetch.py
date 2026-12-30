#!/usr/bin/env python3
"""Fetch the FORSe test corpus into FORSE_CORPUS (default /srv/forse-corpus).

Resumable: uses `curl -C -` into a .part file, renames on completion, verifies size and
sha256 (when present in the manifest). Git entries are cloned shallowly.
"""
import csv
import hashlib
import os
import subprocess
import sys
import time

ROOT = os.environ.get("FORSE_CORPUS", "/srv/forse-corpus")
MAN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "manifest.tsv")
LOG = os.path.join(ROOT, "fetch.log")


def log(msg: str) -> None:
    line = f"[{time.strftime('%H:%M:%S')}] {msg}"
    print(line, flush=True)
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    os.makedirs(ROOT, exist_ok=True)
    with open(MAN, newline="", encoding="utf-8") as f:
        rows = [r for r in csv.DictReader(f, delimiter="\t") if r.get("id")]
    only = set(sys.argv[1:])  # optional id filters
    for r in rows:
        rid = r["id"]
        if only and rid not in only:
            continue
        url = r["url"]
        dst = os.path.join(ROOT, r["path"])
        size = int(r["bytes"] or 0)
        want_sha = (r.get("sha256") or "").strip()
        os.makedirs(os.path.dirname(dst), exist_ok=True)

        if url.endswith(".git"):
            if os.path.isdir(dst):
                log(f"skip git {rid}")
                continue
            log(f"clone {rid} -> {dst}")
            subprocess.run(["git", "clone", "--depth", "1", "-q", url, dst], check=False)
            continue

        if os.path.exists(dst):
            ok = (size == 0 or os.path.getsize(dst) == size)
            if ok and want_sha and sha256_file(dst) != want_sha:
                ok = False
            if ok:
                log(f"skip {rid} (present, {os.path.getsize(dst)} bytes)")
                continue
            log(f"refetch {rid} (existing file mismatch)")

        part = dst + ".part"
        log(f"get {rid} ({size/1e6:.1f} MB) {url}")
        rc = subprocess.run(
            ["curl", "-fsSL", "-C", "-", "--retry", "6", "--retry-delay", "5",
             "--connect-timeout", "30", "-o", part, url]
        ).returncode
        if rc != 0:
            log(f"FAIL {rid} curl rc={rc} (will resume next run)")
            continue
        got = os.path.getsize(part)
        if size and got != size:
            log(f"WARN {rid} size {got} != {size}; keeping .part for resume")
            continue
        if want_sha:
            s = sha256_file(part)
            if s != want_sha:
                log(f"FAIL {rid} sha256 mismatch {s[:16]} != {want_sha[:16]}")
                continue
        os.replace(part, dst)
        log(f"ok {rid} ({got} bytes)")
    log("done")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
