#!/usr/bin/env python3
# @name: funding-graph-cluster
# @description: Load a funded_address/funding_source/times_funded CSV into SQLite and cluster wallets by shared funder. High-fan-out sources (exchanges, bridges) are excluded BEFORE clustering because a funder paying thousands of addresses is infrastructure, not a shared operator - including it collapses the graph into one component. Reports fan-out and cluster-size distributions against a stated prior. Gotcha: union the funded addresses only, never the source itself.
# @tags: blockchain, clustering, sybil, funding-graph, union-find, sqlite, airdrop

import argparse
import csv
import os
import re
import sqlite3
import sys
from collections import Counter, defaultdict

EVM_RE = re.compile(r"0x[0-9a-fA-F]{40}")
# Address shapes we will MEET and cannot read here. Counted, never folded into "malformed".
OTHER = [
    (re.compile(r"G[A-Z2-7]{55}"), "stellar_account"),
    (re.compile(r"C[A-Z2-7]{55}"), "stellar_contract"),
    (re.compile(r"M[A-Z2-7]{68}"), "stellar_muxed"),
    (re.compile(r"[1-9A-HJ-NP-Za-km-z]{32,44}"), "base58"),
]


def detect_delim(sample: str) -> str:
    """Your data may arrive tab-separated. Pick the delimiter that actually appears in the header."""
    first = sample.splitlines()[0] if sample else ""
    counts = {d: first.count(d) for d in (",", "\t", ";", "|")}
    best = max(counts, key=counts.get)
    return best if counts[best] > 0 else ","


# ---------------------------------------------------------------- union-find

class DSU:
    def __init__(self):
        self.p = {}

    def find(self, x):
        self.p.setdefault(x, x)
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]
            x = self.p[x]
        return x

    def union(self, a, b):
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.p[rb] = ra


# ---------------------------------------------------------------- db

def open_db(path):
    con = sqlite3.connect(path)
    con.execute("""CREATE TABLE IF NOT EXISTS funding(
        funded_addr TEXT, source TEXT, times_funded INTEGER,
        PRIMARY KEY (funded_addr, source))""")
    con.execute("""CREATE TABLE IF NOT EXISTS funding_stats(
        k TEXT PRIMARY KEY, v TEXT)""")
    return con


# ---------------------------------------------------------------- load

def load(csv_path, db_path):
    con = open_db(db_path)
    rows, bad, seen = [], Counter(), set()
    n_raw = 0
    with open(csv_path, newline="", encoding="utf-8-sig") as f:
        sample = f.read(65536)
        f.seek(0)
        delim = detect_delim(sample)
        print(f"delimiter: {('TAB' if delim == chr(9) else delim)!r}")
        rd = csv.DictReader(f, delimiter=delim)
        need = {"funded_address", "funding_source", "times_funded"}
        missing = need - set(rd.fieldnames or [])
        if missing:
            print(f"FAIL: CSV missing columns {sorted(missing)}; found {rd.fieldnames}", file=sys.stderr)
            return 2
        for r in rd:
            n_raw += 1
            raw_fa = (r["funded_address"] or "").strip()
            fa = raw_fa.lower()          # normalise for storage, but classify on the RAW token:
                                         # lowercasing destroys the case-sensitive Stellar shapes
            src = (r["funding_source"] or "").strip()
            tf = (r["times_funded"] or "").strip()
            if not EVM_RE.fullmatch(raw_fa):
                kind = next((n for pat, n in OTHER if pat.fullmatch(raw_fa)), None)
                bad[f"funded_address_{kind}" if kind else "funded_address_malformed"] += 1
                continue
            if not src:
                bad["empty_source"] += 1
                continue
            try:
                t = int(float(tf))
            except ValueError:
                t = 1
                bad["times_funded_not_int_defaulted_1"] += 1
            key = (fa, src.lower() if EVM_RE.fullmatch(src) else src)
            if key in seen:
                bad["duplicate_pair"] += 1
                continue
            seen.add(key)
            rows.append((key[0], key[1], t))

    con.executemany("INSERT OR REPLACE INTO funding VALUES (?,?,?)", rows)
    con.execute("INSERT OR REPLACE INTO funding_stats VALUES ('loaded_rows',?)", (str(len(rows)),))
    con.execute("INSERT OR REPLACE INTO funding_stats VALUES ('raw_rows',?)", (str(n_raw),))
    con.commit()
    con.close()

    print(f"loaded: raw={n_raw} kept={len(rows)} dropped={sum(bad.values())}")
    for k, v in sorted(bad.items()):
        print(f"  dropped {k}={v}")
    return 0


# ---------------------------------------------------------------- report

def report(db_path, exclude_fanout):
    con = open_db(db_path)
    rows = con.execute("SELECT funded_addr, source, times_funded FROM funding").fetchall()
    con.close()
    if not rows:
        print("FAIL: funding table is empty - run `load` first", file=sys.stderr)
        return 2

    funded = {r[0] for r in rows}
    by_source = defaultdict(set)
    for fa, src, _ in rows:
        by_source[src].add(fa)

    fan = {s: len(v) for s, v in by_source.items()}
    buckets = Counter()
    for s, k in fan.items():
        buckets["1" if k == 1 else "2-5" if k <= 5 else "6-20" if k <= 20
                else "21-100" if k <= 100 else "101+"] += 1

    addr_sources = sum(1 for s in by_source if EVM_RE.fullmatch(s))
    label_sources = len(by_source) - addr_sources
    total_fundings = sum(t for _, _, t in rows)

    print(f"rows={len(rows)}  distinct funded_address={len(funded)}  distinct sources={len(by_source)}")
    print(f"funding events (sum times_funded)={total_fundings}")
    print(f"sources that are addresses={addr_sources}  label-like sources={label_sources}")
    print("fan-out  " + "  ".join(f"{b}={buckets.get(b,0)}" for b in ("1", "2-5", "6-20", "21-100", "101+")))
    biggest = max(fan.values())
    print(f"largest single-source fan-out={biggest}  (a funder this large is infrastructure, not an operator)")

    dsu = DSU()
    for fa in funded:
        dsu.find(fa)
    used = excluded = 0
    for src, addrs in by_source.items():
        if len(addrs) < 2:
            continue
        if len(addrs) >= exclude_fanout:
            excluded += 1
            continue
        used += 1
        first = None
        for a in addrs:          # union the FUNDED addresses only - never the source itself
            if first is None:
                first = a
            else:
                dsu.union(first, a)

    clusters = defaultdict(list)
    for a in funded:
        clusters[dsu.find(a)].append(a)
    sizes = sorted((len(v) for v in clusters.values()), reverse=True)
    multi = [s for s in sizes if s >= 2]
    in_multi = sum(multi)

    print(f"\nclustered with fan-out < {exclude_fanout}: used {used} sources, excluded {excluded}")
    print(f"clusters total={len(sizes)}  size>=2: {len(multi)}  largest={sizes[0] if sizes else 0}")
    print(f"addresses in a cluster>=2: {in_multi}/{len(funded)} = {in_multi/len(funded):.1%}")
    hist = Counter("2-4" if s <= 4 else "5-19" if s <= 19 else "20-99" if s <= 99 else "100+" for s in multi)
    print("cluster-size histogram (size>=2): " + "  ".join(f"{k}={hist.get(k,0)}" for k in ("2-4", "5-19", "20-99", "100+")))
    print("\nrefutation check: if this number is ~0 and clusters are almost all size 1, the funding graph")
    print("carries no shared-control signal in this dataset and the clustering step should be dropped.")
    return 0


# ---------------------------------------------------------------- selftest

def selftest():
    """Synthetic graph with a known answer, so the cluster maths can be checked."""
    import tempfile
    path = os.path.join(tempfile.mkdtemp(), "synth.csv")
    def a(i):
        return "0x%040x" % i
    rows = []
    for i in range(100):                      # 1 exchange funding 100 addresses
        rows.append((a(i), a(9_000_000), 1))
    for op in range(3):                       # 3 operators, 5 addresses each
        for j in range(5):
            rows.append((a(1000 + op * 10 + j), a(8_000_000 + op), 2))
    for i in range(40):                       # 40 singletons (each its own source)
        rows.append((a(5000 + i), a(7_000_000 + i), 1))
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["funded_address", "funding_source", "times_funded"])
        w.writerows(rows)

    db = os.path.join(os.path.dirname(path), "synth.db")
    open_db(db)
    load(path, db)
    con = open_db(db)
    by_source = defaultdict(set)
    for fa, src, _ in con.execute("SELECT funded_addr, source, times_funded FROM funding"):
        by_source[src].add(fa)
    funded = {r[0] for r in con.execute("SELECT funded_addr FROM funding")}
    con.close()

    dsu = DSU()
    for fa in funded:
        dsu.find(fa)
    for src, addrs in by_source.items():
        if len(addrs) < 2 or len(addrs) >= 50:
            continue
        first = None
        for x in addrs:
            if first is None:
                first = x
            else:
                dsu.union(first, x)
    roots = Counter(dsu.find(x) for x in funded)
    sizes = sorted(roots.values(), reverse=True)

    checks = [
        ("distinct funded addresses", len(funded), 155),
        ("distinct sources", len(by_source), 44),
        ("largest source fan-out", max(len(v) for v in by_source.values()), 100),
        ("clusters of size>=2", sum(1 for s in sizes if s >= 2), 3),
        ("addresses in clusters>=2", sum(s for s in sizes if s >= 2), 15),
        ("largest cluster (exchange excluded)", sizes[0], 5),
    ]
    bad = 0
    for name, got, want in checks:
        ok = got == want
        print(f"  {'OK  ' if ok else 'FAIL'} {name}: got={got} want={want}")
        bad += 0 if ok else 1
    print(f"SELFTEST {'PASSED' if not bad else 'FAILED'} ({len(checks)-bad}/{len(checks)})")
    return 0 if not bad else 1


def main():
    p = argparse.ArgumentParser(description="Cluster wallets by shared funding source")
    sub = p.add_subparsers(dest="cmd", required=True)
    l = sub.add_parser("load");    l.add_argument("--csv", required=True); l.add_argument("--db", required=True)
    r = sub.add_parser("report");  r.add_argument("--db", required=True)
    r.add_argument("--exclude-fanout", type=int, default=50,
                   help="sources funding >= this many addresses are treated as infrastructure (default 50)")
    sub.add_parser("selftest")
    a = p.parse_args()
    if a.cmd == "load":
        return load(a.csv, a.db)
    if a.cmd == "report":
        return report(a.db, a.exclude_fanout)
    return selftest()


if __name__ == "__main__":
    sys.exit(main())
