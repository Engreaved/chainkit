#!/usr/bin/env python3
# @name: explorer-multichain
# @description: Keyless multi-chain reads over open-source Blockscout API v2, driven by EXPLORERS.json (159 verified chains). Commands: chains, addr (probe one address across many chains), txs (outgoing transactions with timestamps, block numbers and decoded methods), stats. No API key, no node, no third party SDK. Gotcha: Blockscout 403s Python's default User-Agent, so a browser UA is mandatory; and a 404 from the address endpoint means "no activity on this chain", which is a result, not an error.
# @tags: blockchain, evm, blockscout, multichain, osint, nodeless, explorer

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
REGISTRY = os.path.join(HERE, "EXPLORERS.json")
# Blockscout rejects Python-urllib with 403. This is required, not cosmetic.
import net                      # shared throttle + UA policy (net.py)

def load():
    if not os.path.exists(REGISTRY):
        sys.exit(f"FAIL: {REGISTRY} missing - rebuild it with the chain sweep")
    with open(REGISTRY) as f:
        return {r["chain_id"]: r for r in json.load(f)}



# Blockscout 403s python-urllib, so every call goes through net with browser=True.
def get(url, timeout=12):
    return net.get_json(url, browser=True, timeout=timeout)


def probe(base, addr):
    """One chain: does this address exist, and what is its footprint?"""
    d, err = get(f"{base}/api/v2/addresses/{addr}")
    if err or not d:
        return {"present": False, "reason": err or "empty"}
    out = {"present": True, "balance": d.get("coin_balance"), "contract": d.get("is_contract"),
           "tokens": d.get("has_tokens"), "logs": d.get("has_logs")}
    t, terr = get(f"{base}/api/v2/addresses/{addr}/transactions?filter=from")
    out["tx_count"] = len(t.get("items", [])) if t else None
    if terr:
        out["tx_err"] = terr
    # Blockscout answers 200 for ANY well-formed address, so "present" is not evidence.
    # Activity means: holds value, sent a tx, holds tokens/logs, or is a contract.
    out["active"] = bool(int(out["balance"] or 0) or (out["tx_count"] or 0) > 0
                         or out["tokens"] or out["logs"] or out["contract"])
    return out


def cmd_chains(args):
    reg = load()
    rows = sorted(reg.values(), key=lambda r: r["chain_id"])
    if args.grep:
        rows = [r for r in rows if args.grep.lower() in str(r["name"]).lower()]
    print(f"{len(rows)} chains in the registry")
    for r in rows:
        print(f"  {r['chain_id']:>8}  {str(r['name'])[:30]:30s} {str(r['native'] or ''):7s} {r['url']}")


def cmd_addr(args):
    reg = load()
    targets = sorted(reg.values(), key=lambda r: r["chain_id"])
    if args.chain:
        ids = [int(c) for c in args.chain.split(",")]
        targets = [reg[i] for i in ids if i in reg]
    if args.limit:
        targets = targets[:args.limit]
    hits = []
    for r in targets:
        p = probe(r["url"], args.addr)
        if p.get("active"):
            hits.append((r, p))
            print(f"  ACTIVE {r['chain_id']:>8} {str(r['name'])[:22]:22s} "
                  f"balance={p['balance']} contract={p['contract']} tokens={p['tokens']} txs={p['tx_count']}")
        net._throttle(args.delay)   # shared limiter, not a local one
    print(f"\nprobed {len(targets)} chains, ACTIVE on {len(hits)} "
          f"(the rest answered but show no activity - that is a result, not a miss)")


def cmd_txs(args):
    reg = load()
    r = reg.get(int(args.chain))
    if not r:
        sys.exit(f"FAIL: chain {args.chain} not in registry")
    d, err = get(f"{r['url']}/api/v2/addresses/{args.addr}/transactions?filter=from")
    if err:
        sys.exit(f"FAIL: {r['name']} -> {err}")
    items = d.get("items", [])
    print(f"chain={r['chain_id']} {r['name']}  transactions_from={len(items)}")
    for it in items:
        m = (it.get("decoded_input") or {}).get("method_call", "")[:46]
        print(f"  {it.get('timestamp','?')[:19]}  blk={it.get('block_number')}  "
              f"nonce={it.get('nonce')}  {m}")


def cmd_stats(args):
    reg = load()
    r = reg.get(int(args.chain))
    if not r:
        sys.exit(f"FAIL: chain {args.chain} not in registry")
    d, err = get(f"{r['url']}/api/v2/stats")
    if err:
        sys.exit(f"FAIL: {r['name']} -> {err}")
    print(f"chain={r['chain_id']} {r['name']}")
    for k in ("total_blocks", "total_addresses", "total_transactions", "average_block_time"):
        if k in d:
            print(f"  {k:20s} {d[k]}")


def main():
    p = argparse.ArgumentParser(description="Keyless multi-chain reads over Blockscout API v2")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("chains"); c.add_argument("--grep")
    a = sub.add_parser("addr"); a.add_argument("--addr", required=True)
    a.add_argument("--chain", help="comma-separated chain ids (default: all in registry)")
    a.add_argument("--limit", type=int)
    a.add_argument("--delay", type=float, default=0.0, help="extra gap on top of the 1 req/s floor")
    t = sub.add_parser("txs"); t.add_argument("--addr", required=True); t.add_argument("--chain", required=True)
    s = sub.add_parser("stats"); s.add_argument("--chain", required=True)
    args = p.parse_args()
    {"chains": cmd_chains, "addr": cmd_addr, "txs": cmd_txs, "stats": cmd_stats}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
