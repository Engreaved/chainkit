#!/usr/bin/env python3
# @name: chain-read-multicall
# @description: Batched EVM reads over Multicall3, stdlib only. Subcommands: snapshot, flows (two-epoch net flow), liveness (sampled nonce walk), selftest. Hand-encodes aggregate3 + getEthBalance; selectors HARDCODED, selftest proves them against eth_getBalance. Non-EVM addresses are counted, never silently dropped. Gotcha: balance delta = received - sent - gas, and nonce is not batchable so liveness is sampled with a Wilson CI.
# @tags: blockchain, evm, multicall, rpc, flows, liveness, chain-reading, sqlite

import argparse
import csv
import json
import os
import random
import re
import sqlite3
import sys
import time
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

# Canonical Multicall3 (CREATE2, same address on most EVM chains).
MC = "0xcA11bde05977b3631167028862bE2a173976CA11"
# aggregate3((address,bool,bytes)[]) and getEthBalance(address).
# Hardcoded: hashlib has SHA3, not Keccak, and no eth_hash is installed.
SEL_AGGREGATE3 = "82ad56cb"
SEL_GET_ETH_BALANCE = "4d2301cc"

RPCS = {
    "ethereum": "https://ethereum-rpc.publicnode.com",
    "bsc": "https://bsc-dataseed.binance.org",
    "polygon": "https://polygon-bor-rpc.publicnode.com",
    "arbitrum": "https://arbitrum-rpc.publicnode.com",
    "base": "https://base-rpc.publicnode.com",
    "optimism": "https://mainnet.optimism.io",
    # verified 2026-12-09: eth_chainId answered AND Multicall3 bytecode (3808 B) at canonical addr
    "avalanche": "https://api.avax.network/ext/bc/C/rpc",
    "gnosis": "https://rpc.gnosischain.com",
    "linea": "https://linea-rpc.publicnode.com",
    "scroll": "https://scroll-rpc.publicnode.com",
    "mantle": "https://rpc.mantle.xyz",
    "zksync": "https://mainnet.era.zksync.io",
    "celo": "https://celo-rpc.publicnode.com",
    # NOT configured on purpose: blast (unreachable), mode + polygon-zkevm (no public
    # endpoint answers eth_getBlockByNumber). A chain that always 403s is worse than absent.
}

EVM_RE = re.compile(r"0x[0-9a-fA-F]{40}")
# Non-EVM shapes we will MEET and cannot read. Counted, never dropped silently.
OTHER = [
    (re.compile(r"G[A-Z2-7]{55}"), "stellar_account"),
    (re.compile(r"C[A-Z2-7]{55}"), "stellar_contract"),
    (re.compile(r"M[A-Z2-7]{68}"), "stellar_muxed"),
    (re.compile(r"[1-9A-HJ-NP-Za-km-z]{32,44}"), "base58"),
]


# ---------------------------------------------------------------- ABI encode

def _word(v: int) -> bytes:
    if v < 0 or v >= 1 << 256:
        raise ValueError(f"uint256 out of range: {v}")
    return v.to_bytes(32, "big")


def _addr(a: str) -> bytes:
    h = a[2:] if a.startswith("0x") else a
    if len(h) != 40:
        raise ValueError(f"not a 20-byte address: {a}")
    return bytes.fromhex(h).rjust(32, b"\x00")


def _pad(b: bytes) -> bytes:
    r = len(b) % 32
    return b if r == 0 else b + b"\x00" * (32 - r)


def encode_aggregate3(calls) -> bytes:
    """calls: [(target_addr, calldata_bytes)] -> full calldata including selector."""
    if not calls:
        raise ValueError("empty call list")
    elems = []
    for target, data in calls:
        elems.append(_addr(target) + _word(1) + _word(0x60) + _word(len(data)) + _pad(data))
    n = len(elems)
    arr = _word(n)
    cur = 32 * n               # offsets are relative to the elements area (arr+32)
    for e in elems:
        arr += _word(cur)
        cur += len(e)
    arr += b"".join(elems)
    return bytes.fromhex(SEL_AGGREGATE3) + _word(32) + arr


def call_get_eth_balance(addr: str):
    return (MC, bytes.fromhex(SEL_GET_ETH_BALANCE) + _addr(addr))


# ---------------------------------------------------------------- ABI decode

def _rd(b: bytes, off: int) -> int:
    if off + 32 > len(b):
        raise ValueError(f"read past end at {off}")
    return int.from_bytes(b[off:off + 32], "big")


def decode_aggregate3(ret: bytes):
    if len(ret) < 32:
        raise ValueError(f"return too short: {len(ret)}")
    base = _rd(ret, 0)
    n = _rd(ret, base)
    area = base + 32
    if area + 32 * n > len(ret):
        raise ValueError(f"declared {n} results exceeds buffer")
    out = []
    for i in range(n):
        eo = area + _rd(ret, area + 32 * i)
        ok = _rd(ret, eo) != 0
        blen = _rd(ret, eo + _rd(ret, eo + 32))
        bo = eo + _rd(ret, eo + 32) + 32
        out.append((ok, ret[bo:bo + blen]))
    return out


# ---------------------------------------------------------------- RPC

def rpc(url: str, method: str, params, tries: int = 3, timeout: int = 25):
    """All chain_read traffic goes through net.py so the toolset has ONE rate limiter."""
    import net
    payload = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    j, err = net.post_json(url, payload, browser=False, timeout=timeout)
    if err:
        raise RuntimeError(f"{method} failed: {err}")
    if isinstance(j, dict) and "error" in j:
        raise RuntimeError(f"rpc error: {j['error']}")
    return j.get("result")


def multicall(url: str, calls, chunk: int = 500, tries: int = 3, block=None):
    tag = hex(block) if block else "latest"
    out = []

    def run(part, size):
        """One aggregate3 call, halving on failure. Providers cap calldata differently:
        publicnode refused 2500 calls (~156 KiB) with HTTP 503 while 2000 (~125 KiB) worked,
        and that cap is per-host, so a fixed chunk size fails wholesale on a stricter one."""
        try:
            raw = rpc(url, "eth_call",
                      [{"to": MC, "data": "0x" + encode_aggregate3(part).hex()}, tag], tries=tries)
            res = decode_aggregate3(bytes.fromhex(raw[2:]))
            if len(res) != len(part):
                raise RuntimeError(f"asked {len(part)}, got {len(res)} back")
            return res
        except RuntimeError:
            if len(part) <= 1:
                raise
            half = max(1, len(part) // 2)
            return run(part[:half], half) + run(part[half:], len(part) - half)

    for i in range(0, len(calls), chunk):
        out.extend(run(calls[i:i + chunk], chunk))
    return out


# ---------------------------------------------------------------- addresses

def classify_addr(tok: str) -> str:
    if EVM_RE.fullmatch(tok):
        return "evm"
    for pat, name in OTHER:
        if pat.fullmatch(tok):
            return name
    # Address-SHAPED but failing validation must be reported, not discarded in silence.
    if len(tok) >= 40 and (tok[:2].lower() == "0x" or tok[0] in "GCM"):
        return "near_miss"
    return "unclassified"


def scan_addresses(path: str):
    """-> (evm list, Counter of all recognised kinds). Non-EVM is counted, not dropped."""
    seen, evm, kinds = set(), [], Counter()
    with open(path, newline="", encoding="utf-8-sig") as f:
        for row in csv.reader(f):
            for cell in row:
                for tok in re.split(r'[,;\s"]+', cell or ""):
                    tok = tok.strip()
                    if len(tok) < 20:
                        continue
                    k = classify_addr(tok)
                    if k == "unclassified":
                        continue
                    kinds[k] += 1
                    if k == "evm" and tok.lower() not in seen:
                        seen.add(tok.lower())
                        evm.append(tok)
    return evm, kinds


def report_kinds(kinds: Counter, n_evm: int):
    nm = kinds.get("near_miss", 0)
    other = {k: v for k, v in kinds.items() if k not in ("evm", "near_miss")}
    if nm:
        print(f"  WARNING: {nm} address-shaped token(s) FAILED validation "
              f"- not read, and NOT dropped silently")
    if other:
        print("  non-EVM seen (NOT readable by this tool): "
              + ", ".join(f"{k}={v}" for k, v in sorted(other.items())))
    return sum(other.values()) + nm


def block_info(url: str, block=None):
    tag = hex(block) if block else "latest"
    raw = rpc(url, "eth_getBlockByNumber", [tag, False])
    if raw is None:
        raise RuntimeError(f"node returned no block for {tag} (not an archive node?)")
    return int(raw["number"], 16), int(raw["timestamp"], 16)


def eth(wei: int) -> str:
    return f"{wei / 10 ** 18:,.6f}"


def wilson(k: int, n: int, z: float = 1.96):
    if n == 0:
        return 0.0, 1.0
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    r = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5)
    return max(0.0, (c - r) / d), min(1.0, (c + r) / d)


# ---------------------------------------------------------------- db

def open_db(path: str):
    con = sqlite3.connect(path)
    con.execute("""CREATE TABLE IF NOT EXISTS chain_balance(
        chain TEXT, addr TEXT, block INTEGER, balance_wei TEXT, status TEXT,
        PRIMARY KEY (chain, addr, block))""")
    con.execute("""CREATE TABLE IF NOT EXISTS chain_snapshot(
        chain TEXT, block INTEGER, ts INTEGER, n_addr INTEGER, n_with_balance INTEGER,
        rpc TEXT, PRIMARY KEY (chain, block))""")
    cols = [r[1] for r in con.execute("PRAGMA table_info(chain_balance)")]
    if "status" not in cols:                       # migrate a pre-status database
        con.execute("ALTER TABLE chain_balance ADD COLUMN status TEXT DEFAULT 'ok'")
    return con


# ---------------------------------------------------------------- commands

def cmd_selftest(args):
    url = args.rpc or RPCS[args.chain]
    addrs, kinds = scan_addresses(args.csv) if args.csv else ([], Counter())
    if not addrs:
        print("FAIL: no EVM addresses found in CSV", file=sys.stderr)
        return 2
    if args.limit:
        addrs = addrs[:args.limit]
    blk, _ = block_info(url)
    tag = hex(blk)
    print(f"chain={args.chain} block={blk} (BOTH reads pinned here) addresses={len(addrs)}")
    print(f"multicall3 bytecode: {(len(rpc(url, 'eth_getCode', [MC, 'latest'])) - 2) // 2} bytes")

    batched = multicall(url, [call_get_eth_balance(a) for a in addrs], chunk=args.chunk, block=blk)
    fails = mismatch = 0
    for a, (ok, data) in zip(addrs, batched):
        if not ok:
            fails += 1
            continue
        if int.from_bytes(data, "big") != int(rpc(url, "eth_getBalance", [a, tag]), 16):
            mismatch += 1
    print(f"\nresults={len(batched)} reverts={fails} mismatches={mismatch}")
    if fails or mismatch:
        print("SELFTEST FAILED - selector or encoding is wrong; do not use the numbers")
        return 1
    print("SELFTEST PASSED - batched == individual for every address")
    return 0


def cmd_snapshot(args):
    url = args.rpc or RPCS[args.chain]
    addrs, kinds = scan_addresses(args.csv)
    if not addrs:
        print("FAIL: no EVM addresses found in CSV", file=sys.stderr)
        return 2
    if args.limit:
        addrs = addrs[:args.limit]
    blk, ts = block_info(url, args.at_block)
    t0 = time.time()
    try:
        res = multicall(url, [call_get_eth_balance(a) for a in addrs],
                        chunk=args.chunk, block=args.at_block)
    except RuntimeError as e:
        if args.at_block:
            print(f"FAIL: node refused historical state at block {args.at_block}: {e}\n"
                  f"      Most public RPCs are not archive nodes. Use --at-block only against an\n"
                  f"      archive endpoint, or snapshot forward in real time.", file=sys.stderr)
            return 2
        raise
    dt = time.time() - t0

    rows, total, nz, ok, rev = [], 0, 0, 0, 0
    for a, (good, data) in zip(addrs, res):
        if not good:
            rev += 1
            rows.append((args.chain, a.lower(), blk, None, "revert"))
            continue
        wei = int.from_bytes(data, "big")
        ok += 1
        total += wei
        nz += wei > 0
        rows.append((args.chain, a.lower(), blk, str(wei), "ok"))

    con = open_db(args.db)
    con.executemany("INSERT OR REPLACE INTO chain_balance VALUES (?,?,?,?,?)", rows)
    con.execute("INSERT OR REPLACE INTO chain_snapshot VALUES (?,?,?,?,?,?)",
                (args.chain, blk, ts, len(addrs), nz, url))
    con.commit()
    con.close()

    print(f"chain={args.chain} block={blk} ts={ts}  <- every number below is AT THIS BLOCK")
    print(f"requests={-(-len(addrs) // args.chunk)} elapsed={dt:.1f}s ({len(addrs)/dt:,.0f} addr/s)")
    report_kinds(kinds, len(addrs))
    print(f"coverage: ok={ok} revert={rev} of {len(addrs)} requested"
          + (f"  ({100*rev/len(addrs):.1f}% UNREAD, not zero)" if rev else ""))
    print(f"with_balance={nz}/{ok} ({100*nz/max(ok,1):.1f}% of readable)")
    print(f"total={eth(total)} native units -> {args.db}")
    return 0


def cmd_flows(args):
    con = open_db(args.db)
    blks = [r[0] for r in con.execute(
        "SELECT DISTINCT block FROM chain_balance WHERE chain=? ORDER BY block", (args.chain,))]
    if args.from_block is not None:
        if args.from_block not in blks:
            print(f"FAIL: no snapshot at block {args.from_block}", file=sys.stderr)
            return 2
        later = [b for b in blks if b > args.from_block]
        if not later:
            print("FAIL: no later snapshot to compare against", file=sys.stderr)
            return 2
        a, b = args.from_block, (args.to_block or later[-1])
    else:
        if len(blks) < 2:
            print("FAIL: need two snapshots; run `snapshot` again later", file=sys.stderr)
            return 2
        a, b = blks[-2], (args.to_block or blks[-1])

    pairs = con.execute("""
        SELECT f.addr, f.balance_wei, t.balance_wei
        FROM chain_balance f JOIN chain_balance t
          ON t.chain=f.chain AND t.addr=f.addr
        WHERE f.chain=? AND f.block=? AND t.block=?
          AND f.status='ok' AND t.status='ok'""", (args.chain, a, b)).fetchall()
    na = con.execute("SELECT count(*) FROM chain_balance WHERE chain=? AND block=? AND status='ok'",
                     (args.chain, a)).fetchone()[0]
    nb = con.execute("SELECT count(*) FROM chain_balance WHERE chain=? AND block=? AND status='ok'",
                     (args.chain, b)).fetchone()[0]
    con.close()

    if not pairs:
        print("FAIL: no address present in both epochs with both calls ok", file=sys.stderr)
        return 2

    up = down = flat = 0
    inflow = outflow = 0
    for _, before, after in pairs:
        d = int(after) - int(before)
        if d > 0:
            up += 1
            inflow += d
        elif d < 0:
            down += 1
            outflow += -d
        else:
            flat += 1
    net = inflow - outflow

    print(f"chain={args.chain}  epoch A block={a} -> epoch B block={b}")
    print(f"coverage: A_readable={na} B_readable={nb} paired={len(pairs)}"
          + (f"  UNPAIRED={max(na, nb) - len(pairs)} (excluded, not zero)" if na != nb else ""))
    print(f"  up={up} down={down} flat={flat}")
    print(f"  inflow={eth(inflow)}  outflow={eth(outflow)}  net={eth(net)}")
    print(f"  share_moving_up = {up/len(pairs):.1%} of paired addresses")
    print("caveat: delta = received - sent - gas. For active wallets gas makes a small "
          "negative bias; this is native-token balance change, NOT transfer volume.")
    return 0


def cmd_liveness(args):
    url = args.rpc or RPCS[args.chain]
    addrs, kinds = scan_addresses(args.csv)
    if not addrs:
        print("FAIL: no EVM addresses found in CSV", file=sys.stderr)
        return 2
    n = len(addrs) if not args.sample else min(args.sample, len(addrs))
    rng = random.Random(args.seed)
    sample = rng.sample(addrs, n) if n < len(addrs) else list(addrs)

    def nonce(a):
        try:
            return a, int(rpc(url, "eth_getTransactionCount", [a, "latest"]), 16)
        except Exception:  # noqa: BLE001 - counted as unknown, never as zero
            return a, None

    t0 = time.time()
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        got = list(pool.map(nonce, sample))
    dt = time.time() - t0

    unknown = sum(1 for _, v in got if v is None)
    known = [(a, v) for a, v in got if v is not None]
    if not known:
        # Every read failed. Reporting 0/0 as "0.0%" reads as "these addresses are all
        # active" when nothing was measured at all, and the CI becomes 0-100% fiction.
        print(f"FAIL: 0 of {len(sample)} nonce reads succeeded - nothing was measured, "
              f"no rate is reported", file=sys.stderr)
        return 3
    never = sum(1 for _, v in known if v == 0)
    lo, hi = wilson(never, len(known))

    print(f"chain={args.chain} sampled={len(sample)} of {len(addrs)} (seed={args.seed})")
    print(f"elapsed={dt:.1f}s  reads={len(known)} unknown={unknown}")
    report_kinds(kinds, len(addrs))
    print(f"never_sent_a_tx={never}/{len(known)} = {never/max(len(known),1):.1%}"
          f"  (95% CI {lo:.1%}-{hi:.1%})")
    if len(sample) < len(addrs):
        print(f"  -> extrapolated dormant count in the full set: "
              f"{round(lo*len(addrs))}-{round(hi*len(addrs))} addresses")
    print("note: nonce is not batchable via Multicall3 (no EVM opcode exposes it), "
          "so this is one call per address - the expensive pass.")
    return 0


def main():
    p = argparse.ArgumentParser(description="Batched EVM reads via Multicall3")
    p.add_argument("cmd", choices=["selftest", "snapshot", "flows", "liveness"])
    p.add_argument("--csv", help="any CSV; addresses are parsed from every cell")
    p.add_argument("--chain", default="ethereum", choices=sorted(RPCS))
    p.add_argument("--rpc", help="override the RPC URL for --chain")
    p.add_argument("--db", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "chain.db"))
    p.add_argument("--chunk", type=int, default=500)
    p.add_argument("--limit", type=int, default=0)
    p.add_argument("--at-block", type=int, help="snapshot a past block (needs archive state)")
    p.add_argument("--from-block", type=int)
    p.add_argument("--to-block", type=int)
    p.add_argument("--sample", type=int, default=2000, help="liveness sample size (0 = all)")
    p.add_argument("--seed", type=int, default=0)
    p.add_argument("--workers", type=int, default=12)
    args = p.parse_args()
    fn = {"selftest": cmd_selftest, "snapshot": cmd_snapshot,
          "flows": cmd_flows, "liveness": cmd_liveness}[args.cmd]
    try:
        return fn(args)
    except RuntimeError as e:
        # An RPC failure is an expected outcome, not a crash: a traceback buries the cause
        # in stack noise and reads as a bug in this tool rather than in the connection.
        print(f"FAIL: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
