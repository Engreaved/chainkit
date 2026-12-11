#!/usr/bin/env python3
# @name: erc20-balance-scan
# @description: Read ERC-20 balances for a wallet list over Multicall3, gating every token on symbol()/decimals() verification first. A wrong hardcoded contract returns 0 or reverts, which looks exactly like 'holds none', so a token whose symbol does not match is excluded and reported, never counted as zero. Handles string and bytes32 symbol returns. Gotcha: divide by 10**decimals or WBTC and USDC are 8 and 6 orders of magnitude off.
# @tags: blockchain, erc20, multicall, tokens, balances, verification

import argparse
import csv
import json
import os
import sqlite3
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import chain_read as cr

SEL_SYMBOL = "95d89b41"
SEL_DECIMALS = "313ce567"
SEL_BALANCE_OF = "70a08231"

# Candidates per chain. Every address is VERIFIED at runtime by symbol(); a wrong address is
# rejected and reported, never silently counted as zero.
TOKENS_BY_CHAIN = {
    "base": [
        ("USDC", "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
        ("WETH", "0x4200000000000000000000000000000000000006"),
    ],
    "polygon": [
        ("USDC", "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359"),
        ("WETH", "0x7ceB23fD6bC0adD59E62ac25578270cFf1b9f619"),
        ("USDT", "0xc2132D05D31c914a87C6611C10748AEb04B58e8F"),
    ],
    "arbitrum": [
        ("USDC", "0xaf88d065e77c8cC2239327C5EDb3A432268e5831"),
        ("WETH", "0x82aF49447D8a07e3bd95BD0d56f35241523fBab1"),
    ],
    "optimism": [
        ("USDC", "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85"),
        ("WETH", "0x4200000000000000000000000000000000000006"),
    ],
    "bsc": [
        ("USDC", "0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d"),
        ("USDT", "0x55d398326f99059fF775485246999027B3197955"),
        ("WBNB", "0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c"),
    ],
    "linea": [
        ("USDC", "0x176211869cA2b568f2A7D4EE941E073a821EE1ff"),
        ("WETH", "0xe5D7C2a44FfDDf6b295A15c148167daaAf5Cf34f"),
    ],
    "scroll": [
        ("USDC", "0x06eFdBFf2a14a7c8E15944D1F4A48F9F95F663A4"),
        ("WETH", "0x5300000000000000000000000000000000000004"),
    ],
}
TOKENS = [
    ("USDC", "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"),
    ("USDT", "0xdAC17F958D2ee523a2206206994597C13D831ec7"),
    ("WETH", "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"),
    ("DAI", "0x6B175474E89094C44Da98b954EedeAC495271d0F"),
    ("WBTC", "0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599"),
    ("LINK", "0x514910771AF9Ca656af840dff83E8264EcF986CA"),
    ("UNI", "0x1f9840a85d5aF5bf1D1762F925BDADdC4201F984"),
    ("SHIB", "0x95aD61b0a150d79219dCF64E1E6Cc01f0B64C4cE"),
    ("stETH", "0xae7ab96520DE3A18E5e111B5EaAb095312D7fE84"),
    ("ARB", "0x912CE59144191C1204E64559FE8253a0e49E6548"),
    ("OP", "0x4200000000000000000000000000000000000042"),
    ("AAVE", "0x7Fc66500c84A76Ad7eEe5F3EB1Cd4Ce4A5D6C4A8"),
]


def decode_string(data: bytes):
    """ABI return of symbol(): string (dynamic) or legacy bytes32."""
    if len(data) == 32:
        return data.rstrip(b"\x00").decode("utf-8", "replace")
    if len(data) >= 64:
        off = int.from_bytes(data[0:32], "big")
        if off + 32 <= len(data):
            n = int.from_bytes(data[off:off + 32], "big")
            if off + 32 + n <= len(data):
                return data[off + 32:off + 32 + n].decode("utf-8", "replace")
    return None


def verify(url, chunk, tokens):
    """-> list of (symbol, addr, decimals). Unverified tokens are reported and dropped."""
    calls = []
    for sym, addr in tokens:
        calls.append((addr, bytes.fromhex(SEL_SYMBOL)))
        calls.append((addr, bytes.fromhex(SEL_DECIMALS)))
    res = cr.multicall(url, calls, chunk=chunk)
    ok, bad = [], []
    for i, (sym, addr) in enumerate(tokens):
        so, sv = res[2 * i]
        do, dv = res[2 * i + 1]
        got = decode_string(sv) if so else None
        dec = int.from_bytes(dv, "big") if do and len(dv) == 32 else None
        if got and got.strip().upper() == sym.upper() and dec is not None and 0 <= dec <= 36:
            ok.append((sym, addr, dec))
        else:
            bad.append((sym, got if got else "(revert)", dec))
    return ok, bad


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--csv", required=True, help="wallet list, any CSV column")
    p.add_argument("--db", required=True)
    p.add_argument("--chain", default="ethereum", choices=sorted(cr.RPCS))
    p.add_argument("--chunk", type=int, default=500)
    a = p.parse_args()
    url = cr.RPCS[a.chain]
    tok = TOKENS_BY_CHAIN.get(a.chain, TOKENS)

    wallets, _ = cr.scan_addresses(a.csv)
    if not wallets:
        print("FAIL: no EVM addresses in CSV", file=sys.stderr)
        return 2
    print(f"wallets={len(wallets)} chain={a.chain}")

    ok, bad = verify(url, a.chunk, tok)
    print(f"\ntoken verification: {len(ok)} passed, {len(bad)} REJECTED")
    for sym, got, dec in bad:
        print(f"   REJECTED {sym}: symbol={got!r} decimals={dec}  <- contract address or ABI wrong; not counted")
    if not ok:
        print("FAIL: no token verified; refusing to report balances", file=sys.stderr)
        return 2

    calls, keys = [], []
    for sym, addr, dec in ok:
        for w in wallets:
            calls.append((addr, bytes.fromhex(SEL_BALANCE_OF) + cr._addr(w)))
            keys.append((w, sym, dec))
    res = cr.multicall(url, calls, chunk=a.chunk)
    rows, nz = [], 0
    for (w, sym, dec), (good, data) in zip(keys, res):
        raw = int.from_bytes(data, "big") if good and len(data) == 32 else None
        if raw:
            nz += 1
        rows.append((a.chain, w, sym, str(raw) if raw is not None else None, dec))

    con = sqlite3.connect(a.db)
    con.execute("""CREATE TABLE IF NOT EXISTS token_balance(
        chain TEXT, addr TEXT, symbol TEXT, raw TEXT, decimals INT,
        PRIMARY KEY (chain, addr, symbol))""")
    con.executemany("INSERT OR REPLACE INTO token_balance VALUES (?,?,?,?,?)", rows)
    con.commit()
    con.close()

    print(f"\nbalances: {len(rows)} cells read, {nz} non-zero")
    from collections import Counter
    per = Counter()
    for (w, sym, dec), (good, data) in zip(keys, res):
        if good and len(data) == 32 and int.from_bytes(data, "big") > 0:
            per[sym] += 1
    print("   holders per token: " + ", ".join(f"{s}={n}" for s, n in per.most_common()) or "   none")
    return 0


if __name__ == "__main__":
    sys.exit(main())
