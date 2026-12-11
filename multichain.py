#!/usr/bin/env python3
# @name: multichain-router
# @description: One address, any chain family. Detects EVM / Bitcoin / Solana / Stellar / TON from the address shape, then queries that family's public keyless API, returning balance and activity with timestamps. EVM fans out across EXPLORERS.json (159 verified Blockscout chains). No API key, no node, no SDK. Gotcha: the intermediary cannot be removed - every one of these is someone else's public node, which is what "nodeless" costs; and Solana's endpoint rejects GET, so JSON-RPC must be POST.
# @tags: blockchain, multichain, bitcoin, solana, stellar, ton, evm, nodeless, osint

import argparse
import json
import os
import hashlib
import re
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
# User-Agent is PER-ENDPOINT, and the two requirements are opposite:
#  * Blockscout 403s Python-urllib, so a browser UA is required there.
#  * Solana's public RPC 403s a browser UA unless the full browser header set is sent
#    ("has a browser User-Agent but not the headers that a browser..."), so it needs a plain one.
import net                      # shared throttle + UA policy (net.py)
BROWSER_UA = net.BROWSER_UA
PLAIN_UA = net.PLAIN_UA

# JSON-RPC for eth_getCode only (not batchable, not an explorer function).
RPC_EVM = {
    1: "https://ethereum-rpc.publicnode.com",
    10: "https://mainnet.optimism.io",
    56: "https://bsc-dataseed.binance.org",
    137: "https://polygon-bor-rpc.publicnode.com",
    8453: "https://base-rpc.publicnode.com",
    42161: "https://arbitrum-rpc.publicnode.com",
}

ENDPOINTS = {
    "bitcoin": "https://mempool.space/api",
    "solana": "https://api.mainnet-beta.solana.com",
    "stellar": "https://horizon.stellar.org",
    "ton": "https://toncenter.com/api/v2/jsonRPC",
}


def load_evm():
    p = os.path.join(HERE, "EXPLORERS.json")
    if not os.path.exists(p):
        return {}
    with open(p) as f:
        return {r["chain_id"]: r for r in json.load(f)}


B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58decode(s):
    n = 0
    for ch in s:
        n = n * 58 + B58.index(ch)
    pad = len(s) - len(s.lstrip("1"))
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    return b"\x00" * pad + body


def valid_btc_legacy(addr):
    """Bitcoin legacy carries a Base58Check checksum; Solana pubkeys carry none.
    Verifying it offline separates the two families with no network call."""
    try:
        raw = b58decode(addr)
    except ValueError:
        return False
    if len(raw) < 5:
        return False
    payload, chk = raw[:-4], raw[-4:]
    return hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4] == chk


def classify_code(hexcode):
    """EIP-7702 (Pectra) lets an EOA carry code, so 'has code' is no longer 'is a contract'.
    Three-way, and the middle case is invisible to any is_contract flag:
      ''            -> EOA
      0xef0100+20B  -> EOA with a delegation designator (delegated smart account)
      anything else -> CONTRACT
    """
    if not hexcode or hexcode == "0x":
        return "eoa", None
    body = hexcode[2:].lower()
    if body.startswith("ef0100") and len(body) == 46:
        return "delegated_eoa", "0x" + body[6:]
    return "contract", None


def get_code(addr, chain_id):
    url = RPC_EVM.get(int(chain_id))
    if not url:
        return None, f"no rpc for chain {chain_id}"
    return rpc(url, "eth_getCode", [addr, "latest"])


def detect_all(addr):
    """Address shape -> every family it COULD be. Base58 is ambiguous: 32-34 chars starting
    with 1 or 3 is both a Bitcoin legacy address and a valid Solana pubkey (the Solana system
    program is 32 ones). Guessing there would be a silent wrong answer, so both are returned."""
    c = []
    if re.fullmatch(r"0x[0-9a-fA-F]{40}", addr):
        c.append("evm")
    if re.fullmatch(r"[GCM][A-Z2-7]{55}", addr):
        c.append("stellar")
    if re.fullmatch(r"[EU]Q[A-Za-z0-9_-]{46}", addr):
        c.append("ton")
    if addr.lower().startswith(("bc1", "tb1")):
        c.append("bitcoin")
    legacy = re.fullmatch(r"[13][a-km-zA-HJ-NP-Z1-9]{25,34}", addr)
    sol_shape = re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]{32,44}", addr)
    if legacy and valid_btc_legacy(addr):
        c.append("bitcoin")          # checksum proves it; Solana cannot also claim it
    elif sol_shape:
        c.append("solana")
    if legacy and not valid_btc_legacy(addr):
        pass                          # 32-34 base58 without a valid checksum: Solana only
    return sorted(set(c))


def detect(addr):
    c = detect_all(addr)
    return c[0] if len(c) == 1 else None



def http_get(url, timeout=15, browser=True):
    """browser=True for Blockscout explorers; False for Solana/Bitcoin/Stellar/TON."""
    return net.get_json(url, browser=browser, timeout=timeout)


def rpc(url, method, params):
    """Returns (result, error) - unwraps the JSON-RPC envelope, unlike net.post_json."""
    payload = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    j, err = net.post_json(url, payload, browser=False)
    if err:
        return None, err
    if isinstance(j, dict) and "error" in j:
        return None, str(j["error"])[:60]
    return (j or {}).get("result"), None


def q_bitcoin(a, limit):
    d, err = http_get(browser=False, url=f"{ENDPOINTS['bitcoin']}/address/{a}")
    if err:
        return {"family": "bitcoin", "error": err}
    st = d.get("chain_stats", {})
    bal = st.get("funded_txo_sum", 0) - st.get("spent_txo_sum", 0)
    txs, terr = http_get(browser=False, url=f"{ENDPOINTS['bitcoin']}/address/{a}/txs")
    times = [t.get("status", {}).get("block_time") for t in (txs or [])][:limit]
    return {"family": "bitcoin", "balance_sat": bal, "tx_count": st.get("tx_count"),
            "recent_block_times": [t for t in times if t], "tx_error": terr}


def q_solana(a, limit):
    bal, err = rpc(ENDPOINTS["solana"], "getBalance", [a])
    if err:
        return {"family": "solana", "error": err}
    sigs, serr = rpc(ENDPOINTS["solana"], "getSignaturesForAddress", [a, {"limit": limit}])
    return {"family": "solana", "balance_lamports": (bal or {}).get("value"),
            "recent": [{"slot": s.get("slot"), "blockTime": s.get("blockTime"), "err": s.get("err")}
                       for s in (sigs or [])], "sig_error": serr}


def q_stellar(a, limit):
    d, err = http_get(browser=False, url=f"{ENDPOINTS['stellar']}/accounts/{a}")
    if err:
        return {"family": "stellar", "error": err}
    pay, perr = http_get(browser=False, url=f"{ENDPOINTS['stellar']}/accounts/{a}/payments?order=desc&limit={limit}")
    recs = (pay or {}).get("_embedded", {}).get("records", [])
    return {"family": "stellar", "balances": d.get("balances"),
            "recent_created_at": [r.get("created_at") for r in recs], "pay_error": perr}


def q_ton(a, limit):
    """tonapi.io is NOT used: its terms grant access only via an API key the licensor issues
    ('access the API only using the API key that We give You') and restrict the service to
    business/commercial entities, expressly excluding personal use. toncenter's JSON-RPC is
    the keyless public path instead."""
    d, err = rpc(ENDPOINTS["ton"], "getAddressInformation", {"address": a})
    if err:
        return {"family": "ton", "error": err}
    txs, terr = rpc(ENDPOINTS["ton"], "getTransactions",
                    {"address": a, "limit": max(1, min(limit, 10))})
    return {"family": "ton", "balance_nano": (d or {}).get("balance"),
            "recent_timestamps": [t.get("utime") for t in (txs or [])],
            "tx_error": terr}

def q_evm(a, limit, chain=None):
    reg = load_evm()
    targets = [reg[chain]] if chain and chain in reg else sorted(reg.values(), key=lambda r: r["chain_id"])
    hits = []
    for r in targets:
        d, err = http_get(f"{r['url']}/api/v2/addresses/{a}")
        if err or not d:
            continue
        bal = int(d.get("coin_balance") or 0)
        t, terr = http_get(f"{r['url']}/api/v2/addresses/{a}/transactions?filter=from")
        n_tx = len((t or {}).get("items", []))
        active = bool(bal or n_tx or d.get("has_tokens") or d.get("has_logs") or d.get("is_contract"))
        if active:
            hits.append({"chain_id": r["chain_id"], "name": r["name"], "balance_wei": bal,
                         "tx_count": n_tx, "tokens": d.get("has_tokens"), "tx_err": terr})
    return {"family": "evm", "chains_probed": len(targets), "active_on": hits}


def main():
    p = argparse.ArgumentParser(description="One address, any chain family")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("probe")
    s.add_argument("--addr", required=True)
    s.add_argument("--chain", type=int, help="restrict EVM to one chain id")
    s.add_argument("--limit", type=int, default=5)
    s.add_argument("--family", choices=["evm", "bitcoin", "solana", "stellar", "ton"],
                   help="required when the address is ambiguous between families")
    c = sub.add_parser("code", help="EVM: eoa vs delegated EOA vs contract")
    c.add_argument("--addr", required=True); c.add_argument("--chain", type=int, default=1)
    sub.add_parser("families")
    a = p.parse_args()
    if a.cmd == "code":
        code, err = get_code(a.addr, a.chain)
        if err:
            print(f"FAIL: {err}", file=sys.stderr); return 2
        kind, target = classify_code(code)
        print(f"address={a.addr} chain={a.chain}")
        print(f"  code_bytes={(len(code)-2)//2}  kind={kind}"
              + (f"  delegates_to={target}" if target else ""))
        return 0
    if a.cmd == "families":
        print("evm     ", len(load_evm()), "chains via Blockscout api/v2 (keyless)")
        for k, v in ENDPOINTS.items():
            print(f"{k:8s} {v}")
        return 0
    cands = detect_all(a.addr)
    if not cands:
        print("FAIL: address shape matches no known family", file=sys.stderr)
        return 2
    fam = a.family or (cands[0] if len(cands) == 1 else None)
    if fam is None:
        print(f"FAIL: ambiguous address - matches {cands}. Re-run with --family one of those.",
              file=sys.stderr)
        return 2
    if fam not in cands:
        print(f"FAIL: --family {fam} does not match the shape ({cands})", file=sys.stderr)
        return 2
    print(f"address={a.addr}\nfamily={fam}")
    fn = {"bitcoin": q_bitcoin, "solana": q_solana, "stellar": q_stellar,
          "ton": q_ton}.get(fam)
    res = q_evm(a.addr, a.limit, a.chain) if fam == "evm" else fn(a.addr, a.limit)
    print(json.dumps(res, indent=1)[:2500])
    return 0


if __name__ == "__main__":
    sys.exit(main())
