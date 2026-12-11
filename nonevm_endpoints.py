#!/usr/bin/env python3
# @name: nonevm-endpoint-verify
# @description: Verify keyless address lookups on 12 non-EVM families (Aptos, Sui, Near, Tron, Cosmos, Polkadot, XRPL, Litecoin, Dogecoin, Cardano, Algorand, Tezos) and write NONEVM_ENDPOINTS.json. Derives a real address structurally (validator set, pool reward account, coinbase output) where no well-known one is certain. Gotchas: Sui JSON-RPC is dead on public fullnodes so Sui uses GraphQL; Polkadot is on extrinsic v5 and needs twox128 keys, so xxh64/ss58 are self-tested against known vectors first.
# @tags: blockchain, non-evm, endpoints, verification, keyless, http

import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import net  # noqa: E402  shared 1 req/s throttle + UA policy

OUT = os.path.join(HERE, "NONEVM_ENDPOINTS.json")


# ------------------------------------------------------------------ http
def call(url, method="GET", payload=None, browser=False, timeout=25):
    """-> (data, "200" | status | error-name). One retry with the other UA on 403:
    that is user-agent policy, not a missing key, and reporting it as a key would be wrong."""
    def once(b):
        if method == "POST":
            return net.post_json(url, payload, browser=b, timeout=timeout)
        return net.get_json(url, browser=b, timeout=timeout)
    data, err = once(browser)
    if err and err.startswith("HTTP 403"):
        data, err = once(not browser)
    if err is None:
        return data, "200"
    return None, (err.split()[1] if err.startswith("HTTP ") else err)


def row(fam, addr, url, http, fields, works, blocker=None):
    return {"family": fam, "address_tested": addr, "url": url, "http": http,
            "sample_fields": fields, "works": bool(works), "blocker": blocker}


# ------------------------------------------------------------------ subkey primitives (Polkadot)
_M = (1 << 64) - 1
_P1, _P2, _P3 = 0x9E3779B185EBCA87, 0xC2B2AE3D27D4EB4F, 0x165667B19E3779F9
_P4, _P5 = 0x85EBCA77C2B2AE63, 0x27D4EB2F165667C5


def _rotl(x, r):
    return ((x << r) | (x >> (64 - r))) & _M


def _rnd(a, i):
    return (_rotl((a + i * _P2) & _M, 31) * _P1) & _M


def xxh64(d, seed=0):
    n = len(d)
    i = 0
    if n >= 32:
        v = [(seed + _P1 + _P2) & _M, (seed + _P2) & _M, seed & _M, (seed - _P1) & _M]
        while i <= n - 32:
            for k in range(4):
                v[k] = _rnd(v[k], int.from_bytes(d[i:i + 8], "little"))
                i += 8
        h = (_rotl(v[0], 1) + _rotl(v[1], 7) + _rotl(v[2], 12) + _rotl(v[3], 18)) & _M
        for x in v:
            h ^= _rnd(0, x)
            h = (h * _P1 + _P4) & _M
    else:
        h = (seed + _P5) & _M
    h = (h + n) & _M
    while i <= n - 8:
        h ^= _rnd(0, int.from_bytes(d[i:i + 8], "little"))
        h = (_rotl(h, 27) * _P1 + _P4) & _M
        i += 8
    if i <= n - 4:
        h ^= (int.from_bytes(d[i:i + 4], "little") * _P1) & _M
        h = (_rotl(h, 23) * _P2 + _P3) & _M
        i += 4
    while i < n:
        h ^= (d[i] * _P5) & _M
        h = (_rotl(h, 11) * _P1) & _M
        i += 1
    h ^= h >> 33
    h = (h * _P2) & _M
    h ^= h >> 29
    h = (h * _P3) & _M
    h ^= h >> 32
    return h


_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58(b):
    n = int.from_bytes(b, "big")
    s = ""
    while n:
        n, r = divmod(n, 58)
        s = _B58[r] + s
    return "1" * (len(b) - len(b.lstrip(b"\x00"))) + s


def ss58(pk, prefix=0):
    p = bytes([prefix]) + pk
    return b58(p + hashlib.blake2b(b"SS58PRE" + p, digest_size=64).digest()[:2])


def twox128(s):
    return xxh64(s.encode(), 0).to_bytes(8, "little") + xxh64(s.encode(), 1).to_bytes(8, "little")


def compact(d, i=0):
    b = d[i]
    m = b & 3
    if m == 0:
        return b >> 2, i + 1
    if m == 1:
        return (b | d[i + 1] << 8) >> 2, i + 2
    if m == 2:
        return (b | d[i + 1] << 8 | d[i + 2] << 16 | d[i + 3] << 24) >> 2, i + 4
    n = (b >> 2) + 4
    return int.from_bytes(d[i + 1:i + 1 + n], "little"), i + 1 + n


# both primitives are checked against published vectors, so a wrong address cannot pass silently
_ALICE = bytes.fromhex("d43593c715fdd31c61141abd04a99fd6822c8558854ccde39a5684e7a56da27d")
assert xxh64(b"") == 0xEF46DB3751D8E999, "xxh64 self-test failed"
assert ss58(_ALICE, 42) == "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY", "ss58 self-test failed"
assert twox128("System").hex() == "26aa394eea5630e07c48ae0c9558cef7", "twox128 self-test failed"


# ------------------------------------------------------------------ families
def aptos():
    base = "https://fullnode.mainnet.aptoslabs.com/v1"
    txs, st = call(f"{base}/transactions?limit=5")
    if st != "200" or not isinstance(txs, list):
        return row("aptos", None, f"{base}/transactions", st, {}, False, f"transactions list: {st}")
    # block-metadata / state-checkpoint txs carry no sender, so scan for one that does
    cand = [t.get("sender") for t in txs if isinstance(t, dict) and t.get("sender")]
    if not cand:
        return row("aptos", None, f"{base}/transactions", st, {}, False, "no sender in last 5 transactions")
    addr, acc, st_acc = cand[0], None, "skipped"
    for a in cand[:3]:
        acc, st_acc = call(f"{base}/accounts/{a}")
        if st_acc == "200" and str((acc or {}).get("sequence_number", "0")) != "0":
            addr = a
            break
        addr = a
    # newer accounts hold FA-v2 FungibleStore, not a legacy CoinStore (that resource 404s),
    # so the balance has to come from a view call rather than a stored resource
    bal, st_bal = call(f"{base}/view", "POST",
                       {"function": "0x1::coin::balance",
                        "type_arguments": ["0x1::aptos_coin::AptosCoin"],
                        "arguments": [addr]})
    f = {"sequence_number": (acc or {}).get("sequence_number"),
         "authentication_key": ((acc or {}).get("authentication_key") or "")[:18] + "...",
         "balance_octas": (bal or [None])[0], "balance_http": st_bal,
         "address_source": "sender of one of the latest ledger transactions"}
    return row("aptos", addr, f"{base}/accounts/{addr}", st_acc, f, st_acc == "200")


def sui():
    # JSON-RPC is retired on public fullnodes (returns -32601); GraphQL is the keyless path
    gql = "https://graphql.mainnet.sui.io/graphql"
    q = ('{ transactions(last: 3) { nodes { digest sender { address '
         'balance(coinType: "0x2::sui::SUI") { totalBalance } } } } }')
    d, st = call(gql, "POST", {"query": q})
    node = None
    try:
        for n in d["data"]["transactions"]["nodes"]:
            if n.get("sender"):
                node = n["sender"]
                break
    except Exception:  # noqa: BLE001
        pass
    if not node:
        return row("sui", None, gql, st, {"raw": str(d)[:160]}, False,
                   f"GraphQL gave no sender ({st}); JSON-RPC is deprecated on public fullnodes")
    # probe the retired JSON-RPC path so the deprecation is an observation, not a claim
    jr, _jr_st = call("https://fullnode.mainnet.sui.io", "POST",
                      {"jsonrpc": "2.0", "id": 1,
                       "method": "sui_getLatestCheckpointSequenceNumber", "params": []})
    jerr = (jr or {}).get("error") if isinstance(jr, dict) else None
    f = {"address": node["address"],
         "balance_mist": (node.get("balance") or {}).get("totalBalance"),
         "tx_digest": d["data"]["transactions"]["nodes"][0].get("digest"),
         "jsonrpc_probe": ((jerr or {}).get("message") or "jsonrpc answered")[:90],
         "address_source": "sender of a latest GraphQL transaction"}
    ok = (node.get("balance") or {}).get("totalBalance") is not None
    return row("sui", node["address"], gql, st, f, ok,
               None if ok else "balance field missing from GraphQL sender")


def near():
    url = "https://rpc.mainnet.near.org"
    p = {"jsonrpc": "2.0", "id": 1, "method": "query",
         "params": {"request_type": "view_account", "finality": "final", "account_id": "near"}}
    d, st = call(url, "POST", p)
    r = (d or {}).get("result") or {}
    f = {"amount_yocto": r.get("amount"), "block_height": r.get("block_height"),
         "storage_usage": r.get("storage_usage"), "code_hash": (r.get("code_hash") or "")[:16] + "...",
         "address_source": "well-known NEAR foundation account 'near'"}
    return row("near", "near", url, st, f, st == "200")


def tron():
    addr = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"   # Tether TRC-20 contract, well known
    url = f"https://api.trongrid.io/v1/accounts/{addr}"
    d, st = call(url)
    row0 = ((d or {}).get("data") or [{}])[0]
    w, stw = call("https://api.trongrid.io/wallet/getaccount", "POST", {"address": addr, "visible": True})
    f = {"balance_sun": row0.get("balance"), "trc20_entries": len(row0.get("trc20") or []),
         "wallet_getaccount_balance": (w or {}).get("balance"), "wallet_getaccount_http": stw,
         "address_source": "well-known contract: Tether TRC-20 TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"}
    return row("tron", addr, url, st, f, st == "200")


def cosmos():
    base = "https://cosmos-rest.publicnode.com"
    v, st = call(f"{base}/cosmos/staking/v1beta1/validators?status=BOND_STATUS_BONDED&pagination.limit=1")
    try:
        valoper = v["validators"][0]["operator_address"]
    except Exception:  # noqa: BLE001
        return row("cosmos", None, f"{base}/cosmos/staking/v1beta1/validators", st, {}, False,
                   f"validator list: {st}")
    dd, st2 = call(f"{base}/cosmos/staking/v1beta1/validators/{valoper}/delegations?pagination.limit=1")
    try:
        delegator = dd["delegation_responses"][0]["delegation"]["delegator_address"]
    except Exception:  # noqa: BLE001
        return row("cosmos", valoper, f"{base}/cosmos/staking/v1beta1/validators/{valoper}/delegations",
                   st2, {"validator": valoper}, False, "no delegation to derive a delegator account")
    acc, st3 = call(f"{base}/cosmos/auth/v1beta1/accounts/{delegator}")
    bal, _ = call(f"{base}/cosmos/bank/v1beta1/balances/{delegator}")
    a = ((acc or {}).get("account") or {})
    a = a.get("base_account", a)
    f = {"account_number": a.get("account_number"), "sequence": a.get("sequence"),
         "balances": [f"{b.get('amount')}{b.get('denom')}" for b in ((bal or {}).get("balances") or [])][:3],
         "address_source": f"delegator of bonded validator {valoper}"}
    return row("cosmos", delegator, f"{base}/cosmos/auth/v1beta1/accounts/{delegator}", st3, f, st3 == "200")


def polkadot():
    url = "https://rpc.polkadot.io"

    def rpc(method, params=None):
        d, e = call(url, "POST", {"jsonrpc": "2.0", "id": 1, "method": method,
                                  "params": params or []})
        if e != "200":
            return None, e
        if isinstance(d, dict) and d.get("error"):
            return None, str(d["error"])[:80]
        return (d or {}).get("result"), None

    def storage(key):
        return rpc("state_getStorage", [key])

    num, e = rpc("chain_getHeader")
    head = int((num or {}).get("number", "0x0"), 16)
    val, e2 = storage("0x" + (twox128("Session") + twox128("Validators")).hex())
    if not val:
        return row("polkadot", None, url, e2 or "empty", {"head": head}, False,
                   f"Session::Validators unreadable: {e2}")
    raw = bytes.fromhex(val[2:])
    cnt, off = compact(raw)
    addr, nonce, free, picked = None, None, None, None
    for i in range(min(5, cnt)):
        acct = raw[off + 32 * i: off + 32 * i + 32]
        key = "0x" + (twox128("System") + twox128("Account")
                      + hashlib.blake2b(acct, digest_size=16).digest() + acct).hex()
        info, _ = storage(key)
        if not info:
            continue                     # no System.Account entry: not a funded account
        b = bytes.fromhex(info[2:])
        if len(b) != 80:
            continue                     # AccountInfo is 4x u32 + 4x u128; other sizes are not it
        addr, picked = ss58(acct, 0), i
        nonce = int.from_bytes(b[0:4], "little")
        free = int.from_bytes(b[16:32], "little")
        break
    if not addr:
        return row("polkadot", None, url, "200", {"validators": cnt, "head": head}, False,
                   "no System.Account entry (80-byte AccountInfo) among first 5 validators")
    n2, _ = rpc("system_accountNextIndex", [addr])
    f = {"account_info_nonce": nonce, "free_plancks": free, "free_DOT": round(free / 1e10, 4),
         "account_next_index": n2, "validator_set_size": cnt, "chain_head": head,
         "address_source": f"validator #{picked} of the on-chain Session::Validators set"}
    return row("polkadot", addr, url, "200", f, True)


def xrpl():
    url = "https://xrplcluster.com"
    addr = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"      # XRPL genesis account
    d, st = call(url, "POST", {"method": "account_info",
                               "params": [{"account": addr, "ledger_index": "validated", "strict": True}]})
    a = ((d or {}).get("result") or {}).get("account_data") or {}
    f = {"Balance_drops": a.get("Balance"), "Sequence": a.get("Sequence"),
         "OwnerCount": a.get("OwnerCount"), "LedgerEntryType": a.get("LedgerEntryType"),
         "address_source": "XRPL genesis account (well known)"}
    return row("xrpl", addr, url, st, f, st == "200")


def litecoin():
    base = "https://litecoinspace.org/api"
    blocks, st = call(f"{base}/v1/blocks")
    if st != "200" or not blocks:
        return row("litecoin", None, f"{base}/v1/blocks", st, {}, False, f"block list: {st}")
    bhash = blocks[0]["id"]
    txids, st2 = call(f"{base}/block/{bhash}/txids")
    if st2 != "200" or not txids:
        return row("litecoin", None, f"{base}/block/{bhash}/txids", st2, {}, False, f"txids: {st2}")
    tx, st3 = call(f"{base}/tx/{txids[0]}")
    addr = next((v.get("scriptpubkey_address") for v in (tx or {}).get("vout", [])
                 if v.get("scriptpubkey_address")), None)
    if not addr:
        return row("litecoin", None, f"{base}/tx/{txids[0]}", st3, {}, False,
                   "coinbase output carries no address")
    a, st4 = call(f"{base}/address/{addr}")
    cs = (a or {}).get("chain_stats") or {}
    f = {"balance_sat": cs.get("funded_txo_sum", 0) - cs.get("spent_txo_sum", 0),
         "tx_count": cs.get("tx_count"), "funded_txo_sum": cs.get("funded_txo_sum"),
         "address_source": f"coinbase output of block {bhash[:16]}..."}
    return row("litecoin", addr, f"{base}/address/{addr}", st4, f, st4 == "200")


def dogecoin():
    """BlockCypher only: Blockchair answers 430 on every dashboard without a key, so the
    chain -> block -> tx -> output path stays on one host that does not meter reads."""
    base = "https://api.blockcypher.com/v1/doge/main"
    chain, st = call(base)
    height = (chain or {}).get("height")
    if not height:
        return row("dogecoin", None, base, st, {}, False, f"chain info: {st}")
    blk, st2 = call(f"{base}/blocks/{height}")
    txids = (blk or {}).get("txids") or []
    if not txids:
        return row("dogecoin", None, f"{base}/blocks/{height}", st2, {"height": height}, False,
                   "no txids in block")
    tx, st3 = call(f"{base}/txs/{txids[0]}")
    outs = (tx or {}).get("outputs") or []
    addr = next((o["addresses"][0] for o in outs if o.get("addresses")), None)
    if not addr:
        return row("dogecoin", None, f"{base}/txs/{txids[0]}", st3, {"tx": txids[0][:16]}, False,
                   "no output address in transaction")
    a, st4 = call(f"{base}/addrs/{addr}/balance")
    f = {"balance_koinu": (a or {}).get("balance"), "n_tx": (a or {}).get("n_tx"),
         "total_received_koinu": (a or {}).get("total_received"),
         "address_source": f"first output of the first tx in block {height}",
         "blockchair_note": "Blockchair dashboards answer HTTP 430 without a key (observed this session)"}
    return row("dogecoin", addr, f"{base}/addrs/{addr}/balance", st4, f,
               st4 == "200" and (a or {}).get("balance") is not None)


def cardano():
    base = "https://api.koios.rest/api/v1"
    pools, st = call(f"{base}/pool_list?limit=1")
    try:
        reward = pools[0]["reward_addr"]
    except Exception:  # noqa: BLE001
        return row("cardano", None, f"{base}/pool_list?limit=1", st, {}, False, f"pool_list: {st}")
    d, st2 = call(f"{base}/account_info", "POST", {"_stake_addresses": [reward]})
    acct = (d or [{}])[0] if isinstance(d, list) and d else {}
    f = {"stake_address": acct.get("stake_address"), "total_balance_lovelace": acct.get("total_balance"),
         "rewards_available": acct.get("rewards_available"), "delegated_pool": acct.get("delegated_pool"),
         "address_source": "reward account of the first registered pool"}
    # the named blocker: Blockfrost, the other obvious Cardano API, needs a project_id
    _, stbf = call("https://cardano-mainnet.blockfrost.io/api/v0/addresses/" + reward, browser=True)
    f["blockfrost_http_without_key"] = stbf
    return row("cardano", reward, f"{base}/account_info", st2, f, st2 == "200")


def algorand():
    base = "https://mainnet-api.algonode.cloud/v2"
    s, st = call(f"{base}/status")
    rnd = (s or {}).get("last-round")
    if not rnd:
        return row("algorand", None, f"{base}/status", st, {}, False, f"status: {st}")
    blk, st2 = call(f"{base}/blocks/{rnd}")
    snd = None
    for t in ((blk or {}).get("block", {}) or {}).get("txns", []) or []:
        x = t.get("txn") or {}
        if x.get("snd"):
            snd = x["snd"]
            break
    if not snd:
        return row("algorand", None, f"{base}/blocks/{rnd}", st2, {"round": rnd}, False,
                   "no sender in the latest block")
    a, st3 = call(f"{base}/accounts/{snd}")
    f = {"amount_microalgos": a.get("amount"), "status": a.get("status"), "round": a.get("round"),
         "address_source": f"sender in block {rnd}"}
    return row("algorand", snd, f"{base}/accounts/{snd}", st3, f, st3 == "200")


def tezos():
    base = "https://api.tzkt.io/v1"
    acts, st = call(f"{base}/accounts?limit=1&sort.desc=lastActivity")
    try:
        addr = acts[0]["address"]
    except Exception:  # noqa: BLE001
        return row("tezos", None, f"{base}/accounts?limit=1", st, {}, False, f"account list: {st}")
    d, st2 = call(f"{base}/accounts/{addr}")
    f = {"balance_mutez": d.get("balance"), "type": d.get("type"),
         "num_transactions": d.get("numTransactions"), "last_activity": d.get("lastActivity"),
         "address_source": "most recently active account from tzkt"}
    return row("tezos", addr, f"{base}/accounts/{addr}", st2, f, st2 == "200")


FAMS = {"aptos": aptos, "sui": sui, "near": near, "tron": tron, "cosmos": cosmos,
        "polkadot": polkadot, "xrpl": xrpl, "litecoin": litecoin, "dogecoin": dogecoin,
        "cardano": cardano, "algorand": algorand, "tezos": tezos}

if __name__ == "__main__":
    want = sys.argv[1:] or list(FAMS)
    rows = []
    for k in want:
        r = FAMS[k]()
        rows.append(r)
        print(f"--- {r['family']:<10} works={str(r['works']):<5} http={r['http']}")
        print(f"    addr: {r['address_tested']}")
        print(f"    url : {r['url']}")
        print(f"    flds: {json.dumps(r['sample_fields'])[:400]}")
        if r["blocker"]:
            print(f"    BLOCKER: {r['blocker']}")
    # merge by family so re-running one family refreshes one row instead of re-hitting all 12
    merged = {}
    if os.path.exists(OUT):
        with open(OUT) as f:
            merged = {r["family"]: r for r in json.load(f)}
    merged.update({r["family"]: r for r in rows})
    ordered = [merged[k] for k in FAMS if k in merged]
    with open(OUT, "w") as f:
        json.dump(ordered, f, indent=1)
    print(f"\nwrote {OUT} ({len(ordered)} families: {[r['family'] for r in ordered]})")
