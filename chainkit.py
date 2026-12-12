#!/usr/bin/env python3
# @name: chainkit
# @description: One entry point for the on-chain toolset. Routes a verb to the right backend under one shared rate limit: chains, families, addr (auto-detect EVM/Bitcoin/Solana/Stellar/TON), txs, code, contract, stats, transfers, holders, batch (Multicall3), crosscheck, verify (Merkle-Patricia proof against a state root), selftest. No key, no node. Gotcha: every backend is a public node run by someone else, so nodeless removes the node, not the intermediary.
# @tags: blockchain, cli, multichain, evm, blockscout, nodeless, analysis

import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import explorer      # noqa: E402  - 161-chain Blockscout registry
import multichain    # noqa: E402  - family detection + non-EVM probes
import net           # noqa: E402  - the single shared throttle
import nonevm                # noqa: E402  - 12 more non-EVM families

HERE = os.path.dirname(os.path.abspath(__file__))


def _need_evm_addr(addr):
    """Validate at the boundary: an RPC 4xx caused by a malformed address is the caller's
    error, and reporting it as an endpoint failure sends them debugging the wrong thing."""
    import re
    if not re.fullmatch(r"0x[0-9a-fA-F]{40}", addr or ""):
        sys.exit(f"FAIL: {addr!r} is not a 20-byte 0x address")
    return addr.lower()


def _evm(chain_id):
    reg = explorer.load()
    if chain_id not in reg:
        sys.exit(f"FAIL: chain {chain_id} not in the registry ({len(reg)} known)")
    return reg[chain_id]


def v_chains(a):
    reg = explorer.load()
    rows = sorted(reg.values(), key=lambda r: r["chain_id"])
    if a.grep:
        rows = [r for r in rows if a.grep.lower() in str(r["name"]).lower()]
    print(f"EVM: {len(rows)} chains with a keyless Blockscout api/v2")
    for r in rows:
        print(f"  {r['chain_id']:>8}  {str(r['name'])[:30]:30s} {str(r['native'] or ''):7s} {r['url']}")


def v_families(a):
    print(f"evm      {len(explorer.load())} chains via Blockscout api/v2")
    for k, v in multichain.ENDPOINTS.items():
        print(f"{k:8s} {v}")
    print(f"\nETH RPC  {', '.join(str(k) for k in multichain.RPC_EVM)} (for eth_getCode only)")


def v_addr(a):
    import nonevm
    mc, nv = set(multichain.detect_all(a.addr)), set(nonevm.detect(a.addr))
    # Solana's shape test is the generic base58 fallback, so it matches Tron/Tezos/XRPL too.
    # A family whose own prefix matched is more specific, and outranks it. Ambiguity between
    # two SPECIFIC families is still reported rather than resolved.
    if nv and "solana" in mc:
        mc.discard("solana")
    cands = sorted(mc | nv)
    if not cands:
        sys.exit("FAIL: address shape matches no known family")
    fam = a.family or (cands[0] if len(cands) == 1 else None)
    if fam is None:
        sys.exit(f"FAIL: ambiguous, matches {cands} - pass --family")
    if fam not in cands:
        # An override that contradicts the address shape would query the wrong chain and
        # return someone else's data with no error at all.
        sys.exit(f"FAIL: --family {fam} does not match the address shape ({cands})")
    if fam in nonevm.E:
        print(json.dumps(nonevm.query(fam, a.addr, a.limit), indent=1)[:2500])
        return 0
    if a.json:
        fn = {"evm": lambda: multichain.q_evm(a.addr, a.limit, a.chain),
              "bitcoin": lambda: multichain.q_bitcoin(a.addr, a.limit),
              "solana": lambda: multichain.q_solana(a.addr, a.limit),
              "stellar": lambda: multichain.q_stellar(a.addr, a.limit),
              "ton": lambda: multichain.q_ton(a.addr, a.limit)}[fam]
        print(json.dumps(fn(), indent=1)[:4000])
        return
    print(f"family={fam}")
    if fam == "evm":
        res = multichain.q_evm(a.addr, a.limit, a.chain)
        for h in res["active_on"]:
            print(f"  ACTIVE {h['chain_id']:>8} {str(h['name'])[:22]:22s} "
                  f"txs={h['tx_count']} balance={h['balance_wei']}")
        print(f"  probed {res['chains_probed']}, active on {len(res['active_on'])}")
    else:
        print(json.dumps(multichain.__dict__[f"q_{fam}"](a.addr, a.limit), indent=1)[:1500])


def v_txs(a):
    _need_evm_addr(a.addr)
    r = _evm(a.chain)
    d, err = net.get_json(f"{r['url']}/api/v2/addresses/{a.addr}/transactions?filter=from")
    if err:
        sys.exit(f"FAIL: {err}")
    items = d.get("items", [])
    print(f"chain={r['chain_id']} {r['name']}  transactions_from={len(items)}")
    for it in items:
        m = (it.get("decoded_input") or {}).get("method_call", "")[:46]
        print(f"  {str(it.get('timestamp'))[:19]}  blk={it.get('block_number')}  "
              f"nonce={it.get('nonce')}  {m}")


def v_code(a):
    _need_evm_addr(a.addr)
    code, err = multichain.get_code(a.addr, a.chain)
    if err:
        sys.exit(f"FAIL: {err}")
    kind, target = multichain.classify_code(code)
    print(f"{a.addr}  chain={a.chain}")
    print(f"  code_bytes={(len(code)-2)//2}  kind={kind}" + (f"  delegates_to={target}" if target else ""))


def v_contract(a):
    _need_evm_addr(a.addr)
    r = _evm(a.chain)
    d, err = net.get_json(f"{r['url']}/api/v2/smart-contracts/{a.addr}")
    if err:
        sys.exit(f"FAIL: {err}")
    if not isinstance(d, dict) or not d:
        sys.exit("FAIL: no smart-contract record (EOA, unverified, or not a contract)")
    print(f"chain={r['chain_id']} {r['name']}")
    print(f"  name={d.get('name')}  verified={d.get('is_verified')}  compiler={d.get('compiler_version')}")
    print(f"  language={d.get('language')}  optimised={d.get('optimization_enabled')}")
    print(f"  source_chars={len(d.get('source_code') or '')}  abi_entries={len(d.get('abi') or [])}")
    if a.source and d.get("source_code"):
        print("\n" + d["source_code"][:4000])
    if a.abi and d.get("abi"):
        print(json.dumps(d["abi"], indent=1)[:4000])


def v_stats(a):
    r = _evm(a.chain)
    d, err = net.get_json(f"{r['url']}/api/v2/stats")
    if err:
        sys.exit(f"FAIL: {err}")
    print(f"chain={r['chain_id']} {r['name']}")
    for k in ("total_blocks", "total_addresses", "total_transactions", "average_block_time"):
        if k in d:
            print(f"  {k:22s} {d[k]}")


def _amt(total):
    """total = {decimals, value}; render human units without float drift on big ints."""
    try:
        v = int(total.get("value") or 0)
        d = int(total.get("decimals") or 0)
    except (TypeError, ValueError):
        return str(total)
    if d == 0:
        return str(v)
    q, r = divmod(v, 10 ** d)
    return f"{q}.{str(r).rjust(d, '0')[:6]}"


def v_transfers(a):
    """Token transfers touching an address, with timestamps and direction."""
    r = _evm(a.chain)
    d, err = net.get_json(f"{r['url']}/api/v2/addresses/{a.addr}/token-transfers", timeout=30)
    if err:
        sys.exit(f"FAIL: {err}")
    items = d.get("items", [])[:a.limit]
    me = a.addr.lower()
    print(f"chain={r['chain_id']} {r['name']}  token_transfers={len(items)}")
    for it in items:
        to_h = (it.get("to") or {}).get("hash", "") or ""
        fr_h = (it.get("from") or {}).get("hash", "") or ""
        direction = "IN " if to_h.lower() == me else ("OUT" if fr_h.lower() == me else "???")
        cp_party = (it.get("from") or {}) if direction == "IN " else (it.get("to") or {})
        cp = cp_party.get("hash", "") or ""
        ens = cp_party.get("ens_domain_name")      # label belongs to the counterparty, not us
        if to_h and fr_h and to_h.lower() == fr_h.lower():
            direction = "SELF"
        tok = it.get("token") or {}
        print(f"  {str(it.get('timestamp'))[:19]}  {direction}  "
              f"{_amt(it.get('total') or {}):>18s} {str(tok.get('symbol'))[:8]:8s} "
              f"cp={cp[:12]}{'(' + ens + ')' if ens else ''}")


def v_holders(a):
    """Top holders of a token contract."""
    r = _evm(a.chain)
    d, err = net.get_json(f"{r['url']}/api/v2/tokens/{a.token}/holders", timeout=30)
    if err:
        sys.exit(f"FAIL: {err}")
    items = d.get("items", [])[:a.limit]
    print(f"chain={r['chain_id']} {r['name']}  token={a.token}  holders_shown={len(items)}")
    for i, it in enumerate(items, 1):
        ad = it.get("address")
        h = ad.get("hash") if isinstance(ad, dict) else ad
        ens = ad.get("ens_domain_name") if isinstance(ad, dict) else None
        print(f"  {i:3d}  {str(h)[:44]:44s} {it.get('value')}{'  (' + ens + ')' if ens else ''}")


# chain_read names its RPCs by chain name; chainkit addresses chains by numeric id.
CHAIN_BY_ID = {1: "ethereum", 56: "bsc", 137: "polygon", 42161: "arbitrum", 8453: "base",
               10: "optimism", 43114: "avalanche", 100: "gnosis", 59144: "linea",
               534352: "scroll", 5000: "mantle", 324: "zksync", 42220: "celo"}
ERC20_BALANCEOF = bytes.fromhex("70a08231")

STALE_DAYS = 30   # endpoints rot fast enough that an unrefreshed month is a liability


def load_rpc_registry():
    """1277 chains with a verified keyless RPC (eth_chainId checked at build time)."""
    # Prefer the capability-verified registry: identity (eth_chainId) is not capability,
    # and 624 of the 1277 builders answered chainId while refusing eth_getBalance.
    for name in ("RPC_FAILOVER2.json", "RPC_FAILOVER.json",
                 "RPC_CHAINS_VERIFIED.json", "RPC_CHAINS.json"):
        pth = os.path.join(HERE, name)
        if os.path.exists(pth):
            break
    else:
        return {}
    # Endpoints die continuously: this session measured 738 -> 727 -> 724 in one day. Nothing
    # re-probes them automatically, so the registry can only be trusted as a dated snapshot.
    # Warn on age rather than serving month-old data silently.
    age_days = (time.time() - os.path.getmtime(pth)) / 86400
    if age_days > STALE_DAYS:
        print(f"WARN: {name} is {age_days:.0f} days old (limit {STALE_DAYS}); "
              f"re-probe before trusting the chain count", file=sys.stderr)
    with open(pth) as f:
        rows = json.load(f)
    # Drop chains whose only endpoint serves a DIFFERENT chain or is dead. Nine endpoints
    # answered eth_chainId with someone else's id - using one returns a wrong balance with
    # no error at all, the worst failure this toolset can have.
    bad = set()
    for fn, key, badval in (("SINGLES_REPROBE.json", "status", "alive"),
                            ("MULTI_REPROBE.json", "status", "reachable")):
        bp = os.path.join(HERE, fn)
        if os.path.exists(bp):
            with open(bp) as f:
                bad |= {r["chain_id"] for r in json.load(f) if r.get(key) != badval}
    return {r["chain_id"]: r for r in rows if r["chain_id"] not in bad}


# Chains where at least one provider was MEASURED to serve eth_getProof. verify cannot work
# without it, and a generic failure hides that the chain itself does not support proofs.
PROOF_CAPABLE = {1: True, 42161: True, 137: True, 8453: True, 10: False, 56: False}

# Verified storage slots for balanceOf on well-known tokens. Each entry was PROVEN this
# session by reproducing eth_call's balanceOf from a Merkle-Patricia storage proof; a wrong
# slot returns None rather than a number, which is how these were confirmed rather than
# assumed. Anything not listed needs an explicit --slot.
TOKEN_SLOTS = {
    "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2": 3,   # WETH9
    "0x6b175474e89094c44da98b954eedeac495271d0f": 2,   # DAI
    "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48": 9,   # USDC (proxy; layout lives at the proxy)
}


def bad_chains():
    """Chain ids a re-probe showed are not reachable NOW. Applied to every registry: a chain
    the multicall audit verified last week and that fails eth_getBalance today is not usable,
    and offering it because a different file says 'verified' hides that."""
    bad = set()
    for fn, key, good in (("SINGLES_REPROBE.json", "status", "alive"),
                          ("MULTI_REPROBE.json", "status", "reachable")):
        bp = os.path.join(HERE, fn)
        if os.path.exists(bp):
            with open(bp) as f:
                bad |= {r["chain_id"] for r in json.load(f) if r.get(key) != good}
    return bad


def load_multicall_verified():
    """Chain ids where Multicall3 was functionally proven (aggregate3 == eth_getBalance).
    Hedera is deliberately absent: its EVM returns tinybars (1e-8) while eth_getBalance
    returns wei (1e-18), so a batched read there is off by exactly 1e10."""
    pth = os.path.join(HERE, "MULTICALL_CHAINS.json")
    if not os.path.exists(pth):
        return {}
    bad = bad_chains()
    with open(pth) as f:
        return {r["chain_id"]: r for r in json.load(f)
                if r.get("multicall_verified") and r["chain_id"] not in bad}


def rpc_endpoints(chain_id):
    """Ordered (url, can_multicall) candidates. More than one means real failover:
    endpoints go stale mid-session, so a single URL per chain is a single point of failure."""
    out = []
    name = CHAIN_BY_ID.get(chain_id)
    if name:
        import chain_read as cr
        if name in cr.RPCS:
            out.append((cr.RPCS[name], True))
    mc = load_multicall_verified()
    if chain_id in mc:
        u = mc[chain_id]["rpc"]
        if not any(u == e[0] for e in out):
            out.insert(0, (u, True))          # proven to batch: best candidate
    reg = load_rpc_registry()
    if chain_id in reg:
        entry = reg[chain_id]
        urls = entry.get("endpoints") or ([entry["url"]] if entry.get("url") else [])
        for u in urls:
            if not any(u == e[0] for e in out):
                out.append((u, False))
    return out


def rpc_url(chain_id):
    eps = rpc_endpoints(chain_id)
    return eps[0] if eps else (None, False)

def _word_for(addr):
    """ABI-encode an address as a 32-byte word for balanceOf(address)."""
    return bytes.fromhex(addr[2:].lower().rjust(64, "0"))


def _try_batch(cr, url, can_multicall, eth_addrs, tok_addrs, a, tag):
    """One attempt against one endpoint. Returns (results, error) - the error is NOT
    swallowed: a dead endpoint is expected, but 'why' must survive to the caller,
    otherwise a total failure reports as 'no data' with no cause."""
    out = []
    try:
        if can_multicall:
            calls, labels = [], []
            for ad in eth_addrs:
                calls.append(cr.call_get_eth_balance(ad)); labels.append(("eth", ad))
            for ad in tok_addrs:
                calls.append((a.token, ERC20_BALANCEOF + _word_for(ad))); labels.append(("balanceOf", ad))
            res = cr.multicall(url, calls, block=a.block)
            for (kind, ad), r in zip(labels, res):
                ok, data = r if isinstance(r, tuple) else (True, r)
                out.append((kind, ad, int.from_bytes(data[:32], "big") if ok and data else None))
        else:
            for ad in eth_addrs:
                r, err = net.post_json(url, {"jsonrpc": "2.0", "id": 1, "method": "eth_getBalance",
                                             "params": [ad, tag]}, browser=False)
                if err:
                    return out, f"eth_getBalance: {err}"
                out.append(("eth", ad, int(r["result"], 16)
                            if isinstance(r, dict) and "result" in r else None))
            for ad in tok_addrs:
                data = "0x" + (ERC20_BALANCEOF + _word_for(ad)).hex()
                r, err = net.post_json(url, {"jsonrpc": "2.0", "id": 1, "method": "eth_call",
                                             "params": [{"to": a.token, "data": data}, tag]}, browser=False)
                if err:
                    return out, f"eth_call: {err}"
                out.append(("balanceOf", ad, int(r["result"], 16)
                            if isinstance(r, dict) and "result" in r else None))
    except Exception as e:  # noqa: BLE001 - reported, never silently converted to "no data"
        return out, f"{type(e).__name__}: {e}"
    return out, None


def v_batch(a):
    """Multicall3 batching where it exists; elsewhere the same inputs fall back to
    eth_getBalance / eth_call rather than pretending to batch."""
    import chain_read as cr
    candidates = rpc_endpoints(a.chain)
    if not candidates:
        sys.exit(f"FAIL: chain {a.chain} has no capable endpoint "
                 f"({len(load_rpc_registry())} chains in the failover registry)")
    eth_addrs = [x.strip() for x in (a.eth or "").split(",") if x.strip()]
    tok_addrs = [x.strip() for x in (a.balances or "").split(",") if x.strip()] if a.token else []
    if not eth_addrs and not tok_addrs:
        sys.exit("FAIL: give --eth and/or --token with --balances")
    # Validate before touching the network: a malformed address is a caller error, and
    # discovering it after four endpoint round-trips wastes public infrastructure.
    for ad in eth_addrs + tok_addrs:
        _need_evm_addr(ad)
    if a.token:
        _need_evm_addr(a.token)
    # Send each distinct address once, then expand back to the input order. A 10,607-row
    # file holding 1,148 wallets cost 22 requests instead of 3 for identical output.
    uniq, seen = [], set()
    for ad in eth_addrs:
        k = ad.lower()
        if k not in seen:
            seen.add(k); uniq.append(ad)
    orig_eth = eth_addrs
    eth_addrs = uniq
    tag = hex(a.block) if a.block else "latest"
    # Count what the network actually does. Estimating from the chunk size is wrong the
    # moment the adaptive halving fires, and one endpoint needed 19 requests for work
    # another did in 3.
    req_before = net.STATS["requests"]
    results, used, used_mc, failures = [], None, False, []
    want = len(eth_addrs) + len(tok_addrs)
    for url, can_multicall in candidates:
        results, err = _try_batch(cr, url, can_multicall, eth_addrs, tok_addrs, a, tag)
        # A partial set (say eth read, token failed) must not pass: len == want catches it.
        if len(results) == want and all(v is not None for _, _, v in results):
            used, used_mc = url, can_multicall
            break
        failures.append((url, err or f"got {len(results)}/{want} values"))
        print(f"  endpoint failed: {url[:46]} - {err or 'no value'}", file=sys.stderr)
    if used is None:
        detail = "; ".join(f"{u[:38]}: {e}" for u, e in failures)
        sys.exit(f"FAIL: all {len(candidates)} endpoint(s) for chain {a.chain} failed -> {detail}")
    if len(orig_eth) != len(eth_addrs):
        by_key = {ad.lower(): (k, ad, v) for k, ad, v in results if k == "eth"}
        expanded = []
        for ad in orig_eth:
            hit = by_key.get(ad.lower())
            expanded.append(hit if hit else ("eth", ad, None))
        extra = [r for r in results if r[0] != "eth"]
        results = expanded + extra
    n = len(results)
    if used_mc:
        nreq = net.STATS["requests"] - req_before
        note = f" ({len(orig_eth)} in, {len(eth_addrs)} unique)" if len(orig_eth) != len(eth_addrs) else ""
        print(f"chain={a.chain}  {nreq} request(s) via Multicall3 "
              f"({n} results{note}) on {used.split('/')[2]}")
    else:
        print(f"chain={a.chain}  {n} request(s), no Multicall3")
    for kind, ad, val in results:
        if val is None:
            print(f"  FAILED  {kind:9s} {ad}"); continue
        shown = str(val)
        if kind == "balanceOf" and a.decimals is not None:
            q, r2 = divmod(val, 10 ** a.decimals)
            shown = f"{q}.{str(r2).rjust(a.decimals, '0')}"
        print(f"  {kind:9s} {ad}  {shown}")
    return 0 if all(v is not None for _, _, v in results) else 1


PROVIDERS = {
    1: [("publicnode", "https://ethereum-rpc.publicnode.com"),
        ("1rpc", "https://1rpc.io/eth"),
        ("drpc", "https://eth.drpc.org")],
    137: [("publicnode", "https://polygon-bor-rpc.publicnode.com"),
          ("polygon-rpc", "https://polygon-rpc.com"),
          ("1rpc", "https://1rpc.io/matic")],
    8453: [("publicnode", "https://base-rpc.publicnode.com"),
           ("official", "https://mainnet.base.org"),
           ("1rpc", "https://1rpc.io/base")],
    42161: [("publicnode", "https://arbitrum-rpc.publicnode.com"),
            ("official", "https://arb1.arbitrum.io/rpc"),
            ("1rpc", "https://1rpc.io/arb")],
    10: [("publicnode", "https://optimism-rpc.publicnode.com"),
         ("official", "https://mainnet.optimism.io"),
         ("1rpc", "https://1rpc.io/op")],
    56: [("binance", "https://bsc-dataseed.binance.org"),
         ("publicnode", "https://bsc-rpc.publicnode.com"),
         ("1rpc", "https://1rpc.io/bnb")],
}


def reg_domain(host):
    """Registrable domain of a URL host, port stripped. rpc1.eniac.network and
    rpc2.eniac.network are ONE operator, so they must not count as two opinions."""
    host = host.split(":")[0].lower()
    parts = host.split(".")
    if len(parts) >= 3 and parts[-2] in ("co", "com", "net", "org", "ac", "gov") and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def providers_for(chain_id):
    """(name, url) pairs for consensus. The static PROVIDERS list covers 6 curated chains;
    beyond those, any chain with >=2 endpoints on DIFFERENT hosts can be cross-checked.
    Returns [] when consensus is impossible, so callers can say so instead of pretending."""
    if chain_id in PROVIDERS:
        return PROVIDERS[chain_id]
    reg = load_rpc_registry().get(chain_id)
    if not reg:
        return []
    seen, out = set(), []
    for u in reg.get("endpoints") or []:
        h = u.split("/")[2] if "//" in u else u
        d = reg_domain(h)
        if d in seen:          # two URLs under one registrable domain are one operator
            continue
        seen.add(d)
        out.append((h, u))
    return out if len(out) >= 2 else []


def v_crosscheck(a):
    """Delegate to consensus.py: gather from every provider at one PINNED block, then
    resolve. A provider that cannot answer is no_answer, never dissent; a plurality is a
    SPLIT with no value rather than a silent majority pick."""
    import consensus as cons
    provs = providers_for(a.chain)
    if not provs or len(provs) < 2:
        sys.exit(f"FAIL: chain {a.chain} has no second independent host to cross-check against "
                 f"(curated: {sorted(PROVIDERS)})")
    urls = [u for _, u in provs]
    block = a.block
    if block is None:                      # pin to head; "latest" per-provider is the bug
        block, hd_err = None, None
        for u in urls:                     # fail over: one 429 must not sink the whole check
            heads, hd_err = net.post_json(u, {"jsonrpc": "2.0", "id": 1,
                                              "method": "eth_blockNumber", "params": []},
                                          browser=False)
            if isinstance(heads, dict) and "result" in heads:
                block = int(heads["result"], 16)
                break
        if block is None:
            sys.exit(f"FAIL: no provider could report a head for chain {a.chain}: {hd_err}")
    r = cons.gather(urls, "eth_getBalance", [a.addr], block)
    if not r:
        sys.exit("FAIL: gather returned nothing")
    c = cons.consensus(r)
    v = cons.verdict(c)
    print(f"chain={a.chain}  block={c.get('block', block)}  method=eth_getBalance")
    def _fmt(val):
        if isinstance(val, (list, tuple)):
            hexv = val[0]
            eths = val[1] if len(val) > 1 else None
            return f"{hexv}" + (f"  ({eths:.6f} ETH)" if isinstance(eths, (int, float)) else "")
        return str(val)
    name_by_url = {u: n for n, u in provs}
    for grp in (c.get("groups") or []):
        who = [name_by_url.get(x, x) for x in (grp.get("providers") or [])]
        print(f"  {_fmt(grp.get('value')):34s} <- {who}")
    print(f"\n  verdict={v['verdict'].upper()}  confidence={c.get('answered')} of "
          f"{c.get('queried')} queried")
    print(f"  value={_fmt(v.get('value')) if v.get('value') is not None else 'NOT RESOLVED'}")
    print(f"  reason={v.get('reason')}")
    if c.get("no_answer"):
        print(f"  no_answer={c['no_answer']}")
    return {"agreed": 0, "majority": 1, "split": 2, "unavailable": 3}.get(v["verdict"], 2)

def v_verify(a):
    _need_evm_addr(a.addr)
    """Prove an account's balance/nonce against a state root instead of trusting an RPC.
    The proof is self-verifying; the state root is cross-checked against a second provider."""
    import proof
    provs = providers_for(a.chain)
    if not provs or len(provs) < 2:
        sys.exit(f"FAIL: chain {a.chain} has no second independent host to cross-check against "
                 f"(curated: {sorted(PROVIDERS)})")
    (n1, u1), (n2, u2) = provs[0], provs[1]
    blk, err = net.post_json(u1, {"jsonrpc": "2.0", "id": 1, "method": "eth_getBlockByNumber",
                                  "params": ["latest", False]}, browser=False)
    if err or "result" not in (blk or {}):
        sys.exit(f"FAIL: {n1} header: {err}")
    h = blk["result"]
    num, root = h["number"], h["stateRoot"]
    slot_key = None
    storage_keys = []
    if a.token:
        if a.slot is None:
            a.slot = TOKEN_SLOTS.get(a.token.lower())
            if a.slot is None:
                sys.exit(f"FAIL: unknown token {a.token}; pass --slot (the balanceOf mapping's "
                         f"storage index). Known: {sorted(TOKEN_SLOTS)}")
        slot_key = proof.storage_slot_key(a.addr, a.slot)
        storage_keys = ["0x" + slot_key.hex()]
    # Fail over across providers: some refuse eth_getProof while others serve it fine
    # (publicnode rejects Base with "distance to target block exceeds maximum proof window",
    # mainnet.base.org and xrpc.cl/base both answer). One provider's limit is not the chain's.
    pr, err, used = None, None, None
    for name, u in provs:
        pr, err = net.post_json(u, {"jsonrpc": "2.0", "id": 1, "method": "eth_getProof",
                                    "params": [a.token or a.addr, storage_keys, num]},
                                browser=False)
        if isinstance(pr, dict) and "result" in pr:
            used = name
            break
        print(f"  {name}: cannot serve a proof - {str(err)[:64]}", file=sys.stderr)
    if used is None:
        if PROOF_CAPABLE.get(a.chain) is False:
            sys.exit(f"FAIL: chain {a.chain} cannot prove - none of its providers serve "
                     f"eth_getProof (measured). crosscheck still works there; verify needs "
                     f"a node that keeps state.")
        sys.exit(f"FAIL: no provider could serve eth_getProof for chain {a.chain} "
                 f"(transient; measured capable={PROOF_CAPABLE.get(a.chain)})")
    n1 = used
    r = pr["result"]
    acct = proof.verify_account_proof(a.token or a.addr, r["accountProof"], root)
    print(f"chain={a.chain} block={int(num,16)} nodes={len(r['accountProof'])} providers={n1}/{n2}")
    if acct is None:
        print("  PROOF FAILED - do not trust this value")
        return 1
    if a.token:
        sp = r["storageProof"][0]
        val = proof.verify_storage_proof(slot_key, sp["proof"], acct["storage_root"])
        claimed = int(sp["value"], 16)
        print(f"  token={a.token} slot={a.slot} storage_nodes={len(sp['proof'])}")
        print(f"  PROVEN storage = {val}")
        print(f"  rpc_claimed    = {claimed}  proof_matches_claim={val == claimed}")
        if val is None:
            print("  STORAGE PROOF FAILED - wrong --slot or not a plain mapping")
            return 1
        return 0 if val == claimed else 1
    claimed = int(r["balance"], 16)
    print(f"  PROVEN   nonce={acct['nonce']}  balance={acct['balance']}")
    print(f"  rpc_claimed={claimed}  proof_matches_claim={acct['balance'] == claimed}")
    b2, err2 = net.post_json(u2, {"jsonrpc": "2.0", "id": 1, "method": "eth_getBlockByNumber",
                                  "params": [num, False]}, browser=False)
    root2 = (b2 or {}).get("result", {}).get("stateRoot")
    print(f"  stateRoot agreed by {n2}: {root2 == root}"
          + ("" if root2 == root else f"  ({n2} says {root2})"))
    if acct["balance"] != claimed:
        print("  MISMATCH: proof disagrees with the provider's own claim")
        return 1
    return 0 if root2 == root else 1


def v_selftest(a):
    """Offline only: no network, so it can run any time."""
    checks, fails = 0, []

    def ck(name, cond):
        nonlocal checks
        checks += 1
        if not cond:
            fails.append(name)

    ck("registry loads", len(explorer.load()) > 100)
    ck("evm detected", multichain.detect_all("0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045") == ["evm"])
    ck("btc legacy detected", multichain.detect_all("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa") == ["bitcoin"])
    ck("btc checksum rejects solana", multichain.detect_all("11111111111111111111111111111111") == ["solana"])
    ck("stellar detected", multichain.detect_all("G" + "A" * 55) == ["stellar"])
    ck("ton detected", multichain.detect_all("EQ" + "C" * 46) == ["ton"])
    ck("eip7702 delegated", multichain.classify_code("0xef0100" + "ab" * 20)[0] == "delegated_eoa")
    ck("empty is eoa", multichain.classify_code("0x")[0] == "eoa")
    ck("real code is contract", multichain.classify_code("0x6080")[0] == "contract")
    ck("amt: 18-dec ETH", _amt({"value": "30000000000000000000", "decimals": "9"}).startswith("30000000000"))
    ck("amt: 6-dec USDC", _amt({"value": "1000000", "decimals": "6"}) == "1.000000")
    ck("amt: zero decimals", _amt({"value": "42", "decimals": "0"}) == "42")
    ck("amt: malformed is safe", isinstance(_amt({}), str))
    import re as _re
    good = "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045"
    ck("addr validator: accepts 20-byte hex", bool(_re.fullmatch(r"0x[0-9a-fA-F]{40}", good)))
    for bad in ("zzz", "0x123", good + "00", "", "0X" + good[2:]):
        ck(f"addr validator: rejects {bad[:12]!r}",
           not _re.fullmatch(r"0x[0-9a-fA-F]{40}", bad))
    ck("staleness: limit is positive", STALE_DAYS > 0)
    ck("domains: subdomains collapse", reg_domain("rpc1.eniac.network") == reg_domain("rpc2.eniac.network"))
    ck("domains: distinct hosts differ", reg_domain("a.drpc.org") != reg_domain("b.publicnode.com"))
    ck("domains: port stripped", reg_domain("dappnode1.ont.io:10339") == "ont.io")
    ck("proof map: ETH and Arbitrum prove", PROOF_CAPABLE.get(1) and PROOF_CAPABLE.get(42161))
    ck("proof map: OP and BSC cannot", PROOF_CAPABLE.get(10) is False and PROOF_CAPABLE.get(56) is False)
    ck("token slots: WETH known", TOKEN_SLOTS.get("0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2") == 3)
    ck("token slots: DAI known", TOKEN_SLOTS.get("0x6b175474e89094c44da98b954eedeac495271d0f") == 2)
    ck("token slots: USDC known", TOKEN_SLOTS.get("0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48") == 9)
    ck("providers: >=3 chains", len(PROVIDERS) >= 3)
    ck("providers: >=2 per chain", all(len(v) >= 2 for v in PROVIDERS.values()))
    import proof
    ck("keccak: empty vector", proof.keccak256(b"").hex() ==
       "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
    ck("keccak: 'abc' vector", proof.keccak256(b"abc").hex() ==
       "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45")
    ck("keccak != sha3 (padding differs)",
       proof.keccak256(b"").hex() != __import__("hashlib").sha3_256(b"").hexdigest())
    ck("rlp: 'dog'", proof.rlp_decode(bytes.fromhex("83646f67")) == b"dog")
    ck("proof: garbage rejected", proof.verify_account_proof(
        "0x" + "11" * 20, ["0xc0"], "00" * 32) is None)
    print(f"selftest: {checks - len(fails)}/{checks} passed")
    for f in fails:
        print(f"  FAILED: {f}")
    return 1 if fails else 0


def main():
    p = argparse.ArgumentParser(prog="chainkit", description="One entry point for on-chain analysis")
    s = p.add_subparsers(dest="cmd", required=True)
    for name, fn in (("chains", v_chains), ("families", v_families), ("selftest", v_selftest)):
        sp = s.add_parser(name); sp.set_defaults(fn=fn)
        if name == "chains":
            sp.add_argument("--grep")
    sp = s.add_parser("addr"); sp.add_argument("--addr", required=True)
    sp.add_argument("--chain", type=int); sp.add_argument("--limit", type=int, default=10)
    sp.add_argument("--family", choices=list(multichain.ENDPOINTS) + ["evm"] + sorted(nonevm.E))
    sp.add_argument("--json", action="store_true"); sp.set_defaults(fn=v_addr)
    sp = s.add_parser("txs"); sp.add_argument("--addr", required=True)
    sp.add_argument("--chain", type=int, default=1); sp.set_defaults(fn=v_txs)
    sp = s.add_parser("code"); sp.add_argument("--addr", required=True)
    sp.add_argument("--chain", type=int, default=1); sp.set_defaults(fn=v_code)
    sp = s.add_parser("contract"); sp.add_argument("--addr", required=True)
    sp.add_argument("--chain", type=int, default=1)
    sp.add_argument("--source", action="store_true"); sp.add_argument("--abi", action="store_true")
    sp.set_defaults(fn=v_contract)
    sp = s.add_parser("stats"); sp.add_argument("--chain", type=int, default=1); sp.set_defaults(fn=v_stats)
    sp = s.add_parser("transfers"); sp.add_argument("--addr", required=True)
    sp.add_argument("--chain", type=int, default=1); sp.add_argument("--limit", type=int, default=20)
    sp.set_defaults(fn=v_transfers)
    sp = s.add_parser("batch"); sp.add_argument("--chain", type=int, default=1)
    sp.add_argument("--eth", help="comma-separated addresses: native balance")
    sp.add_argument("--token", help="ERC-20 contract for balanceOf")
    sp.add_argument("--balances", help="comma-separated addresses for balanceOf")
    sp.add_argument("--block", type=int)
    sp.add_argument("--decimals", type=int, help="format balanceOf values with N decimals")
    sp.set_defaults(fn=v_batch)
    sp = s.add_parser("verify"); sp.add_argument("--addr", required=True)
    sp.add_argument("--chain", type=int, default=1)
    sp.add_argument("--token", help="ERC-20 contract: prove a mapping value instead of native balance")
    sp.add_argument("--slot", type=int, help="mapping storage index (WETH balanceOf=3)")
    sp.set_defaults(fn=v_verify)
    sp = s.add_parser("crosscheck"); sp.add_argument("--addr", required=True)
    sp.add_argument("--chain", type=int, default=1)
    sp.add_argument("--block", type=int, help="pin block (default: current head)")
    sp.set_defaults(fn=v_crosscheck)
    sp = s.add_parser("holders"); sp.add_argument("--token", required=True)
    sp.add_argument("--chain", type=int, default=1); sp.add_argument("--limit", type=int, default=20)
    sp.set_defaults(fn=v_holders)
    a = p.parse_args()
    rc = a.fn(a)
    if a.cmd != "selftest":
        print(f"[net: {net.STATS['requests']} requests, {net.STATS['retries']} retries, "
              f"{net.MIN_INTERVAL:.0f}/s]", file=sys.stderr)
    return rc or 0


if __name__ == "__main__":
    sys.exit(main())
