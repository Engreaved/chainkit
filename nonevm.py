#!/usr/bin/env python3
# @name: nonevm-families
# @description: Address-level reads for 12 non-EVM chains (Aptos, Sui, Near, Tron, Cosmos, Polkadot, XRP, Litecoin, Dogecoin, Cardano, Algorand, Tezos) over keyless public APIs. Every endpoint was verified with a real address before being added. Gotcha: 0x+64hex is BOTH Aptos and Sui, so detection returns candidates and refuses to guess; Polkadot has no keyless REST for balances, only nonce via system_accountNextIndex, and that limit is stated rather than papered over.
# @tags: blockchain, non-evm, aptos, sui, near, tron, cosmos, polkadot, xrpl, cardano, algorand, tezos

import json
import re
import sys

import net

E = {
    "aptos": "https://fullnode.mainnet.aptoslabs.com/v1",
    "sui": "https://graphql.mainnet.sui.io/graphql",
    "near": "https://rpc.mainnet.near.org",
    "tron": "https://api.trongrid.io",
    "cosmos": "https://cosmos-rest.publicnode.com",
    "polkadot": "https://rpc.polkadot.io",
    "xrpl": "https://s1.ripple.com:51234",
    "litecoin": "https://litecoinspace.org/api",
    "dogecoin": "https://api.blockcypher.com/v1/doge/main",
    "cardano": "https://api.koios.rest/api/v1",
    "algorand": "https://mainnet-api.algonode.cloud/v2",
    "tezos": "https://api.tzkt.io/v1",
}

B32 = r"[A-Z2-7]"


def detect(addr):
    """Every non-EVM family this address could belong to. Ambiguity is returned, not resolved."""
    c = []
    if re.fullmatch(r"0x[0-9a-fA-F]{1,64}", addr) and len(addr) > 42:
        c += ["aptos", "sui"]                      # identical shape, genuinely ambiguous
    if addr.endswith(".near") or addr == "near" or re.fullmatch(r"[a-z0-9._-]{2,64}", addr):
        if addr == "near" or addr.endswith(".near"):
            c.append("near")
    if re.fullmatch(r"T[1-9A-HJ-NP-Za-km-z]{33}", addr):
        c.append("tron")
    # Cardano uses the same bech32 shape; its stake1/addr1 prefixes must not read as Cosmos.
    if re.fullmatch(r"[a-z]+1[02-9ac-hj-np-z]{30,58}", addr) and \
            not addr.startswith(("stake1", "addr1", "stake_test1")):
        c.append("cosmos")
    if re.fullmatch(r"r[1-9A-HJ-NP-Za-km-z]{24,34}", addr):
        c.append("xrpl")
    if re.fullmatch(r"[LM][1-9A-HJ-NP-Za-km-z]{26,34}", addr) or addr.startswith("ltc1"):
        c.append("litecoin")
    if re.fullmatch(r"D[1-9A-HJ-NP-Za-km-z]{33}", addr):
        c.append("dogecoin")
    if addr.startswith(("stake1", "addr1", "stake_test1")):
        c.append("cardano")
    if re.fullmatch(B32 + r"{57}[A-Z2-7]", addr):
        c.append("algorand")
    if re.fullmatch(r"(tz[1-4]|KT1)[1-9A-HJ-NP-Za-km-z]{33}", addr):
        c.append("tezos")
    if re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]{47,48}", addr):
        c.append("polkadot")                       # SS58; shares base58 with several families
    return sorted(set(c))


def query(family, addr, limit=5):
    f = globals().get("q_" + family)
    if not f:
        return {"family": family, "error": "no query implemented"}
    try:
        return f(addr, limit)
    except Exception as e:  # noqa: BLE001 - surfaced, never swallowed
        return {"family": family, "error": f"{type(e).__name__}: {e}"}


def q_aptos(a, limit):
    """Aptos has no /balance endpoint; APT lives in a CoinStore resource. An account with
    no resources holds zero - that is 0, not None, and the difference matters."""
    d, err = net.get_json(f"{E['aptos']}/accounts/{a}", browser=False)
    if err:
        return {"family": "aptos", "error": err}
    res, rerr = net.get_json(f"{E['aptos']}/accounts/{a}/resources", browser=False)
    n_res = len(res) if isinstance(res, list) else None
    bal, note = 0, None
    if isinstance(res, list):
        for r in res:
            t = r.get("type", "")
            if "CoinStore" in t and "AptosCoin" in t:
                try:
                    bal += int((r.get("data") or {}).get("coin", {}).get("value", 0))
                except (TypeError, ValueError):
                    note = "unparseable CoinStore"
    elif rerr:
        note = f"resources: {rerr}"
    return {"family": "aptos", "sequence_number": (d or {}).get("sequence_number"),
            "balance_octas": bal, "note": note, "resources": n_res}


def q_sui(a, limit):
    """The singular balance field takes a MoveType and rejects a plain string; the plural
    `balances` connection works and returns an empty list for an unfunded account."""
    q = {"query": '{ address(address: "%s") { balances(first: 20) '
                  '{ nodes { coinType { repr } totalBalance } } } }' % a}
    r, err = net.post_json(E["sui"], q, browser=False)
    if err:
        return {"family": "sui", "error": err}
    try:
        nodes = r["data"]["address"]["balances"]["nodes"] or []
    except (KeyError, TypeError):
        return {"family": "sui", "raw": json.dumps(r)[:200]}
    sui = sum(int(n.get("totalBalance") or 0) for n in nodes
              if "sui::SUI" in str((n.get("coinType") or {}).get("repr", "")))
    return {"family": "sui", "balance_mist": sui, "coins_held": len(nodes)}


def q_near(a, limit):
    r, err = net.post_json(E["near"], {"jsonrpc": "2.0", "id": 1, "method": "query",
                                      "params": {"request_type": "view_account",
                                                 "finality": "final", "account_id": a}}, browser=False)
    if err:
        return {"family": "near", "error": err}
    res = (r or {}).get("result") or {}
    # NEAR has no account-level nonce: each access key carries its own. Reporting a single
    # number here would be inventing one, so the field is named for what it really is.
    return {"family": "near", "amount_yocto": res.get("amount"),
            "nonce": None,
            "note": "NEAR nonce is per access key, not per account; see view_access_key_list"}


def q_tron(a, limit):
    d, err = net.get_json(f"{E['tron']}/v1/accounts/{a}", browser=False)
    if err:
        return {"family": "tron", "error": err}
    rows = (d or {}).get("data") or [{}]
    x = rows[0]
    return {"family": "tron", "balance_sun": x.get("balance"),
            "trc20_entries": len(x.get("trc20") or [])}


def q_cosmos(a, limit):
    acc, err = net.get_json(f"{E['cosmos']}/cosmos/auth/v1beta1/accounts/{a}", browser=False)
    if err:
        return {"family": "cosmos", "error": err}
    bal, _ = net.get_json(f"{E['cosmos']}/cosmos/bank/v1beta1/balances/{a}", browser=False)
    acct = ((acc or {}).get("account") or {})
    return {"family": "cosmos", "account_number": acct.get("account_number"),
            "sequence": acct.get("sequence"),
            "balances": (bal or {}).get("balances")}


def q_polkadot(a, limit):
    # No keyless REST verified for balances; nonce is available over plain RPC.
    r, err = net.post_json(E["polkadot"], {"jsonrpc": "2.0", "id": 1,
                                           "method": "system_accountNextIndex",
                                           "params": [a]}, browser=False)
    if err:
        return {"family": "polkadot", "error": err}
    return {"family": "polkadot", "nonce": (r or {}).get("result"),
            "note": "balance needs storage-key arithmetic (XXHash64+SS58+SCALE); not implemented"}


def q_xrpl(a, limit):
    # xrplcluster.com hung for 900s on one attempt and answered in 0.7s on the next, so the
    # reliable node is tried first and the cluster is only a fallback.
    payload = {"method": "account_info", "id": 1,
               "params": [{"account": a, "ledger_index": "validated"}]}
    r, err = None, "no endpoint tried"
    for host in (E["xrpl"], "https://xrplcluster.com"):
        r, err = net.post_json(host, payload, browser=False, timeout=20)
        if isinstance(r, dict) and (r.get("result") or {}).get("account_data"):
            break
    if err and not (isinstance(r, dict) and r.get("result")):
        return {"family": "xrpl", "error": err}
    res = (r or {}).get("result") or {}
    acct = res.get("account_data") or {}
    return {"family": "xrpl", "balance_drops": acct.get("Balance"), "sequence": acct.get("Sequence")}


def q_litecoin(a, limit):
    d, err = net.get_json(f"{E['litecoin']}/address/{a}", browser=False)
    if err:
        return {"family": "litecoin", "error": err}
    st = (d or {}).get("chain_stats") or {}
    return {"family": "litecoin", "tx_count": st.get("tx_count"),
            "balance_sat": (st.get("funded_txo_sum") or 0) - (st.get("spent_txo_sum") or 0)}


def q_dogecoin(a, limit):
    d, err = net.get_json(f"{E['dogecoin']}/addrs/{a}/balance", browser=False)
    if err:
        return {"family": "dogecoin", "error": err}
    return {"family": "dogecoin", "balance_koinu": (d or {}).get("balance"),
            "n_tx": (d or {}).get("n_tx")}


def q_cardano(a, limit):
    r, err = net.post_json(f"{E['cardano']}/account_info", {"_stake_addresses": [a]}, browser=False)
    if err:
        return {"family": "cardano", "error": err}
    rows = r if isinstance(r, list) else []
    x = rows[0] if rows else {}
    return {"family": "cardano", "total_balance_lovelace": x.get("total_balance"),
            "delegated_pool": x.get("delegated_pool")}


def q_algorand(a, limit):
    d, err = net.get_json(f"{E['algorand']}/accounts/{a}", browser=False)
    if err:
        return {"family": "algorand", "error": err}
    return {"family": "algorand", "amount_microalgo": (d or {}).get("amount"),
            "status": (d or {}).get("status")}


def q_tezos(a, limit):
    d, err = net.get_json(f"{E['tezos']}/accounts/{a}", browser=False)
    if err:
        return {"family": "tezos", "error": err}
    return {"family": "tezos", "balance_mutez": (d or {}).get("balance"),
            "numTransactions": (d or {}).get("numTransactions")}


def main():
    if len(sys.argv) < 3:
        print("usage: nonevm.py <family> <address>", file=sys.stderr)
        return 2
    fam, addr = sys.argv[1], sys.argv[2]
    print(json.dumps(query(fam, addr), indent=1)[:1200])
    return 0


if __name__ == "__main__":
    sys.exit(main())
