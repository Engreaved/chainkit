#!/usr/bin/env python3
# @name: chain-consensus
# @description: Value consensus across independent JSON-RPC providers at one PINNED block. gather() asks every provider the same call; consensus() groups the values and names the dissenters; verdict() applies stated thresholds (agreed / majority / split / unavailable) and never resolves a split to the plurality. CLI pins the fastest provider's head and runs eth_getBalance everywhere. Gotcha: the confidence fraction is provider support, not correctness - three mirrors of one node give 3 of 3.
# @tags: blockchain, rpc, consensus, evm, multichain

"""Consensus on a VALUE, not rank fusion.

The meta-search analogy stops at "several backends, one question": search results
are ordered, so fusion is a ranking problem. A balance at block N is a scalar, so
the question is agreement: who returned what, and is anyone alone.

Design rules this module keeps:
  - every provider is asked the same call at the SAME pinned block, so a difference
    is a disagreement and not lag;
  - a provider that errors, times out, returns a JSON-RPC error or returns null is
    counted as no_answer and never as a value;
  - a value is RESOLVED only when it holds a strict majority of the answers, so a
    caller that reads only `value` can never silently receive the most common value;
  - a value held by a strict majority but not by everyone is `majority`, with the
    dissenters named - it is never reported as `agreed`;
  - a value held by a plurality but not a majority (2-1-1), or tied (1-1, 2-2), leaves
    value None and is reported as `split`; the spread stays in `groups`.

Politeness: all HTTP goes through net.py, which holds one request per second PER
HOST. Nothing here invents an endpoint; callers pass chainkit.PROVIDERS entries.
Fetched results are untrusted data: they are parsed, compared and truncated for
display, never evaluated or followed.
"""

import argparse
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import net  # noqa: E402  - the single shared per-host throttle

MIN_ANSWERERS = 2          # two independent answers is the floor for any consensus claim
RPC_ID = 1
_HEX = re.compile(r"^0x[0-9a-fA-F]+$")
_ADDR = re.compile(r"^0x[0-9a-fA-F]{40}$")


def _short(value, limit=120):
    """Render any JSON value for display, truncated: provider output is untrusted."""
    s = value if isinstance(value, str) else json.dumps(value, sort_keys=True, default=str)
    return s if len(s) <= limit else s[:limit] + f"...(+{len(s) - limit} chars)"


def _block_param(block):
    """Block selector as JSON-RPC wants it: hex quantity for ints, verbatim otherwise."""
    if block is None:
        return None
    if isinstance(block, int):
        return hex(block)
    return str(block)


def _extract(envelope, err):
    """(value, error) from one JSON-RPC response. Exactly one of them is non-None."""
    if err:
        return None, err
    if not isinstance(envelope, dict):
        return None, f"not a JSON-RPC envelope ({type(envelope).__name__})"
    if "error" in envelope:
        return None, "rpc error: " + _short(envelope["error"], 160)
    if "result" not in envelope:
        return None, "no result field"
    if envelope["result"] is None:
        return None, "null result"
    return envelope["result"], None


def gather(urls, method, params, block, timeout=12):
    """Query every provider for ONE JSON-RPC call at one pinned block.

    urls: [(name, url), ...] from chainkit.PROVIDERS, or bare URL strings.
    params: the method's arguments BEFORE the block selector.
    block: int block number or hex string. Appended as the LAST positional param -
           correct for the eth_* state methods used here (getBalance, getCode,
           getTransactionCount, call, getBlockByNumber), not a universal JSON-RPC
           rule. It is REQUIRED, not defaulted: omitting it would silently send
           "latest", and lag-induced false disagreements are exactly what this
           module exists to prevent. Pass None explicitly for a method that takes
           no block (eth_blockNumber).

    Returns {"method", "params", "block", "results"} where each result is
    {"value", "error", "ms", "url"}; error non-None means no_answer.
    Calls are serial and go through net.post_json, so the per-host 1/s holds.
    """
    params = list(params)
    selector = _block_param(block)
    if selector is not None:
        params.append(selector)
    payload = {"jsonrpc": "2.0", "id": RPC_ID, "method": method, "params": params}
    results = {}
    for entry in urls:
        name, url = entry if isinstance(entry, (tuple, list)) else (entry, entry)
        t0 = time.perf_counter()
        envelope, err = net.post_json(url, payload, browser=False, timeout=timeout)
        ms = round((time.perf_counter() - t0) * 1000, 1)
        value, verr = _extract(envelope, err)
        results[name] = {"value": value, "error": verr, "ms": ms, "url": url}
    return {"method": method, "params": params, "block": block, "results": results}


def _records(results):
    """Accept gather()'s whole envelope or its plain results mapping."""
    if isinstance(results, dict) and isinstance(results.get("results"), dict):
        return results
    return {"method": None, "block": None, "params": None, "results": results}


def _key(value):
    """Comparison key. Hex strings compare case-insensitively; everything else exactly
    as JSON. Leading-zero folding is deliberately NOT done: 0x0000..2a is ABI data,
    not the quantity 0x2a, and a false agreement is worse than a loud false split."""
    if isinstance(value, str):
        return value.lower() if _HEX.match(value) else value
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def _confidence(num, den):
    return {"num": num, "den": den, "frac": round(num / den, 4) if den else 0.0,
            "label": f"{num} of {den}"}


def _dict_short(d, limit=60):
    """Render a provider->value mapping for display, every value truncated."""
    return ("{" + ", ".join(f"{k}: {_short(v, limit)}" for k, v in sorted(d.items())) + "}"
            if d else "none")


def consensus(results):
    """Group the values returned at one block and describe who agreed.

    results: gather()'s output, or a plain {provider: {"value", "error"}} mapping.

    value is RESOLVED (non-None) only when one value holds a strict majority of the
    answers: unique top count AND count > answered/2 AND answered >= MIN_ANSWERERS.
    A tie (1-1, 2-2) and a plurality without a majority (2-1-1 of 4) both leave
    value None, so a caller reading only `value` cannot silently receive the most
    common value. The spread is never discarded: `groups` lists every distinct value
    with its providers, in count order.

    Returns:
      value       the resolved consensus value, or None when nothing was resolved
      count       providers that returned `value`; 0 when value is None
      answered    providers that returned a usable value
      queried     providers that were asked
      dissenters  {provider: value} for every answer outside the LEADING group. When
                  value is resolved that is exactly dissent from the winner; on a
                  split it is dissent from the leading candidate (there is no winner)
      no_answer   {provider: error} for every provider with no usable value
      groups      [{value, providers, count}], count desc then value; groups[0] is
                  the leading group even when nothing was resolved
      confidence  {num, den, frac, label}: the LEADING group's count over every
                  provider asked, so a silent provider shrinks the fraction. It is
                  support, not a probability that the value is correct.
      method/block/params  passed through from gather() when present
    """
    # Validate the record shape. Without this a caller passing tuples gets a confident
    # "split" - a disagreement that never happened - instead of being told the input is
    # malformed. A wrong answer that looks like a real verdict is the worst outcome here.
    # Accept gather()'s envelope ({method, params, block, results}) as well as a plain
    # {provider: record} mapping - but validate only the PROVIDER records, never the
    # envelope's own metadata keys.
    payload = results or {}
    if isinstance(payload, dict) and isinstance(payload.get("results"), dict):
        checked = payload["results"]
    else:
        checked = payload
    for name, rec in checked.items():
        if not isinstance(rec, dict) or "value" not in rec:
            raise TypeError(
                f"consensus() expects {{provider: {{'value', 'error'}}}}, got "
                f"{type(rec).__name__} for {name!r}. Use gather() or build dicts.")

    g = _records(results)
    recs = g["results"]
    groups, no_answer = {}, {}
    for name, rec in recs.items():
        rec = rec if isinstance(rec, dict) else {"value": rec, "error": None}
        value, err = rec.get("value"), rec.get("error")
        if err is not None or value is None:
            no_answer[name] = err or "null result"
            continue
        groups.setdefault(_key(value), {"value": value, "providers": []})["providers"].append(name)

    ordered = sorted(groups.values(), key=lambda x: (-len(x["providers"]), _key(x["value"])))
    for grp in ordered:
        grp["count"] = len(grp["providers"])
    answered = sum(grp["count"] for grp in ordered)
    top = ordered[0] if ordered else {"value": None, "count": 0, "providers": []}
    shared = sum(1 for grp in ordered if grp["count"] == top["count"]) > 1
    resolved = (answered >= MIN_ANSWERERS and not shared and top["count"] * 2 > answered)
    return {
        "method": g.get("method"),
        "block": g.get("block"),
        "params": g.get("params"),
        "value": top["value"] if resolved else None,
        "count": top["count"] if resolved else 0,
        "answered": answered,
        "queried": len(recs),
        "dissenters": {name: grp["value"] for grp in ordered[1:] for name in grp["providers"]},
        "no_answer": no_answer,
        "groups": ordered,
        "confidence": _confidence(top["count"], len(recs)),
    }


def verdict(c):
    """Turn a consensus() result into one of four named verdicts.

    THRESHOLDS (these are the rules, stated rather than implied):
      answered  = providers that returned a usable value. An error, a timeout, a
                  JSON-RPC error and a null result are all no_answer, never a value.
      agreed      answered >= MIN_ANSWERERS (2) AND every answering provider returned
                  the same value. Unanimous among those who answered; a provider that
                  did not answer is not dissent, but it stays visible in no_answer and
                  in the confidence denominator.
      majority    answered >= 2 AND the winner holds a STRICT majority of the answers
                  (count > answered/2) but not all of them. Reported as majority with
                  the dissenters named - never as agreed.
      split       answered >= 2 AND consensus() resolved nothing: a tie (1-1, 2-2) or
                  a plurality without a majority (2-1-1 of 4). value is None; the
                  leading group stays in `groups` and the layer refuses to resolve it.
      unavailable answered < 2: nothing answered, or exactly one provider answered.
                  A single answer cannot be cross-checked, so the answer stays in
                  `groups` but no consensus is claimed. This is the case that keeps
                  working (no crash, named single source) when 2 of 3 providers are
                  down.

    consensus() only hands over a value held by a strict majority, so a tie can never
    pass the majority test (two groups of c with 2c > answered is a contradiction);
    the guard below stays as a check on hand-built input.

    Returns {"verdict", "value", "count", "answered", "queried", "confidence",
             "dissenters", "no_answer", "reason"}. value is None unless the verdict is
    agreed or majority. Nothing here retries, fetches or mutates.
    """
    answered, count = c["answered"], c["count"]
    base = {"value": None, "count": count, "answered": answered,
            "queried": c["queried"], "confidence": c["confidence"],
            "dissenters": c["dissenters"], "no_answer": c["no_answer"]}
    if answered < MIN_ANSWERERS:
        return {**base, "verdict": "unavailable",
                "reason": f"only {answered} of {c['queried']} providers answered; "
                          f"consensus needs at least {MIN_ANSWERERS} independent answers"}
    shape = ", ".join(f"{_short(grp['value'], 24)} x{grp['count']}" for grp in c["groups"])
    if c["value"] is None:
        return {**base, "verdict": "split",
                "reason": f"no strict majority among {answered} answers ({shape}); "
                          f"value NOT resolved"}
    if count == answered:
        return {**base, "verdict": "agreed", "value": c["value"],
                "reason": f"unanimous: {count} of {answered} answering providers returned "
                          f"{_short(c['value'])}"}
    if count * 2 > answered:
        names = ", ".join(sorted(c["dissenters"]))
        return {**base, "verdict": "majority", "value": c["value"],
                "reason": f"{count} of {answered} answering providers agree on "
                          f"{_short(c['value'])}; dissent from {names}"}
    return {**base, "verdict": "split",
            "reason": f"{count} of {answered} answers is a plurality, not a majority "
                      f"({shape}); value NOT resolved"}


def _eth(hex_quantity):
    """Format a wei hex quantity as an exact ETH string, or None if it is not one."""
    if not isinstance(hex_quantity, str) or not _HEX.match(hex_quantity):
        return None
    wei = int(hex_quantity, 16)
    whole, frac = divmod(wei, 10 ** 18)
    return f"{whole}.{str(frac).rjust(18, '0')[:6]}"


def main(argv=None):
    """CLI: pin the fastest provider's head, ask everyone eth_getBalance at that block.

    Exit codes: 0 agreed, 1 majority (value usable, dissent present), 2 split,
    3 unavailable, 4 usage/config error.
    """
    p = argparse.ArgumentParser(prog="consensus.py", description=main.__doc__)
    p.add_argument("--chain", type=int, default=1)
    p.add_argument("--addr", required=True, help="0x + 40 hex characters")
    p.add_argument("--json", action="store_true", help="print the raw structures as JSON")
    a = p.parse_args(argv)
    if not _ADDR.match(a.addr):
        print(f"FAIL: --addr must be 0x + 40 hex chars, got {_short(a.addr, 60)!r}", file=sys.stderr)
        return 4
    import chainkit

    provs = chainkit.PROVIDERS.get(a.chain)
    if not provs:
        print(f"FAIL: no provider set for chain {a.chain}; "
              f"chainkit.PROVIDERS has {sorted(chainkit.PROVIDERS)}", file=sys.stderr)
        return 4

    heads = {}
    for name, url in provs:
        t0 = time.perf_counter()
        envelope, err = net.post_json(
            url, {"jsonrpc": "2.0", "id": RPC_ID, "method": "eth_blockNumber", "params": []},
            browser=False, timeout=12)
        ms = round((time.perf_counter() - t0) * 1000, 1)
        value, verr = _extract(envelope, err)
        try:
            head = int(value, 16) if isinstance(value, str) else None
        except ValueError:
            head, verr = None, f"unparseable head {_short(value, 40)!r}"
        heads[name] = {"head": head, "ms": ms, "error": verr}
    live = {n: h for n, h in heads.items() if h["head"] is not None}
    if not live:
        print("FAIL: no provider returned a head; nothing to pin", file=sys.stderr)
        return 3
    fastest = min(live.items(), key=lambda kv: kv[1]["ms"])
    pin = fastest[1]["head"]

    g = gather(provs, "eth_getBalance", [a.addr], pin, timeout=12)
    c = consensus(g)
    v = verdict(c)

    if a.json:
        print(json.dumps({"heads": heads, "pin": pin, "gather": g,
                          "consensus": c, "verdict": v}, indent=2, default=str))
        return {"agreed": 0, "majority": 1, "split": 2, "unavailable": 3}[v["verdict"]]

    print(f"chain={a.chain}  addr={a.addr}  method=eth_getBalance")
    print(f"pin: block {pin} from {fastest[0]} (fastest of {len(live)}/{len(provs)} reachable)")
    for name, h in heads.items():
        lag = "" if h["head"] is None or h["head"] >= pin else f"  LAG {pin - h['head']}"
        state = f"head {h['head']}" if h["head"] is not None else f"DOWN ({h['error']})"
        print(f"  {name:12s} {state:14s} {h['ms']:7.0f}ms{lag}")
    print(f"answers at block {pin}:")
    for name, rec in g["results"].items():
        shown = _short(rec["value"]) if rec["error"] is None else f"no_answer: {rec['error']}"
        eth = _eth(rec["value"]) if rec["error"] is None else None
        print(f"  {name:12s} {shown}{f'  ({eth} ETH)' if eth else ''}")
    print(f"consensus: {v['verdict'].upper()}  "
          f"{c['count']} of {c['answered']} answering, {c['confidence']['label']} of all queried")
    print(f"  value        {_short(c['value']) if c['value'] is not None else '(not resolved)'}")
    eth = _eth(c["value"])
    if eth:
        print(f"  value/ETH    {eth}")
    shape = "  ".join(f"{_short(grp['value'], 22)} x{grp['count']}" for grp in c["groups"]) or "none"
    print(f"  groups       {shape}")
    print(f"  confidence   {c['confidence']['label']}"
          f" = {c['confidence']['num']}/{c['confidence']['den']} queried providers on the "
          f"leading value (support, not correctness)")
    print(f"  dissenters   {_dict_short(c['dissenters'])}")
    print(f"  no_answer    {_dict_short(c['no_answer'])}")
    print(f"verdict: {v['verdict']} - {v['reason']}")
    print(f"[net: {net.STATS['requests']} requests, {net.STATS['retries']} retries, "
          f"{net.MIN_INTERVAL:.0f}/s per host]", file=sys.stderr)
    return {"agreed": 0, "majority": 1, "split": 2, "unavailable": 3}[v["verdict"]]


if __name__ == "__main__":
    sys.exit(main())
