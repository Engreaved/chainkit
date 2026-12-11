#!/usr/bin/env python3
# @name: build-rpc-registry
# @description: Builds RPC_CHAINS.json by testing chainlist.org endpoints per chain. Verifies each endpoint with eth_chainId and only records a match, so a registry entry can never point at the wrong chain. Politeness is PER HOST (one request per second per netloc, eight hosts in parallel), not global - a global limit would wrongly serialise dozens of different servers. Gotcha: eth_chainId must be compared to the chainlist chainId, because a wrong endpoint often answers cheerfully with another chain's data.
# @tags: blockchain, evm, rpc, registry, chainlist, polite

import json
import os
import sys
import time
import urllib.error
import urllib.request
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "RPC_CHAINS.json")
SRC = "/tmp/cl.json"
WORKERS = 8
PER_HOST_INTERVAL = 1.0
UA = "curl/8.7.1"
_last = defaultdict(float)


def _polite(host):
    wait = PER_HOST_INTERVAL - (time.time() - _last[host])
    if wait > 0:
        time.sleep(wait)
    _last[host] = time.time()


def probe(chain):
    cid, name = chain["chainId"], chain.get("name")
    for entry in (chain.get("rpc") or [])[:4]:
        url = entry if isinstance(entry, str) else entry.get("url", "")
        if not url.startswith("http") or "${" in url:
            continue
        host = urlparse(url).netloc
        _polite(host)
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []}).encode()
        try:
            req = urllib.request.Request(
                url, body, {"content-type": "application/json", "user-agent": UA})
            with urllib.request.urlopen(req, timeout=8) as r:
                got = int(json.loads(r.read())["result"], 16)
        except Exception:  # noqa: BLE001 - a dead endpoint is expected, not fatal
            continue
        if got != cid:
            return {"chain_id": cid, "name": name, "url": url, "error": f"chainId {got} != {cid}"}
        return {"chain_id": cid, "name": name, "url": url}
    return None


def main():
    chains = [c for c in json.load(open(SRC)) if not c.get("isTestnet") and c.get("rpc")]
    print(f"testing {len(chains)} mainnet chains, {WORKERS} hosts in parallel", flush=True)
    found, t0 = [], time.time()
    with ThreadPoolExecutor(max_workers=WORKERS) as ex:
        for i, res in enumerate(ex.map(probe, chains), 1):
            if res and "error" not in res:
                found.append(res)
            if i % 100 == 0:
                print(f"  {i}/{len(chains)} working={len(found)} ({time.time()-t0:.0f}s)", flush=True)
                json.dump(found, open(OUT, "w"), indent=1)   # checkpoint
    found.sort(key=lambda r: r["chain_id"])
    json.dump(found, open(OUT, "w"), indent=1)
    print(f"\nDONE: {len(found)} chains with a verified keyless RPC -> {OUT}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
