#!/usr/bin/env python3
# @name: multicall-audit
# @description: Test Multicall3 (0xcA11..CA11) deployment+function per mainnet chain from chainlist. Validates endpoint via eth_chainId, measures eth_getCode length, then proves aggregate3(getEthBalance(dEaD)) == plain eth_getBalance at one pinned block. Per-host 1 req/s, 6 hosts parallel, JSONL out. Gotcha: net.py's global throttle would serialise all hosts, so it is disabled here.
# @tags: evm, multicall, rpc, rate-limit, chainlist, audit

import argparse
import json
import os
import queue
import re
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import chain_read  # noqa: E402
import net  # noqa: E402

# net.py throttles globally at 1 req/s. That serialises every host and contradicts the
# per-host rule this sweep needs, so it is turned off here and _acquire() below does the
# throttling: one request per second per netloc, up to WORKERS netlocs at a time.
net.MIN_INTERVAL = 0.0

UA = "curl/8.7.1"
MC = "0xcA11bde05977b3631167028862bE2a173976CA11"
DEAD = "0x000000000000000000000000000000000000dEaD"
CANON_BYTES = 3808  # Multicall3 runtime length reported by the task; a mismatch is only a note.

_hl = threading.Lock()
_next_ok = {}


def _acquire(url, interval=1.0):
    host = urllib.parse.urlsplit(url).netloc
    while True:
        with _hl:
            now = time.time()
            t = _next_ok.get(host, 0.0)
            if now >= t:
                _next_ok[host] = now + interval
                return
            wait = t - now
        time.sleep(min(wait, 1.0))


TIMEOUT = 8.0


def rpc(url, method, params, timeout=None):
    timeout = TIMEOUT if timeout is None else timeout
    """(result, error) - never raises. One 429/503 backoff retry, still host-throttled."""
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    for attempt in range(2):
        _acquire(url)
        req = urllib.request.Request(url, data=payload, headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Accept-Encoding": "identity",
            "User-Agent": UA,
        })
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                body = r.read()
            j = json.loads(body)
            if not isinstance(j, dict):
                return None, "non-object JSON"
            if "error" in j:
                return None, "rpc: " + json.dumps(j["error"])[:120]
            return j.get("result"), None
        except urllib.error.HTTPError as e:
            if e.code in (429, 503) and attempt == 0:
                time.sleep(3)
                continue
            try:
                detail = e.read()[:100].decode("utf-8", "replace")
            except Exception:  # noqa: BLE001 - detail is optional
                detail = ""
            return None, f"HTTP {e.code}" + (f" {detail}" if detail else "")
        except Exception as e:  # noqa: BLE001 - reported, never swallowed
            return None, type(e).__name__
    return None, "rate limited twice"


BAD_URL = re.compile(r"\$\{|YOUR|your_|<|>|API_KEY|\[|\]")


def endpoints(chain, host_load, skip_hosts=frozenset()):
    """http(s) endpoints, deduped. Hosts that already failed for this chain go last."""
    seen, out = set(), []
    for r in chain.get("rpc", []):
        u = r.get("url") if isinstance(r, dict) else r
        if not isinstance(u, str) or not u.startswith(("http://", "https://")):
            continue
        if BAD_URL.search(u) or u in seen:
            continue
        seen.add(u)
        out.append(u)
    out.sort(key=lambda u: (urllib.parse.urlsplit(u).netloc in skip_hosts,
                            host_load.get(urllib.parse.urlsplit(u).netloc, 0)))
    return out


def probe_chain(chain, deadline, host_load, hl, skip_hosts=frozenset()):
    cid = int(chain["chainId"])
    name = chain.get("name", "")
    rec = {"chain_id": cid, "name": name, "rpc": None, "code_bytes": None,
           "multicall_verified": False, "status": "untested", "reason": None,
           "block": None, "batch_balance": None, "plain_balance": None,
           "code_len_canonical": None}
    tried = []
    for url in endpoints(chain, host_load, skip_hosts)[:4]:
        if time.time() > deadline:
            rec["status"], rec["reason"] = "untested", "sweep deadline hit before this chain"
            return rec
        host = urllib.parse.urlsplit(url).netloc
        with hl:
            host_load[host] = host_load.get(host, 0) + 1
        got, err = rpc(url, "eth_chainId", [])
        if err:
            tried.append(f"{host}: chainId {err}")
            continue
        try:
            got_id = int(got, 16)
        except (TypeError, ValueError):
            tried.append(f"{host}: chainId not hex ({str(got)[:40]})")
            continue
        if got_id != cid:
            tried.append(f"{host}: chainId {got_id} != {cid}")
            continue

        code, err = rpc(url, "eth_getCode", [MC, "latest"])
        if err or not isinstance(code, str) or not code.startswith("0x"):
            tried.append(f"{host}: getCode {err or 'bad result'}")
            continue

        rec["rpc"] = url
        rec["code_bytes"] = (len(code) - 2) // 2
        rec["code_len_canonical"] = rec["code_bytes"] == CANON_BYTES

        if rec["code_bytes"] == 0:
            rec["status"], rec["reason"] = "not_deployed", "eth_getCode returned 0x"
            return rec

        # functional proof: same block, batch vs plain
        bn, err = rpc(url, "eth_blockNumber", [])
        if err or not isinstance(bn, str):
            rec["status"], rec["reason"] = "broken", f"blockNumber {err}"
            return rec
        block = int(bn, 16)
        rec["block"] = block
        try:
            _acquire(url)  # multicall issues exactly one eth_call here (one chunk)
            res = chain_read.multicall(url, [chain_read.call_get_eth_balance(DEAD)], block=block)
            ok, ret = res[0]
            if not ok:
                rec["status"], rec["reason"] = "broken", "aggregate3 reported call failure"
                return rec
            if len(ret) != 32:
                rec["status"], rec["reason"] = "broken", f"getEthBalance returned {len(ret)} bytes"
                return rec
            rec["batch_balance"] = int.from_bytes(ret, "big")
        except Exception as e:  # noqa: BLE001 - a revert/transport error is a finding
            rec["status"], rec["reason"] = "broken", f"multicall raised: {str(e)[:160]}"
            return rec

        plain, err = rpc(url, "eth_getBalance", [DEAD, hex(block)])
        if err or not isinstance(plain, str):
            rec["status"], rec["reason"] = "broken", f"plain getBalance {err}"
            return rec
        rec["plain_balance"] = int(plain, 16)
        if rec["batch_balance"] == rec["plain_balance"]:
            rec["multicall_verified"] = True
            rec["status"] = "verified"
        else:
            rec["status"] = "broken"
            rec["reason"] = (f"balance mismatch: batch {rec['batch_balance']} "
                             f"!= plain {rec['plain_balance']} at block {block}")
        return rec

    rec["tried"] = tried
    rec["status"] = "untested"
    rec["reason"] = "no endpoint answered with the right chainId; " + "; ".join(tried[:4])
    return rec


# ---------------------------------------------------------------- retry / harden

TRANSPORT = re.compile(r"HTTP [45]\d\d|429|Too Many|rate limit|paid plans only|"
                       r"only supports execution|blockNumber None|getBalance HTTP")


def needs_retry(rec):
    """Only transport/rate-limit failures are retried. A balance mismatch is a real finding."""
    if rec["status"] == "untested":
        return True
    if rec["status"] == "broken":
        reason = rec.get("reason") or ""
        if "balance mismatch" in reason or "returned 0 bytes" in reason:
            return False
        return bool(TRANSPORT.search(reason))
    return False


def prior_hosts(rec):
    hosts = set()
    for blob in (rec.get("tried") or []):
        hosts.add(blob.split(":")[0])
    if rec.get("rpc"):
        hosts.add(urllib.parse.urlsplit(rec["rpc"]).netloc)
    for m in re.finditer(r"([a-z0-9.\-]+\.[a-z]{2,}(?::\d+)?):", rec.get("reason") or ""):
        hosts.add(m.group(1))
    return hosts


def harden_chain(rec, deadline, host_load, hl, canon):
    """Weak evidence (batch and plain both 0) -> prove the value against a funded address."""
    rec = dict(rec)
    url, block = rec.get("rpc"), rec.get("block")
    if not url:
        rec["harden"] = "no rpc"
        return rec
    if time.time() > deadline:
        rec["harden"] = "deadline"
        return rec
    bj, err = rpc(url, "eth_getBlockByNumber", [hex(block), False])
    miner = None
    if not err and isinstance(bj, dict):
        miner = bj.get("miner") or bj.get("author")
    if miner:
        bal, err = rpc(url, "eth_getBalance", [miner, hex(block)])
        if not err and isinstance(bal, str) and int(bal, 16) != 0:
            try:
                _acquire(url)
                res = chain_read.multicall(url, [chain_read.call_get_eth_balance(miner)],
                                           block=block)
                ok, ret = res[0]
                rec["harden_addr"] = miner
                rec["harden_plain"] = int(bal, 16)
                rec["harden_batch"] = int.from_bytes(ret, "big") if ok and len(ret) == 32 else None
                rec["harden"] = ("miner_nonzero_match"
                                 if ok and rec["harden_batch"] == rec["harden_plain"]
                                 else "miner_nonzero_MISMATCH")
                return rec
            except Exception as e:  # noqa: BLE001
                rec["harden"] = f"miner call raised: {str(e)[:100]}"
        else:
            rec["harden"] = f"miner balance zero or unreadable ({err or '0'})"
    else:
        rec["harden"] = f"no miner field ({err or 'absent'})"
    code, err = rpc(url, "eth_getCode", [MC, "latest"])
    if not err and isinstance(code, str) and canon:
        rec["code_identical_to_canonical"] = code.lower() == canon
    return rec


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cl", default="/tmp/cl.json")
    ap.add_argument("--out", default="multicall_probe.jsonl")
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--deadline-min", type=float, default=90)
    ap.add_argument("--timeout", type=float, default=8.0)
    ap.add_argument("--retry", default=None, help="JSONL of prior results: retry transport failures")
    ap.add_argument("--harden", default=None, help="JSONL of prior results: strengthen 0==0 matches")
    args = ap.parse_args()
    global TIMEOUT
    TIMEOUT = args.timeout

    raw = json.load(open(args.cl))
    byid = {int(c["chainId"]): c for c in raw}
    prior = []
    if args.retry or args.harden:
        src = args.retry or args.harden
        prior = [json.loads(l) for l in open(src) if l.strip()]
        if args.retry:
            def keep(r):
                ch = byid.get(r["chain_id"], {})
                if r["status"] == "broken":
                    return True          # re-test on a second endpoint before believing it
                if not needs_retry(r):
                    return False
                if len(endpoints(ch, {})) > len(prior_hosts(r)):
                    return True          # endpoints the sweep never reached
                return isinstance(ch.get("tvl"), (int, float))  # recognisable chains
            sel = [r for r in prior if keep(r)]
            skip = {r["chain_id"]: prior_hosts(r) for r in sel}
            chains = [byid[r["chain_id"]] for r in sel if r["chain_id"] in byid]
            mode = "retry"
        else:
            sel = [r for r in prior if r["status"] == "verified" and r.get("batch_balance") == 0]
            chains = [byid[r["chain_id"]] for r in sel if r["chain_id"] in byid]
            skip = {r["chain_id"]: frozenset() for r in sel}
            mode = "harden"
        byrecid = {r["chain_id"]: r for r in sel}
        print(f"{mode}: {len(chains)} chains", flush=True)
    else:
        main_ = [c for c in raw if not c.get("isTestnet")]
        tvl = sorted([c for c in main_ if isinstance(c.get("tvl"), (int, float))],
                     key=lambda c: -c["tvl"])
        rest = [c for c in main_ if not isinstance(c.get("tvl"), (int, float))]
        chains = tvl + rest
        mode, skip, byrecid = "sweep", {}, {}
    if args.limit:
        chains = chains[:args.limit]

    canon = None
    if mode == "harden":
        eth = next((r for r in prior if r["chain_id"] == 1 and r.get("rpc")), None)
        if eth:
            code, err = rpc(eth["rpc"], "eth_getCode", [MC, "latest"])
            canon = code.lower() if not err and isinstance(code, str) else None
        print(f"canonical code: {'fetched' if canon else 'UNAVAILABLE'}", flush=True)

    deadline = time.time() + args.deadline_min * 60
    work = queue.Queue()
    for c in chains:
        work.put(c)
    out_fp = open(args.out, "w", buffering=1)
    out_lk = threading.Lock()
    host_load, hl = {}, threading.Lock()
    done = [0]
    t0 = time.time()

    def worker():
        while True:
            try:
                chain = work.get_nowait()
            except queue.Empty:
                return
            try:
                if mode == "harden":
                    rec = harden_chain(byrecid[int(chain["chainId"])], deadline,
                                       host_load, hl, canon)
                else:
                    rec = probe_chain(chain, deadline, host_load, hl,
                                      skip.get(int(chain["chainId"]), frozenset()))
            except Exception as e:  # noqa: BLE001 - one bad chain must not kill the sweep
                rec = {"chain_id": int(chain.get("chainId", 0)), "name": chain.get("name", ""),
                       "rpc": None, "code_bytes": None, "multicall_verified": False,
                       "status": "untested", "reason": f"probe crashed: {type(e).__name__}: {e}"}
            with out_lk:
                out_fp.write(json.dumps(rec) + "\n")
                done[0] += 1
                if done[0] % 25 == 0 or done[0] == len(chains):
                    print(f"[{time.time() - t0:6.0f}s] {done[0]}/{len(chains)} "
                          f"hosts_seen={len(host_load)}", flush=True)

    threads = [threading.Thread(target=worker, daemon=True) for _ in range(args.workers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    out_fp.close()
    print(f"done in {time.time() - t0:.0f}s", flush=True)


if __name__ == "__main__":
    main()
