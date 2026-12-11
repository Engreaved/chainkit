#!/usr/bin/env python3
# @name: reprobe-single-rpc-endpoints
# @description: Re-probes RPC_FAILOVER2.json's single-endpoint chains and scores each endpoint alive / dead / wrong_chain / untested_rate_limited. Per-host 1 req/s, 8 hosts in flight; eth_chainId must equal chain_id, then eth_getBalance(0x..dEaD) must be a 0x string. Non-DNS transport failures retried once; gaierror never; a 429 or rate-limit RPC error is never a verdict (3 consecutive 429s blocks the host).
# @tags: blockchain, evm, rpc, probe, liveness, rate-limit, polite

import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "RPC_FAILOVER2.json")
OUT = os.path.join(HERE, "SINGLES_REPROBE.json")
LOG = os.path.join(HERE, "reprobe_attempts.jsonl")

DEAD_ADDR = "0x000000000000000000000000000000000000dEaD"
UA = "curl/8.7.1"          # browser UAs get 403 from several public RPCs
WORKERS = 8                # distinct hosts in flight at once
PER_HOST = 1.0             # seconds between request starts on one hostname
BACKOFF = 3.0              # wait before the single retry
TIMEOUT = 10.0
MAX_429 = 3                # consecutive 429s from one host -> stop asking
RL_RPC_CODES = {-32029, -32005, 429}   # "public rate limit exceeded", "limit exceeded"

_lk = threading.Lock()
_next_ok = {}
_consecutive_429 = defaultdict(int)
_429_seen = defaultdict(int)
_blocked = set()
STATS = Counter()


def acquire(host):
    """One request start per second per host. Different hosts run in parallel."""
    while True:
        with _lk:
            now = time.time()
            t = _next_ok.get(host, 0.0)
            if now >= t:
                _next_ok[host] = now + PER_HOST
                STATS["requests"] += 1
                return
            wait = t - now
        time.sleep(min(max(wait, 0.001), 0.5))


def _post(url, method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1,
                       "method": method, "params": params}).encode()
    req = urllib.request.Request(url, data=body, headers={
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Accept-Encoding": "identity",     # urllib ships no brotli decoder
        "User-Agent": UA,
    })
    with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
        return r.read()


_DIG = shutil.which("dig")


def _domain_exists(host):
    """Independent check: does the name have an address at all?

    Measured trap: macOS mDNSResponder returns gaierror Errno 8 ("nodename nor servname")
    for names that DO exist when ~350 lookups are issued in a burst; 4 endpoints were
    scored dead this way and all 4 answered eth_chainId on the next run. A resolver
    failure is a fact about the resolver, not about the endpoint, so ask a different one.
    Returns True (exists), False (provable NXDOMAIN/no answer), None (cannot tell).
    """
    if not _DIG:
        return None
    for srv in ("1.1.1.1", "8.8.8.8"):
        try:
            p = subprocess.run([_DIG, "+tries=1", "+time=4", "@" + srv, host, "A"],
                               capture_output=True, text=True, timeout=12)
        except Exception:  # noqa: BLE001
            continue
        out = p.stdout
        if "status: NOERROR" in out:
            return any(l and not l.startswith(";") for l in out.splitlines())
        if "status: NXDOMAIN" in out:
            return False
    return None


def _is_rate_limit_rpc(err):
    if not isinstance(err, dict):
        return False
    try:
        code = int(err.get("code"))
    except (TypeError, ValueError):
        code = None
    msg = " ".join(str(err.get(k, "")) for k in ("message", "data")).lower()
    if code in RL_RPC_CODES:
        return True
    return any(s in msg for s in ("rate limit", "rate-limit", "too many requests",
                                  "quota", "request limit"))


def call(url, method, params):
    """One JSON-RPC call, non-DNS transport failures retried once.

    Returns dict(ok, result, kind, why, retried) where kind is one of
    ok / dns / transport / http / rpc / payload / rate_limited.
    """
    host = urllib.parse.urlsplit(url).netloc
    history = []

    for attempt in (1, 2):
        if host in _blocked:
            return {"ok": False, "kind": "rate_limited", "retried": attempt > 1,
                    "why": "; ".join(history + [f"host {host} blocked after {MAX_429} consecutive 429s"])}
        acquire(host)
        try:
            raw = _post(url, method, params)
        except urllib.error.HTTPError as e:
            try:
                detail = e.read()[:120].decode("utf-8", "replace").strip()
            except Exception:  # noqa: BLE001
                detail = ""
            why = f"HTTP {e.code}" + (f" {detail}" if detail else "")
            if e.code == 429:
                with _lk:
                    _429_seen[host] += 1
                    _consecutive_429[host] += 1
                    n = _consecutive_429[host]
                    if n >= MAX_429:
                        _blocked.add(host)
                history.append(f"{why} (consecutive 429 #{n})")
                if attempt == 1:
                    STATS["retries"] += 1
                    time.sleep(BACKOFF)
                    continue
                # an exhausted quota is not a dead endpoint, blocked or not
                return {"ok": False, "kind": "rate_limited", "retried": True,
                        "why": "; ".join(history)}
            if e.code >= 500:
                history.append(why)
                if attempt == 1:
                    STATS["retries"] += 1
                    time.sleep(BACKOFF)
                    continue
                return {"ok": False, "kind": "transport", "retried": True,
                        "why": "; ".join(history)}
            # 4xx that is not a 429: the server answered, retrying cannot help
            with _lk:
                _consecutive_429[host] = 0
            return {"ok": False, "kind": "http", "retried": attempt > 1,
                    "why": "; ".join(history + [why])}
        except Exception as e:  # noqa: BLE001 - a dead endpoint is expected, not fatal
            reason = getattr(e, "reason", e)
            why = f"{type(e).__name__}: {reason}"
            if isinstance(reason, socket.gaierror):
                exists = _domain_exists(urllib.parse.urlsplit(url).hostname or "")
                if exists:
                    # the name resolves elsewhere: this is the local resolver failing, not the endpoint
                    STATS["dns_resolver_blips"] += 1
                    history.append(why + " [domain RESOLVES via dig]")
                    if attempt == 1:
                        STATS["retries"] += 1
                        time.sleep(BACKOFF)
                        continue
                    return {"ok": False, "kind": "dns_resolver_failure",
                            "retried": True, "why": "; ".join(history)}
                if exists is None:
                    history.append(why + " [dig unavailable: cannot confirm]")
                else:
                    history.append(why)
                # provable NXDOMAIN (or unverifiable): retrying cannot help
                return {"ok": False, "kind": "dns", "retried": attempt > 1,
                        "why": "; ".join(history)}
            history.append(why)
            if attempt == 1:
                STATS["retries"] += 1
                STATS["retry_" + type(e).__name__] += 1
                time.sleep(BACKOFF)
                continue
            return {"ok": False, "kind": "transport", "retried": True,
                    "why": "; ".join(history)}

        # got a response body
        try:
            j = json.loads(raw)
        except json.JSONDecodeError:
            why = f"non-JSON body ({raw[:60].decode('utf-8', 'replace')!r})"
            history.append(why)
            if attempt == 1:
                STATS["retries"] += 1
                time.sleep(BACKOFF)
                continue
            return {"ok": False, "kind": "payload", "retried": True, "why": "; ".join(history)}

        if not isinstance(j, dict):
            return {"ok": False, "kind": "payload", "retried": attempt > 1,
                    "why": "; ".join(history + [f"non-object JSON ({type(j).__name__})"])}
        if "error" in j:
            err = j["error"]
            with _lk:
                _consecutive_429[host] = 0
            if _is_rate_limit_rpc(err):
                why = "rpc rate limit: " + json.dumps(err)[:120]
                history.append(why)
                if attempt == 1:
                    STATS["retries"] += 1
                    time.sleep(BACKOFF)
                    continue
                return {"ok": False, "kind": "rate_limited", "retried": True,
                        "why": "; ".join(history)}
            # an RPC-level error is the endpoint answering: not a transport fault
            return {"ok": False, "kind": "rpc", "retried": attempt > 1,
                    "why": "; ".join(history + ["rpc error: " + json.dumps(err)[:120]])}

        with _lk:
            _consecutive_429[host] = 0
        if "result" not in j:
            return {"ok": False, "kind": "payload", "retried": attempt > 1,
                    "why": "; ".join(history + ["no result field: " + json.dumps(j)[:100]])}
        return {"ok": True, "kind": "ok", "retried": attempt > 1,
                "why": "; ".join(history), "result": j["result"]}

    return {"ok": False, "kind": "transport", "retried": True, "why": "; ".join(history)}


def probe(chain_id, name, url):
    """Both checks, in order. alive only if both pass."""
    rec = {"chain_id": chain_id, "name": name, "url": url, "status": None,
           "reason": None, "retried": False}
    trace = []

    c1 = call(url, "eth_chainId", [])
    trace.append({"method": "eth_chainId", **{k: c1.get(k) for k in ("ok", "kind", "why", "retried")}})
    if not c1["ok"]:
        rec["status"] = "untested_rate_limited" if c1["kind"] in ("rate_limited", "dns_resolver_failure") else "dead"
        rec["reason"] = f"eth_chainId {c1['kind']}: {c1['why']}"
        rec["retried"] = c1["retried"]
        return rec, trace, None

    seen = None
    raw_id = c1["result"]
    try:
        seen = int(raw_id, 16)
    except (TypeError, ValueError):
        rec["status"] = "dead"
        rec["reason"] = f"eth_chainId payload not a hex quantity: {str(raw_id)[:40]!r}"
        rec["retried"] = c1["retried"]
        return rec, trace, None
    if seen != chain_id:
        rec["status"] = "wrong_chain"
        rec["reason"] = f"eth_chainId returned {seen} (0x{seen:x}), expected {chain_id}"
        rec["retried"] = c1["retried"]
        return rec, trace, seen

    c2 = call(url, "eth_getBalance", [DEAD_ADDR, "latest"])
    trace.append({"method": "eth_getBalance", **{k: c2.get(k) for k in ("ok", "kind", "why", "retried")}})
    rec["retried"] = c1["retried"] or c2["retried"]
    if not c2["ok"]:
        rec["status"] = "untested_rate_limited" if c2["kind"] in ("rate_limited", "dns_resolver_failure") else "dead"
        rec["reason"] = f"eth_getBalance {c2['kind']}: {c2['why']}"
        return rec, trace, seen
    bal = c2["result"]
    if not isinstance(bal, str) or not bal.startswith("0x"):
        rec["status"] = "dead"
        rec["reason"] = f"eth_getBalance result not a 0x string: {str(bal)[:40]!r}"
        return rec, trace, seen
    rec["status"] = "alive"
    rec["reason"] = (f"chainId {seen} ok, balance {bal}" if bal != "0x"
                     else f"chainId {seen} ok, balance bare 0x (accepted per spec)")
    return rec, trace, seen


def main():
    entries = json.load(open(SRC))
    singles = [e for e in entries if len(e["endpoints"]) == 1]
    print(f"RPC_FAILOVER2.json: {len(entries)} chains, {len(singles)} with exactly one endpoint",
          flush=True)

    by_host = defaultdict(list)
    for e in singles:
        url = e["endpoints"][0]
        by_host[urllib.parse.urlsplit(url).netloc].append((e, url))
    print(f"{len(by_host)} distinct hosts; max {max(len(v) for v in by_host.values())} per host",
          flush=True)

    results = {}
    traces = {}
    res_lk = threading.Lock()
    t0 = time.time()
    done = [0]

    def host_job(items):
        for e, url in items:
            host = urllib.parse.urlsplit(url).netloc
            rec, trace, seen = probe(e["chain_id"], e["name"], url)
            with res_lk:
                rec["chain_id_seen"] = seen
                results[e["chain_id"]] = rec
                traces[e["chain_id"]] = trace
                done[0] += 1
                if done[0] % 25 == 0:
                    print(f"  [{time.time() - t0:5.0f}s] {done[0]}/{len(singles)} probed; "
                          f"requests={STATS['requests']} retries={STATS['retries']}", flush=True)

    with ThreadPoolExecutor(max_workers=WORKERS) as ex:
        list(ex.map(host_job, by_host.values()))

    # deliverable: exact requested shape, source order
    out = [{"chain_id": e["chain_id"], "name": e["name"], "url": e["endpoints"][0],
            "status": results[e["chain_id"]]["status"],
            "reason": results[e["chain_id"]]["reason"],
            "retried": results[e["chain_id"]]["retried"]} for e in singles]
    with open(OUT, "w", encoding="utf-8") as fp:
        json.dump(out, fp, indent=2, ensure_ascii=False)
        fp.write("\n")
    with open(LOG, "w", encoding="utf-8") as fp:
        for e in singles:
            fp.write(json.dumps({"chain_id": e["chain_id"], "name": e["name"],
                                 "url": e["endpoints"][0],
                                 "calls": traces[e["chain_id"]],
                                 "chain_id_seen": results[e["chain_id"]]["chain_id_seen"]}) + "\n")

    counts = Counter(r["status"] for r in out)
    causes = Counter()
    for r in out:
        if r["status"] != "alive":
            causes[r["reason"].split(":")[0] + " | " + r["reason"].split(":")[1].strip()[:70]
                   if ":" in r["reason"] else r["reason"]] += 1
    summary = {
        "source": SRC,
        "chains_total": len(entries),
        "singles": len(singles),
        "alive": counts.get("alive", 0),
        "dead": counts.get("dead", 0),
        "wrong_chain": counts.get("wrong_chain", 0),
        "untested_rate_limited": counts.get("untested_rate_limited", 0),
        "retried_endpoints": sum(1 for r in out if r["retried"]),
        "blocked_hosts": sorted(_blocked),
        "rate_limit_429_events": dict(sorted(_429_seen.items())),
        "counts_by_reason": dict(sorted(causes.items(), key=lambda kv: -kv[1])),
        "requests": STATS["requests"],
        "retries": STATS["retries"],
        "retry_by_exception": {k: v for k, v in sorted(STATS.items()) if k.startswith("retry_")},
        "seconds": round(time.time() - t0, 1),
    }
    print(json.dumps(summary, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
