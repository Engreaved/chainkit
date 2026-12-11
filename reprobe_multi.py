#!/usr/bin/env python3
# @name: reprobe-multi-rpc-endpoints
# @description: Probes all endpoints of RPC_FAILOVER2.json's 2+-endpoint chains; a chain is reachable iff one endpoint passes eth_chainId (== chain_id) then eth_getBalance (0x string). All HTTP via net.post_json, so HTTP-200 JSON-RPC errors are not scored alive. One host = one worker task, 8 hosts in flight, never 2 requests to a host at once. Transport failures retried once with the real cause; DNS cross-checked via dig; 429/402/-32029/sign-up is never a verdict (3 refusals blocks the host -> untested_rate_limited). Writes MULTI_REPROBE.json.
# @tags: blockchain, evm, rpc, probe, liveness, rate-limit, polite, net

import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import net  # noqa: E402 - required HTTP layer: throttle + HTTP-200 JSON-RPC error surfacing

SRC = os.path.join(HERE, "RPC_FAILOVER2.json")
OUT = os.path.join(HERE, "MULTI_REPROBE.json")
SUMMARY = os.path.join(HERE, "MULTI_REPROBE_SUMMARY.json")
LOG = os.path.join(HERE, "MULTI_REPROBE_ATTEMPTS.jsonl")

DEAD_ADDR = "0x000000000000000000000000000000000000dEaD"
WORKERS = 8            # distinct hosts in flight at once
BACKOFF = 3.0          # wait before the single retry of a transport failure
TIMEOUT = 15           # per net.post_json call
MAX_RL = 3             # refusals from one host before we stop contacting it entirely

# Rate-limit shapes we must never turn into a verdict about the endpoint.
RL_RPC_CODES = {-32029, -32005, 429}
RL_WORDS = ("rate limit", "rate-limit", "ratelimit", "too many requests", "quota",
            "request limit", "limit exceeded", "throttl")
# "sign up required" is grouped with the rate-limit bucket by the task: not dead, untested.
SIGNUP_WORDS = ("sign up", "signup", "sign-up", "register an account", "api key required")
# An endpoint that wants a key we do not have will never serve us: that IS a dead verdict,
# and the task asks for it as its own cause.
AUTH_WORDS = ("unauthorized", "authorisation", "authorization", "api key", "api-key",
              "api_key", "invalid key", "authentication", "access denied", "forbidden",
              "not allowed", "whitelist", "invalid api", "no api key")
DNS_WORDS = ("gaierror", "nodename nor servname", "name or service not known",
             "temporary failure in name resolution", "no address associated with hostname",
             "[errno 8]", "[errno -2]", "[errno -5]", "[errno -3]")

_lk = threading.Lock()
_log_lk = threading.Lock()
_rl_signals = defaultdict(int)     # refusals observed per host
_blocked = set()                   # hosts we must stop contacting
STATS = Counter()


def host_of(url):
    return urllib.parse.urlsplit(url).netloc.lower()


# ---------------------------------------------------------------- classification

def classify_error(err):
    """net.post_json's error string -> (kind, refusal_signals, detail).

    kinds: rate_limited | auth | dns | transport | http_4xx | http_5xx | payload | rpc
    refusal_signals counts how many times the host actually said "slow down", which is
    what the 3-strike host breaker measures.
    """
    if err.startswith("HTTP "):
        head = err.split(None, 1)[1] if len(err.split(None, 1)) > 1 else ""
        try:
            code = int(head.split()[0])
        except (ValueError, IndexError):
            return "http_4xx", 0, err
        if code == 402:
            return "rate_limited", 1, "HTTP 402 payment required"
        if code == 429:
            # net.py already retried a 429 twice internally, so this string means the
            # host refused us on all three requests: that is the three strikes, now.
            return "rate_limited", 3, "HTTP 429 (refused 3 times by net.py's own retries)"
        if code in (401, 403):
            return "http_auth", 0, err
        if 500 <= code < 600:
            return "http_5xx", 0, err
        return "http_4xx", 0, err

    if err.startswith("rpc error: "):
        body = err[len("rpc error: "):]
        try:
            e = json.loads(body)
        except json.JSONDecodeError:
            e = {"raw": body}
        if not isinstance(e, dict):
            e = {"raw": body}
        try:
            code = int(e.get("code"))
        except (TypeError, ValueError):
            code = None
        msg = " ".join(str(e.get(k, "")) for k in ("message", "data", "raw")).lower()
        if code in RL_RPC_CODES or any(w in msg for w in RL_WORDS):
            return "rate_limited", 1, "rpc rate limit: " + body[:140]
        if any(w in msg for w in SIGNUP_WORDS):
            return "rate_limited", 1, "rpc sign-up required: " + body[:140]
        if any(w in msg for w in AUTH_WORDS):
            return "auth", 0, "rpc auth: " + body[:140]
        return "rpc", 0, "rpc error: " + body[:140]

    if "rate limited after 3 attempts" in err:
        return "rate_limited", 3, err
    low = err.lower()
    if any(w in low for w in DNS_WORDS):
        return "dns", 0, err
    if ("jsondecodeerror" in low or "non-json" in low or "could not parse" in low):
        return "payload", 0, err
    return "transport", 0, err


_DIG = shutil.which("dig")


def domain_exists(hostname):
    """Does the name have an address at all, asked through a DIFFERENT resolver?

    Measured trap (dead-end rpc:transient-scored-dead): macOS mDNSResponder returns
    gaierror Errno 8 for names that DO exist when hundreds of lookups are issued in a
    burst. A resolver failure is a fact about the resolver, not about the endpoint.
    True = resolves, False = provable NXDOMAIN, None = cannot tell.
    """
    if not _DIG or not hostname:
        return None
    for srv in ("1.1.1.1", "8.8.8.8"):
        try:
            p = subprocess.run([_DIG, "+tries=1", "+time=4", "@" + srv, hostname, "A"],
                               capture_output=True, text=True, timeout=12)
        except Exception:  # noqa: BLE001
            continue
        if "status: NOERROR" in p.stdout:
            return any(l and not l.startswith(";") for l in p.stdout.splitlines())
        if "status: NXDOMAIN" in p.stdout:
            return False
    return None


def trip(host, signals, detail):
    """Record refusals; return True if the host is now blocked."""
    with _lk:
        _rl_signals[host] += signals
        n = _rl_signals[host]
        if n >= MAX_RL and host not in _blocked:
            _blocked.add(host)
            STATS["hosts_blocked"] += 1
            return True
    return host in _blocked


def is_blocked(host):
    return host in _blocked


# ---------------------------------------------------------------- one RPC call

def call(url, method, params, host):
    """One JSON-RPC call through net.post_json. Returns dict(kind, result, why, attempts, retried).

    Retry once for a non-DNS TRANSPORT failure; never retry a DNS failure (except when dig
    proves the resolver is the thing that failed), an auth failure, or a rate limit.
    """
    payload = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    history = []
    attempts = 0

    for attempt in (1, 2):
        if is_blocked(host):
            return {"kind": "rate_limited", "result": None, "attempts": attempts,
                    "retried": attempts > 1,
                    "why": "; ".join(history + [f"host {host} blocked after {MAX_RL} refusals"])}
        attempts += 1
        j, err = net.post_json(url, payload, browser=False, timeout=TIMEOUT)

        if err is None:
            if not isinstance(j, dict):
                history.append(f"non-object JSON ({type(j).__name__})")
                if attempt == 1:
                    STATS["retries"] += 1
                    time.sleep(BACKOFF)
                    continue
                return {"kind": "payload", "result": None, "attempts": attempts,
                        "retried": True, "why": "; ".join(history)}
            if j.get("error"):
                # belt and braces: net.py surfaces this already, but never trust only that
                j = {"error": j["error"]}
                kind, sig, detail = classify_error("rpc error: " + json.dumps(j["error"]))
                history.append(detail)
                if kind == "rate_limited":
                    trip(host, sig, detail)
                return {"kind": kind, "result": None, "attempts": attempts,
                        "retried": attempts > 1, "why": "; ".join(history)}
            if "result" not in j:
                history.append("no result field: " + json.dumps(j)[:100])
                if attempt == 1:
                    STATS["retries"] += 1
                    time.sleep(BACKOFF)
                    continue
                return {"kind": "payload", "result": None, "attempts": attempts,
                        "retried": True, "why": "; ".join(history)}
            return {"kind": "ok", "result": j["result"], "attempts": attempts,
                    "retried": attempt > 1, "why": "; ".join(history)}

        kind, signals, detail = classify_error(err)
        history.append(detail)

        if kind == "rate_limited":
            # never a verdict; the breaker decides whether we ever come back to this host
            trip(host, signals, detail)
            return {"kind": "rate_limited", "result": None, "attempts": attempts,
                    "retried": attempts > 1, "why": "; ".join(history)}

        if kind == "dns":
            resolved = domain_exists(urllib.parse.urlsplit(url).hostname or "")
            if resolved:
                STATS["dns_resolver_blips"] += 1
                history.append("[domain RESOLVES via dig: local resolver failed, not the endpoint]")
                if attempt == 1:
                    STATS["retries"] += 1
                    time.sleep(BACKOFF)
                    continue
                return {"kind": "dns_resolver_failure", "result": None, "attempts": attempts,
                        "retried": True, "why": "; ".join(history)}
            if resolved is None:
                history.append("[dig unavailable: cannot confirm]")
            else:
                history.append("[dig: NXDOMAIN]")
            return {"kind": "dns", "result": None, "attempts": attempts,
                    "retried": attempts > 1, "why": "; ".join(history)}

        if kind in ("auth", "http_auth", "rpc"):
            # the server answered with a permanent refusal: retrying cannot help
            return {"kind": kind, "result": None, "attempts": attempts,
                    "retried": attempts > 1, "why": "; ".join(history)}

        if kind == "http_4xx":
            return {"kind": kind, "result": None, "attempts": attempts,
                    "retried": attempts > 1, "why": "; ".join(history)}

        # transport / http_5xx / payload: retry once, it may well be a blip
        if attempt == 1:
            STATS["retries"] += 1
            STATS["retry_kind_" + kind] += 1
            time.sleep(BACKOFF)
            continue
        return {"kind": kind, "result": None, "attempts": attempts,
                "retried": True, "why": "; ".join(history)}

    return {"kind": "transport", "result": None, "attempts": attempts,
            "retried": True, "why": "; ".join(history)}


# ---------------------------------------------------------------- one endpoint

def probe(url, chain_id, host):
    """eth_chainId must equal chain_id, then eth_getBalance must be a 0x string."""
    rec = {"url": url, "host": host, "chain_id": chain_id, "status": None,
           "reason": None, "retried": False, "attempts": 0}
    trace = []

    c = call(url, "eth_chainId", [], host)
    rec["attempts"] += c["attempts"]
    rec["retried"] = rec["retried"] or c["retried"]
    if c["kind"] != "ok":
        rec["status"] = "untested_rate_limited" if c["kind"] == "rate_limited" else "dead"
        rec["reason"] = f"eth_chainId: {c['why']}"
        rec["cause"] = c["kind"]
        return rec, c["kind"]

    got = c["result"]
    try:
        got_id = int(got, 16) if isinstance(got, str) else int(got)
    except (TypeError, ValueError):
        rec["status"] = "dead"
        rec["reason"] = f"eth_chainId returned unusable value {got!r}"
        rec["cause"] = "payload"
        return rec, "payload"
    trace.append(f"chainId {got_id} ok")
    if got_id != chain_id:
        rec["status"] = "wrong_chain"
        rec["reason"] = f"serves chain {got_id}, registry says {chain_id}"
        rec["cause"] = "wrong_chain"
        return rec, "wrong_chain"

    b = call(url, "eth_getBalance", [DEAD_ADDR, "latest"], host)
    rec["attempts"] += b["attempts"]
    rec["retried"] = rec["retried"] or b["retried"]
    if b["kind"] != "ok":
        rec["status"] = "untested_rate_limited" if b["kind"] == "rate_limited" else "dead"
        rec["reason"] = f"eth_chainId ok but eth_getBalance: {b['why']}"
        rec["cause"] = b["kind"]
        return rec, b["kind"]

    bal = b["result"]
    if not (isinstance(bal, str) and bal.startswith("0x")):
        rec["status"] = "dead"
        rec["reason"] = f"eth_getBalance returned {bal!r}, not a 0x string"
        rec["cause"] = "payload"
        return rec, "payload"

    rec["status"] = "alive"
    rec["reason"] = f"chainId {got_id} ok, balance {bal[:24]}"
    rec["cause"] = "ok"
    return rec, "ok"


# ---------------------------------------------------------------- one host's work

def run_host(task):
    host, items = task
    out = []
    for chain_id, name, url in items:
        if is_blocked(host):
            rec = {"url": url, "host": host, "chain_id": chain_id,
                   "status": "untested_rate_limited", "cause": "host_blocked",
                   "reason": f"not contacted: host {host} was blocked after {MAX_RL} refusals",
                   "retried": False, "attempts": 0}
        else:
            rec, _ = probe(url, chain_id, host)
        rec["name"] = name
        with _log_lk:
            with open(LOG, "a") as f:
                f.write(json.dumps({k: rec[k] for k in
                                    ("chain_id", "name", "url", "status", "cause",
                                     "reason", "attempts", "retried")}) + "\n")
            STATS["endpoints_done"] += 1
            n = STATS["endpoints_done"]
            if n % 50 == 0:
                print(f"  {n}/{STATS['endpoints_total']} endpoints, "
                      f"{STATS['hosts_blocked']} hosts blocked", flush=True)
        out.append(rec)
    return out


def main():
    rows = json.load(open(SRC))
    multi = [r for r in rows if len(r.get("endpoints") or []) >= 2]
    print(f"{len(multi)} multi-endpoint chains, "
          f"{sum(len(r['endpoints']) for r in multi)} endpoints")

    by_host = defaultdict(list)
    for r in multi:
        for u in r["endpoints"]:
            by_host[host_of(u)].append((r["chain_id"], r["name"], u))

    # largest hosts first so the 8 workers drain evenly and the 84-endpoint host
    # does not start last
    tasks = sorted(by_host.items(), key=lambda kv: -len(kv[1]))
    limit = int(os.environ.get("LIMIT_HOSTS", "0"))
    if limit:
        tasks = tasks[:limit]
        print(f"PILOT: only {len(tasks)} hosts")
    STATS["endpoints_total"] = sum(len(v) for _, v in tasks)

    open(LOG, "w").close()
    t0 = time.time()
    results = []
    with ThreadPoolExecutor(max_workers=WORKERS) as ex:
        for chunk in ex.map(run_host, tasks):
            results.extend(chunk)
    elapsed = time.time() - t0

    # ---- per-chain rollup
    by_chain = {r["chain_id"]: r for r in multi}
    chains_out = []
    alive_map = defaultdict(list)
    dead_map = defaultdict(list)
    for rec in results:
        if rec["status"] == "alive":
            alive_map[rec["chain_id"]].append(rec["url"])
        else:
            dead_map[rec["chain_id"]].append(
                {"url": rec["url"], "status": rec["status"], "reason": rec["reason"]})
    for cid, r in by_chain.items():
        alive = alive_map.get(cid, [])
        chains_out.append({
            "chain_id": cid,
            "name": r["name"],
            "status": "reachable" if alive else "unreachable",
            "alive_endpoints": alive,
            "dead_endpoints": dead_map.get(cid, []),
        })
    chains_out.sort(key=lambda r: r["chain_id"])

    json.dump(chains_out, open(OUT, "w"), indent=1)

    # ---- summary
    ep_cause = Counter(rec["cause"] for rec in results if rec["status"] != "alive")
    ep_status = Counter(rec["status"] for rec in results)
    reach = [c for c in chains_out if c["status"] == "reachable"]
    unreach = [c for c in chains_out if c["status"] == "unreachable"]
    # an unreachable chain that still has an endpoint we never got to test is a
    # DIFFERENT claim from one whose every endpoint answered and failed
    soft = [c for c in unreach
            if any(d["status"] == "untested_rate_limited" for d in c["dead_endpoints"])]
    summary = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "multi_chains": len(chains_out),
        "endpoints_total": len(results),
        "chains_reachable": len(reach),
        "chains_unreachable": len(unreach),
        "chains_unreachable_with_untested_endpoint": len(soft),
        "chains_unreachable_fully_proven_dead": len(unreach) - len(soft),
        "endpoint_status_counts": dict(ep_status),
        "endpoint_failure_cause_counts": dict(ep_cause),
        "hosts_contacted": len(tasks),
        "hosts_blocked_after_3_refusals": len(_blocked),
        "blocked_hosts": sorted(_blocked),
        "retries": STATS["retries"],
        "retry_by_kind": {k[len("retry_kind_"):]: v for k, v in STATS.items()
                          if k.startswith("retry_kind_")},
        "dns_resolver_blips": STATS["dns_resolver_blips"],
        "elapsed_s": round(elapsed, 1),
        "net_stats": dict(net.STATS),
    }
    json.dump(summary, open(SUMMARY, "w"), indent=1)
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    main()
