#!/usr/bin/env python3
# @name: extend-rpc-failover
# @description: Grows RPC_FAILOVER.json's single-endpoint chains from chainlist.org candidates. Keeps only endpoints answering eth_chainId with the EXPECTED id AND a 0x eth_getBalance. Politeness is PER HOST (1 req/s per netloc, 8 hosts parallel) via _acquire(), not net.py's global throttle. Gotchas: an endpoint can answer chainId then 404 getBalance so both checks are needed (chainId first, cheap rejection); keep the original endpoint order; test in ROUNDS so a chain stops at 3.
# @tags: blockchain, evm, rpc, failover, chainlist, rate-limit, polite

import argparse
import hashlib
import json
import os
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
DEAD = "0x000000000000000000000000000000000000dEaD"
UA = "curl/8.7.1"
TARGET = 3            # stop appending once a chain holds this many endpoints
WORKERS = 8           # distinct hosts in flight at once
PER_HOST = 1.0        # seconds between request starts on one hostname

_lk = threading.Lock()
_next_ok: dict[str, float] = {}
_intervals: dict[str, float] = {}     # adaptive: a host that says 429 earns a slower slot
STATS = {"requests": 0, "retries": 0}
_conc429: dict[str, int] = defaultdict(int)
_blocked: set[str] = set()          # hosts that answered 429 repeatedly: stop asking
RL = "host rate limited"            # sentinel: NOT a verdict about the endpoint
ATTEMPTS = 3
TRANSIENT = ("429", "500", "502", "503", "520", "521", "522", "523", "524", "526", "530")


def _acquire(host):
    """One request per second PER HOST. Different hosts run in parallel."""
    while True:
        with _lk:
            now = time.time()
            interval = _intervals.get(host, PER_HOST)
            t = _next_ok.get(host, 0.0)
            if now >= t:
                _next_ok[host] = now + interval
                STATS["requests"] += 1
                return
            wait = t - now
        time.sleep(min(wait, 1.0))


def _slow_down(host):
    """A 429 is the server asking for less. Halve our rate for the rest of the run."""
    with _lk:
        _intervals[host] = min(8.0, max(PER_HOST, _intervals.get(host, PER_HOST)) * 2)


def rpc(url, method, params, timeout=12.0):
    """(result, error, dead_dns). Never raises. Transient failures are retried, not scored as dead."""
    host = urllib.parse.urlsplit(url).netloc
    if host in _blocked:
        return None, RL, False
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    last = "no attempt"
    for attempt in range(ATTEMPTS):
        _acquire(host)
        req = urllib.request.Request(url, data=payload, headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Accept-Encoding": "identity",   # urllib ships no brotli decoder
            "User-Agent": UA,
        })
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                body = r.read()
            with _lk:
                _conc429[host] = 0
            try:
                j = json.loads(body)
            except json.JSONDecodeError:
                return None, f"non-JSON ({body[:60].decode('utf-8', 'replace')!r})", False
            if not isinstance(j, dict):
                return None, "non-object JSON", False
            if "error" in j:
                # an RPC-level error is the endpoint answering: not a transport fault
                return None, "rpc error: " + json.dumps(j["error"])[:120], False
            return j.get("result"), None, False
        except urllib.error.HTTPError as e:
            last = f"HTTP {e.code}"
            if str(e.code) in TRANSIENT and attempt < ATTEMPTS - 1:
                STATS["retries"] += 1
                if e.code == 429:
                    _slow_down(host)
                    with _lk:
                        _conc429[host] += 1
                        if _conc429[host] >= 3:
                            _blocked.add(host)   # politeness: three refusals is an answer

                time.sleep(2 ** (attempt + 1) * 2)     # 4s, 8s
                continue
            return None, last, False
        except Exception as e:  # noqa: BLE001 - a dead endpoint is expected, not fatal
            reason = getattr(e, "reason", e)
            last = f"{type(e).__name__}: {reason}"
            # gaierror = the name does not resolve: genuinely dead, retrying cannot help
            if isinstance(reason, __import__("socket").gaierror):
                return None, f"dns: {reason}", True
            if attempt < ATTEMPTS - 1:
                STATS["retries"] += 1
                time.sleep(2 ** (attempt + 1))
                continue
            return None, last, False
    return None, last, False


def is_placeholder(u):
    return "${" in u or "{" in u or "}" in u


def candidates_for(entry, by_id):
    """Unused http(s) chainlist URLs for this chain: not recorded, no placeholder."""
    have = set(entry["endpoints"])
    out, seen = [], set()
    for chain in by_id.get(entry["chain_id"], []):
        for r in chain.get("rpc") or []:
            u = r.get("url") if isinstance(r, dict) else r
            if not isinstance(u, str):
                continue
            if not u.startswith(("http://", "https://")):
                continue
            if is_placeholder(u):
                continue
            if u in have or u in seen:
                continue
            seen.add(u)
            out.append(u)
    return out


def test_candidate(chain_id, url):
    """Accept only if eth_chainId == chain_id AND eth_getBalance is a 0x quantity."""
    rec = {"chain_id": chain_id, "url": url,
           "host": urllib.parse.urlsplit(url).netloc,
           "chain_id_seen": None, "balance": None, "status": None, "detail": None}

    got, err, dead = rpc(url, "eth_chainId", [])
    if err:
        rec["status"] = ("untested_host_rate_limited" if err == RL else
                         "rejected_dns_dead" if dead else "rejected_unreachable")
        rec["detail"] = err
        return rec
    try:
        seen = int(got, 16)
    except (TypeError, ValueError):
        rec["status"], rec["detail"] = "rejected_chainid_missing", f"chainId not hex: {str(got)[:40]}"
        return rec
    rec["chain_id_seen"] = seen
    if seen != chain_id:
        rec["status"] = "rejected_wrong_chain"
        rec["detail"] = f"chainId {seen} != expected {chain_id}"
        return rec

    bal, err, dead = rpc(url, "eth_getBalance", [DEAD, "latest"])
    if err:
        rec["status"] = ("untested_host_rate_limited" if err == RL else
                         "rejected_dns_dead" if dead else "rejected_no_balance")
        rec["detail"] = err
        return rec
    if not isinstance(bal, str) or not bal.startswith("0x"):
        rec["status"], rec["detail"] = "rejected_no_balance", f"result not 0x: {str(bal)[:40]}"
        return rec
    if len(bal) <= 2:
        # "0x" is a malformed quantity, not a balance: a working node never returns it.
        rec["status"], rec["detail"] = "rejected_no_balance", "result was bare 0x"
        return rec
    rec["balance"] = bal
    rec["status"] = "accepted"
    return rec


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--registry", default=os.path.join(HERE, "RPC_FAILOVER.json"))
    ap.add_argument("--cl", default="/tmp/cl.json")
    ap.add_argument("--out", default=os.path.join(HERE, "RPC_FAILOVER2.json"))
    ap.add_argument("--log", default=os.path.join(HERE, "extend_failover_probe.jsonl"))
    ap.add_argument("--summary", default=os.path.join(HERE, "extend_failover_report.json"))
    ap.add_argument("--timeout", type=float, default=8.0)
    ap.add_argument("--deadline-min", type=float, default=25.0)
    ap.add_argument("--dry-run", action="store_true", help="print the plan, no network")
    ap.add_argument("--workers", type=int, default=WORKERS)
    args = ap.parse_args()

    raw = open(args.registry, "rb").read()
    src_sha = hashlib.sha256(raw).hexdigest()
    entries = json.loads(raw)
    # separate chainlist objects per chainId: one id can carry duplicate objects
    by_id = defaultdict(list)
    for c in json.load(open(args.cl)):
        by_id[int(c["chainId"])].append(c)

    cands = {}
    for e in entries:
        if len(e["endpoints"]) == 1:
            cands[e["chain_id"]] = candidates_for(e, by_id)

    singles = [e for e in entries if len(e["endpoints"]) == 1]
    with_c = [e for e in singles if cands.get(e["chain_id"])]
    print(f"registry: {len(entries)} chains, {len(singles)} single-endpoint; "
          f"{len(with_c)} of them have unused chainlist candidates "
          f"({sum(len(cands[e['chain_id']]) for e in with_c)} URLs, "
          f"{len({urllib.parse.urlsplit(u).netloc for e in with_c for u in cands[e['chain_id']]})} hosts)",
          flush=True)
    print(f"chains with no candidate left in /tmp/cl.json: {len(singles) - len(with_c)}", flush=True)
    if args.dry_run:
        for e in with_c[:12]:
            print(f"  {e['chain_id']:>8} {e['name'][:34]:<34} +{len(cands[e['chain_id']])} "
                  f"e.g. {cands[e['chain_id']][0]}")
        return 0

    deadline = time.time() + args.deadline_min * 60
    # per chain: pointer into its candidate list, plus the endpoints accepted so far
    state = {e["chain_id"]: {"live": list(e["endpoints"]), "ptr": 0} for e in singles}
    results = []
    res_lk = threading.Lock()

    def run_round(round_no, batch):
        """batch: list of (chain_id, url). One host = one worker, serial at 1/s."""
        by_host = defaultdict(list)
        for cid, url in batch:
            by_host[urllib.parse.urlsplit(url).netloc].append((cid, url))

        def host_job(tasks):
            for cid, url in tasks:
                if time.time() > deadline:
                    with res_lk:
                        results.append({"chain_id": cid, "url": url,
                                        "host": urllib.parse.urlsplit(url).netloc,
                                        "status": "untested_deadline", "detail": "sweep deadline",
                                        "chain_id_seen": None, "balance": None})
                    continue
                rec = test_candidate(cid, url)
                rec["round"] = round_no
                with res_lk:
                    results.append(rec)

        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=args.workers) as ex:
            list(ex.map(host_job, by_host.values()))

    t0, round_no = time.time(), 0
    while True:
        batch, active = [], 0
        for e in singles:
            st = state[e["chain_id"]]
            if len(st["live"]) >= TARGET:
                continue
            cl = cands[e["chain_id"]]
            if st["ptr"] >= len(cl):
                continue
            batch.append((e["chain_id"], cl[st["ptr"]]))
            st["ptr"] += 1
            active += 1
        if not batch:
            break
        round_no += 1
        print(f"round {round_no}: {active} candidates over "
              f"{len({urllib.parse.urlsplit(u).netloc for _, u in batch})} hosts", flush=True)
        run_round(round_no, batch)
        # fold this round's acceptances in
        for rec in [r for r in results if r.get("round") == round_no and r["status"] == "accepted"]:
            live = state[rec["chain_id"]]["live"]
            if len(live) < TARGET and rec["url"] not in live:
                live.append(rec["url"])
        print(f"  [{time.time() - t0:5.0f}s] accepted so far: "
              f"{sum(1 for r in results if r['status'] == 'accepted')}; "
              f"requests={STATS['requests']} retries={STATS['retries']}", flush=True)

    # ---- build the enriched registry: same order, same fields, originals untouched
    live = {cid: st["live"] for cid, st in state.items()}
    out = []
    for e in entries:
        cid = e["chain_id"]
        out.append({"chain_id": cid, "name": e["name"],
                    "endpoints": list(live[cid]) if cid in live else list(e["endpoints"])})
    blob = json.dumps(out, indent=2, ensure_ascii=False) + "\n"
    with open(args.out, "w", encoding="utf-8") as fp:
        fp.write(blob)

    with open(args.log, "w", encoding="utf-8") as fp:
        for rec in sorted(results, key=lambda r: (r["chain_id"], r["url"])):
            fp.write(json.dumps(rec) + "\n")

    # ---- summary
    before_2plus = sum(1 for e in entries if len(e["endpoints"]) >= 2)
    after_2plus = sum(1 for e in out if len(e["endpoints"]) >= 2)
    improved = [e for e in singles if len(live[e["chain_id"]]) > len(e["endpoints"])]
    still_one = [e for e in singles if len(live[e["chain_id"]]) == 1]
    by_status = defaultdict(int)
    for r in results:
        by_status[r["status"]] += 1
    wrong = [r for r in results if r["status"] == "rejected_wrong_chain"]
    summary = {
        "source_sha256_unchanged": hashlib.sha256(
            open(args.registry, "rb").read()).hexdigest() == src_sha,
        "chains_total": len(out),
        "single_endpoint_before": len(singles),
        "chains_with_candidates": len(with_c),
        "chains_without_candidates": len(singles) - len(with_c),
        "candidate_urls_available": sum(len(cands[e["chain_id"]]) for e in with_c),
        "candidates_tested": len(results),
        "candidates_untested": sum(len(c) for c in cands.values()) - len(results),
        "accepted": by_status.get("accepted", 0),
        "rejected_wrong_chain_id": len(wrong),
        "untested_rate_limited": by_status.get("untested_host_rate_limited", 0),
        "rate_limited_hosts": sorted(_blocked),
        "rejected_dns_dead": by_status.get("rejected_dns_dead", 0),
        "rejected_wrong_chain_id_urls": sorted({r["url"] for r in wrong}),
        "wrong_chain_detail": [{"chain_id": r["chain_id"], "url": r["url"],
                                "seen": r["chain_id_seen"]} for r in wrong],
        "by_status": dict(sorted(by_status.items())),
        "improved_chains": len(improved),
        "still_single_endpoint": len(still_one),
        "chains_with_2plus_before": before_2plus,
        "chains_with_2plus_after": after_2plus,
        "requests": STATS["requests"],
        "retries": STATS["retries"],
        "seconds": round(time.time() - t0, 1),
    }
    with open(args.summary, "w", encoding="utf-8") as fp:
        json.dump(summary, fp, indent=2)
        fp.write("\n")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
