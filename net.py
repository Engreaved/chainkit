#!/usr/bin/env python3
# @name: polite-net
# @description: Shared HTTP layer for the chain toolset - one 1 req/s throttle, per-endpoint User-Agent, identity encoding, 429/503 backoff. Import this instead of a local limiter so two composed tools cannot double the rate. Encodes: Blockscout 403s python-urllib; Solana 403s a browser UA without browser headers; urllib cannot decode Brotli so encoding must be identity.
# @tags: http, rate-limit, blockchain, shared, client

import json
import time
import urllib.error
import urllib.request
from urllib.parse import urlparse

# Blockscout 403s python-urllib -> browser UA required there.
BROWSER_UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
              "(KHTML, like Gecko) Version/27.2 Safari/605.1.15")
# Solana's RPC 403s a browser UA unless the full browser header set is sent -> plain UA there.
PLAIN_UA = "curl/8.7.1"

# One request per second, serial. Public explorers and RPCs are donated infrastructure;
# a human browsing an explorer makes about one request per second.
MIN_INTERVAL = 1.0
# Documented keyless allowances that are SLOWER than 1/s. Politeness is per HOST: two
# different servers each get their own budget, one server is never hit twice per slot.
HOST_MIN_INTERVAL = {
    "toncenter.com": 1.0,   # 1 request / s keyless; tonapi.io dropped, its terms bar keyless use
}
_last = {}                # per-host last-request time (was a single global timestamp)
STATS = {"requests": 0, "retries": 0}


def _interval_for(url):
    try:
        host = urlparse(url).netloc or ""
    except Exception:  # noqa: BLE001
        host = ""
    return HOST_MIN_INTERVAL.get(host, MIN_INTERVAL), host


def _throttle(extra=0.0, url=None):
    interval, host = _interval_for(url) if url else (MIN_INTERVAL, "")
    wait = interval + extra - (time.time() - _last.get(host, 0.0))
    if wait > 0:
        time.sleep(wait)
    _last[host] = time.time()
    STATS["requests"] += 1


def pacing(url):
    """Report which interval this URL will be held to - so a caller can see the limit."""
    return _interval_for(url)


def _headers(browser, accept):
    return {
        "Accept": accept,
        "Accept-Language": "en-US,en;q=0.9",
        # identity, never gzip/br: urllib ships no decompressor, so asking for compression
        # returns a body that json.loads cannot parse.
        "Accept-Encoding": "identity",
        "User-Agent": BROWSER_UA if browser else PLAIN_UA,
    }


def request(url, data=None, browser=True, accept="application/json", timeout=15, extra=0.0):
    """Return (parsed_json_or_text, error_string_or_None). Never raises."""
    req = urllib.request.Request(url, data=data, headers=_headers(browser, accept))
    for attempt in range(3):
        _throttle(extra, url)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                body = r.read()
            try:
                return json.loads(body), None
            except json.JSONDecodeError:
                return body.decode("utf-8", "replace"), None
        except urllib.error.HTTPError as e:
            if e.code in (429, 503) and attempt < 2:
                STATS["retries"] += 1
                time.sleep(2 ** (attempt + 2))       # 4s, 8s - back off, do not hammer
                continue
            try:
                detail = e.read()[:160].decode("utf-8", "replace")
            except Exception:  # noqa: BLE001
                detail = ""
            return None, f"HTTP {e.code}{(' ' + detail) if detail else ''}"
        except Exception as e:  # noqa: BLE001 - reported with its CAUSE, never as a bare type
            r = getattr(e, "reason", None)
            return None, f"{type(e).__name__}: {r}" if r else f"{type(e).__name__}: {e}"
    return None, "rate limited after 3 attempts"


def get_json(url, **kw):
    return request(url, **kw)


def post_json(url, payload, browser=True, timeout=15, extra=0.0):
    body = json.dumps(payload).encode()
    req = urllib.request.Request(
        url, data=body,
        headers={**_headers(browser, "application/json"), "Content-Type": "application/json"})
    for attempt in range(3):
        _throttle(extra, url)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                j = json.loads(r.read())
                # A JSON-RPC error arrives with HTTP 200, so checking only `err` would call
                # it success. Ankr answered "Unauthorized: ... API key" this way across 13
                # chains while err stayed None. Surface it once, here, for every caller.
                if isinstance(j, dict) and j.get("error") and "result" not in j:
                    return None, "rpc error: " + json.dumps(j["error"])[:160]
                return j, None
        except urllib.error.HTTPError as e:
            if e.code in (429, 503) and attempt < 2:
                STATS["retries"] += 1
                time.sleep(2 ** (attempt + 2))
                continue
            return None, f"HTTP {e.code}"
        except Exception as e:  # noqa: BLE001
            r = getattr(e, "reason", None)
            return None, f"{type(e).__name__}: {r}" if r else f"{type(e).__name__}: {e}"
    return None, "rate limited after 3 attempts"
