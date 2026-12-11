#!/usr/bin/env python3
# @name: api-terms-probe
# @description: Probe public APIs and doc pages for a licence/rate-limit audit: 1.1 s per host, HTTP status, content-type, body snapshot saved under ./audit-raw/, keyword windows from HTML. Gotcha: a 200 can carry {"ok":false}, so read the body, not the status.
# @tags: http, audit, rate-limit, licence, blockchain, probe

import json
import os
import re
import time
import urllib.error
import urllib.request

BROWSER_UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
              "(KHTML, like Gecko) Version/27.2 Safari/605.1.15")
MIN_INTERVAL = 1.1          # one request per second per host, with margin
_last = {}
RAW = os.path.join(os.path.dirname(os.path.abspath(__file__)), "audit-raw")


def throttle(host):
    wait = MIN_INTERVAL - (time.time() - _last.get(host, 0.0))
    if wait > 0:
        time.sleep(wait)
    _last[host] = time.time()


def fetch(label, url, data=None, browser=True, accept="application/json", timeout=25):
    host = url.split("/")[2]
    headers = {"Accept": accept, "Accept-Encoding": "identity",
               "Accept-Language": "en-US,en;q=0.9",
               "User-Agent": BROWSER_UA if browser else "curl/8.7.1"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers)
    throttle(host)
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read()
            status, ctype = r.status, r.headers.get("Content-Type", "")
            hdrs = dict(r.headers)
    except urllib.error.HTTPError as e:
        body = e.read()
        status, ctype = e.code, e.headers.get("Content-Type", "")
        hdrs = dict(e.headers)
    except Exception as e:                                   # noqa: BLE001 - reported
        return {"label": label, "url": url, "status": None,
                "error": type(e).__name__, "elapsed_ms": int((time.time() - t0) * 1000)}
    ms = int((time.time() - t0) * 1000)
    text = body.decode("utf-8", "replace")
    os.makedirs(RAW, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", label)[:120]
    with open(os.path.join(RAW, safe), "w", encoding="utf-8") as fh:
        fh.write(f"# {url}\n# status={status} content-type={ctype}\n\n{text}")
    out = {"label": label, "url": url, "status": status, "ctype": ctype, "elapsed_ms": ms,
           "bytes": len(body), "headers_of_interest": {
               k: v for k, v in hdrs.items()
               if k.lower() in ("ratelimit-limit", "ratelimit-remaining", "ratelimit-policy",
                                "retry-after", "server", "x-ratelimit-limit",
                                "x-ratelimit-remaining", "access-control-allow-origin")},
           "body": text[:1200]}
    return out


def html_text(html):
    html = re.sub(r"(?is)<(script|style|noscript|svg)[^>]*>.*?</\1>", " ", html)
    html = re.sub(r"(?s)<[^>]+>", " ", html)
    html = (html.replace("&nbsp;", " ").replace("&amp;", "&").replace("&lt;", "<")
                .replace("&gt;", ">").replace("&quot;", '"').replace("&#39;", "'"))
    return re.sub(r"[ \t\r\f\v]+", " ", re.sub(r"\n{3,}", "\n\n", html)).strip()


def windows(text, needles, width=260):
    low = text.lower()
    hits = []
    for n in needles:
        start = 0
        while True:
            i = low.find(n.lower(), start)
            if i < 0:
                break
            hits.append(text[max(0, i - width // 3): i + width].replace("\n", " "))
            start = i + len(n)
            if len(hits) > 12:
                return hits
    return hits
