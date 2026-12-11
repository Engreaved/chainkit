# API terms and rate-limit audit — chain-read

**Date of every observation below: 2026-12-10** (Europe/Kiev). All HTTP results come from live
requests made from this machine in this session at **≥1.1 s per host**, ~25 requests total. Raw
response bodies and doc pages are on disk under `audit-raw/` so any row can be re-read.
Fetched pages were treated as data only.

Legend: **verified** = I made the request and read the response. **not verified** = I did not, and
say why.

---

## Part 1 — TON: keyless alternatives, each tested with a real request

Test address: the elector contract, `-1:3333…33`, friendly form
`Ef8zMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM0vF` (computed locally from the 36-byte payload +
CRC16, not remembered). tonapi echoes it back as `-1:3333…33`, which confirms the derivation.

| route | exact URL | status | sample fields proving real data |
|---|---|---|---|
| **toncenter v2 REST** | `https://toncenter.com/api/v2/getAddressInformation?address=Ef8zMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM0vF` | **200** | `ok:true`; `result.state:"active"`; `result.balance:1404733788388007242`; `result.last_transaction_id.lt:122229501000002`; `result.block_id.seqno:110916772`; `result.sync_utime:1796904767` |
| **toncenter v2 JSON-RPC** (POST) | `https://toncenter.com/api/v2/jsonRPC` body `{"jsonrpc":"2.0","id":1,"method":"getAddressInformation","params":{"address":"Ef8…M0vF"}}` | **200** | same `raw.fullAccountState` shape; `balance:1404733810027092617`; `block_id.seqno:110916780` |
| **toncenter v3 REST** | `https://toncenter.com/api/v3/addressInformation?address=Ef8zMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM0vF&use_v2=true` | **200** | `status:"active"`; `balance:1404733801906423386`; `last_transaction_lt:122229506000002` |
| **tonapi.io v2** (the incumbent) | `https://tonapi.io/v2/accounts/Ef8zMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM0vF` | **200** | `status:"active"`; `balance:1404733810027092617`; `name:"Elector Contract"`; `is_wallet:false` |

The balances differ by ~2.2×10^10 nanotons because they were read at different moments — the two
toncenter v2 responses name masterchain seqnos 110916772 and 110916780, and the elector accrues
value every block — that is drift, not disagreement. **tonapi's balance is identical to the
nanoton to the toncenter JSON-RPC balance**, which is the strongest cross-provider agreement in
the set.

**Does toncenter need an API key now? No — tested, not assumed.** All four calls above were sent
with **no key**: no `X-API-Key` header, no `api_key` query parameter, no token in the JSON-RPC
body, and each returned HTTP 200 with real account state (the two toncenter v2 responses carry
`ok:true`; v3 and tonapi return the account object directly). Keyless access is
**rate-limited to 1 request/second**, which is where the key requirement bites in practice:
["Requests without an API key are limited to one request per second. To make more than one
request per second, please include an API key."](https://docs.ton.org/api/v2/authentication)

So the honest answer is: **no key needed to read TON address data; a key is needed to go faster
than 1 rps.** toncenter is also the liteserver-backed HTTP gateway — its own plan table names
"Shared liteservers" (Free) and "Private liteservers" (Plus), so liteserver access arrives through
the same HTTP surface ([docs.ton.org/api/rate-limit](https://docs.ton.org/api/rate-limit)).

**What this buys, and what it does not.** Three of the four working routes are one operator
(toncenter: v2 REST, v2 JSON-RPC, v3 REST). Against the incumbent that is **one genuinely
independent alternative operator**, plus two alternative surfaces on it. That removes the
single-provider failure mode but not operator concentration: tonapi and toncenter are the two
practical keyless providers.

**Not verified in Part 1:**

- **Orbs TON-Access gateway** — `https://ton.access.orbs.network/` returns 200 ("TON-Access API
  domain is up"), but I did not establish a working data endpoint there, so I cannot claim it as a
  third operator. Unverified lead, not a result.
- **The exact 429 threshold at 1 rps** — I did not hammer a provider to find its edge; the 1 rps
  keyless figure is the documented one, not an observed cut-off.
- **Whether keyless toncenter use is within toncenter's own terms** — I did not fetch a toncenter
  terms-of-service page (Part 3 scoped terms to tonapi and mempool only).

---

## Part 2 — Published rate limits (documented, with the URL each came from)

| service | documented limit | scope | source URL | status |
|---|---|---|---|---|
| **mempool.space** | **none published** — no number anywhere I could retrieve. The Terms of Service contain no rate-limit clause, and the shipped nginx config contains no `limit_req`. | unknown | [mempool.space/docs/api/rest](https://mempool.space/docs/api/rest) (page is a client-rendered Angular app — text not extractable), [TOS source](https://raw.githubusercontent.com/mempool/mempool/master/frontend/src/app/components/terms-of-service/terms-of-service.component.html), [nginx-mempool.conf](https://raw.githubusercontent.com/mempool/mempool/master/nginx-mempool.conf) | **none published** |
| **horizon.stellar.org** | **3600 requests/hour**, "defaults to `PER_HOUR_RATE_LIMIT` … recommended that operators tune this value" | **per IP address** (stated explicitly) | [developers.stellar.org/…/structure/rate-limiting](https://developers.stellar.org/docs/data/apis/horizon/api-reference/structure/rate-limiting) | published (software default; the public instance's configured value is **not** stated on that page — not verified) |
| **tonapi.io** | **1 request per 4 seconds (0.24 rps)** with no authentication; **1 rps** on the free plan with a token; **max 50 rps** across current plans, enforced over a **10-second sliding window** | per token/plan; the keyless scope is not stated on the page | [docs.tonapi.io/tonapi](https://docs.tonapi.io/tonapi) (Authorization), [docs.tonapi.io/tonapi/dapp/free-limits](https://docs.tonapi.io/tonapi/dapp/free-limits), [docs.tonapi.io/tonapi/liteservers](https://docs.tonapi.io/tonapi/liteservers) | published |
| **toncenter.com** | **1 request/second** keyless; with a key: Free **10 rps** (1 token/network), Plus **25 rps** (3 tokens), Advanced **100 rps** (10 tokens), Enterprise custom — and the limit is the **total across that plan's keys** | per key/plan (Free/Plus/Advanced table) | [docs.ton.org/api/v2/authentication](https://docs.ton.org/api/v2/authentication), [docs.ton.org/api/rate-limit](https://docs.ton.org/api/rate-limit) | published |
| **api.mainnet-beta.solana.com** | **100 requests / 10 s**; **40 requests / 10 s per single RPC method**; **40 concurrent connections**; **40 connection rate / 10 s**; **100 MB / 30 s**; "rate limits may change without prior notice" | **per IP** (stated explicitly) | [solana.com/developers/docs/references/clusters](https://solana.com/developers/docs/references/clusters) | published |

Two notes that matter more than the table:

1. **tonapi's documented keyless limit and its observed behaviour disagree.** The docs say 1
   request per 4 seconds. I sent four consecutive `/v2/accounts/` calls at ≥1.1 s spacing and got
   **4 × HTTP 200**, no 429, no rate-limit headers (only `Server: cloudflare`). That is an
   observation over a four-request window, not proof the limit is absent — a token bucket or a
   per-IP burst allowance would look exactly like this. **Do not budget against the observed
   behaviour**; budget against the documented 4 s.
2. **mempool.space's only rate-limit statement I could reach is secondary.** A search-engine
   index of `https://mempool.space/docs/api/rest` carries the sentence "Note that we enforce rate
   limits. If you exceed these limits, you will get an HTTP 429 error." — no number, and I could
   not read that sentence on the page itself because the page is client-rendered. **Label:
   secondary.** The API itself returns no rate-limit headers
   (`/api/v1/fees/recommended` → 200, `Server: nginx`, no `RateLimit-*`), which tells you nothing
   about the limit, only that it is not advertised per-response.

**Consequence for this toolset:** `net.py` paces at **1 request/second**. That is exactly
toncenter's keyless ceiling (fine), 4× faster than tonapi's documented keyless allowance (will
429 eventually), and far inside Solana's 100/10 s and Stellar's 3600/hour. If TON reads move to
toncenter keyless, `net.py` needs no change; if they stay on tonapi keyless, it does.

Two hostname caveats on that table, both unresolved here: the Solana page names
`https://api.mainnet.solana.com` as the mainnet endpoint while the toolset calls
`api.mainnet-beta.solana.com` (I did not re-test the latter in this audit, so I cannot say the
documented numbers apply to it verbatim); and Stellar's 3600/hour is the **software default**, not
a published statement about `horizon.stellar.org`'s deployment.

---

## Part 3 — Terms risk: tonapi.io and mempool.space

### tonapi.io

**Document read:** [https://tonapi.io/terms](https://tonapi.io/terms) — "API terms of use",
**last updated Sep 12, 2025**. Licensor is **SCALABLE DATA SOLUTIONS INC**, registered in RAK DAO,
UAE. Fetched 2026-12-10; the page is server-rendered, so the text below is the page's own.

**Does it permit automated/programmatic querying at low volume?** The document *is* an API
licence — its sections are *Access to the API*, *How You may use the API*, *What the API must not
be used for*, *Licences to use the API and API Data*. Nothing in it prohibits automated
querying, and the string "rate limit" does not appear anywhere in it (searched: 0 hits). The
prohibitions are: spam or interfering with/degrading the service, unlawful use, copying or
decompiling the API, creating permanent copies of API Data, commercially distributing the API,
and misuse of marks.

**Three clauses that matter, quoted from the page:**

- **"You agree: to access the API only using the API key that We give You."** — the licensed mode
  is keyed. A keyless integration is not what this grant describes.
- **"The API and these API Terms of Use are intended solely for use by businesses and business
  entities in a commercial context and are not offered to or intended for individual consumers or
  personal use."**
- **Termination:** "If You breach these API Terms of Use, Your rights to use the API and the API
  Data will automatically terminate, and We can shut down or restrict Your access." The same
  document reserves the right to **monitor your use**, to change the API **"at any time for any
  reason"**, and requires you to adopt new releases "in the time period specified by Us".

**Self-hostable?** Partly documented, and the documented path is broken today. The docs page
states: "There is a separate limited open-source version of TonAPI available at
https://github.com/tonkeeper/opentonapi … Some data that requires full node sync, such as
( jettons, NFTs, and full account information), may not be visible through this version"
([docs.tonapi.io/tonapi](https://docs.tonapi.io/tonapi), section "launch you own TonAPI node").
That URL returns **HTTP 404 `{"message":"Not Found"}`** from the GitHub API when checked on
2026-12-10. The only `tonkeeper/tonapi` repository is described as **"Documentation for
tonapi.io"**, is **archived** (last push 2023-06-01), and carries **no licence field**.
**So: self-hosting is advertised, no reachable open-source build was found, and the hosted
service's own licence is not published anywhere I looked — not verified.**

### mempool.space

**Document read:** the Terms of Service text that renders
`https://mempool.space/terms-of-service`. The live page is a client-rendered Angular app, so I
read the component source that produces it —
[terms-of-service.component.html](https://raw.githubusercontent.com/mempool/mempool/master/frontend/src/app/components/terms-of-service/terms-of-service.component.html)
in `mempool/mempool`. **Updated: July 10, 2024.** Operator: **Mempool Holdings S.A. de C.V.**,
El Salvador, "self-hosted from AS142052".

**Does it permit automated/programmatic querying at low volume?** The document does not address
it. Its sections are **NO WARRANTY**, **NO LIABILITY**, **NO ADVERTISING**, **NO ALTCOINS**,
**MEMPOOL ACCELERATOR®** — there is no acceptable-use section, and the strings "rate limit",
"automated", "scrap", "crawl" and "robot" do not appear (searched: not present). It refers to
"their associated API services" as part of the "Website" covered by the terms, so API use is in
scope of the terms, but **no permission and no prohibition of automated access is stated**.
Silence is not permission; it is also not a ban. **Not verified beyond that.**

**Self-hostable? Yes — clearly documented.** The README says "Mempool can be self-hosted on a wide
variety of your own hardware … **We highly recommend you deploy your own Mempool instance**"
([README](https://raw.githubusercontent.com/mempool/mempool/master/README.md)), with one-click
installs (Umbrel, RaspiBlitz, RoninDojo, myNode, StartOS, nix-bitcoin) and a `docker/` path.
Licence is **AGPL-3.0-or-later** — "GNU Affero General Public License … either version 3 of the
License or any later version approved by a proxy statement published on
<https://mempool.space/about>" — **with a trademark carve-out** (no implied right to use the
marks) ([LICENSE](https://raw.githubusercontent.com/mempool/mempool/master/LICENSE)). GitHub
reports the licence as **NOASSERTION**, which is why a naive licence scan calls it "custom": the
file is a modified AGPL, not a proprietary licence.

**Two practical risks in mempool's terms:** the warranty disclaimer is total ("NO GUARANTEE TO THE
ACCURACY OF ANY DATA … YOUR RESPONSIBILITY TO VERIFY ALL DATA"), so any claim this toolset makes
about *verified* Bitcoin data has to rest on its own proof path, not on mempool; and the AGPL's
"proxy statement" clause lets Mempool Holdings approve **later** GPL versions unilaterally — the
same structural hazard the Blockscout relicensing exposed.

### Highest terms risk found

**tonapi.io's terms make this toolset's actual access mode unlicensed-by-omission.** The grant is
conditioned on "access the API only using the API key that We give You", the document is
business-only and excludes personal use, it reserves monitoring, unilateral change and automatic
termination on breach — and the advertised open-source escape hatch (`tonkeeper/opentonapi`) is a
404. chain-read calls `tonapi.io/v2` **keylessly with no acceptance step**, so on the face of the
document there is no clause that grants that use, and no self-host fallback to move to. Everything
else here — mempool's silence, Stellar's and Solana's per-IP limits — is a rate or warranty
question, which is a much cheaper problem than an unlicensed access mode.

### Not verified in Part 3

- The **rendered** text of `https://mempool.space/terms-of-service` — read via its source template,
  not the live DOM; a deployment could differ from `master`.
- Whether tonapi **permits keyless use** despite the key clause — the document does not say; no
  page I fetched resolves it.
- Any **toncenter** or **Stellar/Solana** terms of service — out of the scoped question, not read.
- The **licence of the hosted tonapi service software** — no repository, no licence file found.

---

## SOURCES

Every URL below was fetched this session; the ones marked *live* also returned the data quoted.

| URL | what it supported |
|---|---|
| https://toncenter.com/api/v2/getAddressInformation *(live)* | TON route 1: 200, active state, balance, lt, seqno |
| https://toncenter.com/api/v2/jsonRPC *(live, POST)* | TON route 2: keyless JSON-RPC, same account state |
| https://toncenter.com/api/v3/addressInformation *(live)* | TON route 3: v3 balance/status/lt |
| https://tonapi.io/v2/accounts/… *(live)* | incumbent route: balance, `name:"Elector Contract"` |
| https://tonapi.io/v2/status *(live)* | tonapi liveness: `rest_online:true`, masterchain seqno |
| https://tonapi.io/terms *(live)* | tonapi "API terms of use", updated Sep 12 2025; key clause, business-only clause, termination |
| https://docs.ton.org/api/v2/authentication | keyless 1 rps for API v2 |
| https://docs.ton.org/api/rate-limit | keyless 1 rps; plan table (Free 10 / Plus 25 / Advanced 100 rps); liteserver wording |
| https://docs.tonapi.io/tonapi | keyless 1 request per 4 s; "launch you own TonAPI node" → github.com/tonkeeper/opentonapi |
| https://docs.tonapi.io/tonapi/liteservers | sliding 10 s window; max 50 rps |
| https://docs.tonapi.io/tonapi/dapp/free-limits | free plan 1 rps |
| https://solana.com/developers/docs/references/clusters | mainnet/devnet/testnet per-IP limits |
| https://developers.stellar.org/docs/data/apis/horizon/api-reference/structure/rate-limiting | per-IP, `PER_HOUR_RATE_LIMIT` default 3600/hour |
| https://mempool.space/docs/api/rest | client-rendered; no extractable rate-limit number |
| https://mempool.space/api/v1/fees/recommended *(live)* | keyless 200, no rate-limit headers |
| https://raw.githubusercontent.com/mempool/mempool/master/frontend/src/app/components/terms-of-service/terms-of-service.component.html | mempool TOS text, updated Jul 10 2024 |
| https://raw.githubusercontent.com/mempool/mempool/master/LICENSE | AGPL-3.0-or-later + trademark carve-out + proxy statement |
| https://raw.githubusercontent.com/mempool/mempool/master/README.md | self-hosting is supported and recommended |
| https://raw.githubusercontent.com/mempool/mempool/master/nginx-mempool.conf | shipped nginx config: no `limit_req` stanza |
| https://api.github.com/repos/tonkeeper/tonapi | docs-only repo, archived 2023-06-01, no licence |
| https://api.github.com/repos/tonkeeper/opentonapi | **404** — advertised self-host build not reachable |
| https://api.github.com/repos/mempool/mempool/git/trees/master | located LICENSE and the TOS component |
| https://ton.access.orbs.network/ *(live)* | domain up; no data endpoint established |

## ROUND LEDGER

- **R1 — live probes (the empirical round).** Four TON routes called with no credential; one
  four-request spacing probe against tonapi; one mempool fees call; one Orbs root call. Every
  status, field and header in Part 1/Part 2 came from here.
- **R2 — official documentation.** ton.org, solana.com, stellar.org, tonapi docs. Two first-guess
  URLs 404'd (`solana.com/docs/references/cluster/rpc-endpoints`,
  `developers.stellar.org/…/horizon/admin-guide/rate-limiting`); the search node returned the
  current paths, which were then fetched. Numbers are quoted from the fetched pages, never from the
  search snippet.
- **R3 — licence and terms.** tonapi terms page; mempool TOS component, LICENSE, README, nginx
  config; GitHub API for repo licence/archived state. The one secondary source used
  (mempool's "we enforce rate limits" sentence) is labelled as such in Part 2.

## GAP LEDGER

| gap | why it is open | what would close it |
|---|---|---|
| mempool.space numeric rate limit | page is a client-rendered SPA; TOS and shipped nginx config contain no number | a rendered-DOM read of the docs page, or a maintainer statement |
| horizon.stellar.org's **deployed** limit | docs give the software default (3600/h), not the public instance's setting | Stellar's ops documentation or an operator statement |
| tonapi keyless scope (per IP?) | the docs page states the number but not the scope | tonapi support answer; or a second IP compared against the first |
| tonapi keyless use vs its key clause | the terms condition access on "the API key that We give You"; the API answers keylessly | a tonapi statement that keyless calls are licensed, or a key on every call |
| tonapi self-host build | documented URL returns 404; no other repo found | a live `opentonapi` repository with a licence file |
| Orbs TON-Access as a third operator | domain responds, endpoint not established | its docs/status API listing an RPC URL |
| toncenter / Stellar / Solana terms of service | out of the scoped question (Part 3 named tonapi and mempool) | fetch each provider's ToS |
| whether the documented limits are **enforced** as written | testing enforcement means deliberately exceeding them, which the politeness rule forbids | an agreed load test, or provider-side 429 telemetry |
| G12 (gap_scan): file untracked in git | the workspace repo has unrelated uncommitted changes from other work; staging was not requested | `git add chain-read/API_TERMS_AUDIT.md` by whoever owns the commit |
| G13 (gap_scan) "placeholder: VERIFY" | false positive: the token is inside a quotation from mempool's TOS ("YOUR RESPONSIBILITY TO VERIFY ALL DATA"), not an unfilled placeholder | nothing — quotation is evidence |
