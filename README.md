# chainkit — nodeless multi-chain analysis

One tool, no API keys, no node, no local chain copy. Reads **763 EVM chains** and **16 non-EVM
families**, and can **prove** a balance rather than trust the provider.

```
python3 chainkit.py <verb> [flags]        # 13 verbs, 35/35 offline selftest
```

Measured **2026-12-11** by live probe; endpoints rot, so re-run `extend_failover.py` and
`reprobe_singles.py` before relying on these counts a month later. `chainkit` warns on stderr
when a registry file is older than 30 days.

| coverage | count |
|---|---:|
| EVM chains reachable | **763** (724 via RPC, 161 via explorer) |
| chains with endpoint redundancy | 375 |
| chains verified for Multicall3 batching | **237** |
| non-EVM families | **16** (Bitcoin, Solana, Stellar, TON + 12 more) |

| verb | what it does |
|---|---|
| `chains` | the 161 EVM chains with a keyless explorer API |
| `families` | backend inventory |
| `addr` | one address, auto-detected across all families, activity per chain |
| `txs` | outgoing transactions: timestamp, block, nonce, decoded method |
| `transfers` | token flows: IN / OUT / SELF, amount, counterparty, timestamp |
| `holders` | token holder list |
| `code` | `eoa` vs `delegated_eoa` (EIP-7702) vs `contract` |
| `contract` | verified source + ABI |
| `batch` | **N contract reads in ONE request** (Multicall3), on the 237 chains where it was functionally verified; elsewhere falls back to one call each |
| `crosscheck` | same question to several providers, fail on disagreement |
| `verify` | **prove** a balance / storage value against a state root |
| `stats` | chain statistics |
| `selftest` | 34 offline checks |

## Backend audit — licences verified, not assumed

Every claim below was checked against the repository or its `LICENSE` file this session.

| family | backend | licence | status |
|---|---|---|---|
| EVM ×161 | Blockscout public instances | **`LicenseRef-Blockscout`** from v11.0.0 — revocable, custom. **GPL-3.0 up to v10.0.0** | active, pushed 2026-12-10 |
| Bitcoin | mempool.space | **AGPL-3.0-or-later**, plus a trademark carve-out (Mempool Holdings S.A. de C.V.) | active, 2,903★ |
| Solana | `api.mainnet-beta.solana.com` | Apache-2.0 (`anza-xyz/agave`) | active, pushed 2026-12-10 |
| Stellar | `horizon.stellar.org` | Apache-2.0 (`stellar/stellar-horizon`) | active, pushed 2026-12-09 |
| TON | `toncenter.com` | **not verified** | active |
| batching | Multicall3 | MIT (`mds1/multicall`) | active |

### The one that changes the picture: Blockscout relicensed

Blockscout's licence changed at **v11.0.0, released 2026-04-22**:

- **v10.0.0 and earlier — GPL-3.0.** Irrevocable, genuinely open source, self-hostable.
- **v11.0.0 onward — `LicenseRef-Blockscout`**: *"temporary, worldwide, non-exclusive,
  royalty-free, **revocable**, non-transferable"*, with a mandatory "Powered by Blockscout"
  attribution on any interface it powers, a Commercial Licence tier, and a clause letting the
  Licensor **amend the licence at any time, with or without notice**.

That is **source-available, not open source**. It is the backbone of 161 of the 763 chains here.

**What actually triggers the Commercial Licence** (clause 4a, read verbatim): *"Restricted
Commercial or Monetised Use (including SaaS and RaaS)"* — offering the Software or its
functionality *"on a hosted, 'as-a-service', or managed basis"* without one is prohibited.
Reading the API as a client, or self-hosting for internal use, is not that.

**Mitigation, and it is a real one:** the licence explicitly does *not* apply to "Prior Software"
released before 2026-04-22. So a self-hosted **v10.0.0 is still GPL-3.0 forever**. Pin it.

**tonapi.io was dropped, not merely flagged.** Its API Terms of Use (last updated 2025-09-12,
licensor SCALABLE DATA SOLUTIONS INC, RAK DAO UAE, governed by England and Wales) say three
things that make keyless use untenable:

1. *"to access the API only using the API key that We give You"* — no key, no permission.
2. The API is *"intended solely for use by businesses and business entities in a commercial
   context and are not offered to or intended for individual consumers or personal use."*
3. *"If these API Terms of Use do not specifically say that You can do something ... then You
   cannot."* — a closed list, not an open one.

It is also revocable *"at any time for any reason and without notice"*, requires destroying all
API Data on termination, and forbids copying or storing permanent copies of API Data — which a
snapshot tool would do by design. TON now reads `toncenter.com`'s JSON-RPC instead. **That
endpoint's terms are not verified** — it works keyless, which is not the same as permitted.

**mempool.space is AGPL-3.0-or-later, not permissive.** The LICENSE file is AGPLv3 with two
additions: *"any later version approved by a proxy statement"*, and *"this copyright license
does not include an implied right or license to use any trademarks, service marks, logos, or
trade names"*. GitHub reports `NOASSERTION` for it — that is a classifier miss, not an
unknown licence. AGPL matters if you ever run a **modified** copy as a network service: you
must offer its source to users. Unmodified self-hosting is unaffected.

**How far the consensus verbs reach.** Reads (`addr`, `txs`, `batch`, `holders`) work on all
763. The two consensus verbs do not:

- **`crosscheck` — 330 chains.** It needs two endpoints under *different registrable
  domains*, which the registry supplies for 330 chains (373 before the domain rule removed 43). Caveat that matters: different hosts are **not** proven
  independent operators. Two resellers of one upstream node will agree perfectly and the
  `2 of 2` means nothing. The layer detects disagreement, never collusion.
- **`verify` — 4 chains** (Ethereum, Arbitrum, Polygon, Base). It needs `eth_getProof`, and
  OP Mainnet and BSC serve none at all.

| chain | providers | `verify` |
|---|---|---|
| Ethereum (1) | 3 | **yes**, 3/3 serve `eth_getProof` |
| Arbitrum (42161) | 3 | **yes**, 3/3 |
| Polygon (137) | 3 | **yes**, 2/3 |
| Base (8453) | 3 | **yes**, 2/3 |
| OP Mainnet (10) | 3 | **no** — 0/3 serve proofs |
| BSC (56) | 3 | **no** — 0/3 serve proofs |

`crosscheck` works on all six of those plus 324 more from the registry; only `verify` needs the proof capability.
`verify` now names the reason instead of failing generically.

**Which chains can prove.** `verify` needs `eth_getProof`, which is not universal:

| chain | storage proof | note |
|---|---|---|
| Ethereum | yes | 3 providers, state root cross-checked |
| Polygon | yes | PROVEN, matches `eth_call` exactly |
| Base | **intermittent** | providers refuse with *"distance to target block exceeds maximum proof window"* or *"no state found"*; succeeded 2 of 3 attempts |

`verify` now fails over across providers, because one provider refusing a proof (publicnode
on Base) is not the same as the chain being unable to prove - `mainnet.base.org` served the
same block fine. When no provider can serve one it exits with `FAIL`, never a guessed value.

### Also worth knowing

- `solana-labs/solana` and `stellar/go` are **archived**. The live homes are `anza-xyz/agave`
  (Apache-2.0) and `stellar/stellar-horizon` (Apache-2.0). The endpoints work; the repos moved.
- `tonapi.io` serves data but exposes **no licence**, so TON's open-source claim is unverified.
  Treat TON as the weakest link in this toolset.

## Trust model — what is proven vs trusted

You cannot remove the intermediary while staying nodeless: data lives on nodes, so no node of
your own means reading someone else's. What you *can* do is stop having to trust any single one.

| verb | guarantee |
|---|---|
| `crosscheck` | delegates to `consensus.py`: gathers from every provider **at a pinned block**, then resolves `agreed` / `majority` / `split` / `unavailable`. A provider that cannot answer is `no_answer`, never dissent — a pruned node returning HTTP 410 must not become a false disagreement. A **plurality is a split with no value**, never a silent majority pick |
| `verify` | fetches `eth_getProof` and **verifies the Merkle-Patricia proof against the block state root** — Keccak-256, RLP and the trie walk implemented in pure stdlib (`proof.py`), no dependencies. Cross-checks the state root against a second provider |

`verify` covers **native balance** and **storage slots** (`--token X --slot N`, e.g. WETH
`balanceOf` = slot 3), so ERC-20 balances can be proven too.

Negative controls are part of the contract: a wrong root, a missing node, a different address,
a garbage proof and a wrong storage slot are all **rejected**. A verifier that accepts
everything is decoration.

## Two independent EVM paths, and they agree

Balances can be read two ways, through software that shares no code:

| path | how | cost |
|---|---|---|
| explorer | Blockscout `api/v2/addresses/{a}` | 1 request per address |
| RPC | Multicall3 `getEthBalance` via `eth_call` | **1 request for N addresses** |

Checked on Ethereum across five addresses: **4 of 5 agreed to the wei**. The fifth was WETH,
which differs by 0.147 ETH — and that is drift, not disagreement: WETH's native balance moves
about **0.015 ETH per block** (measured across blocks 26599703 → 26599709), so two reads a few
blocks apart cannot match. The one failure was a fetch error, not a wrong number.

This matters twice. It is evidence both implementations are correct, and it means the explorer
is **not a single point of failure**: `batch --eth` reads balances over RPC with no Blockscout
involved, so a chain whose explorer is down or rate-limiting can still be read.

## Rate policy

`net.py` is the single HTTP layer: **1 request/second**, serial, `429/503` backoff (4 s then
8 s), `Accept-Encoding: identity`. One limiter for the whole toolset — composing two tools
cannot double the rate.

Two headers are mandatory and opposite: Blockscout **403s** `python-urllib` (browser UA
required), while Solana's RPC **403s a browser UA** that lacks browser headers (plain UA
required). `net.py` encodes both.

`batch` is the escape hatch from the rate limit: **5 reads in 1 request, 0.19 s**.

## Known limits

- **Storage layouts are contract-specific.** `verify --token` requires `--slot`; it refuses
  rather than guessing. Proxies and packed structs will not match a plain mapping.
- **State, not events.** Proofs cover account and storage state. Logs would need receipt-trie
  proofs, which are not built.
- **The state root's consensus status is not proven.** Cross-provider agreement is evidence of
  consistency, not a sync-committee signature. Closing that gap needs a light client, and the
  ones that exist need a Rust toolchain — which "weightless" rules out.
- **159 → 161 chains, and that is the ceiling.** 189 failures were retested: 2 recovered; the
  rest are dead domains, not transient failures.
- **Per-call ceiling, measured per host.** Largest single `aggregate3` each provider accepts:

  | host | cap | failure above it |
  |---|---:|---|
  | publicnode | 2000 calls (~125 KiB) | HTTP 503 |
  | 1rpc | 2000 calls | `-32600` invalid request |
  | drpc | 1500 calls | read timeout |

  The cap is per-host and the failure mode differs, so `multicall` halves a failing slice and
  retries rather than failing the whole batch. The default `chunk=500` sits at 3× margin
  under the tightest measured host and costs 200 requests for 100k addresses.

  Note for anyone re-measuring: the halving makes `multicall` succeed at any size, so it
  cannot be used to find the cap — my first attempt reported a uniform 2500 and was
  measuring the adaptive layer, not the provider. Measure with a raw `rpc(..., tries=1)`.
- **Unlisted tokens are invisible.** Only contracts you name are read.
- **Hedera (295) must not batch.** Its EVM returns tinybars (1e-8) to contracts while
  `eth_getBalance` returns wei (1e-18) — measured ratio exactly 1e10 (`337415309` vs
  `3374153090000000000`). It is excluded from the Multicall3 set so `batch` reports wei.
- **One endpoint per chain is the norm**: 360 of 738 chains had no redundant endpoint, and the
  source list is exhausted — 303 had no candidate left to test at all.
- **11 chains are excluded on re-probe** (738 → 727). Nine endpoints answered `eth_chainId`
  with a *different* chain's id — `rpc.pionescan.com` is alive for chain 739 and serves the
  wrong chain for 5090 — and two were dead. A wrong-chain endpoint returns a wrong balance
  with no error, so those chains are filtered at load time, not merely warned about.
- **A first no-retry sweep undercounted by 30 endpoints (8.6%)**: 27 endpoints hit a transport
  failure, 26 of them answered on retry. And four were scored dead on macOS `gaierror EAI_NONAME`,
  which `getaddrinfo` returns spuriously under burst load and which **has no timeout** — threads
  sat 15+ minutes. Both errors are in `DEAD-ENDS.md`.

## Files

| file | role |
|---|---|
| `chainkit.py` | unified CLI (13 verbs) |
| `net.py` | the single rate-limited HTTP layer |
| `proof.py` | Keccak-256, RLP, Merkle-Patricia proofs |
| `explorer.py` | 161-chain Blockscout registry client |
| `multichain.py` | family detection + non-EVM probes |
| `EXPLORERS.json` | the verified chain registry |

## Licence

**MIT** — see [LICENSE](LICENSE). Use it, fork it, ship it, sell it.

One caveat that is not the licence's business but yours: this tool **calls** public
infrastructure and Blockscout instances. MIT covers *this code*. It grants you nothing with
respect to the services it talks to, and `README.md` plus `CREDITS.md` record what is known
about each — including the ones marked **not verified**.
