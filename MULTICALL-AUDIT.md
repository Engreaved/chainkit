# Multicall3 audit — is 0xcA11bde05977b3631167028862bE2a173976CA11 deployed and does it work?

Run 2026-12-10, chainlist.org/rpcs.json (3123 chain objects, 1881 mainnet), measured on this machine.

## Counts

| outcome | chains |
|---|---|
| mainnet chains in chainlist | 1881 |
| **not tested** — no endpoint answered with the matching `eth_chainId` | **1153** |
| tested (endpoint validated, `eth_getCode` read) | 728 |
| … Multicall3 not deployed (`0x`) | 484 |
| … code present at the address | 244 |
| … **verified working** (`getEthBalance` == `eth_getBalance`, same block) | **239** |
| … code present, functional test failed | **5** |

Of the 247 chains that carry a `tvl` figure in chainlist: 126 verified, 43 not deployed, 76 untested, 2 broken.

Evidence strength of the 239 working chains: **221 matched a nonzero balance** — 155 of them on dEaD's own balance in the first pass, 66 re-proved against the block miner's balance because dEaD held 0 there; 13 matched `0 == 0` but with code byte-identical to canonical Multicall3; 5 matched `0 == 0` with a build that differs (see below). `evidence_tier` and the `harden_*` fields in the detail file carry this per chain.

## Method — exactly what was run

1. Mainnet chains in chainlist order, first with a `tvl` figure (recognisability proxy), then the rest.
2. Endpoints: http(s) only, no `${API_KEY}` templates, first 4 per chain, ordered by current host load. Each candidate must answer `eth_chainId` with the chain's own id before anything else is believed.
3. `eth_getCode 0xcA11…CA11` → byte length (`(len(hex)-2)/2`). `0x` = not deployed.
4. On chains with code: pin a block (`eth_blockNumber`), then
   `chain_read.multicall(url, [chain_read.call_get_eth_balance(0x…dEaD)], block=N)` — a real `aggregate3` batch through the repo's own encoder — and compare with `eth_getBalance(0x…dEaD, N)` **at the same block**. `ok=false`, a revert, a short return, or any mismatch marks the chain broken and records why.
5. Politeness: 1 request/second **per netloc**, 6 hosts in parallel, `User-Agent: curl/8.7.1`. `net.py`'s global 1 req/s throttle is switched off in-process for this sweep only (`probe_multicall.py`) because it would serialise every host; the per-host limiter in that file governs instead.
6. Every chain writes one JSON line to `multicall_probe.sweep1.jsonl` as it finishes, so a killed run keeps its data. `multicall_retry1.jsonl` re-tests broken/unreached chains on *different* endpoints; `multicall_harden.jsonl` re-proves the chains whose `0 == 0` match was weak by comparing against the block miner's (nonzero) balance instead. `report_multicall.py` merges all three into the deliverables.

## Discrepancies — code present, functional test failed (the interesting part)

| chain | what was measured | reading |
|---|---|---|
| **Hedera (295)** | code 3808 B; `aggregate3(getEthBalance)` = 337415309, `eth_getBalance` = 3374153090000000000, **ratio exactly 10^10**, reproduced at two blocks on two endpoints | Multicall3 is real and executing, but the EVM hands contracts the native balance in **tinybars (10^-8)**, while `eth_getBalance` reports **wei (10^-18)**. Anyone comparing Multicall3 balances to `eth_getBalance` on Hedera is off by 10^10 — the only chain here where the number is wrong for a unit reason. |
| **Tempo (4217), ThaiChain 2.0 ThaiFi (17), NVNM Chain (7872)** | all three `eth_getBalance(0x…dEaD)` return the **same** 32-byte value `0x9612084f0316e0ebd5…26c9b2`; Multicall3 returns 0. Reproduced on a second endpoint for each. All three carry **byte-identical canonical Multicall3 code** | Three nominal chains cannot share one balance, and the value is ~2^255. The RPC side is serving shared/placeholder state; Multicall3's 0 is the believable answer. Marked broken because the required comparison cannot be made, not because the contract failed. |
| **CHEESE Blockchain (20250)** | 32 bytes of code at the address; `aggregate3` returns 0 bytes | something is deployed there, but it is not Multicall3. |

Two more code-shape results, both verified working: **SagaEVM (5464)** runs a **5552-byte non-canonical Multicall3 build**. **Reya (1729), Algen (8911), Ontology (58) and IOTA EVM (8822)** run code **identical to canonical Multicall3 except 32 bytes at offset 3765–3796 — the metadata hash** — i.e. one alternate build shared by four chains, logic unchanged.

## Corrections made during the run (one endpoint is not a chain)

A first-pass "broken" verdict on ten chains was an artefact of the endpoint, not the contract. Re-tested on a different host, all verified: **Polygon (137)** (429), **Moonbeam (1284)** (429), **Moonriver (1285)** (HTTP 402), **Flare (14)** (`eth_call` paid-plan only), **Plasma (9745)** (429), **Shibarium (109)** (node could not serve the block it had just reported), **Blast (81457)**, **Polygon zkEVM (1101)**, **IOTA EVM (8822)**, **Qitmeer (813)**. Ontology (58) is verified **at the latest tag only** — every endpoint refuses `eth_call` on historical blocks; the batch and the plain balance matched with block height unchanged either side.

## Ten highest-value chains where it works

Ethereum (1), BNB Smart Chain (56), Base (8453), Arbitrum One (42161), OP Mainnet (10), Polygon (137), Avalanche C-Chain (43114), Fantom Opera (250), Gnosis (100), Celo (42220).

Also verified: zkSync (324), Linea (59144), Scroll (534352), Mantle (5000), Blast (81457), Polygon zkEVM (1101), Moonbeam (1284), Cronos (25), Ronin (2020), Metis (1088), Astar (592), Aurora (1313161554), Harmony (1666600000), Zora (7777777), Boba (288), Arbitrum Nova (42170), opBNB (204), Rootstock (30), Mode (34443), Fraxtal (252), Xai (660279).

Notable chains **without** Multicall3 at that address (of 484): ANUBIS (6714, tvl 418M), XDC Network (50), Hydration (222222), Citrea (4114), Beam (4337), Somnia (5031), Dexalot (432204).

## What was NOT tested, and why

1153 of 1881 mainnet chains. Breakdown of their first 4 endpoints: **707** never answered at all (timeout/URLError), **305** answered with an HTTP error (403/404/429/paid-plan/missing key), **10** answered with a *different* chainId than chainlist claims (e.g. Haust Mainnet got chainId 3864), **59** had no usable http endpoint after filtering `.wss` and `${API_KEY}` templates. These are chainlist RPC-quality findings as much as coverage gaps. 76 of the 1153 carry a `tvl` figure, among them **HECO (128)** and **Astar zkEVM (3776)**. **NEAR Protocol (397)** is not measurable: its endpoints return `-32601` for `eth_chainId` and `eth_getCode` gave a malformed `0x0`.

## Files

| file | content |
|---|---|
| `MULTICALL_CHAINS.json` | deliverable: 728 entries `{chain_id, name, rpc, code_bytes, multicall_verified}` — every chain with a real code reading, verified first. The 1153 untested chains are absent because they have no reading. |
| `MULTICALL_AUDIT_DETAIL.json` | all 1881 records with `status`, `reason`, `block`, both balances, `evidence_tier`, `code_note` |
| `multicall_probe.sweep1.jsonl`, `multicall_retry1.jsonl`, `multicall_harden.jsonl` | raw per-chain probe output |
| `probe_multicall.py`, `report_multicall.py` | sweep/retry/harden prober and the merge that writes the two JSON files |

Re-run:

```
python3 probe_multicall.py --out multicall_probe.jsonl --workers 6 --deadline-min 75
python3 probe_multicall.py --retry multicall_probe.jsonl --out multicall_retry.jsonl --deadline-min 25
python3 probe_multicall.py --harden multicall_probe.jsonl --out multicall_harden.jsonl --deadline-min 20
python3 report_multicall.py
```
