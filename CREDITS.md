# Credits and third-party dependencies

## No third-party source code is included

This toolset contains **no vendored, copied, or adapted third-party source code**. Verified by
scanning every `.py` file: no third-party licence headers, no `Copyright`/`SPDX` blocks, and
the only imports are Python standard library modules (AST-verified — see `requirements.txt`).

Everything here was written for this project, including the Keccak-256 implementation in
`proof.py`, which uses the published round constants from the Keccak specification rather than
anyone's code.

So the attribution below is for **services and protocols this tool talks to**, not code it
contains. None of them are redistributed.

## Protocols and contracts

| component | how it is used | licence | how that was established |
|---|---|---|---|
| **Multicall3** — [`mds1/multicall`](https://github.com/mds1/multicall) | its deployed contract at `0xcA11bde05977b3631167028862bE2a173976CA11` is *called*, never copied. `chain_read.py` hand-encodes `aggregate3` and `getEthBalance` rather than using its library | MIT (as stated by the project) | stated in the project README; **not re-verified in this session** |
| **Keccak-256** | implemented in `proof.py` from the specification | public standard | round constants are the published spec values |

## Data providers and APIs

The toolset calls these over HTTP. It ships none of their code or data beyond the endpoint
URLs and the per-chain capability results it measured.

| provider | chain(s) | licence / terms | verified in this session |
|---|---|---|---|
| **Blockscout** — [`blockscout/blockscout`](https://github.com/blockscout/blockscout) | 161 EVM chains | **`LicenseRef-Blockscout` from v11.0.0** (revocable, custom); GPL-3.0 up to v10.0.0 | **yes** — both LICENSE files fetched and read |
| **mempool.space** — [`mempool/mempool`](https://github.com/mempool/mempool) | Bitcoin | **AGPL-3.0-or-later** plus a trademark carve-out | **yes** — LICENSE fetched |
| **Solana** — [`anza-xyz/agave`](https://github.com/anza-xyz/agave) | Solana | Apache-2.0 | **yes** — `repo_status`; `solana-labs/solana` confirmed ARCHIVED with this as its live home |
| **Stellar Horizon** — [`stellar/stellar-horizon`](https://github.com/stellar/stellar-horizon) | Stellar | Apache-2.0 | **yes** — `repo_status`; `stellar/go` confirmed ARCHIVED |
| **toncenter.com** | TON | **terms not verified** | no — works keyless; that is not the same as permitted |
| **chainlist.org** | source for the RPC endpoint registry | see the site | no — registry data used as input, not redistributed as a dataset |
| Public RPC hosts (publicnode, drpc, 1rpc, ankr, and ~1,140 others) | EVM chains | each host's own terms | **no** — only liveness and capability were tested, never terms |

### Credit where it is genuinely due

Every endpoint in `RPC_FAILOVER2.json` is somebody's donated or commercial infrastructure. This
toolset exists because thousands of operators run public nodes and ask nothing in return. The
per-host throttle in `net.py` (1 request/second, 4 s for TON) exists to stay inside their
patience, not because a rate was published.

Non-EVM coverage relies on: Koios (Cardano), TzKT (Tezos), BlockCypher (Dogecoin), litecoinspace
(Litecoin), AlgoNode (Algorand), XRPL clusters, Cosmos and Polkadot public RPCs, Aptos and Sui
public nodes, and TronGrid.

## This project's own licence

MIT (see `LICENSE`). That covers the code in this repository only. It does **not** extend to
the services the code calls, and it cannot: several of them — Blockscout v11 onward, tonapi
(no longer used) — carry their own restrictions that apply to *use of the service*, not to
this repository.

## Not covered by this file

If you fork or redistribute this, **the terms of the services it calls are your responsibility**.
`README.md` records what was measured about each; where it says "not verified", that is a real
gap, not a formality.
