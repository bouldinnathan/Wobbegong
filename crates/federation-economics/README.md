# Wobbegong federation economics

> **Legacy, valueless M0 fixture.** ADR 0003 supersedes this typed
> asset/liability/backing model as the production-market design with one
> mandatory-shielded fixed-supply token. The crypto-economic moratorium forbids
> live value use.

This standalone crate implements deterministic legacy economic transitions for
the optional capacity-federation fixture. It deliberately has no cryptography,
networking, database, or consensus dependencies. The integrating clearing
replicated state machine must authenticate requests, establish quorum and
external-anchor finality, persist the returned state atomically, and allocate
globally unique identifiers.

The value-producing APIs are deliberately explicit proof boundaries. Genesis
issuance is available only through `issue_backed_genesis_authorized`, with a
full-width one-use backing-source ID and mandatory `GenesisBackingVerifier`;
the caller's `backing_units` field is accounting data, never proof that backing
exists. Job settlement, reservation creation, and reservation settlement are
available only through their `*_authorized` methods. Each requires a bounded
`EconomicTransitionAuthorization` and mandatory
`EconomicTransitionVerifier` over canonical bytes binding the exact source,
type, units, split, beneficiaries, horizons, transition time, and authority
epoch. `wobbegong-capacity-bank` now provides bounded typed adapters from
complete recovered Work/Relay receipts into this legacy fixture. It does not
provide a production recovered-producer policy, a coordinator atomically
spanning producer/physical/economic state, or external full-state finality. Raw
local outcomes must not be exposed as reviewed authorizations.

`Economy::redeem` accepts only a trusted projection of one anchor-final
complete-note clearing authorization: copy its full 32-byte authorization ID,
full 32-byte nullifier set, homogeneous terms, and aggregate verified amount.
Never reconstruct per-note denominations or accept amounts, terms, or
nullifiers supplied by a wallet or network caller. Federation credit handled by
this crate must never increase the separate same-credential personal-storage
match ledger.

The crate enforces:

- exact typed asset, liability, and eligible-backing partitions;
- homogeneous clearing-authorization redemption, one-use authorization IDs,
  and one-use full-width nullifiers;
- lifecycle deadlines that cannot exceed note or backing horizons;
- clearing acceptance time copied from the final authorization plus separately
  authenticated current import time;
- a durable component-wise `(Unix time, authority epoch)` watermark, exact
  retry before freshness checks, and end-exclusive work, settlement-phase, and
  source-horizon gates;
- globally one-use backing-source and economic-transition authorization IDs,
  with nonzero reviewed exact-proof commitments retained in full state;
- configurable aggregate retained-state record and logical variable-byte
  budgets below compiled hard ceilings; every fresh transition reserves its
  complete primary/secondary-index delta before proof verification, state
  cloning, or mutation, while exact retained retries remain available at the
  ceiling;
- one-use provider reservation bonds funded by a note or reserve slot;
- idempotent job and reservation outcomes;
- exact settlement/refund/return/compensation/burn conservation;
- output permits that cannot refresh canonical version, cohort context, class,
  vintage, expiry, backing policy, or terminal horizon; and
- a permanent one-to-one claim from each economics output to one exact
  full-width mint projection; changed projections and mint-ID reuse fail
  closed and there is no claim-deletion API.

Retained-state exhaustion fails closed: this crate performs no automatic
eviction, expiry deletion, identifier recycling, or local pruning. Operators
must apply admission/backpressure before the configured budget fills. Safe
compaction is future protocol work and must be deterministic and anchor-final,
prove that affected liabilities and horizons are terminal, and preserve
permanent nullifier, backing-source, transition-authorization, output-source,
and mint-projection non-reuse (for example through an anchored accumulator).
Deleting local rows to make room is not a valid compaction strategy.

Run its isolated checks with:

```sh
cargo test --manifest-path crates/federation-economics/Cargo.toml
cargo clippy --manifest-path crates/federation-economics/Cargo.toml --all-targets -- -D warnings
```
