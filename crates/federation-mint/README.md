# Wobbegong federation mint orchestration

> **Legacy, valueless M0 fixture.** ADR 0003 supersedes this partially blind
> mint path as the production-market design with one mandatory-shielded
> fixed-supply token. The crypto-economic moratorium forbids live issuance.

This dependency-free crate orchestrates a legacy threshold partially blind mint
fixture. It does not implement a signature, proof, hash, random-number generator,
network, consensus protocol, or durable database. Production integrations must
inject an independently reviewed cryptographic suite through
`ReviewedMintCryptography` and a crash-safe `ShareRepository`.

The orchestrator enforces exact public-metadata and output-permit binding,
beneficiary-authorized blinded batches, denomination/count/ceiling checks,
same-roster Byzantine quorum inequalities, and one durable non-equivocating
member share per permit. Fresh share issuance and combination also require a
bounded, context-bound `AuthenticatedTime` attestation that the reviewed hook
verifies as current under federation authority/consensus policy. The repository
atomically persists a component-wise nondecreasing
`MintTimeFence { unix_seconds, authority_epoch }`, including across restart.
A later timestamp cannot conceal rollback to an older authority key, and the
pair must not be compared lexicographically. Backdated fresh work and
timestamps equal to an expiry/backing horizon are rejected. Exact retries can
still retrieve an already-persisted share after its window closes because they
create no new signature or liability.

`MintConfig` also pins `max_retained_share_records` and
`max_retained_share_variable_bytes` below compiled hard ceilings. The
`ShareRepository` exposes its durable limits and logical usage through a
read-only `preflight_insert` result. A fresh permit key must pass that preflight
for one maximum-size share before request cryptography or advancement of the
time fence. The preflight is intentionally advisory, not a reservation: a
concurrent process can consume the last capacity afterward. Therefore
`insert_if_absent_capped` rechecks the key first, then the pinned policy and the
exact `share.len()` charge atomically with insertion. Its outcomes distinguish
an existing exact/conflicting key, a definitely full store, a definitely
uncommitted indeterminate capacity result, and an ambiguous write that may have
committed. A race-lost `Full` can occur after cryptography and the monotonic time
fence have advanced, but no share is returned and retry remains safe.

Retained share exhaustion fails closed. There is no eviction, key recycling,
or deletion API. A future compaction design must be deterministic and
anchor-final and must carry permanent permit/member non-equivocation evidence
forward; locally deleting old shares to make room is unsafe.

Roster members, accepted canonical versions, shared cohort contexts, submitted
shares, batch positions, aggregate batch bytes, deterministic crypto-work
units, and every opaque proof/signature have hard limits before loops, cloning,
or expensive verification. An ambiguous repository write or time-watermark
update never permits unsafe signing: the exact durable share is returned if it
can be read back; otherwise the signer freezes until reopened after external
recovery.

The permit's entire ceiling must already occupy the federation economics
`bearer_or_mint_pending` liability partition before a share is requested.
Missing delivery, a smaller requested batch, or an ambiguous response never
authorizes cancellation, refund, reminting, backing release, or a competing
batch. This crate contains no currency, mining, cash, exchange-rate, wallet, or
personal-storage-match functionality.

This crate is a root-workspace member. Its isolated checks are:

```sh
cargo test --manifest-path crates/federation-mint/Cargo.toml
cargo clippy --manifest-path crates/federation-mint/Cargo.toml --all-targets -- -D warnings
```
