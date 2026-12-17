# ADR 0003: Privacy-first cryptographic capacity market

- Status: accepted
- Scope: architecture direction; implementation remains under both applicable
  moratoria
- Date: 2026-07-27
- Supersedes: ADR 0002's per-resource-class supply and no-exchange choice for
  the future capacity market
- Preserves: ADR 0002's fixed total supply, uniform-without-age policy, atomic
  conservation, anti-reroll requirements, and personal-storage separation

## Context

The prior design correctly rejected wasteful proof-of-work and a ledger in the
messaging hot path, but it overgeneralized those concerns into avoiding a
cryptographic resource market. That blocks the intended use case: a participant
should be able to provide one useful resource for weeks or months, privately
bank the proceeds, and later bid the combined balance on another resource.

Research of Tailscale, Signal, Proton, Golem, Sia, Render, Akash, Zcash, Monero,
and relevant zero-knowledge constructions is summarized in
[`FEDERATION_CLEARING.md`](../FEDERATION_CLEARING.md) and [`RESEARCH.md`](../RESEARCH.md).

## Decision

An explicitly joined `CapacityFederation` targets one federation-scoped,
mandatory-shielded, fixed-supply settlement token. Storage, bandwidth, CPU,
GPU, verification, and availability remain distinct service classes, but
providers price them against the common token through private quotes or
epoch-batched sealed bids. Prices float; a token is not a fixed quantity of any
resource and guarantees no future supply.

Genesis places the complete supply in the recycling/public-service pool. There
is no founder allocation, sale, airdrop, validator premine, or reward for an
identity, offer, heartbeat, or claimed capacity. Independently authorized and
verified public service bootstraps circulation; requester-funded jobs and taxes
then circulate value. When the public pool is empty, its work queues.

Participants earn only after independently assigned service passes its declared
verification policy. Ordinary jobs transfer requester-funded escrow. A
ceiling-rounded service tax funds bounded validator, verifier, insurance, and
recycling/public-service pools. This is “service mining” in product language,
not consensus mining: no artificial proof-of-work, inflation, or idle-capacity
reward exists.

Every provider, public-service, verifier, or validator duty consumes one global
compensation-source ID and selects one payment path. A duty cannot be replayed
in another role or paid both from escrow and a pool.

Clearing validators run a mature reviewed permissioned BFT state machine. They
are paid a capped epoch share of actual service taxes for consensus, proof
checking, data availability, beacon, recovery, and rotation duties. Service
verifiers are paid separately for accepted assigned checks. Token holdings,
provider earnings, identity count, and claimed capacity give no validator or
governance weight.

Validator admission is separately governed and capped by effective correlated
operator/failure-domain buckets and per-community nominations, with explicit
quorum safety/liveness, key-compromise, rotation, recovery, and pre-funded
low-volume liveness rules. Unearned validator shares return to the recycling/
public-service pool.

The ledger contains only the minimum settlement state: commitments, nullifiers,
aggregate value movements, contract and proof-policy commitments, state roots,
and finality evidence. Messages, rooms, contacts, moderation, plaintext bids,
provider locations, task payloads, content locators, and personal storage-match
state remain off-ledger. Strict personal `StorageMatchAccount` entitlement stays
typed, same-credential, nontransferable, and outside the market.

The first shielded accounting profile uses reviewed commitment, nullifier,
confidential-value, zero-knowledge conservation, escrow, tax, and scoped
disclosure patterns. It has no transparent-address fallback or federation-wide
view key. Zero knowledge proves accounting and auction statements, not physical
service or arbitrary-compute correctness.

Uniform random reclamation remains the long-term no-age recycling policy, but
it is not part of the first shielded profile. Ordinary Zcash/Monero-style notes
do not reveal the exact current live set and cannot be forcibly debited. A
private implementation therefore requires a separately reviewed revocable
anonymous-slot accumulator or equivalent threshold/MPC construction. Until it
passes its own gates, an empty system pool queues a reward; it never inflates or
falls back to visible holder selection.

## Moratorium

This ADR does not authorize a live token or market. The active crypto-economic
moratorium and its exit gates in `CRYPTO_CAPACITY_MARKET.md` are normative.
Existing accounting kernels remain valueless model/test fixtures. Production
wallets, validators, auctions, rewards, zero-knowledge circuits, randomness,
bridges, and cash paths remain disabled until a later ADR explicitly lifts the
named economic capability after independent review.

The independent workload-safety moratorium separately prohibits external
anonymous job intake, requester-supplied or arbitrary code, private AI work,
and training or fine-tuning. Lifting either moratorium never lifts the other.

## Consequences

- A common token directly supports earning storage and later buying compute,
  while market prices express relative scarcity.
- One asset improves liquidity and the shielded anonymity set but no longer
  gives class-local solvency; admission, quotes, capacity locks, and stressed
  redemption reporting must expose real shortages.
- Service production and ledger validation are both useful work, but distinct
  verification rules prevent consensus signatures from proving job quality.
- Fixed supply means every payment, tax, bond, slash, refund, and reward moves
  existing value. Fake requester/provider loops lose tax and cannot receive an
  independent subsidy.
- Mandatory privacy raises proving, wallet, batching, metadata, and recovery
  costs. Small or distinctive markets cannot promise anonymity merely because
  their amounts are shielded.
- The current coordinator-visible recycling crate remains useful as an
  accounting oracle for conservation and adversarial tests, not as the future
  wallet or privacy implementation.
