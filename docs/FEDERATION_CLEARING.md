# Federation clearing

This document specifies the accepted future clearing design for an optional
cross-community capacity federation and maps it to the current valueless M0
fixtures. It does not authorize a live token or market.

The crypto-economic moratorium is active. No current crate is a production
wallet, shielded ledger, validator network, auction, payment system, mining
system, or valuable reward mechanism.

## Purpose and separation

The federation lets a participant provide one verified service—storage,
bandwidth, narrow compute, repair, availability, or useful validation—and later
bid for another compatible service. A balance banks a scarce settlement claim,
not physical hardware or guaranteed future availability. A request still needs
compatible online providers, a price, physical reservations, and its service-
specific policy gates.

Capacity clearing is independent of communications:

- messages, identities, contacts, rooms, membership, moderation, and content
  keys remain off-ledger;
- plaintext jobs, object/shard locations, filenames, room IDs, prompts,
  datasets, provider addresses, and losing bids remain outside public clearing
  state;
- a token balance grants no identity, placement, moderation, or governance
  authority; and
- loss of the clearing federation never blocks protected local/direct
  communication or domain-local service.

Strict personal durable-storage reciprocity is also separate. A
`StorageMatchAccount` is nontransferable, same-credential, resource-domain and
quality-class scoped provider byte-time. Federation tokens, taxes, sponsorship,
or another resource cannot increase it.

## One immutable supply

Each opt-in federation has one common mandatory-shielded token supply `S`.
Resource classes do not create separate currencies. Signed genesis places all
units in the recycling/public-service pool, with no founder, member, provider,
validator, or verifier premine, sale, airdrop, or idle-capacity allocation.

Every accepted state transition preserves:

```text
recycling/public-service pool
+ shielded unlocked balances
+ requester escrows and pending settlements
+ provider and validator bonds
+ validator/verifier fee pool
+ insurance/dispute reserve
= immutable supply S
```

The proof/checkpoint must cover every partition. A balance omitted from a local
wallet, a pending output, an uncertain transaction, an unclaimed reward, a
bond, or a refund remains a liability inside the invariant; it does not justify
replacement issuance. There is no mint after genesis and no burn that changes
`S`.

## Shielded state

The first eligible profile requires reviewed commitments, confidential values,
one-use nullifiers, zero-knowledge conservation, and scoped disclosures. There
is no transparent pilot or coordinator-visible production fallback. If the
privacy construction is unavailable, the market remains disabled.

A shielded note conceptually commits to:

- federation and protocol/suite version;
- value and owner spending condition;
- note randomness;
- creation epoch/checkpoint context; and
- any narrowly required expiry or policy field.

Exact encoding, curve/group, commitment, proof system, circuit, tree,
nullifier, viewing-key, and wallet synchronization choices require separate
cryptographic ADRs, two implementations, canonical vectors, performance
measurements, and independent audits. The M0 structs are not those formats.

Every spend reveals only the minimum nullifier and proof/public values needed
for the selected transition. Nullifiers are domain-separated by federation,
protocol version, note/spend domain, and purpose so the same secret cannot be
replayed across a job, reservation, bond, or other federation.

## Scoped disclosure

The design supports narrowly scoped audit disclosures without making all
balances and activity public. A disclosure must state:

- federation, checkpoint range, fields and predicates disclosed;
- viewer/auditor, purpose, expiry, and onward-use policy;
- whether it reveals a value, owner linkage, transaction linkage, service
  class, counterparty, or only proof of a condition; and
- the cryptographic and operator assumptions under which it is complete.

View keys or proof openings must not become general wallet-spend authority.
Selective disclosure cannot hide timing, denominations, network paths, small
anonymity sets, rare resource classes, participant collusion, or information
already known to a requester/provider.

## Wallets, beneficiaries, and community treasuries

Before accepting service, an assignment commits exactly one initial reward
beneficiary: a pseudonymous shielded wallet, an explicitly authorized
multisignature community treasury, or the named project/public-service pool.
The assignment-local authorization binds the beneficiary commitment, purpose,
maximum output, policy generation, and expiry. A scheduler, provider, verifier,
or validator cannot substitute it after work begins, and the beneficiary gains
no identity, membership, moderation, governance, placement, or validator power.

Wallet secrets use encrypted platform storage with explicit backup and
recovery status. The first externally final spend or lock wins across copied,
restored, or concurrently used backups. A stale copy fails; an uncertain output
remains a locked liability inside `S` instead of being reissued. The design
does not promise replacement of lost value, selective anonymous recovery, or
anonymity against endpoint, provider, timing, network, rare-class, or small-
cohort observation.

A community treasury is a separately authorized beneficiary, preferably with
a declared multisignature threshold. It cannot overdraw, reuse a generation,
redirect a member-bound earning, or convert personal `StorageMatchAccount`
entitlement. Treasury control grants no room or community authority. Scoped
audit packages reveal only the explicitly selected wallet/job/treasury/tax
facts; there is no federation-wide viewing key or public balance directory.

## Useful-service earning

An offer, heartbeat, benchmark, node count, idle reservation, self-created task,
self-traffic, invalid/inconclusive proof, duplicate evidence, refund, or wash
trade earns zero.

Earning starts with independently funded or explicitly pre-funded useful work:

```text
funded assignment
  -> installation-wide physical reservation
  -> delivered service
  -> service-specific independent verification
  -> one-use final receipt
  -> exactly one settlement path
```

Every provider, public-service, verifier, and validator duty has a distinct
domain-separated `CompensationSourceId`. One source can select only one path:
ordinary requester-funded settlement or a pre-funded system reward, never both.
The final receipt binds the beneficiary, service policy, compatible resource/
SLO class, verified amount, funded ceiling, terminal horizon, proof commitment,
and externally final source state.

Service verification remains specific:

- storage requires elapsed physical provider byte-time plus possession and
  timed retrieval/reconstruction evidence under a declared false-pass model;
- bandwidth requires unpredictable authorized delivery to a selected sink,
  bounded by actual bytes/time and amplification accounting;
- compute requires one fixed reviewed runner/manifest, physical reservation,
  complete evidence, and an application-specific verifier policy; and
- availability, repair, validation, and BFT duties require their own measurable
  outputs and conflict rules.

No generic “proof of useful work” substitutes for these policies.
Each `ServiceVerificationPolicy` must name its canonical evidence, verifier
roster and conflict exclusions, fault assumptions, false-accept target,
plaintext recipients where any exist, appeal horizon, and exact one-use final
receipt. A signature, benchmark, TEE, sampled proof, or result hash alone is
not generic evidence of correct useful service.

## Requester escrow and service tax

Ordinary work is requester funded. Before assignment, the requester locks the
maximum accepted amount in a purpose-bound escrow. Verified milestones may
release a gross amount `G`:

```text
tax = ceil(G * tax_basis_points / 10_000)
provider_net = G - tax
tax = validator_share + verifier_share + insurance_share + recycle_share
```

The signed federation policy requires `G > 0` and
`1 <= tax_basis_points <= 9_999`, uses checked multiplication and
ceiling-division arithmetic, and rejects a milestone when `provider_net <= 0`.
Every share is nonnegative and their checked sum must equal `tax` exactly. The
policy fixes the deterministic split; splitting a payment cannot lower
aggregate tax. A validator cannot choose its own share, and no service, refund,
slash, proof, rotation, or vote changes `S`.

Taxes make circular self-trade strictly lossy only when combined with real
delivery cost, bonds, conflict exclusion, and no independent subsidy. They do
not prove unique humans or eliminate collusion.

If the recycling/public-service pool lacks an approved reward, the first
shielded profile queues the obligation under bounded fair policy. It does not
inflate, overdraw, expose holders, select an oldest note, or fall back to
transparent reclamation.

## Validators and verifiers

Validators perform useful clearing security work: BFT ordering/finality,
proof/nullifier checking, checkpoint/data availability, randomness-beacon duties
where separately approved, recovery, member rotation, and anchor publication.
They receive only a capped epoch share of actual disclosed service taxes for
assigned useful duties. A bounded liveness reserve may lock previously funded
operating capacity or accrued tax shares under the signed low-volume policy,
but it is not a second earnings source: it cannot mint value, pay an unassigned
duty, or let validator output exceed accrued tax entitlement. Unused or
unearned value remains in or returns to the recycling/public-service partition.

Validator weight is independent of token wealth and provider earnings. There is
no proof of work, proof of stake, inflationary block reward, idle-storage reward,
per-replay reward, or token voting. Admission is permissioned and governed by
community/failure-domain policy, useful-duty capability, operational evidence,
and bounded bonds.

Every profile declares effective member count `m`, quorum `q`, Byzantine bound
`f_b`, and unavailable bound `f_u`, with:

```text
q > f_b
2q > m + f_b
q <= m - f_b - f_u
```

Keys in one known operator/device/control/failure-domain bucket count at most
once in a strict profile. Unknown independence remains a disclosed assumption.
A `q=1` or unverified-independence deployment is trusted-operator mode and
receives no normal BFT/conservation/rollback-resistance badge.

Verifiers are selected under the service policy and cannot validate their own
conflicting provider output. Replaying an identical proof does not create paid
work. Proof-checking, data-availability, and recovery load are metered and
capped so attackers cannot manufacture validator income through spam.

## Private prices and bids

Resource, compatibility, locality, privacy, and SLO terms remain explicit in
offers and contracts. The common token does not establish a fixed exchange rate
between unlike resources.

The first market mechanism should use private posted quotes where that produces
an acceptable leakage/correctness tradeoff. Epoch-batched sealed bids may be
enabled only after a reviewed design provides:

- canonical candidate-set and bid commitments;
- threshold DKG and epoch-key authentication;
- CCA-secure nonmalleable bid encryption bound to federation, epoch, market,
  bidder authorization, exact terms, funding, and deposit;
- deterministic compatibility, price, tie-break, rounding, partial-fill, and
  allocation rules;
- authenticated decryption shares and a clearing proof;
- omission/inclusion receipts and transcript availability;
- decryption-share withholding timeouts with one no-reroll outcome and atomic
  refund; and
- explicit rare-class, small-cohort, timing, volume, and collusion warnings.

No operator may learn bids, choose a winner, abort, and retry with a different
candidate set or randomness. A failed epoch cannot duplicate funds or leak a
new set of bids through repeated partial decryptions.

## Jobs, reservations, and bonds

A spot token balance is only the ability to bid. A hard future reservation also
needs exact compatible provider capacity and a one-use commitment lock for the
window, requester funding escrow, and a bounded provider bond.

One reservation has one terminal lineage: settlement, authorized cancellation,
refund, compensation, provider default/slash, or expiry. No value or physical
capacity is both returned and used. Resource dimensions remain separate; a GPU
reservation cannot be justified by surplus storage, and a cold-storage offer
cannot satisfy a hot-mailbox SLO.

Bonds are bounded obligations, not governance stake. Slashing requires
predeclared evidence, conflict handling, appeal, one-use application, and an
exact terminal destination inside `S`. Inconclusive evidence freezes or
probates as specified; it does not authorize arbitrary confiscation.

## Complete-state finality and anchors

A transition is value-bearing only after one canonical checkpoint covers the
complete clearing state:

- note commitment and nullifier state;
- all supply partitions, escrows, settlements, bonds, and queued obligations;
- market orders, candidate roots, allocations, refunds, and proof status;
- compensation-source and receipt non-reuse state;
- validator/verifier rosters, policies, epochs, and time fences;
- member status, rotation, disputes, and freeze state; and
- predecessor, sequence, protocol/policy version, and external anchor evidence.

Local journal durability is not finality. An independently retained anchor must
allow a restored client/member to reject an internally valid old prefix or an
alternative history. Missing latest-state evidence, a nonquorum partition, or
an irreconcilable fork fails closed for value while protected communications
continue.

Every anchor policy declares `a` independently administered buckets, required
durable receipts `r_h`, tolerated Byzantine buckets `f_bh`, and additional
unavailable buckets `f_uh`, with:

```text
r_h > f_bh + f_uh
r_h <= a - f_bh - f_uh
```

Each counted bucket retains a retrievable authenticated complete-state
checkpoint. Before anchor finality, release no spend, reward, reclamation,
capacity lock, provider work, settlement/refund, member transition, or external
final response. Restore queries every reachable bucket and freezes rather than
accepting an older checkpoint when latest-finality evidence cannot be
established. Rotation descends from the outgoing quorum's outgoing-anchor-
policy-final checkpoint and fences the old roster and policy.

The system defines distinct states such as local prepared, locally synced,
quorum final, externally anchored, and wallet observed. UI and APIs must not
collapse them into “confirmed.”

## Member lifecycle, partition, and recovery

Admission binds one effective operator/failure-domain identity, validator keys,
allowed duties, bond, capacity limits, and policy epoch. Rotation is authorized
by the outgoing quorum and commits final old roots, new roster and keys,
inherited old-note/nullifier scopes, activation/fencing point, and descendant
genesis roots.

A member can drain without accepting new assignments. Default follows bounded
evidence and appeal policy. Exit cannot delete liabilities, nullifiers,
receipts, active reservations, disputes, or data required by the retention and
checkpoint policy.

Recovery from backup verifies a fresh challenge-bound latest checkpoint and
independent anchor, reconstructs all complete-state partitions and non-reuse
sets, and accepts only a descendant transition. A stale backup never becomes a
new valid branch. Emergency recovery that cannot establish continuity must
freeze value or visibly start a new federation/supply; it cannot pretend old
balances were safely preserved.

## Metadata budget

Public or validator-visible clearing data is limited to what finality and proof
verification require: version/epoch, commitments, nullifiers, aggregate supply
partitions, proof public inputs, policy/roster identifiers, market candidate and
clearing commitments, and checkpoint/anchor data.

Semantic messages, room membership, object identifiers, proof coordinates,
precise provider network locations, task plaintext, filenames, and losing bids
remain on separately encrypted role-scoped paths. Even then, timing,
denomination, participation, rare classes, request/settlement correlation,
validator observations, and network metadata can reduce anonymity. The UI must
show the measured anonymity set and known collusion assumptions rather than
claiming perfect privacy.

## Uniform reclamation boundary

The requested long-term policy samples eligible unlocked atomic units uniformly
without age, oldest-first order, minimum age, or transfer-reset clocks. The
beneficiary's prior units remain eligible; account/note splitting and fresh
identities must not shelter value. Authenticated bounded real-service locks may
be excluded until their terminal epoch.

This is not in the first shielded profile. Ordinary commitment trees and spend
nullifiers intentionally do not reveal the exact current live-note set, so they
cannot prove complete candidate inclusion for forced selection. A public random
beacon alone does not fix omitted candidates or private wallet discovery.

A future revocable anonymous-slot accumulator, threshold/MPC selection, or
equivalent protocol remains disabled until it has exact unit-weighted sampling,
private inclusion and wallet-update proofs, atomic forced nullification/reissue,
anti-withholding/seed-bias/reroll rules, two implementations, canonical vectors,
scalability measurements, and independent audits. There is no transparent
fallback.

The `wobbegong-federation-recycling` crate is only a position-visible,
independent-class, valueless M0 oracle for exploring the uniform-no-age policy.
Its local journal and tests do not provide the target shielded supply or
cross-subsystem finality.

## Current implementation mapping

| Crate | Current evidence | Missing production boundary |
| --- | --- | --- |
| `federation-recycling` | Deterministic fixed class supply, pool-first rewards, uniform unlocked-unit draw, taxed transfers, bounded locks, one-use sources, local replay journal | Common shielded supply, private live set, beacon, BFT, service integration, complete-state anchor |
| `federation-clearing` | Complete-note verification hooks, purpose-bound nullifiers, checkpoint/anchor gating | Cryptography, consensus, wallet, target common-token state |
| `federation-economics` | Legacy typed valueless accounting, escrows/bonds/reservations, checked conservation | Superseded by the common-token design; no live market or finality |
| `federation-mint` | Legacy permit-bound threshold-share orchestration with injected crypto/repository | Superseded wallet/mint design; no shielded circuit or live key ceremony |
| `federation-state-store` | Local intent/applied journaling for deterministic composite transitions | External rollback resistance, BFT, complete target-state schema |
| `capacity-bank` | Narrow valueless receipt projections and outer intent/apply/rebuild ordering | Concrete producer recovery, full coordinator, target token mapping, external anchor |

Passing these crates' tests proves only the stated deterministic invariants and
failure behavior. It does not lift the moratorium or make the legacy typed
models eligible as a production fallback.

## Explicit exclusions

The initial design excludes:

- transparent balances or holder-visible fallback;
- proof of work, proof of stake, token-weighted validators, or redundant
  validation performed only to earn rewards;
- inflation, discretionary minting, founder/member/validator premine, faucet,
  sale, or idle-capacity emission;
- a chain per community, cross-chain bridges, cash redemption, exchange
  listing, speculative-price promises, or token governance;
- fixed conversion promises between unlike resources;
- general anonymous/arbitrary compute or AI training under the workload-safety
  moratorium; and
- using federation value to bypass personal 1:1 storage, messaging access,
  safety, moderation, deletion, export, rate, or legal controls.

## Moratorium exit evidence

Before a small kill-switchable test federation can be authorized, all of the
following need independent evidence:

1. one machine-readable common-supply state model and machine-checked invariant;
2. reviewed shielded construction, wallet, canonical vectors, two
   implementations, and cryptographic audits;
3. service-specific verification and one-use receipt test suites;
4. tax, escrow, bond, settlement, refund, default, rotation, and mass-redemption
   simulations including crash and stale restore at every boundary;
5. private quote/bid correctness, withholding, omission, reroll, collusion,
   thin-market leakage, and denial-of-service tests;
6. permissioned BFT and external-anchor threat models, operations, key rotation,
   recovery, and complete-state checkpoint verification;
7. scoped disclosure, wallet backup/recovery, metadata, privacy, legal, and abuse
   review;
8. no path from wallet/value state into identity, messaging, moderation, or
   strict personal storage match; and
9. a later ADR explicitly lifting the named crypto-economic capabilities.

See [ADR 0003](adrs/0003-privacy-first-cryptographic-capacity-market.md),
[research index](RESEARCH.md),
[key/data separation](KEY_DATA_SEPARATION_AND_RECIPROCITY.md), and
[the roadmap](ROADMAP.md).
