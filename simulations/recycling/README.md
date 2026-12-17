# Valueless legacy recycling abuse simulation

This directory contains a deterministic, transparent model oracle for the
legacy M0 fixed-supply recycling design. It exercises accounting and rejection
rules; it does not activate or specify a token, wallet, reward network,
validator network, auction, market, slashing contract, or cash path.

The model is deliberately publicly trackable and coordinator-visible. It is
not private, unlinkable, shielded, Byzantine fault tolerant, or a production
economic mechanism. It has no commitments, nullifiers, zero-knowledge proofs,
consensus, authenticated beacon, or anti-grinding protocol. Its identifiers,
owners, balances, locks, candidates, selections, and seeds are transparent test
values. Passing it says nothing about Zcash-/Monero-like privacy or the target
mandatory-shielded federation.

Both independent moratoria remain active:

- the **crypto-economic moratorium** permits only local, synthetic, valueless
  fixtures and prohibits live transferable value or economic activation; and
- the **workload-safety moratorium** prohibits anonymous external jobs,
  requester-supplied or arbitrary code, private AI work, and training or
  fine-tuning.

This work does not change delivery order. The first product platform remains
Linux desktop, followed by GrapheneOS/no-Google, broader Android, and then
Apple. This standard-library model has no native client or mobile support
claim.

## Files and commands

- `recycling_abuse.py` is the simulator and read-only CLI.
- `test_recycling_abuse.py` contains deterministic and hostile-boundary tests.
- `baseline.v1.json` is the manually reviewed exact canonical output.

Run:

```sh
python3 simulations/recycling/recycling_abuse.py
python3 simulations/recycling/recycling_abuse.py --check
python3 -m unittest simulations/recycling/test_recycling_abuse.py
```

With no arguments, the CLI prints candidate JSON to standard output. `--check`
recomputes it and byte-compares it with `baseline.v1.json`. There is
intentionally no update, accept, rewrite, seed, or trial-count option. To change
the baseline, inspect the printed candidate, review the complete semantic and
aggregate diff, and edit the committed baseline explicitly. The checker never
writes it.

## Determinism and bounds

The format pins SplitMix64 using unsigned 64-bit wraparound and these constants:

- increment `9e3779b97f4a7c15`;
- first mixer `bf58476d1ce4e5b9`; and
- second mixer `94d049bb133111eb`.

This PRNG is selected only for portable repeatability. It is not cryptographic,
unpredictable, an external beacon, or evidence against seed grinding. A uniform
index rejects the low prefix `((-upper) mod 2^64) mod upper` and then takes
`word mod upper`, with at most 128 draws. Candidates are ordered by ASCII
position ID and then unlocked unit ordinal; sampling is without replacement.
No age, creation-time, transfer-time, age band, or oldest-first input exists.

The committed workload fixes 4,096 trials and a 64-bit seed base. The uniform
runner fails if its compile-time trial count exceeds 8,192, and ledger
construction rejects supplies above 10,000 atomic units. The 100,000-transition
and 2,000,000-PRNG-word ceilings are aggregate baseline-acceptance pass rules:
check mode refuses a candidate or baseline that fails them, but they are not
per-transition runtime quotas or configurable-input rejection controls. All
balances, taxes, thresholds, counts, and pass rules use integer arithmetic. The
frequency check is a pinned deterministic smoke threshold: each observed
position count must be within 1,500 basis points of its unit-weighted expected
count. It is not a proof that a live randomness source is unbiased.

## Modeled transition rules

For every attempted transition, the model checks:

1. `pool_units + positioned_units == fixed_supply`;
2. a rejection changes no ledger state;
3. only an explicitly verified service may issue units;
4. contribution IDs and the shared reward/direct-service compensation IDs are
   one-use, so retries with conflicting work and dual compensation reject;
5. a ceiling-rounded transfer tax returns to the same fixed-supply pool;
6. reward issuance consumes the pool first and reclaims exactly the remaining
   shortage, never more;
7. every eligible unlocked atomic unit has equal selection weight, independent
   of position count and without any age input;
8. active locked units are absent from the candidate set; and
9. a request exceeding all pool plus unlocked units rejects before randomness
   is drawn, without inflation or partial mutation.

The scenarios expose raw transition counts, rejection codes, unit flows, tax
partitions, pool/reclamation splits, selected positions, PRNG word counts,
frequency counts/deviations, lock pressure, and final balances. The top-level
pass result is true only when every scenario and every aggregate invariant is
true.

## What the baseline covers

- an unverified earning attempt;
- accepted service-only earning;
- duplicate contribution and compensation attempts;
- reward-then-transfer and transfer-then-reward dual compensation attempts;
- an unsplit transfer versus a split transfer under ceiling tax;
- pool-only rewards followed by a pool/shortage reward;
- a fully locked position excluded from reclamation;
- unit-weighted sampling across positions holding 1, 2, and 5 units; and
- an empty-pool mass-redemption wave that successively locks all 1,000 units,
  after which another 200-unit request fails closed without drawing randomness.

## Limitations

The simulator is not the Rust ledger and does not prove its implementation,
durability journal, crash recovery, concurrency, authenticated evidence,
randomness binding, state-root correctness, or consensus. It does not simulate
network partitions, colluding identities, candidate omission, beacon aborts,
rerolls, Sybil admission, shielded-note liveness, private candidate membership,
or a durable request queue. The empty-pool result records one rejected/queued
pressure outcome but does not implement queue persistence or scheduling.

The deterministic frequency aggregate can catch accidental selection drift; it
cannot establish security, fairness against an adaptive coordinator, or privacy.
Any production successor requires new identifiers, accepted protocol and crypto
decisions, independent implementations, adversarial simulations, formal or
machine-checked conservation, and independent review after the applicable
moratoria are explicitly lifted.
