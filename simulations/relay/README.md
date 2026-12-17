# Synthetic relay-capacity scaling simulation

This directory contains a deterministic, standard-library-only accounting
experiment. It is **synthetic, non-predictive, and non-product**. It shows how
physical-link deduplication and conservative admission can behave at 1,000,
10,000, and 100,000 honest participants; it does not forecast real adoption,
throughput, reliability, anonymity, or abuse resistance.

The executable is
[`relay_capacity_scaling.py`](relay_capacity_scaling.py), its hostile and
invariant tests are
[`test_relay_capacity_scaling.py`](test_relay_capacity_scaling.py), and the
reviewed deterministic output is [`baseline.v1.json`](baseline.v1.json).

## Run and review

From the repository root:

```sh
python3 simulations/relay/relay_capacity_scaling.py
python3 simulations/relay/relay_capacity_scaling.py --check >/dev/null
python3 -m unittest simulations/relay/test_relay_capacity_scaling.py
```

The normal command prints candidate JSON to standard output. `--check` also
prints the complete candidate to standard output, compares it byte-for-byte
with the strictly parsed canonical baseline, reports status on standard error,
and exits nonzero on drift. There is intentionally no baseline-update option;
the checker never rewrites a file. A changed baseline therefore requires an
explicit review and committed edit.

## Model

Every scenario uses a fixed unsigned 64-bit root seed and keyed SplitMix64
draws. It reads no clock, network, environment variable, or platform random
source, and all capacity arithmetic uses integer bits per second and basis
points. The baseline records the seed, bounds, exact weighted input
distributions, observed counts, raw aggregates, and limitations.
Scenario inputs are bounded to 1,000 through 100,000 participants; smaller
cohorts are outside this model instead of silently rounding the 20% Sybil
cohort to zero.

The accounting sequence is:

1. Create an honest base cohort. Some honest identities share an installation
   uplink, representing households or multiple processes behind one physical
   root.
2. Add a final honest cohort whose members each bring a new physical link.
3. Seed each physical link's bandwidth tier, measured lower-bound efficiency,
   protected headroom, reachability, independent-audit result, churn class,
   observation-window availability, and failure domain.
4. Count a link only when it is reachable, independently audited, and available
   in the seeded churn window. Useful net capacity is the smaller of advertised
   and measured bandwidth, less protected local headroom.
5. Run honest offers through the shared offer-to-physical-link aggregator. Add
   a seeded Sybil cohort whose identities point only to already counted links,
   then run the combined offers through that same aggregator. The naive identity
   sum inflates; the reported zero delta is derived by subtracting the two
   deduplicated claims. A negative-control test replaces a clone with a genuinely
   new useful physical link and requires the deduplicated claim to increase.
6. Aggregate deduplicated capacity by failure domain and apply the recorded
   correlation-risk factors. Remove the largest live domain to expose one
   correlated-failure result.
7. Admit bounded, seeded reservation requests greedily against only the
   diversity-discounted budget. Both reservation attempts and retained records
   have hard limits. A separate 64-attempt fixture uses a 7.5 Mbps budget to
   force capacity—not record-limit—rejections.

The checked conclusions for every reviewed population are deliberately narrow:

- independently measured new physical links can increase useful bandwidth;
- extra identities sharing existing links add zero useful capacity;
- diversity discounting and a correlated domain failure reduce the claim; and
- admitted reservations never exceed reachable, audited net physical capacity;
- admitted, capacity-rejected, and record-limit-rejected counts and bandwidth
  exactly partition every request set, while admitted plus unused budget exactly
  reconstructs each admission budget; and
- measured capacity before headroom equals useful net capacity plus headroom
  actually applied to useful links.

These are conservation properties of this model, not evidence that more users
will make a deployed network faster. Real participants also add payload demand,
discovery, probes, extra hops, standby traffic, retries, FEC, churn overhead,
and failure risk. The simulation does not claim the required lower confidence
bound exceeds that demand.

## Abuse and interpretation limits

The simulation assumes an authoritative mapping from identities to physical
links and failure domains. A production peer-to-peer system does not obtain
that truth from a self-asserted identifier. An attacker could relabel the same
uplink, borrow capacity briefly, collude with observers, falsify topology, or
concentrate nominally different links behind one carrier or building. The
diversity factors are illustrative policy inputs rather than calibrated
confidence bounds.

No packets are forwarded. The model omits latency, packet loss, amplification,
destination authorization, open-proxy controls, connection and byte quotas,
privacy leakage, route capture, retries, demand growth, and lane SLOs. It does
not prove unique hardware, operators, people, ASNs, or buildings, and it does
not implement a scheduler, auction, wallet, token, or settlement system.

## Gates and platform order

Both independent moratoria remain active:

- The **crypto-economic moratorium** forbids live transferable credits,
  rewards, auctions, validator markets, and value-bearing relay settlement.
  This output is a valueless deterministic fixture.
- The **workload-safety moratorium** forbids anonymous external jobs,
  requester-supplied or arbitrary code, private AI work, training, and
  fine-tuning. Relay capacity cannot be used to bypass that gate.

This simulation is platform-neutral planning evidence and does not establish
client support. Delivery remains strictly **Linux desktop first**, then
**GrapheneOS with no required Google services**, then **broader Android**, then
**Apple**. Nothing here authorizes recurring later-platform CI ahead of that
order.
