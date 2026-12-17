# Deterministic model evidence

This directory contains small, reproducible, standard-library-only models used
to test stated design assumptions and abuse cases. A passing model is evidence
about its declared equations and inputs only. It is not a benchmark, forecast,
deployment test, privacy proof, economic-security proof, or substitute for a
malicious multi-process/network simulator.

Current model families:

- [Relay capacity scaling](relay/): whether independently measured physical
  links add bounded useful bandwidth while same-link Sybil identities add none,
  with explicit reachability, churn, headroom, and diversity discounts.
- [Legacy recycling abuse](recycling/): valueless fixed-supply conservation,
  tax-to-pool behavior, one-use sources, pool-first issuance, lock exclusion,
  and uniform no-age reclamation pressure.

Each family owns a reviewed `baseline.v1.json`, a script that emits a candidate
to standard output, a read-only `--check` mode, hostile/invariant unit tests,
and a README defining assumptions and limitations. CI compares recomputed
output with the committed baseline; it never silently rewrites evidence.

These models contain no real users, services, identities, keys, payloads,
credits, money, jobs, or measurements. The crypto-economic moratorium still
prohibits value-bearing issuance, transfer, wallets, rewards, validators,
auctions, slashing contracts, bridges, cash paths, and public markets. The
independent workload-safety moratorium still prohibits external anonymous job
intake, requester-supplied or arbitrary code, private AI work, training, and
fine-tuning.

All execution is Linux-hosted shared-core evidence. Native promotion remains
Linux desktop first, then GrapheneOS without Google dependencies, broader
Android, and Apple. These models prove support on none of those platforms.
