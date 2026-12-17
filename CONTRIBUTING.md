# Contributing

Wobbegong is private, pre-alpha research. It has no public release, supported
deployment, finalized project license, DCO, CLA, or standing public contribution
process. Access to the repository is not an assurance that a submission can be
accepted or redistributed. Before contributing material, obtain explicit
direction from the repository owner and read [the license policy](LICENSE_POLICY.md).

The accepted interim stage is private personal testing by explicit invitation;
the [permission form](licensing/PRIVATE_TESTING.md) scopes an individual handoff
after artifact review. A testing invitation does not authorize submitting,
merging, relicensing, publishing or commercially deploying code. Receiving a
patch transfers no copyright; rights needed for its intended integration and
future licensing must be recorded before acceptance. A DCO/CLA remains undecided.

## Task intake and completion

Use the [progress board](docs/PROJECT_TRACKER.md) for the small Alpha, Beta,
and production work list. From the repository root, run:

```sh
python3 task.py watch
```

Use `task.py set` for short status notes. Add a task only for a distinct product
blocker, with its reason and expected cost. Growth above 10% of the ten-task
starting list requires an explicit justification. Significant review records
belong at the Alpha, Beta, and production transitions.

## Development setup

Use the Rust toolchain pinned in `rust-toolchain.toml` and Python 3.10 or newer.
Choose focused checks from [`docs/TESTING.md`](docs/TESTING.md). For the E2E
application, the usual local starting point is:

```sh
python3 task.py validate
cargo fmt --all -- --check
cargo test --locked -p wbg-crypto -p wbg-dht -p wbg-vault -p wbg-overlay -p wbg-daemon
python3 scripts/run_tests.py python clients/wobbegong-secure/test_client_ui.py
```

Keep routine outputs local. Record the exact commit and environment in a
bounded transition summary when considering Alpha, Beta, or production.

All checks must remain usable without production credentials, external jobs,
valuable tokens, or third-party systems. Use synthetic data and locally
controlled fixtures. Do not update `Cargo.lock` incidentally; explain any
intentional dependency or lockfile change and review its security/provenance
impact.

## Documentation truth rules

[`MASTER_BUILD_PROMPT.md`](MASTER_BUILD_PROMPT.md) describes the intended
product. It is not an implementation-status claim. For current behavior, use
executable code/tests together with [architecture](docs/ARCHITECTURE.md),
[roadmap](docs/ROADMAP.md), and [README](README.md). Accepted decisions live in
[ADRs](docs/adrs/).

Every change must preserve these distinctions:

- implemented and directly tested;
- modeled by a synthetic, valueless M0 fixture;
- configured but not observed, linked, packaged, or device-tested; and
- proposed future production design.

Passing a unit test is not evidence of production security, privacy,
durability, anonymity, finality, physical independence, or economic value.
Types named `ciphertext`, `proof`, `randomness`, `verified`, or `receipt` do not
prove those properties end to end. Update status documents when the evidence
changes, and never promote future prose into a current capability claim.

The two independent moratoria in [the roadmap](docs/ROADMAP.md) remain binding:
the crypto-economic moratorium blocks a live/value-bearing token or market,
and the workload-safety moratorium blocks external arbitrary/private-AI
workloads. Native platform work and promotion remain Linux desktop,
GrapheneOS/no-Google, broader Android, then Apple; only the manually invoked,
one-shot, aggregate-capped, disposable, and nonblocking boundary-probe
exception may run ahead; any repeated or automated form is invalid. A test,
spike, or documentation change lifts none of these gates.

Run the validator-regression and documentation-check commands above after
changing Markdown. Keep local links valid,
preserve explicit limitations, and prefer the maintained `docs/` versions where
a root research document has a maintained counterpart.

## Change expectations

A reviewable change should include:

1. the user-visible or invariant-level outcome and the boundary it changes;
2. relevant current code, documentation, ADR, threat and privacy inspection;
3. the smallest complete implementation that leaves the workspace runnable;
4. positive, negative, retry, malformed, limit, crash/recovery, and adversarial
   tests proportional to risk;
5. updated documentation for behavior, assumptions, metadata, failure modes,
   migration, compatibility and remaining work; and
6. the commands run and any check that could not be run, without converting a
   configured CI target into an observed result.

Do not add placeholder encryption, consensus, proof systems, randomness,
sandboxing, fake federation, plaintext temporary storage, cosmetic security
indicators, hidden resource sharing, scraping, credential impersonation, or an
unbounded network/parser path.

## When an ADR is required

Add or supersede an ADR for consequential or difficult-to-reverse choices,
including changes to identity, authorization, cryptography, plaintext-recipient
sets, protocol compatibility, persistence/finality, storage accounting,
workload boundaries, validator trust, privacy claims, platform order,
licensing/governance, or either moratorium. Record context, decision, rejected
alternatives, consequences, migration, evidence and review gates.

An ADR may accept a direction but cannot claim implementation, pass a release
gate, or silently override current code. A later ADR that lifts a moratorium
must name the exact capability and completed independent review evidence.

## Testing and review

New externally influenced parsers and state transitions need strict bounds,
canonical/versioned inputs, malformed/unknown-version tests, replay and
idempotency behavior, retained-state limits, and fuzz/property targets where
appropriate. Persistent changes need create-versus-recovery tests, torn and
corrupt write handling, rollback assumptions, crash ambiguity and exact retry.
Resource/economic changes additionally need conservation, one-use, conflict,
overbooking, stale-time/authority, and fail-closed hook tests.

Reviewers should reject changes that broaden a capability, plaintext observer,
network destination, resource limit, consent scope, or security claim without
an explicit diff and corresponding tests/documentation. Independent review is
required before production claims in the areas named by the
[threat model](docs/THREAT_MODEL.md) and [security policy](SECURITY.md).

## Security reports and sensitive material

Do not submit an unpatched vulnerability, secret, personal data, live exploit,
or third-party test result in a public issue or ordinary review. Follow
[`SECURITY.md`](SECURITY.md): report privately to the repository owner through
the channel by which access was provided. There is no dedicated security email,
encrypted intake key/form, response SLA, or bug bounty. If no private channel
exists, send only a minimal request for one and withhold sensitive details.

Testing this repository grants no authority to test other users, deployments,
carriers, platforms, app stores, or infrastructure.

## Submission and licensing limitation

The repository currently has mixed or absent manifest license metadata and no
complete project license texts. No DCO or CLA decision has been made. Do not
assume a pull request, patch, issue attachment, generated asset, test vector, or
documentation contribution can be accepted under a particular license merely
because the repository is visible or one crate names an SPDX expression.

Until [LICENSE_POLICY.md](LICENSE_POLICY.md) is resolved by ADR, the repository
owner may decline, defer, or request removal/recreation of submissions whose
rights and provenance are unclear. Contributors must identify third-party
material and its source/license and must not submit code or content they lack
authority to contribute. This section is operational caution, not legal advice.

Conduct in project spaces is governed by the
[Code of Conduct](CODE_OF_CONDUCT.md). Current decision ownership and its
limitations are described in [GOVERNANCE.md](GOVERNANCE.md).
