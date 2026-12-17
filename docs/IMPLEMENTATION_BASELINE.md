# Implementation baseline — 2026-09-05

This is a reproducible, read-only baseline at tracked `HEAD` `3309f6c`.
The checkout was already dirty in documentation and packaging files; this
record does not claim a clean revision and does not alter those changes.
The local toolchain was `rustc 1.97.1` / `cargo 1.97.1`.

## Results

- Secure baseline (`C1`): `CARGO_NET_OFFLINE=true cargo test --locked
  --features wobbegong-secure-endpoint/integration-evidence` over the package
  set in [`IMPLEMENTATION_STEPS.md`](IMPLEMENTATION_STEPS.md#c1--secure-foundation-selection): 176 tests passed, 0 failed, and all
  doc-tests passed.
- Local prototype (`C6`): `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest
  discover -s clients/wobbegong-local/tests -v`: 92 passed, 0 failed.
- Documentation (`C0`): `PYTHONDONTWRITEBYTECODE=1 python3 scripts/check_docs.py`:
  112 Markdown files and 549 local links passed.
- Phase ledger (`C0`): `python3 scripts/validate_phase0_gate_matrix.py
  docs/phase0-gate-matrix.v1.json`: structurally valid, 0/31 aggregate
  passes, `phase0_exit_passed=false`.
- Linux readiness (`C0`/`C5`): `python3 scripts/linux_desktop_readiness_preflight.py`
  returned `ready=false` (exit 1). Display, accessibility, session bus,
  candidate dependencies, and packaging prerequisites were unavailable. This
  is readiness evidence, not a test failure.

Real native Secret Service execution, hosted CI, physical-device evidence,
displayed client evidence, and accepted performance measurements were not
executed. The opt-in native Secret Service body was not requested. These
structural and evidence tests do not constitute a crypto review or a
completeness claim.

The complete command catalog and boundaries remain in [`C0`–`C7`](IMPLEMENTATION_STEPS.md#c0--documentation-gate-status-and-readiness).

## Task-to-gate reconciliation

The identifiers below are existing IDs from [`phase0-gate-matrix.v1.json`](phase0-gate-matrix.v1.json), not new promotion decisions.

| Work surface | Existing gate IDs | Baseline implication |
| --- | --- | --- |
| Wire registration and current source lifecycle | `product.machine_readable_contracts_and_vectors`; `product.native_protocol_and_authorization`; `linux.native_secure_storage_and_local_state` | Registered identity/recovery/carrier foundations exist, but product lifecycle, interoperability, unlock, receive, and review evidence remain open. |
| Incoming DM | `communication.carrier_envelope_and_paths`; `product.native_protocol_and_authorization` | Evidence-local preparation and repository transactions are not a promoted incoming-DM product path. |
| Client fixture/boundary | `linux.shared_logical_client_boundary`; `linux.candidate_measurement_readiness` | The local plaintext fixture is preserved; no selected native product shell exists. |
| Measurements | `product.performance_method_and_budgets`; `linux.candidate_measurement_readiness`; `linux.framework_selection` | The predeclaration is incomplete and no measurements or framework selection were accepted. |

## Wire and lifecycle gaps observed in source

These are implementation observations, not schema or security decisions.

1. Carrier schema 1 has a strict codec, but the remaining path contract is not
   a complete reviewed product wire.
2. A DM schema-10 encoder exists; the recovery-only private decoder is being
   consolidated by the primary agent and remains work in progress until
   reviewed.
3. The ACK schema 11 struct lacks `manifest_generation` and currently has an
   evidence-local binary encoding.
4. Delete schema 12 has CDDL, while its current encoding is evidence-local
   binary.
5. HPKE path framing and Olm inner framing are evidence-local and not frozen
   interoperability formats.

The accepted [`ADR 0014`](adrs/0014-cryptographic-suite-and-key-lifecycle.md)
and [`ADR 0015`](adrs/0015-storage-engine-blob-and-deployment-topology.md),
together with platform [`ADR 0004`](adrs/0004-platform-delivery-order.md),
override earlier proposals where they conflict. Current evidence types and
fixtures are not thereby product APIs or production authorization.

## Executed command references

The reproducible starting commands are maintained as `C0` (ledger/readiness),
`C1` (secure Rust baseline), `C5` (client readiness), `C6` (plaintext client),
and `C7` (workspace/carrier checks) in [`IMPLEMENTATION_STEPS.md`](IMPLEMENTATION_STEPS.md).
This baseline additionally ran the offline `C1` form and the exact `C6`
unittest discovery command shown above. No new dependency, schema, security,
authorization, or promotion decision was made.
