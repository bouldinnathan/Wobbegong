# ADR-0013 Linux measurement predeclaration

This directory defines a bounded, machine-readable predeclaration gate for the
Linux desktop framework comparison in
[`ADR 0013`](../../docs/adrs/0013-linux-desktop-client-and-ffi-strategy.md).
It contains no measurements, accepted thresholds, hardware identity, trial
records, framework decision, or platform-support evidence.

[`predeclaration.incomplete.v1.json`](predeclaration.incomplete.v1.json) is the
canonical incomplete document. It deliberately records `state: incomplete`,
`collection_readiness: not_collection_ready`, empty candidate/environment/
workload/metric/trial collections, unset scoring and accessibility protocols,
and an unimplemented raw-result binding. It is a structure and safety-policy
fixture only. It must fail the collection-readiness gate.

[`raw-record.contract.v1.json`](raw-record.contract.v1.json) freezes the exact
canonical raw-record contract already enforced by the validator: its bounded
field set, privacy denylist, attempt-status coherence, predeclaration and
repository bindings, and flat integer value profile. A regression parses its
strict canonical bytes and compares them exactly with the validator constants.
The file contains no records or results. It is not referenced by the incomplete
predeclaration, whose result binding remains `unimplemented`, and does not make
that document collection-ready. A future separately reviewed ready document
must bind this or a reviewed successor as a tracked `raw_record_schema`
artifact before collection.

The dependency-free validator applies the semantic rules that JSON Schema
cannot express, including canonical bytes, bounded parsing, exact active
moratoria, Linux-only platform order, candidate coverage, the complete
Debian/Arch × GNOME/KDE × Wayland/X11 environment matrix, a full Cartesian
trial plan, nonempty relevant workload/gate/scoring evidence, fail-closed run
handling, accessibility coverage, and privacy restrictions. The JSON Schema is
an offline structural projection; it is not a product schema, wire protocol,
generator input, or substitute for the validator.

A collection-ready document records only `recorded`, `dirty`, and Git object-
format source metadata. It does not embed a commit and therefore does not make
a self-referential claim. The validator obtains the clean repository `HEAD`
externally, reports that commit and object format, and requires the loaded
predeclaration to be byte-identical to the tracked file at that `HEAD`. Every
artifact separately declares repository-relative path, role, SHA-256, and byte
size. Verification walks path components without following symlinks, permits
only regular tracked blobs, compares worktree and committed bytes, limits each
artifact to 256 MiB, and limits their declared aggregate to 1 GiB.
Verifier Git children discard inherited `GIT_*` state, use deterministic locale
and noninteractive/read-only settings, and explicitly disable replacement
objects, hooks, and filesystem-monitor shortcuts. A regression supplies hostile
repository, worktree, index, object, alternate, replace, and config variables
and confirms they cannot redirect `HEAD` discovery or hide a dirty real tree.
Collection also rejects every index entry marked assume-unchanged or skip-
worktree and checks submodules with ignore mode `none`; runtime regressions
modify files hidden by both index flags and a tracked file inside a submodule.

The committed raw-record contract rejects unknown fields and requires every
record to bind both the exact predeclaration SHA-256 and that externally
observed repository `HEAD`. Record validation accepts only an immutable lookup
derived after the complete ready document and repository context validate. The
named trial plan must contain the candidate, environment, workload, and metric;
the trial index must be below its trial count and the unit must equal the
metric's declared unit. A success has only a value; failure and timeout have
only a failure kind; rejection has no value and exactly one failure kind or
plan-declared exclusion rule. The test suite creates a disposable synthetic
Git repository at runtime to exercise the complete positive path; that fixture
is not a committed predeclaration and produces no measurement result.

Validate the committed incomplete fixture:

```sh
python3 scripts/validate_adr0013_linux_predeclaration.py \
  --mode structural-incomplete \
  measurements/adr-0013-linux-desktop/predeclaration.incomplete.v1.json
```

The default, fail-closed mode is `collection-ready`; it rejects this example.
No ADR-0013 candidate measurement may be collected until a separately reviewed
canonical document passes that mode and its digest is committed before any
run. The frozen eight-step v1, isolated fourteen-step v2 room-browsing, and
isolated 36-step v3 composer/attachment-metadata fixtures remain functional
smoke observations and cannot be imported as performance results.

This contract preserves the delivery order Linux desktop, GrapheneOS/no-Google,
broader Android, then Apple. It contains no later-platform artifact or recurring
CI. Both the crypto-economic and workload-safety moratoria remain independently
active; this contract cannot lift either one.
