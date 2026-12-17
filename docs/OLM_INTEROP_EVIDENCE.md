# Olm wire interoperability evidence

## Status and boundary — 2026-09-07

Local and Ubuntu SSH execution passed a separate-implementation exchange between
the pinned Vodozemac 0.10.0 Rust endpoint and native libolm 3.2.16. The Rust
module is `cfg(test)` inside the existing `integration-evidence` feature.
No runtime API, dependency, schema, receive transaction or production gate
changed. This advances Step 03/08 evidence; it is not qualified independent
security review or completion of Step 04.

Libolm is a **deprecated test reference**, not a proposed product dependency.
[Matrix's deprecation notice](https://matrix.org/blog/2024/08/libolm-deprecation/)
recommends Vodozemac and describes known libolm security issues. Only synthetic
test peers may use this helper. Do not install it into the application, reuse
its public fixture randomness or keys, expose its protocol as a service, or
feed it user messages, credentials or stored identities.

## Implemented exchange

The Python/ctypes helper independently frames and parses the bounded canonical
schema-24/profile-2 envelope and calls libolm's native C API. It does not call
Vodozemac or the Rust CBOR encoder. Shared project authorship, fixture design
and expectations remain disclosed limitations; a second library is not an
independent human review.

| Scenario | Exercised behavior |
| --- | --- |
| Actual committed sender | Four signed DM events pass through unchanged `prepare_and_commit_dm`, repository commit, carrier/path unwrapping and native libolm decryption. Bodies include 1-byte, 257-byte and 8,192-byte UTF-8 content. Expected canonical plaintext is checked by length and SHA-256, not logged. |
| Sender restore and retry | A fresh endpoint restores the committed session from repository state before the fourth send. Retrying that event preserves the exact inner ciphertext and repository anchor/ratchet version. Libolm refuses the duplicate. |
| Rust-initiated session (actual-sender test) | Libolm rejects the wrong expected sender and altered first-message authentication bytes, then accepts the valid pre-key message. The next two pre-key messages are opened third before second, before `fixture_bidirectional` emits any response. |
| Fixture-only reverse direction | Three libolm replies are opened in order 2, 0, 1 by a disposable Rust session clone. Three Rust normal messages are opened by libolm in the same reordered sequence. Skipped-key continuity is exercised across each implementation's own encrypted pickle restore. |
| Libolm-initiated session | A fresh Rust account accepts libolm's pre-key message, removes its one-time key and refuses reuse. A fixture-only Rust response advances the ratchet; the next libolm message uses the normal-message format. Both sides restore their own session state. |

Across the two live scenarios: four actual committed DMs, four additional
fixture-only Rust normal sends, and six libolm replies. Native-message
rejections total **27 on Rust and 26 on libolm**. Cases include duplicate input,
wrong sender/one-time-key context, one fixed-bit flip in each of eight MAC bytes,
truncation and extension. These are bounded checks, not exhaustive fuzzing;
some invalid inputs fail parsing rather than MAC verification.

The helper stages rejection probes on cloned accounts/sessions and checks
completion counters, EOF and child exit. This does not claim that every failed
libolm operation leaves its original state unchanged. Encrypted pickle formats
are restored only by their own implementation: no cross-format pickle import
or `libolm-compat` feature is added. The actual endpoint's receiving state is
deliberately untouched; reverse decryption uses fixture-only clones, not an
incoming inbox/ratchet/replay/acknowledgement transaction.

## Reproduce on prepared Linux

Ordinary tests neither load libolm nor download dependencies:

```sh
python3 -B -m unittest scripts.test_olm_interop scripts.test_security_review_packet
cargo test --locked --offline -p wobbegong-secure-endpoint \
  --features integration-evidence --lib integration_evidence::olm_interop::
```

For explicit native execution, provide an absolute, trusted regular-file path
to an ELF64 little-endian libolm 3.2.16 library, and its lowercase SHA-256:

```sh
export WOBBEGONG_LIBOLM=/absolute/private/reference/libolm.so.3.2.16
export WOBBEGONG_LIBOLM_SHA256=<verified-library-sha256>
WOBBEGONG_RUN_OLM_INTEROP_TESTS=1 python3 -B -m unittest scripts.test_olm_interop
python3 -B scripts/run_olm_interop.py --offline
```

Replace the placeholders before running. A digest pins bytes; it does not
authorize their execution. Authenticate the library's source separately and
prepare its native dependencies and the locked offline Cargo cache. The runner
does not install/download anything. Missing prerequisites fail explicitly;
they are not a passing skip. The runner reports fixed status/counters/public
artifact hashes, never subprocess transcripts, plaintext or private keys.

The runner uses fresh owner-private copies, no-follow bounded regular-file
reads, exact digest/version checks, isolated Python `-I -S`, a reduced child
environment and before/after byte checks. Shared HPKE runner supervision caps
output and wall time and cleans the unreaped child's process group. Explicit
native helper tests exercise startup/EOF, malformed commands, CRLF, early DONE,
wrong CLI/digest, missing library and unterminated maximum input. The larger
MAX_LINE+1 case is a stream-double test because the supervisor's input cap is
already MAX_LINE. Trusted local source, toolchain, ancestors, library and same-UID
processes remain assumptions; this is not a hostile-code sandbox or a new
cryptographic service. Reference randomness/pickle keys are public fixtures.

## Recorded execution

The local exchange ran on x86-64 Linux. The reference library version
and bytes are pinned below.

- Full local exchange: all three selected Rust tests passed, including both
  explicitly ignored native bodies. Ordinary selection passes one admission
  test and ignores those two native bodies.
- Python: 45 ordinary Olm tests pass with six explicit native skips; opt-in
  execution passes all 51. The 45 packet tests also pass independently.
- Full Python governance discovery: 563 passes and 13 explicit optional skips
  (576 discovered), including the new admission and packet-path regressions.
- Missing backend exits 3; wrong library digest and invalid CLI each exit 2
  with fixed redacted status. These are refusal checks, not crypto successes.
- Full locked/offline integration-evidence workspace: 743 reported passes and
  five explicit ignores. Environment-returning native service bodies do not
  become native acceptance evidence. Strict focused endpoint Clippy and
  formatting pass; no fresh advisory, hosted, MSRV or sanitizer result is
  claimed for this batch.
- The Ubuntu guest passed the same three Rust tests and four bounded
  helper-admission subprocess checks. Markers, counts, child status and
  artifact hashes matched before and after execution. The locally built
  executable ran on that guest without a timeout. This check covered
  single-host execution.
- Fedora and Arch received read-only readiness checks. Neither exposed
  `python3` on its default command path. All three Linux guests shared one
  kernel. No Windows, Android, macOS or iOS execution occurred.

The locally built, debug-stripped test executable needs at most GLIBC_2.39.
The SSH run staged only synthetic test artifacts in a fresh private directory;
no system package, keyring, store, service, credential or forwarding change.
The remote-ssh-work procedure governed allowlist inspection, conflict-guarded
transfers and bounded execution. Source/header review used the authenticated
reference package, not arbitrary downloaded executable metadata.

| Artifact | SHA-256 / provenance |
| --- | --- |
| libolm 3.2.16-6 x86-64 package | `f86af2ed92d055cae079d040291dfb75ba03ef59aff08a0422b59ccec2c79c78` |
| Detached package signature | Verified with the installed Arch public-key bundle; signing fingerprint `F00B96D15228013FFC9C9D0393B11DAA4C197E3D`, absent from the installed revoked-key lists. No key enrollment or secret-key access. |
| Extracted `libolm.so.3.2.16` | `4d10e361ff742d16ed68c452bc8a2251d944adba52ee2b2df8863af28cd1d6b6` |
| Python helper | `85bd85561302006ce039efbc467c3c640bb54f48ca3895f8f98b1c02fbcb1b02` |
| Local-build SSH test executable | `f3b54633e81adb01cf5e3784039925899bb64f372ad7e803999ace381cd347e3` |
| SSH transport bundle | `a98558611d4e6adc7a161a5e8eaed667f1b99a361a6aa53bdb657630df109e53` |

## Remaining work

Qualified independent review, identity/HPKE/Olm/recovery composition review,
complete Step 04 graphical lock/idle/suspend and remaining failure acceptance,
Step 05 atomic authenticated receive, durable replay/acknowledgement handling,
cross-device behavior and broader protocol interoperability remain open.
OS-protected local custody is not physical key/data separation. No evidence
here establishes unstoppable delivery or per-user useful capacity growth.

The [review packet](SECURITY_REVIEW_PACKET.md) admits only the exact Olm helper
alongside its existing two HPKE public inputs under `testing/`. Regenerate a
fresh immutable packet for new sources; existing packets remain unmodified and
all generated packets remain unreviewed/non-authorizing.
