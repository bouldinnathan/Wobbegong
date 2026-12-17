# Path HPKE interoperability evidence

Recorded 2026-09-07. Bounded separate-implementation evidence for Step 03/08;
not qualified independent review, complete receive processing or production
authorization. Step 04 desktop acceptance remains open.

## Implemented boundary

The test-only [Rust module](../crates/secure-endpoint/src/integration_evidence/hpke_interop.rs)
checks the existing schema-23 path wrapper against a standalone
[OpenSSL C fixture](../testing/crypto_interop/path_hpke_openssl.c).
The Rust sender calls the actual unchanged `wrap_route`, including its fresh
system randomness. No production constructor, dependency, registry meaning,
cryptographic projection, runtime RNG override or gate was changed.

Both use HPKE base mode, X25519 / HKDF-SHA256 / AES-128-GCM
(suite IDs `0x0020 / 0x0001 / 0x0001`). The C helper uses
[OpenSSL's native HPKE API](https://docs.openssl.org/3.6/man3/OSSL_HPKE_CTX_new/),
not a new HPKE implementation. Before counting its results, it reproduces the
recipient public key, encapsulated key and both sequence-0/1 ciphertexts from
[RFC 9180 A.1.1](https://www.rfc-editor.org/rfc/rfc9180.html#appendix-A.1.1),
then decrypts both in sequence. Raw private-key export equality is not asserted:
X25519 implementations can serialize the seed and clamped scalar differently.

All fixed recipient keys, sender seeds and payloads are public test data.
Deterministic OpenSSL sender seeds exist only in this source-only fixture;
they must never be copied into product encryption. No user store, keyring,
credential, incoming network stream or caller-selected key is accepted.

| Case | Payload bytes | Canonical frame bytes | Direction | Negative opens per backend |
| --- | ---: | ---: | --- | ---: |
| 0 | 1 | 55 | Outbound | 254 |
| 1 | 257 | 312 | Inbound | 510 |
| 2 | 65,423 | 65,478 | Outbound | 257 |

The C helper independently constructs the 90-byte `info`, 109-byte AAD and
bounded canonical schema-23 framing. Rust compares the contexts byte-for-byte,
decrypts the published C frames and re-encodes them exactly. In the explicit
live exchange, OpenSSL decrypts fresh ciphertext from Rust's actual wrapper;
both endpoints check the complete expected plaintext without printing it.
The [published file](../testing/crypto_interop/path_hpke.v1.txt) is fixed, not
silently regenerated to accommodate a protocol change.

Each implementation rejects **1,021 fixed negative opens**: one-bit changes
at every `info`, AAD and encapsulated-key byte; every ciphertext byte in the
small cases; and 20 selected ciphertext/tag bytes at the maximum size. Additional
cases use the wrong recipient private key, truncated/extended ciphertext,
schema-omitting legacy contexts and the opposite valid direction. Rejection
means cryptographic open failed, not merely that plaintext differed. These
are fixed mutations, not exhaustive byte values, all maximum-frame offsets,
fuzzing, or a probabilistic security proof. Separate tests reject malformed,
truncated, trailing, oversized and cross-case frames and invalid helper modes.

## Reproduce locally

```sh
cargo test --locked --offline -p wobbegong-secure-endpoint --features integration-evidence --lib hpke_interop
python3 -B -m unittest scripts.test_path_hpke_interop
WOBBEGONG_RUN_HPKE_INTEROP_TESTS=1 python3 -B -m unittest scripts.test_path_hpke_interop
python3 -B scripts/run_path_hpke_interop.py --offline
```

Prepare a Linux C compiler, compatible OpenSSL development headers/library,
Python and the locked Cargo dependency cache first. The
[runner](../scripts/run_path_hpke_interop.py) never installs or downloads them.
It builds a fresh private C executable, verifies the RFC controls and exact
published vectors, then explicitly executes all four Rust tests. Ordinary Rust
selection runs three tests and ignores the live exchange; ordinary Python
discovery skips four C tests without compiling or importing optional crypto.
Explicit execution with unavailable prerequisites is a failure, not a pass or
silent skip. Exit codes: 0 passed, 2 refused, 3 backend unavailable (including
native C compilation failure, which does not identify its cause).

Use the runner, not a manually invoked ignored Rust child-process test. It
bounds subprocess input/output and time, retains an unreaped leader until
process-group cleanup, and reaps/closes owned children on cancellation, timeout
and output overflow. Its tests also exercise failed launch, closed input/output,
signal restoration and cleanup after a group-signal error. Managed children
must not escape their process group; this is not hostile-process containment.
Same-user source/toolchain/build-cache trust and trusted ancestor directories
remain prerequisites. Fixed files use no-follow/nonblocking regular-file checks
and before/after observations; hashes are not execution authorization.

Only basic toolchain/cache environment inputs and optional `CARGO_TARGET_DIR`
are retained. Set that target directory outside an immutable review packet
when running from its `source/` tree. OpenSSL configuration overrides are not
inherited. Diagnostics expose bounded codes, counts and public hashes, not
fixture bytes, subprocess output, user content or private paths.

The Linux comparison used Rust `hpke` **0.14.0** and OpenSSL **3.6.4**.
The live runner passed all four Rust tests, three payload cases and 1,021
negative opens per implementation. The ordinary endpoint selection passed
104 tests with the one explicit live-exchange ignore; native-custody test
targets had no bodies selected. Focused Python: 29 ordinary passes/four skips,
then all 33 passed with opt-in. These are not new native custody results.
Ordinary Python governance discovery passed 515 tests with seven explicit
optional-crypto skips (522 discovered). All 42 review-packet tests passed,
including the exact fixture-path/link/size controls. Focused strict endpoint
Clippy, formatting, wire/foundation, documentation and gate/traceability checks
passed. No dependency audit, MSRV or hosted CI run is claimed by this batch.

All four C-only tests also passed with the helper compiled using
`-fsanitize=address,undefined -fno-omit-frame-pointer` and runtime options
`ASAN_OPTIONS=detect_leaks=1:halt_on_error=1`, `UBSAN_OPTIONS=halt_on_error=1`.
The initial sandbox run failed because LeakSanitizer cannot operate under
ptrace; an authorized run outside that sandbox executed it successfully.
The installed OpenSSL library was not rebuilt with instrumentation. Malformed
input tests require the expected refusal exit and empty output, so a crash or
sanitizer diagnostic cannot count as a passing refusal.

## SSH native execution

The same locally compiled C executable ran on a disposable Arch Linux
guest using its installed **OpenSSL 3.6.2**. Loader inspection confirmed
system `libcrypto.so.3` and `libc.so.6`. No private crypto runtime,
system package installation, service change or SSH forwarding was needed.

Native commands exercised `known-answer`, `vectors`, all three `seal-N` and
`open-N` pairs, three truncated-frame refusals and unknown-mode refusal.
Both RFC controls, all exact fixture hashes and all 1,021 OpenSSL negative
opens passed, plus those four admission refusals. Execution used an empty
environment with fixed PATH/locale, a 40-second outer timeout, CPU/output-file
limits and a fresh private directory. No remote operation timed out.
Source, fixture and executable hashes matched before and after.

This is **native OpenSSL execution of a local build**, not a target-host build
or a Rust execution on that host. The regenerated remote frames match those
Rust decrypted locally; the remote seal/open pairs themselves use one backend.
Ubuntu and Fedora received readiness checks only in this campaign. All three
Linux guests shared one kernel. No Windows/macOS/mobile, displayed
desktop, lock/suspend or independent native custody acceptance is inferred.
The nonsecret source, encoded executable and generated fixture artifacts remain
in the allocated private test directory for inspection; no user data was removed.

Artifact SHA-256 values shared by the successful local and remote checks:

```text
C source: 47d5a6238360f6df24d1ea038fd517b23389cc11a99ebbafcc3ba3f031ac4d6a
Fixtures: aa05bafcd9c48c7d1123d79080ae25572db2968d8e57f586675dd9fb8e842eea
C executable: f80cd30c21d05af8aa42394f20e9ee902eff457ed3208e80e85be5298cdca6fb
```

## Remaining limits

HPKE base mode does not authenticate sender identity. These checks establish
compatibility and context integrity for this fixed path suite, not route trust,
Olm/MLS interoperability, ratchet/replay persistence, recovery composition,
delivery, atomic incoming state or full-product encryption. The plaintext local
prototype is untouched and remains numeric IPv4 loopback-only.

The backends and context/frame implementations are separate, but normative
inputs and project-written fixtures are shared. Internal agent review is not
qualified independent human review or an independently produced report.
Broader interop, Step 04 desktop acceptance and physical key/data separation
remain unresolved. All production and release gates remain closed.

The [review packet](SECURITY_REVIEW_PACKET.md) now admits exactly the two
public HPKE fixture paths under `testing/`, plus the Rust module, runner, tests
and this note. It does not admit the broader GUI/test tree. Generate a fresh
snapshot; never relabel older immutable packets.
