# Published identity cryptographic interoperability

Status: **bounded separate-implementation evidence, not independent review or
production authorization**. Recorded 2026-09-07. Steps 03/04/08 remain open.

## What is implemented

[`verify_secure_identity_crypto.py`](../scripts/verify_secure_identity_crypto.py)
checks the four published schema-15/16/17/18 identity fixtures with Python
cryptography/OpenSSL, separately from the Rust `ed25519-dalek` implementation.
It reconstructs domain-separated signature projections and all four manifest
preimages from decoded fields and the fixed enrollment/grant/revocation sequence.
It compares standalone and embedded records, published preimages, predecessor
hashes, the final hash and generation, and cross-role uniqueness.

The six distinct signatures are:

| Fixture statement | Signing role | Public test seed (32 repeated bytes) |
| --- | --- | --- |
| Device 07 credential | Device authorization | 20 |
| Device 08 credential | Device authorization | 30 |
| Genesis | Identity root | 1 |
| Enroll device 08 | Recovery authority | 2 |
| Grant device 08 recovery capability | Recovery authority | 2 |
| Revoke device 07 | Recovery authority | 2 |

These are published deterministic fixture seeds, never generated or loaded
production secrets. Revocation clears the first device's recovery capability;
the second remains active and recovery-capable. The manifest projection retains
both appearances of each device ID, as required by the existing
[canonical profile](schemas/secure-v1/canonical-cbor-profile.md#identity-signature-and-manifest-projections).
No wire bytes, schema meanings, runtime signature checks or authorization rules
were changed to make the checker pass.

## Reproduction and observed results

From the checkout (or a new complete review packet's `source/` directory):

```sh
python3 -B scripts/verify_secure_identity_crypto.py
python3 -B -m unittest scripts.test_secure_identity_crypto
WOBBEGONG_RUN_CRYPTO_INTEROP_TESTS=1 python3 -B -m unittest scripts.test_secure_identity_crypto
cargo test --locked --offline -p wobbegong-secure-identity-wire --test published_vectors
```

The explicit checker requires a prepared Python cryptography installation;
it does not install dependencies or access a network. Ordinary unit discovery
does not import that optional backend, and clearly skips real-crypto cases.
Explicit crypto opt-in with an unavailable backend fails rather than skips.
CLI exit codes are 0 for success, 2 for refusal and 3 for backend unavailability.
No command-line input path, signing key, seed or arbitrary operation is accepted.
The fixed-file CLI requires no-follow/nonblocking file-open support and rejects
symlinks, nonregular/oversized files and observed short/changing reads. Ancestor
directories remain trusted; this is not a hostile same-UID filesystem sandbox.
These file-admission checks were exercised on Linux, not other native platforms.

Observed backend: cryptography **50.0.1**, **OpenSSL 3.6.4 25 Aug 2026**.
The checked positive-vector file SHA-256 is
`d181a626f9b759bf66324d5d4a55644503e9236e4ef6e2813652ac56c8cc2b1b`.
The successful report records six verified signatures, six byte-identical
deterministically reproduced signatures and four matching manifest generations.
A separate RFC 8032 empty-message known-answer control verifies both signing
and verification before fixture evidence is counted.

The matching Rust published-vector test passed with Rust 1.98.1 and
`ed25519-dalek` 2.2.0. Focused Python tests: 23 ordinary passes with three explicit
crypto skips, and all 26 passed with opt-in. No MSRV,
hosted CI or other-platform result is inferred. `python3 -B -S` supplied a real
missing-backend control and returned exit 3 with `BackendUnavailable`.
Full ordinary Python governance discovery reported 482 passes and those same
three explicit crypto skips (485 discovered), not 485 executed crypto passes.
Wire/foundation, documentation, phase/traceability and whitespace checks passed.
No runtime/native test body or production approval is implied by these counts.

Checker source SHA-256:
`aa348789a4dcf5a117f4d1f590a7eb1ac30b0b65187016ff8fb96eef6dfc7279`.
Focused test source SHA-256:
`ff69680cc6a8ec3e33fdfcf74f8a76ee446186cf3e5958e5c2e5652b781499c4`.

All **2,142 fixed negative controls** were rejected: 1,536 signed-message byte
mutations, 384 signature byte mutations, 192 public-key byte mutations, and
30 additional controls. Each byte mutation flips one fixed bit at each offset;
this is not all-bit/all-value testing or a fuzz campaign. The five extra controls
per signature are truncation, extension, noncanonical `S + L`, a SHA-512 digest
in place of the message, and omission of the domain prefix. The digest control
does not claim to implement or test every Ed25519ph/context variant.

The underlying API uses the complete message for Ed25519 signing/verification;
the checker does not introduce a prehash mode. See the tested
[cryptography API](https://cryptography.io/en/50.0.1/hazmat/primitives/asymmetric/ed25519/),
[OpenSSL 3.6 Ed25519 documentation](https://docs.openssl.org/3.6/man7/EVP_SIGNATURE-ED25519/)
and [RFC 8032 section 7.1 control](https://www.rfc-editor.org/rfc/rfc8032.html#section-7.1).

## Bounds and evidence limits

Source input is capped at 512 KiB, 2,048 lines and 64 records. Selected records
have exact unique field sets and explicit bounded lowercase HEX; reference and
repeat expansion are not supported at this seam. All four complete objects pass
the existing Python structural CBOR oracle before any optional crypto import.
The checker additionally fixes profile 4 on each selected/embedded identity
object, enforces its exact three-transition scenario and rebuilds the projections.
Errors/reporting contain fixed codes, public input hashes, counts and bounded
backend versions, not raw key/signature/message bytes or source paths.

`prepare_vectors` is deliberately not authentication: a structurally valid
changed transition signature can reach preparation but must fail actual crypto.
This is a fixed-fixture test tool, not a general history replay implementation
or a replacement for Rust's strict verifier. Broader small-order/noncanonical
point acceptance differences, all history/policy branches and hostile mutation
spaces are not established by these cases.

Independence disclosure: the Ed25519 backend and projection implementation are
separate from Rust, but the fixture data, normative specification and Python
structural oracle are shared project inputs. Project agents wrote/reviewed this
checker; this is not an independently produced report or qualified human review.
Synthetic ACK/delete records and dummy Olm/HPKE ciphertext in the same vector
file are excluded from its cryptographic claims. Olm, HPKE, MLS, DM/recovery
composition, native custody/desktop behavior, other platforms, physical key/data
separation and complete product interoperability remain outside this result.

The [review packet](SECURITY_REVIEW_PACKET.md) includes this checker, its tests
and this evidence note. Older exported packets remain historical snapshots;
adding this evidence requires a new packet, not relabeling an existing one.
No production, independent-codec, independent-security-review, release or
platform-requiredness flag is changed by this batch.
