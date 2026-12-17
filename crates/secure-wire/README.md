# Wobbegong secure wire

`wobbegong-secure-wire` implements the strict carrier-envelope subset of the
Linux Secure Text v1 deterministic-CBOR profile. It is a parser and canonical
encoder, not an encryption library or a send enable path.

The crate accepts only one private-field v1 shape, shortest-form unsigned
integers and lengths, sorted integer keys, fixed-size random route handles,
opaque bounded ciphertext, zero padding, and an exact registered whole-envelope
class. It rejects unknown fields/profiles, alternate encodings, over-padding,
nonzero padding, trailing bytes, and caller-limit violations before returning a
value.

Olm and MLS payloads remain opaque bytes. This crate does not parse them,
perform HPKE, log fields, persist state, authorize delivery, or turn carrier
acceptance into an endpoint acknowledgement.

The normative profile and schemas live in
[`docs/schemas/secure-v1`](../../docs/schemas/secure-v1/README.md). Production
use remains disabled pending the repository acceptance suite and independent
review.

Run the isolated checks with:

```sh
cargo test --manifest-path crates/secure-wire/Cargo.toml --locked
cargo clippy --manifest-path crates/secure-wire/Cargo.toml --all-targets -- -D warnings
```
