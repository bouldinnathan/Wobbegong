# Secure identity wire

Strict bounded canonical identity codecs; no production constructor or send path.
Schemas 15–18 retain their original meanings and the documented
[legacy author-attribution limitation](../../docs/security-review/RECOVERY_AUTHOR_ATTRIBUTION.md).

The separate `device_bound` module implements schema 25/profile 6 transitions
and schema 26/profile 6 histories. Both recovery and current-author proofs are
checked against `DeviceBoundManifestV1`, never an arbitrary bare manifest.
`CanonicalDeviceTransitionV3` retains its verified successor;
`CanonicalIdentityHistoryV2` retains exact genesis, ordered transitions and a
strong current manifest. Encoding also verifies the supplied chain.

- `encode_device_transition_v3` / `decode_canonical_device_transition_v3`
- `encode_identity_history_v2` / `decode_canonical_identity_history_v2`
- `DeviceBoundDecodeLimits`: caller bounds may lower the separate 144-KiB,
  255-transition, depth-5, 16,384-item hard ceiling. One transition is at most
  552 bytes. Legacy `DecodeLimits` remains capped at 128 KiB.

See the normative [schema and signing profile](../../docs/schemas/secure-v1/canonical-cbor-profile.md#device-bound-history-schemas-2526-and-profile-6).
Exact genesis bootstrap is not authorization to reset a pinned account or
migrate legacy history. No mixed history, legacy non-genesis conversion,
fallback, normalization or private-key getter is provided. Endpoint/recovery
and persistence integration remain open, as does independent security review.

```sh
cargo test --locked --offline -p wobbegong-secure-identity -p wobbegong-secure-identity-wire
python3 -B scripts/validate_device_bound_identity_wire.py
python3 -B -m unittest scripts.test_device_bound_identity_wire -q
```

Rust tests use fixed synthetic keys. The Python oracle checks canonical
structure and registered relationships only, not signatures or manifest hashes.
