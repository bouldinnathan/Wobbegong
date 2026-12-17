# Sealed messaging orchestration

`wobbegong-messaging-core` is a transport-neutral, in-process control-plane
boundary for already protected `OpaqueEnvelope` values. It defines bounded
delivery state, opaque route capabilities, and capability-gated carrier
submission and cancellation. Carrier acceptance is deliberately distinct from
recipient-device acknowledgement. Unavailable submissions retain the same
process-local idempotency identity for retry; ambiguous submission or
cancellation outcomes are fenced until a trusted caller supplies externally
established reconciliation evidence or the record expires. The crate does not
query or authenticate that evidence itself.
Definitive `TooLate` cancellation is retained as a non-retractable state and
cannot later become cancelled.
Terminal records can release their exact retained ciphertext accounting without
reusing delivery identifiers. Route handles and receipt identifiers are
redacted from `Debug` output.

This crate does **not** encrypt content, serialize an envelope, open a network,
persist a queue, or provide a carrier adapter. The repository has not selected
production identity, MLS/direct-message, object, path-wrapper, local-state, or
recovery cryptographic profiles. Consequently, the public constructor keeps
production submission disabled and there is no public method that enables it.
Unit tests use a private synthetic permit to exercise orchestration only.

Adapters are allowed to observe only the opaque route handle, coarse lane,
expiry, bounded ciphertext sizes, and carrier-local receipt state. They must
never receive semantic events, message bodies, filenames, room/contact
identifiers, content keys, recovery material, or decrypt authority.

The local community client remains a separately labeled plaintext prototype and
does not depend on this crate. A future reviewed endpoint-cryptography provider,
canonical wire codec, durable queue/replay owner, and sandboxed adapters are
required before remote messaging can be enabled. A durable implementation also
needs globally crash-safe operation identities and bounded authenticated
tombstones; the current process-local reclamation method is not that evidence.

The same profile vocabulary can describe an online Tor/I2P adapter, a small
half-duplex MeshCore/Meshtastic store-forward adapter, or an irreversible manual
physical handoff. It does not make those paths equivalent: tiny radios still
need a bounded authenticated fragment codec, and a physical courier (including
the proverbial carrier pigeon) cannot claim live health, remote probing, or
cancellation after handoff.
