# Recovery plaintext lifetime findings

Date: 2026-09-08. Primary-reviewed source inventory and bounded ownership tests,
not qualified independent review, physical erasure evidence or production approval.

## Implemented corrections

The recovery codecs previously kept live DM bytes, optional owned-object deletion
capabilities, and complete schema-22/27 plaintext encodings in ordinary owning
buffers. Payload validation/encoding clones made additional unprotected copies.
The temporary item-array projection used when hashing authorization statements
also grew an ordinary `Vec`, potentially leaving earlier allocations behind.

These owned secret fields now use the existing pinned `zeroize` 1.9.0 library.
Public constructors immediately guard the owned inputs, before fallible
validation. The decoder guards copied DM bytes before subsequent key parsing,
and guards a decoded capability before validation. Semantic clones have independent
zeroizing owners; dropping a canonical wrapper also drops its semantic items.
Both encoders and their shared sensitive signature scratch reserve their full
calculated size before appending plaintext. Published wire bytes, signed hashes,
domains, profiles, limits and authorization rules are unchanged.

The public evidence APIs intentionally change:

| API | Current ownership |
| --- | --- |
| `RecoveryLiveItemV1::owned_deletion_capability` | `Option<&[u8; 32]>`, borrowed, no automatic copy |
| `RecoveryTombstoneItemV1::owned_deletion_capability` | Same borrowed form |
| `CanonicalRecoveryPayloadV1::into_bytes` | `Zeroizing<Vec<u8>>`, protected ownership transfer |
| `CanonicalRecoveryPayloadV2::into_bytes` | Same protected transfer |
| `dm_text_authorization_statement` | Preallocated `Zeroizing<Vec<u8>>` containing the exact unchanged statement |

Endpoint recovery import explicitly guards necessary capability copies. Export
selection guards its optional capability temporaries. `DmTextEventV1` now owns
its body in `Zeroizing<String>`, including ordinary/default builds, clones and
the borrowed-codec `to_event()` conversion. Its public constructor guards the
supplied body before returning a bounds/signature-shape error. No raw signer,
key, account authority, carrier or production constructor is added.

The dependency versions are unchanged. Recovery-wire adds an edge to the already
locked `zeroize`; endpoint makes its existing edge nonoptional so default DM
ownership is protected too. This is not a new crypto provider or primitive.

## Open dependency finding: malformed decrypted pickle

The exact pinned Vodozemac 0.10.0 source, `src/utilities/mod.rs`, implements
`unpickle` by decrypting into an ordinary `Vec`, parsing with
`serde_json::from_slice(&plaintext)?`, and only then calling `plaintext.zeroize()`.
If decrypted JSON parsing returns an error, that explicit wipe is bypassed.
Successful parsing does wipe the buffer. `AccountPickle::from_encrypted` and
`SessionPickle::from_encrypted` use this shared helper. Endpoint first-device,
recovered-device, pending-target and ratchet restoration must therefore not be
described as completely erasing all dependency-created plaintext on failure.

This is a confirmed source-level cleanup gap, not a demonstrated remote exploit
or observation of released memory. No registry source, dependency package,
upstream service or lockfile version was patched. It remains unresolved; a
reviewed dependency remedy and regression covering the actual malformed-input
destruction path are required before claiming complete cleanup. Catching or
mapping the returned error in the endpoint does not erase the dependency's
already released allocation. A successful unlock test does not cover this path.

## Evidence and limits

Six private wire ownership/type-contract tests, six public payload API tests,
and three endpoint lifetime tests cover guard types, borrowed access, clone
independence, explicit clearing of live buffers, constructor refusals, exact
preallocation and redacted diagnostics. Two endpoint tests also run without
the integration-evidence feature. Tests do not dereference freed memory or add
an unsafe allocator instrument. The initial private fixtures used an invalid
public-key encoding; primary corrected them to derive a real public key without
changing validation. They then passed.

The codec signatures and published positive/negative vectors remain compatible;
the Rust ownership API is deliberately stronger and source consumers may need
to borrow returned buffers or explicitly preserve their zeroizing owner.
See [current verification](../TESTING.md#recovery-plaintext-ownership-2026-09-08).
Prior SSH artifacts establish their exact earlier runtime, not native execution
of these updated buffers. No fresh SSH/graphical/physical-memory acceptance is
claimed for this batch.

Explicit caller copies, serialization inside dependencies, compiler-generated
stack/register copies, allocator history before ownership transfer, process
abort/kill, swap/core dumps and physical memory/storage remain outside these
tests. `Zeroizing` is not a confidential logging wrapper: callers must never
format extracted plaintext or capabilities into logs. No complete temporary-
plaintext audit, key/data physical separation, native OS acceptance, independent
review or production promotion follows from these corrections.

The separate [owned outbound model join](../FIRST_DEVICE_LIFECYCLE_EVIDENCE.md#owned-outbound-model-join--2026-09-08)
now uses restored first/ordinary roles and pinned strong contact history. Its
bounded internal scan authenticates retained ratchets, rejects uncertain state,
and preserves the atomic message/ratchet/replay/outbox transaction. No live
account, signer or session escapes this synchronous model operation. This adds
neither native owner integration nor a scalable production restart index, and
it does not resolve the dependency cleanup finding above.
Receive application and its atomic inbox/acknowledgement transaction remain open.
