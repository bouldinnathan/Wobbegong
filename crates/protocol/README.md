# Ciphertext carrier admission

`wobbegong-protocol` exposes only bounded opaque ciphertext envelopes. It does
not encrypt content, interpret semantic events, or authorize an open proxy.

Carrier admission is deliberately two phase:

1. A mandatory verifier authenticates the complete canonical envelope without
   consuming capability or rate budget. It returns a fixed-width durable claim
   ID and an authenticated effective peer/operator scope.
2. The replay window checks the path/epoch/sequence globally, then checks its
   global and per-scope retained-state quotas. Replay and full-window failures
   stop here and never call the consuming hook.
3. A bounded pending record is staged before the verifier idempotently commits
   the exact canonical claim. A fresh or exact prepared/ambiguous commit is
   promoted to accepted replay state. Definitive rejection releases the slot.
   Ambiguous outcomes retain the pending claim and quota fail closed.

Replay identity is global rather than scope-relative, so remapping the same
path/epoch/sequence to another alias or scope cannot make it fresh. A pending
retry must match the entire retained claim, scope, envelope, and expiry.
`AlreadyCommittedExact` is accepted only for a locally retained prepared or
ambiguous claim. If an empty/replaced window sees that result without the local
phase record, it quarantines the claim for durable reconciliation instead of
delivering the envelope.

`ReplayWindow` is currently in memory. Production must journal the pending
stage before the external commit, journal accepted promotion before delivery,
and rebuild accepted records, pending phases, expirations, and scope counts
after restart. Otherwise admission must remain disabled until an authenticated
new path epoch fences every old envelope. Reopening an empty window is not
recovery, even when the external claim store retained tombstones.

The crate also applies hard frame/envelope/proof limits, a five-minute protocol
ceiling on sender clock lead, expiry-indexed pruning, and deployment-configured
global and effective-scope replay quotas. Endpoint cryptography, durable claim
storage, anti-amplification, connection/CPU/queue limits, and path-epoch
authority remain integrating-system responsibilities.
