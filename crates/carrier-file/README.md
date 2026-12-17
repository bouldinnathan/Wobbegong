# Wobbegong sealed file carrier

This crate encodes and decodes deterministic, bounded file bundles containing
only v1 sealed carrier submissions. An endpoint-side HMAC-SHA-256 manifest
authenticates the complete bundle; its separately transferred high-entropy key
is never written into the bundle or passed to `FileBundleAdapter`. Successful
decoding produces an unforgeable-in-safe-code `AuthenticatedBundleEntries`
value that the adapter can import. Import is idempotent by random durable
operation id and exact bytes. Reusing an operation id for different bytes fails
closed.

`export_selected` reads a bounded, explicit, ordered outbox selection without
changing receipt evidence. `stage_untrusted_inbound` is a separate keyless
worker ingress for canonical sealed candidates: it **does not** construct an
`AuthenticatedBundleEntries` permit or authenticate a bundle/message. It checks
current expiry and stages each batch atomically, with exact-duplicate/collision
tracking shared with authenticated import. Endpoint authentication remains
mandatory after carrier receive. A hostile worker cannot authorize a message.

`receive_selected` retrieves exact inbound operation IDs, including entries
beyond the first receive batch. It requires one to 128 strictly ordered unique
IDs, all present and unexpired. It neither consumes entries nor creates outbound
receipts; a missing or expired member refuses the whole selection. The private
worker IPC applies its smaller eight-entry bound.

The existing `WBGF` HMAC format is a contract format, **not registered schema 14**.
It is authenticated, not an encryption layer for the exposed opaque routing
metadata; its contained envelopes must already be sealed. It supplies neither
encrypted bootstrap/key transfer nor filesystem safety/durability. The worker
extension has a smaller eight-entry bound; splitting a larger bundle into
requests does not make those requests one atomic import transaction.

The adapter is a contract implementation and physical interchange format. Its
in-process queue is not a durable production repository. A file handoff can be
marked irreversible, after which cancellation reports `TooLateIrreversible`.
