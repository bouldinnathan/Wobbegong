# Experimental Linux `ClientCoreApi` boundary

This workspace crate is a local, deterministic model of the logical Rust
boundary proposed by ADR 0013. It exists only to start the Linux-desktop spike
with one reviewable prerequisite. It is not a stable API, FFI/IPC projection,
desktop client, framework choice, production core, or platform-support claim.

The fixture performs no network or operating-system I/O and has no dependency
outside the Rust standard library. It creates only synthetic profiles, rooms,
timeline items, searches, composer previews, attachment metadata, external
actions, request state, and privacy-safe diagnostics. It accepts no identity
keys, recovery material, user identity, peer address, arbitrary conversation
body, file path, executable work, or economic value.

Both independent moratoria remain active:

- the **crypto-economic moratorium** prohibits live or transferable credits,
  tokens, wallets, rewards, bids, auctions, settlement, and cash paths; and
- the **workload-safety moratorium** prohibits external anonymous jobs,
  requester-supplied or arbitrary code, private AI work, training, and
  fine-tuning.

Contribution settings are explanatory and permanently disabled in this model.
No administrator flag, fixture state, or public method can lift either
moratorium.

The nondefault `response-lifetime-evidence` feature adds a separate synthetic
request-view owner: at most eight delayed snapshots, one-use opaque leases,
five-second maximum lifetime, explicit invalidation/close and core-state recheck.
It is not part of logical API 1.0 or stdio v1/v2/v3 and changes no default caller.
No native event, real GUI, secret, transport or authorization is connected.
See the [proposed command/view contract](../../docs/CLIENT_COMMAND_VIEW_CONTRACT.md)
for precise ownership, limitations and remaining Step 09 work.

```sh
cargo test -p wobbegong-client-core-api --locked --offline \
  --features response-lifetime-evidence
```

Run its targeted checks from the repository root:

```sh
cargo fmt -p wobbegong-client-core-api -- --check
cargo test -p wobbegong-client-core-api --locked
cargo clippy -p wobbegong-client-core-api --all-targets --locked -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc -p wobbegong-client-core-api --no-deps --locked
```

## Synthetic comparison call controls

The nondefault `candidate-media-evidence` feature adds core-owned fixed call
controls for the comparison trace. Each existing session owns at most one call
(eight sessions maximum). Start defaults to muted audio, no preview and the
fixed built-in device label. Mute, deafen, preview indication, device selection
and hangup recheck the owning core, session and profile lock on every call.
Lock clears all calls for that profile; close retires the session. Unlock or
slot reuse cannot revive an old call handle. Checked call sequences never wrap.

Only enums and a small owned view cross this Rust seam. There is no native
device enumeration/open, microphone/camera capture, frame buffer, peer or media
transport, screen selection, portal request, or permission grant. A preview flag
allows a candidate to show its fixed synthetic test pattern only. GUI rendering,
wire adapters, native portals and the full six-section trace remain unfinished.
This feature does not change logical API 1.0 or frozen stdio versions 1–4.

```sh
cargo test --locked --offline -p wobbegong-client-core-api --all-features
```
