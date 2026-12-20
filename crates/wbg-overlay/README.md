# `wbg-overlay`

Veilid-inspired opaque `SealedEnvelope` overlay transport, concentric multi-hop
`SafetyRoute` and `PrivateRoute` onion routing, sealed bootstrap discovery,
blind relay forwarding, and `AppMessage` / `AppCall` RPC:

- **Fixed-Bucket Wire Contract (`ENVELOPE_BUCKETS`)**: Socket ingress accepts
  ONLY bucket-padded `WBG0` `SealedEnvelope` frames (`[1024, 4096, 16384, 65536, 131072]`
  bytes). The `131072` (128 KiB) bucket carries a full 64 KiB encrypted media chunk
  plus RPC and onion metadata without fragmentation on direct hops (and falls back
  to bounded end-to-end envelope fragmentation only when concentric multi-hop
  relays push an oversized packet past 128 KiB).
- **Hard Ingress Security Gate**: Framed TCP and optional `quinn` QUIC readers
  immediately drop and disconnect any stream whose length is not in
  `ENVELOPE_BUCKETS`, whose magic is not `"WBG0"`, or whose outer AEAD
  authentication fails during ordinary ingress. A negotiated mailbox window
  reads bounded opaque entries and discards frames that fail endpoint
  authentication.
- **Sealed Bootstrap Discovery & Relay Mesh Gossip**: `connect_peer("host:port")`
  exchanges bucket-sized `WBG0` `SealedEnvelope`s sealed under
  `BLAKE3::derive_key("wbg.v0.bootstrap-hello", b"WBG0")` and a one-shot
  ephemeral `X25519` reply key. The responder proves possession of the hop key
  it advertises, binding the proof to all reply fields. The hello key is public
  and does not authenticate a caller. Every framed payload remains a
  `SealedEnvelope`. Replies can gossip up to 16 `relay_capable` peers via
  `BootstrapReply::known_relays` and live `discover_mesh_relays()`.
  Older WBG0 peers without the reply proof are refused; update both sides of
  an experimental connection together.
- **Persistent Disk-Backed Tunnel Mailboxes & Reconnect Epochs**: Optional
  `OverlayConfig::mailbox_dir` (`0700` dir, `0600` per-hop files on Unix) persists
  opaque `SealedEnvelope` wire bytes (`512` frames/hop, `64 MiB` total ceiling,
  FIFO eviction) across relay restarts with zero plaintext on disk, while
  `subscribe_tunnel_binds()` notifies NAT clients on every verified `TunnelBind`
  acknowledgement. The proof covers the relay's 30-second, single-use stream
  challenge and the client's acknowledgement nonce. Peers that negotiate
  mailbox receipts keep the queued batch in the mailbox until a tunnel-bound
  receipt arrives. Interrupted batches can be transferred again.
- **Inbound connection limits**: TCP and optional QUIC share a 256-connection
  default limit, including loopback. Each non-loopback source address also
  has a 64-connection default limit. Accepted streams use a frame rate cap.
  At a frame boundary, an unbound ingress stream closes after eight idle
  seconds by default. Bound ingress tunnels allow 60 seconds for traffic or
  keepalives before releasing the slot. The limiter logs no IP addresses.
- **Forwarding bounds**: An opaque forward can target a tunnel handle or the
  numeric address and key of an authenticated outbound relay tunnel or a
  [locally approved incoming router link](../../docs/ROUTER_LINKS.md).
  The latter requires a relay announcement bound to the current stream's
  single-use challenge and a tunnel bind from the same key. A NAT address
  mismatch never grants permission to dial or gossip that address. Relay
  forwards reuse that tunnel. Each node admits up to 64 forwarding jobs across
  mailbox work and the live relay writers. These guards count refusals without
  logging destinations.
- **RPC response path**: The default replies on the request stream with
  an ephemeral return key. Out-of-stream reply routes require an explicit
  low-level configuration opt-in, which the daemon leaves off.
- **Zero Sensitive Logging**: `Debug` implementations redact keys, route hops,
  `route_id`s, filesystem paths, identities, capabilities, and application payloads.

See [`../../docs/WBG_E2E_SPEC.md`](../../docs/WBG_E2E_SPEC.md).
