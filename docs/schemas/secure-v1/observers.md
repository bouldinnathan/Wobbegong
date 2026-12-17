# Secure Text v1 observer disclosure

The table describes existing object visibility, including standalone schema14.
The new schema30 file composition instead exposes only schema/profile, a fresh
random bundle handle, coarse expiry, public encapsulation and ciphertext size
and timing. Its schema31 payload encrypts route handles, operation IDs and
inner envelopes, including their order and individual headers. There is no
whole-package padding: total length may reveal envelope count or size classes
despite those fields not being cleartext. It does not hide courier/network
metadata or all correlations, and supplies no sender identity or anonymity.
Schema14's earlier visibility classification is unchanged; it is not an allowed
plaintext fallback for schema30. No route keys, operation IDs, package bytes or
bundle handles belong in discovery or logs.

| Object or field | Endpoint while unlocked | Verified contact endpoint | Carrier or carrier host | Physical bundle holder | Passive direct-path observer |
| --- | --- | --- | --- | --- | --- |
| Identity/recovery/device objects | Required bounded view | Required after verification | Never | Never | Never |
| DM text/ack/delete logical event | Plaintext needed for authorized effect | Plaintext after endpoint decryption | Never | Never | Never |
| Olm/MLS native bytes | Opaque protocol state | Opaque ciphertext/protocol state | Only if nested as sealed ciphertext | Only inside sealed envelope | Ciphertext length/timing only |
| Encrypted route bundle | Decrypted only in endpoint core | Not ordinarily exposed | Never | Never | Ciphertext length/timing only |
| Recovery QR offer | Target/source ceremony only; public role credential plus random one-use key/challenge/store commitment and expiry | Only when acting as the recovery source | Never | Never | QR shoulder-surfing only; no account identity is asserted |
| Recovery selection/payload/contact histories/capabilities | Plaintext only inside the unlocked recovery operation | Target only after recovery HPKE authentication | Never | Never | Ciphertext length/timing only |
| Recovery transfer-chunk header | Visible before path wrapping; contains only claim, chunk counters/digest, one-use key/challenge/store commitment, expiry, and HPKE encapsulation | Visible to the target ceremony | Never after required path wrapping | Only inside a sealed carrier envelope | Ciphertext length/timing only |
| Carrier schema/profile | Visible | Visible | Visible | Visible | Visible when transport framing exposes it |
| Schema-23 fixed-profile frame, encapsulation and ciphertext | Required endpoint parsing | Only on its scoped path | Visible as opaque path ciphertext/container | Inside carrier envelope | Ciphertext/container length and timing when exposed by transport |
| Schema-24 Olm type and native byte-string length | After path decryption | Recipient endpoint only | Never outside required path encryption | Only inside path ciphertext | Ciphertext length/timing only |
| `Standard` lane value and expiry bucket | Visible | Visible | Visible | Visible | Visible when transport framing exposes it |
| Random route/reassembly/bundle handle | Visible | Not identity authority | Visible on its scoped path/bundle | Visible | Visible when transport framing exposes it |
| Padded envelope length/class | Visible | Visible | Visible | Visible | Visible |
| IP address and timing | OS/network observable | OS/network observable | Direct carrier observable | Courier-dependent | Observable |

Schema6 invites expose root/material/expiry/direction/signature only in the
explicit private verification ceremony. Schema29 prekeys expose public identity,
device/manifest/Olm/one-time-key fields to the recipient endpoint only under
required encryption. Neither object belongs in discovery or logs; public does
not mean permission to broadcast it or send it over an unencrypted carrier.

Random handles are not portable identity, contact, room, message, or deletion
identifiers. They rotate by route/bundle scope and never enter discovery logs.
Padding hides exact length only within a class. Secure Text v1 does not claim to
hide direct-path IP addresses, timing, size class, expiry bucket, or all social
graph information.

Schemas 25/26 contain public identity/history and two authorization proofs,
with the same verified-contact observer classification as other identity
objects. They are not carrier-visible or discovery records; they must remain
inside the endpoint/path encryption boundary when transported. Public signing
projections and redacted diagnostics are not authority to log these objects.

Schema-27 payloads and schema-28 chunks preserve the recovery
observer boundaries above; new schema/profile IDs are not permission to expose
histories, account roots or selected content outside recovery/path encryption.
Diagnostics contain stable bounded error codes and short redacted local
references only. They exclude messages, keys, state paths, capabilities,
tokens, query strings, raw route bundles, raw ciphertext, and stable semantic
identifiers.
