# Explicit encrypted renderer-startup protocol v1

Status: nondefault candidate syntax and actual Linux TLS/private-pipe protocol
implementation, with explicit supervised attachment, GUI-entry, standard-GTK
surface and native-driver adapters. Integration verification is scoped below;
this is not installed-launcher, fresh-human or production evidence.

The selected first Linux release route remains standard GTK on an explicitly
trusted logged-in Wayland desktop. This exchange neither authenticates that
compositor nor revives the deferred custom-GTK/exact-FD provider as a prerequisite.
It replaces no existing native policy. The encrypted composition uses no marker
or in-process notification as startup input; those remain explicit legacy paths.

## Selection and exact syntax

Contract feature `renderer-startup-evidence` implies existing response/command
syntax; session feature `linux-renderer-startup-evidence` implies the existing
Linux protocol owner and this contract feature. Both defaults remain empty.
Existing command-v1, response-v1, control-v1, bootstrap, TLS material/profile,
and legacy protocol-hello bytes remain unchanged. Only the explicit new protocol
constructors select this suite. There is no negotiation or fallback.

All maps use canonical definite CBOR with ascending integer keys, shortest
encodings and exact lengths. Domains are ASCII **byte strings**, not text strings.
Each attachment is a nonzero 16-byte string, matched to the same live TLS owner.
No display name, socket path, PID, reference, content, key or arbitrary payload
is carried. Never publish or log attachment or record bytes.

```text
Renderer protocol hello (75 bytes, on each actual encrypted lane):
{0: b"org.wobbegong.secure-client.renderer-protocol",
 1: 1, 2: attachment, 3: role, 4: lane, 5: 1}
role = 1 (Core) | 2 (GUI); lane = 1 (control) | 2 (data).
Key 5 selects command/response/control-v1 plus this startup exchange.

Renderer startup record (70 bytes, encrypted control lane only):
{0: b"org.wobbegong.secure-client.renderer-startup",
 1: 1, 2: attachment, 3: kind}
kind = 1 (Report, GUI -> Core) | 2 (Accepted, Core -> GUI).
```

Both peer hellos must match the exact attachment, opposite role and actual lane;
both local hello outputs must drain. Mixed new/legacy hellos refuse. The codec
rejects unknown selectors, unknown/missing/duplicate/unordered keys, wrong domain,
version or suite, trailing bytes, nonminimal/tagged/indefinite encodings and
invalid scopes. Caller decode maxima must be in 1..=1024 and cannot raise the
hard ceiling. Decoding borrows the input; encoding preflights short outputs
without writing and leaves unused tails untouched. Debug output is redacted.

Parsing produces only `UntrustedRendererProtocolHelloV1` or
`UntrustedRendererStartupV1`, never an authority token. Syntax cannot authenticate
the peer, a renderer or a human. Existing opaque response syntax errors are reused.

## Checked state and public API

The explicit `LinuxProtocolOwnerV1` constructors are
`core_with_renderer_startup` and `gui_with_renderer_startup`.
They select the new mode before the owner is exposed or any hello progresses.
The existing operation guard owns both encrypted lanes and closes on errors,
uncertain ownership, elapsed original deadlines or unwinding.

```text
Both-lane hello completion
  -> GUI checks actual public renderer, then report_renderer_setup()
  -> Core observes renderer_setup_received()
  -> enclosing supervisor checks current ownership/lifecycle
  -> Core accept_renderer_setup() queues acceptance
  -> Core completion after checked control-output drain
  -> GUI completion after checked acceptance consumption
```

`is_renderer_transport_ready()` permits only public setup. `is_ready()` remains
false and application queue APIs return NotReady until that owner's completion.
Incoming application callbacks do not run during pending startup. Setup uses the
ordinary bounded control queue, not the reserved invalidation slot, and consumes
no command/control number. Backpressure retains the same state and attempt.
`renderer_setup_accepted()` is a checked local observation, not transferable
authority. None of these APIs accepts a caller-supplied attachment or payload.
Wrong-role/mode calls and repeated successful queue attempts close; NotReady and
Backpressure may be retried under the original clock.

The existing protocol clock starts at construction. TLS, both hellos, the report
and acceptance all share that original five-second BOOTTIME deadline; phases and
retries do not renew it. Core completion retires it only after checked acceptance
output drainage; GUI completion retires it only after checked consumption.
GUI consumption also requires its own Report output fully drained; a premature
acceptance from a dishonest authenticated peer closes instead of retiring time.
Time-namespace/process/transport checks continue afterward. An enclosing launcher
must separately retain its earlier original child/bootstrap deadline.

Pending input is interpreted only as the expected directional startup record.
Unexpected or stale scope, wrong lane/kind, malformed syntax, pending duplicates
and application input observed while startup is still pending refuse and close.
After local completion, startup records cannot decode as ordinary application
records; replay refuses when input consumption reaches it. Merely polling a
completed protocol does not parse all queued ordinary input. Independent lanes
do not establish a global sender timeline, and local write completion is not peer
consumption or continued renderer liveness.

## Limits and next integration

The authenticated peer may lie about renderer setup. This lower-level owner has
no GTK window, actual child PID, artifact selection or native source. The trusted
renderer must check the same owned surface/display around reentrant callbacks;
the native supervisor must check the exact child and current source around
acceptance, retaining the original bootstrap deadline and cleanup owner. No
generic boolean, fixture marker or caller-selected identity can replace those
checks in the adapter.

The attachment and GUI peer now have separately selected adapter methods under
the existing renderer feature. The GTK/native adapters below are also explicitly
selected; original constructors and the one-use in-process startup rendezvous
retain their prior path. No feature edge silently switches them. Installed
artifact/profile/desktop selection, fresh operation-bound human authentication,
private-output fencing and qualified review remain unfinished.
No private view, unlock, keyring access, production carrier send or update
execution authority is enabled. The local plaintext prototype is untouched.

## Explicit session adapters

`LinuxClientAttachmentV1::require_peer_renderer_startup` selects the new suite
only while the owned child attachment is unstarted. Mixing legacy deferral,
duplicate selection or selection after progress refuses and requests child stop.
`peer_renderer_setup_received` drives only pending bootstrap/protocol work;
after acceptance queueing it returns false rather than running application work.
That false result is not a liveness or native-state receipt: the enclosing driver
must continue its separately fenced normal poll. `accept_peer_renderer_setup`
accepts no caller identity, bytes or completion flag. The original outer clock
remains armed through actual output drainage and core creation, not just queueing.

`LinuxGuiPeerV1` exposes explicit empty-environment and trusted-desktop entry
constructors with `_with_renderer_startup` suffixes. They retain the same
single-use bootstrap/parent/descriptor checks and original GUI clock.
`renderer_transport_ready` is distinct from application-ready `Encrypted`.
`require_renderer_startup_mode` checks explicit, still-unreported ownership for
an adopting surface; `report_renderer_setup` records a successful queue once.
Neither method inspects a window. The GTK owner below verifies its own exact
public mapping before reporting and retains that same peer through acceptance.

Actual own-build children exercise both ordinary and confined launches, encrypted
diagnostics/receipts, mixed-suite refusal and original parent deadline retention.
This does not join the new suite to login1, GTK or installed artifact selection.
See [session adapter evidence](TESTING.md#supervised-renderer-session-adapters-2026-09-13).

## Explicit standard-GTK and native composition

GTK feature `linux-gtk-renderer-startup-evidence` adds
`GtkProfileSurfaceV1::new_with_renderer_startup`. It consumes an explicit,
still-unreported peer. Both the five-millisecond cooperative timer and
`poll_mapping` run the same owned-surface check: drive bounded peer work, repaint
without holding a model borrow, then recheck peer lifetime, selected/default
display and the exact mapped window's live GDK surface before queueing Report.
Backpressure retains Pending; only successful queueing latches Reported. Mapping
is public setup, not Accepted; profile controls stay disabled until acceptance.
Reentrant display or storage loss clears the fixed projection synchronously.
Legacy mapping also checks fresh peer lifetime after repaint, not cached state.

Endpoint feature `native-linux-renderer-startup-evidence` adds
`NativeProfileSupervisorV1::run_with_peer_renderer_startup` and
`NativeLogindGuardV1::drive_owned_attachment_with_peer_renderer_startup`.
The existing continuous child/source owner selects peer mode before bootstrap;
Report observation and acceptance are bracketed by the current native binding,
exact-child and selected-profile checks, including outstanding membership-query
deadlines. Accepted queueing is not completion: ordinary attachment polling must
observe checked output drainage and core construction under the original clock.
Core-first cancellation and retained cleanup ownership remain unchanged.

The source-only profile runner's `--encrypted-startup` selects matching features
for its own child and native fixture. Without it, the legacy rendezvous remains.
In the new mode `profile-mapped`/`profile-start` only sequence later fixture
actions; the driver never consumes a marker or caller notification as Report.
The synthetic `poll-reentrant-storage-loss` case revokes the owned pool during
repainting without closing GTK or dispatching another timer. Its distinct empty
witness cannot substitute for native execution or any other case's evidence.
It tests synchronous storage loss, not a callback crossing an elapsed deadline.
See [current composition evidence](TESTING.md#encrypted-gtknative-renderer-composition-2026-09-13)
for exact executed selections and remaining limits.

See [testing](TESTING.md#encrypted-renderer-startup-protocol-2026-09-13) for exact
commands and evidence; tests are not formal verification or security certification.
