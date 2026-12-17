# Native lifecycle view subscription contract

Status: implemented **internal evidence-only Rust seam**, 2026-09-07. This is a
prerequisite for [Step 09](IMPLEMENTATION_STEPS.md#09--freeze-the-clientcore-commands-and-views),
not the complete/frozen `ClientCoreApiV1`, an FFI layout, serialized protocol,
production authorization, rendered GUI or native desktop acceptance result.

The surface exists only in the secure endpoint's nondefault
`native-linux-integration-evidence` feature on Linux. Existing synthetic
`ClientCoreApi` 1.0, stdio v1/v2/v3, GUI testing APIs and launchers are unchanged.
No secure operation is routed through those plaintext/synthetic boundaries.

## Operations and ownership

`NativeLifecycleControllerV1::subscribe_state()` returns a non-cloneable
`NativeLifecycleSubscriptionV1`. At most eight subscriptions are active per
controller; exhausted capacity returns `NativeLifecycleSubscriptionErrorV1::Capacity`.
A stopped controller/source returns `Stopped`. The controller allocates no
new task, callback, listener, file or keyring access to subscribe.

`subscription.next().await` yields an owned `NativeLifecycleViewV1`:

| Field accessor | Meaning |
| --- | --- |
| `state()` | Last conservative `Locked`, `Unlocking`, `Unlocked`, `Unavailable` or `Fenced` projection; never authority or a live custody check |
| `sequence()` | Contiguous delivered-view counter starting at one, local to this subscription; not an OS event count or comparable across subscriptions/restarts |
| `is_terminal()` | Final view: clear/detach; all later calls immediately return `None` |

There is no public view constructor or mutable view field. Debug output is
fixed/redacted. No identity, private key, content, storage handle, path, native
OS identifier, backend diagnostic, timestamp or caller text is included.
The Rust values must not be treated as stable foreign layouts or copied into
an unreviewed IPC projection.

The first `next` immediately samples current state. Later calls wait for either
the controller's published state, trusted observation changes, source loss or
controller destruction. Drop releases the subscription slot; the terminal
notification also releases it. Subscriptions hold no command sender or trusted
observation writer and cannot keep their controller alive. Controller drop
closes a separate lifetime channel immediately, even if its `LocalSet` is not
currently driven. This notification is not proof that deferred task destruction
or memory erasure has completed.

Cancellation of a pending `next` consumes no notification or sequence. Once a
call returns its view, delivery is complete; there is no acknowledgement/replay
queue. A consumer that discards a returned view must independently clear its
surface. Sequence exhaustion reserves the final `u64::MAX` notification for
terminal unavailable/fenced state rather than wrapping into a fresh sequence.

## Conservative invalidation, not an event history

Every delivered view invalidates older shell-owned sensitive projections,
**including another `Unlocked` view**. The watch mechanism stores only current
values; slow readers do not build a queue, block core transitions or preserve
all intermediate states. A lock/active cycle may coalesce. The controller's
existing observation revision still forces a locked projection until its owner
has processed the revocation, and same-state publications still notify readers.

Fenced state takes precedence. Otherwise a missing source/owner or explicit
source loss yields terminal `Unavailable`; a mismatched observation revision
yields `Locked`. The controller's existing `state()` uses the same projection
rules. Subscribing, waiting, receiving and dropping never unlock, revive a
stopped owner, or extend its idle deadline.

A future reviewed bridge must clear message/search/composer/attachment and
accessibility projections on invalidation and on its own disconnect, parse
error or timeout. It may show an empty unlocked shell, but must independently
reauthorize every requested content/identity operation in the core. A view or
sequence is not permission, a request handle, a receipt, proof of trusted user
activity, or evidence of key destruction. A historical view remains stale even
if another subscription happens to have the same numeric sequence.

No UI implementation is added here. In particular, this does not solve response
generation binding, authenticated IPC, asynchronous request cancellation,
secure rendered-content ownership, process death while a shell is frozen, or
the rest of the client command contract. Busy states and every internal
operation transition are not promised by this latest-state subscription.

The 2026-09-09 [contact lifecycle batch](TESTING.md#contact-lifecycle-and-buffered-replies-2026-09-09)
separately strengthens native command reply consumption. Successful replies
waiting in the internal oneshot now require the same observation revision and
revocation epoch, live source/owner, current unexpired idle deadline and less
than 30 seconds since admission when the caller resumes. This does not make a
subscription sequence authoritative, retract bytes already returned, or wire
native results into any GUI. Continue clearing retained invite/contact/content
views on every invalidation; a previously returned value may already be stale.

Consumer ordering, in pseudocode (the rendering functions are not implemented
by this API):

```text
subscription = controller.subscribe_state()
while view = await subscription.next():
    clear_older_owned_sensitive_views()
    show_content_free_status(view.state())
    if view.is_terminal(): break
clear_older_owned_sensitive_views()  # also on local error/disconnect
```

## Verification and remaining integration

```sh
cargo test --locked --offline -p wobbegong-secure-endpoint \
  --features native-linux-integration-evidence --lib lifecycle
cargo test --locked --offline -p wobbegong-secure-endpoint \
  --features native-linux-integration-evidence --test native_lifecycle_view
```

Tests cover initial snapshots, observation coalescing, per-controller capacity,
concurrent admission/drop, cancelled waits, terminal fusion, sequence exhaustion,
redacted diagnostics and controller destruction without driving its owner.
Private tests use the existing in-memory real-role fixture to verify revocation
and that subscribers do not extend idle authorization. This is not a native
keyring, native graphical-session, independent-review or GUI rendering claim.

The existing private login1 bus fixture also verifies subscription invalidation
across synthetic sleep/resume and guard/controller loss:

```sh
WOBBEGONG_RUN_LOGIND_FIXTURE_TEST=1 cargo test --locked --offline \
  -p wobbegong-secure-endpoint --features native-linux-integration-evidence \
  --lib logind::fixture_tests -- --test-threads=1
```

All seven private-bus/FD fixture tests executed successfully in the approved
local run, including the two extended notification paths. The fixture never
uses an ambient bus, opens a keyring, or actually locks/suspends the OS. See
[the dated evidence](NATIVE_CUSTODY_EVIDENCE.md#native-lifecycle-view-notifications--2026-09-07)
for regression scope and limitations.

Next, review the [proposed command/view and response-lifetime contract](CLIENT_COMMAND_VIEW_CONTRACT.md)
and its separate opt-in synthetic owner fixture, then implement the missing
bridge and identical candidate traces. No native subscription join exists yet. Secure GUI projection still
waits for reviewed core integration under [ADR 0013](adrs/0013-linux-desktop-client-and-ffi-strategy.md).
Step 04 and the full product remain open; Step 05 and production stay disabled.
