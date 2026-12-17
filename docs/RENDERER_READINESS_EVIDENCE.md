# Renderer readiness evidence inventory

This is a 2026-09-13 source inventory, not a Spark-model execution claim, native acceptance,
security review, or production-readiness decision. The selected route remains
standard GTK on an explicitly trusted logged-in desktop.

| Layer | Current source-backed state | Evidence boundary |
| --- | --- | --- |
| Encrypted protocol | The opt-in contract defines both-lane renderer hello and fixed Report/Accepted records ([contract](../crates/secure-client-contract/src/renderer_startup.rs)). Session methods `report_renderer_setup`, `renderer_setup_received`, `accept_renderer_setup`, and `renderer_setup_accepted` implement checked queue/drain ordering ([session](../crates/secure-client-session/src/renderer_startup.rs)). | The dated 15-test protocol evidence is recorded in [TESTING](TESTING.md#encrypted-renderer-startup-protocol-2026-09-13); it proves protocol behavior, not a GTK window. |
| Attachment/GUI adapters | `LinuxClientAttachmentV1::require_peer_renderer_startup`, `peer_renderer_setup_received`, and `accept_peer_renderer_setup` select the explicit peer mode ([attachment adapter](../crates/secure-client-session/src/attachment_renderer.rs)). `LinuxGuiPeerV1` supplies `require_renderer_startup_mode`, transport readiness, and one setup report ([GUI adapter](../crates/secure-client-session/src/gui_renderer.rs)). | The six-child/session adapter evidence is linked from [TESTING](TESTING.md#supervised-renderer-session-adapters-2026-09-13). These adapters do not observe a GTK window. |
| Current GTK/native composition | `GtkProfileSurfaceV1::new_with_renderer_startup` uses post-paint `poll_surface` checks of the exact window/display ([surface](../crates/secure-client-gtk-control/src/profile_surface.rs)); `Profiles::mapped` queues the peer's encrypted Report ([model](../crates/secure-client-gtk-control/src/profiles.rs)). The native driver observes and accepts that Report under child/source checks. | Eight local native new-suite cases passed; see [exact current evidence](TESTING.md#encrypted-gtknative-renderer-composition-2026-09-13). This is not the legacy notification bridge, installed-launcher acceptance or compositor/physical-pixel proof. |
| Legacy in-process bridge | `NativeRendererStartupRequestV1::channel` creates the request/receiver. Checked `RendererStartup::encrypted` issues a notification; `report_complete` queues completion; `before_protocol` observes it; a later checked `encrypted` transition permits driver completion ([legacy rendezvous](../crates/secure-endpoint/src/integration_evidence/native_logind/renderer_startup.rs)). | This separate legacy bridge is not evidence for the encrypted peer-startup suite. Queueing is not acceptance; `Automatic` is a separate mode, not a transition into `Requested`. |

## Current supervision seam

The explicit new `NativeProfileSupervisorV1::run_with_peer_renderer_startup`
and `NativeLogindGuardV1::drive_owned_attachment_with_peer_renderer_startup`
select `PeerPending` in the same owned [driver](../crates/secure-endpoint/src/integration_evidence/native_logind/client.rs).
It checks the child, source revision/epoch, membership-query deadline and selected
profile around Report observation/acceptance. Queueing Accepted does not complete
startup: actual `Encrypted` progress follows checked output drain/core construction.
Original startup clocks remain armed until checked completion; supervision continues
afterward. No notification, marker or caller boolean substitutes for Report here.

In the [profile fixture](../crates/secure-endpoint/src/integration_evidence/native_logind/gtk_profile_tests.rs),
legacy mode keeps the same driver polled while waiting for its notification and
`profile-mapped`, then calls `report_complete`, waits for `renderer_completed`,
and writes `profile-start`. New mode omits that bridge: it waits for checked
`renderer_completed` and the child's mapped/accepted-controls witness before
`profile-start`. Markers only sequence the test script in the new mode.
See the [profile-script sequence](GTK_PROFILE_SCRIPT_SEQUENCE.md) for later actions.

The legacy [native startup tests](../crates/secure-endpoint/src/integration_evidence/native_logind/renderer_startup_tests.rs)
include these exact functions:

- `requester_loss_before_poll_and_during_initial_membership_refuses`
- `unpolled_joined_driver_drop_revokes_without_notification`
- `notification_loss_before_or_after_buffering_revokes`
- `late_or_lifecycle_stale_queued_completion_is_not_consumed`
- `manually_deferred_or_progressed_attachment_is_rejected`
- `reported_startup_remains_supervised_past_original_deadline`
- `completed_startup_does_not_bypass_held_later_membership_fault`

The separate legacy GTK test is `actual_mapped_renderer_startup_remains_lifecycle_supervised`
([source](../crates/secure-endpoint/src/integration_evidence/native_logind/renderer_startup_gtk_tests.rs)).
Their dated execution is recorded under [renderer startup lifecycle join](TESTING.md#renderer-startup-lifecycle-join-2026-09-10),
not rerun for this inventory. Timely completion followed by later supervised
progress is not acceptance of a late report or new-suite GTK acceptance.

The concrete gap after the scoped composition cases is installed artifact,
profile/desktop selection and attachment-bound readiness, fresh-human
authentication, private-output fencing and qualified review. A manifest entry
or marker alone remains insufficient evidence of a working fixture or execution.
