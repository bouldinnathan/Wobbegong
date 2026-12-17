# GTK profile-script sequence (normal/source-lock path)

This describes the successful fixed two-profile script in
[`profile_cycles()`](../crates/secure-client-gtk-control/tests/support/gtk-profile-window.rs#L226).
It is source-derived sequencing, not a new execution or timing result. Markers
observe fixture progress; they grant no protocol, display or native authority.

## Sequence segment

Each successful foreground request follows the consume/read/ACK path described below.

| Step | Actor / function | Command or control action | Completion required before continuing |
|---|---|---|---|
| 1 | Child [`run()`](../crates/secure-client-gtk-control/tests/support/gtk-profile-window.rs#L804) | Present surface; initial `pump_until` calls `poll_mapping()` and checks Connected widgets. | Write `profile-mapped`; wait for `profile-start`. Parent [startup handling](../crates/secure-endpoint/src/integration_evidence/native_logind/gtk_profile_tests.rs#L444) requires mapped observation and checked renderer completion before releasing this barrier. |
| 2 | Child [`refresh_profiles()`](../crates/secure-client-gtk-control/tests/support/gtk-profile-window.rs#L189), slot 0 | `begin_refresh()` emits Refresh; [`Profiles::list()`](../crates/secure-client-gtk-control/src/profiles.rs#L520) reaches `Relist` with no retained names and queues ListProfiles #1. | Consumed profile-list view and applied terminal-retirement receipt; LISTED status, Refresh/Detach enabled, only Select 1/2 enabled. |
| 3 | Child [`profile_cycles()`](../crates/secure-client-gtk-control/tests/support/gtk-profile-window.rs#L242) | Emit Select 1 click; [`Profiles::select()`](../crates/secure-client-gtk-control/src/profiles.rs#L546) queues SelectProfile #1. | Matching invalidation, consumed Locked lifecycle view and applied terminal-retirement receipt. [`tick()`](../crates/secure-client-gtk-control/src/profiles.rs#L668) then defers Observe 1; it does not yet publish the final installed label. |
| 4 | Controller [`resume_action()`](../crates/secure-client-gtk-control/src/profiles.rs#L785) | Queue ObserveLifecycle #1 and arm the installation. | Its own Accepted/Terminal/Ready, `consume_view`, Installed event, local installation-view read, terminal ACK and applied receipt. Only then does `tick()` publish the fixed installation-completed label. |
| 5 | Child [`selection_observed()`](../crates/secure-client-gtk-control/tests/support/gtk-profile-window.rs#L206) | Inspect widgets only; this predicate neither emits clicks nor advances the peer. | Exact profile-1 installed label, all Select buttons disabled, Refresh/Detach re-enabled; write `profile-observed-1`. This is historical installation evidence, not a perpetually fresh Locked observation. |
| 6 | Child slot 1, first Refresh | [`Profiles::list()`](../crates/secure-client-gtk-control/src/profiles.rs#L520) defers List and requests StopObservation through [`Observation::controls()`](../crates/secure-client-gtk-control/src/profile_observations.rs#L218). | Queueing Stop is not completion: require the correlated, increasing-sequence [Ended reason Stopped](../crates/secure-client-gtk-control/src/profile_observations.rs#L124). Only then is the observation empty and deferred List resumed. |
| 7 | Controller [`resume_action()`](../crates/secure-client-gtk-control/src/profiles.rs#L799) | Queue ListProfiles #2; selection previously cleared the local names. | Consume/read list, ACK and applied receipt; `refresh_profiles()` observes LISTED with two selectable names. |
| 8 | Child slot 1, additional Refresh | [`profile_cycles()`](../crates/secure-client-gtk-control/tests/support/gtk-profile-window.rs#L233) refreshes the populated list again. [`controls()`](../crates/secure-client-gtk-control/src/profiles.rs#L747) serially releases its two Profile resource refs; these are not ReleaseView controls. | Each queued release enters `ReleaseReceipt`; only its [correlated receipt](../crates/secure-client-gtk-control/src/profiles.rs#L327) permits the next step. Applied requires prior invalidation; NoCurrentTarget requires none. Empty names alone do not complete a queued release. |
| 9 | Controller / child | Queue ListProfiles #3 after both release receipts; perform its consume/read/ACK path. | `refresh_profiles()` observes LISTED, then writes `profile-refreshed`. This marker follows the additional populated refresh, not merely List #2. |
| 10 | Child / controller | `profile_cycles()` emits Select 2; repeat SelectProfile #2, then automatic ObserveLifecycle #2. | Each request completes its own view consumption and terminal-retirement receipt. The observation remains distinct from selection completion. |
| 11 | Child / parent | Widget-only `selection_observed()` checks profile 2, then child writes `profile-observed-2`; [`run()`](../crates/secure-client-gtk-control/tests/support/gtk-profile-window.rs#L875) writes `profile-complete`. | Parent [script/milestone checks](../crates/secure-endpoint/src/integration_evidence/native_logind/gtk_profile_tests.rs#L530) require the complete sequence while the actual attachment driver remains live. |

## Request consumption versus later observation updates

[`Trace::request_event()`](../crates/secure-client-gtk-control/src/profiles.rs#L214)
tracks Accepted, Terminal and Ready. [`Profiles::controls()`](../crates/secure-client-gtk-control/src/profiles.rs#L696)
queues `consume_view`, waits for delivery, reads through `with_peer_view`, then
queues `acknowledge_terminal`; the applied retirement receipt produces Finished.
Select also requires its invalidation, which may arrive independently of Accepted.

For ObserveLifecycle installation, Installed moves the foreground
[`Trace::installed()`](../crates/secure-client-gtk-control/src/profiles.rs#L301) to Read,
but separately moves [`Observation::installed()`](../crates/secure-client-gtk-control/src/profile_observations.rs#L60)
from Installing to **Idle**, with sequence 1. The foreground read/ACK/receipt still
must finish. Installation does not queue `consume_observation`.
Only a later increasing-sequence [`Observation::apply()` Ready](../crates/secure-client-gtk-control/src/profile_observations.rs#L143)
enters Consume: `consume_observation` → Available → `with_observation`/fixed-view
check. Fresh projections are reborrowed on later ticks; invalidation/expiry clears
their freshness. Such later updates are not guaranteed traffic in this script.

## Submission counts and scheduling

The successful baseline has **3 ListProfiles + 2 SelectProfile + 2 ObserveLifecycle =
7 commands**. Each needs one ConsumeView and one terminal ACK: 14 controls.
The populated refresh adds two ReleaseResource controls, and stopping observation
1 adds one StopObservation: **17 controls, 24 total outbound submissions**.
This follows `profile_cycles()` and the checked queue sites above; retries,
backpressure attempts and optional later update consumes are excluded. Incoming
Accepted/Terminal/Ready/delivery/invalidation/receipts are not extra outbound
submissions. Local clicks, view borrows, markers and paints are not wire round trips.

[`GtkProfileSurfaceV1::new()`](../crates/secure-client-gtk-control/src/profile_surface.rs#L391)
registers a nominal 5ms GLib timer: tick, paint, then continue or retire. Each
[`Profiles::tick()`](../crates/secure-client-gtk-control/src/profiles.rs#L616) handles
at most four peer events, calling controls before receives and at the end.
Clicks also tick before admitting their action. After initial mapping, refresh
and selection predicates inspect widgets only; protocol progress comes through
callbacks dispatched by [`pump_until()`](../crates/secure-client-gtk-control/tests/support/gtk-profile-window.rs#L55).
It performs a nonblocking GLib iteration when not ready and sleeps **1ms only if
that iteration dispatched nothing**. A loop iteration is not necessarily a timer
tick or protocol event; neither callback duration nor tick count is fixed here.

## Deadlines and the source-lock branch

- Child `run()` creates one deadline from the [20-second TIMEOUT](../crates/secure-client-gtk-control/tests/support/gtk-profile-window.rs#L21)
  before bootstrap. Startup, script and retirement share it; milestones do not renew it.
- After startup release, the parent starts its separate [five-second script budget](../crates/secure-endpoint/src/integration_evidence/native_logind/gtk_profile_tests.rs#L535),
  sampling sticky milestones every 10ms while driving the attachment. This is not
  5 seconds per List, selection or observation; sampled times are not exact durations.
- Only after script completion and both observation markers does the parent enter
  [the source-lock branch](../crates/secure-endpoint/src/integration_evidence/native_logind/gtk_profile_tests.rs#L599):
  STOP the exact child, hold an actual selected-source refresh, set the private
  fixture's locked property, then release that lookup. It requires driver failure
  and the subsequent exact-child cleanup checks. This is not a real desktop lock.
  Failure before this branch supplies no injected-lock evidence; normal instead
  releases the separate `profile-retiring` barrier for orderly fixture retirement.
