# ADR 0004: Desktop-first platform delivery order

- Status: accepted
- Date: 2026-08-02
- [ADR 0019](0019-early-grapheneos-trial.md) supersedes only the start
  condition for GrapheneOS development.

## Context

The repository has portable Rust libraries and Linux-hosted test results, but no
installable end-user client. No GrapheneOS, broader Android, or Apple cross-
target job is currently configured or run. A future ABI compile result would not
prove native integration, packaging, background operation, or device behavior.

Trying to promote every client simultaneously would spread platform work across
different secure-storage, notification, media, lifecycle, signing, and store
constraints before one complete reference client exists. GrapheneOS also shares
Android's ABI, so its privacy requirement cannot be established by a generic
Android cross-compile: it needs a no-Google build and physical GrapheneOS tests.

## Decision

Use the following promotion order:

1. Ship a working, installable, device-tested Linux desktop reference client.
2. Ship a signed GrapheneOS client whose normal startup, identity, messaging,
   calling, foreground operation, manual sync, and UnifiedPush path require no
   Google services.
3. Broaden the same mobile client to the declared Android API/OEM matrix and
   Play-compatible distribution, keeping FCM optional and preserving the
   tested no-Google path.
4. Ship Apple support last, including iOS and macOS native integration,
   packaging, signing, distribution, and physical-device tests.

Linux is the required desktop reference milestone. Windows may reuse the
desktop core in a packaging milestone after Apple, but it does not displace this
sequence; macOS belongs to the final Apple phase. A later ADR may promote or
reschedule Windows once the shared client architecture has been selected and
measured.

Native features, packaging, distribution, required native CI, and device-matrix
work for a later platform begin only after all preceding milestones meet the
exit criteria in `docs/PLATFORM_SUPPORT.md`. The sole early exception is a
manually invoked, one-shot, disposable shared-core/binding compile probe or one
minimal lifecycle call with a predeclared aggregate wall-clock and engineer-
hour cap and a concrete common-boundary question. An exhausted or unrun probe
is `unknown` and cannot block or fail the current stage, become recurring CI or
retained product work, consume its delivery budget, or count as promotion/
support evidence.

This decision changes platform scheduling only. It lifts neither the
crypto-economic moratorium nor the independent workload-safety moratorium,
relaxes no native security gate, and permits no separate protocol or
cryptographic implementation per client.

## Consequences

- Client/FFI choices are measured against a real Linux vertical slice before
  promotable mobile wrappers are committed. A Phase 0 later-platform probe is
  confined to the manual one-shot capped shared-boundary exception above; it
  cannot implement a native product feature, claim support, or become the
  delivery focus.
- The no-Google path becomes the Android-family foundation instead of a later
  compatibility retrofit.
- Generic Android distribution and OEM behavior are addressed only after the
  GrapheneOS privacy and lifecycle gates pass.
- Apple integration and its signing/push dependencies are knowingly deferred.
- Recurring mobile compile jobs remain deferred. Any future early check is a
  manually invoked one-shot probe within the published aggregate cap; its result
  is never release/runtime/device evidence.
- Changing the order requires a superseding ADR with measured reasons and an
  explicit migration of unfinished platform work.
