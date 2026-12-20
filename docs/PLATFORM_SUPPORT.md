# Platform support

This file records executable support, not intended support. A portable Rust
library check is not an installable client, a background-delivery guarantee, or
a production-security claim.

## Current private-alpha test scope — 2026-10-18

[ADR 0018](adrs/0018-private-alpha-milestones-and-test-scope.md) targets Debian,
Ubuntu, Arch and Manjaro using available allowlisted ephemeral VM/LXC guests and
virtual networking. These are test targets, not claims that each distribution
has passed. Record exact userland, kernel, session, packages and VM allocation
for each result; LXC userlands sharing one kernel are not independent kernels.

Virtual hardware is the initial evidence scope for A1 accounts/encrypted text
DMs in the [private-alpha plan](PRIVATE_ALPHA_PLAN.md). Physical hardware is not
needed to accept that explicitly VM-scoped result. It remains required for
applicable physical-device, capture/audio/video, accessibility and shipping
claims. Admit human testing only with the backup/restore and security/licensing
requirements of A2 and the real human test environment available at that time.

Keep OS custody, display/input, device/media, packaging and transport integration
behind their declared modules and the common Rust command/view boundary. This
does not select a framework, reopen a later native platform or change its order.

## Delivery order

Platform delivery is gated in this order:

1. **Linux desktop reference client.** Ship and device-test the first usable
   client, homeserver, and contributor-daemon integration on Linux. Windows may
   reuse the desktop core after the Apple phase unless a superseding ADR
   reschedules it; macOS remains in the final Apple phase.
2. **GrapheneOS.** Ship a signed, no-Google client first, with foreground/manual
   and UnifiedPush operation that has no hard Google Play Services dependency.
3. **Broader Android.** Add Play-compatible distribution, optional FCM, a
   declared OS/OEM support matrix, and wider physical-device coverage without
   regressing the no-Google path.
4. **Apple.** Complete iOS and macOS native integration, signing, packaging,
   distribution, and physical-device testing last.

The [early GrapheneOS trial](adrs/0019-early-grapheneos-trial.md) can start
alongside networking when private text works on Linux. Promotion still
requires the preceding gates. Other later platforms wait for their turn.
The remaining early exception is a manually invoked, one-shot, disposable
shared-core/binding compile probe or one minimal lifecycle call with a
predeclared aggregate wall-clock and engineer-hour cap and a concrete boundary
question. An exhausted or unrun probe is `unknown`; it cannot delay or fail the
current stage, become recurring CI or a product feature, or advance support/
release status.

See [`ADR 0004`](adrs/0004-platform-delivery-order.md) for the accepted
scheduling decision. The common Linux client/framework/FFI comparison and its
hard gates are proposed in
[`ADR 0013`](adrs/0013-linux-desktop-client-and-ffi-strategy.md). No product
framework has been selected. A bounded experimental `ClientCoreApi`, strict
standard-I/O child host, frozen comparison fixture, GTK4 synthetic control,
native C++/Qt Quick pre-probe, and internal-only staging fixture now exist as
Linux spike source. The Qt path is not CXX-Qt or a serious candidate: its
single-flight worker is asynchronous, but cancellation is a nontransactional
whole-session abort. The staging tree is not a package; no installable/reference
client or support evidence exists. Separately, private unsigned Debian, RPM,
Arch, and unprivileged portable fixtures package only the existing loopback
plaintext `wobbegong-local` prototype. They are not the ADR-0013 candidate,
secure/reference-client evidence, or a supported/public installer.

The checked [candidate-slice contract](../clients/linux-desktop-candidate-contract/)
now freezes the complete comparison assignment without implementing it. The
read-only [readiness preflight](LINUX_DESKTOP_READINESS_PREFLIGHT.md) reports
zero ready serious candidates in this managed snapshot, and the
[license/source inventory](../licensing/linux-desktop/) authorizes no
distribution. These are prerequisite and governance evidence, not additional
client implementations or a change to the matrix below.

## Current matrix

| Target | Portable Rust libraries | Installable client | Native integration | Device-tested |
| --- | --- | --- | --- | --- |
| Linux | Workspace core and shared encrypted application | Private x86-64 and ARM64 archives, Debian 13 amd64 package, and Arch x86-64 package for Wobbegong Secure, with separate plaintext prototype fixtures | Loopback browser UI, headless daemon and CLI. The distribution packages add a desktop entry and opt-in user service | x86-64 archive installation and headless restart verified. Install, reinstall, and removal in Debian and Arch test environments preserved the vault. The [signed ARM64 candidate at `0feedecc`](ALPHA_PACKAGE_CANDIDATE.md#arm64-paired-archives) passed the ordinary archive lifecycle and the separate native profile package smoke on a disposable Ubuntu guest |
| GrapheneOS | Shared Android build targets | Android APK awaiting GrapheneOS verification | OS-specific integration pending | Physical device verification pending |
| Android | ARM64 and x86-64 pipeline | Internal debug-signed APK | Activity and app-private foreground engine | Android 15 x86-64 emulator passed verified invites, encrypted DMs and read receipts with a Linux loopback relay. The `52ef99a` APK passed picker lock, vault reopen, and paged saved archive search |
| iOS | No cross-target job configured or run | No app/IPA | No | No |
| macOS | No recorded portable-core evidence | No | No | No |
| Windows | x86-64 LLVM-MinGW cross-build | Private unsigned ZIP with per-user install and removal | Loopback browser UI, headless daemon and CLI | Hosted Windows Server 2025 passed install, loopback startup, account creation, uninstall and reinstall with vault preservation, and standalone unlock |

The private x86-64 Linux archive from
`077cd7400d4ae8c0e02356af0eac689b1cade352` passed the Manjaro install, headless
reinstall, removal, and vault-reopen check. On a disposable Ubuntu guest,
a manifest signed with a temporary publisher key passed desktop and managed
user-service installation. The installed client flagged missing files
in an existing vault,
refused account creation in that folder, and reopened the same account after
the files were restored. The service paired a browser at the printed address
and reopened that account after a restart. Removing the service preserved the
database, salt, and saved vault selection. Release signing and owner admission
remain open.

The owner requested an internal [Android APK build pipeline](../clients/wobbegong-android/README.md)
for a disposable VM. This scoped development build is separate from platform
promotion. Physical device support, production signing, and release readiness
remain subject to the platform gates below. The one-shot portability probe
rules still apply to other early platform work.

The owner also requested an internal Windows x64 package. The
[rebuild command](../DEVELOPMENT.md#rebuild-test-packages) produces this ZIP and
the Linux and Android packages. The private test-package workflow has a
Windows Server 2025 job for archive integrity, loopback UI startup, account
creation, uninstall and reinstall with vault preservation, and standalone vault
unlock. This job passed for `4a6778a` in the private test-package run.

The unsigned desktop archives from `3c400ffd1d054257f8aebce8e62e35409b4a4c9a`
built successfully on Manjaro x86-64. The Linux archive requires glibc 2.39
or newer. Install, headless reinstall, removal, desktop startup, and standalone
vault reopen passed on that host. The Windows ZIP passed its x64 payload and
checksum checks. A disposable signing key verified both packages and their
inventories against the exact source packet. Native Windows runtime checks for
this candidate, publisher signing, and owner admission remain open.

## Current experimental Linux slice

The Linux-only spike currently has six deliberately narrow pieces:

- `wobbegong-client-core-api`, a deterministic standard-library Rust model with
  process-allocated opaque handles, bounded synthetic profile/room/timeline
  state, lock/redaction, cancellation, and privacy-safe diagnostics;
- `wobbegong-client-core-stdio-host`, strict separate v1, v2, and v3 child-
  process projections using one bounded, versioned anonymous standard-I/O pipe
  pair and no listener, network, filesystem, secret-store, or subprocess
  surface;
- `clients/linux-desktop-spike-fixture`, a frozen canonical eight-operation v1
  lifecycle, a separate canonical fourteen-operation v2 room-browsing vector,
  and a separate canonical 36-operation v3 fixed composer/attachment-metadata
  vector, each with a strict independent Python oracle and bounded actual-host
  runner used to keep candidate behavior comparable without defining a stable
  product vector;
- `clients/linux-gtk4-spike`, a Python/PyGObject GTK4 synthetic v3 control whose
  pure controller/protocol path can be tested headlessly, with the frozen v2
  adapter retained under regression tests;
- `clients/linux-qt6-qml-spike`, a native C++/Qt Quick/QML pre-probe over the
  same v3 child protocol, tested only with an offscreen platform plugin, with one
  dedicated worker, single-flight admission, and terminal whole-session
  cancellation that is not transactional rollback; and
- `packaging/linux-spike-staging`, a disposable internal-only FHS-shaped
  `DESTDIR` tree for the GTK/host spike, not a package or installer.

The separate `packaging/wobbegong-local-linux` fixtures deliberately package
the pre-existing plaintext loopback client and are excluded from those six
ADR-0013 comparison pieces. They neither select a framework nor advance any
reference-client exit gate.

All resource contribution controls remain disabled. The shell and host accept
only the exact `MoratoriumActive` denial when testing storage, bandwidth, or
compute, so neither the crypto-economic nor the independent workload-safety
moratorium can be enabled through this slice. It accepts no real identity,
recovery secret, conversation content, file path or bytes, peer address, job,
or value. The v3 controls expose only fixed preview metadata and a manually
advanced synthetic attachment state machine; they cannot compose or send a
message, choose or transfer a file, or start a real workload.

This source selects neither GTK nor Qt for the product and does not define a
stable FFI/IPC contract. The managed development environment could import
compatible GTK/PyGObject versions and build Qt 6.11.1 source, but had no usable
display or accessibility tooling. GTK was exercised headlessly and Qt only
offscreen. The ADR-0013 staging fixture does not perform package-manager
installation; the separate plaintext-prototype artifacts do not supply its
missing package lifecycle. The slice therefore supplies no displayed-GUI,
device, accessibility, Wayland/X11, portal, keyring, reference-client package
lifecycle, signing, update, network, homeserver, contributor-daemon, accepted
performance, or product evidence and passes none of the Linux exit gates
below.

## Executable mobile policy

`wobbegong-platform-policy` is a platform-neutral policy core for future native
wrappers. It currently enforces these invariants:

- APNs is an iOS-only opaque wake path.
- FCM is optional on Android and selectable only when a native wrapper reports
  Firebase Messaging available to that application. On GrapheneOS, sandboxed
  Google Play must additionally be available in the same profile.
- UnifiedPush requires a registered distributor and is not presented as an iOS
  path.
- foreground-connection and manual-sync modes never claim cold-wake support;
- every push path is labeled for opaque wake hints only, never message content
  or keys;
- mobile contribution is explicit opt-in, continuously re-evaluated, and stops
  when its foreground/background-execution, charging, metering, roaming,
  battery, thermal, free-storage, or egress constraint fails;
- each newly admitted task declares conservative maximum additional storage
  and egress; the policy rejects a task that would cross the remaining bound,
  while the future native scheduler must atomically reserve and enforce it;
- phones can contribute only opportunistic cache, bandwidth-helper, or reviewed
  fixed-runner work. Durable storage, always-on relay, media-edge, and clearing-
  validator roles are rejected and mobile capacity is never labeled durable.

Native applications must feed authenticated/current OS observations into this
policy. The policy crate does not itself observe the OS or cancel processes, and
its existence does not authorize a GrapheneOS, Android, or Apple native-wrapper
milestone before that platform's turn.

## Required before claiming Linux desktop support

1. Complete the multi-candidate measured spike, then choose and record the
   client/FFI architecture; the current v3-capable GTK4 control and bounded
   Qt/QML pre-probe are comparison evidence, not a measured selection.
2. Build an installable Linux reference client around the canonical Rust core,
   with local homeserver and contributor-daemon lifecycle and diagnostics.
3. Integrate system secret storage, encrypted local state, device add/revoke,
   recovery, file picking/sharing, notifications, and safe update handling.
4. Implement and test voice/media permissions, screen sharing, deep links,
   desktop portals, accessibility, crash recovery, and offline recovery without
   claiming unavailable global-shortcut or overlay behavior on Wayland.
5. Exercise signed package installation, upgrade, rollback, and removal on the
   declared Debian and Arch versions; add Flatpak/AppImage only where their
   sandbox and update behavior is tested and documented.
6. Pass end-to-end tests on supported physical Linux desktop configurations and
   publish the exact supported/experimental feature matrix.

## Required before claiming GrapheneOS support

Develop private phone messaging with a known Linux router while automatic
networking is in progress. Complete the Linux and GrapheneOS exit gates
before claiming support. An internal Android build alone is insufficient.

1. Reuse the reviewed desktop core and record the Android binding/native-wrapper
   boundary rather than creating a second protocol or cryptographic core.
2. Build a signed, reproducible no-Google APK with no hard GMS linkage in the
   common startup, identity, message, or manual-sync path.
3. Integrate Android Keystore with feature-probed StrongBox fallback, encrypted
   local state, recovery, device add/revoke, and post-reboot/first-unlock rules.
4. Implement tested UnifiedPush, foreground connection, and manual sync with
   accurate diagnostics. Treat FCM through sandboxed Google Play as an optional,
   separately detected mode rather than a prerequisite.
5. Integrate Telecom/CallStyle, WebRTC, microphone/camera permissions, screen-
   sharing consent, user-visible foreground services, and notification denial.
6. Test Doze, force-stop, reboot, profile logout, delayed/duplicate notification,
   VPN lockdown, offline recovery, backup/restore, and upgrade/rollback.
7. Pass emulator tests plus physical tests on every declared supported
   Pixel/GrapheneOS combination. Test the no-Google profile first and the
   optional sandboxed-Play profile separately.

## Required before claiming broader Android support

Broader Android product, Play/F-Droid distribution, OEM adaptation, and native
device-matrix work begin only after every GrapheneOS/no-Google exit gate passes.

1. Preserve every GrapheneOS/no-Google guarantee while declaring the supported
   Android API, AOSP, hardware, and OEM matrix.
2. Produce signed direct-install/F-Droid-compatible APKs and a Play-compatible
   AAB/APK without hard GMS linkage in the common startup path.
3. Add opaque FCM as an optional delivery mode while retaining tested
   UnifiedPush, foreground-connection, and manual-sync paths.
4. Test permissions, background execution, foreground-service/Telecom behavior,
   notification denial, backup/restore, updates, and vendor power-management
   variations on representative physical devices from the declared matrix.
5. Publish distribution, signing, update, rollback, and end-of-support policy;
   pass installation and end-to-end tests for every claimed distribution path.

## Required before claiming Apple support

The Apple phase begins only after the broader Android exit gates pass.

1. Build the iOS and macOS native wrappers, Rust bindings, Xcode projects,
   simulator/test targets where applicable, and signed device builds.
2. Integrate Keychain/Secure Enclave where available, encrypted local state,
   recovery, and protected-data/first-unlock behavior.
3. Implement opaque APNs/PushKit wake handling, CallKit, WebRTC, audio-session,
   camera/microphone, and screen-sharing behavior without promising guaranteed
   background delivery.
4. Exercise suspend/terminate, delayed/duplicate push, network changes,
   background transfer, incoming calls, backup/restore, migration, and update
   rollback on supported physical devices.
5. Document signing, APNs broker, entitlement, and App Store dependencies and
   provide manual/foreground synchronization when cold wake is unavailable.
6. Package, sign, notarize, install, update, roll back, and launch-test the
   declared macOS distribution paths, including notification, media,
   screen-capture, accessibility, and secure-storage behavior.

## Moratorium boundaries

Mobile portability work lifts neither independent gate. The crypto-economic
moratorium blocks, including but not limited to, a live or value-bearing token,
wallet, validator network, reward, auction, slashing contract, bridge, cash path,
public capacity market, or custom production circuit/MPC/randomness protocol.
The workload-safety moratorium separately blocks external anonymous job intake,
arbitrary or requester-supplied code, private AI work, training, and fine-tuning.
A later ADR must explicitly lift each named gate after review; enabling one does
not enable the other.

## Platform constraints referenced

Checked 2026-08-02 against the platform owners' current documentation:

- Apple states that background notifications are low priority, may be delayed
  or coalesced, and are not guaranteed: [Pushing background updates to your
  app](https://developer.apple.com/documentation/usernotifications/pushing-background-updates-to-your-app).
- Android foreground services are user-visible and subject to background-start,
  service-type, and timeout restrictions: [Foreground services
  overview](https://developer.android.com/develop/background-work/services/fgs).
- GrapheneOS installs sandboxed Google Play per profile; only apps in that
  profile can use it, and background push may require a battery-optimization
  exception: [Sandboxed Google Play](https://grapheneos.org/usage#sandboxed-google-play).
- UnifiedPush requires an installed distributor on Android and does not offer a
  normal iOS distributor path: [distributors](https://unifiedpush.org/users/distributors/)
  and [FAQ](https://unifiedpush.org/users/faq/).
