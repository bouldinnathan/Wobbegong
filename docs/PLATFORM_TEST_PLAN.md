# Linux-first platform test plan

Status: advisory plan with bounded execution updates through 2026-09-16.
This adds an explicit execution backlog to [Testing and evidence](TESTING.md);
only the dated evidence below records execution. Nothing here enables
production. The first production target remains **Linux**.

## Priority and release scope

Use the owner's requested test-planning priority:

1. Linux desktop, then broaden Linux kernel/distribution coverage.
2. Android, beginning with GrapheneOS/no-Google behavior, then broader Android.
3. Windows.
4. macOS.
5. iOS.

Android second and iOS last are planning defaults, not fixed release dates.
Preserve the same reviewed protocol/core across platforms; this plan does not
select a GUI framework, native binding, crypto provider, or minimum OS version.

**The added multi-kernel and later-platform matrix is non-blocking for the
initial Linux production release.** An unavailable Mac, Windows test host,
phone, or additional Linux kernel must not become a new Linux release gate.
Do not require every row below to pass before shipping a declared, reviewed
Linux configuration. Untested combinations remain unverified/unsupported;
they must not inherit a support claim from another row.

This does not waive the existing security, authorization, native Linux
baseline, supported-device, recovery, signing/licensing, or independent-review
requirements for the features actually shipped. A finding from an advisory
test that exposes a shared-core security or data-loss bug still needs triage
under those requirements. "Non-blocking coverage" does not mean ignoring a
known vulnerability in the shipping Linux build. Production gates stay closed.
The [Linux support criteria](PLATFORM_SUPPORT.md#required-before-claiming-linux-desktop-support)
and existing gate ledger remain the source of those required baseline checks.

The accepted [ADR 0004](adrs/0004-platform-delivery-order.md) and machine
promotion ledgers still encode Linux, GrapheneOS, broader Android, Apple, with
Windows later. The order above governs this **test backlog**, not those
promotion predicates. Before later native product work starts, prepare the
separate superseding scheduling ADR and synchronized ledger/runbook change to
move Windows before macOS and split macOS from iOS. Preserve no-Google-first
Android, unfinished-work ownership, and the existing security gates. This
planning edit does not authorize recurring later-platform CI or early native
product implementation; the existing bounded manual-probe rule still applies.

## What has actually run

| Target | Recorded evidence | Still not established |
| --- | --- | --- |
| Ubuntu, Fedora, and Arch on x86-64 | Both isolated GNOME Keyring and fault-fixture custody suites passed using the same trusted local builds | Target-host Rust builds, displayed secure client, full OS-failure campaign, production support |
| Those three Linux userlands | All shared a single kernel | Independent kernels or physical devices; changing a container image does not change its kernel |
| Manjaro and Ubuntu on two different x86-64 kernels (2026-09-16) | The same own-build executable passed 38 opted-in private-bus admission/lifecycle tests on each kernel; 23 launcher configuration tests also passed remotely | Remote Rust build, GUI, real lock/suspend, fresh human admission, cross-kernel custody or complete K1/K2 coverage |
| Windows guest | Read-only readiness commands work | Usable configured test root/file transfer and Python runtime; no custody execution |
| macOS, Android, iOS | No new native secure-client evidence from this campaign | Native custody, installed secure application, lifecycle/device support |

See [native custody evidence](NATIVE_CUSTODY_EVIDENCE.md) and its
[public test summary](native-custody-runtime-inputs.v1.json). Existing portable
core/plaintext-client CI is separate evidence, not a native secure-client pass.
The [paired admission/lifecycle record](TESTING.md#cross-kernel-native-profile-admission-2026-09-16)
has its own exact artifact hashes and selectors; it does not expand the earlier
custody campaign's one-kernel evidence.

## Linux kernel campaign: advisory expansion

Keep the custody campaign's one-kernel result as its baseline. The narrower
paired admission/lifecycle run above does not complete this matrix. Aim for **at least two
distinct booted Linux kernel builds** initially; add a third and physical
hardware when available. This is a coverage target, not a production predicate.
Do not install a kernel or reboot a shared host merely to fill this matrix.

| ID | Environment to prepare | Main purpose | Initial Linux release effect |
| --- | --- | --- | --- |
| K0 | Existing three userlands on a shared kernel | Retain/repeat the exact known custody boundary | Existing evidence only; not complete Linux acceptance |
| K1 | Disposable Debian/Ubuntu guest with a maintained LTS/distribution kernel different from K0 | Older-kernel baseline, native build, storage and service lifecycle | Advisory; unavailable guest is `blocked`, not a new release failure |
| K2 | Disposable Arch or Fedora guest with a newer maintained kernel distinct from K0/K1 | Different booted kernel, runtime/library compatibility, restart behavior | Advisory |
| K3 | Available dedicated Linux desktop/laptop on a declared configuration | Real session lock, suspend/resume, device/media/portal behavior | Expanded coverage advisory; requirements for any claimed shipping configuration still apply |

Select exact OS/kernel versions when preparing a run, record their maintenance
status, and pin the test artifact. Separate userlands, architectures, kernels,
and physical machines in the report. A VM with its own guest kernel can supply
cross-kernel evidence; it is not physical power-loss or hardware-custody proof.
Add aarch64 Linux after the x86-64 baseline if capacity permits; it is also an
advisory expansion, not a silent expansion of supported architectures.

### Steps for each prepared Linux row

1. Confirm the explicitly authorized disposable host, account, working root,
   disk budget, and allowed operations. Record OS, `uname -r`, architecture,
   glibc, filesystem, virtualization, Python, Rust, and keyring versions. Give
   machines nonsecret labels; do not record private addresses or credentials.
2. Prepare verified dependencies in an isolated prefix or dedicated image.
   Keep ambient keyrings, application data, services, and existing stores out
   of scope. Snapshot the disposable VM before disruptive tests.
3. Build the locked revision natively where possible. If using the fixed
   caller-trusted prebuilt executables, verify the recorded hashes and label
   the result "local build, native execution". Never treat a download plus a
   same-source digest as execution authorization.
4. Run the native suite and the explicitly selected fixture suite as separate
   tests. A fixture success must never substitute for a failed native run:

   ```sh
   python3 scripts/run_native_custody_tests.py --offline
   python3 scripts/run_native_custody_tests.py --offline --fixture
   ```

   Use the documented [prebuilt mode](NATIVE_CUSTODY_EVIDENCE.md#ubuntu-native-campaign--2026-09-06)
   only when intentionally selected. Missing prerequisites or skipped live
   bodies are not a pass. Preserve each process exit and bounded stage result.
5. Run the applicable shared cases below. New cases without an implementation
   stay `not_implemented`; do not invent commands or turn off assertions.
6. Confirm runner-owned process/keyring/store cleanup; retain only the scoped
   nonsecret evidence and authorized private artifacts. Inspect uncertain
   mutations before deciding whether continuation is safe.
7. Compare each kernel's outcome against the same artifact and case IDs.
   File a bounded defect for divergence, distinguish runtime setup failure
   from an application regression, and record any cases not exercised.

## Shared test cases

These are planned scenarios, not a claim that all corresponding product
features or harnesses exist. Use only implemented, authorized surfaces.

| ID | Case | Expected observation |
| --- | --- | --- |
| T01 | Build, start, explicit lock/unlock, stop/restart | Correct artifact starts; identity survives restart; missing custody never silently creates replacement keys |
| T02 | Locked/unavailable/changed key service; duplicate or altered items | Refusal or fencing without a usable unauthorized session; distinguish synthetic owner rotation from real service replacement |
| T03 | Crash during identity initialization, repository/anchor commit, restore | Exact retained state or explicit reconciliation; no duplicate initialization, rollback acceptance, or unintended overwrite |
| T04 | Storage exhaustion and interrupted writes | Use a disposable bounded filesystem/image, never fill the host disk; separate actual filesystem exhaustion from existing `SQLITE_FULL` tests |
| T05 | OS/session lock, suspend/resume, reboot/first unlock | Verify authority clearing and reauthentication, redacted locked UI, and no continued unauthorized work; the evidence-only login1 adapter exists, but native graphical-session integration and lock/suspend acceptance remain open |
| T06 | Authenticated message receive, lost ACK, duplicate/reordered/replayed input | Once Step 05 exists, one atomic message/ratchet/replay/ACK-intent result; no message applied twice; no plaintext transport fallback |
| T07 | Reconnection, route change, offline queue, peer restart | Once reviewed encrypted networking exists, bounded retries, authenticated peers and unchanged confidentiality; no claim of guaranteed delivery |
| T08 | Files, GIFs, memes, malformed media, and imports | Once implemented, authenticated encryption, size/type/decompression limits, safe rendering, quarantined imports, and correct purge/retention behavior |
| T09 | Voice/video, device switching, screen capture, permission denial | Once implemented, reviewed encrypted media, explicit consent, bounded resource use, and honest unavailable-feature behavior |
| T10 | Install, upgrade, failed update, rollback, uninstall | Authorized artifacts only; state retained or removed as explicitly requested; no automatic execution based only on HTTPS/metadata/digests |
| T11 | Accessibility, keyboard/touch/navigation, notification privacy | Test visible native UI with relevant assistive tools; do not substitute headless checks for displayed/device evidence |
| T12 | Logs, diagnostics, bot/import boundary, resource pressure | No keys, tokens, session capabilities, raw messages, private state paths, or query strings in logs/discovery; plugins cannot gain authority from content |

Use synthetic accounts and content. Local-only plaintext prototype tests remain
numeric-IPv4-loopback-only and explicitly plaintext; never connect that API
between hosts. Cross-node tests wait for the relevant endpoint/path/replay
gates, and use only authorized test peers, not unrestricted network discovery.
Shared ciphertext-store/contribution tests remain a separate later campaign
with their existing consent, isolation, and moratorium boundaries.

## Later-platform queue

All rows below are advisory for the first Linux release. Before any platform's
own production claim, its declared native security and supported-feature
requirements still apply. Neither emulator success nor shared Rust tests
alone establish device support.

| Priority | Platform | First bounded work when scheduled | Follow-on native/device cases |
| --- | --- | --- | --- |
| 2a | GrapheneOS/no-Google Android | Reuse the reviewed core; select a reviewed native custody/binding design; build/install a no-Google test app | Keystore availability, reboot/first unlock, permissions, force-stop/Doze, network changes, manual sync; physical declared device |
| 2b | Broader Android | Expand the same app to declared API/OEM combinations without requiring Google services | Optional notification-provider paths tested separately, background restrictions, calls/media, low storage, backup/restore and updates |
| 3 | Windows | Prepare an explicitly allowed native test directory and usable command/file-transfer tools; record required runtimes; build the applicable portable/core targets | Reviewed Windows custody backend, ACL/path/reparse-point handling, locked session, sleep/resume, antivirus/file contention, encrypted-state restart, signed installer/update, media/accessibility |
| 4 | macOS | Use an authorized Mac or macOS guest on an appropriate host; pin the native toolchain; build the shared core and later native wrapper | Reviewed Keychain integration, screen lock/sleep, permissions, app sandbox/distribution boundaries, filesystem case behavior, signing/notarization/update, media/accessibility |
| 5 | iOS | After the macOS toolchain path is established, add simulator build/lifecycle coverage and a declared physical-device run | Reviewed custody/protected-data lifecycle, reboot/first unlock, suspension/termination, permission denial, optional wake paths, calls/media, restore/migration and signing/distribution |

The Linux runner depends on Unix/D-Bus/Secret Service and is **not** the native
Windows, macOS, Android, or iOS custody test. Implement equivalent assertions
against each reviewed native backend when that platform is scheduled; report
missing adapters as `not_implemented`, not a successful Linux fixture result.
No additional hardware purchase, credential enrollment, signing account,
entitlement, host-profile change, or system installation is authorized by this
document alone.

## Reporting and automation

For each run, record case ID, artifact/source identity, dependency hashes,
exact runtime/kernel/device labels, backend, execution mode (native, VM,
emulator, fixture, compile-only), command/exit status, bounded results,
cleanup, limitations, and defect reference. Keep secrets and raw user content
out of the record. Results are `passed`, `failed`, `blocked`, `not_run`,
`not_implemented`, or justified `not_applicable`; missing evidence is never green.

No CI job or required-status rule is added by this plan. Schedule expanded
kernel/platform checks separately from the initial Linux release checks when
execution is authorized. Their reports remain non-required; retain real
nonzero test results instead of masking failures or changing core tests to
`continue-on-error`. Existing required jobs and promotion predicates are
unchanged. Later required coverage needs an explicit, scoped decision.

## Next concrete actions

1. Continue Linux custody/receive work and required security review; do not
   wait for an additional OS merely to make implementation progress.
2. Allocate one disposable VM booting a kernel distinct from K0, then run K1
   using the same isolated custody boundary. If unavailable, record `blocked`
   and keep the Linux work moving.
3. Expand missing Linux failure harnesses for T02–T05 in bounded batches; real
   OS lock/suspend and filesystem exhaustion are not covered by existing
   synthetic service and SQLite page-limit tests.
4. Keep Windows readiness blockers documented. Queue Android first, Windows
   next, macOS after Windows, and iOS last in this backlog; before native port
   execution, reconcile that order through the scheduling ADR/ledger task.
5. Review the advisory results at each Linux milestone. Promote only the
   tested support scope through the existing release review; do not add an
   all-platform/all-kernel gate implicitly.

Physical key/data separation remains an independent unresolved design
requirement. More kernels, operating systems, or local keyrings do not prove
that keys and ciphertext are on different machines, IPs, or physical sites.
