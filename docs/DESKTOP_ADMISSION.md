# Invited human desktop workflow

This is a readiness checklist for the private desktop test stage. It does not
admit a tester, authorize delivery, or claim functional human or physical-device
acceptance. The source of truth for work state and acceptance evidence is the
[task tracker](PROJECT_TRACKER.md); this page records the procedure only.

## Entry gates

Before a human uses a build, complete the applicable A2 work in the tracker,
including the exact-build permission record in [the private-testing form](../licensing/PRIVATE_TESTING.md).
The record must identify the owner's authorization, the tester's chosen alias,
the exact artifact digest and source snapshot, covered material and dependency
rights, test scope, period, and both parties' acceptance. Retain private recipient
details outside the repository. Do not put passwords, account keys, invite
capabilities, message contents or private connection details in test evidence.

The actual workflow also waits for A1 account and encrypted-DM acceptance and the
other A2 prerequisites. A desktop inventory or a ready-to-use VM does not waive
those gates. If an entry gate is missing, do preparation and record the blocker;
do not install or deliver the candidate to a tester.

## Record the admitted environment

For each admitted person and exact build, record only the fields needed to
interpret that run:

- tester alias and private permission-record reference;
- artifact version, SHA-256 digest, source snapshot and test date;
- distribution, version, kernel, session/compositor, display count, resolution
  and scaling;
- keyboard, pointer, input method and the actual accessibility service/tools
  used;
- audio/video/capture devices only when the admitted feature uses them;
- storage filesystem and the evidence available for encryption and recovery;
- whether the machine and each device are physical or virtual;
- network and peer setup at a level that does not reveal private addresses.

The [desktop inventory](DESKTOP_TEST_INVENTORY.md) currently describes an
Ubuntu KVM guest, a Manjaro KVM guest and the local sandbox. It is read-only
inventory evidence. It does not prove a usable renderer, accessibility behavior,
microphone/camera/capture function, hardware-backed storage or physical-device
behavior. Recheck the actual environment for each admitted run.

## Human workflow

Use a fresh, disposable test profile and chosen pseudonymous aliases. Follow the
exact admitted scope and have the tester operate the interface directly:

1. Confirm the displayed account identity and the peer's cryptographic
   verification ceremony. Do not request real-world identity information.
2. Exercise the admitted text-DM path: compose, send, receive, reopen history,
   and inspect delivery states. Confirm plaintext is not sent before encryption.
3. Exercise keyboard navigation, focus order, visible status/error messages and
   any accessibility tools named in the admission record.
4. Exercise only media devices and capture controls included in the admitted
   scope. Record unavailable devices as unavailable; do not infer operation from
   installed packages or device-node presence.
5. Exercise graceful shutdown/restart, the documented backup/recovery workflow,
   and account/data cleanup only when their A2 prerequisites and the permission
   record cover those actions.
6. Record observed results, failures and follow-up task IDs in the tracker. Keep
   message contents, keys, credentials and private addresses out of reports.

Stop on unexpected plaintext, an identity/key mismatch, an unbounded prompt,
unclear data loss, or an admission-scope violation. Preserve the minimum
nonsecret diagnostic evidence needed to create a tracker task; do not continue
with another tester or build until the issue is reviewed.

## Evidence boundary

Keep evidence bound to the exact artifact, tester permission scope and observed
environment. Distinguish a human's direct interaction from scripted fixtures.
VM runs can establish only behavior in the recorded virtual environment. They
cannot establish physical microphone, camera, display, screen capture,
accessibility hardware or hardware-backed custody behavior. A tester's report
does not replace independent security review or production/release authorization.
