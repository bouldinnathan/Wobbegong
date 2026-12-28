# ADR 0019 — Start the GrapheneOS trial alongside networking

- Status: accepted
- Date: 2026-12-19
- Decision authority: project owner, delivery planning
- Supersedes the start condition for GrapheneOS development in
  [ADR 0004](0004-platform-delivery-order.md). Other promotion gates remain.

## Context

Linux v0.1.1 shipped a client and a first router. The
[platform matrix](../PLATFORM_SUPPORT.md#current-matrix) records an Android
emulator exchanging encrypted messages with a Linux relay. Physical phone
delivery during sleep, reboot and network changes still needs verification.
Waiting for every Linux desktop gate would postpone those findings.

## Decision

Once two Linux users can exchange private text through a known router, work
on the [GrapheneOS trial](../PROJECT_PLAN.md#mob--3-android-app-and-grapheneos-testing)
in parallel with discovery and failover. Use the same private router, a
separate test account and a real phone with no Google services required.
Prioritize enrollment, independent delivery, revocation and safe updates.
Defer broader Android distribution until the GrapheneOS gates pass.

## Consequences

Keep the existing delivery order for support claims. A trial never approves
a release, expands recurring CI or changes transport trust, storage formats
or production access. No migration is required. Record the exact build,
device and results against the [device requirements](../PLATFORM_SUPPORT.md#required-before-claiming-grapheneos-support)
before claiming support. Workload-safety and crypto-economic restrictions
remain unchanged.
