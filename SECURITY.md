# Security policy

Wobbegong is experimental software. Do not use it for sensitive communications,
valuable resource credits, hostile arbitrary workloads or public federation.

## Supported versions

There is no supported production release or security-maintenance branch.

| Version | Security support |
| --- | --- |
| Current source snapshot | Development fixes only |
| [Linux v0.1.8](https://github.com/bouldinnathan/Wobbegong/releases/tag/v0.1.8) | Current experimental release for trusted networks. Use signed revision `0.1.8-1` from [`db497d13d091`](https://github.com/bouldinnathan/Wobbegong/commit/db497d13d0910f08d5100a5a847650f74cc408ef). |
| Linux v0.1.0 through v0.1.7 | Superseded. Update and restart before pairing another browser or linking a device. |

<a id="development-build"></a>

### Desktop defaults

Run `wobbegong` to reconnect to approved routers after unlock. No inbound
port is required. Use `wobbegong --offline` to skip discovery, automatic
connections and the [startup update check](docs/PRIVACY.md#desktop-privacy).

Direct calls are enabled by default. Blocks and **Require verified contacts**
apply to calls. Camera sharing in a DM requires mutual verification. See
[call controls](clients/wobbegong-secure/README.md#voice-calls-in-dms).

<a id="linux-v014-boundaries"></a>

<a id="linux-v015-boundaries"></a>
<a id="linux-v016-boundaries"></a>
<a id="linux-v017-boundaries"></a>

### Linux v0.1.8 boundaries

Use the [signed APT or pacman feed](README.md#updates) for installed packages.
On a packaged desktop, **Settings → Update → Update Wobbegong**
asks for confirmation in a local terminal. Verify that it names only
Wobbegong before approving. A paired browser can copy the update command.
Update the [portable desktop](packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#portable-desktop)
manually in its existing directory. Keep the data directory private.
Restart the app or service after updating. Pair the browser again if prompted.
The local gateway requires a separate origin credential alongside its
cookie. A different loopback port cannot authorize a request with the cookie
alone. A compromised browser, local account or unlocked endpoint can still
expose content. Never forward the browser port to a public interface.

Use a trusted LAN or VPN for routers. See the [public exposure review and
shutdown procedure](docs/ROUTER_LINKS.md#public-exposure-review).
Confirm the relay fingerprint through
a separate channel before trusting a host. Stop on unexpected key changes.
Compare contact safety codes and enable **Require verified contacts** for
stricter sending and calling.
Keep the original vault files and passphrase safe. The release does not offer browser account recovery
from another device.

The [linked-device preview](docs/PRIVACY.md#linked-device-preview) is
optional. Use disposable accounts.
Check the full device and account IDs on both screens. Never copy a live
vault to enroll a second device. Keep requests, approvals and QR codes
private. If a device is lost, [revoke the link](clients/wobbegong-secure/README.md#revoke-a-device-link)
on the original device and notify the affected contacts through another
trusted channel. Offline devices can retain data and miss the notice.
This Linux release includes no public Android or GrapheneOS APK.

See [v0.1.8 privacy and storage limits](docs/PRIVACY.md#what-linux-v018-ships)
for discovery, receipt semantics, storage limits, media repair and streaming.

The repository may change formats and APIs without migration compatibility
until a release explicitly states otherwise.

## Reporting a vulnerability

Report suspected vulnerabilities privately to the repository owner. Do not
open a public issue for an unpatched vulnerability.

No dedicated security email, encrypted reporting key, hosted intake form, or
response SLA is published yet. If you do not already have a private channel,
do not send sensitive exploit details or secrets; send only a minimal request
for a private contact path. Publishing a dedicated contact, encryption key,
acknowledgement target, triage target, remediation policy, and coordinated-
disclosure process remains a requirement for production.

Never include:

- real message/file/media plaintext;
- production credentials, tokens, private keys, recovery material, wallet
  secrets, or broadly reusable capabilities;
- personal data belonging to someone who did not authorize the test;
- exploit traffic against systems or accounts you do not control; or
- more proof data than is necessary to reproduce the issue with synthetic
  fixtures.

A useful private report contains:

- affected commit, crate/component, platform, and configuration;
- prerequisites and the attacker's required access;
- expected and observed behavior;
- a minimal synthetic reproducer or test;
- security impact and affected trust boundary;
- whether secrets, persistence, cross-account state, or external systems may
  have been exposed; and
- any suggested mitigation, without requiring it as a condition of disclosure.

Do not include an active public exploit or scan unrelated deployments. This
policy grants no authority to test third-party infrastructure, carriers,
platform accounts, app stores, or other users' devices/data.

## Scope

Security-relevant areas include:

- canonical parsing, bounds, replay/idempotency, capability admission, and
  ambiguous/crash recovery;
- resource overbooking, unit/conservation errors, evidence reuse, nullifier or
  receipt double use, and stale-state acceptance;
- plaintext/key/secret leakage across endpoint, carrier, payload, recovery,
  compute, connector, logging, and clearing boundaries;
- authorization broadening, cross-room/domain/purpose confusion, and
  membership/device/recovery rollback;
- unsafe workload, parser, media, extension, import, network, or host-resource
  behavior;
- denial of service, amplification, open proxying, retained-state exhaustion,
  and bypass of contribution limits;
- build, dependency, artifact, signing, update, backup/restore, and platform
  secure-storage weaknesses; and
- documentation that materially overstates a security, privacy, durability,
  finality, anonymity, or economic guarantee.

Product feature requests and findings that assume already documented missing
production components are not vulnerabilities by themselves. A bypass of a
documented fail-closed boundary or a new exploitable interaction still is.

## Current security boundary

The current implementation intentionally provides no placeholder encryption,
home-grown consensus, or arbitrary-code execution. Passing unit tests means
only that the documented deterministic state-machine invariants held for those
tests; it is not a security certification.

Examples and tests use synthetic ciphertext and injected verification hooks.
The protocol crate cannot prove its input bytes came from reviewed endpoint
cryptography. Local journals and checksums detect their documented corruption/
torn-write cases but do not independently prevent replacement by an older
internally valid history. No current receipt, note, permit, recycling unit,
checkpoint, or hook result is money or externally final.

Two independent moratoria remain active:

- the crypto-economic moratorium blocks a live/value-bearing token, wallet,
  reward, validator network, auction, slashing contract, bridge, cash path, or
  public market; and
- the workload-safety moratorium blocks external anonymous job intake,
  requester-supplied or arbitrary code, private AI work, and training or
  fine-tuning.

Only a later ADR naming the exact capability and completed independent review
may lift either gate. Lifting one does not lift the other.

See [the threat model](docs/THREAT_MODEL.md),
[architecture](docs/ARCHITECTURE.md), [cryptography requirements](docs/CRYPTOGRAPHY.md),
and [roadmap](docs/ROADMAP.md).

## Handling and disclosure

The maintainer should acknowledge privately when a report is received, confirm
the reproduction and affected boundary, preserve only the minimum encrypted
evidence, assign severity, prepare tests and remediation, examine variant paths,
and coordinate a disclosure date proportional to user risk. No fixed response
time is promised until a staffed process is published.

Before disclosure or release, the project should:

1. add a regression/adversarial test that fails before the fix where safe;
2. repair the root cause and equivalent paths;
3. review migration, rollback, key/credential rotation, state recovery, and
   already-exposed data implications;
4. update the threat model and affected documentation;
5. verify builds and all proportional test gates;
6. prepare signed artifacts/advisory and operator/user remediation steps; and
7. credit the reporter according to their preference unless legal/safety
   constraints prevent it.

If exploitation may have exposed data or keys, incident response must not claim
that a code fix erases prior copies. Operators need explicit containment,
rotation, revocation, notification, preservation, and recovery decisions under
their jurisdiction-specific obligations.

## Security release gates

Before any production release, Wobbegong requires at least:

- a dedicated monitored encrypted reporting channel and documented response
  ownership;
- a maintained supported-version and backport policy;
- dependency and artifact provenance, SBOM, signing, reproducible-build goals,
  and verified update/rollback procedures;
- fuzz/property/interoperability/adversarial suites for every exposed parser and
  protocol boundary;
- backup, stale-restore, disaster-recovery, and key-rotation exercises;
- platform-specific secret-storage, permission, lifecycle, installer, and
  physical-device tests;
- independent protocol, cryptography, sandbox, privacy, and implementation
  review appropriate to enabled features; and
- public remediation of findings and limitations.

There is currently no bug bounty or promise of monetary compensation. A future
program must publish its own scope, authorization, reward, eligibility, and safe
testing terms before researchers rely on it.
