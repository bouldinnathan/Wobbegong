# ADR 0013: Linux Secure Text v1 client selection

- Status: accepted
- Date: 2026-08-28
- Decision authority: interim repository owner
- Profile: Linux Secure Text v1 foundation
- Depends on: [ADR 0004](0004-platform-delivery-order.md),
  [ADR 0014](0014-cryptographic-suite-and-key-lifecycle.md), and
  [ADR 0015](0015-storage-engine-blob-and-deployment-topology.md)

## Context

Linux is the first product platform. A UI framework cannot be selected safely
from feature tables because the relevant differences include secret exposure,
FFI and IPC ownership, accessibility, system WebView state, packaging, media
copies, maintenance, and later-platform boundary reuse.

This ADR accepts a measured selection procedure and a fixed client/core
boundary. It intentionally does not select the winning framework or claim an
installable secure client exists.

## Decision

Implement the same Secure Text v1 shell in these serious candidates:

- Tauri 2 with a bundled local frontend;
- Flutter with a generated Rust bridge;
- Slint with Rust; and
- a GTK4 Rust control.

The candidates first consume the existing frozen synthetic fixture. Secure
identity, DM, recovery, acknowledgement, and deletion projections are added
only after the shared `ClientCoreApiV1` command and view contract is fixed.
Every candidate uses the same functional trace, hostile inputs, hardware,
desktop environments, accessibility protocol, and predeclared scoring rule.

Security, boundary correctness, Linux accessibility, secure storage, package
lifecycle, media integration, license compatibility, and coexistence budgets
are hard gates. Among candidates that pass every hard gate, use predeclared
performance, maintenance, dependency, packaging, and portability weights and
publish both weighted and Pareto results. A later ADR names the winner and its
exact versions, process model, supported distributions, limits, and known
defects.

### Client/core authority boundary

The Rust core owns canonical validation, identity and device state,
authorization, cryptographic state transitions, replay and downgrade checks,
encrypted repository access, migrations, durable delivery state, recovery,
deletion, and carrier commands.

The shell owns rendering, navigation, keyboard and assistive-technology
behavior, platform lifecycle, notifications, portals, file selection, media
surfaces, localization, and packaging. The UI receives only the minimum
plaintext view needed for the current unlocked surface. It never receives:

- identity, device, Olm, MLS, route, content, database-wrapping, or recovery
  private keys;
- the recovery authority or authority to approve enrollment;
- a complete decrypted database;
- carrier credentials, raw carrier access, or authorization authority; or
- contributor/compute control APIs as a messaging dependency.

Every command is reauthorized by the core. Framework-specific types and native
Rust layouts do not cross `ClientCoreApiV1`. Cross-boundary records are
versioned and bounded; asynchronous requests have IDs, deadlines,
cancellation, backpressure, and exactly one terminal result. Panics,
exceptions, and foreign-language errors do not unwind across a boundary.

In-process foreign callers must satisfy documented allocation and lifetime
contracts. A shell treated as independently upgradeable or hostile uses
bounded authenticated IPC rather than attacker-chosen pointers. Any local
daemon uses descriptor delivery or a protected runtime directory and a fresh
least-privilege capability; it never exposes an unauthenticated loopback TCP
listener or puts capabilities in argv, environment variables, logs, or public
filesystem metadata.

### Linux secure state

Linux uses the reviewed Secret Service/`oo7` path selected by ADRs 0014 and
0015 for only high-entropy database-wrapping material and the authenticated
store anchor. Lookup attributes and labels are opaque and non-sensitive.

Locked, missing, unavailable, or policy-rejected secure storage makes the
secure client unavailable to unlock. Version 1 has no plaintext state fallback,
machine-ID key, passphrase vault, guardian fallback, or silently generated key
file. This is an intentional fail-closed product state, not a recoverable
warning.

The shell never opens the encrypted repository directly. A rendered plaintext
view may still be observable to screenshots, the clipboard, accessibility
services, input methods, debuggers, or a compromised same-user session. The
support statement describes those OS limits rather than claiming screen-level
confidentiality.

### Candidate evidence

Every serious candidate must demonstrate:

1. strict command/capability allowlists, local-only assets, release-tooling and
   navigation restrictions, and malicious frontend/boundary fixtures;
2. bounded owned buffers, callback and cancellation safety, stale-handle
   rejection, fuzzing, and sanitizer coverage appropriate to its bridge;
3. keyboard-only, Orca/AT-SPI, scaling, localization, right-to-left, focus,
   announcement, and locked-surface privacy behavior on supported Wayland
   environments, with X11 separately labeled;
4. Secret Service locked/unavailable/reinstall/backup/restore behavior with no
   fallback, plus SQLCipher repository lifecycle evidence;
5. portal-based file and screen selection, permission cancellation and
   revocation, and media paths that do not serialize bulk frames through the
   general UI bridge;
6. reproducible package, install, upgrade, supported rollback, purge,
   hardening, dependency, advisory, SBOM, provenance, signing, and update
   evidence; and
7. predeclared cold/warm performance and 8 GiB coexistence measurements.

GitHub release metadata, HTTPS, or a same-service digest may download and stage
a bounded immutable artifact but never authorize its execution. Update
activation remains a separate signed policy and packaging decision.

### Platform continuation

Promotion order remains Linux, GrapheneOS without required Google services,
broader Android, then Apple. Portable core crates compile and test on Linux,
macOS, and Windows from the start as engineering evidence, but this does not
promote those product clients or reorder ADR 0004. Later platforms receive
their own native secure-storage, accessibility, media, signing, packaging, and
physical-device gates.

### Contributor independence

The secure client starts, unlocks, sends, receives, recovers, and deletes with
the contributor subsystem absent. Contribution settings may be a disabled
synthetic fixture during comparison, but a contributor daemon, resource
ledger, compute runtime, or network is never required for Linux messaging
acceptance. Contributor work remains isolated, off by default, and later.

## Alternatives considered

- **Select a framework by preference: rejected.** The security, accessibility,
  packaging, and maintenance differences must be measured.
- **Let the UI own keys or repository state: rejected.** This widens secret and
  authority exposure and duplicates protocol decisions.
- **Provide a passphrase fallback when Secret Service fails: rejected for v1.**
  It conflicts with the selected device-to-device recovery and adds a new
  low-entropy cryptographic profile.
- **Require one framework on every platform: rejected.** A common secure core
  boundary is required; thin native shells may differ when platform hard gates
  demand it.

## Consequences and promotion gates

The candidate set, comparison rule, core authority boundary, and fail-closed
Linux storage behavior are accepted. Framework selection and product promotion
remain open until the measurements and hard-gate evidence above are reviewed
and a follow-up ADR accepts a winner. The current GTK and Qt experimental
fixtures remain synthetic evidence and are not secure product clients.

## Moratoria

The **crypto-economic moratorium** remains active. A UI, package, private
build, or operator setting cannot activate a value-bearing token, wallet,
reward, market, validator, auction, bridge, slashing, or cash path.

The independent **workload-safety moratorium** remains active. A client or
package cannot authorize external anonymous jobs, requester-supplied or
arbitrary code, private AI work, training, or fine-tuning. Lifting either gate
never lifts the other.
