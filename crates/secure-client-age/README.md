# Secure-client view-age evidence

Status: opt-in Linux timing component, not client runtime, wire, authentication
or a native GUI join. The default `no_std` build exposes only a false runtime
gate. Enable `linux-view-age-evidence` for the safe, fallible Linux clock API.
The separate dependency-free command codec and frozen synthetic stdio are unchanged.

## Timing contract

`LinuxViewAgeClockV1` supplies private, thread-bound age windows for one declared
attachment. Identifiers and `UntrustedViewAgeBudgetV1` are shape-checked **untrusted
correlation**, not proof of issuance, consent, current authorization or peer identity.
No payload, key, path, absolute timestamp or native handle enters this API.

1. Core calls `capture_view` **before** taking a snapshot. Its original deadline
   is that sample plus five seconds; capturing bytes later does not renew it.
2. Client calls `begin_consume` before queueing/emitting the consume control,
   retaining the one-use pending value with that exact control number and scope.
3. After checking current ownership/authorization, core consumes its window via
   `consume_core_view`. It computes whole milliseconds remaining, rounding down.
   Zero, expiry or failure discards the window; no retry of that age object.
4. The authenticated reply must bind attachment, control number, view token,
   projection generation and the 1–5000 millisecond budget. No such wire or
   authentication provider is implemented by this crate.
5. `accept_consumption` consumes the pending attempt on every outcome and fixes
   the client-local deadline at **consume start + budget**, never receipt + budget.
   Immediately before callbacks and display use, `check_current` checks that same
   deadline. Less than one whole millisecond remaining refuses conservatively.

Let the common underlying clock be `T`, core deadline `d = capture + 5s`, client
consume start `s`, and core budget sample `b`. Causality requires `s <= b`.
With `r = floor_ms(d - b)`, `s + r <= b + r <= d`. Thus outbound, inbound, decoder
and callback delays cannot extend capture lifetime. This is our arithmetic
argument under the assumptions below, not a cryptographic or OS scheduling proof.
Using receipt `a` instead would allow `a + r > d` whenever delivery is delayed.

## Clock and ownership assumptions

The implementation uses rustix 1.1.4's fallible BOOTTIME read. Linux BOOTTIME
includes suspended time; MONOTONIC excludes it. Neither wall time nor a GUI/Tokio
timer supplies these samples. [Linux clock semantics](https://man7.org/linux/man-pages/man2/clock_gettime.2.html).

The proof requires the **same Linux kernel/common underlying rate**, with stable
time-namespace offsets throughout each context. Offsets may differ between the
core and client because only durations cross the proposed boundary. Time
namespaces virtualize BOOTTIME and fix their offsets after a member enters.
[Linux time namespaces](https://man7.org/linux/man-pages/man7/time_namespaces.7.html).

Each clock pins `/proc/thread-self/ns/time`, checks nsfs plus device/inode before
and after every sample, and refuses a changed namespace. The original descriptor
remains open to prevent namespace-inode reuse. The nsfs marker follows
[Linux UAPI](https://github.com/torvalds/linux/blob/master/include/uapi/linux/magic.h).
This assumes trusted kernel/procfs and an honest executing process; it is not
hostile-mount provenance or defense against an in-process namespace-swap signal
handler, ptrace/root or a compromised renderer. Process-ID checks refuse inherited
contexts after fork; clock and window types are not `Send`, `Sync` or `Clone`.
The initial pin and up to two temporary handles are the only kernel resources.

Clock failures, malformed/overflowing/regressing values, observed namespace or
process change and exhausted private counters permanently fence the context.
Equal consecutive readings are accepted. There is no fallback. Closing drops
the namespace pin. No raw samples, correlation identifiers, kernel IDs, paths or
backend errors appear in `Debug`/errors or logs (the crate does not log).

`invalidate` advances a private generation for **every** lifecycle notification,
including repeated `Unlocked`, navigation or target change. A client control
high-water mark never resets; gaps are allowed for other control types. The
future protocol must still enforce exact sequence and one-use core view issuance.
Foreign/private-generation bindings refuse; the same public identifiers cannot
move old windows between clock objects. A replacement clock requires attachment
teardown and a fresh authenticated incarnation, not reconstructed pending state.
The clock does not keep an issued-token registry: asking it to capture again
under the same public scope can create a new age object, but never authorizes
reuse of an old snapshot or retired token. The future owner must refuse that
reuse independently and bind each new window to its newly authorized capture.

## Not implemented or established

- Same-kernel/peer admission, authenticated budget transport, response/control
  wire, attachment/resource registry, payload retention and renderer clearing.
- A scheduler or hard real-time erasure: an inactive process cannot clear pixels
  while suspended. The eventual owner must clear before reuse/resume and recheck
  on every wake; copied plaintext/screenshots cannot be retracted.
- Namespace switching, real suspend/resume, VM/kernel migration, checkpoint/
  restore, clock-rate divergence across machines or Android/Windows/macOS/iOS.
- Native authority, encrypted endpoint/GUI integration, production enablement,
  independent security review or physical key/data separation.

This API checks **age only**. A successful age check must never replace any
current peer, native lifecycle, authorization, exact target/snapshot or projection
check in the [response contract](../../docs/SECURE_CLIENT_RESPONSE_CONTRACT.md).
Each object is fixed-size, but attachment-wide count/byte budgets belong to the
future resource owner. The default-disabled runtime gate remains false even
when the evidence feature is selected.

## Verification

```sh
cargo test --locked --offline -p wobbegong-secure-client-age
cargo test --locked --offline -p wobbegong-secure-client-age --features linux-view-age-evidence
cargo clippy --locked --offline -p wobbegong-secure-client-age --all-targets --features linux-view-age-evidence -- -D warnings
```

Local verification on Rust 1.98.1: 27 feature-enabled tests passed, including
640 deterministic timing/offset schedules and two actual local clock/elapsed
checks. Strict all-target Clippy passed. Wider results and limits are recorded
in [testing](../../docs/TESTING.md). Synthetic
samples exist only inside the unit-test binary; public callers cannot inject a
clock or successful authentication permit. Live clock checks are not actual
suspend, different-kernel, cross-process IPC or native desktop acceptance.
