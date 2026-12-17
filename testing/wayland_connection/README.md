# Supplied Wayland connection experiment

Source-only, nondefault Linux experiment. **Not a Wobbegong client, GTK binding,
display provider, application transport, production bootstrap or framework
selection.** This directory is a separate Cargo workspace with its own lockfile;
it is not a member/dependency of the application workspace. `publish = false`,
no default binary, no installation or release artifact. Repository licensing and
release decisions in [LICENSE_POLICY.md](../../LICENSE_POLICY.md) remain open.

## What it does

The executable receives one already-connected AF_UNIX stream as stdin from its
own test parent, validates its shape, duplicates it with CLOEXEC, replaces stdin
with `/dev/null`, and calls public `Connection::from_socket`. The adopted
descriptor must retain the original kernel socket identity. It sends exactly one
public `wl_display.sync` request and awaits its callback. It never opens a
socket pathname, calls `connect_to_env`, creates a registry/surface/window/buffer,
or handles message content, credentials or keys. Same socket identity is a
mechanical observation, not compositor authentication or proof of no aliases.

The child requires no arguments, empty environment, root cwd and null output.
The explicit environment-negative test fails before sending. The child lowers
its own limits to at most 256 MiB address space, two CPU seconds, 64 descriptors
and zero core-dump size without increasing any inherited limit. The parent checks
the actual limits after receiving the sync request. These bounds are containment
of this disposable experiment, not proof of renderer resource safety.

The probe starts a one-second BOOTTIME allowance before entry/adoption and checks
it around event work. `prepare_read` and bounded polling avoid deliberately
calling `roundtrip` or `blocking_dispatch`. The backend still drains incoming
events internally, so a per-call execution bound is **not** established. An
independent parent retains the unreaped child and its process group through
three-second observation bounds, cancellation and checked reaping. Process
termination/EOF does not prove Rust destructor execution or erasure.

This stdin fixture is deliberately incompatible with the secure GUI's bootstrap;
do not use it as a replacement. The current four-pipe protocol is untouched.
Wayland's local protocol and rendered buffers are not E2EE; this experiment
contains only fixed public protocol traffic. Application IPC encryption and all
production gates remain unchanged.

## Pinned dependency inspection

The checked source is **wayland-client 0.31.14**, not the newer version shown by
mutable upstream `latest` documentation. `Cargo.lock` pins 22 registry records,
including platform-specific records not necessarily built on Linux. Six records
are additional to the application lockfile; the other 16 reuse the exact existing
version/checksum identities. This does not add them to the application graph.

| Additional package | Version | Declared license | Declared Rust minimum |
| --- | --- | --- | --- |
| wayland-client | 0.31.14 | MIT | 1.71 |
| wayland-backend | 0.3.15 | MIT | 1.71 |
| wayland-scanner | 0.31.10 | MIT | 1.71 |
| wayland-sys | 0.31.11 | MIT | 1.71 |
| downcast-rs | 1.2.1 | `MIT/Apache-2.0` in its manifest | Not declared |
| quick-xml | 0.39.2 | MIT | 1.56 |

Their cached archive checksums matched registry metadata. Source/manifests,
license files, backend selection, connection adoption and build scripts were
inspected before the experiment was built. Sources were unpacked offline; no
system package or agent was installed. This is a bounded implementation/dependency
inspection, not a qualified security audit, fresh advisory scan, complete SBOM,
license-compatibility decision, or native MSRV execution.

The runner requires exact versions and **empty resolved feature lists** for all
four Wayland packages before building. That selects the Rust backend; system,
dlopen and logging-feature substitution refuses. The scanner is a build-time
procedural macro. Client build script emits check-cfg directives; backend C log
shims require its disabled logging feature; sys native library probes require
disabled system features. The build dependencies `cc` and `pkg-config` still
exist. The Rust backend reads debug configuration and may print errors to stderr;
the child rejects ambient environment and uses null output. No claim that the
library never reads environment variables or logs is made.

## Run

Use a prepared, authorized Linux development host with cached inputs and an
independently authorized private Weston 15 headless staging for `adopted`:

```sh
python3 -B scripts/run_wayland_connection_tests.py --case socketpair
python3 -B scripts/run_wayland_connection_tests.py --case adopted --weston-prefix /absolute/authorized/weston/prefix
python3 -B scripts/run_wayland_connection_tests.py --case event-burst
python3 -B scripts/run_wayland_connection_tests.py --case cancel
python3 -B -m unittest scripts.test_wayland_connection_harness -q
cargo test --locked --offline --manifest-path testing/wayland_connection/Cargo.toml --features connection-experiment --target-dir target/wayland-connection-experiment
cargo clippy --locked --offline --manifest-path testing/wayland_connection/Cargo.toml --features connection-experiment --all-targets --target-dir target/wayland-connection-experiment -- -D warnings
```

Run from the repository root. Cargo output goes under its existing ignored
`target/wayland-connection-experiment`, not this source directory. The runner
uses only locked/offline Cargo commands, creates private `wobbegong-wayland-connection.*`
temporary directories and retains bounded metadata/fixture logs for inspection.
Cargo output is size-checked during execution and after cleanup; this is not a
hard filesystem quota. Probe and Weston output go to `/dev/null`, including on
timeout. Retained files contain no user messages/keys; no private paths or raw child output enter
the fixed JSON result. The harness reuses the existing GTK runner's **owned
process cleanup and explicit headless compositor setup**, not its GTK binding,
GUI automation or secure bootstrap.

| Case | Required observation |
| --- | --- |
| `socketpair` | Exact 12-byte sync request, supplied synthetic callback, exit 0 and EOF |
| `fragmented` | Partial callback does not finish; completed callback succeeds |
| `malformed` | Unknown callback opcode refuses with exit 71, then EOF |
| `closed` | Disconnected supplied peer refuses; no reconnection |
| `silent` | Received request but no reply; original one-second allowance expires with exit 72 |
| `event-burst` | Fixed 48 KiB of irrelevant events do not satisfy sync or reset expiry |
| `cancel` | After receiving the actual request, parent kills the exact owned child; SIGKILL and EOF are observed, then reaping |
| `wrong-type` | Datagram socket cannot stand in for a stream |
| `unconnected` | An unconnected stream is refused |
| `environment` | Forwarded display selector refuses before protocol traffic |
| `adopted` | Real private Weston answers on the supplied connection after its pathname has been replaced with a decoy listener; decoy receives no connection |

`adopted` creates only the runner's own headless/pixman/kiosk compositor with
no configuration, real input devices or ambient display. The parent connects
once, renames that private socket and puts the decoy at the original name before
spawning the probe. The probe receives neither name. This is stronger mechanical
evidence than a working socketpath alone; it is not protection against a
compromised compositor/provider/desktop, attestation or actual displayed pixels.

## What remains

No graphical window or secure-client connection is created. Actual compositor
authorization, supported toolkit adoption (GTK does not consume this Connection),
versioned secure descriptor delivery, authenticated readiness and native lifecycle/
fresh-human dispatch remain separate work. Accessibility, input methods,
internationalization, multimedia, groups, integrations and later-platform product
requirements are not implemented by a low-level protocol probe. See the
[handoff contract](../../docs/SECURE_CLIENT_LAUNCHER_DESIGN.md#display-handoff-decision-and-next-experiment-2026-09-10)
and [execution plan](../../docs/IMPLEMENTATION_STEPS.md).
