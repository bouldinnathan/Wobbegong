# Experimental Linux desktop spike fixture

This directory contains framework-neutral, dependency-free fixtures and a
shared measurement harness for the experimental Linux child boundary. They are
spike inputs, not stable schemas, protocols, conformance vectors, product APIs,
framework decisions, UI or display results, accessibility results, installable
packages, performance results, security reviews, or Linux-support claims.

The canonical [`fixture.v1.json`](fixture.v1.json) transcript contains exactly
eight sequential operations: status, profile creation, simulated second-device
approval, unlock, one denied activation request for each of storage, bandwidth,
and compute, then lock. It fixes every expected projection and protocol bound.
The locked projections contain only profile and status state. Any content key,
wrong value, extra field, noncanonical fixture encoding, response mismatch, or
out-of-order request fails closed.

The separate canonical [`fixture.v2.json`](fixture.v2.json) transcript contains
exactly fourteen sequential operations over
`org.wobbegong.client-core-stdio/v2`: the same status/profile lifecycle, exact
selection of `synthetic-general`, two 64-row pages at starts 0 and 64, the exact
20-result `attachment` search, marking the selected room read, all three
mandatory contribution denials, lock, and a post-lock timeline request that
must return only `ProfileLocked`. The two pages expose ordinals 0 through 127
from the fixed 10,000-row model; they do not prove that any candidate UI
virtualizes, renders, or navigates those rows.

The isolated canonical [`fixture.v3.json`](fixture.v3.json) transcript contains
exactly 36 operations over `org.wobbegong.client-core-stdio/v3`. It adds a
closed, preview-only composer and one host-held metadata request: queued state,
manual 2,500-basis-point progress, cancellation, a fixed transient failure,
one-use retry, completion, idempotent reads, both-moratoria denials, lock
redaction, and fresh-selection requirements after re-unlock. Composer input is
limited to three fixed templates and zero to four values from a two-member
attachment-metadata enum. No request handle, clock, deadline, message text,
path, filename, bytes, network target, value, or workload crosses the wire.

## Operation examples and explicit version changes

The table covers all 21 operations admitted by the synthetic host. “Since”
identifies the first explicit protocol mode; v4 additionally requires the
`response-lifetime-evidence` build feature. These are synthetic examples, not
native account creation, authentication, message sending or file transfer.
Run the existing fixed traces to establish the required state and exact expected
results. The [supplemental executable examples](tests/test_version_examples.py)
also run the complete v2 browsing trace in v3/v4 and check v4 diagnostics export.
The frozen fixture files are unchanged.

| Operation | Since | Example `arguments` | Required state / expected behavior |
| --- | --- | --- | --- |
| `get_status` | v1 | `{}` | Reports the fixed experimental, local-only status |
| `create_profile` | v1 | `{}` | Creates the single synthetic profile |
| `approve_second_device` | v1 | `{}` | Simulates approval for that profile |
| `unlock_profile` | v1 | `{}` | Requires the simulated approval |
| `lock_profile` | v1 | `{}` | Clears authorized projections |
| `verify_contribution_disabled` | v1 | `{"resource":"storage"}` | Returns `MoratoriumActive`; traces also cover bandwidth and compute |
| `select_room` | v2 | `{"room":"synthetic-general"}` | Requires unlocked profile; selects a fixed room |
| `timeline_page` | v2 | `{"count":64,"start":0}` | Returns bounded rows of the selected synthetic room |
| `search_room` | v2 | `{"maximum_results":20,"term":"attachment"}` | Returns the fixed bounded search result |
| `mark_room_read` | v2 | `{}` | Marks the selected room read |
| `composer_preview` | v3 | `{"attachments":["synthetic-image-metadata"],"template":"accessibility-check"}` | Preview only; requires selected room |
| `start_attachment` | v3 | `{"attachment":"synthetic-image-metadata","completion":"succeed"}` | Starts the host-held metadata request |
| `get_attachment` | v3 | `{}` | Reads its current fixed state |
| `advance_attachment` | v3 | `{}` | Advances the synthetic pending request |
| `cancel_attachment` | v3 | `{}` | Cancels the pending request |
| `retry_attachment` | v3 | `{}` | Requires a retryable failed request; one-use retry |
| `capture_attachment_view` | v4 | `{}` | Captures a bounded one-use view ticket |
| `consume_attachment_view` | v4 | `{"view_id":8}` | Uses the exact ticket returned at step 8 of the fixed v4 trace |
| `release_attachment_view` | v4 | `{"view_id":11}` | Releases the exact ticket returned at step 11 of that trace |
| `invalidate_views` | v4 | `{}` | Invalidates outstanding view tickets |
| `export_diagnostics` | v4 | `{}` | After unlock, returns the exact bounded count-only diagnostic text |

Requests use the selected mode's envelope, a strictly increasing `request_id`,
and exact `version` (`major` equals the mode, `minor` is zero). Changing modes
requires a new process launched with its explicit `--stdio-protocol-vN` switch;
there is no in-process upgrade, automatic fallback, or cross-mode ticket transfer.
A valid envelope with an unsupported minor version returns `VersionMismatch`
and consumes its request ID. An envelope from another mode terminates the host
without dispatching subsequent requests. Diagnostics remain rejected in v1–v3,
and a default build rejects the v4 switch. The executable tests check these
rules against the actual host, including the next request after refusal.

With both retained host artifacts explicitly configured, run:

```sh
python3 -B -m unittest discover \
  -s clients/linux-desktop-spike-fixture/tests \
  -t clients/linux-desktop-spike-fixture -p test_version_examples.py -v
```

Set `WOBBEGONG_CORE_HOST` and `WOBBEGONG_RESPONSE_CORE_HOST` to absolute paths
as in the host-build instructions below; otherwise the relevant tests skip.
The separately versioned secure CBOR command catalogue is a different boundary;
its syntax examples do not make those commands available through this host.

The v1 artifact remains byte-for-byte frozen at SHA-256
`ba4628a8f2d8d08f453f0615e2a32686627baf6276be84c5d68faa93c98ed41a`.
The independently pinned v2 artifact has SHA-256
`953b7b604d1c757927feffcdb231b7027361b91615dcb4c08ffa044609f61cb3`.
The independently pinned v3 artifact has SHA-256
`c28646841cfd0a430bf1d5887a3ab9b028f5af6a6d4d399a485c1cdf2b9bea94`.
No runner accepts a caller-supplied fixture, transcript, protocol, or expected
result. The v1 and v2 artifacts and entry points remain byte-for-byte isolated
from v3.

Both independent moratoria remain active. The crypto-economic moratorium
prohibits live or transferable credits, tokens, wallets, rewards, bids,
auctions, settlement, slashing, and cash paths. The workload-safety moratorium
prohibits anonymous external jobs, requester-supplied or arbitrary code,
private AI work, training, and fine-tuning. The three resource requests must
all return exactly `{"code":"MoratoriumActive","moratorium":"both"}`.

## Run

Build the existing experimental host, then pass its absolute path to the
standalone v1, v2, or v3 runner:

```sh
cargo build -p wobbegong-client-core-stdio-host --locked
PYTHONDONTWRITEBYTECODE=1 python3 -I -B \
  clients/linux-desktop-spike-fixture/run_fixture.py \
  --core-host "$PWD/target/debug/wobbegong-client-core-host"
PYTHONDONTWRITEBYTECODE=1 python3 -I -B \
  clients/linux-desktop-spike-fixture/run_fixture_v2.py \
  --core-host "$PWD/target/debug/wobbegong-client-core-host"
PYTHONDONTWRITEBYTECODE=1 python3 -I -B \
  clients/linux-desktop-spike-fixture/run_fixture_v3.py \
  --core-host "$PWD/target/debug/wobbegong-client-core-host"
```

The v1 entry always launches `--stdio-protocol-v1`; the v2 entry always
launches `--stdio-protocol-v2`; and the v3 entry always launches
`--stdio-protocol-v3`. The original public `run_fixture(core_host)` and v1 CLI
behavior are unchanged. Each later version has a separate fixed runner rather
than exposing a version or transcript parameter.

The harness code opens no network connection and writes no report file. It
copies the canonical no-follow regular host file into a private sealed Linux
memory file, hashes that immutable snapshot, executes the exact snapshot through
`/proc/self/fd`, communicates over bounded anonymous standard-I/O pipes,
suppresses host diagnostics, and emits one canonical JSON report to standard
output. The report includes the executed snapshot's SHA-256 but excludes its
path, host output, and explicit machine or environment identifiers. The
selected host is trusted reviewed input, not a sandboxed executable: a different
or malicious executable could independently access files or the network, move a
descendant into another process group or session, or otherwise exceed the
harness-owned behavior.

The runner therefore requires Linux support for sealable executable memory
files, `/proc/self/fd`, and PID file descriptors. Missing kernel facilities fail
closed as `HostUnavailable`; this is not a broader Linux compatibility claim.

`spawn_ns`, `startup_to_first_response_ns`, per-step `elapsed_ns`, and
`total_ns` use Python's monotonic `perf_counter_ns`. They are raw observations,
not thresholds, benchmarks, budgets, regressions, or performance claims. The
timings can still fingerprint hardware, load, or runtime conditions and must be
treated as potentially identifying local telemetry. The fixed call and
shutdown timeouts bound ordinary pipe calls and original-process-group cleanup;
they are not acceptance targets, a globally bounded spawn/sandbox guarantee, or
containment for a child that joins or creates another process group or session.

Run the mutation/unit suite from the repository root:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover \
  -s clients/linux-desktop-spike-fixture/tests \
  -t clients/linux-desktop-spike-fixture -v
```

The actual-host integration test is skipped unless
`WOBBEGONG_CORE_HOST` names an absolute compiled executable:

```sh
WOBBEGONG_CORE_HOST="$PWD/target/debug/wobbegong-client-core-host" \
  PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover \
  -s clients/linux-desktop-spike-fixture/tests \
  -t clients/linux-desktop-spike-fixture -v
```

The shared and version-specific hostile runner tests cover fragmented,
zero-length, oversized,
truncated, early-EOF, timeout, nonzero-exit, trailing-output, stuck-shutdown,
in-place source mutation, descendant-held-pipe, and new-process-group escape
cases. Descendants in the original process group are killed while the unreaped
leader keeps that process-group identity reserved. A new process group is an
explicitly tested nonclaim and is not contained without a cgroup or equivalent
operating-system boundary.

The v2 and v3 fixtures add no arbitrary room identifier, conversation input,
file, path, peer, network destination, persistent state, native service, value,
or workload surface. V3 covers only the synthetic boundary portion of the ADR
0013 common slice; it is not a production common vertical slice and performs no
real message composition, send, attachment I/O, or transfer. This directory
contains no application framework, package recipe, native service integration,
displayed GUI, or later-platform target. The canonical Rust host and normal
fixture lifecycles do not spawn a child that leaves their original process
group/session; the hostile test alone creates and explicitly reaps a controlled
new-process-group escape to prove the documented noncontainment. Nothing here
lifts either moratorium or changes the recorded platform delivery order.

## Feature-only v4 response-owner trace

The separate code-defined [v4 oracle](wobbegong_linux_fixture/protocol_v4.py)
and [runner](run_fixture_v4.py) exercise the feature-only
[Rust response-owner bridge](../../crates/client-core-stdio-host/README.md#feature-only-version-4-response-ownership).
They accept only the fixed transcript, not caller-supplied expectations, clocks,
URLs, state paths, scripts or arbitrary message/file data. Its canonical digest
identifies the generated trace; no new on-disk JSON fixture is implied.
Existing v1/v2/v3 fixture bytes, validators and runners are unchanged.

Use a separate build directory so the normal host remains a default build:

```sh
response_build_dir="$(mktemp -d /tmp/wobbegong-response-host.XXXXXXXX)"
cargo build --locked --offline -p wobbegong-client-core-stdio-host \
  --features response-lifetime-evidence --target-dir "$response_build_dir"
python3 -I -B clients/linux-desktop-spike-fixture/run_fixture_v4.py \
  --core-host "$response_build_dir/debug/wobbegong-client-core-host"
WOBBEGONG_RESPONSE_CORE_HOST="$response_build_dir/debug/wobbegong-client-core-host" \
  python3 -B -m unittest discover -s clients/linux-desktop-spike-fixture/tests \
  -t clients/linux-desktop-spike-fixture -p '*v4.py' -v
```

Without the separate `WOBBEGONG_RESPONSE_CORE_HOST` opt-in, the actual-v4-host
test explicitly skips; ordinary oracle tests still run. The runner uses the
existing Linux-only sealed executable snapshot, inherited pipes, per-call
deadlines, strict frame/JSON parsing and owned-child cleanup. Reports include
artifact/trace hashes and aggregate per-step timings, not host paths, IDs or
payloads. Those timings are observations, not performance gates.

The trace checks one-use captures, releases, capacity and invalidation across
synthetic workflow changes. Wire references and generations are local to one
connection, not authentication or global identity. No asynchronous GUI callback
owner, native lifecycle join, OS lock/suspend or rendered-content erasure is
implemented by this runner. This evidence does not select a GUI framework or
enable production, secure operations or later-platform requirements.
