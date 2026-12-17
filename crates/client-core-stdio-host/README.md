# Experimental `ClientCoreApi` standard-I/O host

This crate is the strict Rust child-process projection used by experimental
Linux desktop controls. It implements the frozen
`org.wobbegong.client-core-stdio/v1` request/response contract and a separate,
opt-in `org.wobbegong.client-core-stdio/v2` room-browsing slice plus an isolated
`org.wobbegong.client-core-stdio/v3` composer and attachment-lifecycle slice
over one pair of anonymous standard-I/O pipes. A separately compiled v4
response-ownership experiment is described below. Each new mode retains every
earlier operation and response projection. None is a stable protocol, stable
FFI/IPC API, production client, listener, daemon, framework decision, package,
or platform-support claim.

The host implementation uses only standard input and standard output. It opens
no listener, socket, network connection, application filesystem path,
temporary file, log, secret store, or external process. Opaque core handles
never cross the JSON boundary. The projection contains only fixed synthetic
status, profile, room, timeline, unread, composer-template, attachment-metadata,
disabled-contribution views, and feature-only bounded diagnostics. It accepts
no identity, recovery secret, conversation body, file path or bytes, peer
address, caller deadline, executable job, or value.

Both independent moratoria remain active:

- the **crypto-economic moratorium** prohibits live or transferable credits,
  tokens, wallets, rewards, bids, auctions, settlement, and cash paths; and
- the **workload-safety moratorium** prohibits external anonymous jobs,
  requester-supplied or arbitrary code, private AI work, training, and fine-
  tuning.

The `verify_contribution_disabled` operation calls the Rust core for storage,
bandwidth, or compute and accepts only its exact `MoratoriumActive`/`both`
denial. Any unexpected success is a terminal nonzero host exit.

## Protocol modes

All modes use a four-byte unsigned big-endian payload length followed by one
strict JSON object. Input is sequential, request identifiers start at `1` and
increase by exactly one, payloads are at most 65,536 bytes, and malformed or
incompatible input terminates the process silently without an error frame.
JSON nulls, signed integers, floating-point numbers, duplicate keys, unknown
keys, and type-confused arguments are rejected.

| CLI switch | Protocol | Version | Operations |
|---|---|---:|---|
| `--stdio-protocol-v1` | `org.wobbegong.client-core-stdio/v1` | `1.0` | `get_status`, `create_profile`, `approve_second_device`, `unlock_profile`, `lock_profile`, `verify_contribution_disabled` |
| `--stdio-protocol-v2` | `org.wobbegong.client-core-stdio/v2` | `2.0` | every v1 operation plus `select_room`, `timeline_page`, `search_room`, and `mark_room_read` |
| `--stdio-protocol-v3` | `org.wobbegong.client-core-stdio/v3` | `3.0` | every v2 operation plus `composer_preview`, `start_attachment`, `get_attachment`, `advance_attachment`, `cancel_attachment`, and `retry_attachment` |

`StdioHost::new()` and `run_stdio_host()` always select v1. The explicit
`StdioHost::new_v2()`/`run_stdio_host_v2()` and
`StdioHost::new_v3()`/`run_stdio_host_v3()` entry points select v2 and v3. The
underlying synthetic `ClientCoreApi` remains exactly negotiated at its own
version `1.0`; wire-protocol versions are independent.

Every request has exactly this envelope:

```json
{"arguments":{},"operation":"get_status","protocol":"org.wobbegong.client-core-stdio/v2","request_id":1,"version":{"major":2,"minor":0}}
```

V1–V3 success responses contain exactly `ok`, `protocol`, `request_id`, `result`,
and `version`. Modeled errors contain exactly `error`, `ok`, `protocol`,
`request_id`, and `version`. A well-formed version mismatch and state errors
are modeled and nonterminal; structural violations are terminal.

## Version-2 room-browsing slice

The new surface is deliberately closed and bounded:

- `select_room` takes exactly `{"room": SELECTOR}`. `SELECTOR` is one of
  `synthetic-general`, `synthetic-accessibility`, or
  `synthetic-diagnostics`. Its result is exactly
  `{"selected_room":{"selector":STRING,"title":STRING,"unread_count":INTEGER}}`.
- `timeline_page` takes exactly `{"start": INTEGER, "count": INTEGER}`.
  `start` is `0..9999` and `count` is `1..64`. It uses the retained selected
  room and returns exactly
  `{"page":{"has_more":BOOLEAN,"items":ARRAY,"next_start":INTEGER,"total_items":10000}}`.
  `next_start` is always an integer, including `10000` on the terminal page;
  null is never projected.
- `search_room` takes exactly
  `{"term": TERM, "maximum_results": INTEGER}`. `TERM` is `status`,
  `attachment`, or `retry`, and the result bound is `1..20`. It returns exactly
  `{"search":{"items":ARRAY,"truncated":BOOLEAN}}`.
- `mark_room_read` takes exactly `{}` and uses the retained selected room. It
  returns exactly
  `{"unread":{"rooms":[{"selector":STRING,"unread_count":INTEGER}],"total_unread":INTEGER}}`
  with all three rooms in selector order.

Every timeline/search item contains exactly `accessible_label`, `kind`, and
`ordinal`. Ordinals repeat the three fixed rows in order: `status`,
`attachment`, and `retry_notice`. There are 10,000 virtual rows per synthetic
room; no message body, identity, attachment bytes, or caller text is projected.

Room operations before unlock return the exact nonterminal
`{"code":"ProfileLocked"}` error. An unlocked session without a selected room
returns `{"code":"RoomSelectionRequired"}` for page, search, and mark-read.
Lock retains the selected opaque `RoomHandle` internally only so a post-lock
page call is rechecked by the core and returns `ProfileLocked`; it projects no
room content or handle. A later successful unlock clears that retained
selection, so paging, search, and mark-read require a fresh closed room
selection. Missing, extra, out-of-range, unknown, or type-confused arguments
are terminal protocol violations.

## Version-3 composer and attachment slice

The v3 additions remain closed, metadata-only, and synchronously deterministic:

- `composer_preview` takes exactly `{"attachments": ARRAY, "template":
  TEMPLATE}`. `TEMPLATE` is `status-check`, `accessibility-check`, or
  `retry-path-check`. `ARRAY` contains zero through four entries, each exactly
  `synthetic-image-metadata` or `synthetic-document-metadata`; duplicate closed
  entries are permitted. It returns
  `{"composer":{"attachments":ARRAY,"room":SELECTOR,"template":TEMPLATE}}`.
  It stores and sends nothing.
- `start_attachment` takes exactly `{"attachment": KIND, "completion":
  COMPLETION}`. `KIND` is one of the two closed metadata kinds and `COMPLETION`
  is `succeed` or `retryable-failure`. One request is current inside the host;
  no core request identifier crosses the wire. A pending current request cannot
  be replaced, while a terminal current request may be replaced.
- `get_attachment`, `advance_attachment`, `cancel_attachment`, and
  `retry_attachment` each take exactly `{}`. `get_attachment` is idempotent.
  Advance uses fixed internal monotonic time and progresses through 2,500,
  5,000, and 7,500 basis points before the fourth advance installs exactly one
  ready or retryable-failure terminal state. Cancel installs one terminal user
  cancellation. Retry consumes one retryable failure and creates one fresh,
  successful queued request.

Composer attachments and lifecycle results use the same exact metadata object:

```json
{
  "declared_size_bytes": 32768,
  "display_name": "synthetic-image-metadata.bin",
  "kind": "synthetic-image-metadata",
  "media_type": "image",
  "state": {"status": "queued"}
}
```

The document fixture instead has size `65536`, display name
`synthetic-document-metadata.bin`, and media type `document`. State is exactly
one of:

- `{"status":"queued"}`;
- `{"progress_basis_points":INTEGER,"status":"in-progress"}`;
- `{"status":"ready"}`;
- `{"reason":"user","status":"cancelled"}`; or
- `{"code":"synthetic-transient|deadline-expired","retryable":BOOLEAN,
  "status":"failed"}`.

Every v3 addition checks the core lock state and retained closed room selection.
Its modeled errors are `ProfileLocked`, `RoomSelectionRequired`,
`AttachmentRequestRequired`, `AttachmentRequestPending`,
`DuplicateTerminalResult`, `RequestNotRetryable`, and `CapacityExceeded`.
A successful room selection clears the current attachment workflow so it cannot
migrate between rooms, but it does not erase retained request records or restore
their capacity. Lock immediately clears the current projection and every
retained request record; only that successful lock, or restarting this
disposable host, restores request-table capacity. Re-unlock clears both room
selection and attachment projection, requiring a fresh closed selection. The
internal request table remains bounded at 64 records per session, and once
exhausted `CapacityExceeded` remains authoritative across later start/retry
responses until one of those reset boundaries succeeds.

No operation accepts an arbitrary body, filename, path, byte buffer, request
identifier, time, deadline, network endpoint, code, workload, bid, wallet, or
economic amount. Both moratoria remain unconditional in v3.

Delivery order remains exactly **Linux desktop**, then **GrapheneOS/no-Google**,
then **broader Android**, then **Apple**. This host establishes support for none
of them, including Linux.

Run the workspace checks from the repository root:

```sh
cargo fmt --all -- --check
cargo test -p wobbegong-client-core-stdio-host --locked --offline
cargo clippy -p wobbegong-client-core-stdio-host --all-targets --locked --offline -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc \
  -p wobbegong-client-core-stdio-host --no-deps --locked --offline
```

## Feature-only version-4 response ownership

Build explicitly with `--features response-lifetime-evidence`, then use
`--stdio-protocol-v4`. The default build rejects that switch; no environment,
URL, preference or earlier protocol enables it. `StdioHost::new_v4()` and
`run_stdio_host_v4()` exist only with the feature. Normal launchers, package
layouts and existing v1/v2/v3 operations/bytes are unchanged. This host is
synthetic in every mode; the flag is not a production testing backdoor.

V4 uses protocol `org.wobbegong.client-core-stdio/v4` and version `4.0` with
the same strict request envelope and frame/JSON bounds. It retains v3 operations
and adds exactly:

| Operation | Exact arguments | Successful result |
| --- | --- | --- |
| `capture_attachment_view` | `{}` | `{"view":{"view_id":N}}`, where N is this capture's request-envelope ID |
| `consume_attachment_view` | `{"view_id":N}` | Existing fixed `attachment` metadata result, after core recheck |
| `release_attachment_view` | `{"view_id":N}` | `{"released":true}` |
| `invalidate_views` | `{}` | `{"invalidated":true}` |
| `export_diagnostics` | `{}` | `{"diagnostics":{"format_version":{"major":1,"minor":0},"text":"<fixed 14-line core report>"}}` |

Diagnostics is a deliberate extension of this unstable, feature-only v4
experiment, not a change to frozen v1/v2/v3 or a stable compatibility promise.
Older experimental v4 builds reject the new opcode terminally. Use a matching,
explicitly trusted feature host; there is no automatic fallback or downgrade.

`export_diagnostics` calls the existing core export with the host's private
current session, rechecking that it is unlocked. No room selection is required;
an absent profile/session or locked profile returns the nonterminal modeled
error `{"code":"ProfileLocked"}`. Success uses the normal v4 envelope and
`view_generation`. It accepts no path, caller limit, session handle, token or
other argument. The text is the existing core report, not arbitrary backend
output: both format version `1.0` and the exact 14 LF-terminated ASCII lines
are checked, with a maximum of 1,024 bytes. Its fixed header/version, synthetic
fixture, authorized-profile scope and safety flags are followed by exactly five
canonical decimal counts: `active_profiles`, `active_sessions`,
`pending_actions`, `pending_requests`, and `terminal_requests`. This host
requires the first three to be `1`, `1`, and `0`; pending plus terminal requests
must not exceed 64. Extra fields, changed safety flags, malformed counts or an
unexpected core format are terminal refusals, not forwarded diagnostics.

The read allocates no core request or response-view slot, advances no work,
and neither invalidates attachment leases nor renews their deadlines. Its
request-envelope ID still advances the existing synthetic clock, so repeated
reads can reach an attachment or lease deadline without installing a terminal
request outcome. An expired, unadvanced request is still counted as pending.
This synchronous export is independent of the synthetic async
`DiagnosticsReady` result; no preparation request or readiness token is
required. The returned report is a counts snapshot, not a durable/current-state
guarantee, native diagnostic, file export, or production authorization.

The opaque core lease and snapshot stay inside Rust. Wire `view_id` is a
positive integer at most `MAX_INTEGER`, **local to this connection**, not a core
handle, secret, capability, globally unique ID or proof of authority. It never
reuses a capture request ID within a connection. A restarted host can reuse
numeric IDs; clients must bind callbacks/references to their own attachment
incarnation and discard them on disconnect. Sending a naked integer to another
connection supplies no origin information; this protocol cannot authenticate
it as belonging to the previous connection.

Every v4 response, including modeled errors, has exactly one additional
top-level field: `view_generation`, initially 1. Before every structurally valid,
version-matched **attempt** to unlock, lock, select a room, start/advance/cancel/
retry an attachment or explicitly invalidate, the host discards all pending
views and increments this generation. This includes a same-room selection,
already-unlocked refusal or other modeled failure. Version mismatch does not
invalidate; malformed input terminates and clears the v4 owner. Even a direct
`handle_payload` caller cannot continue after a terminal error. Exhaustion closes
and refuses rather than wrapping. Earlier protocols keep their existing behavior.

At most eight captures are retained by the single host owner. Full admission
returns `ViewCapacityExceeded` without another capture. Consume and release are
one-use; unknown, already consumed/released or invalidated references return
`StaleView`. Consumption removes its entry even on expiry or core rejection.
Core validation independently checks current session/unlock/request state, and
the projection rechecks the captured workflow and room. No replacement request
can be substituted for the captured one. Retrying a terminal request remains a
separate core operation, not re-consumption of its view.

The v4 clock is deliberately deterministic: each request-envelope number is
one synthetic time unit. New/retried attachments get a 100-unit core deadline;
captures expire at the earlier of that pending deadline or 5,000 units after
capture. Terminal snapshots have the independent 5,000-unit view lifetime, so
a deadline failure can still be inspected. V1/v2/v3 clocks are unchanged.
`ViewExpired` reports expired capture/acceptance; no operation accepts caller
time/deadline, and no wall-clock timer is implemented. Capturing/reading does
not advance core work or renew its deadline. An expired pending request needs
an explicit normal advance/cancel to install its terminal deadline outcome.

This is a synchronous inherited-pipe fixture, not native lifecycle event wiring,
authenticated IPC, asynchronous delivery, GUI callback ownership or clearing of
already-returned/rendered copies. Slow readers retain a bounded response/table;
there is no unbounded progress queue, but a blocked stream has no host-side wall
deadline. The shared test runner separately bounds calls and owned-child cleanup.
Real UI owners must clear all sensitive surfaces on local failure/disconnect,
lock or invalidation—even if no final response arrives. No native event or secure
operation is connected here. Full Step 09 remains unfinished; production remains
disabled.

The independent fixed [v4 trace runner](../../clients/linux-desktop-spike-fixture/README.md)
drives actual child processes. Its results are synthetic protocol evidence, not
a GUI, crypto, platform-support or independent security-review acceptance result.

```sh
cargo test -p wobbegong-client-core-stdio-host --locked --offline \
  --features response-lifetime-evidence
```
