# Independent native endpoint process evidence

Updated: 2026-09-10. The original bounded campaign passed at the revisions below;
the separate joined-file campaign has its own contract and evidence.
This is a bounded test milestone, not production enablement or completion of
Steps 04–08/12–14. The [execution plan](IMPLEMENTATION_STEPS.md) and
[platform test plan](PLATFORM_TEST_PLAN.md) retain their gates and priorities.

## Joined encrypted file campaign (2026-09-10)

`run_native_file_peer_tests.py` is a separate fixed ten-stage campaign. It reuses
the independently created first-device identities and explicit trusted public
OOB bootstrap described below; it does not alter the original peer runner.
Stages 00–03 create and pin the two peers in separate XDG/keyring/store roots.
Every stage uses a fresh endpoint process, private bus and keyring service.

Stages 04–06 join native lifecycle ownership, a real managed file worker,
authenticated retained package intent, physical file publication/opening and
atomic authenticated DM/ACK import. The courier copies only bounded canonical
schema-30 encrypted packages, at most 66,560 bytes. It never copies private
`WBGSEA01` wrappers, endpoint-local proofs, snapshots or keys. Structural Python
validation is not authentication: the recipient endpoint opens the package in
native custody, then authenticates and applies the sealed candidate through the
worker/import transaction. Opening alone grants no message or ACK credit.

Stages 07–09 restart and retry. The sender needs no worker or fresh prekey to
inspect its original intent and republish exactly the original encrypted bytes.
The receiver uses fresh inbound worker IPC, applies no duplicate DM, and
republishes its original ACK package without resubmitting it. The final sender
imports the repeated ACK without a second credit. Inner/outer ciphertext,
original commits, and canonical encrypted repository snapshots are compared;
the receiver projection explicitly checks its settled carrier-accepted ACK.

On success, each endpoint separately observes native custody release, file-job
drain and managed direct-child reap. Failure paths instead rely on outer
disposable namespace containment and do **not** claim normal file/worker drain.
The parent grants stage credit only after exit zero, exact fresh completion and
owned namespace termination. Failed/unverified state is retained, never reused.
Only successfully completed disposable synthetic keyrings/stores are removed.

Build the current own-source artifacts, using Cargo's actual reported paths:

```sh
cargo test --release --locked --offline -p wobbegong-secure-endpoint \
  --features native-linux-file-io-evidence,native-linux-supervised-carrier-test-fixture \
  --lib --no-run
cargo build --release --locked --offline -p wobbegong-carrier-host \
  --features worker-supervisor-evidence --bin wobbegong-carrier-worker-evidence
python3 -B -m unittest scripts.test_native_file_peer_harness
```

Stage private single-link 0700 copies named `endpoint-file-peer-tests` and
`carrier-worker`, with no other entries in the artifact directory. Record their
SHA-256 values; these authorize only explicitly scoped own-build testing, not
downloaded-release execution. The prepared runtime requirements below apply,
plus the managed runner's pinned `/usr/bin/bwrap`:

```sh
python3 -B scripts/run_native_file_peer_tests.py \
  --artifact-dir /absolute/private/artifacts \
  --endpoint-sha256 OWN_BUILD_ENDPOINT_SHA256 \
  --worker-sha256 OWN_BUILD_WORKER_SHA256
```

The new selectors are under the original test prefix plus `file_tests::`;
markers are `file-peer-stage-XX.ready` containing
`native-file-peer-stage-XX-v1` and one newline. Old campaign markers cannot
satisfy these records. Endpoint/stage deadlines remain 90/120 seconds, both
artifacts are revalidated at stage boundaries, and native opt-in early returns
never count as execution.

All ten stages **executed natively and passed**, exit zero, in one fresh local
invocation on 2026-09-10. No failed native state or retry of the campaign was
needed. The local Linux run used the prepared GNOME Keyring 50 runtime
described below. Its distribution signature passed verification. The daemon,
package, public keyring, revocation inputs and pinned unshare/Bubblewrap
identities matched. This runtime depends on host libraries. These checks
do not authorize downloaded releases.

The endpoint artifact contained 20,436,640 bytes and had SHA-256
`27b7c1b5ff14dfea7d0ab335cb0dafa2915827ea3783228dc9be0c338352c6dc`.
Worker: 483,992 bytes, unchanged SHA-256
`c182fd0997ab451fcbf3f2c638e874a952ef1e5db0fc282146801de7685bfc71`.
The 502-input build manifest (480-entry review selection plus retained build/
verification inputs) has SHA-256
`dbc63e9d4bbbc58c02ff80824185e12c1d925ef23195ed0a0f5bb2de1d91feac`;
all entries matched before admission and after execution. Final results-only
documentation edits are recorded separately from frozen executable inputs.
The runner removed only its two disposable synthetic stores/keyrings. Artifacts,
manifests and bounded results remain retained. The outside-namespace postcheck
reported zero scratch entries, known fixed fixture/campaign processes and
unreadable same-UID entries; this is not arbitrary-process identity proof.

Verification also reports 948 endpoint/repository Rust passes, 13 ignored;
966 Python tests, 16 skipped, no failures/errors. Primary reran 91 focused
runner/inventory checks after reviewing delegated work. Combined and file-only
strict Clippy, strict affected rustdoc, default endpoint and workspace all-target
compilation, formatting, source/docs/wire/foundation/workflow/phase/traceability
and diff checks passed. The primary corrected a queue-only readback assumption
and a stale-output test that had stopped at an earlier guard. Internal agent
review is not qualified security/cryptographic signoff, and no hosted/MSRV or
fresh advisory result is claimed.

Read-only discovery returned `connection_unreachable` for all four test
hosts. No remote command, transfer, install or profile change ran.
This remains a sequential same-user/same-host integration fixture, not two-host
delivery, GUI, live discovery, QUIC/fallback, desktop lock/suspend, arbitrary
process quiescence, power-loss, physical key/data separation or qualified review.
Production and `LocalDurable` remain disabled; later platforms remain advisory.

## What the campaign tests

Two independently created first-device identities use separate private XDG
directories, genuine Secret Service keyrings and encrypted repositories. Every
stage starts a fresh endpoint test process and private bus/keyring service. No
endpoint constructs a peer repository configuration or opens the other store.
The same-user, same-host parent orchestrates an offline file courier:

| Stage | Endpoint | Required result |
| --- | --- | --- |
| 00 | Sender | Create native identity, issue prekey/invites, check three invite cancellation cuts |
| 01 | Receiver | Independently repeat creation, issuance and the three cancellation cuts |
| 02 | Sender | Pin receiver's authenticated public identity history |
| 03 | Receiver | Pin sender's authenticated public identity history |
| 04 | Sender | Encrypt and atomically retain one signed DM and sealed outbox intent |
| 05 | Receiver | Authenticate/decrypt, commit once, and queue encrypted ACK |
| 06 | Sender | Authenticate/commit ACK and credit the one recipient device |
| 07 | Sender | Retry exact send after restart with unchanged ciphertext/state |
| 08 | Receiver | Redeliver exact DM and requeue ACK with unchanged state |
| 09 | Sender | Redeliver exact ACK with unchanged state and one ACK credit |

Receiver readback checks the authenticated plaintext and retained catalogue
inside its own endpoint. Sender readback checks its original signed content,
outbox operation and exact ciphertext. Canonical encrypted repository snapshot
digests fence each retry. Local proof records remain local: the courier never
copies private role material, content keys, store paths, plaintext messages or
snapshot/proof records.

## Deliberately limited bootstrap and courier

`WBGPUB02` is a private fixture aggregate, **not a public product wire format**.
Its maximum size is 148,560 bytes: canonical V2 identity history (up to 147,456),
two canonical bootstrap records (up to 512 each) and 80 bytes of framing/root/device.
The inner invite is registered schema 6/profile 4; the explicit public one-time
prekey is new schema 29/profile 2, never schema 7's opaque native bytes. Lengths
are exact and the old `WBGPUB01` aggregate is refused. Native initialization
issues the actual persisted one-time key and uses the new fixed, custodied
`issue_contact_invite_v1` operation. The endpoint verifies the root pin, history,
active selected first-device credential, signed invite direction/expiry and
existing prekey authorization statement through public feature-gated APIs.

The owned parent pins each root from that identity's fresh initialization output
and privately supplies it to the other endpoint. This is explicit trusted
out-of-band fixture bootstrap, not user safety-code comparison, public discovery,
encrypted transport, TOFU acceptance or a product trust workflow. Public codecs
and direct native invite issuance are now implemented as integration evidence;
qualified review and a lifecycle-fenced user ceremony remain missing.

Invite signing uses its own domain and binds schema/profile, root, fresh random
material, expiry and direction. The legacy invite and existing prekey signature
statements remain unchanged; exact definitions and limitations are in the
[canonical profile](schemas/secure-v1/canonical-cbor-profile.md). No clock,
single-use ledger, recipient binding or membership permission is implied.
Cancelling invite issuance before preparation, after signing, or before return
must clear held roles, keep the owner fenced and leave encrypted stored state
unchanged. Each initialization stage executes all three cuts, requires fresh
unlock, and checks successful independent random issuance without store mutation.
This direct-session operation does not observe desktop lock/suspend or supply
the lifecycle facade's publication fence; it must not be wired straight into a GUI.
The lifecycle controller now has a separate matching invitation operation with
owner-completion and buffered-reply consumption checks. Each initialization also
exercises six manual observation cancellations (three cuts × lock/suspending),
one same-poll revocation, one buffered native-success refusal and successful
lifecycle issuance. A subsequent queued manifest operation proves the invitation
finished without polling its original caller. Independent request/fixture bounds
fail rather than hanging indefinitely. Failed stages rely on the existing outer
namespace cleanup and state-retention rules, not successful cleanup assertions
that a panic skipped. These additions remain manual-observation evidence, not
actual desktop events or rendered GUI invalidation.

`WBGSEA01` is a private courier wrapper: magic, nonzero durable operation ID,
length and exact opaque canonical carrier bytes, bounded to 65,580 bytes. Actual
DM and ACK payloads use the existing endpoint/path encryption and authentication.
The Python courier validates only coarse framing; Rust validates canonical wire
and actual endpoint authentication. A syntactically valid envelope is not proof
of authenticated delivery.

The ten tests are behind the native integration-evidence feature, Rust test
compilation and explicit fixture opt-ins. There is no ordinary client launcher,
arbitrary test/command selector, network listener, dependency or production gate
change. Endpoint codecs and native issuance remain behind integration-evidence
features; pure identity invite types/statement/verification are available in the
identity foundation without enabling a production endpoint or signer.

## Reproduction

On a prepared Linux test host, build the current own-source test executable:

```sh
cargo test --release --locked --offline -p wobbegong-secure-endpoint \
  --features native-linux-integration-evidence --lib --no-run
```

Use the executable path Cargo actually reports. Stage a copy named
`endpoint-peer-tests` in a newly allocated private directory containing only that
file. Directory/file modes must be 0700; the file must be a regular, current-user,
single-link ELF with its matching SHA-256 and size at most 64 MiB. Digests establish
own-build integrity, not publisher authorization. Then run:

```sh
python3 -B scripts/run_native_peer_process_tests.py \
  --artifact-dir /absolute/private/artifacts \
  --endpoint-sha256 OWN_BUILD_SHA256
```

The host needs the runner's pinned `/usr/bin/unshare`, user/PID/mount namespaces,
`dbus-run-session`, `gdbus` and genuine `gnome-keyring-daemon`. Use a minimal
prepared environment and record exact tool identities. The runner sets private
XDG directories, scrubs inherited test/DBus/loader overrides, and does not change
HOME or install tools. No SSH host is selected by this runner.

Each native stage is bounded to 120 seconds (endpoint execution: 90 seconds).
Fresh exact stage records prevent a missing selector, early return or stale
success marker from passing. Standard output/error from native tests and daemons
is discarded; only fixed stage/result labels are reported. Only our unreaped
launcher's reserved process group may be signaled. Namespace-init pidfds are
termination observations, never signal/reap authority over discovered PIDs.
Both allocated roots are removed only after complete campaign success and
confirmed cleanup; failed or unverified state is retained and never reused.

Portable checks:

```sh
cargo test --locked --offline -p wobbegong-secure-endpoint \
  --features native-linux-integration-evidence --lib peer_process_tests::records::tests
python3 -B -m unittest scripts.test_native_peer_process_harness
cargo test --locked --offline -p wobbegong-secure-identity --test contact_invite
cargo test --locked --offline -p wobbegong-secure-endpoint \
  --features integration-evidence --test bootstrap_wire
python3 -B -m unittest scripts.test_secure_bootstrap_wire
python3 scripts/validate_secure_bootstrap_wire.py
```

The eleven pure Rust record tests use genuinely signed portable identities but
synthetic public prekey/envelope fixtures; they are not native session evidence.
Running the ten native test names without their explicit environment can return
early and must not be counted as native execution.

## Evidence and remaining work

### Lifecycle-bound bootstrap rerun

One fresh local Linux invocation passed all ten stages on 2026-09-09, exit zero.
It executed the original six direct invitation cancellation cuts plus twelve
lifecycle observation cancellations, two same-poll revocations and two buffered
native-success refusals, followed by fresh-controller issuance and the full
encrypted DM/ACK/restart/retry campaign. Custody release was observed before
controller shutdown; independently reopened encrypted model digests were unchanged.
The two disposable stores/keyrings were cleaned, scratch count was zero, and
the fixed worker/readability/canary scan returned zero in all categories.
No native retry or failed state was needed for this invocation.

All 206 selected source inputs, artifact and prepared runtime hashes matched
afterward. The bundle retains fixed result labels and a manifest limited
to the selected sources. The run used the same Linux environment and
GNOME Keyring 50 runtime described below.

| Retained lifecycle input | SHA-256 |
| --- | --- |
| Endpoint test ELF, 18,226,336 bytes | `643a27a15855095e449aa5804e36f36cf85b9a7ee456c45e11a285f21d74195d` |
| Selected-source manifest | `85dd4f76e7e13a6b94454d6e212714f0f08d4706ff87843bfbbfd49e73530d4d` |
| Unchanged peer runner | `44830c4b0507af101122587e514f5a2fbbe1863094052966b4e3c605448d25a0` |

Eleven new memory-only delayed-reply tests and five public invitation refusal
tests pass. The broader lifecycle selection with supervised-carrier test features
reports 87 passes/two ignored, including opt-in native bodies that returned without
native execution; this is not evidence of running those desktop/DBus cases.
Six existing downstream lifecycle, seventeen view and four closed-production-gate
tests also pass. The peer/custody/governance Python selections total 499 passes.
Four compile-fail documentation tests, default endpoint compilation, strict
native and supervised-test-feature Clippy, strict supervised-feature rustdoc,
formatting and documentation/gate/traceability checks pass. These are local
results, not hosted/MSRV execution or independent security sign-off.

Manual observations do not prove actual desktop lock/suspend, GUI clearing,
instant erasure, physical separation, network delivery or independent review.
Read-only readiness checks on three Linux guests each returned no route
to host. No remote OS or tool readiness or native execution was
established. No retry, transfer, installation or host-profile change followed.
These remote checks used the remote-ssh-work skill and do not change the scope
or result of the local campaign. Earlier runs below cover their own revisions.

### Public bootstrap rerun

The updated ten-stage campaign passed in one fresh local native invocation on
2026-09-09, exit zero, including six real invite-future cancellation cuts.
All 203 selected source inputs and the endpoint, runner and runtime
identities matched after execution. The scratch directory was empty.
The fixed worker/readability/canary scan also returned
zero for each category. No retry or failed state was needed for this campaign.
The selected manifest covers runtime/native fixture inputs, not the entire
dirty tree or every new downstream test/governance file.

| Retained bootstrap input | SHA-256 |
| --- | --- |
| Endpoint test ELF, 18,139,712 bytes | `de326fe56e2f2c7ed7535fc05755cf3413cb7ead6b09b5dffafeaccbd84d6157` |
| Peer runner | `44830c4b0507af101122587e514f5a2fbbe1863094052966b4e3c605448d25a0` |
| Selected-source manifest | `f722329ca1578a12cd96e0035151c4c406599ab52d10a64f9311847d0c7ab1af` |

Host and prepared runtime are the same as below; this adds no SSH, hosted,
different-kernel or physical-device coverage. Ten identity-invite tests, eleven
bootstrap-codec tests, eleven private-record tests and four production-gate
tests passed. Published Python-cryptography-generated signature fixtures are
cross-checked by Rust, including exact canonical bytes and signature preimages.
The synthetic prekey signature vector is not authenticated native history.
The independent Python oracle checks flat bounded structure only, not signatures
or points. Its 15 adversarial tests and 25 peer harness tests pass within 363
combined governance/harness checks. Strict affected native-feature Clippy,
default endpoint compilation, strict rustdoc, formatting, documentation,
wire/foundation/workflow/gate/traceability and diff checks also passed.
Neither test implementation nor agent review is independent security
sign-off; all review/promotion flags remain false.

### Earlier private-bootstrap baseline

One fresh invocation on 2026-09-09 exited zero with all ten required stage
records and `NATIVE_PEER_PROCESS_RUN_OK`. Each stage's owned launcher was reaped
and admitted namespace-init termination observed before its completion was
accepted. No native retry or failed peer-process state was needed. Both newly
allocated keyrings/stores were cleaned; scratch entry count was zero. The fixed
postcheck found zero experiment workers, unreadable process entries or canary
roots. That separate scan is not general process-tree proof or reap authority.

The local Linux run used the prepared GNOME Keyring 50 runtime. It covered
one kernel and excluded hosted CI, SSH, MSRV and physical-device testing.
The retained bundle contains redacted results and a 197-input source
manifest. All selected source inputs matched afterward.

| Retained input | SHA-256 |
| --- | --- |
| Endpoint test ELF, 18,113,760 bytes | `bc2e52b0978b4a272003de984fca51f282fce161d2022853f1c980adcc5d8d44` |
| Peer runner | `0ac342acb183d4e2c28d8afc85a76e6ca58ac0f76bcb542408ca45943a9b80db` |
| Selected-source manifest | `cc47d0f979614650b17c749b61ece3405ff2b023c08385b0eaa3b0842c45599d` |
| Prepared keyring daemon | `b9a71f6b4c4bfaf1759a99036b7b3ab6cf98b2b479c0c2a24f02f5f2ca53958b` |
| Pinned unshare | `1fd26966b5ef37a3021e00059a00afb4ddc3fcee181ba2431001f08a372e5179` |

The eleven pure Rust record tests, four downstream production-gate tests and
24 peer-runner Python tests passed; 143 combined peer/namespace/managed runner
and review-packet Python checks passed. Default endpoint compilation also passed.
Strict native-feature endpoint Clippy,
formatting, documentation, wire structure, foundation and gate/traceability
checks passed. Primary review added explicit returned-send receipt matching
against its retained commit and strengthened missing/malformed marker,
proven-dead failure retention and exact non-proof courier fixtures. These are
implementation reviews, not qualified independent cryptographic sign-off.

This experiment is sequential store-and-forward on one cooperative Linux host,
not simultaneous clients, hostile same-UID isolation, a network/SSH exchange,
physical key/data separation or a security review. It does not use the carrier
worker's new bounded FileBundle staging/export interface, QUIC,
Tor/I2P, the GUI or recovered-device bootstrap. A public encrypted content-read
facade also remains separate work; current readback is test-local.

Next: complete lifecycle-fenced contact ceremony and review/implement opaque
file-bundle handoff contracts, then exercise independently running endpoints
through actual transport on two prepared Linux machines. Public codecs alone
do not supply an encrypted bootstrap channel. Keep remaining namespace-cleanup/fault/desktop/review
acceptance work open. Groups, media/files/memes, voice/video/screensharing,
integrations, distributed storage/contribution/scaling and later platforms remain
in the full plan. Production, `LocalDurable`, physical-separation and moratorium
gates remain closed; later-platform evidence remains advisory for Linux release.
