# First-device private-role evidence

Status: implemented behind the nondefault endpoint `integration-evidence`
feature; production identity creation, private-role unlock, sending, and
`LocalDurable` remain disabled. This describes the portable part of execution
[Step 04](IMPLEMENTATION_STEPS.md). The subsequent
[native custody implementation](NATIVE_CUSTODY_EVIDENCE.md) adds a separate
nondefault native session with isolated live-service evidence. Real graphical
acceptance and qualified independent review remain open.

## Native owned incoming ACK queue — 2026-09-08

Both native owner kinds and lifecycle facades now expose
`prepare_and_commit_incoming_ack_v1` under the nondefault native evidence
feature. A fixed-size owned intent carries the incoming handle, verified peer,
current bucket and exact return route. It carries no original carrier input,
plaintext, wrapping key, signer, raw repository or arbitrary callback.

The first poll fences the owner and drops cached private roles. Scoped native
custody restores current authority and complete known-history continuity, then
prepares the existing portable ACK effect. Only sealed state and opaque commit
metadata leave that callback. New queueing commits against the exact native
anchor; retained queueing makes no transaction. Both paths reauthenticate
custody/history and check the exact prepared receipt before reinstalling roles
and returning sealed bytes. A cancelled or refused handle remains fenced.

The fixed lifecycle command uses the unchanged bounded queue, observation/epoch
admission, cancellation/deadline and final publication checks. ACK work neither
unlocks nor renews idle time. A revoked reply can hide a committed result;
explicit fresh unlock and exact retry recover the original sealed submission.
Direct native calls provide custody but not that lifecycle publication fence.
V1 refusal, exact retained-route semantics and separate receive/queue receipts
remain unchanged. No dispatch, ACK-of-ACK, sender-side ACK application,
`LocalDurable` or production authority is added.

The [native test contract](TESTING.md#native-owned-incoming-ack-queue-2026-09-08)
distinguishes two owner roundtrips, 16 future-drop cuts and four injected final
publication revocations from actual ACK process-death or desktop acceptance.
See the [execution ledger](NATIVE_CUSTODY_EVIDENCE.md#native-owned-incoming-ack-queue--2026-09-08)
for six successful current-artifact native/fault-service SSH suites on Ubuntu,
Fedora and Arch, their exact 24/27 completion contracts and verified cleanup.
They share one kernel and do not prove ACK-specific process death. Physical
separation, qualified review,
real graphical lock/suspend acceptance and all production gates remain open or
disabled as previously recorded.

## Native owned incoming messages — 2026-09-08

First and ordinary recovered native sessions, plus both lifecycle facades,
expose `receive_and_commit_dm_v1` under the nondefault
`native-linux-integration-evidence` feature. They accept the bounded sealed
`OwnedIncomingRequestV1`, not caller wrapping keys, plaintext, a signer or a raw
repository. Its caller-authenticated expected route and current expiry bucket
remain evidence inputs, not a production route registry or trusted clock.

The first poll synchronously fences the native handle, takes the repository and
drops cached private roles before awaiting custody. The scoped callback restores
current roles, checks complete known-history continuity and prepares the
[existing authenticated incoming effect](TESTING.md#owned-incoming-endpoint-2026-09-08).
Only sealed account/content/ratchet/ACK state and opaque commit metadata leave
that callback. The exact native anchor commits the whole effect; a retained
retry makes no new transaction. Fresh custody/owner restoration, history
continuity and the exact prepared commit receipt are checked before returning
the outcome. A dropped future cannot restore the old owner implicitly.

The fixed lifecycle queue owns one bounded ciphertext copy, clears it on drop,
and carries no arbitrary callback, private key or plaintext view. Both owner
kinds share unchanged revision/epoch admission, cancellation, deadlines and
final same-poll publication checks. Incoming traffic does not unlock or renew
idle time. A successful native commit may survive cancellation or a revoked
result; explicit fresh unlock and an authenticated exact-inner retry reconcile
it. Direct native methods supply custody, not an OS observation fence.

There is no listener, ACK submission/draining, incoming recovery catalogue,
Linux GUI receive path, physical key/data separation or `LocalDurable` claim.
The [native test ledger](NATIVE_CUSTODY_EVIDENCE.md#native-owned-incoming-messages--2026-09-08)
records six successful exact-artifact native/fault-service runs on Ubuntu,
Fedora and Arch, all sharing one kernel. Each executed the new 2/24/4 matrix:
two genuine owner roundtrips, 24 future-drop cuts and four injected final-
publication revocations. These are not receive process-kill or desktop tests.
Independent review and real graphical lock/suspend acceptance remain open.
All production/release gates remain closed.

## Native owned prekey issuance — 2026-09-08

First and ordinary recovered native sessions, and both lifecycle facades, now
expose `issue_prekeys_v1` and `prekey_inventory_v1` under the nondefault
`native-linux-integration-evidence` feature. They accept bounded public intent,
not caller wrapping keys, private roles, a signer or a raw repository. The
portable account/ledger encoding, bounds and exact current-generation retry
contract below are unchanged.

Before the first await, each native operation fences its handle, takes its
repository and drops cached private roles. Scoped native custody authenticates
the complete known history and prepares only encrypted state/public metadata.
Issuance commits against the native owner's exact anchor; completion requires
the exact expected commit receipt. An inventory read cannot accept a receipt,
and an unchanged retry never invents the original issuance commit. Both paths
reauthenticate custody and restore the committed private account before output.
An interrupted handle remains fenced even when a transaction has committed;
explicitly reopen and retry the exact request to reconcile uncertain output.

Lifecycle commands copy only the fixed public request and use the existing
bounded queue, owner-kind restrictions, revision/epoch admission, cancellation,
deadlines and final publication checks. Issuance and inventory do not unlock or
renew idle time. A lock notification can suppress an already-committed result;
resume alone never restores authority. Direct session methods supply native
custody, not that additional OS observation fence. Injected observations remain
distinct from actual graphical-session acceptance.

The native DM fixture now creates a separate native peer, issues through this
API, releases custody and reopens the encrypted store before using its retained
prekey. Its privileged receiver-only control verifies encrypted framing and
foreign-sender signatures; it consumes only disposable memory, not a persisted
incoming transaction. No production key getter or carrier call was added.

The [test contract](TESTING.md#native-owned-prekey-issuance-2026-09-08) and
[native execution ledger](NATIVE_CUSTODY_EVIDENCE.md#native-owned-prekey-issuance--2026-09-08)
separate portable controls, current native execution and pending acceptance.
Incoming OTK consumption/retirement coupled to message, ratchet, replay and ACK
intent remains next. Qualified review, the dependency plaintext-cleanup finding,
real desktop acceptance and physical key/data separation remain unresolved.
All production/release gates remain closed.

## Persisted owned prekey issuance — 2026-09-08

Portable first and ordinary recovered owners now expose `issue_prekeys_v1`
and `prekey_inventory_v1` under `integration-evidence`. They require an already
unlocked owner, explicit caller-custodied wrapping keys and an exact authenticated
anchor. Both discard cached roles before reauthentication, check complete known
history continuity, and restore committed state before returning signed public
bundles. No private account, arbitrary signer or recovery authority is exposed.
Production issuance remains disabled by
`PRODUCTION_OWNED_PREKEY_ISSUANCE_ENABLED = false`.

`OwnedPrekeyIssueRequestV1` fixes sequence, current manifest generation, count,
expiry and caller-observed current bucket. Sequences start at one and advance
exactly once per new batch. The latest exact unexpired batch in the **current
manifest generation** can be retried without generating keys or writing; its
outcome has no fabricated original commit. Earlier sequences, altered requests,
generation changes and gaps refuse. History advancement never silently re-signs
old bundles; explicitly issue the next sequence under the new generation.
Evidence time is not a trusted clock or network-freshness proof.

One encrypted `LocalOlmAccountRecord` holds the mutable account and ordered
issuance ledger, separately from immutable identity-role bootstrap. Its AEAD
binds domain, writer epoch, identity, local device and independent account
revision. Its nonce and exact revision-CAS advance commit atomically. A prepared
but uncommitted batch cannot escape through the owner; loss of a committed reply
is reconciled by authenticated reopen and exact retry. Present corrupt account
state never falls back to the bootstrap pickle. Source recovery reseals its
unchanged bootstrap and retains mutable account state; target recovery creates
its own device account and does not import the source's OTKs.

The outstanding pool is bounded to 50 keys; its entire sealed account/ledger is
bounded to 64 KiB. Full pools refuse before generation, including when existing
keys are expired. No automatic eviction, retirement, refill after consumption,
fallback publication or incoming-message transaction exists in this batch.
The endpoint ledger owns issuance while the dependency's unpublished-public-key
map is retained for consistency checks; no remote publication claim is made.
Each restore checks historical signatures and exact public inventory, then uses
bounded real Olm v1 encrypt/decrypt challenges on a disposable account clone.
Every issued key must consume exactly one private OTK, with no public/private
entries left in the clone. The real account is unchanged. This rejects false
public/private maps and fallback substitution; it does not establish absence of
an unused published/previous fallback hidden in an authenticated malformed
dependency pickle. No endpoint API generates or selects fallback keys.

This extends evidence storage encoding (transaction tag 29 and ordered snapshot
extension 3); absent-record encodings and existing public wire schemas remain
unchanged. Older readers refuse new account records rather than discard them.
The [test ledger](TESTING.md#persisted-owned-prekey-issuance-2026-09-08) separates
portable cryptographic/snapshot proof from native custody/disk evidence. The later
native session/lifecycle join above has its own tests and execution ledger;
this portable batch alone proves none of those native results.
Physical key/data separation, qualified review, the
existing dependency plaintext-cleanup finding and native acceptance remain
unresolved. All production gates remain closed.

## Native owned contact pinning — 2026-09-08

First and ordinary recovered sessions and their lifecycle facades expose
`pin_contact_history_v2` and `pinned_contact_history_v2` under the nondefault
`native-linux-integration-evidence` feature. `OwnedContactPinRequestV1` groups
an out-of-band verified root, bounded canonical strong candidate history, and
an optional exact expected history. No key, signer, raw store, caller anchor or
administrative authority enters the request. Signed peer metadata is not proof
of network freshness, anonymity or the peer's current availability.

An absent pin can be created only without an expected predecessor. A changed
pin requires the exact authenticated current history and a strict complete
transition-prefix extension. Forks, rollback, self-pins, wrong roots and stale
expected state fail closed. An exact already-held candidate returns an
`OwnedContactPinOutcomeV1` whose `contract_commit()` is `None`: no encryption,
write or fabricated original pin receipt occurs. The repository does not retain
the original pin commit; a newer global anchor must not be presented as one.
Even this unchanged path authenticates native custody and the current strong
local/peer histories. Present legacy or corrupt state never becomes absence.
The existing bare-key evidence API remains strict and still rejects equal retries.

Both native owners discard cached private roles and fence before their first
await, restore roles with scoped wrapping keys, and compare known full-history
continuity. Preparation yields only a sealed transaction or signed public
history. A changed pin commits against the native owner's own anchor; fresh
custody/role restoration is required before returning any result. Cancellation
after polling fences that handle and releases custody but may leave a committed
pin. Reconcile with a new explicit unlock and authenticated read/exact retry.

Lifecycle commands use the existing bounded fixed-role queue and unchanged
revision, epoch, deadline, cancellation and final publication checks. They
neither unlock nor renew idle time. Queue copies contain bounded signed public
metadata, not private roles. Direct native methods do not add OS observation
fencing; use the lifecycle facade for that additional boundary. Neither facade
establishes real graphical lock/suspend acceptance.

The native DM fixture now installs its peer through this owner API, not a raw
repository/key callback. This contact batch still used fixture-only peer prekeys;
the subsequent native issuance batch above replaces that setup. See the
[test contract](TESTING.md#native-owned-contact-pinning-2026-09-08) and separate
[native execution ledger](NATIVE_CUSTODY_EVIDENCE.md#native-owned-contact-pinning--2026-09-08).
Incoming transactions, native persisted prekey issuance, qualified independent review,
the open Olm plaintext cleanup finding, physical key/data separation and all
production/release enablement remain unresolved. Wire/storage formats,
dependencies, carriers and the plaintext GUI are unchanged.

## Native owned outbound preparation — 2026-09-08

The first-device and ordinary recovered native sessions now expose
`prepare_and_commit_dm_v1` under `native-linux-integration-evidence`. Each must
already be explicitly unlocked. They accept the same bounded `OwnedDmRequestV1`,
not a caller key, anchor, author, signer or ratchet handle. They discard cached
private authority before awaiting, restore roles under scoped native wrapping
keys, authenticate the known complete history and pinned peer, and prepare the
existing atomic message/outbox/ratchet transaction. Temporary live ratchets,
signing roles and plaintext event scratch are dropped before the preparation
callback returns. Its result contains sealed records and public commitments.

The native repository commits with its own authenticated anchor. Even an exact
retained retry passes fresh custody and role restoration before a receipt can
escape. Cancellation after polling fences the owner and releases its handle;
it does **not** mean a commit was rolled back. A new owner must explicitly unlock
and reconcile the exact immutable event before retrying. No carrier is invoked.

Both lifecycle facades route this operation through their existing fixed owner
queue, admission revision/epoch, Active observation, deadline and final output
checks. Message preparation does not unlock or renew idle time. The queue owns
one bounded `Zeroizing<String>` copy and bounded public routing/prekey inputs;
it retains no borrowed caller data or private roles. The async public call still
borrows its caller's request while awaited. Cancelling that caller does not
synchronously remove its queued copy: it drops on rejection, processing or
queue destruction. No immediate physical memory-erasure guarantee is implied.

Direct native session methods provide custody checks, not an OS lifecycle
observation fence. Use the lifecycle facade for that additional publication
boundary. Its injected lock test suppresses output even after a successful
commit; fresh unlock then recovers the exact retained bytes. Neither this test
nor the facade proves real graphical login1 lock/suspend acceptance.

The [test contract and current execution](TESTING.md#native-owned-dm-preparation-2026-09-08)
separate portable controls from genuine native service runs. The subsequent
contact-pinning batch above replaces direct peer-pin fixture setup with the
custody-owned API. Native persisted issuance was not implemented by this DM
batch; the subsequent native issuance batch above adds the native peer join.
Incoming authenticated transactions, qualified review, the open Olm plaintext
cleanup finding, physical key/data separation and production enablement remain
unresolved. No wire/storage format, dependency, remote-sending gate, contribution
component or plaintext GUI protocol is changed.

## Owned outbound model join — 2026-09-08

Both `FirstDeviceUnlockV1` and `RecoveredDeviceUnlockV1` expose the nondefault,
portable `prepare_and_commit_dm_v1` evidence seam. `OwnedDmRequestV1` borrows a
bounded text intent, compose generation, verified peer, routes and optional
bootstrap prekeys. It accepts no caller author, arbitrary signature, account or
ratchet handle. The owner must already be unlocked. Each operation drops its
previous private roles, authenticates the exact supplied model anchor, restores
roles, and verifies the complete known-history prefix and the pinned strong peer
history before signing. Failure clears the owner and makes its fence sticky.

New messages discover committed sessions inside the endpoint using the
repository's collection-only `ratchet_handles` iterator. Discovery checks total
ciphertext size before decryption (16 MiB per operation), authenticates each
record, and checks version, nonce/prekey coupling, sender identity/device/both
Olm keys, and exact signed-history membership. Matching peers additionally
require their current device key and full-history membership. Authenticated
revoked sessions remain stored but are not reused. Duplicate active-peer
sessions, corruption, unrelated foreign-sender records and budget overflow
refuse the operation; none is treated as permission to bootstrap a replacement.
This bounded model scan is not a scalable production peer index.

Only missing active-device sessions may consume the corresponding authenticated
bootstrap bundle. Existing sessions need none; extra bundles on a new event are
refused. The existing transaction still couples encrypted content, recovery
catalog, ratchet advance, replay claims, and exact sealed outbox attempts.
Temporary live sessions are dropped on return. No native wrapper, external
carrier, receive operation, persisted prekey issuance or storage format is added.

Compose generation is immutable. A fresh event requires today's generation; an
exact retained retry may use its authenticated historical generation. It signs
the same statement again but returns the retained ciphertext without new
encryption, discovery, entropy or ratchet advancement. Changed text/routes
refuse. Current pinned peer membership and route-key authorization still apply,
so an old fanout may be refused after enrollment/revocation. Retained ciphertext
recovery does not assert that unused stored ratchets are semantically valid;
new-message discovery must authenticate them before any advancement.

This caller-custodied model **does not independently detect a complete
same-history snapshot rollback supplied together with its matching old anchor**.
It is not native rollback protection, native durability, qualified review or
production sending. `PRODUCTION_OWNED_DM_ENABLED` and all existing gates stay
false. The [plaintext dependency finding](security-review/PLAINTEXT_LIFETIMES.md)
remains open. Exact local and SSH test execution is recorded in
[the test ledger](TESTING.md#owned-outbound-model-and-restart-discovery-2026-09-08).

## Temporary plaintext ownership — 2026-09-08

The [bounded lifetime correction and open findings](security-review/PLAINTEXT_LIFETIMES.md)
protect recovery codec message/capability copies, payload extraction, DM bodies
and signature scratch. This closes concrete owned-buffer gaps, not the complete
audit. The pinned Olm decoder still bypasses its explicit plaintext wipe when
decrypted JSON parsing fails. No native/physical erasure or qualified review is
inferred from guard types, successful unlock or prior SSH runs.

## Ordinary recovered-device owner — 2026-09-08

`RecoveredDeviceUnlockV1` restores only the existing `WBGKEY03` ordinary device
bundle: device ID, authorization seed, encrypted Olm pickle, MLS seed, route
private key, recovery claim, transfer digest and installation signature. The
16,384-byte private limit is enforced before decrypting oversized ciphertext.
No identity-root, recovery-authority or account-deletion key is present. It
cannot create an identity, export recovery, sign arbitrary caller bytes, expose
private keys or convert into the first-device owner. Both formats deliberately
refuse the other owner's state; no migration or encoding change is introduced.

Restoration authenticates the external anchor, claimed nonces, sealed current
manifest and complete strong history; it checks all five role-public-key
projections and requires an active, ordinary, non-genesis device. The retained
import receipt and retired claim must match the private claim/transfer digest.
The exact enrollment prefix is encoded once and matched to the receipt's
original history digest. The existing installation signature is verified over
that enrollment manifest, not today's potentially later manifest. A valid later
history is supported; revocation or recovery promotion refuses this owner.

The native feature adds `NativeRecoveredDeviceSessionV1`, which opens only
existing imported repositories and obtains wrapping keys solely through scoped
native custody. Every public history/manifest/device projection refreshes that
custody. Failure clears held roles and the repository; polled-operation
cancellation uses a drop guard and leaves a sticky fence. Unpolled futures do
not start an operation. Missing/locked/unavailable custody cannot create a
replacement identity. Local drop is not physical erasure of all copies.

The separate `NativeRecoveredLifecycleControllerV1` now owns this session using
the shared lifecycle engine. Its public facade exposes only unlock, refreshed
manifest/history/device projections, trusted activity, read-only invalidations
and shutdown. There are no create, resume-initialization, recovery-export, raw
controller/session/key or signer methods. A private fixed owner enum also
refuses mismatched commands before native I/O; owner kind never changes or
falls back to a more powerful decoder. Existing first-device behavior and the
queue, revision/epoch, deadlines and response-publication checks are shared.

`start_logind_in` selects the same fixed caller-session adapter, system socket
and suspend inhibitor with a recovered owner. Manual `start_in` remains trusted
test/native ingress, not a bot or shell wire command. View notifications reuse
the historical `FirstDeviceUnlockStateV1` enum only as a content-free state;
that name does not confer first-device authority. The facade's `state()` uses
the recovered-device enum. Ordinary messaging operations are not yet joined.
`PRODUCTION_RECOVERED_DEVICE_UNLOCK_ENABLED` remains false. OS-local custody
is not physical key/data separation. See the
[current tests](TESTING.md#ordinary-recovered-device-unlock-2026-09-08) and
[native execution record](NATIVE_CUSTODY_EVIDENCE.md#recovered-lifecycle-boundaries--2026-09-08).

## Prerequisites and scope

The caller supplies an already opened repository, its authenticated external
anchor, and three independent nonzero `EvidenceStorageKeys`. The reference
model and a snapshot do not authenticate their own anchor: production custody
must obtain it through the native secure-store boundary. A copied snapshot and
a caller-invented matching anchor are not rollback protection.

The portable initializer does not create a database, look up a keyring item,
create a local key file, use a passphrase fallback, or contact a carrier. The
original native wrappers operate on an **already opened** Linux encrypted
repository; they do not implement Secret Service key acquisition or collection
unlock. The separately documented `NativeFirstDeviceSessionV1` now obtains
wrapping keys through native custody rather than caller-supplied keys.
The local plaintext client is unchanged and is not connected to this module.

## First-device creation

1. Verify the complete expected generation/writer/tip anchor. Reject an
   existing identity, history, or pending recovery offer. Require repository
   profile 1/1, generation one, and an exact empty-model snapshot. An empty
   identity slot in a previously used repository is insufficient.
2. Independently obtain fresh random identity-root, recovery-authority,
   authorization, MLS-signing, route-prekey, deletion-authority, and device-ID
   material. Reject zero or repeated endpoint seed requests. Create a fresh
   native Olm account, which generates its own independent identity keys.
3. Construct the existing self-signed role credential and signed generation-one
   manifest. The identity core checks role separation and signatures. Produce
   exact-genesis `DeviceBoundManifestV1` provenance and canonical schema-26/
   profile-6 history with the authenticated genesis and no transitions.
4. Seal the canonical manifest and history under the state key. Encrypt the
   real private-role bundle under the state key, its native Olm pickle under
   the pickle key, and its deletion-authority seed under the content-wrapping
   key. Four distinct state nonces are claimed in the same transaction.
5. Install identity and history in one `InitializeIdentityWithHistory`
   generation-CAS transaction. Only its accepted commit returns the public
   identity/device/anchor projection. No live private-key handle escapes
   preparation. Abandoned preparation or failed CAS installs nothing.

The first device is recovery-capable under the existing identity policy.
Creation/unlock alone does not sign or enroll another device. The separate
selected-history workflow below uses held roles only for endpoint-chosen
recovery statements; it supplies no arbitrary signer or network permission.

## Private storage format and binding

`WBGFDV01` is an internal encrypted-store format, not a wire schema or an
interoperability allocation. Its entire plaintext is limited to 16,384 bytes:

```text
magic[8] || writer-epoch[16] || device-id[32] ||
identity-root-seed[32] || recovery-authority-seed[32] ||
authorization-seed[32] || MLS-signing-seed[32] || route-private[32] ||
sealed-deletion-authority[61] || U32BE(encrypted-Olm-pickle-length) ||
encrypted-Olm-pickle
```

The outer encryption uses the existing private-role AAD binding identity and
device commitments, manifest generation/digest, and predecessor digest. The
61-byte nested authority value uses the existing AES-256-GCM-SIV sealed-value
format: one version byte, 12-byte nonce, 32-byte ciphertext and 16-byte tag.
Its AAD is exactly:

```text
ASCII("wobbegong.secure-v1.first-device-deletion-authority") || 00 ||
writer-epoch[16] || identity-root-public[32] || device-id[32]
```

The unlock handle derives an evidence-local account commitment as:

```text
SHA-256(ASCII("wobbegong.secure-v1.first-device-deletion-commitment") || 00 ||
        identity-root-public[32] || deletion-authority-seed[32])
```

That commitment is not a deletion permit. Contact pinning/distribution, account
deletion, and authority transfer remain separate unfinished lifecycle work.
Existing recovery-target private formats and legacy placeholder source bundles
are not accepted as this first-device format or silently migrated into it.

## Unlock and lock behavior

`FirstDeviceUnlockV1` begins `Locked`. Each explicit unlock attempt first drops
previous roles and projections and enters `Unlocking`. A matching external
anchor and supplied keys are required. Missing keys produces `Unavailable`,
from which explicit retry is possible. An anchor or authentication failure
produces `Fenced`; neither lock nor another unlock clears that handle's fence.

Restoration reauthenticates the complete schema-26/profile-6 history, requires exact
agreement with the sealed manifest, verifies nonce metadata and retained
claims, checks bounded private framing and writer/device binding, opens both
nested encryptions, and compares every private role's public key to the current
manifest. The local device must be the active recovery-capable genesis device.
Partial identity-only state is not an unlocked account. Successful restoration
enters `Unlocked`; ordinary lock drops the handle's roles and public projections.

No raw-key getter, arbitrary signing operation, plaintext message getter,
private-key backup or carrier capability is exposed. Public getters expose its
authenticated public manifest, complete device-bound public history, local
device, and deletion commitment. Debug
and error output are bounded and redacted. Owned seed/decoded buffers use
zeroizing storage; this is not a guarantee of forensic erasure of every compiler,
library, caller, or OS copy. Locking one handle cannot erase another handle or
copies of caller-owned wrapping keys. A returned manifest is a checked snapshot,
not continuous monitoring of later revocations or an authorization token.

## Device-bound history custody join — 2026-09-08

Fresh first-device creation and its private-role unlock now agree on schema 26.
`FirstDeviceUnlockV1::identity_history` borrows the complete checked strong
history while unlocked; the bare `manifest` getter remains a public-data view,
not a conversion to stronger provenance. Neither getter grants signing
authority or establishes current network freshness. Lock, missing keys and
authentication failure clear the retained history together with private roles.

History encryption uses a new purpose domain. Its AAD is exactly:

```text
ASCII("wobbegong.secure-v1.device-bound-identity-history") || 00 ||
U16BE(26) || U16BE(6) || identity-commitment[32] || U64BE(generation) ||
manifest-digest[32] || SHA-256(exact-canonical-history-bytes)[32]
```

The corresponding contact purpose is
`wobbegong.secure-v1.device-bound-contact-history` followed by the same NUL and
fields. The existing state-encryption key, AES-256-GCM-SIV sealed-value encoding
and opaque repository record/transaction/snapshot formats remain unchanged.
Open checks the sealed length before decryption (144 KiB plus 29 bytes), exact
nonce metadata and its retained claim, metadata agreement, strict new-format
decode/full replay and complete-history digest. Own history must also agree
with the installed identity record. External anchor verification remains a
caller/custody prerequisite, not something an opaque snapshot proves itself.

`retain_pinned_contact_history_v2` additionally requires the existing
`VerifiedContact` signed-invite/safety-code proof for the exact remote root.
An existing contact pin requires its exact old history digest and a strict
extension of the complete existing transition sequence and genesis. Nonce
claim and pin install are atomic. `read_pinned_contact_history_v2` validates
the same strong record domain without changing state. Initial root verification
does not prove network freshness; no directory or transport supplies trust.

There is **no legacy fallback or in-place migration**, even for an authentic
schema-18 genesis with the same bare manifest and real matching private roles.
Old state remains untouched and unlock fences the handle. Fresh creation
continues to require the exact pristine generation-one store. A matching
manifest hash is not permission to replace a stored history or pinned tip.

Legacy schema-18 storage helpers and schema-22 registered recovery retain their
old meanings. They cannot open fresh schema-26 history through the old AAD,
and the new unlock cannot accept their legacy output. The separate schema-27/28
workflow below joins strong histories without legacy conversion. No advertised
interoperable product recovery path or production migration is claimed.
First-device role validation still requires the active recovery-capable
genesis device and original root/recovery private roles; unlocking recovered
target bundles remains a separate unfinished workflow.

See [current testing evidence](TESTING.md#device-bound-custody-join-2026-09-08).

### Source-custodied selected-history recovery

`FirstDeviceUnlockV1::export_selected_history_v2` requires an already-unlocked
portable evidence handle, explicit selection/offer and authenticated store
anchor. It drops cached roles, restores all actual private roles, requires a
complete extension of the handle's known history and fixes the target
enrollment inside the endpoint. The held recovery and device keys authorize
the transition; the device key separately authorizes the selected payload.
Neither a caller-selected arbitrary statement nor a raw signing key escapes.
An exact retry returns the retained chunks without either signing callback or
another transaction. Success restores the original source roles after the
history advance; any error leaves this handle fenced. Supplying wrapping keys
does not turn a locked/unavailable handle into an unlocked one.

The new reference-model import requires `VerifiedContact`, validates actual
HPKE chunks and historical DM signatures, and atomically installs the strong
identity/history, live content, tombstones, catalog, inherited contact pins and
nonce claims while retiring pending secrets. Transferred pins inherit the
explicitly verified recovering account's signed trust, not independent contact
verification. Reconciliation matches the exact versioned transfer digest and
verified root after the pending key is gone. No fallback to old HPKE/history
decoders or rewriting legacy pins is attempted.

The new sealed target-role format `WBGKEY03` remains intentionally incompatible
with first-device `WBGFDV01`; import success does not prove recovered-target
private-role unlock. The initial workflow uses caller-custodied wrapping
keys and the portable repository model. The subsequent native join below adds
OS custody without making that portable seam a production constructor.
Recovered-target unlock and independent review remain open.
The [versioned wire/storage contexts](schemas/secure-v1/canonical-cbor-profile.md#device-bound-recovery-schemas-2728-and-profile-7)
do not alter production gates or establish physical key/data separation.
Per-chunk HPKE output, aggregate decrypted transfer bytes and target private-role
assembly use zeroizing guards. The wire payload/item value types still allocate
ordinary plaintext copies; this batch does not claim complete in-memory recovery
payload/capability erasure. That lifetime audit remains part of preproduction
security work.

Earlier native acceptance artifacts do not establish this changed runtime's
keyring, crash or desktop behavior. The author-attribution finding and all
production/review gates remain open.

### Native selected-history recovery join — 2026-09-08

`NativeFirstDeviceSessionV1::export_selected_history_v2` uses the same bounded
preparation as the portable source but commits only through the native store.
Before the first await it drops cached private roles and takes the repository
out of the session. Once the operation has been polled and started, cancellation
therefore leaves no held session authority. Dropping an unpolled future does
not start an export or clear an already unlocked session.
Actual role restoration and fixed-statement signing occur only inside the
custodied wrapping-key callback. After commit (or an exact duplicate), it
restores custody and source roles before returning the sealed chunks. No raw
wrapping key, arbitrary signer, plaintext payload or repository getter is added.

The lifecycle controller exposes the same typed export operation under its
existing bounded queue, observation revision, cancellation and deadline checks.
Export cannot unlock or extend the idle deadline. These cooperative checks are
not a physical-memory erasure or real-time pre-suspend guarantee.

Target operations are `register_recovery_offer_v2_custodied_native`,
`restore_recovery_offer_v2_custodied_native` and
`import_registered_recovery_transfer_v2_custodied_native`. They accept native
store custody, never caller wrapping keys or boolean account confirmation.
Reconstruction authenticates the retained pending bundle and reproduces its
exact credential/offer/claim without new randomness or a transaction, including
historical reconciliation after expiry. Registration returns only after that
post-commit reconstruction. A lost or interrupted result must be reconciled,
not blindly recreated. Import authenticates the versioned transfer and commits
all installed state and pending-secret retirement atomically, then rechecks
the current Secret Service root, full fingerprint and handle fence. This is
repository/keyring custody evidence, **not** `WBGKEY03` target-role unlock.

The target private-buffer reservation now uses the exact 268-byte fixed frame
overhead plus pickle length; the previous eight-byte underestimate could cause
a reallocation before final zeroization. Selected-item capacity is reserved
before inserting inline capabilities and unselected capability copies are
avoided. These bounded repairs do not complete the wider plaintext-copy audit.

See the dated [native recovery evidence](NATIVE_CUSTODY_EVIDENCE.md#native-selected-history-recovery--2026-09-08)
for the initial executed scope. The subsequent interruption batch adds nine
unit-test-only asynchronous cuts: prepared, committed and checked for offer
registration, source export and target import. Prepared cancellation must leave
the exact snapshot unchanged; committed cancellation must reconcile the retained
offer/export/import without another commit, including retries after expiry.
Source cancellation clears its owned session authority; target operations borrow
their caller's repository, so their tests explicitly drop that handle and reopen.
Two actual native controller cases check caller cancellation while paused at
the final checked boundary, and observer revocation during the final successful
export poll before result publication.
The fixed thread-local controls compile only in Linux native-feature unit tests;
there is no runtime environment switch or production callback entry point.

Thirteen socket-free pending-bundle tests include re-sealing malformed frames
with test-owned keys and valid AEAD, and verify read-only refusal of altered
private roles/pickle,
metadata, nonce claims, AAD purposes, size/encoding boundaries and wrong keys.
Positive controls preserve exact reconstruction. Constructor-level impossible
record states are identified separately, not claimed to reach the decoder.
These are not qualified cryptographic review or a full memory-erasure audit.
The corrected [interruption campaign](NATIVE_CUSTODY_EVIDENCE.md#recovery-interruption-campaign--2026-09-08)
passed native and fault-fixture execution on all three SSH Linux userlands,
with all required completion records and cleanup checks. The first attempt
caught a fixture nonce assumption; failed evidence is preserved separately.
Power-loss/ENOSPC/service-replacement campaigns for the new recovery operations
and actual desktop acceptance remain follow-up work. Qualified review,
recovered-target unlock and physical key/data separation remain unresolved;
all production/release gates remain closed.

## Verification and remaining gates

Local verification on 2026-09-05 with Rust 1.97.1: 682 locked offline workspace
tests, including 15 dedicated lifecycle tests, and 267 Python governance tests
passed. Strict workspace/native-feature Clippy, native-feature endpoint rustdoc,
formatting, wire/foundation/documentation/gate validators, and diff checks passed.
No hosted CI/MSRV, live native lifecycle, different-kernel or physical-device
execution is claimed for this batch.

Portable tests exercise real private-role restoration and signature checking
inside test code; snapshot round trips; distinct role keys; missing, wrong, and
replaced wrapping-key inputs; corrupted manifest/history/private ciphertext;
private-frame truncations, bounds and substitutions; sticky fencing; pending
recovery rejection; abandoned preparation; competing commits; and atomic nonce
collision rejection. Public `create_identity` and endpoint operations remain
closed. Native wrappers are compile-checked, not native execution evidence.

The seven controlled endpoint entropy failure points are tested. Vodozemac
account generation and pickle encryption use infallible native RNG APIs that
can panic/terminate on failure; those calls run before any repository mutation.
The controlled tests do not prove all library entropy failures are recoverable
bounded errors. Real process-kill/crash and library-RNG campaigns remain open.

That statement describes the original portable batch. The subsequent
[role failure matrix](NATIVE_CUSTODY_EVIDENCE.md#first-device-role-failure-matrix--2026-09-07)
adds ten test-only preparation/restoration checkpoint locations to the native
phase harness and seven positive-controlled portable restore tests. The latter
verify rejection of authenticated malformed bundles from an already unlocked
handle, sticky fencing, cleared projections and no repository effects. The
linked dated record now records 42 observed process-death/recovery cases passing
on the local fixture and separately on Ubuntu's private GNOME Keyring and fixture.
These are not actual desktop lock/suspend acceptance, dependency-internal RNG
fault coverage, physical-memory erasure proof or independent security review.

The subsequent 2026-09-06 native creation batch adds explicit pending/ready
roots and `LinuxEncryptedRepository::resume_creation`. See the
[native creation contract](../crates/secure-repository-linux/README.md#explicit-creation-reconciliation-2026-09-06).
It replaces implicit root reuse with explicit, path/profile-bound intent and
validates absent or fully initialized pristine databases. Partial files and
legacy orphans are refused and preserved. Exact root readback and exclusive
database reservation do not establish distributed atomicity or serialize
cross-path same-handle races. Neither an empty ready repository nor successful
resume means that an endpoint identity has been installed.

This subsequent batch tests synthetic cuts and actual temporary-file SQLCipher
reopening, and adds an opt-in isolated Secret Service creation test. It does
not claim live keyring execution, fault-injected service replies, disk-full or
process-kill evidence. That creation-only batch left wrapping-key custody
unchanged.

The next 2026-09-06 batch implements versioned native wrapping-key custody,
same-session-bus cross-path handle exclusion, complete-root revalidation, and
the evidence-only `NativeFirstDeviceSessionV1`. Fresh creation and existing-only
unlock share the portable role/history checks. Explicit `resume_initialization`
handles a ready, exactly pristine custodied repository without replacing its
wrapping keys or reinitializing an existing identity. Refresh drops old authority
before awaiting and rechecks custody before returning a public manifest;
uncertain repository commits fence before their first asynchronous root write.

See [native custody evidence](NATIVE_CUSTODY_EVIDENCE.md) for formats, trusted
callback limits, test commands, and the precise local-custody claim. The new
private GNOME Keyring runner, explicit fault-service fixture, cancellation tests,
and seven SIGKILL cuts are configured and compile-checked, not executed native
evidence: this sandbox cannot bind Unix sockets. OS lock/suspend propagation,
service-replacement execution, reinstall/restore, library-entropy and complete
crash campaigns, recovery authority lifecycle, independent review, and production
promotion remain open. Step 05 incoming messaging still follows the relevant
Step 03/04 gates; no physical separation of keys and data is claimed.

Focused checks:

```sh
cargo test --locked --offline -p wobbegong-secure-endpoint --features integration-evidence --test first_device
cargo test --locked --offline -p wobbegong-secure-endpoint --features integration-evidence --lib first_device
cargo test --locked --offline -p wobbegong-secure-endpoint --features integration-evidence --test production_gate
cargo clippy --locked --offline -p wobbegong-secure-endpoint --features native-linux-integration-evidence --all-targets -- -D warnings
```
