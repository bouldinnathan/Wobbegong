# Secure client admission and command catalogue

### 2026-10-17 native projection implementation boundary

The main implementation now holds fixed original native work across restoration
and publication for both roles' catalogue, conversation, draft and message-page
reads. Private typed binders account for actual vector/string capacities and
retire unaccepted values before releasing work. Existing pools and byte/scan
limits remain unchanged. Returned caller-owned values still require separate
caller/shared-core accounting; publication grants no send or display authority.
Main local checks and exact-main native draft acceptance pass. The subsequent
standard-release broad native campaign passed all 40 required groups, and its
separate draft campaign passed all four records, with verified cleanup. The older
unoptimized timeout remains a failed historical run. Public manifest/history
cloning and caller/shared-core accounting remain separate open work. Valid peer-history
updates may refresh a newly prepared draft's manifest commitment after current-pin
authentication; previously prepared drafts remain immutable. This is not a frozen
public contract or production promotion.

Status: **candidate admission, not implemented or frozen**, 2026-09-12. A separate
command and separate response/control syntax are implemented as evidence, not
as admission. This refines
[Step 09](IMPLEMENTATION_STEPS.md#09--freeze-the-clientcore-commands-and-views)
and the [command/view proposal](CLIENT_COMMAND_VIEW_CONTRACT.md). It is not a
new stdio version, an authenticated IPC service, a production configuration,
or approval of the endpoint cryptography. On 2026-09-12 the user selected
standard GTK and an explicitly trusted logged-in Wayland desktop for the first
Linux release; see the [current display model](SECURE_CLIENT_LAUNCHER_DESIGN.md#selected-first-release-display-model-2026-09-12).
This replaces exact connected-display delivery as a prerequisite, not the
separate fresh-human, private-output, lifecycle or production-review requirements.

On 2026-09-16 the user also approved the
[narrow OS-local PAM exception](SECURE_CLIENT_LAUNCHER_DESIGN.md#approved-os-local-pam-exception-2026-09-16):
the reviewed `pam_unix` to `unix_chkpwd` anonymous pipe may carry the account
password without encryption. Wobbegong-owned IPC and peer traffic remain encrypted.
This accepts local OS/authentication-component trust; it does not approve installed
PAM policy, privileged deployment, a provider implementation or any command gate.

The 2026-10-16 **native contact admission** change retains the original actual
workspace through both-role contact pin/read/comparison, journal/preflight/
abandonment and two-phase confirmation. Private prepared and committed owners
drop returned data before their work; final restoration borrows that same work
and acquires real retained capacity before decode. Original per-poll prompt
checks, continuation/CAS/receipt, cancellation and uncertainty fences remain.
Full restoration and fixed history/proof/ciphertext/journal overlap plus actual
transaction/vector capacities must fit within the unchanged 32-MiB working and
2-MiB retained-role pools. Caller data, repository staging and custody libraries
remain separate scopes. The test-only genuine model Plan bridge grants no
native or human authority and is absent from library builds. All ten new methods,
330 distinct component methods and six strict profiles pass. Private guest
prerequisites pass with unchanged product guards. Both custody baselines and all
40 recovery groups pass on the changed artifact. The separate nine-group composed
contact fixture also passes, with verified input identities and process/mount
cleanup. Actual human/GTK and production acceptance remain open. See
[verification](TESTING.md#native-contact-admission-2026-10-16).

The 2026-10-16 **native prekey admission** change retains the original actual
workspace through both-role issuance/inventory preparation, native commit, final
borrowed-work restoration and publication. Private prepared/committed owners
retire their owned values before the reservation; restoration takes real retained
capacity before decode. Full restoration already covers account decoder/proof
copies and the 50-entry historical-manifest cache. Additional fixed allowances
cover owner continuity, bounded key/ledger/public-vector growth and pickle/AEAD/
transaction scratch. Actual retained transaction and public bundle capacities
must fit beside the complete final restoration. Existing 32-MiB work, 2-MiB
retained roles and the 50-key ceiling remain unchanged. Caller buffers/results,
repository staging and custody libraries remain separate accounting scopes.
No supplied budget, signing callback, receipt or production grant is introduced;
original retry, sequence/count/expiry, atomic nonce/account and custody/cancellation
checks remain mandatory. The changed artifact passes both native custody baselines
and all 40 fixed recovery groups, with original assertions and verified process/
mount cleanup. Separate caller/shared-core accounting, composed desktop and
production acceptance remain open. Component and native verification stay distinct; see
[verification](TESTING.md#native-prekey-admission-2026-10-16).

The 2026-10-16 **native route admission** change retains the original fixed
workspace through both-role stored-route acceptance/selection and issuance/status.
Private prepared and committed owners hold their bounded values before their
working reservation; final restoration borrows the same actual reservation and
acquires real retained capacity before decoding. The output is published only
after the original custody, continuation, anchor and installation checks.
Preparation includes the full restoration/private-prekey decoder and historical
manifest cache bound, four additional histories and manifests, bounded route
encoding/crypto/transaction scratch. Actual retained transaction and ciphertext
capacities must fit alongside full final restoration. The existing 32-MiB work
and 2-MiB retained-role pools, exact retry and epoch/floor semantics are unchanged.
Caller requests/results, repository staging and custody-library memory remain
separate scopes. No public caller budget/provider or production grant is added.
Component and native verification scopes remain distinct; see
[verification](TESTING.md#native-route-admission-2026-10-16).

The 2026-10-16 **native carrier admission** change gives both owner roles a
private fixed workspace for retained DM/ACK dispatch and file export. Real
retained role capacity is acquired before decoding while the original workspace
is borrowed. Prepared plans own their sealed data before their reservation;
execution borrows that owner through the original claim/call/completion flow,
and a committed result keeps work through final custody and publication. File
output keeps the same ownership through exact worker comparison and restoration.
Four history allowances, four extra full manifests, bounded context/event scratch,
the complete <=32-submission retry fanout plus eight wire buffers, and fixed
journal storage bound preparation. Final restoration overlaps only the checked
retained plan/output allowance. Existing 32-MiB work and 2-MiB retained-role
limits are unchanged. Caller-owned requests/results, backend staging and trusted
proxy/worker memory remain separate accounting scopes. No public pool/budget,
success provider, claim takeover or production enablement is added. See
[verification](TESTING.md#native-carrier-admission-2026-10-16).

The 2026-10-16 **carrier preflight** change replaces endpoint plan/completion
full-repository cloning with shared read-only singleton journal validation.
Actual staging and preflight share CAS/coupling/generation checks; application
and preflight share revision, capacity, receipt, cancellation and exact-claim
validation. Only fixed journal effects are calculated. No stored ciphertext is
copied, model-size support is not reduced, and success returns no mutation or
dispatch authority. Native commit and original live-call/custody fences remain
mandatory. Dispatch/export workspace ownership is still separate unfinished
work; this change removes an unaccounted allocation, not the remaining admission
requirement. See [verification](TESTING.md#carrier-preflight-2026-10-16).

The 2026-10-16 **native ACK admission** change adds private fixed work, prepared
and committed owners for incoming-ACK queueing and received-ACK credit, for both
native device roles. Work remains reserved through initial restoration,
preparation, post-callback custody validation, optional received-ACK file exchange
and root verification, commit, borrowed-work final restoration and publication.
Restored roles independently acquire retained slots. Prepared/committed data drops
before its work reservation. Original continuation, exact retry, commit-anchor,
transaction/retained-result exclusivity, cancellation and rejection fences remain.

Fresh native ACK preparation uses the existing authenticated 64-device discovery
preflight, including malformed foreign ratchets and the 16-MiB aggregate sealed
ratchet ceiling. It authenticates the entire store before retiring unused sessions.
Exact retained retries keep their original authenticated path before discovery.
The selected-session phase accounts separately for canonical pickle serialization
and decoding during cloning, receiving-chain state, historical-manifest replay,
ACK context and framing/encryption copies. Neither ACK direction consumes a
private prekey account. Prepared output is checked against the remaining space
after reserving complete final-restoration/context overlap; incoming ACKs charge
their retained submission in addition to both ciphertext copies in the transaction.
The fixed 32-MiB workspace and eight retained-role slots do not grow. The checked
selected-session processing bound is 11,811,804 bytes; prepared output may occupy
13,756,775 bytes while preserving complete restoration/context overlap.

This is application-owned backing, not RSS, allocator arenas, thread stacks,
SQL/custody libraries, caller-owned buffers, shared core or later dispatch/export
accounting. No supplied budget, result provider, ACK loop, extra recipient credit,
production authority or durability promotion is added. See
[ACK verification](TESTING.md#native-ack-admission-2026-10-16); the changed artifact
requires its own native campaign, independent endpoint/desktop acceptance and
qualified review/release. All 31 promotion gates remain closed.

The 2026-10-16 **native incoming admission** change keeps the original fixed
native role workspace from initial restoration through receive preparation,
post-callback custody validation, optional sealed file-worker exchange and fresh
root verification, native commit, final restoration and receipt publication.
Both device roles use private working/prepared/committed owners. Prepared data
retires before its reservation on cancellation; final restoration borrows that
same work and independently acquires a retained-role slot. All original custody,
continuation, commit-anchor, transaction/retained-result exclusivity, exact-retry
and rejection checks remain. There is no caller-selected budget or result provider.

Receive accounting separates three phases within the unchanged 32-MiB workspace.
Before typed session decoding, authenticated headers bound the complete discovery
peak, including malformed foreign ratchets and all 64 active peer devices. This
uses the receive manifest limit; the send fanout limit does not truncate discovery.
The original 16-MiB sealed discovery total remains enforced. Complete authenticating
discovery still runs before all unused peer sessions retire. Only the selected
session then overlaps decryption or the separate private prekey-account consumption.

Consumption reserves the original account decoder/proof/history-cache peak,
bounded account re-encoding and sealed mutation buffers, selected-session
advancement, plaintext/event/content/ACK/catalogue construction and mutation growth.
Prepared sealed output is independently checked against the workspace remaining
after full final-restoration and history/context overlap. Exact retained retries
reuse authenticated original commit context without fresh discovery or account
consumption. Both actual pool limits and their process/fork checks are unchanged.
On the current target the consumption bound is 23,608,857 bytes and prepared-output
allowance is 13,756,775 bytes. The boundary case with 64 maximum canonical session
pickles, a maximum-width decoder and 512 KiB of history backing derives a
10,961,952-byte discovery peak. These are phase bounds, not measured memory use.

These are owned application-backing bounds under the pinned Rust/vodozemac
layouts, including allocation metadata; they are not an RSS or allocator-arena
limit. Caller requests/results, repository snapshots, SQL/custody library work,
thread stacks, later operations and shared core admission remain separate scopes.
The isolated pool tests use genuine cryptography and repository transactions;
they do not establish native SQL/custody or desktop acceptance. Earlier native
campaign evidence applies only to its original artifact. See the current
[verification and remaining work](TESTING.md#native-incoming-admission-2026-10-16).
No production gate changes.

The 2026-10-16 **native DM admission** change retains the original fixed native
role workspace from initial restoration through cryptographic preparation,
post-callback custody validation, native commit, final restoration and publication
for both first/recovered device roles. A private prepared owner retains the real
transaction and a committed owner retains its real result through the final
checkpoint and role installation. Their data retires before work on cancellation.
Both restorations borrow the actual workspace and acquire separate retained-role
slots; all eight occupied slots still refuse initial restoration before mutation.
The fixed pool's process/fork checks and both pool limits remain unchanged.

Raw native requests reuse the stored-draft authenticated header/session/fanout
calculation under a private fixed allowance. That allowance subtracts the entire
restoration peak, three history backings, two maximum manifest maps and 256 KiB
of scratch from the existing 32-MiB reservation. This conservatively covers
prepared output overlapping restoration as well as account/history overlap during
preparation. The current target's resulting DM allowance is 13,756,775 bytes.
Every stored ratchet contributes decoder peak, including unrelated
records; the existing 16-MiB discovery sum remains checked without truncation.
The 128-times-pickle bound covers malformed internally tagged serde content before
typed session decoding. Pinned bounded chain/key arrays determine retained heap
and canonical reserialization; these bounds are not inferred from account maps.
Stored/guarded drafts still execute their original smaller 768-KiB preflight.

Actual prepared transaction and Full result backing are rechecked before native
commit. Client preparation still retires returned ciphertext copies before that
await. Original request-digest, continuation, custody, event/time, effect checks
and cancellation fences remain mandatory. Publication releases work only after
the native owner installs genuine restored roles; Full results then belong to
the caller. Caller capacities, repository/SQL/custody-library work and shared core
admission remain separate obligations. These are application backing bounds, not
RSS, allocator/stack, general erasure or production acceptance. See
[verification](TESTING.md#native-dm-admission-2026-10-16).

The 2026-10-16 **recovery-export admission** change keeps the existing native
role workspace from source preparation through post-callback custody validation,
native commit, final restoration and publication. Its private prepared owner
retires the prepared value before releasing work. Final restoration borrows that
actual global reservation and separately acquires a retained-role slot; it cannot
substitute another pool, clone a lease or acquire a second workspace. Both pools
retain their existing limits and process/fork checks. The fixed native adapter
installs genuine restored roles before publishing the original export result.
Failures still fence the session; exact historical retry retains the same work
reservation without creating a transaction or replacing retained ciphertext.

The backing preflight takes the largest of canonical preparation, chunk sealing,
transaction construction and restoration overlap. It includes bounded private
accounts, current/source/successor and contact histories, the attempted 97th
selection item, canonical/authorization buffers, malformed repository-bounded
decoder inputs, chunk ciphertext/canonical copies, raw-frame/AEAD growth,
private-state sealing and scratch. Explicitly dropping the original payload after
canonical encoding, and the canonical owner after chunk sealing, removes those
intermediate collections from later peaks without changing serialized bytes.
Final restoration includes the still-held prepared chunks and history. The
actual prepared transaction also passes the existing backing check. The current
source-derived peak is 30,199,464 bytes within the unchanged 32-MiB allowance.

These bounds cover application-owned backing under pinned representations, not
allocator/RSS/stack or a universal erasure guarantee. Caller input/output capacity,
later-operation accounting, repository models, SQL/custody-library heaps and shared
core admission remain separate. Native execution must bind the changed artifact;
earlier results retain their original hashes. See
[verification](TESTING.md#recovery-export-admission-2026-10-16).

The 2026-10-16 **recovery-import admission** change reserves the existing native
role workspace before custodied V2 preparation. A private owner retains its
prepared value through the wrapping-key callback's custody check, the actual
nested native commit, cancellation and final receipt publication. The transaction
retires before the workspace reservation. Exact historical retry also acquires
the same workspace and waits for final custody validation. The reservation is
checked after native awaits; no detached worker, caller permit or result provider
is introduced. The original verified-root, expiry, exact-digest and atomic
pending-role retirement rules remain unchanged.

The preflight takes the larger of canonical decoding and installation overlap.
It counts the exact bounded raw frame, both retained buffers per transfer chunk,
current decoding/HPKE scratch, the decrypted payload, semantic history/item
collections, current replay, canonical/authorization output, private-account
serialization and retained transaction/nonce/batch collections. The raw frame
validates all lengths and allocates its complete size before copying. The current
source-derived peak is 29,098,895 bytes, below the unchanged 32-MiB workspace;
the prepared transaction also receives the existing actual backing check.
These application backing bounds depend on the pinned representations. Caller
input capacities, full export/later work, repository models, SQL/custody-library
heaps, allocator/RSS/stack and shared core admission remain separate scopes.
The earlier native campaign results retain their original hashes; execution of
the changed import artifact remains required. See
[verification](TESTING.md#recovery-import-admission-2026-10-16).

The 2026-10-16 **recovery-offer admission** change uses that same fixed native
role workspace for target offer preparation, native commit and post-commit exact
reconstruction. Private prepared/committed owners hold their data before the lease
in drop order. Custodied registration carries the same lease across both custody
callbacks; explicit historical reconstruction obtains its own lease. Capacity
refuses before new private-role work, and both sides of native awaits recheck the
reservation. The lower caller-key evidence registration also uses fixed admission.
No caller can supply the budget, reservation or commit result.

The backing preflight covers four account/pickle/conversion backings, 128 times
the existing 16-KiB pending-bundle ceiling for serialization/decryption/parser
work, eight 512-byte offer buffers, eight mutation slots and 256 KiB of fixed
scratch. Fresh accounts have no one-time/fallback maps. Both pending-role open
paths check the sealed bundle ceiling and exact 61-byte wrapped-key length before
decryption; the common decoder therefore also bounds this input during import.
Full import/export preparation, later operations, caller-owned result copies,
SQL/custody library heaps and shared core admission remain separate work. These
are application backing bounds, not an RSS or universal erasure guarantee. Native
custody/commit/cancellation and desktop acceptance remain required. See
[verification](TESTING.md#recovery-offer-admission-2026-10-16).

The 2026-10-16 **native genesis admission** change uses the existing single
32-MiB role workspace for first-device preparation. It acquires before role
generation and retains the exact prepared transaction through the post-callback
custody check and fixed native/profile commit. The prepared value drops before
its reservation; commit futures declare the lease before moved transaction work
and check it after the actual await. No task is detached by the adapter. The lease
retires before the subsequent charged restoration. No caller can supply a budget,
preparation provider or successful commit result.

Both endpoint and native-profile pristine checks now use exhaustive allocation-free
record absence after their original profile/generation/anchor checks. They reject
all retained records, claims, indexes, pending recovery and owned accounts without
two full snapshot encodings. The new public repository query authenticates nothing
and confers no permission to initialize or replace state.

Genesis preflight covers four bounded private-account backings, four canonical
history backings, 128 times the private-input limit for serialization/encryption
growth, sixteen maximum manifests, eight retained mutation slots and 256 KiB of
fixed scratch. The scratch includes old/new small-vector growth, allocation metadata,
signature/hash statements and the bounded creation future. On the current native
build each mutation is 632 bytes; the old four-slot allocation adds 2,528 bytes
during growth, and both actual creation/resume future values remain below 32 KiB.
Fresh account generation has no one-time or fallback keys. Canonical transaction
construction streams its hash. These are source-derived application backing bounds,
not an allocator/RSS or universal erasure proof; native SQL/custody library work,
recovered-device creation, later operations, caller/result copies and shared core
admission remain separate work. See
[verification](TESTING.md#native-genesis-admission-2026-10-16).

The 2026-10-16 **pickle plaintext cleanup** patch keeps the pinned vodozemac
JSON buffer guarded through deserialization errors and its CBC output buffer
guarded through padding errors. It preserves the existing allocation/decryption
sequence and transfers the original allocation on success, so it adds no duplicate
plaintext buffer or backing allowance. Algorithms, formats, dependency versions
and production features are unchanged. See the [exact local source patch and
limits](../third_party/VODOZEMAC_PATCH.md) and
[verification](TESTING.md#pickle-plaintext-cleanup-2026-10-16). Native Linux/glibc
marker observations cover the exercised deallocations; they do not prove universal
erasure, resource admission or production acceptance. Initial-role and later-operation
work, caller/result ownership, SQL/custody library heaps and shared core admission
remain open, as do interrupted-send reconciliation and native/desktop acceptance.

The 2026-10-16 **native role restoration admission** adds private process-wide
reservations for eight 2-MiB retained role/history owners and one 32-MiB restoration
workspace. Both native custody roles, route/file children and profile initialization
use fixed charged restoration. The source recovery helper holds work through its
synchronous restore; its prior continuity history moves with its retained lease.
No caller can select a pool, supply a permit or reset accounting. Partial acquisition
rolls back, capacity refuses and detected process/accounting loss stays fenced.

The backing derivation in `restored_roles.rs` uses the current pinned identity and
vodozemac codecs. It includes the full reserved 144-KiB history byte capacity, 255
transition slots, enrollment boxes and manifest trees. Account maps/secret boxes
and derived lookup growth are bounded by 16 times their encrypted input plus
16 KiB: each retained 32-byte map value requires at least 65 JSON bytes. Restoration
also accounts for both bounded account inputs at 128 times their size, four account
backings, three histories, 50 cached historical manifests and replay maps, decrypted
history/manifest buffers, and fixed scratch. A preflight rejects if the derived
backing exceeds either ceiling. Manifest ciphertext now refuses above the codec's
existing maximum plus its 29-byte sealing overhead before allocating plaintext.
These assumptions require review when the toolchain or dependency representation
changes; source-derived bounds and component tests are not an allocator/RSS proof.

Private-role fields retire before their history wrapper, and the history bytes
retire before its lease. The wrapper is not cloneable; existing public history
copies remain caller-owned. Moving continuity through an await keeps the original
charge even after private roles are dropped. This covers restoration and retained
native roles, not initial role generation, later operation/serialization work,
escaped caller/result copies, SQL/custody library heaps or their concurrency.
Joining these scopes to core admission and successful native/desktop acceptance
remain required. The original pool, deadlines, authentication, commit protocol
and production gates are unchanged.

The 2026-10-16 **shared native model admission** change adds private process-wide
reservations for four 64-MiB retained models and one 512-MiB reconstruction/commit
working scope. The latter covers the existing 256-MiB encoding/staging phase
overlapping the 256-MiB snapshot decoder. No existing core pool or per-phase limit
grows. Reservations follow actual data retirement and cancellation; capacity
refuses before new native work, and process/accounting loss stays fenced. Open
now requires reconstructed retained models to fit the existing clone ceiling.
Endpoint roles, caller/result ownership, SQL/custody library heaps and core/native
joining still require admission. This is not an aggregate RSS bound or production
promotion; all original custody, uncertainty and release requirements remain.

The 2026-10-16 **native SQL input bounds** change limits SQLite cells/rows before
schema reads, borrows exact-size-checked payloads and uses fixed metadata arrays.
Repository backing exhaustion keeps its own capacity diagnostic through native
decode, staging and legacy replay/compaction. Replay uses existing 16-MiB input,
64-MiB clone and 256-MiB staging bounds; compaction uses the 256-MiB encoding bound.
MACs, canonical tips, model validation, exact anchors and custody fences remain
mandatory. This does not reserve shared attachment backing or bound SQLite's
aggregate heap. Overlapping retained/restored roles, other SQL/custody buffers and
concurrency still need admission. No production requirement changes.

The 2026-10-16 **snapshot decode backing** change makes a separate 256-MiB ceiling
mandatory for ordinary snapshot restoration. All base/extension typed trees,
nested ACK sets, copies, event vectors and constructor scratch, the account box,
four derived indexes and full-model validation scratch share one monotonic budget
before allocation. Caller limits can only lower the ceiling; exhaustion remains
sticky across error mapping. Existing native snapshot staging/load callers inherit
it. Semantic validation and canonical comparison remain mandatory. Caller input/SQL
buffers, overlapping retained/restored models, legacy application, custody and
concurrency still require admission; the attachment pool and production gates do
not change.

The 2026-10-16 **transaction decode backing** change makes a separate 64-MiB
per-call ceiling mandatory in the ordinary transaction decoder. Caller limits
can only lower it. Nested mutation decoders share monotonic charges for typed
vectors/boxes, payload/carrier copies and constructor/validation scratch before
allocation. Exhaustion stays sticky across nested error mapping. The existing
native legacy-replay decoder call receives this ceiling; it does not cover the
preceding SQL/input allocation or later legacy application. Snapshot construction,
retained/restored roles, SQL/custody and concurrency still need admission. The
encoded-size ceiling, semantic/tip checks and all production requirements remain.

The 2026-10-16 **canonical decoding comparison** removes the transaction/snapshot
decoder's second canonical byte buffer. Existing field writers compare directly
with borrowed input; mismatch, overrun, incomplete stream or overflow refuses,
and failure stays sticky. Transaction-tip validation and one full snapshot model
validation remain mandatory. This eliminates up to 8/64 MiB of comparison output
per call, without establishing parser allocation bounds or aggregate admission.
Legacy replay/migration, SQL/custody, retained/restored roles and concurrent work
remain separate scopes. No attachment pool or production requirement changes.

The 2026-10-16 **snapshot working backing** preflight accounts for retained model,
all current model-validation collections (including collection/sort buffers) and
exact output before allocation. Shared borrowed ACK context validation removes
the counting pass's temporary payload clone without changing checks or bytes.
Native structured commits deduct the original model from a separate fixed 256-MiB
encoding-phase ceiling before admitting the candidate/scratch/output. Existing
input, clone, staging and encoded-size limits remain. Passing the memory preflight
grants no consistency or persistence authority. Decoder construction/canonical
comparison, legacy replay/migration, SQL/custody, restored roles and concurrency
remain outside it; the attachment pool and promotion requirements are unchanged.

The 2026-10-16 **staging backing** preflight adds a fixed 256-MiB per-call native
staging ceiling for original/candidate/input backing, temporary input copies,
typed mutation tree growth and coupling/application scratch. It includes tree
collection/sort buffers and nested recovery/event/ACK fanout before allocation.
CAS remains first; existing coupling, mutation and source/final clone checks
remain. The 16-MiB input and 64-MiB clone ceilings are unchanged. This is not a
reservation against the attachment pool or aggregate backend admission. Codec/
snapshot validation, encoding/decode, legacy replay, retained/restored roles,
SQL/custody, allocator internals and concurrent work remain separate scopes.

The 2026-10-16 **transaction backing** preflight measures retained input capacities,
boxes and nested records independently of encoded sizes or cached recovery lengths.
Native structured commits apply a separate fixed 16-MiB ceiling before canonical
validation or cloning. The existing 8-MiB encoding cap, anchor/coupling checks and
native fences remain mandatory. This check grants no mutation or installation
authority and does not bound caller construction, temporary application/validation
allocations, legacy replay or aggregate concurrent backend work.

The 2026-10-16 **model clone backing** preflight accounts for source capacities,
nested records/boxes and tree storage without allocation. Native structured
commits impose a separate fixed 64-MiB clone ceiling after original admission
checks and before copying. It grants no model installation or native result.
The completed candidate must also fit before persistence, preserving capacity for
its next clone. Temporary mutation growth, validation/decode scratch, legacy replay,
retained/restored roles, SQL/allocator internals and concurrent backend work remain
outside this ceiling and still need
aggregate admission. The existing application attachment pool is unchanged.

The 2026-10-16 **snapshot encoding preflight** counts the complete canonical
snapshot before allocating an exact-length output buffer. Native structured
commits validate transaction fields and the exact tip using the existing
counting/hash stream without collecting discarded bytes. All encoding limits,
formats, model checks, anchor/coupling admission and native fences remain intact.
An encoding-valid transaction still grants no mutation authority. These bounds
cover output buffers, not validation trees, retained/decoded models, restored
roles, SQL/allocator internals or the required aggregate backend admission.

The 2026-10-16 **structured commit staging** shares one validated candidate
between ordinary transactions and the Linux backend, removing the latter's
redundant full-model clone. Validation-only encoded transaction bytes die before
staging; snapshot bytes die after SQL staging and before anchor-write waits.
The original model, exact anchor/coupling checks and native commit fences remain.
The candidate commit is non-durable contract evidence, never a native success
or new source of authority. This lowers allocation overlap without establishing
aggregate restored-role/backend admission or a process-memory ceiling.

The 2026-10-16 **actual GTK send campaign preparation** repairs the fixture's
strict widget parser and adds a selected-contact/catalogue send case through
ordinary supervision. Actual native route issuance and acceptance supply the
stored route; fixture-controlled comparison supplies no human acceptance.
The case requires immediate ordered disposal, fresh compose and two authenticated
storage readbacks. It is built but unexecuted because native host prerequisites
are unavailable. Model, runner and build checks cannot substitute for actual
displayed/native execution. This fixture adds no runtime authority, production
permission, carrier transmission or physical-durability claim.

The 2026-10-16 **guarded GTK sending** joins the checked draft preview to fixed
`SendDm`, retaining the original paint identity through lifecycle-observation
stop and preview terminal ACK. The draft reference remains until actual core
admission; the GUI supplies no new body, route, provider or successful result.
Only the checked, correlated `LocalQueued` operation is displayed, with no peer
delivery claim. Result clearing retires the operation before its original
conversation/contact ancestors; uncertainty persists through closure and final
disposal. Stale or repeated callbacks cannot retarget a different draft. Model
tests/builds pass, but displayed/native supervisor acceptance remains open.
No production permission, transmission authority or durability claim is added.

The 2026-10-15 **ordinary send dispatch** connects the existing send handoff to
the owned-unlock Contents driver. It moves only its original recorded draft into
fixed drain, commit and guarded outcome stages. Catalogue and selected branches
retain their actual-child/native/unlock/desktop adapters. Outcome collection and
consuming disposal precede further compose; active drop or failed transition
stops the child and preserves any prior dispatch uncertainty. Original worker
data and charges follow actual cleanup, within the existing driver allowance.
This adds no supplied provider/result, transmission authority, durability claim
or production promotion. Aggregate backend accounting and actual acceptance
remain required; private component fixtures cannot authorize installed behavior.

The 2026-10-15 **guarded send outcomes** retain the fixed native receipt under
the original drained send. Preparation records exact content/digest/recipient
metadata and whether its transaction is new or retained; only a matching actual
queue result can enter native outcome retention. Four separately charged guards
cover terminal, ready, delivery and retained operation use. Core bookkeeping
requires the exact original request/effect, fresh operation name and `LocalQueued`
view; it cannot establish native provenance by itself. Source, parent, original
unlock, deadlines and actual route expiry stay in force without renewal.
Before outcome output allocation, exact ownership proves all queued/active worker
aliases have ended. Only the 768-KiB preparation reservation is released then;
the original draft, compact receipt and wrapper charges remain. The outcome phase
keeps original freshness checks and rejects further native effects.

Reference publication occurs only at guarded queue acceptance. ACK/release or
unconsumed-view invalidation leads to collection only after both encrypted lanes
are idle. A separate one-use disposal handshake preserves the draft/send intake;
native disposal rejects surviving worker aliases and drops original data before
releasing its charges. Production transmission, physical durability and peer
delivery remain ungranted. Reconciliation and automatic dispatch remain separate.

The 2026-10-15 **native send dispatch** joins the actual drained immutable draft
to `NativeProfileMessageSendV1` through `begin_send_commit_checked` on catalogue
and selected draft owners. No replacement body, event, time, recipient, route,
prekey, callback or supplied native result enters. Construction charges the
enforced 768-KiB application preparation ceiling on the original work before new
allocation. Concrete caller/queue/wrapper/native-future sizes fit the unchanged
32-KiB native charge; worker admission repeats the actual future-size check.
Pre-existing restored roles, repository snapshots and backend allocations retain
their separate scopes; this is not a proof of aggregate process memory.

The queue retains original ancestry, event and minimum deadlines. First polling
marks original dispatch uncertainty before enqueue, without renewing native idle
time. The command remains mutating for snapshot invalidation. A private closed
role dispatch prepares from authenticated stored routes in the same restored
snapshot as the original draft and atomic encrypted event/ratchet/outbox state.
Core context is sampled freshly for preparation; actual selected submission
expiry is retained, and all original guards and fresh time are rechecked before
and after every commit poll and before accepting the final native result. A late
refusal cannot establish rollback or authorize a replacement event.

Cancellation marks the shared work unavailable, destroys the public receiver and
releases its data ownership. The queued/active worker retains original data and
charges until actual cleanup. Checked polling retains only the compact commit
evidence privately. It supplies no successful core completion, GUI view, delivery
claim or carrier permission. The enclosing supervisor must continue account,
membership, source and desktop checks. Guarded outcome retirement/reconciliation,
ordinary dispatch, native/selected-parent/desktop execution, transport policy and
qualified review remain open. See [the verification scope](TESTING.md#native-send-dispatch-2026-10-15).

The 2026-10-15 **enforced send preparation bounds** add
`CLIENT_STORED_DRAFT_PREPARATION_BYTES_V1` (768 KiB) to both stored-draft owner
roles, including full and compact native preparation. The private preflight runs
inside the same immutable restored snapshot as draft validation and route/session
selection. It bounds a single history decoder before parsing; authenticated
ratchet headers classify retained sessions without deserializing Olm; all scanned
ratchets contribute to the largest decoder peak, including unrelated records.
Stored generation metadata is never used to bound malformed history allocation.
The actual discovery still validates every nonce, sender, history and membership.
Exact retries bypass discovery and preflight their original catalogue/envelope
copies before authentication and the unchanged exact request-digest check.

The ceiling models owned application buffers, transition/credential allocations,
reviewed tree capacity, secret-box backing, malformed pickle decoder scratch,
serialized ratchets, event/framing copies, ACK/collision scratch and exactly
reserved transaction slots. It is conservative: the 32-recipient protocol cap
does not promise that every fanout/state/body combination fits this reservation.
Excess refuses the entire operation before its affected allocation; it never
omits recipients, lowers authentication or grows the existing core pool.
Existing restored owner roles and repository snapshots, backend commit/recovery,
and fixed cryptographic internals retain their separate scopes. This is not a
process-RSS bound or completed aggregate native admission. The fixed adapter must
reserve the whole ceiling on the original drained send and account for its own
future and the remaining scopes before native work is polled. Core/native joining,
outcome/reconciliation, transport policy and production acceptance remain open.
See [the checks and allocation assumptions](TESTING.md#enforced-send-preparation-bounds-2026-10-15).

The 2026-10-15 **send preparation lifetimes** release each owned-send advanced
session after its original ratchet mutation is sealed, retaining only fixed ACK
commitments. The live reference endpoint keeps its original install-after-commit
behavior. Duplicate peer-history and signing scratch die before atomic preparation;
all snapshot, recipient, route, retry, transaction and custody checks remain.
This reduces the actual peak but does not establish a complete preparation bound
or queue admission. Original core backing must cover the concrete bound before
allocation, including remaining parser/session/transaction scratch, with existing
backend scopes explicit. Native dispatch/outcomes and production acceptance remain
open. See [the evidence](TESTING.md#send-preparation-lifetimes-2026-10-15).

The 2026-10-15 **send preparation accounting** adds a one-use scratch reservation
from the exact original request's data pool, after both output lanes drain and
before dispatch. Original draft/native charge and ancestry remain mandatory.
Backing is noncloneable, cannot replenish itself, and remains charged through
cancellation until actual cleanup. All pool and wrapper ceilings are unchanged;
control reserves are unavailable to this charge. Accounting neither proves the
fixed endpoint's allocation bound nor grants native mutation or output authority.
The adapter must establish that bound before allocating and retain it through
worker/reply cleanup. See [the checks](TESTING.md#send-preparation-accounting-2026-10-15).

The 2026-10-15 **precommit send compaction** moves compact result selection inside
the existing native custody callback for both owner roles. It releases the
separate returned submission copies before committing the unchanged transaction;
the compact prepared state contains only that transaction, an optional original
retained commit and fixed metadata. Existing continuation, cancellation, commit
checkpoints and final custody restoration still precede result publication.
Neither this reduction nor the fixed receipt size establishes an aggregate
preparation/backend budget or native queue admission. Native execution and full
workflow acceptance remain open. See
[the verification scope](TESTING.md#precommit-send-compaction-2026-10-15).

The 2026-10-15 **compact send receipt** preserves the actual atomic DM result's
commit/content/digest/count in a fixed-size client value, destroying returned
submission copies while leaving encrypted stored work and exact retries intact.
Both native stored-draft wrappers reuse existing commit/cancellation fences;
malformed post-commit conversion fences the owner. No carrier payload, clock,
owner or provider is retained, and durable-success remains forbidden. This does
not establish aggregate native queue/scratch accounting, a live core result,
fresh event/time authority or production readiness. See
[the checks and remaining work](TESTING.md#compact-send-receipt-2026-10-15).

The 2026-10-15 **native send retention** keeps the actual validated native draft,
original work/resources/native charge and admitted send together through the
existing two-lane preview drain. Exact source checks retain original ancestry
and clocks without restoring revoked draft APIs. Both catalogue and selected
adapters require actual native/core/unlock/child/desktop owners; failures destroy
data, and a drained preview cannot collect a live send. No native command,
dispatch-effect marker, success, output grant or production authority is added.
See [the current checks and open work](TESTING.md#native-send-retention-2026-10-15).

The 2026-10-15 **stored-route draft send** joins immutable draft validation and
complete active-recipient route selection to signing/encryption/atomic queue
persistence inside one restored model/native snapshot, for both custody roles.
`ClientStoredDraftSendV1` supplies only evidence event/time; no caller peer, body,
route or prekey list enters. Actual authenticated session discovery consumes only
needed stored bootstrap. Private persisted-root reads preserve original checks
without fabricating fresh contact verification; public ingress remains unchanged.
Missing/expired/corrupt routes refuse, and a refreshed route cannot regenerate a
retained event. Core-owned time/context/backing, exact output retirement, fixed
adapter/results, transport privacy/consent and native/ordinary acceptance remain
open. No production or carrier authority follows from this operation. See
[the evidence and limits](TESTING.md#stored-route-draft-send-2026-10-15).

The 2026-10-15 **send output retirement** adds an exact one-way core/child barrier
for the original held request, draft resources and native backing. It withdraws
the old draft name/view while retaining all its restrictions until both encrypted
output lanes drain. Only then can send work retain the original private draft
owners, parent, input and clocks through `check_retired_output`; old public draft
borrowing cannot resume. Scope loss, parent release, expiry and owner disposal
remain fatal, including after drain. Refusal during drain closes the core;
after-drain refusal retains original dispatch uncertainty. No native result,
privacy/consent, mutation, transmission or successful output is established.
Both catalogue and selected-conversation behavioral acceptance remain separate
from compilation. See [the evidence](TESTING.md#send-output-retirement-2026-10-15).

The 2026-10-15 **core-owned send context** adds one nonzero OS-random event ID
at exact `SendDm` capture and conservative Unix-ms freshness derived from the OS
through the original pinned protocol clock. `CoreMessageSendWorkV1::with_context`
requires the original draft resources and native data charge, checks original
ownership/deadlines around the read, and retains one event across observations.
Backwards wall time refuses; elapsed BOOTTIME prevents slower wall time from
extending freshness, including suspend. Failed sampling, callback (including
caught unwinding) or reentrancy
irreversibly retires the work while retaining request-owned dispatch uncertainty.
This trusts the local OS clock; it is neither authenticated network time nor a
persisted cross-session clock floor. Returned copies grant no authority and may
be stale: a fixed async adapter must check original owners and resample at the
effect boundary. Output retirement, native route/queue composition, consent,
guarded outcomes and ordinary send/receive acceptance remain open. See
[the evidence and limits](TESTING.md#core-owned-send-context-2026-10-15).

The 2026-10-15 **owned route issuance** adds model/native epoch status and fixed
issuance under both actual custody roles. It generates its own handle, signs and
encrypts to the current authenticated pinned recipient, and atomically retains
the exact ciphertext plus optional owned bootstrap reservation. Exact retries
return those same bytes without a new write; consumed bootstrap, stale epochs,
changed context and expiry refuse without resetting the authenticated floor.
This adds no privacy approval, trusted clock, carrier mapping, core admission or
output permission. The fixed charged send adapter and ordinary send/receive
remain required. See [the evidence and limits](TESTING.md#owned-route-issuance-2026-10-15).

The 2026-10-15 **persisted authenticated route state** adds atomic sealed epoch/
conflict retention and current stored-route selection for both model and native
custody roles. Every acceptance and selection authenticates actual stored peer
pins, local roles, route signature/recipient binding and evidence expiry. Stable
device/direction scope preserves the floor across restart and manifest changes;
expired or stale routes refuse without resetting it. Native cancellation fences
the owner, and final custody plus exact-anchor checks guard returned data. This
is not ordinary sending: trusted core time, privacy/consent, lifecycle output
retirement and guarded send outcomes remain required. Native campaigns are staged,
with execution distinct from compilation. See
[the evidence and limits](TESTING.md#persisted-authenticated-route-state-2026-10-15).

The 2026-10-15 **authenticated route-bundle composition** adds a portable
recipient-encrypted, device-signed route under exact current identity histories.
It checks recipient/key binding, issuer authorization, optional bootstrap and a
five-minute remaining lifetime before exposing the route. Its public key/time
arguments are evidence inputs. Neither parsing nor successful opening proves a
stored peer pin, current native custody, trusted time or network freshness. The
component has no persisted epoch/conflict floor, native selector, privacy/consent
decision, ordinary send consumer or output grant. These remain required before
joining it to the admitted original draft. See
[the evidence and limits](TESTING.md#authenticated-route-bundle-composition-2026-10-15).

The 2026-10-15 **native draft-bound encrypted commit** checks the original
immutable draft in the same restored snapshot used for actual signing, encryption
and atomic event/ratchet/queue persistence, for both custody roles. Authenticated
account/device, author/peer manifest commitments and literal compose fields must
still match before preparation. Cancellation and final custody retain the existing
fences; changed manifests invalidate the preview even for a retained retry. The
preview does not authorize reconciliation. This component's separate delivery
request still supplies routes/prekeys/event/time/retention as evidence inputs.
It does not install an ordinary core consumer or grant successful output. An
authenticated route source, core-derived event/time, original output retirement,
fixed charged adapter, guarded outcomes and full send/receive acceptance remain
required. See [the evidence and limits](TESTING.md#native-draft-bound-encrypted-commit-2026-10-15).

The 2026-10-15 **one-use message send intake** adds explicit core and child
installation under the original draft handoff. `SendDm` accepts only an actually
published, unconsumed draft from that exact core. It retains the original draft
work/resources, conversation ancestry, completed unlock, original command and
minimum deadline. Admission consumes send eligibility permanently; the preview
remains subject to its separate ACK/release/drain disposal. Foreign or copied
owners cannot substitute for the original resources or charged native backing.
Release, expiry, cancellation and owner loss revoke pending work. A dispatch
attempt records irreversible uncertainty independently of the handoff: subsequent
refusals remain Indeterminate, and no successful-completion operation exists.
This bookkeeping grants neither output retirement nor native mutation/transmission.
The ordinary driver does not install it. Fixed native sending, durable encrypted
queueing, guarded results, GTK sending, receiving and full acceptance remain open.
See [the evidence and limits](TESTING.md#one-use-message-send-intake-2026-10-15).

The 2026-10-15 **bounded GTK composition and preview** connects plain UTF-8 input
to the fixed draft command under the original checked message view and conversation.
Fresh editor buffers retain their original local view identity; retired buffers
are cleared, release live callback context and refuse delayed insertion. The
controller preserves original clocks, charges the larger mutually exclusive
import/compose input mode, and validates the exact literal body and conversation
in the guarded peer preview. Returning to messages or clearing retires the draft
before its original conversation/contact owners. No caller-selected native result,
provider or send permission is introduced. Actual GTK/native acceptance and the
full send/receive workflow remain open. See
[the evidence and limits](TESTING.md#bounded-gtk-composition-and-preview-2026-10-15).

The 2026-10-15 **ordinary draft dispatch** installs the existing draft intake under
the completed unlock and retains one concrete job. Exact catalogue or selected
ancestry chooses the fixed native adapter; selected work remains under the
original shared contact job. Polling and recording retain actual child/native/
unlock/desktop checks, enclosing source/account supervision and original clocks.
The recorded allocation fits the unchanged driver budget. Disposal-only core
observations cannot grant data use, new work or sending; a replacement request
waits for actual result disposal. No provider, supplied native result or caller
success flag enters the driver. GTK compose/send/receive, complete native workflow
acceptance and qualified review remain open. See
[the exact evidence](TESTING.md#ordinary-draft-dispatch-2026-10-15).

The 2026-10-15 **guarded draft preview delivery** joins actual retained native
drafts to one original core-issued name and a separately charged exact literal
projection. Four weak restrictions preserve original parent, core and native
checks through terminal, ready, delivery and retained use. Queue acceptance
publishes the name; published ACK/release/drain collection and actual disposal
remain separate. Unpublished view disposal also waits for output drain.
Neither preview nor collection grants sending. The companion resources cannot
replace the original work owner, and queued restrictions cannot retain draft
text. Both native recording methods enforce actual child/desktop checks around
their fixed result projection; no native provider or supplied success is added.
Ordinary dispatch, GTK compose/send/receive, complete native acceptance and
qualified review remain open. See
[the current scope](TESTING.md#guarded-draft-preview-delivery-2026-10-15).

The 2026-10-15 **native message draft adapters** consume only original core work
and its exact privately retained catalogue/selected descriptor. A fixed charged
queue keeps actual native data and its noncloneable accounting together through
both custody roles and buffered replies. Result checks require the original
charge, conversation binding and literal text. Source/revision/epoch/idle and
minimum original deadlines remain in force; public polling and retained checks
require actual child/native/unlock/desktop owners. The simultaneous adapter and
worker bounds must fit the existing backing. Prepared results expose no raw data,
successful terminal, draft name, output or sending authority. Ordinary dispatch
and guarded publication remain unimplemented; native acceptance and the full
encrypted workflow remain open. See
[the current scope](TESTING.md#native-message-draft-adapters-2026-10-15).

The 2026-10-15 **core message draft intake** explicitly accepts compose input only
under the same completed-unlock catalogue and a still-published catalogue or
selected-conversation parent. It retains the exact original number, literal
text and minimum original clock. Text and native backing are charged before
copy/take; the separate noncloneable data charge follows actual native cleanup
without keeping custody alive. Parent release, expiry, panic and unfinished
disposal cannot grant replacement work. This intake exposes refusal only, with
no successful native result, draft name, output or send authority. Its child
installer retains existing child/desktop checks; ordinary dispatch has not been
joined. Portable checks pass, but profile-dependent behavior and the native
adapter/publication/GTK workflow remain unverified or unimplemented as recorded
in [the current evidence](TESTING.md#core-message-draft-intake-2026-10-15).

The 2026-10-15 **native immutable message draft** operation authenticates a
resolved conversation against current native local roles and its encrypted peer
pin before moving one bounded literal text allocation into a draft. It retains
the exact compose identity/manifest context. Both custody roles use the existing
lifecycle snapshot queue and original source/epoch/idle/deadline checks. A draft
is data, with no event, persistent operation, route, send intent or output grant.
Its `DraftPreview` projection checks name kinds/distinctness only; core must still
bind exact charged draft/conversation references and fence all output. Core/GTK
draft and send joins and native acceptance remain open; no command gate changes.
See [the verification scope](TESTING.md#native-immutable-message-draft-preparation-2026-10-15).

The 2026-10-15 **GTK contact expiry/loss campaign** extends private tests through
original preview expiry without confirmation, actual source-service loss after
pinning/paging, and stepped reentrant display closure while a checked message is
painted. The native parent requires actual timely cleanup, reaping and authenticated
reopen. No marker grants a pin, native operation, output or clean closure; the
stepped case is explicit scheduling evidence only when executed. All three new
cases remain unexecuted. No runtime, request policy or production admission change
follows. See [evidence](TESTING.md#gtk-contact-expiry-and-loss-campaign-preparation-2026-10-15).

The 2026-10-15 **actual GTK contact campaign** adds two private test dispatches
through the existing ordinary supervisor: new-pin/empty-conversation then
existing-pin/message-paging with full disposal, and separately requested prompt
cancellation with unchanged-state readback. Its own-build prompt/input actions
are synthetic and its fixed rendezvous files are private fixture artifacts,
never consent, native authorization or product commands. The counter retains its
original policy and each contact retains its original request/prompt clocks.
Both cases remain unexecuted pending native prerequisites; builds and harness
checks do not admit this workflow. See [evidence](TESTING.md#actual-gtk-contact-campaign-preparation-2026-10-15).

The 2026-10-15 **GTK contact conversation opening** draft requests selection only
from its checked confirmed-contact result. It validates the exact source and fresh
conversation name, then uses the existing fixed message-page request and cursor.
It retains the original contact terminal/reference and comparison inputs through
dependent reads. Page/cursor/conversation disposal precedes contact retirement,
source/input release and the original comparison ACK. Only full disposal permits
lifecycle-observation reinstallation; closure retains contact uncertainty.
No cached name grants native permission or checked-view painting. The controller
and builds have display-free evidence, not actual GTK/native acceptance or
production approval. See [evidence](TESTING.md#gtk-contact-conversation-opening-2026-10-15).

The 2026-10-15 **ordinary selection and message dispatch** draft installs exact
selection intake only after the original contact job records its actual guarded
result. That same job owns the fixed resolver, selected descriptor and intake
through publication, reference use and collection. Normal contact retirement
requires dependent selection ownership to be gone; cancellation destroys it
before cancelling the original job, which remains supervised through reaping.
The content driver routes accepted work to its exact catalogue or selected
parent, sharing the existing single pending message operation and two page slots.
Continuation must match its original parent and predecessor; no fallback query,
extra capacity or renewed clock is introduced. Whole-core retained output guards
remain mandatory alongside outer account/child/desktop supervision. This is an
unaccepted runtime draft: GTK opening and complete native/recovered workflow
acceptance remain required. See the
[current evidence](TESTING.md#ordinary-selection-and-message-dispatch-2026-10-15).

The 2026-10-15 **native selected-conversation messages** draft derives each
fixed query from the original private descriptor and accepted core count. Its
weak parent cannot keep the selected owner alive; exact selected publication,
contact/source, completed unlock, native epoch and original clocks remain
mandatory. Continuation claims the exact predecessor and moves its actual cursor
once, inheriting and only shortening the native deadline. Retiring a predecessor
does not poison its accepted successor; native loss remains shared and sticky.
Four separately charged restrictions cover terminal, ready, encrypted delivery
and retained use. Repeated completion or original-owner loss destroys the page;
normal core collection permits disposal only. No caller descriptor, result,
cursor, provider or output grant enters the adapter. This does not install the
ordinary dispatcher or GTK opening, and native acceptance remains unverified.
See the [current evidence](TESTING.md#native-selected-conversation-messages-2026-10-15).

The 2026-10-15 **exact selected-conversation message ancestry** draft extends
core `ReadPage` with a separate original selected-conversation parent. It retains
actual core owner identity, publication, contact/source, completed unlock and
original deadlines rather than fabricating a catalogue entry. Continuations must
match the same parent variant and exact retained owner; cursor consumption cannot
switch conversations or renew time. Own-conversation/contact release revokes work
and output restrictions. This core join authenticates no native descriptor or
message and installs no ordinary consumer. Native selection-based message reads,
projection/output, ordinary dispatch and GTK opening remain unfinished. See the
[current evidence](TESTING.md#exact-selected-conversation-message-ancestry-2026-10-15).

The 2026-10-15 **guarded selected-conversation publication** draft binds the
actual retained native descriptor to one fresh core-issued conversation name
and the original contact reference. Four charged original-owner restrictions
guard terminal, ready, encrypted delivery and retained use. Publication follows
checked queue acceptance; ACK, reference release and data-lane drain remain
distinct. Own-reference release withdraws lookup while existing output drains;
original-contact release revokes the entire dependent selection. Exact collection
permits disposal only, never final native/data use or renewed clocks. Native
retention prevents premature original-job retirement. The fixed endpoint accepts
no supplied descriptor, result or output provider. Message-parent routing,
ordinary installation and GTK opening remain missing; component/native acceptance
and qualified review remain required. See the
[current evidence](TESTING.md#guarded-selected-conversation-publication-2026-10-15).

The 2026-10-15 **native contact conversation resolution** draft joins the exact
recorded native contact to its original core selection work. The peer is derived
inside that owner; callers cannot substitute identities, futures or results.
Native admission captures source/epoch/deadline before first polling and can only
shorten the existing limits. Original contact, input, unlock, child, desktop and
native checks surround each poll and remain with the returned actual descriptor.
The queue and selected native owners remain weak; retaining contact data/backing
cannot keep custody alive. Observed loss is irreversible, and a retained selection
prevents premature original-job disposal. The fixed result has no raw descriptor,
view or output-permission getter. Guarded publication, message routing, ordinary
installation and GTK opening remain unfinished; native acceptance and independent
review are separate requirements. No production gate or protocol changes.

The 2026-10-15 **contact-bound conversation selection intake** draft adds explicit
trusted-local installation from a recorded contact outcome. The actual core and
pending-owner pointers must match; neither a copied name nor another unlock can
substitute. Installation before delivery does not publish the contact. Requests
still require that exact published name and one vacant pending slot. Once-taken
work inherits the minimum of the original request and contact-operation clocks,
retains charged backing and exposes only exact owner matching, current checks
and fixed refusal. Source release, normal retirement and closure revoke it;
dropping unfinished work or active intake fails its core closed. This stage has
no successful output method, native resolver installation, message route or GTK
opening. Those remain the next parts of the same unfinished conversation route.
Portable checks cannot replace registry/native behavioral acceptance.

The 2026-10-15 **GTK contact import** draft selects bounded regular invite/history
files through a cancellable local picker. It pins each opened file, copies the
bounded invite once and streams at most one 32 KiB history chunk. File contents,
selection and upload progress establish no identity trust. Every progress reply
must match the original candidate, total, offset and completion phase; each
request retires before the next upload step. The existing renderer allowance is
unchanged, including input buffers and bounded file-path/controller overhead.
The checked comparison paints the complete code, never an installed-contact
claim. ConfirmContact remains only a request to the separately admitted prompt.
The ordinary controller stops its exact lifecycle observation before submitting
and resumes only after result/resource/original-preview retirement. It retains
uncertainty on loss after submission; no retry or renewed view is inferred.
Picker cancellation and exact callback identity suppress late file reads after
clear/lock/close. Original checked-view and post-setter fences govern output.
This is an implemented UI draft, not displayed/native acceptance or promotion.

The 2026-10-15 **explicit launcher contact prompt** join adds a separately authorized
prompt to the complete existing authenticated invocation. An exact private
path-only document selects bytes; an independent nonzero digest authorizes their
staging. Configuration cannot supply receipt, consent, result or production
authority. Held sealed bytes reach only the existing supervisor configuration API
on the original launch desktop. Missing configuration stays unavailable. No new
provider, clock, profile-role inference or installed authentication change is
introduced; actual native/GTK and independent-endpoint acceptance remain required.

The 2026-10-15 **ordinary confirmation supervision** draft admits contact-prompt
bytes only through an explicit pre-run supervisor API on the original launch
desktop. Unconfigured supervisors keep confirmation intake absent. The fixed
driver consumes the original comparison and runs fresh prompt, actual reaping,
output retirement, native commit, guarded result and consuming disposal without
renewing clocks or accepting caller outcomes. Intake replacement follows disposal.
Cancellation stops work and retains the actual prompt job outside the borrowed
run future until checked direct-child cleanup. Reconfiguration/failure cannot
reset that owner or its cleanup observations. No installed configuration, launcher
default, GTK acceptance, contact-selection handler or production authority is
introduced. Full ordinary/native and independent-endpoint acceptance remain open.

The 2026-10-15 **guarded contact outcome** draft joins the original retained native
pin receipt to a fresh exact-core contact handle and actual application status.
Four charged restrictions preserve the original confirmation, native snapshot,
renderer and time checks through terminal, ready, encrypted delivery and published
reference use. Guarded result recording ends the temporary projection-drain Busy
state, without installing another command handler. The original input/request lifetime caps the view; publication is
checked queue acceptance, not proof of peer consumption. Indeterminate refusal
semantics survive possible dispatch. Only exact core collection permits one-way
resource finish under the same completed unlock, and the fixed consuming native
method additionally requires the prompt reaped and native command references
retired. Preview retirement alone cannot permit job disposal. No replacement
result/receipt, caller authorization flag, lifetime renewal or ordinary confirmation
consumer is introduced. Behavioral/native/GTK acceptance remains required.

The 2026-10-15 **native confirmation retirement** draft retains the original
actual prompt-child receipt across exact core output drain. The fixed prompt
owner checks original native custody/read/epoch, completed unlock, input and time
before and after retirement, including the real attached child and desktop on
public paths. A private exact-work check continues those same native fences after
comparison publication ends; no retired preview/data API becomes usable again.
Public native commit requires completed retirement and still consumes the original
receipt, time verifier and fixed backing once. Private legacy component fixtures
remain test-only and cannot supply a runtime bypass. Core drain and preview
retirement are neither consent nor job completion. Successful guarded contact
publication, consuming disposal and ordinary/GTK confirmation remain unfinished;
native acceptance and qualified review are still required.

The 2026-10-15 **confirmation output retirement** draft adds exact core begin/poll
bookkeeping and checked child forwarding. Both original encrypted lanes must
drain before comparison publication and its output restrictions are retired.
Begin/poll check the exact live prompt-backing object before and after the core
transition. Its reservation-attempt flag alone cannot satisfy this prerequisite.
The held confirmation then retains the exact uploaded history, original input
lease, completed unlock and earlier request/source clocks; no replacement input
or lifetime is accepted. Matching a retired original comparison restores none
of its publication or data-borrow APIs. Other commands remain busy except existing
revocation routes, and a possible dispatch retains Indeterminate refusal semantics.
This transfer is not a fresh prompt receipt, native snapshot/write permission or
successful pin result. The fixed native consumer and output join remain required;
the new tests stop at local registry setup and establish no native acceptance.

The 2026-10-15 **ordinary comparison dispatch** draft installs the exact core
comparison intake only under the existing contact-ceremony feature and completed
unlock/history scope. A fixed consumer reads the original uploaded invite/history
using Offer direction and native OS time at preparation, then publishes only its
retained safety-code preview under the existing four narrowing restrictions.
No caller clock, provider, replacement result or confirmation flag is introduced.
Core retirement observation permits disposal only; actual native/child/desktop
checks remain mandatory before payload use and output. Sampling does not attest
UTC, renew a request or admit a later human ceremony. ConfirmContact intake and
successful pin/contact-reference publication are still absent from this ordinary
route. Registry-dependent tests and actual native/GTK acceptance remain open;
this draft changes no production gate or authentication policy.

The 2026-10-15 **recovered GTK reopening cases** require a separate GTK process,
supervisor, attachment and fresh account ceremony after interrupted abandonment
and complete prior cleanup. A third debit uses the same protected ledger after
its original cooldown. Only authenticated journal reading/clearing occurs in the
new session; the exact sealed snapshot and generation must remain unchanged.
Old references, consent and completed unlock cannot cross attachments. These are
compiled private campaigns, not executed native or installed authentication
acceptance; no runtime API, permission, deadline or production gate changes.

The 2026-10-15 **recovered supervised custody cases** stage genuine native
registered recovery import before the ordinary supervisor's account admission.
The configured recovered owner then drives the existing journal/abandonment path
with original typed requests, fresh authentication/consent and protected debits.
Before/after-write cancellation must close the old attachment, retain actual
cleanup checks and reopen authenticated native state with ordinary recovered
roles. A private preparation marker schedules only the test counter's accept;
it cannot grant authentication, consent, native success or extra request time.
These cases are compiled test preparation, not executed native acceptance or a
newly authenticated GUI reopening. Existing failures and production gates remain.

The 2026-10-15 **configured profile roles** join the ordinary launcher and
supervisor to the selected recovered opening. The trusted startup document uses
`open-recovered` for an existing recovered store, while legacy modes retain their
first-device meaning. A one-use pre-run `configure_profile_roles` map fixes each
slot's role; missing slots refuse and reconfiguration closes supervision. The
selected owner constructs exactly that custody family and retains it through
cleanup. Recovered creation/resume intents refuse before owner startup. The
authenticated unlock driver dispatches only that role under its original fresh
account, source, selection, child and deadline checks. Provisioning transitions
preserve other slots verbatim and cannot promote a recovered slot to first-device
authority. This implements routing, not native/GTK recovery acceptance or any
production gate. Restoring a recovered store remains a separate required workflow.

The 2026-10-15 **recovered selected opening** adds the restricted
`NativeRecoveredLifecycleControllerV1::unlock_selected` evidence API. Its concrete
request fixes the recovered role before queueing and consumes the same exact
selected `OpenExisting` lease as the first-device path. Both concrete owners
reject crossed roles before storage work; format inspection never chooses a role
or retries with account authority. Selection/source/epoch, weak controller
ownership, invocation-time operation/idle deadlines and final publication checks
remain mandatory. Ordinary recovered-role decoding and a private staged attempt
retain roles inside the recovered custody module; cancellation fences the owner.
Completion without an actual restored native result refuses. This is a trusted
Rust component, not human authentication, a GUI permit, ordinary selected-profile
role configuration, native acceptance or production enablement.

The 2026-10-14 **GTK abandonment observation transition** stops the exact passive
subscription before requesting a native mutation. A queued Stop or late update
does not substitute for its correlated Stopped event. Submission rechecks the
original preview; expiry retires it without replacement or renewed time. During
the operation, only clearing its checked outcome is available. Observation is
reinstalled only after content/resource/original-preview disposal and actual peer
retirement checks. This is GUI scheduling, not authentication or consent. The
existing native mutation publishes a lifecycle update; leaving the old subscription
active would invalidate the content workflow. Synthetic model evidence does not
establish displayed GTK/native acceptance or resolve the earlier supervisor failure.

The 2026-10-14 **GTK history paint binding** resumes the full objective. The
controller's private paint identity now contains both the original request and
the local journal row offset. Reentrant paging within the same request cannot
leave an interrupted paint accepted merely because its request number matches.
This identity grants no lifetime or output permission; the original checked
peer-view borrow, post-setter check and final paint check remain mandatory.
Literal projection tests cover all historical phases and complete peer identity
text without printing operation/intent names. This is model and build evidence,
not displayed-widget, native acceptance or production admission.

The 2026-10-13 **GTK journal checkpoint** leaves a compiling, nondefault draft
paused at the user's request. Fixed controls browse four rows from the existing
32-entry journal, select only Prepared operations, retain the original preview
through abandonment, and require the committed result and exact retirement flow.
The controller routes one expected nonterminal Unlocked invalidation only during
the pending original request; this does not grant consent or native permission.
Connection loss after submission remains uncertain. Synthetic reference/order/
cleanup tests are evidence only for the GUI model, not real peer/native/GTK
acceptance. Display/reentrancy/lifetime tests, recovered custody/reconciliation,
the failed composed supervisor campaign and qualified review remain open. The
original budgets, clocks, core authorization and production gates are unchanged.

The 2026-10-13 **launcher credential-host integration** adds a separate explicit
CLI prefix and independently authorized host digest to the existing authenticated
launcher invocation. Its private two-line file selects only the host program;
it supplies no authentication result, consent or counter policy. Preparation
duplicates existing sealed programs and original pinned service stamps before
active source/child deadlines. The original supervisor owns host startup, fresh
service configuration and cleanup. Ordinary and authenticated-only invocations
do not infer this opt-in. The existing checked service duplication is public under
its original feature selection; its implementation and stamp checks are unchanged.
This stages the real launcher configuration path, not installed/native acceptance
or production admission. The failed composed campaign, ordinary GTK journal UI,
recovery/reconciliation, independent endpoints and qualified review remain open.
See the [explicit launcher mode](NATIVE_PROFILE_LAUNCHER.md#explicit-credential-host-for-fresh-operations).

The 2026-10-12 **supervised abandonment** test draft is paused by user request.
It joins initial GTK/PAM unlock and the separate fresh ceremony through the
ordinary supervisor in a private controlled fixture. Builds, strict native-union
Clippy and runner/packet tests passed, but the positive process run returned from
supervision after initial unlock/ACK and before the full fresh-abandonment outcome.
Its cleanup/reopen assertions were not reached; the separate cooldown case did
not run. This is incomplete evidence, not native/GTK admission. Runtime policy,
normal launcher, installed authentication and production gates are unchanged.

The 2026-10-12 **ordinary abandonment dispatch** candidate is in progress. The
existing completed-unlock content driver installs fixed preparation/confirmation
intake only under both ceremony and authentication-host evidence features. It
routes to the exact published journal, retains the concrete preview/operation and
advances explicit authentication, drainage, commit and delivery phases. All typed
native/account/consent/child/desktop/output restrictions and original clocks remain
mandatory. It rebuilds intake only after consuming the exact completed job; a
retired preview or scheduling observation cannot authorize another operation.
The private ordinary content-driver fixture completed two actual stored operations
with the same child/native/host, two protected debits and the unchanged cooldown.
It uses controlled initial account/consent/source/desktop state; it does not prove
the ordinary initial-authentication supervisor or GTK journal workflow. Routing,
backing and broader catalogue tests passed. Intermittent manual second-read and
supervised-content refusals remain unresolved, as recorded in TESTING. Full
native/GTK/recovery and qualified release acceptance remain open.

The 2026-10-12 **abandonment completion disposal** candidate has component evidence.
After actual committed-outcome ACK, exact release and data drainage, the same
core may mark that exact collected owner finished once. This is destruction
bookkeeping only. It cannot return data, reuse consent, renew clocks or admit a
new operation. The consuming native finish requires the same live child, selected
native owner, completed unlock and desktop; the original host requires its actual
idle protocol, joined debit worker and exact request identity. Surviving native
authentication aliases prevent reuse and retain the job for whole-host cleanup.
Generic host supervision can schedule disposal of a collected outcome, while
ordinary live-work checks continue to refuse it. Each later operation needs a
new original request, fresh account/consent and protected attempt debit under the
unchanged cooldown. The private two-operation fixture does not install an ordinary
consumer or establish real account, GTK, recovered-role or release acceptance.
Both consuming finishes and the strong/weak-alias and locked-custody refusal cases
passed alongside the broader checks documented in TESTING. Production stays closed.

The 2026-10-12 **abandonment outcome** candidate joins the original retained native
result to a fresh unpublished name from the same core issuer. Completed result
account observation and all original consent, native/source/epoch, renderer,
desktop, BOOTTIME and input ceilings remain mandatory. The private retained
constructor checks the exact immutable native result and completed result-account
observation. That result cannot be replaced and the original authentication phase
cannot return to an earlier phase. Subsequent output rechecks the original live
consent, account, native/source/epoch, mutation and time restrictions rather than
repeatedly comparing the same immutable entries. Four separately charged
weak restrictions cover terminal, ready, delivery and retained-reference use;
queued output cannot keep native custody or result data alive.

The exact core completion may report Succeeded/Committed. Its fresh outcome name
publishes only at checked output queue acceptance and collects after release and
acknowledgement, or undelivered-view disposal and actual output drainage. Old names
remain retired. Loss revokes remaining output; already written bytes and persistent
effects cannot be retracted. No retry, consent replacement or lifetime renewal is
introduced. A dedicated peer fixture must decode the complete outcome transcript;
queue acceptance is not evidence of peer consumption. The three new actual-storage
campaigns and broader integrated checks passed; TESTING records exact scope and
the retained narrower fixture-profile lint limitation. Normal launcher/GTK
integration, recovered selected custody,
reconciliation, repeated ordinary jobs and qualified review remain open.

The 2026-10-12 **abandonment custody composition** batch is verification work,
not an admission or runtime-policy change. Its fixed private test joins the real
selected encrypted repository to the existing child/source/counter/host and
original consent path, then reopens sealed state to inspect the exact effect.
The memory-only key service and controlled account/consent remain explicit;
installed custody, recovered-role coverage, guarded result delivery and ordinary
workflow acceptance are not inferred from this test. Current evidence is in TESTING.

The 2026-10-12 **abandonment persistent operation** candidate carries the same
drained, freshly authenticated confirmation through a fixed native command and
charged reply. Only its original private consent job can mark dispatch, using
the original authentication backing. No caller Boolean, supplied receipt,
replacement snapshot or public confirmed-operation constructor is accepted.

The original snapshot owner can advance this operation's narrowing counter once,
at serialized native dispatch. Every old sibling is invalidated; unrelated writes,
foreign owners, overflow and repeated entry refuse. The operation retains weak
native selection, original source/epoch/idle/deadlines, actual renderer pidfd,
original account/consent and core output-retirement checks. Dispatch and result
consumption each require a fresh observation by the same account/source monitor:
any older query is checked and drained before the new query starts. Cached
periodic observations cannot complete either boundary. No account/context is
reset, and no original lifetime ceiling is extended. Cancellation revokes
work immediately while queued commands and replies retain their actual charges.

Both native roles use the existing exclusive-custody operation to authenticate the
exact unchanged sealed Prepared record, compare-and-swap its single abandonment
transaction and restore checked custody. The retained result must match the
original profile, claim, binding and exact resulting anchor. Repeated preparation
cannot apply an already terminal record. An already-started write cannot be
retracted; later refusal remains Indeterminate. `poll_commit_checked` reports
component completion only, without a successful core terminal or GUI view.
Actual composed custody/persistence, guarded outcome delivery, uncertain-result
reconciliation, repeated ordinary GUI workflow and qualified review remain open.

The 2026-10-12 **abandonment transition** candidate is in progress. The original
held confirmation can withdraw affected GUI views, then retain their original
restrictions until both actual encrypted output lanes drain. Old journal/preview
names are collected only afterward. The private retained operation still checks
the original accepted bytes, all original BOOTTIME ceilings, charged backing and
completed unlock. This is an output barrier, not proof of GUI consumption.

The fixed endpoint begins that barrier only through the same concrete retained
account-and-abandonment receipt. Account-only, pending or caller-supplied results
cannot substitute. Original journal ownership remains mandatory during the drain;
afterward only that retired GUI ownership dependency is removed. Native selection,
source, epoch, idle, snapshot, original account/consent and lifetime checks remain.
Prepared-entry callbacks cannot be reused once retirement starts. No native lease,
replacement snapshot, renewed deadline, persistent write or committed outcome is
created by this transition. The exact persistent-operation/output join, uncertainty
reconciliation, ordinary acceptance and qualified review remain open.

The 2026-10-12 **abandonment dispatch uncertainty** candidate retains a separately
charged one-way attempt marker in both the accepted request and original work.
The fixed endpoint must record it before any possibly effective enqueue, after
independently checking the exact completed consent, native owners and safe output
retirement. `begin_dispatch_attempt` checks original authentication-backing identity
and lifetime only; it grants none of those prerequisites and performs no dispatch.

Before marking, a refused operation remains NotApplied. After marking, refusal is
Indeterminate even if enqueue fails, no reply arrives, or the native handoff has
already been collected. Repetition cannot reset or renew the work. Lost output
fences still close the connection; they do not manufacture a replacement terminal.
There is no committed setter, successful view or automatic retry. This bookkeeping
is not a persistent crash receipt: restart reconciliation still needs the exact
sealed journal state. The output/mutation join and ordinary workflow remain open.

The 2026-10-12 **abandonment consent** candidate binds the exact original prepared
journal entry to a distinct credential-host and trusted-prompt purpose. The literal
description contains the full historical peer commitment and a domain-separated
fingerprint of the original operation, begin commit/anchor and complete binding.
These identifiers are display data, never client resource capabilities or a claim
that the peer is currently verified. Ordinary account request/reply bytes remain
separate; a checked password cannot be converted into abandonment consent.

The admitted GTK prompt requires a second explicit action after password success,
with Cancel focused and the unchanged description still mapped. Parent/source,
original request clocks, debit, native selection and backing remain mandatory.
Only the concrete completed host path constructs the distinct retained receipt;
context equality and progress Booleans remain informational. Compromised admitted
code, compositor/input or OS can lie about a human action. This is no physical-human
detector. No mutation setter, ordinary consumer, output retirement or production
enablement is added. Verification of this batch is recorded separately in TESTING.

The 2026-10-12 **fresh abandonment workflow** is in progress. Its fixed native
authentication stage binds an original consumed confirmation to the selected
supervisor's prestarted host and independently admitted protected attempt service.
The exact actual source supplies the account after fresh child membership checks;
no public account, context, replacement deadline, receipt or provider is accepted.
An internal OS nonce, disjoint operation/session domains, completed unlock challenge
and exact immutable journal claim/binding distinguish this request from initial
unlock. The original BOOTTIME/native/idle/snapshot/selection fences remain active.

Fixed parent/worker backing is reserved before the account query. The concrete job
stays in the actual host owner while a non-cloneable weak confirmation handle only
narrows it. Dropping the confirmation revokes work immediately; the host retains
the attempt, account and receipt through cleanup. Generic host supervision observes
liveness only during an owned request. Only its fixed native step drives host
records, after the original account/source checks and a joined, consumed persistent
debit. Account-wide cooldown refusal closes the path; no retry, refund or clock
renewal exists. The host's earlier receipt clock is checked on every retained use.
Cleanup requires both worker joining and direct-host reaping before job destruction.
Application accounting excludes kernel/crypto/allocator internals and existing
source-driver buffers; it does not prove all-descendant cleanup.

This stage supplies no operation consent or repository success setter. Trusted
immutable abandonment consent, safe affected-output retirement, exact persistent
mutation/uncertainty handling and ordinary native/GUI acceptance remain part of the
same workflow. Ordinary launchers and production gates remain unchanged. Current
verification is recorded in [TESTING](TESTING.md#fresh-abandonment-workflow-2026-10-12).

The actual attachment now exposes fixed preview and confirmation intake wrappers
under its existing journal scope. They check the same trusted desktop before and
after core installation and retain child cleanup on refusal. They grant no native
data, authentication, consent or mutation authority. A dedicated test-only child
drives the published journal/preview/confirmation protocol into the fresh account
path. Its private session source, persistent counter and prestarted host are real
components, while native replies, completed unlock and the account prompt are
controlled fixtures. The inert custody fixture deliberately cannot confirm native
source cleanup; joined host/counter workers do not turn that failure into acceptance.

The 2026-10-12 **fresh-authentication work ownership** prerequisite reserves one
fixed 16 KiB parent and 192 KiB worker allowance from the exact original consumed
abandonment confirmation, before dispatch. Repeated or failed reservation burns
that opportunity. Weak original request/preview/storage/BOOTTIME fences remain;
equal request numbers, later capacity or a renewed clock cannot restore it.
The native confirmation owner checks the actual native/unlock/child/desktop
before and after reservation and retains its private concrete attempt owner.
This is accounting, not an account result, persistent debit or prompt permission.

The fixed debit task retains one non-cloneable Send lease as its last field through
actual client, receipt and request destruction, including unwind. Main-thread
budget counters never cross threads. Normal destruction releases its exact charge.
Abandoning an owner while its worker lease is live closes the entire original pool
and preserves the worker reservation for the rest of that closed pool's lifetime.
All original owners and the actual worker lease must disappear before a fresh
process pool can be created. This conservative accounting is not successful worker
reaping or a reopened pool. Kernel, allocator/crypto internals and OS stacks remain
outside the application allowance; maximum rejected data-lane input is included.

The native accounting route starts no service request or credential host request.
Actual account/source binding, persistent debit, fresh explicit consent, safe
output retirement and exact persistent abandonment remain required. Verification
is recorded in [ownership evidence](TESTING.md#fresh-authentication-work-ownership-2026-10-12).

The 2026-10-12 **supervised credential host** adds an explicit pre-start
`NativeProfileSupervisorV1::configure_credential_host` route under both host and
core-unlock-composition evidence features. The exact pristine attachment reserves
256 KiB of application backing before allocation/spawn; no allowance is caller
supplied. Core startup accepts only that exact still-held charge in addition to
its original table. Repeated/failed reservation closes the attachment, and original
owner loss permanently retires the backing without releasing held accounting early.

The actual fixed host is retained outside borrowed run/cleanup futures. Original
child/storage and native source fences surround progress; selected native work waits
for the real host's encrypted pairing. Cancellation closes the core first and retains
the host through checked direct-child reaping. Failure/lateness remains sticky.
This allowance excludes TLS allocator/kernel/executable-staging/process RSS and is
not account authority. Returned request/receipt ownership still needs its own charge.

No host authentication request, caller receipt, abandonment mutation or ordinary
launcher consumer is installed. Exact original operation/account/source/child/desktop,
persistent debit, fresh consent and safe output/mutation admission remain open.
See [supervision evidence](TESTING.md#supervised-credential-host-2026-10-12).

The 2026-10-12 **prestarted credential host** has component/process verification.
Its separately enabled process starts and pairs before messaging custody. That
process owns no profile or message keys and runs the existing one-attempt credential
prompt for each exact request. Fixed startup artifacts cannot be replaced by a
request. Account, operation context and result are encrypted; passwords remain in
the existing prompt/worker boundary. Idle host lifetime supplies no request lifetime:
each operation and receipt retains its own original BOOTTIME/time-namespace ceiling.

This resolves a process-composition prerequisite, not native authentication admission.
The native consumer must still bind the exact original one-use abandonment owner,
actual account/source/child/desktop and persistent debit before starting an attempt.
Explicit operation consent, safe old-output retirement, sealed-state CAS and uncertain
effect reconciliation remain required. Neither the normal launcher nor production
gates are enabled. The separate false-account peer is only process/protocol evidence.

The 2026-10-12 **retained abandonment confirmation** join now provides exact
one-use request/native ownership. An
explicitly installed intake consumes only the exact published preview intent from
the same core, once. It retains original command bytes, preview/source identity and
the earlier BOOTTIME deadline; unknown, unpublished, released or consumed names
cannot become work. Preview ACK cannot collect the source while confirmation is
queued or held. Original journal operation release, scope loss and expiry still
revoke it. Refusal is Unavailable/NotApplied; no mutation dispatch or success exists.

The fixed native handoff moves the same retained Prepared check into
`NativeProfileAbandonmentConfirmationV1`, without copying it, requerying storage,
renewing clocks or acquiring a stronger native lease. Its bounded wrapper is
precharged by the original request. Actual child/desktop/native/unlock checks still
bracket public use; original snapshot/output restrictions remain live. Refusal keeps
data and charges through orderly preview retirement and actual destruction.

This supplies request/native ownership for fresh authentication and explicit trusted
confirmation. It installs neither a prompt nor an ordinary consumer. Persistent
abandonment still requires a one-way transition that drains affected old output,
preserves exact original authority and revalidates sealed state under custody/CAS;
uncertain effects must survive cancellation. The existing credential process's
pre-custody spawn contract remains unchanged; the fresh-authentication join must
resolve that boundary and cannot reuse the completed-unlock receipt. Production
remains closed. See
[confirmation evidence](TESTING.md#retained-abandonment-confirmation-2026-10-12).

The 2026-10-12 **guarded abandonment preview delivery** join now
reserves an exact unpublished intent from the original core issuer and binds the
literal operation/peer preview to the retained native check. Four fixed, separately
charged restrictions cover terminal, ready, delivery and retained-resource use;
original source publication, weak native ownership, snapshot counter and clocks
remain effective through queued output. Only accepted delivery publishes the intent;
ACK does not release it, and explicit release/disposal never renews its lifetime.
The actual child/desktop must be checked around completion and each I/O operation.

This joins immutable data to bounded output, not fresh authentication, a persistent
effect or one-use mutation admission. `AbandonContactOperation` remains unavailable;
its future ceremony must transfer exact original ownership before its own writer
invalidates the preview counter, then revalidate the same record under custody/CAS.
It must not refresh or bypass that counter. No ordinary consumer or production
enablement follows from component fixtures. See
[preview delivery evidence](TESTING.md#guarded-abandonment-preview-delivery-2026-10-12).

The 2026-10-12 **retained abandonment check** joins original preparation work to
the exact still-published native journal entry. Fixed 32-KiB backing is reserved
before entry copies or native allocation; a separately owned charge follows the
actual queued job and returned check through destruction. No caller supplies a
replacement entry, native future, successful result or byte allowance. The returned
checked entry must match the exact original profile/anchor/claim/binding/phase.

The join preserves the original journal/native deadline and weak native ownership,
the core preparation deadline and publication, and the actual child/desktop/unlock
checks around public polling and use. A private non-renewable counter invalidates
retained checks before potentially writing native work starts; pure snapshots,
fixed metadata reads and activity preserve it. Counter overflow and actual owner
loss refuse rather than wrap or prolong authority. Source page loss, operation
release, callback unwind and lost owners/clocks permanently retire the result.

`NativeProfileAbandonmentCheckV1` only permits checked borrowing of the original
Prepared entry. It does not publish an intent, deliver a successful preview,
authenticate a person, install an ordinary consumer or grant abandonment. Those
output and fresh-confirmation joins remain required. Controlled replies cover the
retained adapter; native campaigns exercise standalone preflight. Actual child/
desktop adapter acceptance remains open; see
[retained-check evidence](TESTING.md#retained-abandonment-check-2026-10-12).

The 2026-10-12 **native abandonment preflight** adds the fixed
`check_contact_abandonment_v1` operation for first and recovered native custody.
It reauthenticates the selected entry's original profile, anchor, exact claim,
immutable binding, Prepared phase, absent terminal commit and sealed intent.
The same exact validation precedes actual abandonment. Preflight constructs no
transaction, performs no pin/application and neither renews idle nor acquires a
strong controller lease. Its lifecycle request captures original owners/clocks
before first poll and checks them through response consumption.

`ContactAbandonmentCheckV1` is non-cloneable immutable snapshot data, with only a
borrowed entry accessor. It is not a live preview, fresh authentication, mutation
grant or promise that the store remains unchanged. The client join must still
charge actual queued/result backing, retain original core/native/child/desktop
fences, revoke output on relevant storage change and publish one exact intent.
Final fresh-authenticated abandonment must revalidate current custody/snapshot
again. No GUI consumer or production path is installed by this native primitive.
Model and private native first/recovered checks passed, including unchanged storage
on successful preflight and source/deadline/cancellation refusal. These are controlled
fixture results, not fresh human or GUI admission; see
[preflight evidence](TESTING.md#native-abandonment-preflight-2026-10-12).

The 2026-10-12 **abandonment preparation intake** adds a separately installed,
charged `CoreContactAbandonmentPreviewHandoffV1` under the exact core journal owner.
It captures one original `PrepareContactAbandonment` request only for a still-published
Prepared operation. The work retains its exact source identity, ordinal and reference;
its BOOTTIME ceiling is no later than the source's original ceiling. ACK alone does
not release the operation. Release, source retirement, unlock or storage loss revoke
use; callback failure/unwind and active ownership abandonment fail closed.

This is request ownership only. It exposes a checked borrowed reference and exact
source routing, never a native entry, preview success setter or intent issuer.
`AbandonContactOperation` remains unavailable. The fixed native preview/output join,
fresh authentication and confirmation, persistent mutation/result reconciliation
and ordinary native/GUI workflow remain required. The native preview must independently
revalidate the original selected record and snapshot against current custodied storage;
a retained historical phase alone is insufficient. No normal consumer is installed by
this batch. Intake, lifetime, capacity and regression checks passed; they establish no
native preview or fresh authentication. Production gates remain closed. See
[abandonment intake evidence](TESTING.md#abandonment-preparation-intake-2026-10-12).

The 2026-10-12 **supervised journal consumer** connects the fixed reader to the
existing authenticated client loop under the explicit contact-ceremony evidence
feature. The actual child installs journal intake from its own completed catalogue
scope. The driver owns one pending fixed read and two charged retained-page slots;
it routes continuation by exact non-consuming predecessor identity before the fixed
adapter independently claims the original cursor. No generic provider is installed.

Every public begin, poll and completion retains actual child/desktop/native/unlock
checks. Normal core retirement permits disposal only; the loop's whole-core owner
check enforces each remaining page's recorded native restrictions. Pending work and
page allocations drop before intake. Fixed driver slots fit the existing enclosing
precharge; page/future allocations retain their separately reserved backing.
The private acceptance case passed two empty-journal reads and unknown-cursor refusal
through the actual child, alongside all four earlier content cases. Component guards,
integrated tests, narrower builds and unchanged-budget checks passed. This evidence
uses private custody, synthetic PAM/account/source observations and an owned desktop;
it grants no contact abandonment or production enablement and does not establish
populated native continuation, real human authentication, installed policy or journal
GUI acceptance. See [supervised journal evidence](TESTING.md#supervised-journal-consumer-2026-10-12).

The 2026-10-12 **journal continuation** consumes only an exact published core cursor.
Two fixed charged predecessor/successor slots permit the native cursor to move while
accepted output retires. All predecessor operation names must first be released;
the existing 32-live-operation limit, backing budgets and original deadlines remain.
Unknown, released and consumed cursors are stale; remaining operations or occupied
slots refuse busy without consuming a valid cursor. ACK alone releases no names.

The successor records the exact weak predecessor identity, consumes its GUI cursor
once and cannot complete successfully until the fixed endpoint claims that source.
The endpoint moves the intact native cursor once, preserving its repository snapshot
and original native source/epoch/idle/deadline. The new core ceiling is at most the
predecessor's original BOOTTIME deadline. It never restarts a first-page scan.
An unclaimed transfer retains its source; normal source retirement waits for claim
or refusal, request retirement, names and output drain. Old allocations stay charged
until their actual owners drop, even after the fixed slot becomes reusable.

Normal source retirement invalidates only its output guards. Observed native loss is
sticky across the continuation chain, including already queued successor output after
same-epoch fixture restoration. `is_core_current` permits disposal of a retired owner;
it grants no read, output, authentication or renewed lifetime. The public continuation
still requires the actual child, desktop, native owner and completed unlock. No ordinary
consumer or fresh-auth abandonment is installed here; recovered-role composition,
actual native/GUI acceptance and qualified review remain required before production.

The 2026-10-12 **retained journal delivery** joins the exact retained native page
to its original core request. The core validates reserved names/order, bounded page
shape and complete response encoding before success, then keeps a separately charged
copy. Four separately charged restrictions cover terminal, view-ready, delivery and
retained ownership; output bytes and queued copies keep their existing separate charges.
Restrictions retain weak native owners and original clocks, never native custody.

The single retained page preserves the existing 32-operation bound. Its references
publish only after checked encrypted queue acceptance, not at completion or encoding.
ACK does not release published names. Exact release synchronously clears the native
lookup mirror; disposal waits for request retirement, all names and accepted output
to drain. Original request and native deadlines never restart. Borrowed lookup uses
the retained entry at the original reserved ordinal, checks publication before/after
use and performs no new query. Guard failure, callback failure/unwind or result drop
revokes sibling queued output irreversibly; already written bytes cannot be retracted.

Core completion is trusted-local bookkeeping, not authentication of arbitrary view
syntax or a generic private-output grant. Only the fixed adapter joins its actual
retained result under actual child/desktop/native/unlock checks. Continuous supervisor
checks remain required around I/O. This batch installs no ordinary consumer, cursor
continuation, fresh-auth abandonment or recovered-profile workflow. Historical journal
phases are neither live pin assertions nor replay permits. Actual native/GUI acceptance,
the independent encrypted workflow and qualified review still precede production.

The 2026-10-12 **selected native journal producer** reserves 32 operation names and
one cursor name from the exact core issuer. They remain unpublished and unresolvable.
One fixed 64-KiB backing reservation fits inside the existing attachment budget;
its separate non-cloneable data charge moves through the actual native request and
response. Dropping the caller never releases backing still owned by queued work.
Both native roles check their concrete read future against the fixed operation
allowance before boxing it. Existing repository/custody backing remains separate;
this is object/allocation accounting, not a process-RSS or allocator-internal bound.

`NativeProfileJournalReadV1` invokes only the selected controller's fixed first-page
read. Every public poll and literal-view preparation requires the actual child,
completed unlock, selected native owner and desktop. Original BOOTTIME, source,
epoch, idle and native operation deadlines remain in force; final clock checks
follow filesystem observations. Retained results keep the actual native entries
and cursor, without exposing raw journal identifiers, anchors or old contexts.
Projection uses only the reserved names, peer commitments and historical phases.
Wrong data charges, owner loss, callback failure or unwind retire the result.
Copies already made by trusted local code cannot be retracted by this lifetime check.

No successful core completion, reference publication, checked output, continuation
or ordinary consumer is installed by this producer. The selected-profile facade
still needs recovered-role composition. Fresh preview-bound authentication and
exactly-once abandonment, native/GUI acceptance and qualified review remain required.
The standalone first/recovered journal API retains its original storage semantics.

The 2026-10-12 **contact-journal request intake** retains one exact accepted
first-page `ListContactOperations` request under the same core's actual completed
unlock. Explicit installation requires that core's original catalogue scope; it
does not accept a Boolean/provider authorization claim or keep native custody alive.
The accepted bytes, request metadata and work handle remain charged through actual
drop, including after cancellation or core loss. Original BOOTTIME deadlines never
restart. Scope loss, lock/select/detach and projection invalidation retire work;
an abandoned active handle fails its core closed. Unknown continuations are Stale,
and a second pending request is Busy. No contact-operation reference is issued yet.

The intake can finish only an Unavailable refusal. A fixed supervised native adapter
must still precharge native data, bind the exact owner/request and retain checked
results through publication and actual output. Neither journal abandonment command
is admitted by this intake. Fresh authenticated preview confirmation, exact resource
ownership, continuation and recovered-profile/ordinary GUI use remain open. Existing
command availability flags and production gates remain false.

The 2026-10-12 **contact-recovery client contract** allocates experimental commands
31–33: `ListContactOperations`, `PrepareContactAbandonment`, and
`AbandonContactOperation`. Listing requires the current completed unlock and returns
at most 32 historical records; continuation remains tied to that authenticated
snapshot. A separate kind-14 `ContactOperation` reference names retained native
journal data, never a send operation, current verified contact or persistent raw
journal ID. Peer identity commitments may repeat across different operations.

Preparation may issue an immutable preview only for the exact still-Prepared
record and unchanged snapshot. Abandonment requires **fresh authentication and
confirmation** bound to that preview, attachment, selected native owner, original
clocks and live desktop. An existing unlock, renderer Boolean, historical prompt
receipt or parsed reference cannot satisfy this ceremony. The effect retires the
pending confirmation without applying or removing a contact pin. A lost result
requires fresh enumeration after exact storage recovery, including uncertainty
from the abandonment itself. No retry of the old ceremony is granted.

Views 28–30 separate a historical list, an abandonment preview, and an abandoned
outcome. `Applied` and `AlreadyApplied` describe past journal phases, not current
verification. Only abandonment is a persistent command; successful terminal syntax
requires `Committed`. This allocation supplies syntax and unavailable-core evidence,
not a resource issuer, fresh-authentication provider or successful output setter.
All three commands remain unavailable pending that complete native/core/GUI join.
See [contract evidence](TESTING.md#contact-recovery-client-contract-2026-10-12).

The 2026-10-11 **native contact-journal recovery** adds fixed native operations
for bounded authenticated enumeration and exact Prepared-to-Abandoned retirement.
Each page has at most 32 entries; its non-cloneable continuation requires the same
authenticated snapshot and predecessor. A selected entry carries historical data,
not a prompt receipt, current pin assertion or retry permission. Abandonment
requires current exclusive native custody, the unchanged snapshot and exact sealed
Prepared record; terminal records remain readable and cannot be abandoned. It
commits only abandonment, never applies a pin or reconstructs a confirmation.

Both native owner roles use the fixed serialized worker. Lifecycle methods capture
the original weak owner/source/epoch/deadline before their first poll and recheck
them at enqueue and result delivery. Native reopen still refuses unresolved external
writes. Cancellation of abandonment can itself leave an uncertain committed effect;
fresh enumeration follows exact storage recovery, without a marker reset or replay.
These primitives do not install fresh-human core admission, resource references or
charged private-output publication. Those remain prerequisites for a GUI recovery
consumer and for exposing ConfirmContact. See
[contact-journal recovery evidence](TESTING.md#native-contact-journal-recovery-2026-10-11).

The 2026-10-11 **composed contact receipt lifetime** separates the original
request-bound observation clock from the prompt's two-second retirement/collection
ceiling. This supersedes the earlier receipt-retirement coupling below: actual
native journal preparation exceeded that cleanup allowance and correctly refused
before the first commit. The parent still requires the exact terminal exchange,
successful direct-child reaping and once-only receipt collection before the earlier
original/two-second ceiling. Once collected, that receipt retains the clock created
before spawn; collection does not recapture time, renew a request, extend cleanup
or restore a failed owner. Original core/native/renderer/namespace/wall-time fences
continue through both native commits. This is an explicit lifetime-policy change,
not evidence that the earlier native join had passed.

The selected first-device composition uses actual encrypted core requests, the
dedicated own-build prompt child, native custody and journal transactions. Its
authentication, renderer and desktop inputs remain controlled. Source loss also
revokes the displayed comparison's output fence and closes the private connection;
an uncertain write cannot be relabeled NotApplied. A late accepted intent write
must keep early reopen refused and can recover only its exact Prepared record.
No successful GUI result publication, recovered-profile selection, installed
authentication/GTK acceptance or production permission is supplied by these tests.
See [composed contact evidence](TESTING.md#composed-native-contact-2026-10-11).

The 2026-10-11 **late custody-write fence** addresses an actual private-fixture
counterexample to safe rollback after caller loss. Before root replacement,
including creation promotion, internal database schema 4 persists one exact
uncertainty record. An unresolved effect keeps reopen refused and the candidate
intact; old-root visibility, generic errors and released local reservations cannot
authorize rollback, abandonment or fresh initialization. Only the exact observed
effect, or original local proof of no dispatch, permits record cleanup. Legacy
pending state with only the old root visible is refused before migration. This
does not grant output authority, contact confirmation or restart replay. An effect
that never becomes observable can leave recovery unresolved indefinitely; its safe
resolution remains open. Native evidence uses an isolated memory-only service and
controlled lifecycle inputs, not installed authentication or full GUI acceptance.
See [late-write evidence](TESTING.md#late-custody-writes-2026-10-11).

The 2026-10-11 **native contact-intent producer** retains the original admitted
prompt's challenge/configuration commitment and creates one internal operation
identity. The fixed first/recovered native path authenticates current complete
histories, commits a sealed intent, reacquires custody and verifies the exact
preparation before atomically applying the pin/result. Original child, native,
core, receipt and wall-time restrictions are checked throughout; no deadline or
backing limit is increased. Plan/receipt heap allocations are charged explicitly.

The purpose-separated intent AEAD binds profile, writer, operation, local/peer/
history/context commitments, original predecessor anchor and selected device.
Authentication reconstructs the exact canonical begin anchor. An existing completed
operation returns its retained receipt without another effect; exact current state
alone cannot supply it. A stored Prepared or Abandoned record cannot start another
ceremony, and the live second stage must match the original confirmation identity.
The result owner rejects lower-level pin outcomes lacking the matching journal.

This remains evidence-only. Fresh-authorized enumeration/reconciliation under
exclusive custody and old-work quiescence, checked result/reference publication,
ordinary native/GTK acceptance and the independent encrypted workflow and qualified
review remain open. See [producer evidence](TESTING.md#native-contact-intent-2026-10-11).

The 2026-10-11 **persistent contact-intent journal** adds the representation
required before exact contact-result exposure. Singleton prepare/apply/abandon
mutations retain an immutable operation, original owner/history/peer/candidate
and one-use ceremony context. Application requires its exact preparation anchor
and atomically records the pin/nonce/result. Exact existing state receives a new
reconciliation commit, never a fabricated historical pin receipt. Prepared work
blocks competing pin changes; terminal operation/context names remain retired.
Bounds are 1,024 records and 1,024 sealed bytes per intent, without eviction.

The model enforces structure only. The fixed native producer must authenticate
sealed intent and actual state, bind the original consumed ceremony and preserve
all original live restrictions. Stored preparation grants no restart replay;
reconciliation needs exclusive custody and quiescence of the old operation.
The native producer/reconciliation, checked result publication, ordinary native/GTK
acceptance, independent encrypted workflow and qualified review remain open.
See [journal evidence](TESTING.md#persistent-contact-intent-2026-10-11).

The 2026-10-11 **bounded contact encoding** removes full temporary canonical
transaction bodies and moves one exact-capacity history ciphertext into its sealed
record. Canonical bytes/tips, algorithms, nonces, AAD and storage/CAS semantics stay
unchanged. Retained heap accounting uses the same reviewed tree layout, actual
canonical byte lengths and concrete queue/native adapter sizes after parser and
prompt transport cleanup. Fully authenticated maximum-transition/device histories
fit the original 608-KiB retained plus 128-KiB prompt charges. The broader parser
ceiling also covers malformed histories; at most 63 authenticated enrollments can
coexist in a valid 64-device history. Neither runtime limits nor original clocks
are increased. This is application backing, not a process-RSS/backend bound.

Exact output publication, ordinary native/GTK contact workflow, independent
exchange/restart/ACK/recovery/owned deletion and qualified security/release review
remain open. Controlled replies and actual prompt-child component tests establish
no human comparison, installed native custody or production authority. See
[encoding evidence](TESTING.md#bounded-contact-encoding-2026-10-11).

The 2026-10-11 **fixed native contact commit** connects the same retained prompt
to one concrete native storage operation. `NativeProfileContactPromptV1::begin_commit`
checks the original child/native/unlock/desktop owners and consumes the original
reaped prompt observation once. It moves the same comparison, time sampler and
backing into a private queued confirmation; no history clone, replacement receipt,
caller clock, approval Boolean or configurable provider enters this path. The
prompt transport is destroyed before its existing backing is reused. An attempt
is marked before enqueue, and original weak ownership, renderer pidfd, request,
clock and receipt restrictions remain checked before/after each driven native poll
and before commit admission. Synchronous work or an already-started storage write
cannot be preempted or rolled back by a later check.

Preparation authenticates the current local identity and exact stored peer history
under the actual store anchor and keys. Matching metadata never skips AEAD or exact
complete-byte verification. A changed predecessor, fork, wrong root or stale CAS
refuses; an authenticated identical candidate reconciles without manufacturing an
original commit receipt. Both first and recovered owners use the fixed operation.
`poll_commit_checked` retains the exact native outcome, but publishes no contact
reference or successful core view. Cancellation after attempted dispatch retains
Indeterminate even when a write may have completed; original preview data stays
charged until its actual last owner is destroyed.

The allocation check includes the concrete queue/native futures and conservative
transaction-encoding scratch under the existing 608-KiB retained comparison and
128-KiB prompt allowances. Large wire-valid histories can exceed that allowance
and refuse before dispatch. Full-size support needs an encoding/accounting change;
no limit is increased and this is not a process-RSS or native-backend memory bound.
The same original clocks are retained, including the prompt receipt's earlier
two-second limit. Output publication, ordinary native/GTK dispatch and acceptance,
durable uncertain-outcome workflow, independent encrypted exchange and qualified
security/release review remain open. Controlled model/prompt tests are not actual
native custody or human acceptance. See
[commit evidence](TESTING.md#fixed-native-contact-commit-2026-10-11).

The 2026-10-11 **contact dispatch effect bookkeeping** adds a prerequisite for
the fixed native transaction. `CoreContactConfirmationWorkV1::begin_dispatch_attempt`
requires the exact original live prompt backing and burns one dispatch opportunity.
It proves no prompt approval, fresh invite, native custody or mutation authority.
The fixed native adapter must establish those independently before dispatch and
must mark the attempt before any possible write. No retry, reset, committed setter
or success view is exposed; a repeated attempt refuses active work.

A separately charged, monotonic marker is retained by both the accepted request
and its pending work. It survives handoff cancellation and stays charged until the
last actual owner drops. Before an attempt, existing refusals remain NotApplied.
After an attempt, any deliverable terminal refusal reports Indeterminate for both
effect and refusal, including stale generation and a failed or lost dispatch.
Dropping active work still abandons its core. Existing preview/lifetime loss may
close the transport; closure is not evidence that a write did not occur.

This is in-memory uncertainty bookkeeping, not a durable receipt or native write
integration. Actual once-only prompt consumption, current-history/store CAS,
authenticated reconciliation, contact-reference publication, ordinary native/GTK
acceptance and the independent encrypted workflow/review remain open. No memory,
deadline or production ceiling changes. See
[dispatch effect evidence](TESTING.md#contact-dispatch-effects-2026-10-11).

The 2026-10-11 **native contact time policy** supplies the fresh-expiry check left
open by the prompt join below. For this native Linux profile, a signed contact
expiry is an exclusive five-minute boundary since the Unix epoch. The fixed
`NativeLifecycleControllerV1::issue_fresh_contact_invite_v1` method selects twelve
buckets beyond the sampled current bucket (roughly 55–60 minutes); the generic
identity/carrier bucket APIs and canonical wire formats retain their contracts.
Neither a caller-supplied bucket nor a replacement time provider enters this path.

The concrete sampler brackets OS realtime with the original BOOTTIME/process/
time-namespace checks. It rejects backwards realtime samples, malformed/overflowing
arithmetic and drift exceeding two seconds beyond the measured sampling intervals,
always against the first observation rather than a renewed baseline. All observed
failures are sticky. It retains the earlier original operation deadline; neither
sampling nor issuance renews native idle time. The sampler dies before the prompt's
fixed backing reservation, whose size and global ceilings remain unchanged.

Correct initial OS wall time is a trust assumption. Linux realtime is settable;
BOOTTIME includes suspend, and time namespaces virtualize BOOTTIME rather than
realtime. See the [Linux clock API](https://www.man7.org/linux/man-pages/man2/clock_gettime.2.html)
and [time namespace documentation](https://man7.org/linux/man-pages/man7/time_namespaces.7.html).
This policy does not authenticate UTC, detect every change between observations,
or establish a persisted rollback floor across restart. No host clock is altered.

The retained native prompt checks the exact signed candidate's direction/expiry
at preparation, start, progress and retained-result edges under its original
native/core owners. Fresh issuance captures the original native scope and clock
before returning its future, holds no strong controller/queue owner, and checks
unlocked state and clocks before/after every driven poll and buffered-result use.
Its result must match the requested direction/expiry and verify its signature;
recovered-device facades gain no root issuance method. Returned public invite data
does not grant GUI output authority. No ordinary consumer, contact write or
successful confirmation terminal is installed. Once-only native CAS, honest
uncertain-write reconciliation, composed native/GTK acceptance and the independent
encrypted workflow/review remain required. See
[time policy evidence](TESTING.md#native-contact-time-policy-2026-10-11).

The 2026-10-11 **native contact prompt join** adds the separately selected
`native-linux-contact-ceremony-prompt-evidence` adapter. It consumes only the same
retained ceremony, precharges one fixed 128-KiB application allowance against its
original data budget and generates its own fresh scope. A failed allocation also
spends the reservation opportunity; freeing capacity cannot restart it. Backing
holds weak request identities and remains charged after cancellation/core closure
until actual retained-owner destruction. It grants no native or data authority.

The concrete accounting check includes the native wrapper, process/receipt types,
existing maximum framed application input, fixed output copies, bounded public
bootstrap/key-material copies and metadata/scratch allowance. TLS/crypto allocator
internals, kernel buffers and the separate GTK process remain outside this
retained-application model; this is not an RSS bound. No framing/runtime/global
ceiling increases, and the maximum 144-KiB input still admits the new reservation.

`NativeProfileContactPromptV1` owns the same comparison, work, backing, actual
prompt child and once-taken result. Original core/native/unlock/actual renderer/
desktop checks bracket preparation, start and progress, including result rechecks.
Its deadline is the earlier original core/native deadline, and the prompt receipt
keeps its earlier two-second retirement limit. Post-spawn failure and unwind keep
the child in this owner for checked cleanup; restoring old native state cannot
revive use. Cancellation requests only a NotApplied refusal while retaining
original preview restrictions until orderly retirement. Callers retain the owner
until both checked child cleanup and original core retirement; Drop is not reaping
evidence. No raw result, replacement approval or successful core terminal is exposed.

The adapter does not install an ordinary consumer, check fresh signed-invite wall
time or mutate contact storage. Genuine comparison consumption, current-history/
store CAS, durable outcome reconciliation, ordinary native/GTK acceptance and the
independent encrypted workflow/review remain open. See
[native join evidence](TESTING.md#native-contact-prompt-join-2026-10-11).

The 2026-10-11 **contact-comparison process and surface** implement the separate
opt-in child and static GTK prompt missing from the transport batch. Canonical
encrypted configuration binds the exact roots, full safety code, complete signed
invite/history/prior-history digests and direction to a fresh attempt/challenge,
caller scope and original BOOTTIME/time namespace. Public credential-checked
bootstrap carries only certificate/context metadata and exactly four pipe rights.
The inherited entry reuses existing OS hardening without enabling PAM/password
authentication. The parent retains its actual child through refusal and checked
cleanup; an observation requires the fixed terminal exchange and zero exit.

`NativeContactComparisonCheckV1` is non-cloneable, once-taken and bound to the
earlier original/two-second retirement deadline. Exact data checking does not
grant native custody, user presence, trusted wall time or a write permit. The
separate GTK binary renders the full code and static instructions, requires its
exact live mapped surface for the match action, and defaults to Cancel. Private
fixture activation and screenshots are gated separately and prove no human
comparison. Ordinary launchers install no consumer. The existing ceremony's
8-KiB wrapper budget does not account for the new prompt: its concrete retained
native join must precharge bounded backing before construction, retain it through
checked child cleanup and recheck original native/core owners around every use.
Fresh signed-invite time policy and once-only current history/store CAS remain
required before contact mutation. No runtime ceiling or production gate changes.
See [process/surface evidence](TESTING.md#contact-comparison-process-and-surface-2026-10-11).

The 2026-10-11 **contact-comparison prompt transport** adds fixed, opt-in TLS and
Linux pipe profiles with separate roles, ALPNs, server name and exporter domains.
They retain the existing framing, mutual certificate pinning, queue/receive ages
and output-retirement bounds. Context agreement and opaque application records
grant no human result or contact write. The separate admitted prompt process,
actual trusted surface, original-request result consumption, fresh-time policy and
once-only native history/store CAS still follow. No ordinary consumer or production
gate changes. See [transport evidence](TESTING.md#contact-comparison-prompt-transport-2026-10-11).

The 2026-10-11 **contact confirmation handoff** supersedes only the preview batch's
missing request intake. Explicit installation on the exact comparison scope admits
`ConfirmContact` for one currently published intent. Capture rechecks and consumes
that name once, retains the original request and comparison, and inherits the
earlier request/input deadline. A pending confirmation keeps its ACKed source until
refusal collection and orderly output retirement. An 8-KiB additional wrapper
allowance plus exact request metadata is charged before capture; ordinary attachment
and output ceilings are unchanged. Refusal reports NotApplied, never a read-only
effect or a committed contact, and the core rejects a confirmation success view.

`NativeProfileContactCeremonyV1` moves the same retained data, retirement signal and
weak native/core fences into the exact pending request. It accepts no replacement
target, deadline or approval flag and issues no new native query. Checked borrowing
requires actual child/desktop ownership and the same native/completed unlock before
and after use. Failed checks and unwind irreversibly revoke; refusal keeps data and
backing until original-preview retirement and actual destruction. Orderly retirement
is distinct from expiry/failure. This remains a pending ceremony: no trusted prompt,
fresh-time policy, human receipt, once-only mutation/CAS or ordinary consumer is
installed. Actual native/GUI acceptance, independent encrypted exchange and required
security/release review remain open; production stays disabled. See
[handoff evidence](TESTING.md#contact-confirmation-handoff-2026-10-11).

The 2026-10-11 **contact comparison preview** supersedes the earlier batches'
missing preview/intent delivery. The fixed retained-native result binds its actual
safety code to one name from the same core's nonrepeating issuer. A charged copy
and four narrowing guards cover terminal, ready, encrypted delivery and retained
ownership; only accepted delivery publishes the exact intent name. Acknowledging
the request preserves a published name. Exact resource release immediately removes
it from lookup; unpublished view disposal never publishes it and eventually frees
the intake after existing output drains. All original input/unlock/native clocks
remain effective. Failed observations revoke queued siblings irreversibly, including
after same-epoch state restoration; written bytes and callback effects cannot be
retracted.

Preparation still precharges 752 KiB. After the actual native result and completed
future destruction, the exact data lease and reservation jointly retire 144 KiB of
parser scratch, leaving 608 KiB for the checked retained-data model and at most four
output restrictions. Guards cannot be issued before that transition. Cancelled
queued candidates keep their full preparation charge through actual destruction.
The existing attachment and encrypted-copy ceilings are unchanged.

This is preview delivery and published-name lookup, not confirmation or a contact
pin. `ConfirmContact` remains unavailable even with a published intent. No normal
comparison consumer, GUI ceremony, trusted-clock policy or production path is
installed. Actual child/desktop checks bracket the public entry points, but their
composed acceptance remains open. Trusted human comparison, fresh time, once-only
authorization/current history-store CAS and independent encrypted exchange still
follow. See [preview evidence](TESTING.md#contact-comparison-preview-2026-10-11).

The 2026-10-11 **request-bound native contact comparison** adds a fixed read
from the accepted core input to its exact selected native owner. Preparation
precharges candidate/history/parser backing, matches the same completed unlock,
and carries the earlier original request/upload deadline through native admission.
Native source/epoch/read clocks are captured before signed-input parsing; parsing
cannot silently recapture a newer native scope.
The non-cloneable memory-only lease follows queued candidate and returned data
through actual destruction, independently of cancelled request authority. Retained
borrowing rechecks native source, epoch, live idle, selection, core and original
clocks before/after use; failure or unwind permanently retires the result.

`NativeProfileContactReadV1` and `NativeProfileContactComparisonV1` provide no
successful comparison terminal, issued intent, output grant, human verification,
pin or CAS. Direction/current bucket remain explicit immutable preparation data;
they do not establish a trusted clock policy. Actual child/desktop checks are
required by public entry/poll/borrow, and enclosing membership/source supervision
remains necessary. No ordinary comparison consumer is installed. Trusted ceremony,
charged private-output/intent delivery, once-only confirmation/current CAS and
independent exchange remain required. See
[native comparison evidence](TESTING.md#request-bound-native-contact-comparison-2026-10-11).

The 2026-10-11 **contact comparison request** supplies explicit
`CoreContactComparisonHandoffV1`/`CoreContactComparisonWorkV1` ownership for one
accepted VerifyContact request. Installation requires the same actual completed
unlock and history table. Only a finished, published history name from that core
can enter capture; the original invite is retained and the request inherits the
earlier upload deadline. Accepted/Terminal/Ready notices for Finish are insufficient
without its actual guarded delivery. Exact input and scope checks bracket every
borrow; release, expiry, invalidation, callback reentry/unwind or owner loss retires
the work irreversibly. Retained request metadata stays charged until actual drop.

This is request/input bookkeeping. Native preparation must separately precharge
all candidate/result copies, select trusted time and ceremony direction, and bind
the actual selected native controller, child and desktop before/after every use.
No successful comparison setter, intent issuer, Boolean confirmation, native
consumer or normal-launcher installation is added. Trusted human comparison,
once-only confirmation/current history-store CAS and independent exchange remain
required. See [request evidence](TESTING.md#contact-comparison-request-ownership-2026-10-11).

The 2026-10-11 **bounded history ingress** adds explicit Begin/Append/Finish
commands, at most four charged 144-KiB zeroizing resources and 32-KiB sequential
chunks, except the final exact remainder. The original Begin deadline remains
thirty seconds; progress views retain their stricter original five-second ceiling.
Installation requires the same actual completed-unlock catalogue handoff and runs
inside the existing supervised content lifetime. No caller supplies a resource
name, path, authority Boolean or replacement clock. Names become usable only when
their guarded progress delivery enters the encrypted queue. Finished bytes freeze
before delivery and become ready only after that delivery is accepted; repeated
Finish cannot mutate bytes or renew time. Ready means unverified input only.

Acknowledgement/release/invalidation retires the exact queued reply guard. Dropping
an unpublished Begin view also releases its backing. Published resources survive
ordinary request acknowledgement until explicit resource release, original expiry
or completed-unlock retirement. All allocations and output constraints retain
their charges through actual drop; no control reserve is borrowed. Bytes already
written cannot be retracted. There is no raw extraction or installed VerifyContact
consumer in this batch. Exact native comparison, human ceremony, confirmation/CAS,
issued contact references and independent exchange remain required. See
[bounded ingress evidence](TESTING.md#bounded-contact-history-ingress-2026-10-11).

The 2026-10-11 **contact comparison candidate** separates signature validation
from out-of-band comparison. `ClientContactCandidateV1` retains the exact bounded
canonical expiring invite and complete authenticated identity history; it issues
no `VerifiedContact`. Fixed first/recovered native reads prepare a
`ClientContactComparisonV1` with the authenticated local identity and exact
existing pin (or authenticated absence), refusing self, expiry/direction errors,
rollback, fork and malformed stored pins without any transaction. The lifecycle
future captures its original source/epoch/deadline at invocation, holds weak
ownership, and rechecks pending/buffered replies before return. It never renews
the idle clock or accepts an arbitrary provider result.

The returned comparison is an immutable snapshot, not retained native authority
or a human confirmation. Client admission still needs bounded ingress, charged
core-issued resource ownership, exact candidate/history/direction binding to the
trusted comparison ceremony, original native/core/intent clocks, fresh trusted
time, once-only confirmation and current history/store CAS before pinning. No
normal client command, Boolean approval setter, private-output grant or production
path is installed by this batch. Verification results are recorded in
[contact comparison evidence](TESTING.md#contact-comparison-candidates-2026-10-11).

The 2026-10-11 **native GTK content edges** candidate distinguishes ordinary
original-view expiry from binding, clock and owner failure. The private GUI
borrow path drops expired staged callback returns; the strict public session
borrow policy remains. An interrupted GTK paint clears all content using its
original request number, without renewing the view or issuing a replacement
query. Clock/storage/owner loss and unwind remain fatal. Six actual-native edge
cases and eight prior controls pass, including independent custody/reopen and
child cleanup. Setter expiry demonstrates clearing after callback return;
external callback effects and already displayed pixels cannot be retracted.
This changes no native authority or production gate and does not complete the
independent encrypted workflow, installed-desktop acceptance or required review.

The 2026-10-11 **native GTK content acceptance** batch joins actual GTK controls
to the supervised native catalogue/message path. Browse/Open/Clear, source lock/loss
and concurrent/stepped display loss during a message-label setter all pass, with
independent custody, child cleanup and encrypted-store reopen checks. Both display
cases recorded checked GTK clearing; the source-loss cases required exact-child
termination before a GUI witness. This does not accept GTK
pagination, installed authentication/keyrings, human-visible pixels, the independent
encrypted workflow, required review or production promotion. Runtime authority,
capacity, clocks and closed gates are unchanged.

The 2026-10-11 **GTK content reader candidate** adds fixed bounded conversation
and message controls to the opt-in encrypted profile surface. Its data-free
backing reservation survives closure until drop and grants no native/view right.
Actual peer views retain their original ages through painting and exact
ACK/release; GTK setters are followed by fresh view checks. A scrolling root
bounds the expanded layout. Native GTK content acceptance is still open, as are
the independent encrypted workflow, required review and production promotion.

The 2026-10-11 **native content acceptance** batch passes four isolated actual-child
protocol cases: catalogue pagination, one conversation's message pagination, and
lock/source loss after delivered message content. Native encrypted-store reopen,
exact ACK/release and bounded custody/child cleanup are exercised. Passive reads
preserve identical status without suppressing actual lifecycle changes; shared
child validation still checks every retained native/core output guard. This
supersedes the absent native protocol-content evidence below, not GTK rendering,
human authentication, installed PAM/keyring acceptance or qualified review.
Runtime clocks, capacities, ordinary output guards and production gates remain.

The 2026-10-11 **supervised content dispatch** batch installs concrete catalogue
and message readers only after the explicit authenticated supervisor takes its
exact completed native unlock. Fixed charged slots retain actual readers/results;
non-consuming owner matches only route work, and fixed preparation independently
rechecks the exact binding and transfers native cursors once. Normal message
retirement permits dropping data only; failure/expiry is not normal retirement.
Account/membership/source and actual child/desktop checks still bracket work and
I/O. This replaces the absent-dispatch status below, not native/GUI acceptance,
qualified review or production promotion; default locked launchers remain locked.

The 2026-10-11 **message cursor continuation** batch accepts only an exact
published cursor paired with its original conversation. Capture consumes its name
once; native preparation must claim the exact predecessor and move its retained
cursor. A two-page window admits one native read at a time, refuses capacity
without consuming a cursor, and keeps an ACKed predecessor until transfer. Its
successor retains the same original deadlines and sticky native loss, while
retired predecessor data/charges are released only with their actual owners.
First-page preparation refuses continuation work. Successful local completion
requires the exact claim; unknown, released or replayed cursors never restart a
scan. Ordinary supervised child/desktop/GTK dispatch remains open and production
gates are unchanged. This paragraph supersedes earlier continuation gaps below.

The 2026-10-11 **owned message delivery** batch joins only the retained native
page's own literal view to its original core reservation. Exact names, count,
ordinals, no invented deletion references and a complete envelope are validated
before successful notices. The core precharges its own zeroizing copy and uses
four separately charged native/request restrictions through terminal, ready,
delivery and retained ownership. Its actual-child adapter retains desktop/startup
checks; ordinary supervision is not installed by this API. Publication occurs
only on accepted encrypted delivery, not candidate encoding or successful capture.
ACK preserves the cursor; exact release and ACK retire the page after output
drains. Native data and restrictions stay charged until their actual owners drop.
One retained message page at a time is supported. Message continuation, ordinary
GUI workflow and native/GUI acceptance remain open; no production gate changes.

The dated descriptions below preserve each earlier batch's boundary. The owned
message delivery paragraph above supersedes their earlier successful-output gaps;
none of these component batches establishes production admission or GUI acceptance.

The 2026-10-11 **supervised message request** batch adds an explicitly installed
`CoreMessagePageHandoffV1` beside the exact completed-unlock catalogue. Ordinary
cores still refuse `ReadPage`. Installed intake admits only a currently published
conversation name, rechecks it at capture, retains the original encoded command
and inherits the earlier catalogue deadline. One request at a time receives a
fixed charged 128 KiB native/preparation allowance before any native work. The
core count remains authoritative; unknown or unimplemented message cursor names
return Stale, never a restarted first-page query. Capacity failure cannot produce
partial work. Exact release, cancellation and original clock/owner loss revoke
the request without native progress; retained cancelled owners stay charged until
actual drop. An unfinished active work/intake drop fails its core closed.

`CoreMessagePageWorkV1` checks the exact parent reservation and completed unlock,
and borrows only its accepted conversation reference for fixed native lookup.
It supplies no native provider, successful result setter or output permission.
The first/recovered native `read_message_page_v1` futures now capture their
source/revision/epoch/deadline at invocation, borrow no controller and keep only
weak queue ownership. Delayed polling cannot adopt later state or renew a clock;
buffered results still check the live source, selection, owner and idle deadline.
The following fixed native-message owner implements the read/result join;
charged successful delivery, message continuation and ordinary GTK driver remain open.
[Message request evidence](TESTING.md#supervised-message-requests-2026-10-11).

The 2026-10-11 **request-bound native message** batch adds
`NativeProfileCatalogueV1::begin_message_page_checked` and
`NativeProfileMessageReadV1::poll_checked`. The fixed query is derived only from
the exact accepted work and its published parent descriptor. Every poll requires
the same retained catalogue, selected native owner, completed unlock, actual child
and trusted desktop. Source/epoch, original native deadline and live idle checks
are inherited; the core's independent BOOTTIME deadline and publication are checked
before/after native work. No native lease or catalogue data is cloned. Wrong-parent,
released and raw-ID replies cannot be relabelled as a successful message page.

The fixed reader consumes its own intact result into `NativeProfileMessagePageV1`,
retaining bounded literal data and the actual continuation under the original
128 KiB precharge. Read buffers are dropped before that charge on failure/unwind.
The result has no body/resource/cursor getter, successful completion setter or
output permission. Cancellation and failed checks destroy it irreversibly; held
cancelled data remains charged until actual drop and cannot prevent native cleanup.
Only the fixed Unavailable refusal is currently available. Message cursor issuance,
charged successful core/private-output delivery and ordinary GUI composition remain
required; no read-and-discard consumer is installed in the ordinary launcher.
[Native message evidence](TESTING.md#request-bound-native-messages-2026-10-11).

The following **message resource/output fence** batch reserves one unpublished
cursor at exact request capture and moves it once into
`CoreMessagePageReservationV1`. It retains the accepted conversation/count and
parent deadline, separately charges wrapper metadata, and refuses overlapping
borrowed name preparation. Naming alone publishes nothing; the native adapter
must use its actual continuation's presence when preparing future view syntax.
Unknown/unpublished message cursors still refuse, with no fallback scan.

`CoreMessagePageOutputFenceV1` and the fixed native result's `output_constraint`
precharge each data-free restriction separately. They hold original core/native
fences, not the data owner or a native lease. Release, result drop/refusal, source/
epoch/idle/deadline loss and native cleanup remain effective without producer
progress. Guards survive queue ownership and partial writes; ciphertext already
written cannot be retracted. Same-epoch restoration cannot revive a failed guard
or its queued native siblings. Actual child/desktop checks bracket public guard
construction; enclosing continuous supervision must still surround actual I/O.
No arbitrary check/provider, raw message-view getter, successful output setter,
cursor publication or ordinary consumer is installed. Charged successful message
delivery and exact continuation remain required.
[Message fence evidence](TESTING.md#message-resource-and-output-fences-2026-10-11).

The 2026-10-11 **catalogue continuation** batch supersedes the older first-page-
only restrictions below within the nondefault evidence composition. The core
retains eight fixed page slots, reserves at most 32 conversation names in total,
and admits only one new native read at a time. Capacity refusal preserves the
cursor. Accepted continuation consumes its exact published cursor name at capture,
inherits the parent's original BOOTTIME deadline, and requires a once-only claim
against that same core's original parent reservation before successful completion.
An invalidated cursor cannot become a new scan. Earlier published conversation
names stay live until their own release, scope loss or original expiry.
An otherwise empty parent remains owned until actual cursor transfer; accepting
the next-page command alone cannot discard its still-needed native cursor.

`NativeProfileCatalogueV1::begin_continuation_checked` transfers only its actual
snapshot cursor to that accepted request under the same child, desktop, completed
unlock and native selection. Source revision, custody epoch, idle checks and the
original native deadline survive transfer; every later poll still checks them.
Observed native loss is irreversible across the continuation chain, including
same-epoch state restoration. Core-only retirement of an earlier page remains
separate and does not invalidate an otherwise current successor.
The first-page constructor refuses continuation work. Native result/backing and
output guards remain independently owned and charged. This is implemented
component composition, not fresh authentication, private-output authority, an
ordinary GUI driver or production enablement. Message operations and composed
native/GUI acceptance remain required.
[Continuation evidence](TESTING.md#catalogue-continuation-2026-10-11).

The accompanying [catalogue](secure-client-command-catalogue.v1.json) and
[offline validator](../scripts/validate_secure_client_contract.py) implement
**documentary consistency checks only**. All 30 commands have `available: false`.
Those flags describe this absent secure client API, not the availability of
existing synthetic GUI controls or internal Rust evidence methods. Passing the
validator cannot create a profile, authenticate a user, unlock a keyring, send a
message, admit an executable, or change a gate. No runtime reads this catalogue.

The separate [command codec](../crates/secure-client-contract/README.md) now
implements the [versioned request grammar](schemas/secure-client-v1/README.md).
Its untrusted parsed values cannot authenticate, dispatch or enable a command.
The catalogue's `command-codec-evidence-v1` marker records only that syntax.

The subsequent [response/resource candidate](SECURE_CLIENT_RESPONSE_CONTRACT.md)
now defines minimal result fields, request-reference issuance, terminal-result
retirement, two-phase view consumption and separately owned observations.
Its five controls now have separate experimental wire selectors, but no runtime
implementation. Three proposed enumeration families still have no opcodes.
They do not extend the existing request-v1 decoder. The
[response/control/hello codec](schemas/secure-client-response-v1/README.md)
checks syntax only; its suite declaration alone is not executed peer negotiation.

A separate [TLS pair component](../crates/secure-client-channel/README.md) now
implements opt-in transport evidence: pinned mutual TLS 1.3 on independent
control/data streams, exporter-bound pairing and bounded opaque records. This
is not the admitted IPC service described below. It supplies no trusted broker,
process/user/session binding, fresh-authentication provider, scoped resource owner
or native GUI access. An additional Linux-only feature implements a driven pipe
owner with fixed five-second transport deadlines, timerfd and reserved opaque
control capacity; it is not the broker or native authorization supervisor.
Its runtime gate remains false and
the transport API is absent from default builds.

An additional nondefault issuer now creates fresh, memory-only per-pair TLS
credentials and tests them through the real TLS/pipe owners. It does not launch
or admit a process, deliver child credentials, authenticate a human or enable
native commands. The [launcher/provider design](SECURE_CLIENT_LAUNCHER_DESIGN.md)
records the researched provider limits, unresolved bootstrap and ordered joins.
Its issuer runtime gate remains false; public fixture keys are not promoted
into production credentials.

Subsequent process-local identity APIs now keep each peer's private key in its
own process. A separate exec'd test child exchanges only public bootstrap
metadata and then performs encrypted diagnostics/view retirement. It still
receives `Unavailable` for unlock. The [dated evidence](TESTING.md#process-local-keys-and-child-diagnostics-2026-09-10)
is not executable/graphical-session admission, fresh user authentication or a
production bootstrap; all native command availability remains unchanged.

The subsequent [client artifact owner](../crates/secure-client-session/README.md#opt-in-pinned-executable-bytes)
now pins the bytes of an independently authorized local build in a sealed memfd.
Its separate-process test survives source-inode and pathname substitution and
still refuses unlock. This is integrity relative to caller authorization, not
an authorization policy, admitted launcher or graphical-session proof. Its
runtime gate is false; the public command catalogue and native availability
are unchanged. [Dated evidence](TESTING.md#pinned-client-executable-2026-09-10).

The newer [direct-child owner](../crates/secure-client-session/README.md#opt-in-direct-child-owner)
retains sealed execution, bootstrap, pidfd and exclusive wait state with fixed
launch parameters. Real helper tests exercise stop/drop, child death and refusal
of observed foreign reaping. It still does not establish graphical-session
binding, pre-exec descriptor confinement, independent artifact authorization,
fresh human authentication or native lifecycle admission. Its new runtime gate
is false; the helper binary is selected only by the process-test feature.
All command availability and the full admission contract remain unchanged.

The separately opted-in [pre-client-exec helper](../crates/secure-client-session/README.md#opt-in-pre-client-exec-confinement)
now closes surplus inherited descriptors before replacing itself with the
sealed final peer. Both artifacts and the helper/loader contract require
independent authorization; the helper initially inherits those descriptors.
It preserves same-child ownership through exec refusal and does not authorize
any native command, graphical-session incarnation, profile or fresh-human
operation. The direct method remains unconfined. [Dated evidence](TESTING.md#client-exec-confinement-2026-09-10).

The later endpoint [owned-child session check](SECURE_CLIENT_LAUNCHER_DESIGN.md#owned-child-session-membership-2026-09-10)
now verifies point-in-time membership through the existing login1 adapter and
pins the session incarnation. Missing process-descriptor credentials, changed
session/source, stopped owner/child, expired or stale replies and cancellation
refuse. It accepts no renderer PID or session claim and issues no native permit.
This is not actual GUI/display admission, continuous protocol supervision,
fresh authentication or a profile/native-command join. All catalogue availability
and production gates remain unchanged.

The subsequent separate [Linux protocol owner](../crates/secure-client-session/README.md)
now executes the exact two-lane suite exchange over those TLS pipes, checks actual
role/lane/attachment and exact command/control sequences, and retains original
receive/construction deadlines through scoped parsing. This is protocol-qualified
untrusted syntax, not admitted GUI access. It adds no response correlation,
resource issuance, native operation or authentication provider. Its API is absent
by default and `SECURE_CLIENT_SESSION_RUNTIME_ENABLED` remains false. The full
admission contract below remains candidate and unimplemented.

The 2026-09-17 [request-bound selected-native reader](TESTING.md#request-bound-selected-native-catalogue-read-2026-09-17)
now joins original core catalogue work to its actual completed unlock and selected
native controller. Its fixed operation retains the original request/native clocks,
source revision, custody epoch and idle fence through page binding. Public polling
requires the actual child and trusted desktop; enclosing account/membership/source
supervision remains mandatory. Its result is unpublished data, not a successful
core terminal or private-output grant. The ordinary launcher installs no consumer.
Encrypted-pipe/selected-registry/manual-reply tests are not real authentication,
native custody or acceptance of the public child/desktop composition. Publication,
reference/cursor resolution and charged private-output delivery remain open.

The retained-result follow-on returns `NativeProfileCatalogueV1`, not extractable
data-only resources. It moves the original weak native/request fences alongside
the charged page and rechecks them before and after each preparation. The public
`with_checked_view` additionally requires the same actual child and desktop.
Wrong owner, idle/epoch/source loss, cancelled work or expiry permanently retires
the result; callback unwind also drops it. Keeping an unexamined revoked result
keeps its backing charge, but cannot keep a native lease or prevent cleanup.
There is no clock renewal, raw continuation export, published reference or
successful completion setter. Callbacks prepare inert data only: they cannot
establish private-output authority, and late refusal cannot retract their copies.
Publication and checks at actual charged output still need implementation and
composed native/GUI acceptance. These controls assume a trustworthy endpoint;
transport encryption does not prevent a compromised OS from observing plaintext.
[Retained-result evidence](TESTING.md#retained-native-catalogue-result-2026-09-17).

The per-record output follow-on adds `TlsOutputConstraintV1` and
`LinuxPipeOwnerV1::queue_constrained_data` below protocol admission. A retained
trusted-local restriction is checked before copying, TLS admission and each
physical write, and after writes while the exact record remains owned. It
survives blocked/partial output and sealed retirement; callback error or unwind
closes both lanes. Original transport deadlines and descriptors are rechecked
after callback work. A late check cannot retract already written ciphertext.
This seam does not authenticate its callback, allocate a private-output budget,
publish references or grant native authority. Callers must bound and charge
captured memory and avoid retaining revoked authority. The actual native weak
constraint producer and protocol/core private-output join remain unimplemented;
ordinary dispatch still installs no catalogue consumer. No compromised endpoint
or unscheduled-process protection is claimed.
[Output-constraint evidence](TESTING.md#per-record-output-constraints-2026-09-17).

The 2026-09-18 native producer adds `NativeProfileCatalogueV1::output_constraint`.
Construction checks the exact actual child/desktop and native/completed-unlock
owners. Its fixed callback combines the original weak selected-native read fence
with a separately charged `CoreConversationListOutputFenceV1`. That fence exports
no data/names and cannot preserve dropped/refused work. The native callback checks
actual unlocked state as well as source/epoch/idle/read/request lifetimes; any
failure permanently revokes sibling constraints and further result preparation.
Its shared revocation flag holds no native lease. A fixed 4 KiB ordinary-data
reservation plus typed metadata covers each restriction through its actual drop;
the concrete closure is checked against that allowance. It does not charge the
future encoded response or bind bytes to a transport.

This implements the narrowing producer, **not** successful catalogue publication
or private-output authority. Protocol/core charged delivery, published reference/
cursor ownership and continued actual child/desktop/account/membership checks
around I/O remain required. The normal launcher still installs no consumer.
The component tests use real selected-registry/core requests and encrypted pipes,
but controlled native replies and simulated trusted completion. Their separate
synthetic-byte pipe probes are not the actual child's authorized delivery path.
[Native-constraint evidence](TESTING.md#native-catalogue-output-constraints-2026-09-18).

The retained-protocol follow-on joins a **complete canonical response candidate**
to that kind of narrowing guard. The opt-in
`LinuxProtocolOwnerV1::queue_constrained_retained_response` requires the core
role, exact attachment, data lane and actual live retained source/storage pair.
Its separate ordinary-data reservation covers a maximum 65,536-byte queued body,
the typed wrapper/constraint and a 512-byte allocation margin. The source remains
separately charged; its release does not invalidate the independent queued copy.
The wrapper retains only a weak storage reference and checks storage before/after
the original guard. Storage/pool closure or actual owner drop prevents further
output on the next driven check. The queued copy and guard retain their charges
until their actual drop; merely closing a still-owned value need not free metadata.
Caller-captured guard memory must have its own backing. This is not a bound on
all process, TLS, allocator or kernel memory.

Retained command, control and response queues now carry the supplied original
absolute BOOTTIME ceiling into the transport, rather than checking it only at
admission. The earlier of that ceiling and the existing five-second transport cap
survives blocked/partial output, callback work and sealed retirement. A full queue
cannot excuse an already expired ceiling. `TlsOutputConstraintV1::check_current`
permits wrapper composition but makes observed failure/unwind irreversible.
NotReady/Backpressure consumes and drops the new guard without invoking it;
ordinary backing exhaustion remains a closing error, never use of control reserve.

This is a charged protocol bridge, not evidence that caller-supplied bytes or
deadlines originated from actual native work. Successful core completion,
reference/cursor ownership, actual-child delivery and continued native/private-
output admission remain unimplemented. No normal consumer or production gate is
enabled. Complete synthetic protocol records in private fixture-key TLS tests
are not composed native/GUI acceptance; prior bytes cannot be retracted and a
compromised endpoint can still observe plaintext.
[Retained-protocol evidence](TESTING.md#retained-protocol-output-join-2026-09-18).

The subsequent 2026-09-18 **owned catalogue delivery** batch implements the
first-page completion/publication join that the preceding dated stages lacked.
`LinuxCoreSessionV1::record_owned_catalogue_completion` is trusted-local
bookkeeping: it checks the exact current reservation, completed scope, original
request/generation, names and order, shape, backing and supplied narrowing
constraints. It cannot establish native provenance from borrowed syntax.
`NativeProfileCatalogueV1::record_completion` is the fixed producer: it supplies
only its own retained native result and four charged native/request constraints,
under actual child/desktop/native/unlock checks. The child forwards to its exact
core; no public raw result, success Boolean or replacement operation is exported.

The core copies a fixed bounded page into separately charged ownership, encodes
all terminal/ready/delivery records, and retains a guard with each plus one with
the retained table. Exclusive data-queue preflight preserves guards on ordinary
backpressure; no fresh guard or deadline is manufactured. Original request,
native-read, idle, view-age and transport limits still apply. Guards own weak
native state, not the store lease, and are not stored inside their shared core
request, so they cannot form a retention cycle. The actual native result must
remain owned throughout use; `is_core_current` only observes bookkeeping, never
authorizes output or substitutes for native supervision.

Native completion and ViewReady leave names unpublished. Successful current
ConsumeView publishes them only after queue acceptance, which is not physical
delivery or peer receipt. ACK discards an unused view but leaves independently
published references intact. ReleaseResource matches exactly one published name;
unpublished/foreign/released guesses have no current target. Final retirement
waits for already accepted notices to drain before invalidating their guards.
The external result's charge remains until actual drop. These first-page names
still inherit the original request/native operation lifetime; continuation and
conversation/message lookup are not implemented and cannot fall back to a fresh
query. There is no ordinary catalogue driver or production enablement.

Current evidence covers encrypted-pipe/core components and a fixed native adapter
with controlled replies, not actual authentication/custody/child/GUI composition.
Continuous source/account/session/desktop supervision and reviewed endpoint/path
cryptography remain required. Neither these guards nor encryption can retract
already written bytes, screenshots, keylogger input or compromised-OS plaintext.
[Catalogue-delivery evidence](TESTING.md#owned-catalogue-delivery-2026-09-18).

The later 2026-09-18 **published catalogue lookup** batch adds exact lookup,
without adding a new native operation. Each retained core request has a fixed,
charged publication bitmap, initially absent. The core alone sets it after
delivery queue acceptance and synchronously clears individual bits on exact
release. The mirror must equal the current core page; a mismatch closes the core.
Neither a reserved name, an unused position nor ViewReady makes a lookup live.
ACK preserves separately published names; lock, retirement, owner/storage loss
and original expiry still prevent their use. No name or lifetime is reissued.

`CoreConversationListReservationV1::is_published_reference` observes only that
core's local publication state, not native authority or a reusable permit.
`NativeProfileCatalogueV1::contains_checked_reference` additionally checks the
actual child/desktop, exact native owner, completed unlock and original native
source/epoch/idle/deadline. `with_checked_conversation` borrows the original
descriptor at the original position; release never compacts the vector or
re-resolves a supplied peer identity. Core publication and native checks bracket
preparation. A release or native/core loss during preparation drops the prepared
value and permanently retires the result; callback unwind also abandons it.
Unknown, wrong-kind, unpublished and released references return no descriptor
without calling preparation. No caller-supplied Boolean authorizes a lookup.

These methods prepare data only, not message-read/send or private-output rights.
The cursor can be recognized while live but cannot be extracted or continued;
even its exact published wire name still receives Stale for continuation. The
next dispatcher must transfer the actual cursor into a separately owned request
while preserving old resources, query lineage, charges and original ceilings.
The ordinary driver, actual native/GUI acceptance and independent encrypted
workflow remain open. Endpoint compromise and copies made inside a callback
remain outside this protection; late refusal is not rollback.
[Published-lookup evidence](TESTING.md#published-catalogue-lookup-2026-09-18).

The 2026-09-17 completed-unlock lifetime witness adds one narrow prerequisite
for later private views. `CoreCompletedUnlockV1` can be obtained once from the
exact retained core request and registry attachment, only after the successful
Unlock terminal enters the encrypted protocol queue. Pending, native-ready and
captured/encoded-but-unqueued results cannot issue it. This is **local completion
bookkeeping, not peer receipt or private-output permission**. It cannot mint GUI
references, publish bodies, renew authentication or open a repository.

The request captures its attachment's checked selection revision before Accepted;
equal-slot release/reselection cannot revive old pending or completed work.
Revisions do not wrap, and existing live-store lease guards remain intact. The
witness shares the original charged allocation, survives terminal ACK and is
invalidated by intent cancellation/abandonment or core/storage/selection loss.
The existing native coordinator retains it only inside its continuous actual
source/account/child/native-custody and explicit trusted-desktop fences. A later
admitted dispatcher still needs issued reference ownership, charged private view
storage and checks before every output step. No wire schema, default feature,
private GUI command, compromised-endpoint defense or production gate changes.

The subsequent selection-lifetime correction also pins retained lifecycle sinks,
borrowed captures, completed handoffs before collection and the selected core to
the existing attachment revision. An equal slot after release/reselection is a
different lifetime even if no check observed the intervening empty state. Original
deadlines, explicit transition retirement and harmless no-op selections remain;
this adds no private-output authority. The dispatcher join below is still open.

## 1. Four different checks

| Check | What it establishes | What it does not establish |
| --- | --- | --- |
| IPC peer authentication | The admitted process and attachment own this channel | The user recently authenticated, agreed to a particular effect, or authorized every command |
| Explicit intent/confirmation | Approval of one immutable operation and target through the required surface | Private-key custody, message authenticity, or general authority |
| Fresh user authentication | A trusted provider observed a new authentication ceremony for this exact context | That a store is authentic, unlocked, current, or physically separate |
| Native custody/lifecycle validation | Current endpoint keys, store/anchor and trusted OS lifecycle satisfy the native checks | That a human just authenticated or approved a GUI request |

In particular, `NativeLifecycleControllerV1::unlock(config)` and the recovered
controller's unlock accept a trusted Rust configuration, **not user credentials
or a fresh-authentication receipt**. Their custody revalidation is not a finished
product reauthentication flow. `start_logind_in` observes the authenticated
caller's graphical session; it does not authenticate a user for an operation.
See [native lifecycle](../crates/secure-endpoint/src/integration_evidence/native_lifecycle.rs)
and [logind admission](../crates/secure-endpoint/src/integration_evidence/native_logind.rs).

Polkit's `is_authorized` reports authorization, and its API supports both
implicit and retained authorization. Therefore that Boolean alone, or a prior
challenge followed by it, is not our proof of fresh authentication. This is a
contract inference from the [official authority interface](https://polkit.pages.freedesktop.org/polkit/eggdbus-interface-org.freedesktop.PolicyKit1.Authority.html).
We have not selected or implemented a provider satisfying the stronger contract.
No mandatory hardware purchase, PAM policy change, password relay through the
chat GUI, or replacement vault is introduced by this proposal.

## 2. Process and ownership boundary

The proposed Linux arrangement separates these roles:

```text
trusted launcher / resource and authentication broker
       | admitted process identity + private channel bootstrap
       +---- secure core: profiles, keys, policy, transactions, lifecycle
       |          |
       |          +---- encrypted, mutually authenticated, bounded IPC
       |                       |
       +---- trusted ceremony  +---- GUI: minimal authorized views and intents

source-only GUI test controller ---- ordinary GUI handlers only
```

These are responsibility boundaries, not an implemented topology or a promise
that ordinary desktop processes are isolated against all same-user attacks.
The broker may need more than one process; its privilege and deployment design
must be reviewed before implementation. Do not make the chat core a root daemon
or install privileged policy merely to make a prototype prompt succeed.

The core resolves identity, authorship, authorization, routes, current time,
ratchets, history, persistence and retry context. The GUI may supply a bounded
draft, a selection from an issued view, or untrusted external bytes. It may not
supply a `NativeRepositoryConfig`, filesystem path, Secret Service handle,
wrapping key, anchor, authorization generation, `VerifiedContact`, route,
executable, OS `Active` observation, or trusted-activity timestamp. Existing
evidence constructors are not client requests; exposing their fields would
move authority across the boundary.

An admitted GUI can still see its released plaintext and issue commands within
its granted scope. IPC encryption does not make a compromised renderer safe,
erase screenshots, or protect against a fully compromised desktop/root account.
Sensitive confirmations need a separately reviewed trusted surface. Ordinary
message composition is not a fresh-authentication ceremony for every keystroke.

### Trusted profile selection

1. A trusted launcher/core resource registry binds an installed profile to its
   exact storage configuration and custody context. Validate ownership, allowed
   topology, substitutions and restore intent before opening. File permissions
   alone are not provenance or defense against a hostile same-UID writer.
2. `ListProfiles` returns at most four connection-local selection references and
   ordinal labels. Locked listing contains no account root, contact, message,
   database path, keyring name or user-created profile label.
3. `SelectProfile` resolves one issued reference in that exact live registry
   generation. The GUI does not register a path or create a reference itself.
   First creation uses an explicit trusted empty slot, not a missing-file
   fallback. Resume is a separate intent and preserves existing state on refusal.
4. One attachment owns at most one profile lease/controller; one profile has at
   most one such GUI owner. A conflicting selection refuses `Busy`. This is a
   proposed bridge rule, not a claim of global native-handle serialization.
5. Switching first revokes the old controller and clears every old projection,
   draft, subscription and intent. Admit the new one only after bounded cleanup
   is established; uncertain cleanup terminates the attachment. Never silently
   switch back or open a new store after a failed selection.

An optional [native registry component](../crates/secure-repository-linux/README.md#opt-in-native-profile-registry)
now retains four trusted Rust configurations and explicit create/resume/open
intents, descriptor-pins bounded filesystem topology and owns four exclusive
attachment selection leases. Its tests cover substitutions, aliases, capacity,
failed switches and owner loss. This is **internal evidence only**: ordinal
enums are not issued client references and selection descriptions are not native
authorization. The registry exports no configuration, opens no store/keyring and
has no controller or GUI dispatch. Default builds omit its types and its runtime
gate is false.

Trusted launcher provenance, slot creation/promotion and authorized restore
rebinding, fresh authentication, wire-reference ownership and native controller
cleanup remain missing. In particular, changing a registered absent target to
present currently revokes the registry; it does not authorize a creation result.
The metadata checks do not authenticate ciphertext, custody or a human, establish
same-UID isolation, or close path races in a future native-operation join. An
opaque GUI reference is a lookup key inside an authenticated, authorized owner
context, not transferable bearer authority. See
[verification and limitations](TESTING.md#native-profile-registry-2026-09-10).

### Encrypted IPC admission

The future transport must meet [ADR 0013](adrs/0013-linux-desktop-client-and-ffi-strategy.md)
plus the user's encrypted-communications requirement. The approved PAM-internal
hop above is the sole exception; none of the application/bootstrap requirements
below are waived:

- Admit exact expected peers and their lifetime, user/session and role before
  accepting application commands. PID or UID equality alone is insufficient.
  Replacement processes and restarted cores get fresh identities and channels.
- Use reviewed mutual authentication and authenticated encryption, with fresh
  session material delivered through protected inherited descriptors or another
  reviewed private bootstrap. Do not advertise a listener or put capabilities,
  bootstrap secrets or profile paths in argv, environment, URLs or logs.
- Authenticate the selected protocol/version and direction. Disable replayable
  early application data, plaintext fallback and automatic stdio downgrade.
  Authentication/handshake failure closes before profile enumeration or command
  dispatch. Existing carrier-worker encrypted IPC is not automatically a client
  peer-admission protocol.
- Keep application record, parser, handshake/certificate and buffering bounds
  independent. A partial-record/handshake deadline is absolute, not reset by
  each incoming byte. Inherited pipes or a protected Unix socket alone are not
  the promised encrypted channel.
- No browser, plugin, importer, bot, automation process or unauthenticated
  loopback caller receives the secure GUI role. Their future interfaces require
  distinct scopes and identities; no shared test token or global unlock API.

Transport/library selection, peer bootstrap, launcher trust, credential rotation,
handshake byte/memory budgets and independent protocol review remain open. Do not
invent a custom cipher or treat an existing locked dependency as protocol approval.
The command-only evidence uses the disjoint
`org.wobbegong.secure-client.command` domain, version 1 and opcodes 1–27. It does
not allocate or alter secure-v1 identity/event/carrier IDs, cryptographic
contexts or a transport handshake. Wobbegong-owned records follow the accepted
[schema/encoding decision](adrs/0016-schema-language-and-canonical-encoding.md),
with an explicit domain and version; the local JSON catalogue is not that wire.

## 3. Fresh authentication and target-bound confirmations

The GUI sends `Unlock` with no credential, timestamp, `authenticated` Boolean,
provider name or receipt. The core creates a pending ceremony; a trusted provider
reports its result directly to the core/broker, never through the GUI test API.
Until that provider exists and is reviewed, the operation is unavailable.

The approved PAM pipe exception is not a fresh-authentication result. Passwords
remain outside the chat renderer and any Wobbegong-owned crossing remains
authenticated and encrypted. A separately reviewed policy, trusted entry surface,
worker lifetime and actual provider result must satisfy the requirements below.

A provider result must bind the admitted user and graphical-session incarnation,
core/attachment incarnation, selected profile/custody identity, exact operation,
immutable target or selection digest, lifecycle revocation epoch and a fresh
challenge. It must distinguish cancellation, service replacement, failure and
actual new authentication; an existing login or unlocked keyring is insufficient.
The core owns the monotonic clock, challenge and policy. No success Boolean from
the renderer is accepted as this result.

Candidate time limits: at most 120 seconds for the user ceremony, at most 30
seconds from genuine completion to one consumption, and at most 60 seconds for
a prepared confirmation intent. All relevant clocks and revocation checks apply;
starting authentication does not extend an older intent. Expiration, lock, idle,
suspend, source loss, navigation replacing the target, profile switch, detach or
provider/peer replacement cancels the context. Resume never automatically unlocks.
Long ceremonies require starting again from a new validated target.

For contact verification, recovery, revocation and deletion, prepare an immutable
core-owned preview first. An `intent-ref` names that retained preview, not an
authorization grant. A confirmation command requests the required ceremony for
that exact preview; it cannot replace its target or assert that a comparison
happened. Bind any trusted comparison result to the exact account root, safety
code, complete checked history and intended direction. Display-name equality,
successful parsing or a machine-driven click is not contact verification.

Consume authorization once under the same serialized admission that rechecks
current custody, lifecycle, role, target ownership and history/store CAS before
effects. Consumption never licenses another operation after a crash. If the
effect may have committed, reconcile its persisted operation identity; do not
reuse the ceremony to create a fresh send, recovery export or deletion. Missing
durable reconciliation is a blocker for exposing that command, not permission
to report success. These ceremony/transaction joins are not implemented.

## 4. Candidate input and view shapes

The [machine catalogue](secure-client-command-catalogue.v1.json) fixes the exact
names, state prerequisites, input/view families, confirmation classes and effect
categories for this candidate. Its `native_support` values are evidence labels,
**not callable command availability**. `attached` means an authenticated admitted
attachment, `selected` also requires its current profile lease, and `unlocked`
additionally requires current core authorization and native custody/lifecycle.
None is a client-supplied state value.

All references below are typed, opaque, attachment/profile-generation scoped,
non-reusable after invalidation, and never logged. A draft reference cannot be
used as an operation or confirmation reference. The [command schema](schemas/secure-client-v1/README.md)
now fixes request field numbers, 16-byte attachment incarnations, nonzero u64
request numbers, and 17-byte kind-tagged references. The codec checks syntax
only: nonzero identifiers are not issued references, owner validation or replay
protection. Experimental response/view encodings exist separately; reference
issuance and admission remain absent.

| Commands | Allowed request data | Minimal result and outstanding join |
| --- | --- | --- |
| `ListProfiles`, `SelectProfile` | Empty; then one issued `profile-ref` | Ordinal/reference list; content-free lifecycle. Internal registry evidence exists; launcher, wire-reference and native ownership joins absent |
| `CreateIdentity`, `ResumeInitialization`, `Unlock` | Empty; selected profile and operation distinguish intent | Ready/pending/refusal or lifecycle. Native methods exist; fresh-auth/provider join absent |
| `Lock`, `ObserveLifecycle`, `Detach` | Empty | `lock-status`, invalidation subscription, or terminal detach. No content, OS-observation injection or fake cleanup acknowledgment |
| `VerifyContact`, `ConfirmContact` | Candidate canonical invite (at most 512 bytes) plus core-owned history-candidate reference; then one `intent-ref` | Bounded comparison preview, then verified contact reference. Do not inline a 144-KiB history into a 64-KiB record or import it through a GUI path |
| `SelectConversation` | One current verified `contact-ref` | Scoped one-to-one conversation reference, never room-membership authority. Internal native root-pair resolution exists; issued contact/conversation refs and GUI dispatch remain missing |
| `ListConversations` | Count 1–32 and optional issued catalogue cursor | At most 32 current conversation refs, page-local ordinals, literal peer identities and optional continuation. Native persisted-pin discovery and untrusted syntax exist; reference/output ownership and dispatch remain unavailable |
| `ReadPage`, `Search` | Conversation reference, optional issued cursor, requested count 1–64; search additionally nonempty UTF-8 query at most 256 bytes | At most 64 minimal message/result items and next cursor, also bounded by encoded byte budget. Internal native snapshot page reader now exists; conversation/ref/output admission, wire dispatch and search remain missing |
| `PrepareDraft`, `SendDm` | Conversation reference and nonempty UTF-8 body at most 8192 bytes; then one `draft-ref` with explicit send intent | Immutable bounded draft preview, then durable operation identity/status if implemented. Core selects author, recipients, routes, clock and idempotency identity |
| `ObserveDelivery`, `CancelPending`, `Retry` | Issued durable `operation-ref`; live `request-ref` for cancellation; original `operation-ref` plus explicit retry intent | Coalesced delivery state, cancellation category or reconciled original operation. Worker acceptance is not recipient acknowledgment |
| `PrepareRecovery`, `ConfirmRecovery` | Core-issued recovery candidate, 1–32 conversation references strictly sorted by opaque bytes with no duplicates, and one core-issued range reference; then one `intent-ref` | Immutable selection/count/target preview, including core-selected range values for display only. No caller-selected clock range as request authority, private recovery key, repository/anchor or full payload in a GUI reply |
| `PrepareRevocation`, `RevokeDevice` | Issued active `device-ref`; then one `intent-ref` | Exact target/authority-impact preview and local/propagation status. No caller-authored manifest transition |
| `PrepareDeletion`, `DeleteOwned` | One issued `owned-event-ref`; then one `intent-ref` | Exact target preview and local/propagation status. Never other users' event authority or a promise of remote erasure |
| `ExportDiagnostics` | Empty, with explicit export intent | Closed redacted count/status snapshot, no paths, identifiers, content, backend error strings or private native test transcript. Native projection missing |
| `OpenExternalAction` | At most 2048 UTF-8 bytes of untrusted candidate action | Inert allowlisted navigation/refusal only. No shell execution, browser launch, remote fetch, authorization grant or automatic unlock |

Page/query/draft bodies are literal data, not markup execution, templates, shell
commands or log text. No generic argument map, arbitrary evaluation, method-name
reflection or pass-through Rust constructor belongs in the command codec.
The catalogue's `empty` is exactly zero parameters, not an extensible object.
Inputs that exceed either a registered embedded-format bound or the outer record
budget are refused; do not silently truncate, normalize or grow the limits.
For large histories/recovery payloads, a separately admitted bounded resource
ingress and core-owned reference is a prerequisite, not an undocumented stream
escape. That ingress is currently absent from the client boundary.

The 2026-09-17 internal `read_message_page_v1` seam is a native-custodied snapshot,
not a `ReadPage` dispatch implementation. Both first-device and ordinary recovered
lifecycle owners use the existing source/epoch/idle/deadline publication checks.
The reader caps a page at 64 records and 48 KiB of canonical event bytes plus
local retention buckets, with at most 128 catalogue entries decrypted per call.
Existing repository-bounded catalogue completeness and handle traversal still
occur: this is not an indexed query or a latency guarantee. A continuation is
opaque in-process state bound to store anchor, local identity/device and
conversation; a changed snapshot refuses it. The native owner's existing error
path fences custody even for a stale cursor; this is not an automatic retry or
implicit-unlock path. A later client adapter must account for that trade-off.
Ordering is by opaque handle, not
chronology. Local retention buckets are not signed send times or trusted clocks.
Historical author/device verification does not assert current sending authority.
No plaintext body, deletion capability or cursor enters diagnostics. Returned
body buffers clear on drop, not on a later OS event after ownership passed to
the caller. A future GUI adapter must clear its own copies on invalidation and
independently enforce issued refs, current private-output authority and its
encoded response budget. Search, admitted wire dispatch and private GUI output
stay absent. The minimal data-only projection described below is not that join.
Neither native custody nor transport encryption defeats a compromised core,
OS, compositor, keylogger or screen recorder.

The subsequent internal `resolve_client_conversation_v1` authenticates restored
local roles and the current encrypted strong-history pin for a `VerifiedContact`.
It refuses self contacts and absent/invalid pins. Its `ClientConversationV1` is
core data, not a GUI-issued ref, profile/attachment authorization, fresh-human
result or private-output permit. The version-one single-DM identifier is
`SHA-256("wobbegong.client.one-to-one-conversation.v1" || 0x00 || low || high)`,
where `low` and `high` are the distinct roots' fixed 32-byte public representations
in lexicographic order. Thus both sides and recovered devices agree without
storing a new record. This deliberately chooses one DM per root pair; additional
independent threads and groups need separately reviewed contexts. The identifier
is deterministic and linkable by anyone knowing the roots, not secret or random.
It remains inside endpoint encryption and must never enter discovery or logs.
Existing arbitrary IDs, messages, signatures and wire formats are not relabelled
or silently migrated into this client context.

`MessagePageRequestV1::for_conversation` binds the local root/device, peer and
derived identifier. Every native read reauthenticates that binding and contact
pin, even on an empty page, and admits only the local or selected peer's signed
historical messages. Another pinned author is insufficient. Cursors additionally
bind this context; raw-ID and typed cursors cannot cross query modes. Raw-ID
`new` remains a distinct trusted-core evidence API, not a GUI fallback. The
descriptor survives as inert data across lock, but neither restores custody nor
bypasses explicit re-unlock. A new device must resolve its own descriptor, even
though the logical conversation ID remains the same. Actual client reference
issuance must still bind profile, attachment, selection and output authorization,
retire those references on invalidation, and enforce encoded-response bounds.

The internal `list_client_conversations_v1` now supplies restart discovery from
the same authenticated persisted pins, without a caller-supplied peer. It emits
at most 32 `ClientConversationV1` descriptors and opens at most 512 KiB of sealed
peer histories per call; local role/history restoration retains its separate
bounds. Bookkeeping visits the existing bounded 4,096-entry opaque pin map, not
an indexed or constant-time query. Pages are in opaque commitment order, not
chronological/name order, and a pin does not imply a stored conversation body.
Continuations retain the exact anchor, local root/device and last returned pin;
changed snapshots or device roles refuse continuation. Count/byte limits stop
before the next unprocessed record. Any selected malformed/legacy record rejects
the whole page, without implicit migration, omission or a partial result.

This reconstructs a persisted contact binding, **not a new `VerifiedContact`**
or fresh human/out-of-band verification. Both native role owners revalidate
custody and continuation; the lifecycle wrappers retain source, epoch, idle and
original request-deadline checks, including buffered-result suppression. Reading
does not renew human activity. The descriptors/cursor can outlive lock only as
inert core data; they cannot unlock or authorize output. This Rust-only path adds
no enumeration wire opcode, GUI ref issuer, contact import, search, message
dispatch or production enablement. [Evidence](TESTING.md#native-persisted-conversation-catalogue-2026-09-17).

The supervised catalogue-read follow-on captures the original source revision,
revocation epoch and 30-second deadline at method invocation, not first polling.
Both lifecycle facades return a future that does not borrow or strongly retain
the controller or trusted observation source. The enclosing supervisor can
therefore inspect or shut down its actual owner while retaining a read. Queue
capacity, native custody/role checks, exact final source acknowledgement and
the current idle deadline remain enforced; delayed polling cannot refresh the
operation limit. An unpolled drop enqueues nothing, while cancelling an admitted
read follows the existing cooperative owner cleanup, not a synchronous receipt.
An already completed native refusal retains its prior classification even after
the owner's error-driven epoch advance; that error carries no page or permission.
Returned descriptors remain inert data, not permission to display them.
[Supervised-read evidence and limits](TESTING.md#supervised-catalogue-read-2026-09-17).

The selected-catalogue follow-on additionally binds internally selected
controllers' reads to their exact native facade and attachment selection
revision. It uses a weak binding and the existing facade retirement signal,
not a strong lease or a replacement owner. Closing the facade invalidates a
pending/buffered read even while cleanup still retains its workers; registry
loss or substituted pinned files refuse without requiring worker progress.
Selection checks also reject release/reselection of the same slot, while no-op
selection remains valid. Filesystem checks precede the existing clock checks.
Standalone first/recovered controllers retain their separate trusted-Rust
behavior. This adds no eager read, public native operation, completed-unlock
proof, GUI reference or private-output authorization. The selected facade still
does not expose its controller or a catalogue method. The full completed-unlock,
issued-reference and authorized-output join remains necessary.
[Selected-lifetime evidence](TESTING.md#selected-catalogue-lifetime-2026-09-17).

The subsequent 2026-09-17 experimental syntax addition supplies
`ListConversations` command 27 and ordinary `ConversationList` view 26.
A request has count 1–32 and an optional issued cursor; a response carries at
most 32 opaque conversation references, increasing page-local ordinals and
distinct literal public peer identities, plus an optional continuation.
The [exact grammar](schemas/secure-client-response-v1/README.md#conversation-list-addition-2026-09-17)
refuses duplicate refs/peers, cursor aliases and malformed fields. Neither
these bytes nor the persisted binding confer fresh verification or authority.

The command catalogue still marks this read-only command unavailable. Ordinary core
capture does not retain its input or reserve a view/resource; it returns
`Unavailable` even with profile/work/unlock switches on. Joining this syntax
to the actual native snapshot, exact current selection/completed-unlock lifetime,
reference publication table and authorized private output remains required.
A cursor must bind that exact catalogue query/snapshot, not a message page or
another attachment/profile. This output belongs on the authorized private data
lane only, never in discovery, logs or public diagnostics.

The completed-unlock request-handoff follow-on adds an explicit trusted-core
installation, consuming that exact core's once-issued `CoreCompletedUnlockV1`.
Only an installed handoff retains a real `ListConversations` request after its
Accepted record is queued. One request at a time preserves its original count,
command storage and thirty-second BOOTTIME bound; unknown cursor names are
refused as stale rather than interpreted as a new scan. Lock, selection, detach,
core/storage/registry loss or abandonment retires the request. Its shared memory
charge survives until the last retained intake/work owner is dropped.
This is request bookkeeping, not an authentication receipt or output grant:
the only completion method produces a fixed Unavailable refusal, never a page,
resource reference or successful terminal. No ordinary attachment or native
launcher installs it. The real native selected/source/desktop owner, native page,
issued reference/cursor table and private-output composition still need to be
joined before GUI discovery is usable.
[Request-handoff evidence](TESTING.md#completed-unlock-catalogue-request-handoff-2026-09-17).

The subsequent `ClientConversationViewV1` is an owned **data-only** projection,
not that native/request/output join. It moves the intact native descriptor
vector and returns its continuation once, preserving commitment order and
anchor/local-root/device consistency. Extracting a cursor earlier, even when
it returned EOF, refuses conversion. Changed descriptor bindings, derived DM
IDs, continuation provenance or backing bounds also refuse without partial
output. The bounded borrowed view encodes page-local ordinals and literal peer
roots, never local/device/DM IDs or storage handles. Caller-supplied names must
have exact count/kind/uniqueness and cursor presence, but remain **untrusted**:
only the future core-owned publication table can prove their actual bindings.
This inert data can outlive lock; conversion and encoding perform no live
authorization or I/O. The core must still charge retained/encoded bytes, retain
the exact request and enforce current native/source/desktop/private-output
fences. No ordinary launcher/command enables discovery through this API.
[Owned-view evidence](TESTING.md#owned-native-catalogue-view-2026-09-17).

The resource-reservation follow-on now burns conversation/cursor names from
the **same core issuer** when an installed intake captures the exact request.
They remain unpublished: even correctly guessed names cannot resolve, release
or continue a catalogue. Taking the request into a non-cloneable reservation
precharges a fixed 16 KiB native backing/scratch allowance plus its own metadata
against ordinary attachment/global data budgets. It cannot reset the original
clock, keep a cancelled selection current, or release its charge while retained.
Recursive preparation cannot overlap the single scratch allowance.

`ClientCatalogueReservationV1` derives a first-page native query from that work
and can bind an intact page, exact descriptor order and original continuation
to its reserved names, without accepting caller-supplied names. This is still
**data preparation**, not a successful result or native/profile association
proof. A genuine page from another owner is not authenticated by this wrapper;
the future fixed dispatcher must obtain and recheck its own selected result.
Callbacks cannot retract copies or effects after late cancellation and must not
publish output. Native/source/child/desktop checks, the actual publication table,
charged complete response and private-output delivery are still absent from
this composition. No normal launcher installs a discovery consumer.
[Reservation evidence](TESTING.md#unpublished-catalogue-resource-reservations-2026-09-17).

The subsequent opt-in `ClientMessageViewV1` consumes a typed page and its exact
descriptor. Native page provenance survives completion so a raw-ID page or a
different local device/root/peer/DM cannot be relabelled during conversion.
An already-moved native continuation refuses; conversion returns it once beside
the view, and borrowed syntax requires a cursor name exactly when it existed.
An empty scan with more catalogue work is not end-of-history. Display ordinals
restart at one per page; opaque handle ordering does not become chronology.

The projection moves the existing zeroizing body owners without making a second
body copy. It retains only literal bodies and local/peer labels; no event,
device/root, storage handle, signature, retention bucket or deletion capability
is retained in that view. All `owned_event` fields are absent, including local
messages: future deletion needs independently issued authority. Markup-like
bytes, bidi controls and NUL remain literal data, not rendering instructions;
the future GUI must define safe presentation without silent truncation.

The supplied conversation/cursor names are still **untrusted syntax**, not an
issuer or ownership table. Kind, presence and distinctness checks do not bind
them to native targets or authorize private output. Conversion performs no live
authentication, source, desktop or profile check and no IPC/GTK operation.
The future admitted dispatcher must bind those references, retain/charge the
snapshot, validate the complete response budget and recheck its current output
scope before each release. Dropping the view clears its body owners, not copies,
allocator/OS memory, screenshots or already-observed output.

Recovery in this first catalogue is **source-side selected-history export** for
an already authorized recovery-capable owner. Target enrollment/restore, account
comparison and locked target setup need a separate contract before exposure;
they cannot use this unlocked-source prerequisite. Ordinary recovered devices
cannot be promoted into recovery holders by exposing an export button. No
legacy-history fallback is allowed; preserve the [open attribution finding and
migration constraints](security-review/RECOVERY_AUTHOR_ATTRIBUTION.md).

File/GIF/meme transfer, voice/video/screenshare, imports, YouTube and bot APIs
remain important later product steps, not unbounded additions to this catalogue.
Existing sealed file-package evidence does not yet provide GUI resource admission.

### Mapping to actual trusted Rust seams

- Profiles: opt-in `NativeProfileRegistryV1` consumes trusted Rust configuration,
  pins filesystem metadata and leases internal selections. It exports no config
  or native permit; launcher provenance, issued GUI refs and lifecycle join are
  missing. No renderer Boolean may replace these prerequisites.
- Lifecycle: first-device `create`, `resume_initialization`, `unlock`,
  `subscribe_state` and observer-driven lock; recovered-device unlock/state.
  Profile selection, human authentication and native lock-ack projection are
  missing. A manual lifecycle observer must never become a serialized input.
- Contact: schema-6 invite decoding/verification and `pin_contact_history_v2`
  support checked roots and schema-26 histories. The trusted comparison ceremony,
  candidate resource owner and issued client contact reference are missing.
- DM/ACK: `prepare_and_commit_dm_v1`, `receive_and_commit_dm_v1`,
  `receive_and_commit_ack_v1` and `prepare_and_commit_incoming_ack_v1` exist in
  the native controllers. Their trusted routes, clocks, verified peers and
  persistent handles are core inputs, not GUI fields. Incoming messages and
  ACK scheduling are core events, not `ImportAndMarkAuthenticated` commands.
- Delivery: retained Submit/Cancel/Reconcile worker operations exist. A complete
  product retry policy, durable operation lookup after attachment loss and
  delivery subscription do not. `CancelPending` only cancels the current
  attachment's request; it is not deletion or reversal of a committed message.
- Recovery: first-device `export_selected_history_v2` exists; recovered ordinary
  lifecycle owners lack that export. Target registration/import use separate
  trusted repository helpers, not the proposed source command.
- Revoke/delete: lower-level transition/delete primitives exist, but there is
  no complete lifecycle-owned client flow. In particular the deletion evidence
  request accepts wrapping keys and CAS context and must never be exposed.
- Diagnostics: the current logical API and v4 report are synthetic. The private
  runtime-loss transcript is test evidence, not a native user report.

Evidence sources: [owned DM](../crates/secure-endpoint/src/integration_evidence/owned_dm.rs),
[owned ACK](../crates/secure-endpoint/src/integration_evidence/owned_incoming_ack.rs),
[retained dispatch](../crates/secure-endpoint/src/integration_evidence/native_lifecycle_dispatch.rs),
[native recovery](../crates/secure-endpoint/src/integration_evidence/native_recovery.rs),
[deletion evidence](../crates/secure-endpoint/src/integration_evidence/recovery_delete.rs).

## 5. Request, result and resource rules

The future authenticated attachment supplies a fresh core-owned incarnation.
Requests carry an exact-next nonzero local request number and typed references;
the core binds operation, profile/session generation and authorization context
itself. Exhaustion closes instead of wrapping. A duplicate/gap/reordered request
is a protocol failure, not retry. Reconciliation uses a new request number
referencing the original core operation. An old attachment's references never
work on a new one; durable operation re-enumeration needs fresh authorization.

The [response/resource contract](SECURE_CLIENT_RESPONSE_CONTRACT.md#2-request-acceptance-completion-and-retirement)
now distinguishes unadmitted rejection, issued request refs, immutable terminal
notice and exact terminal acknowledgment/retirement while retaining the request
high-water mark. A GUI terminal acknowledgment is never a recipient message ACK
or durable-operation deletion. Observation installation completes once; its
subscription has a separate owner/stop control, and consuming/releasing a view
does not silently retire the underlying operation.

Candidate budgets in the catalogue are upper bounds, not measurements:

- Four attachments globally; four configured profile slots. Per attachment:
  eight pending requests, 64 retained request records, two subscriptions,
  eight response views, four prepared intents and one selected profile.
- At most 65,536 encoded application bytes per record, 1 MiB retained application
  bytes per attachment and 4 MiB globally. Count retained encoded and decoded
  copies, drafts, previews, request/results and queued events before allocation.
  These do not bound TLS, OS, allocator or native repository memory by themselves.
- Five-second absolute handshake, partial-record and response-view lifetimes;
  at most 30 seconds of core work after admission. The separate human-ceremony
  timer does not change the native controller's 30-second operation deadline.
  Response timing cannot renew custody idle time or a cancelled operation.
- An independent bounded control path must revoke on lock/detach even when data
  requests or output slots are full. If revocation/cleanup acknowledgment cannot
  be established, clear/detach and report no acknowledgment, not `Locked` success.
  Native cleanup must not depend on the renderer consuming another message.

Reserve total bytes and a terminal-result slot before work. No eviction of a
live replay/operation record to admit a new request. Exhaustion returns bounded
backpressure or ends an attachment after revoking it. Subscriptions coalesce
latest state; they do not queue unbounded progress. Slow readers cannot renew
deadlines, keep the endpoint unlocked or starve lock/suspend processing.

One terminal result per admitted request distinguishes `NotApplied`,
`Committed`, and `Indeterminate`; read/prepare operations instead return their
bounded view or a closed refusal. `Cancelled` describes a request observation,
not rollback. Local staging, local commit, worker acceptance, recipient ACK,
expiration and propagation remain different facts. In particular, existing
evidence does not authorize a product `LocalDurable` claim while its gate is
closed. Losing a reply never means the effect did not happen, and retry never
means reseal/send a new message by default. Some terminal replies will be lost
when the connection closes; the contract does not promise exactly-once delivery.

Candidate closed refusals are `Unsupported`, `Invalid`, `Limit`, `Busy`, `Stale`,
`Closed`, `Locked`, `Unavailable`, `Fenced`, `NotAuthorized`, `Expired`,
`Cancelled` and `Indeterminate`. Invalid framing, authentication, version,
request order or schema terminates; a well-formed unsupported/business command
may refuse without closing. No raw backend/parser errors or supplied values are
included in responses, logs or discovery. The experimental response syntax fixes
closed refusal encodings; it does not implement their admission/dispatch policy.

Each reply/view is bound to its original request, current owner, profile and
projection generation, core authorization revision and expiration. Every
[native lifecycle notification](CLIENT_LIFECYCLE_VIEW_CONTRACT.md), including
another `Unlocked`, invalidates all older sensitive views. Main-thread callback
acceptance must recheck that ownership; core acceptance alone cannot prevent a
late GUI callback. Clear content, drafts, search, accessibility, notifications
and previews on loss. No implementation can retract plaintext already copied by
a compromised shell or guarantee erasure of every OS surface.

## 6. Test mode must not become authority

Keep [GuiTestApiV1](../testing/gui_api/README.md) source-only and excluded from
normal launchers and package payloads. It may discover implemented controls,
activate normal handlers and inspect supported synthetic state. It may not
inject provider results, mark a contact verified, set lifecycle observations,
select arbitrary stores, fabricate a commit/ACK, bypass encryption or enable a
secure command. No production environment variable, flag, preference, URL or
runtime-loaded test plugin may restore those hooks.

Future native GUI testing needs a separately built, disposable test harness
with test-only provider/registry fixtures, plus proofs those symbols/artifacts
are absent from normal builds. Those fixtures must not be accepted by the real
provider or public launcher. They are synthetic trust inputs, not human-auth or
desktop-security acceptance evidence. Genuine provider and desktop tests are
separate; the existing test adapters remain unchanged by this document.

## 7. Ordered implementation and acceptance

1. **Contract review and remaining shapes:** review the [exact candidate response/resource inventory](SECURE_CLIENT_RESPONSE_CONTRACT.md)
   against actual native owners. Resolve resource issuance, the source/target
   recovery split, durable operation enumeration and real cross-process view
   deadlines/control priority. The opt-in Linux [age component](../crates/secure-client-age/README.md)
   implements local conservative timing only: authenticate its complete consume
   correlation and budget, establish the same-kernel/stable-domain prerequisites,
   and join actual resource and callback owners before exposing any view.
   Its untrusted wrappers and clock pin cannot authenticate a peer or unlock data.
   Command widths are now fixed
   by the separate syntax evidence, not a full protocol freeze. Select and review
   the encrypted peer-bootstrap and fresh-authentication provider designs.
   Current catalogue validation is not approval of any of them.
2. **Pure codec:** the nondefault `command-contract-evidence` crate, command
   schema, independent Python structural oracle and published vectors are
   implemented. Borrowed decoding and caller-buffer encoding reject unknown,
   noncanonical, oversized and mixed-kind fields and old stdio bytes. The separate
   opt-in response/control/hello codec, schemas and vectors now supply syntax for
   all result families and controls. Complete the admitted suite exchange and
   owner joins next. Parsing yields untrusted
   intent, never authenticated authority. See [execution evidence](TESTING.md#secure-client-command-codec-2026-09-10).
3. **Admission before native join:** implement trusted profile/slot ownership,
   authenticated encrypted channel, scoped provider result consumption and
   resource quotas. Test substitutions, wrong user/role/session/peer, expired
   and replayed challenges, service replacement, lock races, partial records,
   slow readers, flood/exhaustion and immutable-target replacement. Missing
   providers/features fail closed; no synthetic permit promotion.
4. **First native slice:** join selection, lifecycle subscription and explicit
   create/resume/unlock/lock/detach only after the required review. Drive trusted
   logind observations, retain response/callback fencing and prove locked
   clearing and disconnect cleanup with actual GUI handlers. Keep unavailable
   command families explicitly unavailable.
5. **One-to-one messaging slice:** add contact verification and core-owned
   history/route resolution, draft/send and page/delivery views, then crash-safe
   retry lookup. Demonstrate two independent endpoints and distinguish local
   commit from recipient ACK. Recovery/revoke/delete follow their own reviewed
   confirmation and persistence joins; do not expose evidence constructors.
6. **Candidate and release evidence:** repeat shared traces for each GUI
   candidate, test normal-build/package exclusion, real desktop lock/suspend,
   parser/IPC fuzzing and memory/latency budgets, and obtain qualified independent
   review. SSH/platform results count only when actually run. Later-platform
   tests stay advisory for the Linux-first release as the platform plan specifies.

The whole Step 09, native GUI integration and production promotion remain open.
Contribution/compute remain isolated and off. OS-protected local key custody
still does not meet the separate physical key/data-location requirement.
