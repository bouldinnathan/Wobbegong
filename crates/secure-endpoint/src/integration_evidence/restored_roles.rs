//! Backing for restoration, separate from callers, repository and later work.
//! Bounds cover owned buffers/collections plus 64 bytes per allocation, not RSS,
//! allocator arenas, thread stacks or native custody-library allocations.
use std::{mem, ops::Deref};
use wobbegong_secure_identity::{
    DeviceCredential, DeviceId, DeviceRecord, DeviceTransitionV3,
    MAX_CANONICAL_DEVICE_MANIFEST_BYTES, MAX_MANIFEST_DEVICES_V1,
};
use wobbegong_secure_identity_wire::device_bound::{
    CanonicalIdentityHistoryV2, MAX_IDENTITY_HISTORY_BYTES_V2, MAX_IDENTITY_HISTORY_TRANSITIONS_V2,
};
use wobbegong_secure_repository::MAX_LOCAL_OLM_ACCOUNT_BYTES;

pub(super) const MAX_PRIVATE_BYTES: usize = 16_384;
pub(super) const RETAINED_BYTES: usize = 2 * 1024 * 1024;
pub(super) const WORKING_BYTES: usize = 32 * 1024 * 1024;

// Rust 1.98.1 BTreeMap: 11 entries and <=12 edges, >=5 entries per
// non-root node. Charge internal-node layout, padding and metadata for leaves.
fn manifest(records: usize) -> usize {
    let node = (11 * (mem::size_of::<DeviceId>() + mem::size_of::<DeviceRecord>())
        + 13 * mem::size_of::<usize>()
        + 4)
    .next_multiple_of(32)
        + 64;
    (1 + records.saturating_sub(1) / 5) * node
}

fn history() -> usize {
    // Encoding reserves the complete byte ceiling even for short histories.
    // Decoding can reserve all 255 transitions before detecting invalid input.
    // Include the 64th attempted enrollment box, not just successful enrollments.
    MAX_IDENTITY_HISTORY_BYTES_V2
        + MAX_IDENTITY_HISTORY_TRANSITIONS_V2 * mem::size_of::<DeviceTransitionV3>()
        + MAX_MANIFEST_DEVICES_V1 * (mem::size_of::<DeviceCredential>() + 64)
        + manifest(1)
        + manifest(MAX_MANIFEST_DEVICES_V1)
        + mem::size_of::<CanonicalIdentityHistoryV2>()
        + 4 * 64
}

fn account(encoded: usize) -> usize {
    // vodozemac 0.10.0 Account: public/private BTreeMaps, secret boxes and the
    // derived public-key HashMap. Every retained map value encodes 32 bytes,
    // requiring >=65 JSON bytes even before its key. 16 bytes per encoded byte
    // exceeds 1,040 bytes per entry: tree nodes, secret box and metadata, and
    // sparse/hash growth (including old/new tables) fit within this allowance.
    // Ciphertext base64 is larger than its authenticated JSON plaintext.
    // The fixed part covers signing/DH/fallback keys and empty containers.
    16 * encoded + 16 * 1024
}

fn bounds() -> (usize, usize) {
    let account = account(MAX_LOCAL_OLM_ACCOUNT_BYTES.max(MAX_PRIVATE_BYTES));
    let history = history();
    let retained = account + history + 16 * 1024;
    // Include both private and newer owned-account pickle decoders. The 128x
    // allowance covers base64/decryption, JSON scratch/error strings, malformed
    // expanded-key byte arrays and conversion while input remains live. There
    // are no declared untrusted JSON capacities: map entries consume input.
    // Four account backings additionally cover the original, restored, pickle
    // and possession-proof copies, including the public-map copy in conversion.
    // Account validation caches <=50 historical manifests; prefix replay and
    // recovered enrollment checking also need predecessor/successor maps and
    // a full extra history. Add two decrypted histories and manifest buffers.
    let working = 128 * (MAX_PRIVATE_BYTES + MAX_LOCAL_OLM_ACCOUNT_BYTES)
        + 4 * account
        + 3 * history
        + (super::owned_prekeys::MAX_OUTSTANDING_OWNED_PREKEYS_V1 + 4)
            * manifest(MAX_MANIFEST_DEVICES_V1)
        + 2 * MAX_IDENTITY_HISTORY_BYTES_V2
        + 3 * MAX_CANONICAL_DEVICE_MANIFEST_BYTES
        + 256 * 1024;
    (retained, working)
}

pub(super) fn check() -> Result<(), ()> {
    let (retained, working) = bounds();
    if retained > RETAINED_BYTES || working > WORKING_BYTES {
        return Err(());
    }
    Ok(())
}

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
pub(super) fn dm_preparation_limit() -> Result<usize, ()> {
    // Keep the entire restore peak available while prepared ciphertext survives
    // final restoration. During preparation this also exceeds the live restored
    // account backing. Extra histories cover peer decode/replay and historical
    // author validation; known/current roles have separate retained leases.
    // Input requests, repository models, SQL/custody internals and published
    // caller results are separate scopes. No work/retention pool is enlarged.
    let base = bounds().1 + 3 * history() + 2 * manifest(MAX_MANIFEST_DEVICES_V1) + 256 * 1024;
    let available = WORKING_BYTES.checked_sub(base).ok_or(())?;
    if available < super::CLIENT_STORED_DRAFT_PREPARATION_BYTES_V1 {
        return Err(());
    }
    Ok(available)
}

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
fn incoming_context_bound() -> usize {
    // Peer decode/replay, author-history validation and fixed receipt/ledger
    // scratch. Current/known native roles retain their separate real leases.
    3 * history() + 2 * manifest(MAX_MANIFEST_DEVICES_V1) + 256 * 1024
}

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
pub(super) fn incoming_discovery_limit() -> Result<usize, ()> {
    // Initial restoration has ended. Account consumption starts only after
    // authenticating the complete store and dropping unused discovered sessions.
    WORKING_BYTES
        .checked_sub(incoming_context_bound())
        .ok_or(())
}

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
pub(super) fn incoming_output_limit() -> Result<usize, ()> {
    // The prepared sealed transaction/receipt may overlap final restoration.
    incoming_discovery_limit()?
        .checked_sub(bounds().1)
        .ok_or(())
}

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
pub(super) fn incoming_consumption_bound() -> usize {
    // load/validate use the same account decoder, four account/pickle/proof
    // backings and <=50 historical-manifest cache already charged by bounds().
    // finish validates again before encoding. Only <=50 private/public key rows
    // and two fixed fallback keys can survive those checks. Four account-input
    // ceilings exceed their canonical JSON; eight such buffers cover Vec growth,
    // AES/base64, outer framing/sealing and the retained account mutation, even
    // when the final encoded record exceeds its original limit and refuses.
    let account_encoding = 8 * (4 * MAX_LOCAL_OLM_ACCOUNT_BYTES);
    // Only the selected session remains: include pickle clones, a new receiving
    // chain and its temporary 40 skipped keys, JSON/AEAD copies, native message,
    // plaintext/event/content/ACK/catalogue, mutation growth and fixed scratch.
    let receive = 16 * super::MAX_SEALED_DELIVERY_BYTES
        + 8 * 48 * 1024
        + 16 * mem::size_of::<wobbegong_secure_repository::RepositoryMutation>()
        + 256 * 1024;
    bounds().1 + incoming_context_bound() + account_encoding + receive
}

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
pub(super) fn check_incoming() -> Result<(), ()> {
    if incoming_consumption_bound() > WORKING_BYTES || incoming_output_limit()? == 0 {
        return Err(());
    }
    Ok(())
}

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
fn ack_context_bound() -> usize {
    // A decoded peer history survives ACK authentication. Received ACKs also
    // hold a historical peer while sent-context authentication replays author
    // and original peer histories. Three complete histories plus two manifests
    // cover eight full maps, including predecessor/successor replay overlap.
    // The fixed scratch includes 16-KiB sent context (<=32 recipient rows),
    // 4-KiB pending/result records, 1-KiB canonical ACK and statement buffers.
    // Current/known owner roles have independent retained reservations.
    3 * history() + 2 * manifest(MAX_MANIFEST_DEVICES_V1) + 256 * 1024
}

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
pub(super) fn ack_output_limit() -> Result<usize, ()> {
    WORKING_BYTES
        .checked_sub(ack_context_bound())
        .and_then(|remaining| remaining.checked_sub(bounds().1))
        .ok_or(())
}

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
pub(super) fn ack_processing_bound() -> Result<usize, ()> {
    // Full authenticated discovery ends before selected-session processing.
    // vodozemac's bounded session serializes to <=48 KiB JSON; include padded
    // base64, AES/MAC and framing. clone_session decodes that canonical pickle:
    // charge the same conservative decoder scratch as untrusted discovery.
    let pickle = (48 * 1024_usize + 32).div_ceil(3) * 4 + 512;
    let decoder = super::owned_dm::decoder_scratch(pickle, pickle).map_err(|_| ())?;
    // Eight pickle buffers cover JSON growth, encrypt/base64, ratchet sealing
    // and retained ratchet output. Four secret heaps cover original, cloned,
    // pickle and conversion/receiving-chain state. Sixteen bounded wire buffers
    // cover input/path/native/plaintext framing, encryption and three sealed
    // submissions (including outbox/attempt), also on malformed input refusal.
    // Mutation growth, allocation metadata and fixed AEAD scratch are included.
    // No private prekey account is consumed in either ACK operation.
    let processing = decoder
        + 8 * pickle
        + 4 * 32 * 1024
        + 16 * super::MAX_SEALED_DELIVERY_BYTES
        + 16 * mem::size_of::<wobbegong_secure_repository::RepositoryMutation>()
        + 256 * 1024;
    ack_context_bound().checked_add(processing).ok_or(())
}

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
pub(super) fn check_ack() -> Result<(), ()> {
    check()?;
    if ack_processing_bound()? > WORKING_BYTES || ack_output_limit()? == 0 {
        return Err(());
    }
    Ok(())
}

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
fn carrier_context_bound() -> usize {
    // Retained DM authentication keeps its first peer/context during exact
    // retry. Include another peer decode, historical author and peer replay,
    // predecessor/successor maps, two sent contexts and bounded event/body/AAD
    // buffers. Four histories and four additional full manifests exceed these
    // overlapping maps, including malformed-input cleanup. ACK retry fits the
    // same allowance. Known/current owner roles retain independent real slots.
    4 * history() + 4 * manifest(MAX_MANIFEST_DEVICES_V1) + 512 * 1024
}

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
pub(super) fn carrier_preparation_bound() -> usize {
    // Exact DM retry returns the entire <=32-submission fanout before selecting
    // one more ciphertext copy. Eight extra wire buffers cover the selected
    // copy, canonical/event framing and temporary sealed result validation.
    // No session discovery, fresh envelope or ratchet mutation is reachable.
    carrier_context_bound()
        + (super::MAX_RECIPIENT_DEVICES + 8)
            * (super::MAX_SEALED_DELIVERY_BYTES
                + mem::size_of::<wobbegong_carrier_api::SealedSubmission>()
                + 64)
        + 16 * mem::size_of::<wobbegong_secure_repository::RepositoryMutation>()
}

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
pub(super) fn carrier_output_limit() -> Result<usize, ()> {
    // Retained plan/file bytes can survive the complete final restore peak.
    // Backend staging and caller-owned trusted proxy/worker heaps have their
    // separate owners; this allowance never claims their memory or authority.
    WORKING_BYTES
        .checked_sub(carrier_context_bound())
        .and_then(|remaining| remaining.checked_sub(bounds().1))
        .ok_or(())
}

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
pub(super) fn check_carrier() -> Result<(), ()> {
    check()?;
    let fixed_output = super::MAX_SEALED_DELIVERY_BYTES
        + 16 * mem::size_of::<wobbegong_secure_repository::RepositoryMutation>()
        + 64 * 1024;
    if carrier_preparation_bound() > WORKING_BYTES || carrier_output_limit()? < fixed_output {
        return Err(());
    }
    Ok(())
}

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
fn route_context_bound() -> usize {
    // Peer history decode/replay and both endpoint binding statements can overlap
    // the restored owner. Include complete extra histories, predecessor/successor
    // maps and crypto/encoding scratch; known/current owners have retained slots.
    4 * history() + 4 * manifest(MAX_MANIFEST_DEVICES_V1) + 256 * 1024
}

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
pub(super) fn route_preparation_bound() -> usize {
    // Issuance may authenticate the private prekey account, its possession proof
    // and all <=50 historical bundle manifests. The full restoration bound also
    // covers that decoder/account/cache peak, including malformed input. Route
    // acceptance needs less. Old/new route, AEAD/HPKE/canonical buffers and Vec
    // growth remain bounded even when an oversized valid outer cannot be stored.
    bounds().1
        + route_context_bound()
        + 16 * super::MAX_ENCRYPTED_ROUTE_BUNDLE_BYTES_V1
        + 16 * wobbegong_secure_repository::MAX_STORED_ROUTE_BYTES_V1
        + 16 * mem::size_of::<wobbegong_secure_repository::RepositoryMutation>()
        + 64 * 1024
}

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
pub(super) fn route_output_limit() -> Result<usize, ()> {
    // Exact prepared transaction/output may survive the entire final restore.
    // Caller buffers/results and repository/custody staging remain separate.
    WORKING_BYTES
        .checked_sub(bounds().1)
        .and_then(|remaining| remaining.checked_sub(route_context_bound()))
        .ok_or(())
}

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
pub(super) fn check_route() -> Result<(), ()> {
    check()?;
    let fixed_output = 4 * super::MAX_ENCRYPTED_ROUTE_BUNDLE_BYTES_V1
        + 16 * mem::size_of::<wobbegong_secure_repository::RepositoryMutation>()
        + 64 * 1024;
    if route_preparation_bound() > WORKING_BYTES || route_output_limit()? < fixed_output {
        return Err(());
    }
    Ok(())
}

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
fn prekey_context_bound() -> usize {
    // Complete extra history replay and predecessor/successor manifests cover
    // continued owner authentication. Known/current roles retain separate slots.
    2 * history() + 2 * manifest(MAX_MANIFEST_DEVICES_V1) + 256 * 1024
}

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
pub(super) fn prekey_preparation_bound() -> usize {
    // Full restoration already covers malformed account decoding, four account
    // backings, possession-proof sessions and all <=50 historical manifests.
    // Generation never exceeds that same 50-key pool. Additionally account for
    // old/new ledger/public-vector growth, generated key lists, pickle/encryption
    // buffers and canonical transaction scratch, including failed encodings.
    bounds().1
        + prekey_context_bound()
        + 8 * MAX_LOCAL_OLM_ACCOUNT_BYTES
        + 4 * super::owned_prekeys::MAX_OUTSTANDING_OWNED_PREKEYS_V1
            * (mem::size_of::<super::OlmOneTimePrekeyBundleV1>() + 256)
        + 16 * mem::size_of::<wobbegong_secure_repository::RepositoryMutation>()
        + 64 * 1024
}

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
pub(super) fn prekey_output_limit() -> Result<usize, ()> {
    // Prepared transaction/public output can overlap the complete final restore.
    // Caller-owned results, repository staging and custody libraries are separate.
    WORKING_BYTES
        .checked_sub(bounds().1)
        .and_then(|remaining| remaining.checked_sub(prekey_context_bound()))
        .ok_or(())
}

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
pub(super) fn check_prekey() -> Result<(), ()> {
    check()?;
    let fixed_output = 4 * MAX_LOCAL_OLM_ACCOUNT_BYTES
        + 2 * super::owned_prekeys::MAX_OUTSTANDING_OWNED_PREKEYS_V1
            * mem::size_of::<super::OlmOneTimePrekeyBundleV1>()
        + 16 * mem::size_of::<wobbegong_secure_repository::RepositoryMutation>()
        + 64 * 1024;
    if prekey_preparation_bound() > WORKING_BYTES || prekey_output_limit()? < fixed_output {
        return Err(());
    }
    Ok(())
}

// Canonical histories cannot carry caller-selected Vec capacities: their private
// fields are produced by the bounded verified wire encoder/decoder or Clone.
#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
pub(super) fn contact_history_bound() -> usize {
    history()
}

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
fn contact_context_bound() -> usize {
    // Known/current native roles have independent retained slots. Cover extra
    // local/peer decoding and prefix replay, including malformed-history paths,
    // alongside the preserved full account decoder and possession-proof bound.
    4 * history() + 2 * manifest(MAX_MANIFEST_DEVICES_V1) + 256 * 1024
}

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
fn contact_journal_bound() -> usize {
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    {
        2 * super::CONTACT_JOURNAL_PAGE_ENTRIES_V1 * mem::size_of::<super::ContactJournalEntryV1>()
    }
    #[cfg(not(feature = "native-linux-contact-ceremony-prompt-evidence"))]
    {
        0
    }
}

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
pub(super) fn contact_preparation_bound() -> usize {
    #[cfg(feature = "native-device-recovery-quic-evidence")]
    let private_path = super::owned_revocation_path::WORKING_FRAME_BYTES;
    #[cfg(not(feature = "native-device-recovery-quic-evidence"))]
    let private_path = 0;
    // AEAD history plaintext/ciphertext, bounded 1-KiB intent authentication and
    // reconstruction, journal buffers, old/new begin/application boxes and
    // mutation/vector/hash scratch. Repository staging has its own work scope.
    bounds().1
        + contact_context_bound()
        + 4 * MAX_IDENTITY_HISTORY_BYTES_V2
        // A notice can hold a plaintext history and sealed output simultaneously.
        + 2 * super::MAX_CONTACT_REVOCATION_NOTICE_BYTES_V2
        + 2 * super::CONTACT_REVOCATION_RECEIPT_BYTES_V1
        + 4 * wobbegong_secure_repository::MAX_PENDING_CONTACT_REVOCATION_SEALED_BYTES_V1
        + private_path
        + 8 * wobbegong_secure_repository::MAX_CONTACT_CONFIRMATION_INTENT_BYTES
        + contact_journal_bound()
        + 16 * mem::size_of::<wobbegong_secure_repository::RepositoryMutation>()
        + 64 * 1024
}

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
pub(super) fn contact_output_limit() -> Result<usize, ()> {
    // Prepared/returned data survives complete final restoration and the original
    // per-poll ceremony check. Caller comparison/prompt/result charges stay
    // separate. Do not replace their original core/native ownership checks.
    WORKING_BYTES
        .checked_sub(bounds().1)
        .and_then(|remaining| remaining.checked_sub(contact_context_bound()))
        .ok_or(())
}

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
pub(super) fn check_contact() -> Result<(), ()> {
    check()?;
    let fixed_output = 2 * history()
        + contact_journal_bound()
        + 16 * mem::size_of::<wobbegong_secure_repository::RepositoryMutation>()
        + 64 * 1024;
    if contact_preparation_bound() > WORKING_BYTES || contact_output_limit()? < fixed_output {
        return Err(());
    }
    Ok(())
}

fn genesis_working_bound() -> usize {
    // Generation is reachable only after an allocation-free empty-record check.
    // Account::new has no one-time/fallback entries. Conservatively use the full
    // private-input account bound for four original/pickle/conversion copies.
    // Cover canonical genesis/history validation copies, manifest encoding and
    // sealed/AEAD copies, private JSON/base64/encryption growth, five mutations
    // (Vec may reserve eight), hashing/signature statements and fixed scratch.
    // Canonical transaction construction streams its hash without output bytes.
    4 * account(MAX_PRIVATE_BYTES)
        + 4 * history()
        + 128 * MAX_PRIVATE_BYTES
        + 16 * MAX_CANONICAL_DEVICE_MANIFEST_BYTES
        + 8 * mem::size_of::<wobbegong_secure_repository::RepositoryMutation>()
        + 256 * 1024
}

pub(super) fn check_genesis() -> Result<(), ()> {
    if genesis_working_bound() > WORKING_BYTES {
        return Err(());
    }
    Ok(())
}

pub(super) fn check_recovery_offer() -> Result<(), ()> {
    // Fresh target accounts have empty one-time/fallback maps. Restoration is
    // bounded by the existing 16-KiB sealed pending bundle before decryption.
    // Four account backings cover account/pickle/conversion overlap; 128x the
    // input covers private serialization, base64, AEAD and malformed JSON work.
    // Include overlapping prepared/restored offers, three transaction mutations,
    // small-vector growth, key/statement scratch and the containing future.
    let working = 4 * account(MAX_PRIVATE_BYTES)
        + 128 * MAX_PRIVATE_BYTES
        + 8 * wobbegong_secure_recovery_wire::MAX_RECOVERY_OFFER_BYTES_V1
        + 8 * mem::size_of::<wobbegong_secure_repository::RepositoryMutation>()
        + 256 * 1024;
    if working > WORKING_BYTES {
        return Err(());
    }
    Ok(())
}

pub(super) fn check_pending_offer(sealed_bytes: usize, wrapped_bytes: usize) -> Result<(), ()> {
    if sealed_bytes > MAX_PRIVATE_BYTES || wrapped_bytes != 1 + 12 + 32 + 16 {
        return Err(());
    }
    check_recovery_offer()
}

#[cfg(feature = "native-linux-integration-evidence")]
pub(super) fn recovery_export_working_bound() -> usize {
    use wobbegong_secure_recovery_wire::{
        MAX_RECOVERY_CANONICAL_DM_BYTES_V1, RecoveryPayloadItemV1,
        device_bound::{
            CanonicalRecoveryTransferChunkV2, MAX_RECOVERY_CHUNKS_V2,
            MAX_RECOVERY_CONTACT_HISTORIES_V2, MAX_RECOVERY_PAYLOAD_BYTES_V2,
            MAX_RECOVERY_PAYLOAD_ITEMS_V2, MAX_RECOVERY_TRANSFER_CHUNK_BYTES_V2,
        },
    };
    use wobbegong_secure_repository::MAX_SEALED_STATE_BYTES;

    let history = history();
    let private_account = account(MAX_LOCAL_OLM_ACCOUNT_BYTES.max(MAX_PRIVATE_BYTES));
    let histories = MAX_RECOVERY_CONTACT_HISTORIES_V2 + 1;
    let payload = MAX_RECOVERY_PAYLOAD_BYTES_V2;
    // Selection reserves 97 slots and rejects after the attempted 97th item.
    let semantic_items = (MAX_RECOVERY_PAYLOAD_ITEMS_V2 + 1)
        * (mem::size_of::<RecoveryPayloadItemV1>() + MAX_RECOVERY_CANONICAL_DM_BYTES_V1 + 64);
    let scratch = 256 * 1024 + 8 * MAX_CANONICAL_DEVICE_MANIFEST_BYTES;
    let frame = 9 + MAX_RECOVERY_CHUNKS_V2 * (4 + MAX_RECOVERY_TRANSFER_CHUNK_BYTES_V2);
    let chunks = MAX_RECOVERY_CHUNKS_V2
        * (2 * MAX_RECOVERY_TRANSFER_CHUNK_BYTES_V2
            + mem::size_of::<CanonicalRecoveryTransferChunkV2>()
            + 128)
        + 2 * MAX_RECOVERY_TRANSFER_CHUNK_BYTES_V2;
    // Authorization and canonical encoding overlap at most two complete
    // semantic collections. Extra histories cover restored/current/successor
    // histories, growing successor-transition storage and current replay.
    // Three payloads cover canonical output and authorization-array growth.
    // Catalog/content/wrapped-key/tombstone decoders accept repository-bounded
    // ciphertext before exact semantic checks: include their malformed inputs.
    let canonical = private_account
        + (2 * histories + 7) * history
        + 2 * semantic_items
        + 3 * payload
        + 3 * MAX_SEALED_STATE_BYTES
        + scratch;
    // The original semantic payload is explicitly dropped before chunk sealing.
    // Only its canonical owner remains; retain all emitted chunks and current
    // HPKE/encoder scratch until that owner is explicitly retired too.
    let sealing =
        private_account + (histories + 7) * history + semantic_items + payload + chunks + scratch;
    // No payload collection/plaintext survives state sealing. Eight frames
    // cover raw Vec growth, AEAD growth/framing and sealed-record copies. This
    // also covers exact historical retry's decrypted frame and prefix replay.
    let transaction = private_account
        + 7 * history
        + chunks
        + 8 * frame
        + 128 * MAX_PRIVATE_BYTES
        + 4 * account(MAX_PRIVATE_BYTES)
        + 8 * mem::size_of::<wobbegong_secure_repository::RepositoryMutation>()
        + scratch;
    // Native commit has consumed the transaction before final restoration.
    // Prepared ciphertext chunks/history still overlap the entire restore peak.
    let restoration = bounds().1 + chunks + history + 256 * 1024;
    canonical.max(sealing).max(transaction).max(restoration)
}

#[cfg(feature = "native-linux-integration-evidence")]
pub(super) fn check_recovery_export() -> Result<(), ()> {
    if recovery_export_working_bound() > WORKING_BYTES {
        return Err(());
    }
    Ok(())
}

#[cfg(feature = "native-linux-integration-evidence")]
pub(super) fn recovery_import_working_bound() -> usize {
    use wobbegong_secure_recovery_wire::{
        MAX_RECOVERY_CANONICAL_DM_BYTES_V1, RecoveryPayloadItemV1,
        device_bound::{
            CanonicalRecoveryTransferChunkV2, MAX_RECOVERY_CHUNKS_V2,
            MAX_RECOVERY_CONTACT_HISTORIES_V2, MAX_RECOVERY_PAYLOAD_BYTES_V2,
            MAX_RECOVERY_PAYLOAD_ITEMS_V2, MAX_RECOVERY_TRANSFER_CHUNK_BYTES_V2,
        },
    };
    use wobbegong_secure_repository::{
        EncryptedContentRecord, RecoveryCatalogRecord, RepositoryMutation, StateAeadNonce,
        TombstoneRecord,
    };
    let histories = MAX_RECOVERY_CONTACT_HISTORIES_V2 + 1;
    let items = MAX_RECOVERY_PAYLOAD_ITEMS_V2;
    let payload = MAX_RECOVERY_PAYLOAD_BYTES_V2;
    // The raw frame reserves its exact length. Each decoded chunk retains
    // canonical bytes and ciphertext; two additional chunk buffers cover the
    // current decoder's validation clone and HPKE plaintext (different phases).
    let frame = 9 + MAX_RECOVERY_CHUNKS_V2 * (4 + MAX_RECOVERY_TRANSFER_CHUNK_BYTES_V2);
    let chunks = MAX_RECOVERY_CHUNKS_V2
        * (2 * MAX_RECOVERY_TRANSFER_CHUNK_BYTES_V2
            + mem::size_of::<CanonicalRecoveryTransferChunkV2>()
            + 128)
        + 2 * MAX_RECOVERY_TRANSFER_CHUNK_BYTES_V2;
    let common = frame + chunks + payload + 256 * 1024;
    let semantic_items =
        items * (mem::size_of::<RecoveryPayloadItemV1>() + MAX_RECOVERY_CANONICAL_DM_BYTES_V1 + 64);
    // Canonical payload reencoding overlaps two history/item collections.
    // Two extra histories cover current history replay/validation. The extra
    // three payloads cover canonical output and contact/item authorization
    // arrays, including unprotected contact-array Vec growth. Their encoded
    // lengths together are bounded by the already checked payload length.
    let decode = common
        + account(MAX_PRIVATE_BYTES)
        + (2 * histories + 2) * history()
        + 2 * semantic_items
        + 3 * payload
        + 8 * MAX_CANONICAL_DEVICE_MANIFEST_BYTES;
    // After decoding, only one payload/history collection remains. Installed
    // ciphertext and contact histories total <= the authenticated payload plus
    // fixed per-record framing. Four payloads conservatively cover AEAD/record
    // copies and the canonical payload. Account serialization has the existing
    // private-input bound. Include batch zip/sort/unzip, nonce and mutation
    // arrays; canonical transaction hashing streams instead of collecting bytes.
    let mutations = 4 + MAX_RECOVERY_CONTACT_HISTORIES_V2 + 2 * items;
    let collections = 3
        * items
        * (mem::size_of::<EncryptedContentRecord>()
            + mem::size_of::<TombstoneRecord>()
            + mem::size_of::<RecoveryCatalogRecord>()
            + 4 * mem::size_of::<StateAeadNonce>()
            + 256)
        + mutations * (mem::size_of::<RepositoryMutation>() + 4 * mem::size_of::<StateAeadNonce>());
    let install = common
        + 4 * account(MAX_PRIVATE_BYTES)
        + 128 * MAX_PRIVATE_BYTES
        + (histories + 2) * history()
        + semantic_items
        + 4 * payload
        + collections
        + 8 * MAX_CANONICAL_DEVICE_MANIFEST_BYTES;
    decode.max(install)
}

#[cfg(feature = "native-linux-integration-evidence")]
pub(super) fn check_recovery_import() -> Result<(), ()> {
    if recovery_import_working_bound() > WORKING_BYTES {
        return Err(());
    }
    Ok(())
}

// Never derive Clone: a caller's public history copy cannot duplicate a lease.
// Fields drop in declaration order. The value dies before its reservation;
// containing role owners likewise declare private roles before this history.
pub(super) struct RestoredHistory {
    value: CanonicalIdentityHistoryV2,
    #[cfg(feature = "native-linux-integration-evidence")]
    retained: Option<super::native_role_admission::Reservation<'static>>,
}

impl RestoredHistory {
    pub(super) fn new(value: CanonicalIdentityHistoryV2) -> Self {
        Self {
            value,
            #[cfg(feature = "native-linux-integration-evidence")]
            retained: None,
        }
    }

    #[cfg(feature = "native-linux-integration-evidence")]
    pub(super) fn retain(
        &mut self,
        retained: super::native_role_admission::Reservation<'static>,
    ) -> Result<(), ()> {
        if self.retained.is_some() {
            return Err(());
        }
        retained.check_retained()?;
        self.retained = Some(retained);
        Ok(())
    }
}

impl Deref for RestoredHistory {
    type Target = CanonicalIdentityHistoryV2;
    fn deref(&self) -> &Self::Target {
        &self.value
    }
}

#[cfg(test)]
#[path = "restored_role_tests.rs"]
mod tests;

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
pub(super) fn public_snapshot_bound() -> usize {
    // Only clones of verified DeviceManifest/CanonicalIdentityHistoryV2 reach
    // the typed snapshot copier. Their private constructors cap records, boxed
    // enrollments, transitions and canonical bytes. Clone copies entries/lengths,
    // not attacker-selected source capacity. Charge two complete histories/maps
    // plus allocation metadata, covering construction and the returned wrapper.
    2 * history() + 2 * manifest(MAX_MANIFEST_DEVICES_V1) + 16 * 1024
}

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
pub(super) fn projection_output_limit() -> Result<usize, ()> {
    // Full restore includes account validation and historical-manifest caches.
    // Projection opens one local/pinned history at a time, and message author
    // checks can retain a peer history while replaying its historical manifest.
    // Four full histories and four additional full maps cover that overlap.
    // Byte/scan limits are unchanged; looping over 32/64/128 rows does not retain
    // all decoded histories. Canonical message, AEAD/key and signature scratch
    // remain bounded, including the next candidate that does not fit the page.
    let context = 4 * history()
        + 4 * manifest(MAX_MANIFEST_DEVICES_V1)
        + 8 * super::MAX_DM_TEXT_EVENT_BYTES_V1
        + 2 * super::MAX_MESSAGE_PAGE_BYTES_V1
        + 256 * 1024;
    let available = WORKING_BYTES
        .checked_sub(bounds().1)
        .and_then(|bytes| bytes.checked_sub(context))
        .ok_or(())?;
    // Ensure the largest ordinary result still fits, including vector/allocator
    // slack and per-body allocation metadata. Actual capacities are checked by
    // the fixed typed binders rather than inferred from result lengths.
    let output = 2
        * (super::MAX_MESSAGE_PAGE_BYTES_V1
            + super::MAX_MESSAGE_PAGE_ITEMS_V1 * (mem::size_of::<super::StoredMessageV1>() + 64)
            + super::MAX_CLIENT_CONVERSATION_ITEMS_V1
                * mem::size_of::<super::ClientConversationV1>()
            + crate::MAX_TEXT_BODY_BYTES)
        + 16 * 1024;
    if available < output {
        return Err(());
    }
    Ok(available)
}

// Failover keeps route authentication but adds no Olm advancement or signing.
// All original roles/custody and route buffers remain in the existing bound.
#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
pub(super) fn failover_preparation_bound() -> usize {
    use wobbegong_secure_repository::{
        MAX_RETAINED_INNER_CAPSULE_BYTES_V1, MAX_ROUTE_FAILOVER_BINDING_BYTES_V1,
    };
    // Sequential capsule/binding opening includes decryption Vec growth, copied
    // state frames, retained plaintext and HPKE/canonical/transaction/output copies.
    // Sixteen full inner and outer buffers conservatively cover those overlaps.
    // Context/canonical catalogue decoders have fixed preflight bounds; 256 KiB
    // covers two <=32-recipient contexts, per-recipient inline records, statements,
    // fixed catalogue/binding frames and allocation metadata (64 bytes each).
    route_preparation_bound()
        + 16 * MAX_RETAINED_INNER_CAPSULE_BYTES_V1
        + 16 * super::MAX_SEALED_DELIVERY_BYTES
        + 16 * MAX_ROUTE_FAILOVER_BINDING_BYTES_V1
        + 256 * 1024
}
#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
pub(super) fn check_failover() -> Result<(), ()> {
    check_route()?;
    let output = 3 * super::MAX_SEALED_DELIVERY_BYTES
        + 8 * mem::size_of::<wobbegong_secure_repository::RepositoryMutation>()
        + 64 * 1024;
    if failover_preparation_bound() > WORKING_BYTES || route_output_limit()? < output {
        return Err(());
    }
    Ok(())
}
