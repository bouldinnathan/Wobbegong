//! Stored-draft application backing, checked before the corresponding allocation.
//!
//! This models owned application buffers plus 64 bytes per allocation, not RSS.
//! Existing repository snapshots, restored owner roles, backend commit/recovery
//! and fixed cryptographic internals keep their separate scopes. The core adapter
//! must charge this whole ceiling, its own future and those separate scopes before
//! polling native work. This module supplies neither that admission nor a permit.
use crate::integration_evidence::{
    EvidenceStorageKeys, OlmOneTimePrekeyBundleV1, PairwiseSessionRecord, RecipientRoute,
    read_ratchet_state,
};
use crate::{EndpointError, MAX_RECIPIENT_DEVICES, MAX_TEXT_BODY_BYTES};
use std::mem;
use wobbegong_secure_identity::{
    DeviceCredential, DeviceId, DeviceRecord, DeviceTransitionV3, MAX_MANIFEST_DEVICES_V1,
};
use wobbegong_secure_identity_wire::device_bound::{
    CanonicalIdentityHistoryV2, MAX_IDENTITY_HISTORY_BYTES_V2, MAX_IDENTITY_HISTORY_TRANSITIONS_V2,
};
use wobbegong_secure_repository::{OpaqueStateHandle, RepositoryContractModel, RepositoryMutation};

/// Enforced application preparation ceiling for stored-draft model/native sends.
/// Excess refuses before the affected allocation; recipient lists are never cut.
/// This is not a core reservation, backend bound, native admission or send grant.
pub const CLIENT_STORED_DRAFT_PREPARATION_BYTES_V1: usize = 768 * 1024;

const FIXED_SCRATCH: usize = 64 * 1024;
const SECRET_HEAP: usize = 32 * 1024;

fn check_bytes(bytes: usize) -> Result<(), EndpointError> {
    check_bytes_under(bytes, CLIENT_STORED_DRAFT_PREPARATION_BYTES_V1)
}

fn check_bytes_under(bytes: usize, limit: usize) -> Result<(), EndpointError> {
    if bytes > limit {
        return Err(EndpointError::EnvelopeBounds);
    }
    Ok(())
}

pub(in crate::integration_evidence) fn add(parts: &[usize]) -> Result<usize, EndpointError> {
    parts.iter().try_fold(0usize, |sum, part| {
        sum.checked_add(*part).ok_or(EndpointError::EnvelopeBounds)
    })
}

fn product(a: usize, b: usize) -> Result<usize, EndpointError> {
    a.checked_mul(b).ok_or(EndpointError::EnvelopeBounds)
}

// Rust 1.98.1 BTreeMap: 11 slots, >=5 keys/nonroot node, <=12 edges.
// Include full internal-node layout, padding and allocation metadata for leaves
// too. This toolchain assumption must be re-reviewed when dependencies change.
pub(in crate::integration_evidence) fn tree(records: usize, value: usize) -> usize {
    if records == 0 {
        return 0;
    }
    let node = (11 * (mem::size_of::<DeviceId>() + value) + 13 * mem::size_of::<usize>() + 4)
        .next_multiple_of(32)
        + 64;
    (1 + (records - 1) / 5) * node
}

fn manifest(records: usize) -> usize {
    tree(records, mem::size_of::<DeviceRecord>())
}

fn routes() -> usize {
    MAX_RECIPIENT_DEVICES
        * (mem::size_of::<RecipientRoute>()
            + mem::size_of::<OlmOneTimePrekeyBundleV1>()
            + mem::size_of::<DeviceId>())
        + 3 * 64
}

pub(in crate::integration_evidence) fn history_backing(peer: &CanonicalIdentityHistoryV2) -> usize {
    let devices = peer.current_manifest().manifest().devices().count();
    peer.as_bytes().len()
        + mem::size_of_val(peer.transitions())
        + devices * (mem::size_of::<DeviceCredential>() + 64)
        + manifest(1)
        + manifest(devices)
        + mem::size_of::<CanonicalIdentityHistoryV2>()
        + 4 * 64
}

pub(super) fn check_history_phase() -> Result<(), EndpointError> {
    // The decoder preflights the declared array count, not the persisted history
    // generation. A short malformed input can still reserve all 255 transitions.
    // Include the decrypted input/final copy, transition allocation, at most 63
    // retained enroll boxes plus one failing decode, predecessor/successor maps
    // and genesis maps. Stored selection never retains a second decoded history.
    check_bytes(
        2 * MAX_IDENTITY_HISTORY_BYTES_V2
            + MAX_IDENTITY_HISTORY_TRANSITIONS_V2 * mem::size_of::<DeviceTransitionV3>()
            + MAX_MANIFEST_DEVICES_V1 * (mem::size_of::<DeviceCredential>() + 64)
            + 3 * manifest(MAX_MANIFEST_DEVICES_V1)
            + 2 * manifest(1)
            + routes()
            + FIXED_SCRATCH,
    )
}

// vodozemac 0.10.0 keeps <=5 receiving chains, each <=40 skipped keys,
// plus the sending ratchet. Include a sixth/41st failing ArrayVec element.
// Every retained 32-byte secret box occupies >=65 JSON bytes; 3*encrypted
// input +1 KiB also covers allocation metadata and sending-ratchet advancement.
pub(in crate::integration_evidence) fn secret_heap(pickle: usize) -> Result<usize, EndpointError> {
    Ok(add(&[product(3, pickle)?, 1024])?.min(SECRET_HEAP))
}

fn serialized_json(pickle: usize) -> Result<usize, EndpointError> {
    // All persistent keys/numbers serialize as fixed arrays/integers. Canonical
    // output cannot expand retained arbitrary strings or maps: none exist.
    // 4 KiB covers defaulted fields, inactive->active transition and counters.
    // The independent 48-KiB bound covers 200 key rows, five chain headers,
    // sender/session keys, field names and maximum-width unsigned integers.
    Ok(add(&[pickle, 4096])?.min(48 * 1024))
}

fn pickle_output(json: usize) -> usize {
    // AES padding/MAC, padded base64 upper bound, fixed ratchet header and AEAD.
    (json + 32).div_ceil(3) * 4 + 512
}

pub(in crate::integration_evidence) fn decoder_scratch(
    sealed: usize,
    pickle: usize,
) -> Result<usize, EndpointError> {
    // Do not assume a valid pickle. Serde's internally tagged DoubleRatchet
    // buffers Content, including unknown/nested JSON. The pinned Content is at
    // most 32 bytes; allow 128 bytes per input byte for minimum-size JSON nodes,
    // Vec spare capacity/reallocation, strings and 64-byte allocation metadata.
    // Empty containers allocate nothing; each additional nesting costs >=2 input
    // bytes. Also include decoded base64/plaintext, the outer AEAD plaintext and
    // bounded secret boxes, including the extra failing ArrayVec element.
    add(&[sealed, product(128, pickle)?, SECRET_HEAP, FIXED_SCRATCH])
}

pub(super) fn check(
    model: &RepositoryContractModel,
    claim: OpaqueStateHandle,
    peer: &CanonicalIdentityHistoryV2,
    body: usize,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<(), EndpointError> {
    check_under(
        model,
        claim,
        peer,
        body,
        keys,
        CLIENT_STORED_DRAFT_PREPARATION_BYTES_V1,
    )
}

// Only the native adapter calls this fixed alternative. A caller cannot select
// a larger budget, and stored-draft preparation still enforces its own ceiling.
#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
pub(super) fn check_native(
    model: &RepositoryContractModel,
    claim: OpaqueStateHandle,
    peer: &CanonicalIdentityHistoryV2,
    body: usize,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<(), EndpointError> {
    let limit = crate::integration_evidence::restored_roles::dm_preparation_limit()
        .map_err(|()| EndpointError::EnvelopeBounds)?;
    check_under(model, claim, peer, body, keys, limit)
}

fn check_under(
    model: &RepositoryContractModel,
    claim: OpaqueStateHandle,
    peer: &CanonicalIdentityHistoryV2,
    body: usize,
    keys: &EvidenceStorageKeys<'_>,
    limit: usize,
) -> Result<(), EndpointError> {
    let recipient = peer.current_manifest().manifest();
    let count = recipient.devices().filter(|(_, d)| !d.is_revoked()).count();
    if !(1..=MAX_RECIPIENT_DEVICES).contains(&count) || !(1..=MAX_TEXT_BODY_BYTES).contains(&body) {
        return Err(EndpointError::RecipientBounds);
    }
    let history = history_backing(peer);
    if let Some(event) = model.event_commit(claim) {
        // Exact retries allocate no sessions. Bound the actual copied envelopes
        // and catalogue BEFORE retained_recovery_bucket opens/authenticates them.
        let catalog = model
            .recovery_catalog_record(event.content_handle())
            .ok_or(EndpointError::AuthorizationRejected)?;
        let mut copies = 0usize;
        let mut capsule_peak = 0usize;
        for operation in event.operation_ids() {
            let submission = model
                .outbox_intent(*operation)
                .ok_or(EndpointError::RepositoryCommitFailure)?
                .submission();
            copies = add(&[copies, submission.ciphertext().as_bytes().len()])?;
            if let Some(capsule) = model.retained_inner_v1(*operation) {
                // One capsule opens at a time; charge AEAD plaintext/copy overlap.
                capsule_peak =
                    capsule_peak.max(product(2, add(&[capsule.sealed().as_bytes().len(), 64])?)?);
            }
        }
        return check_bytes_under(
            add(&[
                history,
                4 * manifest(MAX_MANIFEST_DEVICES_V1),
                routes(),
                FIXED_SCRATCH,
                8 * (body + 1024),
                copies,
                capsule_peak,
                catalog.sealed_metadata().as_bytes().len(),
            ])?,
            limit,
        );
    }

    // Header reads never deserialize Olm. Only authenticated current-recipient
    // records contribute retained state; every record contributes decoder peak,
    // because actual discovery validates unrelated records before discarding them.
    let mut pickles = [None; MAX_RECIPIENT_DEVICES];
    let mut devices = [None; MAX_RECIPIENT_DEVICES];
    for (slot, (device, _)) in recipient
        .devices()
        .filter(|(_, d)| !d.is_revoked())
        .enumerate()
    {
        devices[slot] = Some(*device);
    }
    let mut scan_bytes = 0usize;
    for handle in model.ratchet_handles() {
        let sealed = model
            .ratchet_state(handle)
            .ok_or(EndpointError::InvalidSessionState)?;
        scan_bytes = add(&[scan_bytes, sealed.as_bytes().len()])?;
        if scan_bytes > 16 * 1024 * 1024 {
            return Err(EndpointError::EnvelopeBounds);
        }
    }
    let mut decoder = 0;
    for handle in model.ratchet_handles() {
        let sealed = model
            .ratchet_state(handle)
            .ok_or(EndpointError::InvalidSessionState)?;
        check_bytes_under(
            add(&[history, routes(), FIXED_SCRATCH, sealed.as_bytes().len()])?,
            limit,
        )?;
        let (root, device, length) = read_ratchet_state(handle, sealed, keys, |header, pickle| {
            Ok((header.recipient_identity, header.device_id, pickle.len()))
        })?;
        decoder = decoder.max(decoder_scratch(sealed.as_bytes().len(), length)?);
        check_bytes_under(add(&[history, routes(), decoder])?, limit)?;
        if root == recipient.identity_root()
            && let Some(slot) = devices[..count].iter().position(|d| *d == Some(device))
            && pickles[slot].replace(length).is_some()
        {
            return Err(EndpointError::InvalidSessionState);
        }
    }
    check_new_under(history, count, body, &pickles[..count], decoder, limit)
}

#[cfg(test)]
fn check_new(
    history: usize,
    count: usize,
    body: usize,
    pickles: &[Option<usize>],
    decoder: usize,
) -> Result<(), EndpointError> {
    check_new_under(
        history,
        count,
        body,
        pickles,
        decoder,
        CLIENT_STORED_DRAFT_PREPARATION_BYTES_V1,
    )
}

fn check_new_under(
    history: usize,
    count: usize,
    body: usize,
    pickles: &[Option<usize>],
    decoder: usize,
    limit: usize,
) -> Result<(), EndpointError> {
    if !(1..=MAX_RECIPIENT_DEVICES).contains(&count)
        || pickles.len() != count
        || !(1..=MAX_TEXT_BODY_BYTES).contains(&body)
    {
        return Err(EndpointError::RecipientBounds);
    }
    let mut heap = 0;
    let mut sealed = 0;
    let mut crypto = 0;
    for pickle in pickles {
        // A fresh outbound session has no receiving chains, three secret boxes
        // and at most 2 KiB of canonical JSON. No caller selects this branch.
        let (keys, json) = match pickle {
            Some(bytes) => (secret_heap(*bytes)?, serialized_json(*bytes)?),
            None => (1024, 2048),
        };
        heap = add(&[heap, keys])?;
        sealed = add(&[sealed, pickle_output(json)])?;
        // One cloned/advanced session, pickle clone and serialization scratch.
        crypto = crypto.max(add(&[2 * keys, 6 * json, FIXED_SCRATCH])?);
    }
    let common = add(&[
        history,
        routes(),
        2 * manifest(MAX_MANIFEST_DEVICES_V1),
        tree(count, mem::size_of::<PairwiseSessionRecord>()),
        heap,
        FIXED_SCRATCH,
    ])?;
    check_bytes_under(add(&[common, decoder])?, limit)?;
    // Event/Olm/HPKE/carrier framing adds <1 KiB to the literal body. Allow 24
    // frame-sized buffers for event copies, doubling encoders, content encryption
    // and the current recipient's framing/AEAD. Three exact submission copies
    // survive per recipient (result, outbox, attempt). Mutations reserve exactly
    // 7*n+16 slots before fanout. Fixed scratch covers ACK metadata/encryption,
    // collision sets, temporary mutation vectors and fixed transaction encoding.
    let frame = body + 1024;
    // One sealed original-inner capsule survives per recipient. During sealing,
    // charge four overlapping plaintext/ciphertext/output/copy allocations plus
    // allocation metadata; no change to the existing preparation ceiling.
    let capsule = add(&[
        frame,
        crate::integration_evidence::retained_inner::SEALED_OVERHEAD,
        64,
    ])?;
    check_bytes_under(
        add(&[
            common,
            product(7 * count + 16, mem::size_of::<RepositoryMutation>())?,
            product(3 * count, frame)?,
            product(count + 4, capsule)?,
            sealed,
            product(24, frame)?,
            crypto,
        ])?,
        limit,
    )
}

#[cfg(test)]
#[path = "client_send_preparation_tests.rs"]
mod tests;

#[cfg(all(
    test,
    target_os = "linux",
    feature = "native-linux-integration-evidence"
))]
#[path = "native_dm_backing_tests.rs"]
mod native_tests;
