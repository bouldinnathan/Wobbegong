//! Fixed comparison backing; no native operation, time or trust authority.
use super::{ClientContactCandidateV1, ClientContactComparisonV1};
use crate::EndpointError;
use std::mem;
use wobbegong_secure_client_session::{
    CoreContactComparisonReservationV1, CoreContactComparisonWorkV1,
};
use wobbegong_secure_identity::{
    DeviceCredential, DeviceId, DeviceRecord, DeviceTransitionV3, InviteDirectionV1,
    MAX_MANIFEST_DEVICES_V1, TransitionAction,
};
#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
use wobbegong_secure_identity_wire::device_bound::MAX_IDENTITY_HISTORY_BYTES_V2;
use wobbegong_secure_identity_wire::device_bound::{
    CanonicalIdentityHistoryV2, MAX_DEVICE_TRANSITION_BYTES_V3, MAX_IDENTITY_HISTORY_TRANSITIONS_V2,
};

const MAX_CANONICAL_HISTORY_BACKING: usize =
    1024 + MAX_IDENTITY_HISTORY_TRANSITIONS_V2 * MAX_DEVICE_TRANSITION_BYTES_V3;

// Conservative accounting for bounded BTreeMap nodes, including spare key/value
// slots, edges and allocation metadata. This is a backing-accounting model, not
// a process-RSS or allocator-internal bound. The fixed adapter refuses if these
// concrete type sizes plus its future exceed the original reservation.
// Reviewed against Rust 1.98.1 commit 48a229cea: 11 slots, at least 5 keys
// per nonroot node, at most 12 edges. At 64 records the modeled tree backing
// is below this allowance; the platform assumption needs review on toolchain
// changes. See the matching batch in TESTING.md for the primary source.
fn manifest_backing(records: usize) -> usize {
    4096 + 2 * records * (mem::size_of::<DeviceId>() + mem::size_of::<DeviceRecord>() + 64)
}

#[cfg(test)]
#[test]
fn manifest_allowance_covers_reviewed_node_occupancy_and_alignment() {
    // Pad the complete internal-node layout to 32 bytes, plus 64 allocation
    // metadata bytes per node, even though most nodes are smaller leaves.
    let node = (11 * (mem::size_of::<DeviceId>() + mem::size_of::<DeviceRecord>())
        + 13 * mem::size_of::<usize>()
        + 4)
    .next_multiple_of(32)
        + 64;
    for records in 1..=MAX_MANIFEST_DEVICES_V1 {
        let nodes = 1 + (records - 1) / 5;
        assert!(nodes * node <= manifest_backing(records));
    }
}

fn histories_bound() -> usize {
    // Candidate plus one decoded native history at a time: local history is
    // explicitly dropped before opening a prior pin. Replay uses a 1-KiB
    // canonical chunk, not another full encoding or cloned transition vector.
    2 * MAX_IDENTITY_HISTORY_TRANSITIONS_V2 * mem::size_of::<DeviceTransitionV3>()
        // Enroll actions own boxed credentials. At most 63 validated enrolls
        // plus one failing decode can coexist; revocation never removes records.
        + 2 * MAX_MANIFEST_DEVICES_V1 * (mem::size_of::<DeviceCredential>() + 64)
        + 4 * manifest_backing(1)
        + 4 * mem::size_of::<CanonicalIdentityHistoryV2>()
        + mem::size_of::<ClientContactCandidateV1>()
        + mem::size_of::<ClientContactComparisonV1>()
        + super::MAX_CONTACT_INVITE_BYTES_V1
}

pub(crate) fn retained_and_parser_bound() -> usize {
    // Replay: candidate bytes + decrypted bytes, four predecessor/successor
    // maps, bounded hash/crypto/chunk scratch. Final copy: three full byte
    // buffers but only two complete maps; all replay/hash scratch has died.
    // open_history drops its decrypted buffer before hashing metadata again.
    let replay = 2 * MAX_CANONICAL_HISTORY_BACKING
        + 4 * manifest_backing(MAX_MANIFEST_DEVICES_V1)
        + 64 * 1024;
    let final_copy = 3 * MAX_CANONICAL_HISTORY_BACKING
        + 2 * manifest_backing(MAX_MANIFEST_DEVICES_V1)
        + 8 * 1024;
    histories_bound() + replay.max(final_copy)
}

fn retained_history_backing(history: &CanonicalIdentityHistoryV2) -> Option<usize> {
    let enrollments = history
        .transitions()
        .iter()
        .filter(|transition| matches!(transition.action(), TransitionAction::Enroll(_)))
        .count();
    let transition_bytes = history
        .transitions()
        .len()
        .checked_mul(mem::size_of::<DeviceTransitionV3>())?;
    let credential_bytes = enrollments.checked_mul(mem::size_of::<DeviceCredential>() + 64)?;
    // These are completed immutable trees, not parser/replay scratch. Count
    // their full node allocation bound, including spare slots and edges.
    let manifest_bytes = retained_manifest_backing(history.genesis_manifest().devices().len())
        .checked_add(retained_manifest_backing(
            history.current_manifest().manifest().devices().len(),
        ))?;
    transition_bytes
        .checked_add(credential_bytes)?
        .checked_add(manifest_bytes)?
        .checked_add(history.as_bytes().len())?
        // One allocation header each for the transition and canonical-byte Vecs.
        .checked_add(2 * 64)
}

pub(in crate::integration_evidence) fn finish_preparation_bound(
    data: &ClientContactComparisonV1,
    adapter_bytes: usize,
    output_bytes: usize,
) -> Option<usize> {
    let histories = retained_history_backing(data.candidate().history())?.checked_add(
        data.previous_history()
            .map_or(Some(0), retained_history_backing)?,
    )?;
    // Both callers include the complete owner containing the comparison inline
    // in adapter_bytes (Retained during preparation, ConfirmedContact later).
    // Count its separate heap allocations here without counting that inline
    // object a second time.
    data.candidate()
        .invite_bytes()
        .len()
        .checked_add(64)?
        .checked_add(histories)?
        .checked_add(adapter_bytes)?
        .checked_add(output_bytes)
}

#[cfg(all(test, feature = "native-linux-contact-ceremony-prompt-evidence"))]
pub(in crate::integration_evidence) fn maximum_finish_preparation_bound(
    adapter_bytes: usize,
    output_bytes: usize,
) -> Option<usize> {
    let enrollments = MAX_MANIFEST_DEVICES_V1.checked_sub(1)?;
    let valid_history_bytes = 1024usize
        .checked_add(enrollments.checked_mul(MAX_DEVICE_TRANSITION_BYTES_V3)?)?
        .checked_add((MAX_IDENTITY_HISTORY_TRANSITIONS_V2 - enrollments).checked_mul(384)?)?;
    let one = retained_history_backing_for(
        MAX_IDENTITY_HISTORY_TRANSITIONS_V2,
        enrollments,
        1,
        MAX_MANIFEST_DEVICES_V1,
        valid_history_bytes,
    )?;
    // Match finish_preparation_bound: adapter_bytes includes the inline owner.
    super::MAX_CONTACT_INVITE_BYTES_V1
        .checked_add(64)?
        .checked_add(one.checked_mul(2)?)?
        .checked_add(adapter_bytes)?
        .checked_add(output_bytes)
}

#[cfg(all(test, feature = "native-linux-contact-ceremony-prompt-evidence"))]
fn retained_history_backing_for(
    transitions: usize,
    enrollments: usize,
    genesis_devices: usize,
    current_devices: usize,
    canonical_bytes: usize,
) -> Option<usize> {
    transitions
        .checked_mul(mem::size_of::<DeviceTransitionV3>())?
        .checked_add(enrollments.checked_mul(mem::size_of::<DeviceCredential>() + 64)?)?
        .checked_add(retained_manifest_backing(genesis_devices))?
        .checked_add(retained_manifest_backing(current_devices))?
        .checked_add(canonical_bytes)?
        .checked_add(2 * 64)
}

pub(crate) fn finish_preparation(
    core: &mut CoreContactComparisonReservationV1,
    data: &mut ClientContactComparisonV1,
    adapter_bytes: usize,
) -> Result<(), EndpointError> {
    // Actual native response only: two complete canonical histories survive;
    // replay, decrypted plaintext and the completed operation future have died.
    if finish_preparation_bound(data, adapter_bytes, core.output_backing_limit())
        .is_none_or(|bytes| bytes > core.retained_backing_limit())
    {
        #[cfg(test)]
        eprintln!("native-contact-backing-refusal=retained-bound");
        return Err(EndpointError::EnvelopeBounds);
    }
    let Some(charge) = data.candidate.data_charge.as_mut() else {
        #[cfg(test)]
        eprintln!("native-contact-backing-refusal=missing-data-charge");
        return Err(EndpointError::AuthorizationRejected);
    };
    if core.finish_preparation(charge).is_err() {
        #[cfg(test)]
        eprintln!("native-contact-backing-refusal=core-finish");
        return Err(EndpointError::AuthorizationRejected);
    }
    Ok(())
}

pub(crate) fn check_backing(
    core: &CoreContactComparisonReservationV1,
    adapter_bytes: usize,
) -> Result<(), EndpointError> {
    core.check_current()
        .map_err(|_| EndpointError::AuthorizationRejected)?;
    if retained_and_parser_bound()
        .checked_add(adapter_bytes)
        .is_none_or(|total| total > core.backing_limit())
    {
        return Err(EndpointError::EnvelopeBounds);
    }
    Ok(())
}

#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
pub(crate) fn check_confirmation_backing(
    core: &CoreContactComparisonReservationV1,
    work: &wobbegong_secure_client_session::CoreContactConfirmationWorkV1,
    data: &ClientContactComparisonV1,
    prompt: &wobbegong_secure_client_session::CoreContactPromptBackingV1,
    adapter_bytes: usize,
) -> Result<(), EndpointError> {
    work.matches_comparison(core)
        .map_err(|_| EndpointError::AuthorizationRejected)?;
    prompt
        .check_request(work)
        .map_err(|_| EndpointError::AuthorizationRejected)?;
    // The reaped prompt and its transport must be destroyed before using this
    // second phase. The same fixed charge is retained; no runtime ceiling grows.
    let candidate = data.candidate().history().as_bytes().len();
    let previous = data.previous_history().map_or(0, |h| h.as_bytes().len());
    let bytes = confirmation_phase_bound(candidate, previous, core.output_backing_limit());
    if bytes
        .checked_add(adapter_bytes)
        .is_none_or(|n| n > core.retained_backing_limit() + prompt.backing_limit())
    {
        return Err(EndpointError::EnvelopeBounds);
    }
    work.matches_comparison(core)
        .map_err(|_| EndpointError::AuthorizationRejected)?;
    prompt
        .check_request(work)
        .map_err(|_| EndpointError::AuthorizationRejected)
}

#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
fn confirmation_phase_bound(candidate: usize, previous: usize, output: usize) -> usize {
    // A single exact-capacity history ciphertext is moved into its record. The
    // repository's canonical constructor counts/hashes without a body allocation.
    // Exact AEAD comparison plaintext is no larger and dies before sealing. The
    // 8-KiB allowance covers fixed metadata/AAD, two mutation slots, count/hash
    // encoder state and original receipt/invite checks (384-byte configuration).
    // Backend role/storage allocations and crypto internals keep their separate
    // existing scopes; this is application backing, not process RSS.
    retained_confirmation_bound(candidate, previous, output)
        + MAX_IDENTITY_HISTORY_BYTES_V2
        + 1
        + 12
        + 16
        + 8 * 1024
}

#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
fn retained_confirmation_bound(candidate: usize, previous: usize, output: usize) -> usize {
    // Count retained heap allocations only. The checked adapter sizes include
    // the concrete inline comparison/history fields; parser/replay objects have
    // already died. Four retained manifest trees are two one-device genesis maps
    // and two bounded current maps, without the parser's extra temporary maps.
    2 * MAX_IDENTITY_HISTORY_TRANSITIONS_V2 * mem::size_of::<DeviceTransitionV3>()
        + 2 * MAX_MANIFEST_DEVICES_V1 * (mem::size_of::<DeviceCredential>() + 64)
        + 2 * retained_manifest_backing(1)
        + 2 * retained_manifest_backing(MAX_MANIFEST_DEVICES_V1)
        + super::MAX_CONTACT_INVITE_BYTES_V1
        + 6 * 64 // bounded Vec/allocation metadata, in addition to inline fields
        + candidate
        + previous
        + output
}

#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
pub(crate) fn check_retained_confirmation_backing(
    core: &CoreContactComparisonReservationV1,
    work: &wobbegong_secure_client_session::CoreContactConfirmationWorkV1,
    data: &ClientContactComparisonV1,
    prompt: &wobbegong_secure_client_session::CoreContactPromptBackingV1,
    adapter_bytes: usize,
) -> Result<(), EndpointError> {
    work.matches_comparison(core)
        .map_err(|_| EndpointError::AuthorizationRejected)?;
    prompt
        .check_request(work)
        .map_err(|_| EndpointError::AuthorizationRejected)?;
    let bytes = retained_confirmation_bound(
        data.candidate().history().as_bytes().len(),
        data.previous_history().map_or(0, |h| h.as_bytes().len()),
        core.output_backing_limit(),
    );
    if bytes
        .checked_add(adapter_bytes)
        .is_none_or(|n| n > core.retained_backing_limit() + prompt.retained_backing_limit())
    {
        return Err(EndpointError::EnvelopeBounds);
    }
    work.matches_comparison(core)
        .map_err(|_| EndpointError::AuthorizationRejected)?;
    prompt
        .check_request(work)
        .map_err(|_| EndpointError::AuthorizationRejected)
}

#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
pub(crate) fn reduce_retained_confirmation_backing(
    core: &CoreContactComparisonReservationV1,
    work: &wobbegong_secure_client_session::CoreContactConfirmationWorkV1,
    data: &ClientContactComparisonV1,
    prompt: &wobbegong_secure_client_session::CoreContactPromptBackingV1,
    adapter_bytes: usize,
) -> Result<(), EndpointError> {
    // Called only after destroying the mutation future and retiring its backing.
    // Keep the concrete retained adapter allowance after destroying the future;
    // use actual immutable histories rather than charging two maximum histories.
    // No data or authority is replaced, copied, truncated or released here.
    let output = core.output_backing_limit();
    let total = finish_preparation_bound(data, adapter_bytes, output)
        .ok_or(EndpointError::EnvelopeBounds)?;
    // ConfirmedContact keeps both allowances until its last Rc is destroyed;
    // its retained data drops before the prompt backing. The completed-phase
    // check already bounds this same aggregate against their sum. Account for
    // it once, keeping the independent output restrictions in the comparison.
    let credit = total
        .checked_sub(output)
        .ok_or(EndpointError::EnvelopeBounds)?
        .min(prompt.retained_backing_limit());
    let bytes = total
        .checked_sub(credit)
        .ok_or(EndpointError::EnvelopeBounds)?;
    if bytes
        .checked_add(512)
        .is_none_or(|bound| bound >= core.retained_backing_limit())
    {
        // The existing maximum retained-phase check already passed. A looser
        // actual-size estimate must not create a new refusal or release bytes.
        return Ok(());
    }
    let charge = data
        .candidate
        .data_charge
        .as_ref()
        .ok_or(EndpointError::AuthorizationRejected)?;
    prompt
        .reduce_retained_comparison_backing(work, core, charge, bytes)
        .map_err(|_| EndpointError::AuthorizationRejected)
}

fn retained_manifest_backing(records: usize) -> usize {
    // Same reviewed Rust 1.98.1 node layout/occupancy as the existing manifest
    // allowance test: include every internal-node edge, pad to 32 bytes, and
    // allow 64 allocator-metadata bytes. Even a one-key root gets a full node.
    let node = (11 * (mem::size_of::<DeviceId>() + mem::size_of::<DeviceRecord>())
        + 13 * mem::size_of::<usize>()
        + 4)
    .next_multiple_of(32)
        + 64;
    (1 + records.saturating_sub(1) / 5) * node
}

#[cfg(all(test, feature = "native-linux-contact-ceremony-prompt-evidence"))]
#[test]
fn complete_valid_history_retains_room_for_concrete_adapters_without_larger_limits() {
    // A valid genesis has one device and records are never removed: at most 63
    // transitions can enroll (552 bytes each). Other schema-25 actions carry at
    // most a device id and Boolean; 384 bytes covers their complete map, both
    // signatures, keys and maximum-width generations. The canonical history
    // header/genesis/final-tip fit in 1024 bytes. The broader 144-KiB parser cap
    // also accommodates inputs that fail membership authentication.
    let enrollments = MAX_MANIFEST_DEVICES_V1 - 1;
    let valid_bytes =
        1024 + enrollments * 552 + (MAX_IDENTITY_HISTORY_TRANSITIONS_V2 - enrollments) * 384;
    assert!(valid_bytes < MAX_IDENTITY_HISTORY_BYTES_V2);
    let peak = confirmation_phase_bound(valid_bytes, valid_bytes, 4 * 1024);
    assert!(
        peak + 64 * 1024 <= (575 * 1024 + 512 + 128 * 1024),
        "application peak {peak}"
    );
}

pub(crate) fn reserve(
    work: CoreContactComparisonWorkV1,
) -> Result<CoreContactComparisonReservationV1, EndpointError> {
    let core = work
        .reserve_comparison()
        .map_err(|_| EndpointError::AuthorizationRejected)?;
    check_backing(&core, 0)?;
    Ok(core)
}

#[cfg(all(test, feature = "native-linux-contact-ceremony-prompt-evidence"))]
#[test]
fn complete_histories_fit_postcommit_backing_without_mutation_scratch() {
    let enrollments = MAX_MANIFEST_DEVICES_V1 - 1;
    let valid_bytes =
        1024 + enrollments * 552 + (MAX_IDENTITY_HISTORY_TRANSITIONS_V2 - enrollments) * 384;
    let retained = retained_confirmation_bound(valid_bytes, valid_bytes, 4 * 1024);
    assert!(retained + 64 * 1024 <= (575 * 1024 + 512 + 32 * 1024));
}

#[cfg(all(test, feature = "native-linux-contact-ceremony-prompt-evidence"))]
#[test]
fn valid_history_and_comparison_scratch_fit_the_reduced_reservation() {
    // Each canonical transition is at most 552 bytes, and the complete
    // header/genesis/final-tip portions fit within 1024 bytes. Invalid inputs
    // still use the broader parser ceiling, but they never produce retained
    // CanonicalIdentityHistoryV2 values or reach these final-copy phases.
    assert_eq!(MAX_CANONICAL_HISTORY_BACKING, 141_784);
    const { assert!(MAX_CANONICAL_HISTORY_BACKING < MAX_IDENTITY_HISTORY_BYTES_V2) };
    assert!(retained_and_parser_bound() <= 746 * 1024);
}

pub(crate) fn prepare(
    core: &mut CoreContactComparisonReservationV1,
    direction: InviteDirectionV1,
    current_bucket: u64,
) -> Result<ClientContactCandidateV1, EndpointError> {
    check_backing(core, 0)?;
    let charge = core
        .take_data_charge()
        .map_err(|_| EndpointError::AuthorizationRejected)?;
    let candidate = core
        .with_candidate_inputs(|invite, history| {
            let mut candidate = ClientContactCandidateV1::from_canonical(invite, history)?;
            candidate.check_context(direction, current_bucket)?;
            candidate.data_charge = Some(charge);
            Ok(candidate)
        })
        .map_err(|_| EndpointError::AuthorizationRejected)??;
    Ok(candidate)
}
