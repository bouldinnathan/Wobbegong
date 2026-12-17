//! Receive discovery backing before typed session decode; no send fanout limit.
use super::{
    EndpointError, EvidenceStorageKeys, MAX_SEALED_DELIVERY_BYTES, PairwiseSessionRecord,
    RepositoryContractModel, owned_dm as backing, read_ratchet_state, restored_roles,
};
use std::mem;
use wobbegong_secure_identity::MAX_MANIFEST_DEVICES_V1;
use wobbegong_secure_identity_wire::device_bound::CanonicalIdentityHistoryV2;

fn check_bytes(bytes: usize) -> Result<(), EndpointError> {
    let limit =
        restored_roles::incoming_discovery_limit().map_err(|()| EndpointError::EnvelopeBounds)?;
    if bytes > limit {
        return Err(EndpointError::EnvelopeBounds);
    }
    Ok(())
}

fn discovery_peak(
    history: usize,
    count: usize,
    pickles: &[Option<usize>],
    decoder: usize,
) -> Result<usize, EndpointError> {
    if !(1..=MAX_MANIFEST_DEVICES_V1).contains(&count) || pickles.len() != count {
        return Err(EndpointError::RecipientBounds);
    }
    let mut heap = 0;
    for pickle in pickles.iter().flatten() {
        heap = backing::add(&[heap, backing::secret_heap(*pickle)?])?;
    }
    backing::add(&[
        history,
        backing::tree(count, mem::size_of::<PairwiseSessionRecord>()),
        heap,
        decoder,
        // Path/frame/native Olm copies are bounded even for malformed input.
        16 * MAX_SEALED_DELIVERY_BYTES,
        256 * 1024,
    ])
}

pub(super) fn check(
    model: &RepositoryContractModel,
    peer: &CanonicalIdentityHistoryV2,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<(), EndpointError> {
    let recipient = peer.current_manifest().manifest();
    let count = recipient
        .devices()
        .filter(|(_, device)| !device.is_revoked())
        .count();
    if !(1..=MAX_MANIFEST_DEVICES_V1).contains(&count) {
        return Err(EndpointError::RecipientBounds);
    }
    let history = backing::history_backing(peer);
    let mut devices = [None; MAX_MANIFEST_DEVICES_V1];
    let mut pickles = [None; MAX_MANIFEST_DEVICES_V1];
    for (slot, (device, _)) in recipient
        .devices()
        .filter(|(_, d)| !d.is_revoked())
        .enumerate()
    {
        devices[slot] = Some(*device);
    }
    let mut total = 0;
    for handle in model.ratchet_handles() {
        let sealed = model
            .ratchet_state(handle)
            .ok_or(EndpointError::InvalidSessionState)?;
        total = backing::add(&[total, sealed.as_bytes().len()])?;
        if total > 16 * 1024 * 1024 {
            return Err(EndpointError::EnvelopeBounds);
        }
    }
    let mut decoder = 0;
    for handle in model.ratchet_handles() {
        let sealed = model
            .ratchet_state(handle)
            .ok_or(EndpointError::InvalidSessionState)?;
        check_bytes(backing::add(&[
            history,
            sealed.as_bytes().len(),
            256 * 1024,
        ])?)?;
        // Authenticate the bounded header without deserializing Olm. Foreign
        // records also contribute the malformed decoder peak: actual discovery
        // authenticates all records before it filters recipient membership.
        let (root, device, length) = read_ratchet_state(handle, sealed, keys, |header, pickle| {
            Ok((header.recipient_identity, header.device_id, pickle.len()))
        })?;
        decoder = decoder.max(backing::decoder_scratch(sealed.as_bytes().len(), length)?);
        check_bytes(backing::add(&[history, decoder])?)?;
        if root == recipient.identity_root()
            && let Some(slot) = devices[..count].iter().position(|d| *d == Some(device))
            && pickles[slot].replace(length).is_some()
        {
            return Err(EndpointError::InvalidSessionState);
        }
    }
    check_bytes(discovery_peak(history, count, &pickles[..count], decoder)?)
}

#[cfg(test)]
#[path = "native_incoming_backing_tests.rs"]
mod tests;
