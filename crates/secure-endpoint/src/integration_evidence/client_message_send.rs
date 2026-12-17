//! Reauthenticate immutable compose context in the DM preparation's exact snapshot.
//! Delivery inputs remain evidence data; this does not authenticate a route bundle.
use super::{OwnedDmRequestV1, OwnedSender};
use crate::EndpointError;
use crate::integration_evidence::{
    ClientMessageDraftV1, EvidenceStorageKeys, recovery_delete::identity_commitment,
};
use wobbegong_secure_identity::DeviceRecord;
use wobbegong_secure_repository::{RepositoryContractModel, StoreAnchor};

pub(super) fn check(
    model: &RepositoryContractModel,
    expected: StoreAnchor,
    keys: &EvidenceStorageKeys<'_>,
    sender: &OwnedSender<'_>,
    draft: &ClientMessageDraftV1,
    request: &OwnedDmRequestV1<'_>,
) -> Result<(), EndpointError> {
    let context = draft.conversation();
    // First authenticate complete stored local and pinned peer histories at the
    // exact transaction anchor. A supplied VerifiedContact or metadata digest
    // alone cannot stand in for this native snapshot or the original binding.
    context
        .binding
        .check(model, expected, sender.history, sender.device, keys)?;
    let author = sender.history.current_manifest().manifest();
    let pin = model
        .pinned_contact_history(identity_commitment(context.peer_identity())?)
        .ok_or(EndpointError::AuthorizationRejected)?;
    if author.generation() != draft.author_manifest_generation()
        || author.manifest_hash() != draft.author_manifest_hash()
        || author
            .device(sender.device)
            .is_none_or(DeviceRecord::is_revoked)
        || pin.current_manifest_digest().as_bytes() != draft.peer_manifest_hash().to_bytes()
        || request.conversation != context.conversation_id()
        || request.peer != context.peer_identity()
        || request.author_generation != draft.author_manifest_generation()
        || request.body != draft.body()
    {
        return Err(EndpointError::AuthorizationRejected);
    }
    // No event, key, ratchet, entropy, transaction or result has been produced.
    // The unchanged owned-DM implementation separately validates all recipients,
    // active keys, prekeys, expiry, exact retry context and atomic persistence.
    Ok(())
}
