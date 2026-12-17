//! Snapshot validation/output backing; not decoding or aggregate native admission.
use std::mem::size_of;

use super::model_clone_backing::{Bound, add, allocation, multiply, tree};
use super::staging_growth::tree_growth;
use super::{OpaqueStateHandle, RepositoryContractModel};

// Every current validator scratch key fits this pair; values fit one handle
// (incoming content->claim is the largest). No scratch entry owns payloads.
type Key = (OpaqueStateHandle, u64);
type Value = OpaqueStateHandle;

pub(super) fn collection(entries: usize) -> Bound {
    if entries == 0 {
        return Ok(0);
    }
    // Include transient right-fringe nodes during insertion/bulk construction.
    let nodes = add(
        multiply(2, tree::<Key, Value>(entries)?)?,
        tree_growth::<Key, Value>(0, entries, 1)?,
    )?;
    // FromIterator collects and stable-sorts a Vec. Three geometrically bounded
    // buffers cover old/new collection storage plus sort scratch (minimum 64
    // slots dominates current small-sort requirements). Re-review with std:
    // https://doc.rust-lang.org/src/alloc/collections/btree/map.rs.html
    // https://doc.rust-lang.org/src/alloc/raw_vec/mod.rs.html
    // https://doc.rust-lang.org/src/core/slice/sort/stable/mod.rs.html
    let capacity = multiply(2, entries)?.max(64);
    add(
        nodes,
        multiply(
            3,
            allocation(multiply(capacity, size_of::<(Key, Value)>())?)?,
        )?,
    )
}

pub(super) fn validation_backing(model: &RepositoryContractModel) -> Bound {
    // State-nonce consumers come from actual owners, not the historical nonce
    // claim count. Include every attempted insert even if validation fails early.
    let nonces = [
        model.route_failovers.len(),
        model.retained_inner.len(),
        model.stored_routes.len(),
        model.contact_confirmations.len(),
        model.pending_contact_revocations.len(),
        model.ratchets.len(),
        multiply(2, usize::from(model.identity_state.is_some()))?,
        usize::from(model.identity_history_state.is_some()),
        usize::from(model.local_olm_account.is_some()),
        multiply(2, usize::from(model.pending_recovery_offer.is_some()))?,
        model.recovery_catalog.len(),
        model.recovery_export_history.len(),
        model.pinned_contact_histories.len(),
        model.recovery_object_nonces.len(),
        model.incoming_commits.len(),
        model.queued_incoming_acks.len(),
        model.sent_event_ack_contexts.len(),
        model.received_device_acks.len(),
    ]
    .into_iter()
    .try_fold(0, add)?;
    let incoming = model.incoming_commits.len();
    let queued = add(incoming, model.queued_incoming_acks.len())?;
    let received = add(
        add(queued, model.event_commits.len())?,
        model.received_device_acks.len(),
    )?;
    // Sum all 22 scratch trees, including phases that never coexist:
    // carrier (2), contact (3), pending nonce set (1), nonce consumers (1),
    // incoming (5), queued ACK (3), received ACK (4 + singleton credit set),
    // attempt sequence/nonce validation (2). File/route checks borrow state only.
    // Re-review this list whenever any model validator changes.
    [
        multiply(2, collection(model.carrier_calls.len())?)?,
        multiply(
            3,
            collection(multiply(2, model.contact_confirmations.len())?)?,
        )?,
        collection(model.contact_invite_commitments.len())?,
        collection(multiply(
            2,
            usize::from(model.pending_recovery_offer.is_some()),
        )?)?,
        collection(nonces)?,
        multiply(5, collection(incoming)?)?,
        multiply(3, collection(queued)?)?,
        multiply(4, collection(received)?)?,
        collection(usize::from(!model.received_device_acks.is_empty()))?,
        multiply(2, collection(model.attempts.len())?)?,
    ]
    .into_iter()
    .try_fold(0, add)
}

pub(super) fn encoding_bound(model: &RepositoryContractModel, length: usize) -> Bound {
    add(
        add(model.clone_backing_bound_v1()?, validation_backing(model)?)?,
        allocation(length)?,
    )
}

impl RepositoryContractModel {
    /// Estimates retained model, validation scratch and exact snapshot output.
    ///
    /// Performs an allocation-free count of the canonical field stream, then
    /// accounts for source capacities and all current validation collections,
    /// including temporary collection/sort buffers and construction fringe nodes.
    /// Validation and encoding scratch are summed even though they do not overlap.
    /// The bound is not a consistency check or permission to persist this model.
    ///
    /// Callers must separately charge any other retained model, decoding, native
    /// SQL/custody and concurrent work. Stack frames and allocator/RSS internals
    /// remain outside this requested-backing estimate.
    ///
    /// # Errors
    /// Rejects malformed field encoding, encoded-size excess or checked overflow.
    pub fn snapshot_encoding_backing_bound_v1(&self) -> Bound {
        encoding_bound(self, super::snapshot_codec::snapshot_length(self)?)
    }
}
