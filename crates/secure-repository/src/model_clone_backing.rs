//! Conservative source-clone backing accounting; never aggregate memory admission.
use super::RouteFailoverBindingV1;
use std::collections::{BTreeMap, BTreeSet};
use std::mem::{align_of, size_of};

use super::{
    AttemptNonce, AttemptRecord, CarrierCallRecord, ContactConfirmationIntentV1,
    ContactConfirmationRecordV1, DeliveryAttempt, DurableOperationId, EncryptedContentRecord,
    EventCommitIntent, EventCommitRecord, FileExportIntentV1, FileExportRecordV1,
    IdentityHistoryStateRecord, IdentityStateRecord, IncomingCommitRecord, LocalOlmAccountRecord,
    OpaqueAckClaim, OpaqueStateHandle, OutboxIntent, PendingIncomingAck,
    PendingRecoveryOfferRecord, PinnedContactHistoryRecord, QueuedIncomingAck, RatchetRecord,
    ReceivedDeviceAckRecord, RecoveryCatalogRecord, RecoveryExportHistoryRecord,
    RecoveryImportHistoryResult, RepositoryContractModel, RepositoryError, RetainedInnerCapsuleV1,
    SealedState, SealedSubmission, SentEventAckContext, SentEventAckRecord, StateAeadNonce,
    StoredRouteRecordV1, TombstoneRecord,
};

const ALLOCATION_ALLOWANCE: usize = 64;
pub(super) type Bound = Result<usize, RepositoryError>;

pub(super) fn add(left: usize, right: usize) -> Bound {
    left.checked_add(right)
        .ok_or(RepositoryError::CapacityExceeded)
}
pub(super) fn multiply(left: usize, right: usize) -> Bound {
    left.checked_mul(right)
        .ok_or(RepositoryError::CapacityExceeded)
}
pub(super) fn allocation(bytes: usize) -> Bound {
    if bytes == 0 {
        Ok(0)
    } else {
        add(bytes, ALLOCATION_ALLOWANCE)
    }
}

pub(super) trait Backing {
    // Inline storage belongs to the parent container. Only owned backing here.
    fn backing(&self) -> Bound;
}
pub(super) fn fixed<T: Copy>(_: &T) {}

macro_rules! fixed_backing {
    ($($ty:ty),+ $(,)?) => { $(
        impl Backing for $ty {
            fn backing(&self) -> Bound { fixed(self); Ok(0) }
        }
    )+ };
}
fixed_backing!(
    super::CarrierRetryRecordV1,
    u8,
    OpaqueStateHandle,
    DurableOperationId,
    StateAeadNonce,
    AttemptNonce,
    OpaqueAckClaim
);

impl<T: Copy> Backing for Vec<T> {
    fn backing(&self) -> Bound {
        // Current vectors own only bytes or fixed identifiers. A future vector
        // of owned records must gain explicit recursive accounting; do not walk
        // every ciphertext byte merely to discover that Copy values own no heap.
        allocation(multiply(self.capacity(), size_of::<T>())?)
    }
}
impl<T: Backing> Backing for Option<T> {
    fn backing(&self) -> Bound {
        self.as_ref().map_or(Ok(0), Backing::backing)
    }
}
impl<T: Backing> Backing for Box<T> {
    fn backing(&self) -> Bound {
        add(allocation(size_of::<T>())?, self.as_ref().backing()?)
    }
}

// Reviewed Rust BTree layout: 11 key/value slots, 12 child edges, parent
// pointer, two u16 fields and alignment padding. Stable trees have >=5 keys
// per nonroot node. Count a possible empty root, and charge every node as
// internal. This is a backing estimate, not allocator/RSS accounting. Review
// again when the standard-library implementation changes.
// https://doc.rust-lang.org/src/alloc/collections/btree/node.rs.html
pub(super) fn tree<K, V>(entries: usize) -> Bound {
    let slots = multiply(11, add(size_of::<K>(), size_of::<V>())?)?;
    let pointers = multiply(14, size_of::<usize>())?;
    let alignment = align_of::<K>()
        .max(align_of::<V>())
        .max(align_of::<usize>());
    let node = allocation(add(add(slots, pointers)?, multiply(4, alignment)?)?)?;
    multiply(add(1, entries / 5)?, node)
}
impl<K: Copy, V: Backing> Backing for BTreeMap<K, V> {
    fn backing(&self) -> Bound {
        self.values()
            .try_fold(tree::<K, V>(self.len())?, |total, item| {
                add(total, item.backing()?)
            })
    }
}
impl<K: Copy> Backing for BTreeSet<K> {
    fn backing(&self) -> Bound {
        tree::<K, ()>(self.len())
    }
}
impl Backing for SealedState {
    fn backing(&self) -> Bound {
        let Self(bytes) = self;
        bytes.backing()
    }
}
impl Backing for SealedSubmission {
    fn backing(&self) -> Bound {
        // Carrier API owns exactly one private Vec, constructed from to_vec()
        // and cloned without mutation/capacity injection. All other fields are
        // fixed-size. Re-review if that external representation changes.
        allocation(self.ciphertext().len())
    }
}

// Exhaustive field patterns force every added field to be classified. Fixed
// fields must remain Copy: an owned buffer cannot silently escape accounting.
macro_rules! record_backing {
    ($ty:ident, fixed [$($fixed:ident),*], owned [$($owned:ident),*]) => {
        impl $crate::model_clone_backing::Backing for $ty {
            fn backing(&self) -> $crate::model_clone_backing::Bound {
                let Self { $($fixed,)* $($owned,)* } = self;
                $($crate::model_clone_backing::fixed($fixed);)*
                let bytes = 0;
                $(let bytes = $crate::model_clone_backing::add(bytes, $owned.backing()?)?;)*
                Ok(bytes)
            }
        }
    };
}

pub(super) use record_backing;

record_backing!(RetainedInnerCapsuleV1, fixed [event, operation, nonce], owned [sealed]);

record_backing!(RouteFailoverBindingV1, fixed [event,operation,sequence,nonce], owned [sealed]);

use super::PendingContactRevocationV1;
record_backing!(PendingContactRevocationV1, fixed [operation, receipt, nonce], owned [sealed]);

record_backing!(RepositoryContractModel,
fixed [profile, generation, writer_epoch, store_tip],
owned [
    content,
    ratchets,
    replay_claims,
    event_commits,
    event_content_claims,
    event_operation_claims,
    incoming_commits,
    incoming_content_claims,
    queued_incoming_acks,
    sent_event_ack_contexts,
    received_device_acks,
    prekey_claims,
    state_aead_nonces,
    outbox,
    attempts,
    carrier_calls,
    carrier_retries,
    file_export_intents,
    contact_confirmations,
    contact_invite_commitments,
    pending_contact_revocations,
    route_failovers,
    retained_inner,
    stored_routes,
    used_nonces,
    ack_claims,
    reassembly,
    recovery_imports,
    recovery_import_digests,
    recovery_exports,
    tombstones,
    identity_state,
    identity_history_state,
    pending_recovery_offer,
    retired_recovery_offers,
    recovery_catalog,
    recovery_export_history,
    recovery_import_history,
    pinned_contact_histories,
    recovery_object_nonces,
    local_olm_account
]);
record_backing!(EncryptedContentRecord,
    fixed [handle],
    owned [sealed_content, wrapped_content_key]);
record_backing!(RatchetRecord,
    fixed [version, state_aead_nonce, first_use_prekey_claim],
    owned [sealed_state]);
record_backing!(
    OutboxIntent,
    fixed[expected_device_acknowledgements],
    owned[submission]
);
record_backing!(DeliveryAttempt,
    fixed [operation_id, sequence, nonce],
    owned [exact_outer]);
record_backing!(AttemptRecord, fixed[state], owned[attempt]);
record_backing!(EventCommitIntent,
    fixed [replay_claim, content_handle, request_digest],
    owned [operation_ids]);
record_backing!(EventCommitRecord, fixed[commit], owned[intent]);
record_backing!(TombstoneRecord,
    fixed [target, deletion_state],
    owned [sealed_tombstone]);
record_backing!(IdentityStateRecord,
    fixed [
        identity_commitment,
        local_device_commitment,
        manifest_generation,
        manifest_digest,
        predecessor_digest,
        manifest_nonce,
        device_secrets_nonce
    ],
    owned [sealed_manifest, sealed_device_secrets]);
record_backing!(IdentityHistoryStateRecord,
    fixed [identity_commitment, current_generation, current_manifest_digest, history_digest, history_nonce],
    owned [sealed_history]);
record_backing!(RecoveryExportHistoryRecord,
    fixed [
        transfer_nonce,
        transfer_set_digest,
        selection_digest,
        successor_generation,
        successor_manifest_digest,
        successor_history_digest
    ],
    owned [sealed_transfer_set]);
record_backing!(PendingRecoveryOfferRecord,
    fixed [
        claim,
        recipient_key,
        challenge,
        target_store_commitment,
        expiry_bucket,
        target_secrets_nonce,
        wrapped_key_nonce
    ],
    owned [sealed_target_secrets, wrapped_target_secret_key]);
record_backing!(RecoveryImportHistoryResult,
    fixed [transfer_set_digest, successor_history_digest, imported_live_items, imported_tombstones],
    owned []);
record_backing!(RecoveryCatalogRecord,
    fixed [handle, metadata_nonce],
    owned [sealed_metadata]);
record_backing!(PinnedContactHistoryRecord,
    fixed [
        contact_identity_commitment,
        current_generation,
        current_manifest_digest,
        history_digest,
        history_nonce
    ],
    owned [sealed_history]);
record_backing!(LocalOlmAccountRecord,
    fixed [identity_commitment, local_device_commitment, revision, nonce],
    owned [sealed_state]);
record_backing!(PendingIncomingAck, fixed[nonce], owned[sealed_state]);
record_backing!(IncomingCommitRecord,
    fixed [
        replay_claim,
        request_digest,
        content_handle,
        ratchet_handle,
        ratchet_version,
        first_use_prekey_claim,
        local_account_revision,
        commit
    ],
    owned [pending_ack]);
record_backing!(QueuedIncomingAck,
    fixed [incoming_claim, pending_ack_nonce, ratchet_version, operation, result_nonce, commit],
    owned [sealed_result]);
record_backing!(SentEventAckContext,
    fixed [event, nonce],
    owned [sealed]);
record_backing!(SentEventAckRecord, fixed[commit], owned[context]);
record_backing!(ReceivedDeviceAckRecord,
    fixed [replay, request_digest, event, operation, device_claim, ratchet, version, result_nonce, commit],
    owned [result]);
record_backing!(StoredRouteRecordV1,
    fixed [scope, local_identity, local_device, peer_identity, epoch, commitment, nonce],
    owned [sealed]);
record_backing!(FileExportIntentV1,
    fixed [operation, source, context, authorization],
    owned [package]);
record_backing!(FileExportRecordV1, fixed[commit], owned[intent]);
record_backing!(ContactConfirmationIntentV1,
    fixed [operation, binding, nonce],
    owned [sealed]);
record_backing!(ContactConfirmationRecordV1,
    fixed [begin, terminal, phase],
    owned [intent]);
record_backing!(CarrierCallRecord,
    fixed [operation_id, sequence, revision, anchor, phase],
    owned []);

impl RepositoryContractModel {
    /// Conservatively accounts for this model's inline and owned clone backing.
    ///
    /// Traverses without cloning, encoding or allocating. Includes actual source
    /// vector capacities, nested payloads/boxes and conservative tree storage,
    /// plus 64 bytes per allocation. Source spare capacity may overcharge a clone.
    /// The tree estimate depends on the reviewed Rust standard-library layout.
    /// Allocator internals, stacks, later mutation/validation work and other
    /// simultaneously retained models are outside this bound.
    ///
    /// # Errors
    /// Arithmetic overflow returns [`RepositoryError::CapacityExceeded`].
    pub fn clone_backing_bound_v1(&self) -> Result<usize, RepositoryError> {
        add(size_of::<Self>(), self.backing()?)
    }
}

#[cfg(test)]
mod tests {
    include!("model_clone_backing_tests.rs");
}
