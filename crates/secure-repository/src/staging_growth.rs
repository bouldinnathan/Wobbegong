//! Typed mutation growth, deliberately counting replacements as fresh insertions.
use std::collections::{BTreeMap, BTreeSet};
use std::mem::size_of;

use super::model_clone_backing::{Bound, add, allocation, multiply, tree};
use super::{LocalOlmAccountRecord, OpaqueAckClaim, RepositoryContractModel, RepositoryMutation};

pub(super) fn possible_rows(mutations: &[RepositoryMutation]) -> Bound {
    // Each fixed mutation writes at most five entries to any ONE collection or
    // nonce scratch tree. Add every variable fanout, even for an invalid batch.
    mutations.iter().try_fold(
        multiply(5, mutations.len())?,
        |rows, mutation| match mutation {
            RepositoryMutation::RecordEventCommit(intent) => add(rows, intent.operation_ids.len()),
            RepositoryMutation::CommitRecoveryImportHistory(install) => [
                install.batch.live_content.len(),
                install.batch.tombstones.len(),
                install.batch.catalog.len(),
                install.batch.pinned_contact_histories.len(),
                install.batch.object_state_nonces.len(),
            ]
            .into_iter()
            .try_fold(rows, add),
            _ => Ok(rows),
        },
    )
}

pub(super) fn tree_growth<K, V>(current: usize, added: usize, writes: usize) -> Bound {
    if writes == 0 {
        return Ok(0);
    }
    let entries = add(current, added)?;
    // An insertion can split one node per level and create a new root. Even a
    // binary tree's bit-length height bound exceeds this BTree's height. Charge
    // two complete internal nodes per level plus two levels for root/fringe.
    // No deletion credit: temporary overlap and even later failure stay charged.
    // https://doc.rust-lang.org/src/alloc/collections/btree/node.rs.html
    let levels = usize::try_from(usize::BITS - entries.leading_zeros())
        .map_err(|_| super::RepositoryError::CapacityExceeded)?;
    let nodes = multiply(writes, multiply(2, add(levels, 2)?)?)?;
    multiply(nodes, tree::<K, V>(0)?)
}

pub(super) struct Growth<'a> {
    model: &'a RepositoryContractModel,
    rows: usize,
    largest_ack_set: usize,
}

impl<'a> Growth<'a> {
    pub(super) fn new(model: &'a RepositoryContractModel, rows: usize) -> Self {
        Self {
            model,
            rows,
            largest_ack_set: model
                .ack_claims
                .values()
                .map(BTreeSet::len)
                .max()
                .unwrap_or(0),
        }
    }
    fn map<K, V>(&self, values: &BTreeMap<K, V>, writes: usize) -> Bound {
        tree_growth::<K, V>(values.len(), self.rows, writes)
    }
    fn set<K>(&self, values: &BTreeSet<K>, writes: usize) -> Bound {
        tree_growth::<K, ()>(values.len(), self.rows, writes)
    }
    fn ack(&self) -> Bound {
        add(
            self.map(&self.model.ack_claims, 1)?,
            tree_growth::<OpaqueAckClaim, ()>(self.largest_ack_set, self.rows, 1)?,
        )
    }

    // Keep the match exhaustive: any new effect requires an allocation review.
    #[allow(clippy::too_many_lines)]
    pub(super) fn mutation(&self, mutation: &RepositoryMutation) -> Bound {
        let m = self.model;
        macro_rules! sum { ($($value:expr),+ $(,)?) => {
            [$($value?),+].into_iter().try_fold(0, add)
        }; }
        match mutation {
            RepositoryMutation::RecordRouteFailoverV1(_) => self.map(&m.route_failovers, 1),
            RepositoryMutation::RecordRetainedInnerV1(_) => self.map(&m.retained_inner, 1),
            RepositoryMutation::PublishStoredRouteV1 { prekey_claim, .. } => sum!(
                self.set(&m.replay_claims, usize::from(prekey_claim.is_some())),
                self.set(&m.state_aead_nonces, 1),
                self.map(&m.stored_routes, 1)
            ),
            RepositoryMutation::AdvanceStoredRouteV1 { .. } => sum!(
                self.set(&m.state_aead_nonces, 1),
                self.map(&m.stored_routes, 1)
            ),
            RepositoryMutation::BeginContactConfirmation(_) => sum!(
                self.set(&m.state_aead_nonces, 1),
                self.map(&m.contact_confirmations, 1)
            ),
            RepositoryMutation::BeginContactConfirmationWithInvite { .. } => sum!(
                self.set(&m.state_aead_nonces, 1),
                self.map(&m.contact_confirmations, 1),
                self.map(&m.contact_invite_commitments, 1)
            ),
            RepositoryMutation::ApplyContactConfirmation(apply) => {
                let writes = usize::from(apply.history.is_some());
                sum!(
                    self.set(&m.state_aead_nonces, writes),
                    self.map(&m.pinned_contact_histories, writes)
                )
            }
            RepositoryMutation::RecordFileExportIntent(_) => self.map(&m.file_export_intents, 1),
            RepositoryMutation::StageContactRevocationV1(_) => sum!(
                self.set(&m.state_aead_nonces, 1),
                self.map(&m.pending_contact_revocations, 1)
            ),
            RepositoryMutation::ReserveContactRevocationRetryV1 { .. } => {
                self.set(&m.state_aead_nonces, 1)
            }
            RepositoryMutation::RemoveContactRevocationV1 { .. } => Ok(0),
            RepositoryMutation::ReserveCarrierRetryV1(_) => self.map(&m.carrier_retries, 1),
            RepositoryMutation::BeginCarrierCall(_)
            | RepositoryMutation::CompleteCarrierCall(_) => self.map(&m.carrier_calls, 1),
            RepositoryMutation::PutEncryptedContent(_) => self.map(&m.content, 1),
            RepositoryMutation::PutRecoverableEncryptedContent { .. } => sum!(
                self.map(&m.content, 1),
                self.map(&m.recovery_object_nonces, 1)
            ),
            RepositoryMutation::AdvanceRatchet(_) => self.map(&m.ratchets, 1),
            RepositoryMutation::ClaimReplay(_) => self.set(&m.replay_claims, 1),
            RepositoryMutation::RecordEventCommit(intent) => sum!(
                self.map(&m.event_commits, 1),
                self.map(&m.event_content_claims, 1),
                self.map(&m.event_operation_claims, intent.operation_ids.len())
            ),
            RepositoryMutation::RecordSentEventAckContext(_) => {
                self.map(&m.sent_event_ack_contexts, 1)
            }
            RepositoryMutation::CommitReceivedDeviceAck(_) => sum!(
                self.set(&m.replay_claims, 1),
                self.map(&m.ratchets, 1),
                self.ack(),
                self.map(&m.received_device_acks, 1)
            ),
            RepositoryMutation::CommitIncoming(batch) => sum!(
                self.set(&m.replay_claims, 1),
                self.set(&m.prekey_claims, usize::from(batch.account.is_some())),
                allocation(multiply(
                    usize::from(batch.account.is_some()),
                    size_of::<LocalOlmAccountRecord>()
                )?),
                self.map(&m.content, 1),
                self.map(&m.recovery_object_nonces, 1),
                self.map(&m.ratchets, 1),
                self.map(&m.incoming_content_claims, 1),
                self.map(&m.incoming_commits, 1)
            ),
            RepositoryMutation::CommitIncomingAckQueue(_) => sum!(
                self.map(&m.ratchets, 1),
                self.map(&m.outbox, 1),
                self.set(&m.used_nonces, 1),
                self.map(&m.attempts, 1),
                self.map(&m.queued_incoming_acks, 1)
            ),
            RepositoryMutation::ConsumePrekey(_) => self.set(&m.prekey_claims, 1),
            RepositoryMutation::ClaimStateAeadNonce(_) => self.set(&m.state_aead_nonces, 1),
            RepositoryMutation::PutOutboxIntent(_) => self.map(&m.outbox, 1),
            RepositoryMutation::PutDeliveryAttempt(_) => {
                sum!(self.set(&m.used_nonces, 1), self.map(&m.attempts, 1))
            }
            RepositoryMutation::RecordVerifiedDeviceAck { .. } => self.ack(),
            RepositoryMutation::PutReassembly { .. } => self.map(&m.reassembly, 1),
            RepositoryMutation::RecordLegacyRecoveryImport(_) => self.set(&m.recovery_imports, 1),
            RepositoryMutation::RecordRecoveryImportExact { .. }
            | RepositoryMutation::CommitRecoveryImportIdentity(_) => {
                self.map(&m.recovery_import_digests, 1)
            }
            RepositoryMutation::RecordRecoveryExport { .. }
            | RepositoryMutation::CommitRecoveryExportIdentity(_) => {
                self.map(&m.recovery_exports, 1)
            }
            RepositoryMutation::CryptoEraseOwned { .. }
            | RepositoryMutation::ImportTombstone(_) => self.map(&m.tombstones, 1),
            RepositoryMutation::CryptoEraseRecoveredOwned { .. } => sum!(
                self.map(&m.tombstones, 1),
                self.map(&m.recovery_object_nonces, 1)
            ),
            RepositoryMutation::CommitRecoveryExportHistory(_) => {
                self.map(&m.recovery_export_history, 1)
            }
            RepositoryMutation::RetirePendingRecoveryOffer { .. } => {
                self.set(&m.retired_recovery_offers, 1)
            }
            RepositoryMutation::CommitRecoveryImportHistory(install) => sum!(
                self.map(&m.content, install.batch.live_content.len()),
                self.map(&m.tombstones, install.batch.tombstones.len()),
                self.map(&m.recovery_catalog, install.batch.catalog.len()),
                self.map(
                    &m.pinned_contact_histories,
                    install.batch.pinned_contact_histories.len()
                ),
                self.map(
                    &m.recovery_object_nonces,
                    add(
                        install.batch.live_content.len(),
                        install.batch.tombstones.len()
                    )?
                ),
                self.map(&m.recovery_import_history, 1),
                self.set(&m.retired_recovery_offers, 1)
            ),
            RepositoryMutation::PutRecoveryCatalogRecord(_) => self.map(&m.recovery_catalog, 1),
            RepositoryMutation::PutPinnedContactHistory { .. } => {
                self.map(&m.pinned_contact_histories, 1)
            }
            RepositoryMutation::AdvanceLocalOlmAccount { .. } => {
                allocation(size_of::<LocalOlmAccountRecord>())
            }
            RepositoryMutation::AbandonContactConfirmation(_)
            | RepositoryMutation::SetAttemptState { .. }
            | RepositoryMutation::SetDeletionState { .. }
            | RepositoryMutation::InitializeIdentityState(_)
            | RepositoryMutation::InitializeIdentityWithHistory { .. }
            | RepositoryMutation::AdvanceLocalIdentityHistory(_)
            | RepositoryMutation::RegisterPendingRecoveryOffer(_) => Ok(0),
        }
    }
}
