//! Allocation-free record absence; never anchor authentication or mutation authority.
use super::RepositoryContractModel;

impl RepositoryContractModel {
    /// Reports whether every record, claim, index and pending operation is absent.
    ///
    /// This allocates nothing and does not encode sealed payloads. Header metadata
    /// is deliberately excluded: callers must separately check the expected
    /// profile, generation, writer/tip and native custody. An empty result is not
    /// authorization to initialize, replace or unlock a repository.
    #[must_use]
    #[allow(clippy::too_many_lines)] // Exhaustive fields: new storage must be handled explicitly.
    pub fn has_no_records(&self) -> bool {
        let Self {
            profile: _,
            generation: _,
            writer_epoch: _,
            store_tip: _,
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
            local_olm_account,
        } = self;
        content.is_empty()
            && ratchets.is_empty()
            && replay_claims.is_empty()
            && event_commits.is_empty()
            && event_content_claims.is_empty()
            && event_operation_claims.is_empty()
            && incoming_commits.is_empty()
            && incoming_content_claims.is_empty()
            && queued_incoming_acks.is_empty()
            && sent_event_ack_contexts.is_empty()
            && received_device_acks.is_empty()
            && prekey_claims.is_empty()
            && state_aead_nonces.is_empty()
            && outbox.is_empty()
            && attempts.is_empty()
            && carrier_calls.is_empty()
            && carrier_retries.is_empty()
            && file_export_intents.is_empty()
            && contact_confirmations.is_empty()
            && contact_invite_commitments.is_empty()
            && pending_contact_revocations.is_empty()
            && route_failovers.is_empty()
            && retained_inner.is_empty()
            && stored_routes.is_empty()
            && used_nonces.is_empty()
            && ack_claims.is_empty()
            && reassembly.is_empty()
            && recovery_imports.is_empty()
            && recovery_import_digests.is_empty()
            && recovery_exports.is_empty()
            && tombstones.is_empty()
            && identity_state.is_none()
            && identity_history_state.is_none()
            && pending_recovery_offer.is_none()
            && retired_recovery_offers.is_empty()
            && recovery_catalog.is_empty()
            && recovery_export_history.is_empty()
            && recovery_import_history.is_empty()
            && pinned_contact_histories.is_empty()
            && recovery_object_nonces.is_empty()
            && local_olm_account.is_none()
    }
}
