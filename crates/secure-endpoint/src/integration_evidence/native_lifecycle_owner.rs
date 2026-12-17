//! Private fixed-role dispatch and a restricted recovered-device public facade.

use super::{
    CanonicalIdentityHistoryV2, Command, DeviceManifest, FirstDeviceUnlockStateV1,
    NativeFirstDeviceSessionV1, NativeLifecycleControllerV1, NativeLifecycleErrorV1,
    NativeLifecycleObserverV1, NativeLifecycleSubscriptionErrorV1, NativeLifecycleSubscriptionV1,
    NativeLogindErrorV1, NativeLogindGuardV1, NativeRepositoryConfig, Response,
};
use crate::integration_evidence::{NativeRecoveredDeviceSessionV1, RecoveredDeviceUnlockStateV1};
use std::fmt::{Debug, Formatter};
use std::time::Duration;
use tokio::task::LocalSet;
use wobbegong_secure_identity::{DeviceId, VerifiedContact};

// Owner kind is fixed at construction; no command can switch it or probe a
// store's encoding and retry it with more powerful account authority.
pub(super) enum Session {
    First(Box<NativeFirstDeviceSessionV1>),
    Recovered(Box<NativeRecoveredDeviceSessionV1>),
}

impl Session {
    pub(super) fn first() -> Self {
        Self::First(Box::new(NativeFirstDeviceSessionV1::locked()))
    }

    pub(super) fn recovered() -> Self {
        Self::Recovered(Box::new(NativeRecoveredDeviceSessionV1::locked()))
    }

    pub(super) fn state(&self) -> FirstDeviceUnlockStateV1 {
        match self {
            Self::First(owner) => owner.state(),
            Self::Recovered(owner) => match owner.state() {
                RecoveredDeviceUnlockStateV1::Locked => FirstDeviceUnlockStateV1::Locked,
                RecoveredDeviceUnlockStateV1::Unlocking => FirstDeviceUnlockStateV1::Unlocking,
                RecoveredDeviceUnlockStateV1::Unlocked => FirstDeviceUnlockStateV1::Unlocked,
                RecoveredDeviceUnlockStateV1::Unavailable => FirstDeviceUnlockStateV1::Unavailable,
                RecoveredDeviceUnlockStateV1::Fenced => FirstDeviceUnlockStateV1::Fenced,
            },
        }
    }

    pub(super) fn lock(&mut self) {
        match self {
            Self::First(owner) => owner.lock(),
            Self::Recovered(owner) => owner.lock(),
        }
    }

    // The ordinary command and carrier readiness checks share this exact native
    // operation. Fixed reads need not retain every other command's async frame.
    pub(super) async fn manifest(&mut self) -> Result<Response, NativeLifecycleErrorV1> {
        match self {
            Self::First(owner) => owner
                .manifest()
                .await
                .map(Response::Manifest)
                .map_err(NativeLifecycleErrorV1::Session),
            Self::Recovered(owner) => owner
                .manifest()
                .await
                .map(Response::Manifest)
                .map_err(NativeLifecycleErrorV1::RecoveredSession),
        }
    }

    async fn history(&mut self) -> Result<Response, NativeLifecycleErrorV1> {
        let history = match self {
            Self::First(owner) => owner
                .identity_history()
                .await
                .map_err(NativeLifecycleErrorV1::Session),
            Self::Recovered(owner) => owner
                .identity_history()
                .await
                .map_err(NativeLifecycleErrorV1::RecoveredSession),
        }?;
        Ok(Response::History(Box::new(history)))
    }

    pub(super) async fn execute(
        &mut self,
        command: Command,
    ) -> Result<Response, NativeLifecycleErrorV1> {
        if matches!(command, Command::Manifest) {
            return self.manifest().await;
        }
        if matches!(command, Command::History) {
            return self.history().await;
        }
        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        if let Command::CommitStoredDraft(shared) = command {
            let result = match self {
                Self::First(owner) => {
                    // End the moved temporary's scope before awaiting the checked box.
                    let operation = {
                        let operation = owner.commit_prepared_send(&shared);
                        shared
                            .check_operation_backing(
                                std::mem::size_of_val(&operation).saturating_add(
                                    NativeFirstDeviceSessionV1::dm_preparation_heap_bytes(),
                                ),
                            )
                            .map_err(|_| NativeLifecycleErrorV1::Interrupted)?;
                        Box::pin(operation)
                    };
                    operation.await.map_err(NativeLifecycleErrorV1::Session)
                }
                Self::Recovered(owner) => {
                    let operation = {
                        let operation = owner.commit_prepared_send(&shared);
                        shared
                            .check_operation_backing(
                                std::mem::size_of_val(&operation).saturating_add(
                                    NativeRecoveredDeviceSessionV1::dm_preparation_heap_bytes(),
                                ),
                            )
                            .map_err(|_| NativeLifecycleErrorV1::Interrupted)?;
                        Box::pin(operation)
                    };
                    operation
                        .await
                        .map_err(NativeLifecycleErrorV1::RecoveredSession)
                }
            }?;
            shared
                .check_effect()
                .map_err(|_| NativeLifecycleErrorV1::Interrupted)?;
            return Ok(Response::CommittedClientDm(result));
        }
        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        if let Command::PrepareChargedClientDraft(request) = command {
            return match self {
                Self::First(owner) => request.first(owner).await,
                Self::Recovered(owner) => request.recovered(owner).await,
            }
            .map(|draft| Response::ChargedClientDraft(Box::new(draft)));
        }
        #[cfg(feature = "native-linux-selected-unlock-evidence")]
        if let Command::UnlockSelected(opening) = command {
            // Each concrete restoration rejects the other role before touching
            // custody or the session. A selected request never changes its owner.
            return match self {
                Self::First(owner) => opening.restore(owner).await,
                Self::Recovered(owner) => opening.restore_recovered(owner).await,
            }
            .map(|()| Response::Done);
        }
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        if let Command::CheckContactAbandonment(entry) = command {
            return self.check_contact_abandonment(*entry).await;
        }
        #[cfg(all(
            feature = "native-linux-contact-ceremony-prompt-evidence",
            feature = "native-linux-authentication-host-evidence"
        ))]
        if let Command::AbandonConfirmedContact(confirmed) = command {
            return match self {
                Self::First(owner) => Self::abandon_first(owner, confirmed).await,
                Self::Recovered(owner) => Self::abandon_recovered(owner, confirmed).await,
            };
        }
        match self {
            Self::First(owner) => Self::execute_first(owner, command).await,
            Self::Recovered(owner) => Self::execute_recovered(owner, command).await,
        }
    }

    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    async fn check_contact_abandonment(
        &mut self,
        request: super::contact_recovery::AbandonmentRead,
    ) -> Result<Response, NativeLifecycleErrorV1> {
        let checked = match self {
            Self::First(owner) => {
                let operation = owner.check_contact_abandonment_v1(&request.entry);
                request.check_operation_backing(std::mem::size_of_val(&operation))?;
                Box::pin(operation)
                    .await
                    .map_err(NativeLifecycleErrorV1::Session)?
            }
            Self::Recovered(owner) => {
                let operation = owner.check_contact_abandonment_v1(&request.entry);
                request.check_operation_backing(std::mem::size_of_val(&operation))?;
                Box::pin(operation)
                    .await
                    .map_err(NativeLifecycleErrorV1::RecoveredSession)?
            }
        };
        Ok(Response::ContactAbandonmentChecked(Box::new(
            request.finish(checked),
        )))
    }

    #[cfg(all(
        feature = "native-linux-contact-ceremony-prompt-evidence",
        feature = "native-linux-authentication-host-evidence"
    ))]
    async fn abandon_first(
        owner: &mut NativeFirstDeviceSessionV1,
        confirmed: std::rc::Rc<super::ConfirmedAbandonment>,
    ) -> Result<Response, NativeLifecycleErrorV1> {
        let entry = {
            let operation = owner.abandon_confirmed_contact(&confirmed);
            confirmed
                .check_operation_backing(std::mem::size_of_val(&operation))
                .map_err(|_| NativeLifecycleErrorV1::Interrupted)?;
            Box::pin(operation).await
        };
        entry
            .map(|entry| {
                Response::ContactAbandonmentCommitted(Box::new(
                    super::contact_recovery::CommittedAbandonment {
                        entry,
                        original: confirmed,
                    },
                ))
            })
            .map_err(NativeLifecycleErrorV1::Session)
    }

    #[cfg(all(
        feature = "native-linux-contact-ceremony-prompt-evidence",
        feature = "native-linux-authentication-host-evidence"
    ))]
    async fn abandon_recovered(
        owner: &mut NativeRecoveredDeviceSessionV1,
        confirmed: std::rc::Rc<super::ConfirmedAbandonment>,
    ) -> Result<Response, NativeLifecycleErrorV1> {
        let entry = {
            let operation = owner.abandon_confirmed_contact(&confirmed);
            confirmed
                .check_operation_backing(std::mem::size_of_val(&operation))
                .map_err(|_| NativeLifecycleErrorV1::Interrupted)?;
            Box::pin(operation).await
        };
        entry
            .map(|entry| {
                Response::ContactAbandonmentCommitted(Box::new(
                    super::contact_recovery::CommittedAbandonment {
                        entry,
                        original: confirmed,
                    },
                ))
            })
            .map_err(NativeLifecycleErrorV1::RecoveredSession)
    }

    async fn read_first_receipt(
        owner: &mut NativeFirstDeviceSessionV1,
        scan: crate::integration_evidence::client_dm_commit_evidence::ClientDeliveryReceiptScanV1,
    ) -> Result<Response, super::NativeFirstDeviceError> {
        owner
            .read_delivery_receipt_page_v1(scan)
            .await
            .map(|scan| Response::DeliveryReceipt(Box::new(scan)))
    }

    #[allow(clippy::too_many_lines)] // Keep the lifecycle command dispatch table together.
    async fn execute_first(
        owner: &mut NativeFirstDeviceSessionV1,
        command: Command,
    ) -> Result<Response, NativeLifecycleErrorV1> {
        match command {
            Command::Create(config) => owner.create(config).await.map(Response::Initialized),
            Command::Resume(config) => owner
                .resume_initialization(config)
                .await
                .map(Response::Initialized),
            Command::Unlock(config) => owner.unlock(config).await.map(|()| Response::Done),
            Command::ResolveClientConversation(peer) => owner
                .resolve_client_conversation_v1(peer)
                .await
                .map(|value| Response::ClientConversation(Box::new(value))),
            Command::ScanOutboxDm(request) => owner
                .scan_outbox_dm_v1(&request)
                .await
                .map(|page| Response::OutboxDmPage(Box::new(page))),
            Command::ListClientConversations(request) => owner
                .list_client_conversations_v1(&request)
                .await
                .map(|value| Response::ClientConversations(Box::new(value))),
            Command::ReadDeliveryReceipt(scan) => Self::read_first_receipt(owner, *scan).await,
            Command::ReadMessagePage(request) => owner
                .read_message_page_v1(&request)
                .await
                .map(|page| Response::MessagePage(Box::new(page))),
            Command::PrepareClientMessageDraft(request) => owner
                .prepare_client_message_draft_v1(*request)
                .await
                .map(|draft| Response::ClientMessageDraft(Box::new(draft))),
            Command::PrepareDm(intent) => {
                Box::pin(owner.prepare_and_commit_dm_v1(&intent.borrow()))
                    .await
                    .map(|receipt| Response::PreparedDm(Box::new(receipt)))
            }
            Command::ReceiveDm(intent) => {
                Box::pin(owner.receive_and_commit_dm_v1(&intent.borrow()))
                    .await
                    .map(|receipt| Response::ReceivedDm(Box::new(receipt)))
            }
            Command::ReceiveAck(intent) => {
                Box::pin(owner.receive_and_commit_ack_v1(&intent.borrow()))
                    .await
                    .map(|receipt| Response::ReceivedAck(Box::new(receipt)))
            }
            Command::QueueIncomingAck(intent) => {
                Box::pin(owner.prepare_and_commit_incoming_ack_v1(&intent.borrow()))
                    .await
                    .map(|receipt| Response::QueuedIncomingAck(Box::new(receipt)))
            }
            Command::RestoreQueuedAck(claim, at) => {
                Box::pin(owner.restore_queued_ack_v1(claim, at))
                    .await
                    .map(|receipt| Response::QueuedIncomingAck(Box::new(receipt)))
            }
            Command::PinContact(intent) => Box::pin(owner.pin_contact_history_v2(&intent.borrow()))
                .await
                .map(Response::PinnedContact),
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            Command::ConfirmContact(confirmed) => {
                let operation = owner.pin_confirmed_contact(&confirmed);
                confirmed
                    .check_operation_backing(std::mem::size_of_val(&operation))
                    .map_err(|_| NativeLifecycleErrorV1::Interrupted)?;
                Box::pin(operation).await.map(Response::PinnedContact)
            }
            Command::ReadContact(contact) => Box::pin(owner.pinned_contact_history_v2(contact))
                .await
                .map(|history| Response::ContactHistory(Box::new(history))),
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            Command::ListContactJournal(request) => {
                let operation = owner.list_contact_confirmations_v1(&request.request);
                request.check_operation_backing(std::mem::size_of_val(&operation))?;
                let result = Box::pin(operation).await;
                result.map(|page| Response::ContactJournal(Box::new(request.finish(page))))
            }
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            Command::AbandonContactJournal(entry) => {
                Box::pin(owner.abandon_contact_confirmation_v1(&entry))
                    .await
                    .map(|entry| Response::ContactAbandoned(Box::new(entry)))
            }
            Command::InspectContact(query) => Box::pin(owner.prepare_client_contact_comparison_v1(
                query.candidate,
                query.direction,
                query.current_bucket,
            ))
            .await
            .map(|comparison| Response::ContactComparison(Box::new(comparison))),
            Command::IssuePrekeys(intent) => Box::pin(owner.issue_prekeys_v1(&intent))
                .await
                .map(Response::IssuedPrekeys),
            Command::IssueContactInvite(intent) => Box::pin(owner.issue_contact_invite_v1(&intent))
                .await
                .map(|invite| Response::ContactInvite(Box::new(invite))),
            Command::PrekeyInventory => Box::pin(owner.prekey_inventory_v1())
                .await
                .map(Response::PrekeyInventory),
            Command::ReviewAccountRecovery {
                current_bucket,
                offer,
            } => owner
                .review_account_only_recovery_v2(current_bucket, &offer)
                .await
                .map(Response::RecoveryAccountReview),
            #[cfg(feature = "native-device-recovery-operations")]
            Command::ReviewRecovery {
                current_bucket,
                offer,
                selection,
            } => owner
                .review_registered_recovery_v2(current_bucket, &offer, &selection)
                .await
                .map(|review| Response::RecoveryReview(Box::new(review))),
            Command::ExportRecovery {
                current_bucket,
                offer,
                selection,
            } => owner
                .export_recovery_v2(current_bucket, &offer, selection.as_ref())
                .await
                .map(|export| Response::RecoveryExport(Box::new(export))),
            _ => return Err(NativeLifecycleErrorV1::RoleDenied),
        }
        .map_err(NativeLifecycleErrorV1::Session)
    }

    async fn execute_recovered(
        owner: &mut NativeRecoveredDeviceSessionV1,
        command: Command,
    ) -> Result<Response, NativeLifecycleErrorV1> {
        match command {
            Command::Unlock(config) => owner.unlock(config).await.map(|()| Response::Done),
            Command::ResolveClientConversation(peer) => owner
                .resolve_client_conversation_v1(peer)
                .await
                .map(|value| Response::ClientConversation(Box::new(value))),
            Command::ScanOutboxDm(request) => owner
                .scan_outbox_dm_v1(&request)
                .await
                .map(|page| Response::OutboxDmPage(Box::new(page))),
            Command::ListClientConversations(request) => owner
                .list_client_conversations_v1(&request)
                .await
                .map(|value| Response::ClientConversations(Box::new(value))),
            Command::ReadDeliveryReceipt(scan) => owner
                .read_delivery_receipt_page_v1(*scan)
                .await
                .map(|scan| Response::DeliveryReceipt(Box::new(scan))),
            Command::ReadMessagePage(request) => owner
                .read_message_page_v1(&request)
                .await
                .map(|page| Response::MessagePage(Box::new(page))),
            Command::PrepareClientMessageDraft(request) => owner
                .prepare_client_message_draft_v1(*request)
                .await
                .map(|draft| Response::ClientMessageDraft(Box::new(draft))),
            Command::PrepareDm(intent) => {
                Box::pin(owner.prepare_and_commit_dm_v1(&intent.borrow()))
                    .await
                    .map(|receipt| Response::PreparedDm(Box::new(receipt)))
            }
            Command::ReceiveDm(intent) => {
                Box::pin(owner.receive_and_commit_dm_v1(&intent.borrow()))
                    .await
                    .map(|receipt| Response::ReceivedDm(Box::new(receipt)))
            }
            Command::ReceiveAck(intent) => {
                Box::pin(owner.receive_and_commit_ack_v1(&intent.borrow()))
                    .await
                    .map(|receipt| Response::ReceivedAck(Box::new(receipt)))
            }
            Command::QueueIncomingAck(intent) => {
                Box::pin(owner.prepare_and_commit_incoming_ack_v1(&intent.borrow()))
                    .await
                    .map(|receipt| Response::QueuedIncomingAck(Box::new(receipt)))
            }
            Command::RestoreQueuedAck(claim, at) => {
                Box::pin(owner.restore_queued_ack_v1(claim, at))
                    .await
                    .map(|receipt| Response::QueuedIncomingAck(Box::new(receipt)))
            }
            Command::PinContact(intent) => Box::pin(owner.pin_contact_history_v2(&intent.borrow()))
                .await
                .map(Response::PinnedContact),
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            Command::ConfirmContact(confirmed) => {
                let operation = owner.pin_confirmed_contact(&confirmed);
                confirmed
                    .check_operation_backing(std::mem::size_of_val(&operation))
                    .map_err(|_| NativeLifecycleErrorV1::Interrupted)?;
                Box::pin(operation).await.map(Response::PinnedContact)
            }
            Command::ReadContact(contact) => Box::pin(owner.pinned_contact_history_v2(contact))
                .await
                .map(|history| Response::ContactHistory(Box::new(history))),
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            Command::ListContactJournal(request) => {
                let operation = owner.list_contact_confirmations_v1(&request.request);
                request.check_operation_backing(std::mem::size_of_val(&operation))?;
                let result = Box::pin(operation).await;
                result.map(|page| Response::ContactJournal(Box::new(request.finish(page))))
            }
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            Command::AbandonContactJournal(entry) => {
                Box::pin(owner.abandon_contact_confirmation_v1(&entry))
                    .await
                    .map(|entry| Response::ContactAbandoned(Box::new(entry)))
            }
            Command::InspectContact(query) => Box::pin(owner.prepare_client_contact_comparison_v1(
                query.candidate,
                query.direction,
                query.current_bucket,
            ))
            .await
            .map(|comparison| Response::ContactComparison(Box::new(comparison))),
            Command::IssuePrekeys(intent) => Box::pin(owner.issue_prekeys_v1(&intent))
                .await
                .map(Response::IssuedPrekeys),
            Command::PrekeyInventory => Box::pin(owner.prekey_inventory_v1())
                .await
                .map(Response::PrekeyInventory),
            Command::LocalDevice => owner.local_device().await.map(Response::LocalDevice),
            // Refuse before accessing custody or touching any supplied path.
            _ => return Err(NativeLifecycleErrorV1::RoleDenied),
        }
        .map_err(NativeLifecycleErrorV1::RecoveredSession)
    }

    #[cfg(test)]
    pub(super) fn assert_cleared(&self) {
        match self {
            Self::First(owner) => {
                assert!(owner.roles.manifest().is_none());
                assert!(owner.roles.local_device().is_none());
                assert!(owner.repository.is_none());
            }
            Self::Recovered(owner) => assert!(owner.test_has_no_held_state()),
        }
    }
}

/// Lifecycle ownership of an ordinary recovered device, with no account-admin API.
///
/// Shares the first controller's bounded queue, observation revisions, epochs,
/// deadlines, response checks and view invalidations. Owner kind cannot change.
/// No create/resume/export, raw controller/session/repository, key, signer or
/// carrier getter exists. This is evidence-only and never a production permit.
/// Root-signed contact invitation issuance is also deliberately absent.
///
/// ```compile_fail,E0599
/// use wobbegong_secure_endpoint::integration_evidence::{NativeRecoveredLifecycleControllerV1, ContactInviteRequestV1};
/// async fn no_root_invite(owner: &NativeRecoveredLifecycleControllerV1, request: &ContactInviteRequestV1) {
///     owner.issue_contact_invite_v1(request).await;
/// }
/// ```
///
/// ```compile_fail,E0599
/// use wobbegong_secure_endpoint::integration_evidence::NativeRecoveredLifecycleControllerV1;
/// use wobbegong_secure_repository_linux::NativeRepositoryConfig;
/// async fn no_creation(owner: &NativeRecoveredLifecycleControllerV1, config: NativeRepositoryConfig) {
///     owner.create(config).await;
/// }
/// ```
///
/// ```compile_fail,E0599
/// use wobbegong_secure_endpoint::integration_evidence::NativeRecoveredLifecycleControllerV1;
/// use wobbegong_secure_recovery_wire::{CanonicalRecoveryOfferV1, CanonicalRecoverySelectionV1};
/// async fn no_export(owner: &NativeRecoveredLifecycleControllerV1, offer: CanonicalRecoveryOfferV1, selection: CanonicalRecoverySelectionV1) {
///     owner.export_selected_history_v2(500, offer, selection).await;
/// }
/// ```
///
/// ```compile_fail,E0616
/// use wobbegong_secure_endpoint::integration_evidence::NativeRecoveredLifecycleControllerV1;
/// fn no_raw_controller(owner: &NativeRecoveredLifecycleControllerV1) {
///     let _ = &owner.inner;
/// }
/// ```
pub struct NativeRecoveredLifecycleControllerV1 {
    pub(super) inner: NativeLifecycleControllerV1,
}

impl Debug for NativeRecoveredLifecycleControllerV1 {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("NativeRecoveredLifecycleControllerV1([redacted])")
    }
}

impl NativeRecoveredLifecycleControllerV1 {
    /// Discover bounded DM locators with the same custody and publication fences.
    /// This read grants no carrier invocation and never renews idle time.
    /// # Errors
    /// Refuses stale source/cursor, lost custody and original-deadline expiry.
    pub fn scan_outbox_dm_v1(
        &self,
        request: crate::integration_evidence::OutboxDmScanV1,
    ) -> impl std::future::Future<
        Output = Result<crate::integration_evidence::OutboxDmPageV1, NativeLifecycleErrorV1>,
    > + use<> {
        self.inner.scan_outbox_dm_v1(request)
    }

    /// Prepare a read-only candidate comparison with ordinary recovered roles.
    /// The same invocation-time source/epoch/deadline and weak ownership apply.
    /// No contact verification, pin, root/recovery operation or GUI grant occurs.
    /// # Errors
    /// Invalid candidate/context/history or unavailable/stale native custody.
    pub fn prepare_client_contact_comparison_v1(
        &self,
        candidate: crate::integration_evidence::ClientContactCandidateV1,
        direction: wobbegong_secure_identity::InviteDirectionV1,
        current_bucket: u64,
    ) -> impl std::future::Future<
        Output = Result<
            crate::integration_evidence::ClientContactComparisonV1,
            NativeLifecycleErrorV1,
        >,
    > + use<> {
        self.inner
            .prepare_client_contact_comparison_v1(candidate, direction, current_bucket)
    }

    /// Bounded persisted contact enumeration with ordinary roles and lifecycle
    /// fences. No account capability, verification token or output admission.
    /// The read borrows neither owner nor source and preserves invocation-time
    /// revision/epoch/deadline through every poll; shutdown remains possible.
    ///
    /// # Errors
    /// Refuses invalid native snapshots, pins, cursors or stale publication.
    pub fn list_client_conversations_v1(
        &self,
        request: crate::integration_evidence::ClientConversationListRequestV1,
    ) -> impl std::future::Future<
        Output = Result<
            crate::integration_evidence::ClientConversationListV1,
            NativeLifecycleErrorV1,
        >,
    > + use<> {
        self.inner.list_client_conversations_v1(request)
    }

    /// Resolve a pinned DM context with ordinary roles and lifecycle fencing.
    /// No account capability, GUI reference or private-output admission.
    ///
    /// # Errors
    /// Refuses absent pins, invalid custody and stale/cancelled publication.
    pub async fn resolve_client_conversation_v1(
        &self,
        peer: VerifiedContact,
    ) -> Result<crate::integration_evidence::ClientConversationV1, NativeLifecycleErrorV1> {
        self.inner.resolve_client_conversation_v1(peer).await
    }

    /// Bounded ordinary-role private snapshot under the same lifecycle fences.
    /// Not an account capability or GUI/private-output admission.
    /// Invocation captures source/epoch/deadline before polling, without borrowing
    /// the controller or preventing supervision and actual shutdown.
    ///
    /// # Errors
    /// Refuses invalid native projection or any stale source, epoch or deadline.
    pub fn read_message_page_v1(
        &self,
        request: crate::integration_evidence::MessagePageRequestV1,
    ) -> impl std::future::Future<
        Output = Result<crate::integration_evidence::MessagePageV1, NativeLifecycleErrorV1>,
    > + use<> {
        self.inner.read_message_page_v1(request)
    }

    /// Scan historical recipient receipts with the same single-invocation
    /// deadline, source, idle and epoch fences as the first-device controller.
    /// No output, aggregate delivery or account-authority grant is produced.
    /// # Errors
    /// Any native, snapshot, cancellation or lifecycle-boundary refusal.
    pub fn read_delivery_receipt_v1(
        &self,
        scan: crate::integration_evidence::client_dm_commit_evidence::ClientDeliveryReceiptScanV1,
    ) -> impl std::future::Future<
        Output = Result<
            crate::integration_evidence::client_dm_commit_evidence::ClientDeliveryReceiptScanV1,
            NativeLifecycleErrorV1,
        >,
    > + use<> {
        self.inner.read_delivery_receipt_v1(scan)
    }

    /// Immutable draft preparation with ordinary recovered roles and the same
    /// invocation-time lifecycle fences. No account capability or output grant.
    /// # Errors
    /// Refuses invalid conversation/history, custody or stale publication.
    pub fn prepare_client_message_draft_v1(
        &self,
        request: crate::integration_evidence::ClientMessageDraftRequestV1,
    ) -> impl std::future::Future<
        Output = Result<crate::integration_evidence::ClientMessageDraftV1, NativeLifecycleErrorV1>,
    > + use<> {
        self.inner.prepare_client_message_draft_v1(request)
    }

    /// Starts locked/unknown with a trusted manual observer, without native I/O.
    /// The caller must keep driving the `LocalSet`; observations are not bot/API input.
    /// # Errors
    /// Refuses invalid idle timeouts before allocating a task.
    pub fn start_in(
        local: &LocalSet,
        idle_timeout: Duration,
    ) -> Result<(Self, NativeLifecycleObserverV1), NativeLifecycleErrorV1> {
        let (inner, observer) = NativeLifecycleControllerV1::start_with_session(
            local,
            idle_timeout,
            Session::recovered(),
        )?;
        Ok((Self { inner }, observer))
    }

    /// Binds the same fixed caller-session login1 adapter and suspend inhibitor.
    /// Never selects a session from caller data, creates an identity or auto-unlocks.
    /// # Errors
    /// Refuses unsupported/remote sessions, uncertain sources and missing inhibitors.
    pub async fn start_logind_in(
        local: &LocalSet,
        idle_timeout: Duration,
    ) -> Result<(Self, NativeLogindGuardV1), NativeLogindErrorV1> {
        let (inner, guard) = NativeLifecycleControllerV1::start_logind_with_session(
            local,
            idle_timeout,
            Session::recovered(),
        )
        .await?;
        Ok((Self { inner }, guard))
    }

    /// Conservative content-free state, not live custody/OS or authorization proof.
    #[must_use]
    pub fn state(&self) -> RecoveredDeviceUnlockStateV1 {
        match self.inner.state() {
            FirstDeviceUnlockStateV1::Locked => RecoveredDeviceUnlockStateV1::Locked,
            FirstDeviceUnlockStateV1::Unlocking => RecoveredDeviceUnlockStateV1::Unlocking,
            FirstDeviceUnlockStateV1::Unlocked => RecoveredDeviceUnlockStateV1::Unlocked,
            FirstDeviceUnlockStateV1::Unavailable => RecoveredDeviceUnlockStateV1::Unavailable,
            FirstDeviceUnlockStateV1::Fenced => RecoveredDeviceUnlockStateV1::Fenced,
        }
    }

    /// Acknowledge local owner revocation without declaring OS state active.
    /// Same original bound, source-loss checks and receipt limitations as the
    /// first-device controller; no creation or administrative role is granted.
    /// # Errors
    /// Lost source/owner, supersession, uncertain completion or deadline expiry.
    pub async fn lock(&self) -> Result<(), NativeLifecycleErrorV1> {
        self.inner.lock().await
    }

    /// Explicitly opens existing imported state after a current active observation.
    /// # Errors
    /// Refuses stale, blocked, expired, cancelled, fenced or unavailable custody.
    pub async fn unlock(
        &self,
        config: NativeRepositoryConfig,
    ) -> Result<(), NativeLifecycleErrorV1> {
        self.inner.unlock(config).await
    }

    /// Returns the manifest only after fresh native custody and publication checks.
    /// This does not extend the idle deadline or unlock a session.
    /// # Errors
    /// Refuses stale, locked, blocked, expired or failed custody.
    pub async fn manifest(&self) -> Result<DeviceManifest, NativeLifecycleErrorV1> {
        self.inner.manifest().await
    }

    /// Prepares a sealed DM with ordinary roles and current custody/publication checks.
    /// Uses the same bounded zeroizing request queue, without admin authority,
    /// automatic unlock, idle renewal or carrier sending.
    /// # Errors
    /// Refuses stale, locked, expired, cancelled, invalid or failed-custody work;
    /// inspect retained state after interruption rather than assuming rollback.
    pub async fn prepare_and_commit_dm_v1(
        &self,
        request: &crate::integration_evidence::OwnedDmRequestV1<'_>,
    ) -> Result<crate::integration_evidence::AtomicDmEvidenceCommit, NativeLifecycleErrorV1> {
        self.inner.prepare_and_commit_dm_v1(request).await
    }

    /// Receives sealed input using ordinary roles and native custody/publication
    /// checks. The bounded fixed-command queue accepts no private key or signer.
    /// No implicit unlock, idle renewal, ACK sending or `LocalDurable` claim.
    /// # Errors
    /// Refuses locked, stale, cancelled, invalid or failed-custody work. A commit
    /// may exist after interruption; explicitly unlock and reconcile exact input.
    pub async fn receive_and_commit_dm_v1(
        &self,
        request: &crate::integration_evidence::OwnedIncomingRequestV1<'_>,
    ) -> Result<crate::integration_evidence::OwnedIncomingOutcomeV1, NativeLifecycleErrorV1> {
        self.inner.receive_and_commit_dm_v1(request).await
    }

    /// Applies a received signed ACK with ordinary device roles and current
    /// custody/publication checks. Uses the same bounded sealed-input queue;
    /// no admin role, private key, implicit unlock or idle renewal is introduced.
    /// # Errors
    /// Refuses locked, stale, cancelled, invalid or failed-custody work. A commit
    /// may exist after interruption; explicitly unlock and reconcile exact input.
    pub async fn receive_and_commit_ack_v1(
        &self,
        request: &crate::integration_evidence::OwnedReceivedAckRequestV1<'_>,
    ) -> Result<crate::integration_evidence::OwnedReceivedAckOutcomeV1, NativeLifecycleErrorV1>
    {
        self.inner.receive_and_commit_ack_v1(request).await
    }

    /// Queues an existing signed ACK with ordinary roles and native custody/
    /// publication checks. Uses only fixed private metadata, never an admin role,
    /// original carrier input, body, private key, implicit unlock or idle renewal.
    /// No dispatch, acknowledgement-of-ACK or durability claim is introduced.
    /// # Errors
    /// Refuses locked, stale, expired, cancelled or failed-custody work. A commit
    /// may exist after interruption; unlock and reconcile the exact receipt/route.
    pub async fn prepare_and_commit_incoming_ack_v1(
        &self,
        request: &crate::integration_evidence::OwnedIncomingAckRequestV1<'_>,
    ) -> Result<crate::integration_evidence::OwnedIncomingAckOutcomeV1, NativeLifecycleErrorV1>
    {
        self.inner.prepare_and_commit_incoming_ack_v1(request).await
    }

    /// Restore exact queued ACK bytes with ordinary recovered-device roles.
    /// Captures lifecycle admission at invocation and preserves the original
    /// deadline, per-poll and publication fences without borrowing this facade.
    /// Time remains caller-observed evidence. No implicit unlock, idle renewal,
    /// commit, dispatch or private-output authority is introduced.
    /// # Errors
    /// Refuses stale, locked, expired, cancelled or invalid native state.
    pub fn restore_queued_ack_v1(
        &self,
        claim: crate::integration_evidence::OpaqueStateHandle,
        at: crate::ExpiryBucket,
    ) -> impl std::future::Future<
        Output = Result<
            crate::integration_evidence::OwnedIncomingAckOutcomeV1,
            NativeLifecycleErrorV1,
        >,
    > + use<> {
        self.inner.restore_queued_ack_v1(claim, at)
    }

    /// Pins a verified peer history with ordinary roles, never account authority.
    /// Uses the same bounded queue and publication checks without idle renewal
    /// or automatic unlock; exact unchanged state returns no original receipt.
    /// # Errors
    /// Refuses stale, locked, expired, cancelled, invalid or failed-custody work.
    /// Inspect fresh authenticated state after interruption, not assumed rollback.
    pub async fn pin_contact_history_v2(
        &self,
        request: &crate::integration_evidence::OwnedContactPinRequestV1<'_>,
    ) -> Result<crate::integration_evidence::OwnedContactPinOutcomeV1, NativeLifecycleErrorV1> {
        self.inner.pin_contact_history_v2(request).await
    }

    /// Reads authenticated peer history under ordinary custody/publication checks.
    /// Does not unlock or renew idle time; invalid present state is never absence.
    /// # Errors
    /// Refuses self, stale, locked, expired, cancelled or failed-custody work.
    pub async fn pinned_contact_history_v2(
        &self,
        contact: VerifiedContact,
    ) -> Result<Option<CanonicalIdentityHistoryV2>, NativeLifecycleErrorV1> {
        self.inner.pinned_contact_history_v2(contact).await
    }

    /// Issues committed bootstrap keys with ordinary device roles and custody.
    /// Uses the bounded queue and final lifecycle checks without administrative
    /// authority, implicit unlock, idle renewal or carrier publication.
    /// # Errors
    /// Refuses locked, stale, cancelled, invalid or failed-custody work. A commit
    /// may survive interruption; fresh unlock and exact retry reconcile it.
    pub async fn issue_prekeys_v1(
        &self,
        request: &crate::integration_evidence::OwnedPrekeyIssueRequestV1,
    ) -> Result<crate::integration_evidence::OwnedPrekeyIssueOutcomeV1, NativeLifecycleErrorV1>
    {
        self.inner.issue_prekeys_v1(request).await
    }

    /// Reads authenticated retained key counts with ordinary lifecycle authority.
    /// Does not retire keys, unlock or renew idle time.
    /// # Errors
    /// Refuses locked, stale, expired, cancelled or failed-custody work.
    pub async fn prekey_inventory_v1(
        &self,
    ) -> Result<crate::integration_evidence::OwnedPrekeyInventoryV1, NativeLifecycleErrorV1> {
        self.inner.prekey_inventory_v1().await
    }

    /// Returns complete authenticated public history after fresh custody checks.
    /// # Errors
    /// Refuses stale, locked, blocked, expired or failed custody.
    pub async fn identity_history(
        &self,
    ) -> Result<CanonicalIdentityHistoryV2, NativeLifecycleErrorV1> {
        match self.inner.request(Command::History).await? {
            Response::History(history) => Ok(*history),
            _ => Err(NativeLifecycleErrorV1::Stopped),
        }
    }

    /// Returns the ordinary device ID after fresh custody and publication checks.
    /// # Errors
    /// Refuses stale, locked, blocked, expired or failed custody.
    pub async fn local_device(&self) -> Result<DeviceId, NativeLifecycleErrorV1> {
        match self.inner.request(Command::LocalDevice).await? {
            Response::LocalDevice(device) => Ok(device),
            _ => Err(NativeLifecycleErrorV1::Stopped),
        }
    }

    /// Explicit trusted user activity, never background/bot traffic or resume.
    /// # Errors
    /// Activity cannot unlock or revive an expired/stale/blocked owner.
    pub async fn user_activity(&self) -> Result<(), NativeLifecycleErrorV1> {
        self.inner.user_activity().await
    }

    /// Read-only invalidations using the existing owner-neutral view contract.
    /// Its historical state enum name conveys no first-device/admin authority.
    /// # Errors
    /// Refuses stopped owners/sources or exhausted subscription capacity.
    pub fn subscribe_state(
        &self,
    ) -> Result<NativeLifecycleSubscriptionV1, NativeLifecycleSubscriptionErrorV1> {
        self.inner.subscribe_state()
    }

    /// Cancels owned work and waits for destruction; never deletes remote state.
    pub async fn shutdown(self) {
        self.inner.shutdown().await;
    }
}
