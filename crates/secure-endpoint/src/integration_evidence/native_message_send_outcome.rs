//! Actual fixed commit evidence under the original send, through output disposal.
use super::{
    CatalogueRead, Cell, ClientDmCommitEvidenceV1, CoreUnlockIntentV1, LOST,
    LinuxClientAttachmentV1, NativeProfileCatalogueV1, NativeProfileLifecycleV1,
    NativeProfileMessageSendV1, PreparedSend, Rc, Result, TrustedDesktopWaylandV1, mem,
};
use crate::integration_evidence::client_dm_commit_evidence::{
    ClientDeliveryReceiptScanV1, ReceiptRestriction,
};
use crate::integration_evidence::owned_dm::PreparedOwnedDm;
use std::rc::Weak;
use wobbegong_secure_client_channel::{TlsChannelErrorV1, TlsOutputConstraintV1};
use wobbegong_secure_client_contract::response::{
    ApplicationDispositionV1, DeliveryStateV1, UntrustedViewV1,
};
use wobbegong_secure_client_session::{
    CoreDeliveryObservationHandoffV1, CoreDeliveryObservationWorkV1,
    CoreMessageSendOutcomeOutputFenceV1, CoreMessageSendOutcomeResourcesV1, LinuxCoreSessionV1,
};
use wobbegong_secure_repository::OpaqueStateHandle;

async fn read_retained_receipt(
    read: CatalogueRead,
    scan: ClientDeliveryReceiptScanV1,
) -> Result<ClientDeliveryReceiptScanV1> {
    read.execute_delivery_receipt(scan).await.map_err(|_| LOST)
}

const RECEIPT_OUTPUT_BACKING: usize =
    mem::size_of::<DeliveryOutput>() + mem::size_of::<TlsOutputConstraintV1>() + 512;

fn receipt_backing_bytes(closure: usize) -> usize {
    use crate::integration_evidence::{NativeFirstDeviceSessionV1, NativeRecoveredDeviceSessionV1};
    fn caller<'a, F: std::future::Future>(
        _: impl FnOnce(&'a NativeProfileMessageSendV1) -> F,
    ) -> usize {
        mem::size_of::<F>()
    }
    fn native<'a, O: 'a, F: std::future::Future>(
        _: impl FnOnce(&'a mut O, ClientDeliveryReceiptScanV1) -> F,
    ) -> usize {
        mem::size_of::<F>()
    }
    caller(NativeProfileMessageSendV1::read_delivery_receipt_v1)
        + native(NativeFirstDeviceSessionV1::read_delivery_receipt_page_v1).max(native(
            NativeRecoveredDeviceSessionV1::read_delivery_receipt_page_v1,
        ))
        + mem::size_of::<super::Request>()
        + mem::size_of::<super::Response>()
        + mem::size_of::<ReceiptRestriction>()
        + closure
        + RECEIPT_OUTPUT_BACKING
        + 4096
}

#[derive(Clone, Copy)]
pub(super) struct PreparedReceipt {
    content: OpaqueStateHandle,
    digest: [u8; 32],
    recipients: u8,
    operations: [u8; 32],
    application: ApplicationDispositionV1,
}
impl PreparedReceipt {
    pub(super) fn capture(prepared: &PreparedOwnedDm) -> Option<Self> {
        let (content, digest, recipients, applied) = prepared.client_outcome_metadata()?;
        Some(Self {
            content,
            digest,
            recipients,
            operations: prepared.client_operation_binding(),
            application: if applied {
                ApplicationDispositionV1::Applied
            } else {
                ApplicationDispositionV1::AlreadyApplied
            },
        })
    }

    fn matches(&self, outcome: &ClientDmCommitEvidenceV1) -> bool {
        outcome.content_handle() == self.content
            && outcome.canonical_event_digest() == self.digest
            && outcome.recipient_count() == self.recipients
            && outcome.recipient_operation_binding() == self.operations
    }
}
impl PreparedSend {
    pub(super) fn check_outcome(
        &self,
        outcome: &ClientDmCommitEvidenceV1,
    ) -> Result<ApplicationDispositionV1> {
        let result = (|| {
            self.check_outcome_context()?;
            let receipt = self.receipt.get().ok_or(LOST)?;
            if !receipt.matches(outcome) {
                return Err(LOST);
            }
            self.check_outcome_context()?;
            Ok(receipt.application)
        })();
        if result.is_err() {
            self.cancelled.set(true);
        }
        result
    }
}

// Weak callbacks cannot keep the original draft or actual receipt alive. Data
// drops before its resource charge; the shared original owns all worker backing.
pub(super) struct Retained {
    data: Box<Data>,
}
struct Data {
    outcome: ClientDmCommitEvidenceV1,
    original: Rc<PreparedSend>,
    read: CatalogueRead,
    recorded: Cell<bool>,
    receipt_read: std::cell::RefCell<Weak<ReceiptRestriction>>,
    resources: CoreMessageSendOutcomeResourcesV1,
}
impl Retained {
    fn delivery_state(&self, scan: &ClientDeliveryReceiptScanV1) -> Result<DeliveryStateV1> {
        self.check()?;
        if !self.data.recorded.get() {
            return Err(LOST);
        }
        let expected = self
            .data
            .receipt_read
            .try_borrow()
            .map_err(|_| LOST)?
            .upgrade()
            .ok_or(LOST)?;
        let actual = scan.restriction.as_ref().ok_or(LOST)?;
        if !Rc::ptr_eq(&expected, actual) {
            return Err(LOST);
        }
        let (found, required) = scan.current_recipient_counts().map_err(|_| LOST)?;
        if required != u32::from(self.data.outcome.recipient_count()) {
            return Err(LOST);
        }
        self.check()?;
        Ok(if found == required {
            DeliveryStateV1::RecipientAcknowledged
        } else {
            DeliveryStateV1::LocalQueued
        })
    }
    fn check(&self) -> Result<()> {
        self.data.resources.check_current().map_err(|_| LOST)?;
        self.data.original.check_outcome(&self.data.outcome)?;
        self.data.resources.check_current().map_err(|_| LOST)
    }
    fn constraint(this: &Rc<Self>) -> Result<TlsOutputConstraintV1> {
        this.check()?;
        let core = this
            .data
            .resources
            .reserve_output_fence()
            .map_err(|_| LOST)?;
        let limit = core.backing_limit();
        let output = Output {
            retained: Rc::downgrade(this),
            core,
            failed: Cell::new(false),
        };
        let check = move || output.check().map_err(|_| TlsChannelErrorV1);
        if mem::size_of_val(&check)
            + mem::size_of::<TlsOutputConstraintV1>()
            + mem::size_of::<Retained>()
            + 512
            > limit
        {
            return Err(LOST);
        }
        let constraint = TlsOutputConstraintV1::new(check);
        this.check()?;
        Ok(constraint)
    }
}
struct DeliveryOutput {
    retained: Weak<Retained>,
    scan: ClientDeliveryReceiptScanV1,
    state: DeliveryStateV1,
    failed: Cell<bool>,
}
impl DeliveryOutput {
    fn check(&self) -> Result<()> {
        if self.failed.get() {
            return Err(LOST);
        }
        let result = (|| {
            let retained = self.retained.upgrade().ok_or(LOST)?;
            if retained.delivery_state(&self.scan)? != self.state {
                return Err(LOST);
            }
            Ok(())
        })();
        self.failed.set(result.is_err());
        result
    }
}
struct Output {
    retained: Weak<Retained>,
    core: CoreMessageSendOutcomeOutputFenceV1,
    failed: Cell<bool>,
}
impl Output {
    fn check(&self) -> Result<()> {
        if self.failed.get() {
            return Err(LOST);
        }
        let result = (|| {
            self.core.check_current().map_err(|_| LOST)?;
            self.retained.upgrade().ok_or(LOST)?.check()?;
            self.core.check_current().map_err(|_| LOST)
        })();
        self.failed.set(result.is_err());
        result
    }
}
impl NativeProfileMessageSendV1 {
    /// Install the core intake for this exact already-published send operation.
    ///
    /// The binding is derived from the authenticated outcome reference held by
    /// this native owner.  A later untrusted `ObserveDelivery` request still
    /// has to name that same operation before the core will release work.
    /// This neither reads a receipt nor publishes a delivery state.
    ///
    /// # Errors
    /// Unrecorded, unpublished, stale, duplicate, foreign or retired outcomes
    /// refuse the handoff.  No caller-provided operation can establish it.
    pub fn install_delivery_observation_handoff_v1(
        &self,
        core: &mut LinuxCoreSessionV1,
    ) -> Result<CoreDeliveryObservationHandoffV1> {
        let retained = self.delivery.as_ref().ok_or(LOST)?;
        retained.check()?;
        if !retained.data.recorded.get() {
            return Err(LOST);
        }
        let handoff = retained
            .data
            .resources
            .with_outcome_reference(|operation| {
                let command = wobbegong_secure_client_contract::command::UntrustedCommandV1::ObserveDelivery {
                    operation,
                };
                let binding = retained
                    .data
                    .resources
                    .reserve_delivery_binding(&command)
                    .map_err(|_| LOST)?;
                core.install_delivery_observation_handoff(binding)
                    .map_err(|_| LOST)
            })
            .map_err(|_| LOST)??;
        retained.check()?;
        Ok(handoff)
    }

    /// Read the exact authenticated receipt named by `work` and publish only
    /// its constrained derived state to the same core request.
    ///
    /// The caller retains `work` for subsequent refresh, stop and retirement;
    /// this method deliberately does not turn a read failure into a successful
    /// completion or a new deadline.
    ///
    /// # Errors
    /// A lost request, unavailable native read, unauthenticated receipt,
    /// stale source or rejected core publication leaves no delivery output.
    pub async fn record_delivery_observation_v1(
        &self,
        core: &mut LinuxCoreSessionV1,
        work: &CoreDeliveryObservationWorkV1,
    ) -> Result<()> {
        work.remaining().map_err(|_| LOST)?;
        let read = work
            .with_command(|command| self.observe_delivery_receipt_v1(&command))
            .map_err(|_| LOST)?;
        let scan = read.await?;
        work.remaining().map_err(|_| LOST)?;
        let (delivery, output) = self.delivery_output_v1(scan)?;
        work.remaining().map_err(|_| LOST)?;
        core.record_owned_delivery_subscription(work, delivery, output)
            .map_err(|_| LOST)
    }

    /// Observe authenticated historical receipts for this exact recorded send.
    /// No caller event, recipient list, replacement draft or result is accepted.
    /// The original core and native deadlines remain mandatory through queued,
    /// executing and buffered work. The returned snapshot grants no GUI output.
    /// # Errors
    /// Missing/unrecorded outcome, concurrent read, original loss/expiry, stale
    /// snapshot or unauthenticated receipt evidence refuses the observation.
    pub fn read_delivery_receipt_v1(
        &self,
    ) -> impl std::future::Future<Output = Result<ClientDeliveryReceiptScanV1>> + use<> {
        self.receipt_read(None)
    }

    /// Read receipts for `ObserveDelivery` naming this exact published operation.
    /// Keeps the original operation reference live throughout the native read.
    /// This does not admit a core request or publish a client subscription.
    /// # Errors
    /// Wrong/unpublished/released operation, concurrent read, or original loss.
    pub fn observe_delivery_receipt_v1(
        &self,
        command: &wobbegong_secure_client_contract::command::UntrustedCommandV1<'_>,
    ) -> impl std::future::Future<Output = Result<ClientDeliveryReceiptScanV1>> + use<> {
        self.receipt_read(Some(command))
    }

    fn receipt_read(
        &self,
        command: Option<&wobbegong_secure_client_contract::command::UntrustedCommandV1<'_>>,
    ) -> impl std::future::Future<Output = Result<ClientDeliveryReceiptScanV1>> + use<> {
        let prepared = (|| {
            let retained = self.delivery.as_ref().ok_or(LOST)?;
            retained.check()?;
            if !retained.data.recorded.get() {
                return Err(LOST);
            }
            let charge = match command {
                Some(command) => retained
                    .data
                    .resources
                    .reserve_delivery_observation(command),
                None => retained.data.resources.reserve_receipt_read(),
            }
            .map_err(|_| LOST)?;
            // Bracket the core observation before its checks; later source
            // validation cannot rebase this remaining duration.
            let observed = tokio::time::Instant::now();
            let remaining = charge.remaining().map_err(|_| LOST)?;
            let limit = charge.backing_limit();
            let original = &retained.data.original;
            let source = original.origin.source()?;
            let event = original
                .work
                .try_borrow()
                .map_err(|_| LOST)?
                .with_context(source.resources, &original.charge, |event, _| Ok(*event))
                .map_err(|_| LOST)?;
            let mut scan = retained
                .data
                .outcome
                .delivery_receipt_scan_for_conversation_v1(
                    crate::EventId::from_bytes(event),
                    source.draft.conversation(),
                )
                .map_err(|_| LOST)?;
            let mut read = retained.data.read.clone();
            read.narrow_receipt_deadline(observed, remaining)
                .map_err(|_| LOST)?;
            let lifetime_owner = Rc::clone(retained);
            // The fixed private closure erases only the core reservation's type.
            // It restricts use; full persisted receipt authentication is separate.
            let check = move || {
                let refused = || crate::EndpointError::AuthorizationRejected;
                charge.remaining().map_err(|_| refused())?;
                lifetime_owner.check().map_err(|_| refused())?;
                charge.remaining().map_err(|_| refused())
            };
            if receipt_backing_bytes(mem::size_of_val(&check)) > limit {
                return Err(LOST);
            }
            let restriction = Rc::new(ReceiptRestriction::new(check));
            *retained
                .data
                .receipt_read
                .try_borrow_mut()
                .map_err(|_| LOST)? = Rc::downgrade(&restriction);
            scan.restriction = Some(restriction);
            Ok((read, scan))
        })();
        async move {
            let (read, scan) = prepared?;
            read_retained_receipt(read, scan).await
        }
    }

    /// Derive historical delivery state from this exact send's completed read.
    /// A missing ACK retains only the known local-queue fact; it says nothing
    /// about peer availability or carrier progress. This grants no GUI output.
    /// # Errors
    /// Foreign/detached/incomplete scan, changed original recipient count,
    /// unrecorded send, released operation or original lifetime loss.
    pub fn delivery_state_v1(&self, scan: &ClientDeliveryReceiptScanV1) -> Result<DeliveryStateV1> {
        self.delivery.as_ref().ok_or(LOST)?.delivery_state(scan)
    }

    /// Consume this exact completed read into its state and an output restriction.
    /// The restriction retains the charged scan until dropped and rechecks the
    /// original send on every use. It only narrows output: core subscription
    /// admission, request binding and disposal remain separately required.
    /// # Errors
    /// Foreign/incomplete/expired scan, lost original send or exceeded backing.
    pub fn delivery_output_v1(
        &self,
        scan: ClientDeliveryReceiptScanV1,
    ) -> Result<(DeliveryStateV1, TlsOutputConstraintV1)> {
        let retained = self.delivery.as_ref().ok_or(LOST)?;
        let state = retained.delivery_state(&scan)?;
        let output = DeliveryOutput {
            retained: Rc::downgrade(retained),
            scan,
            state,
            failed: Cell::new(false),
        };
        let check = move || output.check().map_err(|_| TlsChannelErrorV1);
        if mem::size_of_val(&check) + mem::size_of::<TlsOutputConstraintV1>() + 512
            > RECEIPT_OUTPUT_BACKING
        {
            return Err(LOST);
        }
        let mut constraint = TlsOutputConstraintV1::new(check);
        constraint.check_current().map_err(|_| LOST)?;
        Ok((state, constraint))
    }

    fn retain_outcome(&mut self) -> Result<()> {
        self.shared()?.check_effect()?;
        if self.delivery.is_some() || self.operation.is_some() {
            return Err(LOST);
        }
        let outcome = self.outcome.take().ok_or(LOST)?;
        let original = self.shared.as_ref().ok_or(LOST)?;
        original.check_outcome(&outcome)?;
        // The fixed result arrived and its caller future was dropped. Require
        // every queued/active worker alias to have ended before releasing its
        // preparation charge. Only fixed-size receipt/draft wrapper data remain;
        // those keep their separate original charges. No output borrows scratch.
        if Rc::strong_count(original) != 1
            || Rc::weak_count(original) != 0
            || original.phase.get() != super::Phase::Prepared
        {
            return Err(LOST);
        }
        let backing = original
            .preparation
            .try_borrow_mut()
            .map_err(|_| LOST)?
            .take()
            .ok_or(LOST)?;
        original.phase.set(super::Phase::Outcome);
        drop(backing);
        original.check_outcome(&outcome)?;
        let resources = original
            .work
            .try_borrow()
            .map_err(|_| LOST)?
            .reserve_outcome_resources()
            .map_err(|_| LOST)?;
        if mem::size_of::<Retained>() + mem::size_of::<Data>() + 512 > resources.backing_limit() {
            return Err(LOST);
        }
        let read = original.origin.source()?.read.clone();
        let retained = Rc::new(Retained {
            data: Box::new(Data {
                outcome,
                original: Rc::clone(original),
                read,
                recorded: Cell::new(false),
                receipt_read: std::cell::RefCell::new(Weak::new()),
                resources,
            }),
        });
        retained.check()?;
        self.delivery = Some(retained);
        Ok(())
    }
    fn record_with(
        &mut self,
        record: impl FnOnce(
            &CoreMessageSendOutcomeResourcesV1,
            &UntrustedViewV1<'_>,
            [TlsOutputConstraintV1; 4],
        ) -> Result<()>,
    ) -> Result<()> {
        self.retain_outcome()?;
        let retained = self.delivery.as_ref().ok_or(LOST)?;
        let application = retained
            .data
            .original
            .check_outcome(&retained.data.outcome)?;
        let constraints = [
            Retained::constraint(retained)?,
            Retained::constraint(retained)?,
            Retained::constraint(retained)?,
            Retained::constraint(retained)?,
        ];
        retained
            .data
            .resources
            .with_outcome_reference(|operation| {
                record(
                    &retained.data.resources,
                    &UntrustedViewV1::Operation {
                        operation,
                        application,
                        delivery: DeliveryStateV1::LocalQueued,
                    },
                    constraints,
                )
            })
            .map_err(|_| LOST)??;
        retained.data.recorded.set(true);
        retained.check()
    }

    /// Record only this owner's actual fixed commit under its original catalogue.
    /// Four charged restrictions retain source, ancestry, clocks and route expiry.
    /// `LocalQueued` reports local encrypted queueing, not durability or delivery.
    /// # Errors
    /// Missing/repeated result, foreign owner or original loss cancels and stops
    /// the child. Already committed effects cannot be rolled back.
    pub fn record_catalogue_completion(
        &mut self,
        catalogue: &NativeProfileCatalogueV1,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let result = (|| {
            self.shared()?.check_catalogue(catalogue, native, intent)?;
            catalogue.check(child, native, intent, desktop)?;
            self.record_with(|resources, view, constraints| {
                child
                    .record_owned_message_send_outcome(resources, view, constraints, desktop)
                    .map_err(|_| LOST)
            })?;
            catalogue.check(child, native, intent, desktop)?;
            self.shared()?.check_catalogue(catalogue, native, intent)
        })();
        if result.is_err() {
            self.cancel();
            child.request_stop();
        }
        result
    }

    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    /// Record the actual fixed commit under the original selected conversation.
    /// This publishes only `LocalQueued`; transport and reconciliation stay separate.
    /// # Errors
    /// Wrong origin, repeated result or original owner/desktop loss stops the child.
    pub fn record_selected_completion(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let result = (|| {
            self.shared()?
                .check_selected(child, native, intent, desktop)?;
            self.record_with(|resources, view, constraints| {
                child
                    .record_owned_message_send_outcome(resources, view, constraints, desktop)
                    .map_err(|_| LOST)
            })?;
            self.shared()?
                .check_selected(child, native, intent, desktop)
        })();
        if result.is_err() {
            self.cancel();
            child.request_stop();
        }
        result
    }

    /// Observe exact core collection. False permits disposal checks only.
    /// # Errors
    /// Missing/unrecorded outcome, abandoned ownership or original active loss.
    pub fn is_outcome_current(&self) -> Result<bool> {
        let retained = self.delivery.as_ref().ok_or(LOST)?;
        if !retained.data.recorded.get() {
            return Err(LOST);
        }
        retained.data.resources.is_core_current().map_err(|_| LOST)
    }
    fn disposal(&self) -> Result<&Retained> {
        let original = self.shared.as_ref().ok_or(LOST)?;
        let retained = self.delivery.as_ref().ok_or(LOST)?;
        if original.cancelled.get()
            || self.operation.is_some()
            || self.outcome.is_some()
            || !retained.data.recorded.get()
            || !Rc::ptr_eq(original, &retained.data.original)
            || Rc::strong_count(original) != 2
            || Rc::weak_count(original) != 0
            || Rc::strong_count(retained) != 1
        {
            return Err(LOST);
        }
        Ok(retained)
    }
    /// Consume a collected result only when the original worker no longer owns it.
    /// Check disposal metadata and the same native/unlock/desktop scope; retired
    /// draft bytes are never borrowed. Subsequent work requires a new draft.
    /// # Errors
    /// Premature/foreign disposal, surviving worker aliases or source loss stops
    /// the child. This consumes the owner on either success or failure.
    pub fn retire_completed(
        self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let result = (|| {
            let retained = self.disposal()?;
            let scope = retained.data.read.profile.as_ref().ok_or(LOST)?;
            scope.check_send_disposal(child, native, intent)?;
            child.check_unlock_desktop(desktop).map_err(|_| LOST)?;
            child
                .finish_owned_message_send_outcome(&retained.data.resources, desktop)
                .map_err(|_| LOST)?;
            retained.data.resources.check_finished().map_err(|_| LOST)?;
            scope.check_send_disposal(child, native, intent)?;
            child.check_unlock_desktop(desktop).map_err(|_| LOST)
        })();
        drop(self);
        if result.is_err() {
            child.request_stop();
        }
        result
    }

    #[cfg(test)]
    pub(in crate::integration_evidence) fn record_core_completion(
        &mut self,
        catalogue: &NativeProfileCatalogueV1,
        core: &mut wobbegong_secure_client_session::LinuxCoreSessionV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<()> {
        let result = (|| {
            self.shared()?.check_catalogue(catalogue, native, intent)?;
            self.record_with(|resources, view, constraints| {
                core.record_owned_message_send_outcome(resources, view, constraints)
                    .map_err(|_| LOST)
            })?;
            self.shared()?.check_catalogue(catalogue, native, intent)
        })();
        if result.is_err() {
            self.cancel();
        }
        result
    }
    #[cfg(test)]
    pub(in crate::integration_evidence) fn retire_completed_component(
        self,
        core: &mut wobbegong_secure_client_session::LinuxCoreSessionV1,
    ) -> Result<()> {
        let retained = self.disposal()?;
        core.finish_owned_message_send_outcome(&retained.data.resources)
            .map_err(|_| LOST)?;
        retained.data.resources.check_finished().map_err(|_| LOST)
    }
}

#[cfg(test)]
mod binding_tests {
    use super::*;
    use crate::integration_evidence::client_dm_commit_evidence::ClientDmCommitMetadata;
    use wobbegong_carrier_api::{
        DurableOperationId, ExactCiphertext, Expiry, Lane, OpaqueRouteHandle, SealedSubmission,
    };
    use wobbegong_secure_repository::{
        AuthenticatedStoreTip, RepositoryContractModel, RepositoryMutation, RepositoryProfile,
        RepositoryTransaction, StoreGeneration, WriterEpoch,
    };
    use wobbegong_secure_wire::{CarrierEnvelopeV1, WireProfileId, encode_v1};

    #[test]
    fn original_receipt_adapter_fits_existing_core_read_allowance() {
        // Real closure layout is also checked before allocation at invocation.
        // 1KiB conservatively exceeds its fixed Rc plus core-reservation fields.
        assert!(receipt_backing_bytes(1024) <= 32 * 1024);
    }

    // Synthetic metadata comparison only; no native custody or delivery proof.
    #[test]
    fn native_outcome_rejects_substituted_operations_with_identical_other_metadata() {
        let mut model = RepositoryContractModel::new(
            RepositoryProfile::new(1, 1).unwrap(),
            StoreGeneration::new(1).unwrap(),
            WriterEpoch::from_opaque_bytes([1; 16]).unwrap(),
            AuthenticatedStoreTip::from_opaque_bytes([2; 32]).unwrap(),
        );
        let content = OpaqueStateHandle::from_opaque_bytes([3; 32]).unwrap();
        let tx = RepositoryTransaction::new_canonical(
            model.profile(),
            model.anchor(),
            vec![RepositoryMutation::ClaimReplay(content)],
        )
        .unwrap();
        let commit = model.transact(tx).unwrap();
        let wire = encode_v1(
            &CarrierEnvelopeV1::new(
                WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
                Lane::Standard,
                10_000,
                [4; 32],
                vec![5; 64],
            )
            .unwrap(),
        )
        .unwrap();
        let make = |operations: &[u8]| {
            let submissions = operations
                .iter()
                .map(|byte| {
                    SealedSubmission::new(
                        DurableOperationId::from_opaque_bytes([*byte; 32]).unwrap(),
                        OpaqueRouteHandle::from_opaque_bytes([4; 32]).unwrap(),
                        Lane::Standard,
                        Expiry::from_unix_ms_bucket(10_000).unwrap(),
                        ExactCiphertext::from_canonical_bytes(wire.as_bytes()).unwrap(),
                    )
                    .unwrap()
                })
                .collect();
            ClientDmCommitMetadata::consume(content, [6; 32], submissions)
                .unwrap()
                .finish(commit)
        };
        let original = make(&[7, 8]);
        let expected = PreparedReceipt {
            content,
            digest: [6; 32],
            recipients: 2,
            operations: original.recipient_operation_binding(),
            application: ApplicationDispositionV1::Applied,
        };
        assert!(expected.matches(&original));
        for operations in [&[8, 7][..], &[7, 9], &[7, 7], &[7]] {
            let changed = make(operations);
            assert_eq!(changed.content_handle(), original.content_handle());
            assert_eq!(
                changed.canonical_event_digest(),
                original.canonical_event_digest()
            );
            assert_eq!(changed.contract_commit(), original.contract_commit());
            assert!(!expected.matches(&changed));
        }
    }
}
