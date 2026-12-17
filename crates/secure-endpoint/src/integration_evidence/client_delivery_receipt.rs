//! Snapshot-bound receipt inventory; historical data, never live output authority.
use super::{ClientDmCommitEvidenceV1, operation_binding};
use crate::integration_evidence::{
    ClientConversationV1, EvidenceStorageKeys, client_conversation::Binding,
    device_bound_history::read_pinned_root_history, owned_dm::OwnedSender, owned_received_ack,
    sent_ack_context,
};
use crate::{ConversationId, EndpointError, EventId};
use std::fmt;
use wobbegong_carrier_api::DurableOperationId;
use wobbegong_secure_identity::{DeviceId, IdentityRoot, VerifiedContact};
use wobbegong_secure_repository::{OpaqueStateHandle, RepositoryContractModel, StoreAnchor};

/// Noncloneable scan of original recipient operations, in one exact snapshot.
/// No plaintext, route or key is retained. Only the native read wrappers advance
/// it; construction from an actual send result does not grant custody or output.
pub struct ClientDeliveryReceiptScanV1 {
    original: ClientDmCommitEvidenceV1,
    event: EventId,
    peer: IdentityRoot,
    selection: Option<(DeviceId, DurableOperationId)>,
    binding: Option<Binding>,
    conversation: ConversationId,
    anchor: Option<StoreAnchor>,
    owner: Option<(IdentityRoot, DeviceId)>,
    after: Option<OpaqueStateHandle>,
    found: u32,
    required: u32,
    complete: bool,
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub(in crate::integration_evidence) restriction: Option<std::rc::Rc<ReceiptRestriction>>,
}

/// Fixed endpoint restriction only: no public callback ingress or authentication.
#[cfg(feature = "native-linux-core-unlock-composition-evidence")]
pub(in crate::integration_evidence) struct ReceiptRestriction {
    remaining: Box<dyn Fn() -> Result<std::time::Duration, EndpointError>>,
    failed: std::cell::Cell<bool>,
}

#[cfg(feature = "native-linux-core-unlock-composition-evidence")]
impl ReceiptRestriction {
    pub(in crate::integration_evidence) fn new(
        remaining: impl Fn() -> Result<std::time::Duration, EndpointError> + 'static,
    ) -> Self {
        Self {
            remaining: Box::new(remaining),
            failed: std::cell::Cell::new(false),
        }
    }
    pub(in crate::integration_evidence) fn remaining(
        &self,
    ) -> Result<std::time::Duration, EndpointError> {
        if self.failed.get() {
            return Err(EndpointError::AuthorizationRejected);
        }
        match (self.remaining)() {
            Ok(remaining) if !remaining.is_zero() => Ok(remaining),
            _ => {
                self.failed.set(true);
                Err(EndpointError::AuthorizationRejected)
            }
        }
    }
}

#[cfg(feature = "native-linux-core-unlock-composition-evidence")]
pub(in crate::integration_evidence) async fn guard_receipt_read<T, E>(
    restriction: Option<std::rc::Rc<ReceiptRestriction>>,
    mut future: std::pin::Pin<&mut impl std::future::Future<Output = Result<T, E>>>,
    refused: impl Fn() -> E,
) -> Result<T, E> {
    use std::future::poll_fn;
    poll_fn(|cx| {
        if let Some(restriction) = &restriction {
            restriction.remaining().map_err(|_| refused())?;
        }
        let result = future.as_mut().poll(cx);
        if let Some(restriction) = &restriction {
            restriction.remaining().map_err(|_| refused())?;
        }
        result
    })
    .await
}

impl ClientDmCommitEvidenceV1 {
    /// Start a bounded scan for one recipient of this actual send result.
    /// The event, peer/device and conversation are checked against authenticated
    /// persisted original context on every page. No caller-selected clock.
    /// # Errors
    /// Refuses a zero event; all other bindings require a native snapshot read.
    pub fn delivery_receipt_scan_v1(
        &self,
        event: EventId,
        peer: VerifiedContact,
        device: DeviceId,
        conversation: ConversationId,
        operation: DurableOperationId,
    ) -> Result<ClientDeliveryReceiptScanV1, EndpointError> {
        self.receipt_scan(
            event,
            peer.identity_root(),
            conversation,
            Some((device, operation)),
            None,
        )
    }

    /// Scan every original recipient for an explicitly verified contact.
    /// The sealed original fanout determines the required devices, never a caller list.
    /// # Errors
    /// Refuses a zero event; all persisted bindings are checked during the read.
    pub fn delivery_receipt_scan_all_v1(
        &self,
        event: EventId,
        peer: VerifiedContact,
        conversation: ConversationId,
    ) -> Result<ClientDeliveryReceiptScanV1, EndpointError> {
        self.receipt_scan(event, peer.identity_root(), conversation, None, None)
    }

    /// Scan every original recipient using an already resolved conversation.
    /// The stored pin is reauthenticated; no fresh verification token or caller
    /// recipient list is manufactured. Only the sealed original fanout defines
    /// the required devices. A partial ACK set cannot become aggregate success.
    /// # Errors
    /// Refuses a zero event; stale/foreign conversation and original-send bindings
    /// refuse when the native snapshot is read.
    pub fn delivery_receipt_scan_for_conversation_v1(
        &self,
        event: EventId,
        conversation: &ClientConversationV1,
    ) -> Result<ClientDeliveryReceiptScanV1, EndpointError> {
        self.receipt_scan(
            event,
            conversation.peer_identity(),
            conversation.conversation_id(),
            None,
            Some(conversation.binding),
        )
    }

    fn receipt_scan(
        &self,
        event: EventId,
        peer: IdentityRoot,
        conversation: ConversationId,
        selection: Option<(DeviceId, DurableOperationId)>,
        binding: Option<Binding>,
    ) -> Result<ClientDeliveryReceiptScanV1, EndpointError> {
        if event.to_bytes() == [0; 32] {
            return Err(EndpointError::AuthorizationRejected);
        }
        Ok(ClientDeliveryReceiptScanV1 {
            original: Self {
                commit: self.commit,
                content_handle: self.content_handle,
                canonical_event_digest: self.canonical_event_digest,
                recipient_count: self.recipient_count,
                recipient_operations: self.recipient_operations,
            },
            event,
            peer,
            selection,
            binding,
            conversation,
            anchor: None,
            owner: None,
            after: None,
            found: 0,
            required: 0,
            complete: false,
            #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
            restriction: None,
        })
    }
}

impl ClientDeliveryReceiptScanV1 {
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    fn check_restriction(&self) -> Result<(), EndpointError> {
        if let Some(restriction) = &self.restriction {
            restriction.remaining()?;
        }
        Ok(())
    }
    /// None while scanning; otherwise whether every selected original recipient
    /// had an authenticated ACK in this historical snapshot. The single-device
    /// constructor selects one; the conversation constructor selects the complete
    /// original fanout. False never means offline or failed delivery. No live lease.
    #[must_use]
    pub const fn authenticated_receipt(&self) -> Option<bool> {
        if self.complete {
            Some(self.required != 0 && self.found == self.required)
        } else {
            None
        }
    }

    /// Complete authenticated/required recipient counts, or None during scanning.
    /// These historical counts grant no live custody or GUI output authority.
    #[must_use]
    pub const fn authenticated_recipient_counts(&self) -> Option<(u32, u32)> {
        if self.complete {
            Some((self.found.count_ones(), self.required.count_ones()))
        } else {
            None
        }
    }

    /// Read completed historical counts while the original send remains live.
    /// Only the fixed original-send entry attaches the required restriction.
    /// Counts describe this scan's snapshot, not newer network activity, and
    /// grant no client publication or renewed lifetime. Output still requires
    /// the original operation's checked publication and disposal machinery.
    /// # Errors
    /// Incomplete/unbound scan, expired or revoked original send, or any prior
    /// restriction failure. Historical accessors remain explicitly historical.
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub fn current_recipient_counts(&self) -> Result<(u32, u32), EndpointError> {
        let restriction = self
            .restriction
            .as_ref()
            .ok_or(EndpointError::AuthorizationRejected)?;
        restriction.remaining()?;
        let counts = self
            .authenticated_recipient_counts()
            .filter(|(found, required)| *required != 0 && found <= required)
            .ok_or(EndpointError::AuthorizationRejected)?;
        restriction.remaining()?;
        Ok(counts)
    }

    #[cfg(any(test, feature = "native-linux-integration-evidence"))]
    pub(in crate::integration_evidence) fn read_page(
        mut self,
        model: &RepositoryContractModel,
        expected: StoreAnchor,
        owner: &OwnedSender<'_>,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<Self, EndpointError> {
        let refused = || EndpointError::AuthorizationRejected;
        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        self.check_restriction()?;
        model.verify_anchor(expected).map_err(|_| refused())?;
        let identity = (
            owner.history.current_manifest().manifest().identity_root(),
            owner.device,
        );
        if self.complete
            || self.anchor.is_some_and(|v| v != expected)
            || self.owner.is_some_and(|v| v != identity)
        {
            return Err(refused());
        }
        if let Some(binding) = self.binding {
            binding.check(model, expected, owner.history, owner.device, keys)?;
        }
        let peer = read_pinned_root_history(model, expected, self.peer, keys)?;
        let claim = sent_ack_context::event_claim(identity.0, self.event)?;
        let event = model.event_commit(claim).ok_or_else(refused)?;
        if event.contract_commit() != self.original.commit
            || event.content_handle() != self.original.content_handle
            || event.operation_ids().len() != usize::from(self.original.recipient_count)
            || operation_binding(event.operation_ids().iter().copied())
                != self.original.recipient_operations
        {
            return Err(refused());
        }
        let context =
            sent_ack_context::authenticate(model, claim, owner, &peer, self.conversation, keys)?;
        if context.event_digest != self.original.canonical_event_digest {
            return Err(refused());
        }
        let mut required = 0_u32;
        for (slot, recipient) in context.recipients.iter().enumerate() {
            if self
                .selection
                .is_none_or(|s| s == (recipient.device, recipient.operation))
            {
                if peer
                    .current_manifest()
                    .manifest()
                    .device(recipient.device)
                    .is_none_or(wobbegong_secure_identity::DeviceRecord::is_revoked)
                {
                    return Err(refused());
                }
                required |= 1_u32
                    .checked_shl(u32::try_from(slot).map_err(|_| refused())?)
                    .ok_or_else(refused)?;
            }
        }
        if required == 0 || (self.required != 0 && self.required != required) {
            return Err(refused());
        }
        self.required = required;
        let mut count = 0;
        for handle in model
            .received_device_ack_page(expected, self.after)
            .map_err(|_| refused())?
        {
            count += 1;
            self.after = Some(handle);
            let record = model.received_device_ack(handle).ok_or_else(refused)?;
            if let Some((slot, recipient)) =
                context.recipients.iter().enumerate().find(|(slot, r)| {
                    self.required & (1_u32 << slot) != 0 && r.operation == record.operation_id()
                })
            {
                let bit = 1_u32 << slot;
                if self.found & bit != 0 {
                    return Err(refused());
                }
                let target = owned_received_ack::RetainedAckTarget {
                    identity: self.peer,
                    device: recipient.device,
                    conversation: self.conversation,
                    history: &peer,
                };
                owned_received_ack::authenticate_record(
                    model,
                    owner,
                    keys,
                    target,
                    handle,
                    record,
                    recipient.operation,
                )?
                .finish(None)?;
                self.found |= bit;
            }
        }
        self.complete = count < 16;
        self.anchor = Some(expected);
        self.owner = Some(identity);
        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        self.check_restriction()?;
        Ok(self)
    }
}

impl fmt::Debug for ClientDeliveryReceiptScanV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientDeliveryReceiptScanV1([redacted])")
    }
}
