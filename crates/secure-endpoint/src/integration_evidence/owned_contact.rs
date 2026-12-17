//! Fixed owner contact-history intent; no key, signer or raw-store ingress.

use super::device_bound_history::{
    prepare_pinned_contact_history_v2, read_optional_pinned_contact_history_v2,
};
use super::recovery_delete::identity_commitment;
use super::{
    ContractCommit, EndpointError, EvidenceStorageKeys, RepositoryContractModel,
    RepositoryTransaction, StoreAnchor,
};
#[cfg(feature = "native-linux-integration-evidence")]
use super::{
    RouteKem, contact_revocation,
    owned_revocation_outbox::{Outbox as RevocationOutbox, PendingRevocationV1},
};
use wobbegong_secure_identity::VerifiedContact;
#[cfg(feature = "native-linux-integration-evidence")]
use wobbegong_secure_identity::{DeviceId, IdentityRoot};
use wobbegong_secure_identity_wire::device_bound::CanonicalIdentityHistoryV2;

#[cfg(test)]
#[path = "owned_contact_tests.rs"]
mod tests;

/// Borrowed strong peer history and an optional exact previously observed history.
///
/// An initial pin requires no predecessor. Updating requires the authenticated
/// current history as predecessor and a strict extension. An exact already-held
/// candidate may reconcile an uncertain commit without writing; its supplied
/// predecessor must still be a complete prefix, never a fork or future history.
/// Verified roots and histories do not prove current network freshness.
pub struct OwnedContactPinRequestV1<'a> {
    contact: VerifiedContact,
    candidate: &'a CanonicalIdentityHistoryV2,
    expected: Option<&'a CanonicalIdentityHistoryV2>,
}

fn prefix(earlier: &CanonicalIdentityHistoryV2, later: &CanonicalIdentityHistoryV2) -> bool {
    earlier.genesis_manifest() == later.genesis_manifest()
        && later.transitions().get(..earlier.transitions().len()) == Some(earlier.transitions())
}

impl<'a> OwnedContactPinRequestV1<'a> {
    /// Groups bounded, already authenticated canonical histories, not authority.
    ///
    /// # Errors
    /// Refuses a different verified root, divergent predecessor or future history.
    /// Actual local custody, current pin and write CAS are checked by the owner.
    pub fn new(
        contact: VerifiedContact,
        candidate: &'a CanonicalIdentityHistoryV2,
        expected: Option<&'a CanonicalIdentityHistoryV2>,
    ) -> Result<Self, EndpointError> {
        if contact.identity_root() != candidate.current_manifest().manifest().identity_root()
            || expected.is_some_and(|history| !prefix(history, candidate))
        {
            return Err(EndpointError::AuthorizationRejected);
        }
        Ok(Self {
            contact,
            candidate,
            expected,
        })
    }
}

/// A new contact transaction or an authenticated unchanged result, never a durable
/// receipt. A journal transaction may record exact already-present state; it does
/// not fabricate a historical pin installation commit.
pub struct OwnedContactPinOutcomeV1 {
    commit: Option<ContractCommit>,
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    confirmation: Option<Box<super::contact_confirmation_intent::Receipt>>,
}

impl OwnedContactPinOutcomeV1 {
    /// `None` means authenticated exact state already existed; no write occurred.
    #[must_use]
    pub const fn contract_commit(&self) -> Option<ContractCommit> {
        self.commit
    }
    // A reconciliation writes a journal commit without installing a new pin.
    // Replaying an existing receipt performs no new application either.
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    pub(super) fn confirmation_applied(&self) -> Option<bool> {
        self.confirmation
            .as_ref()
            .map(|receipt| self.commit.is_some() && receipt.applied())
    }

    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    pub(super) fn matches_confirmation(
        &self,
        identity: super::contact_confirmation_intent::Identity,
    ) -> bool {
        self.confirmation
            .as_ref()
            .is_some_and(|receipt| receipt.matches(identity))
    }
}

pub(super) struct PreparedOwnedContactPin {
    transaction: Option<RepositoryTransaction>,
    changed: bool,
}

impl PreparedOwnedContactPin {
    pub(super) fn take_transaction(&mut self) -> Option<RepositoryTransaction> {
        self.transaction.take()
    }

    pub(super) fn finish(
        self,
        commit: Option<ContractCommit>,
    ) -> Result<OwnedContactPinOutcomeV1, EndpointError> {
        if self.transaction.is_some() || self.changed != commit.is_some() {
            return Err(EndpointError::RepositoryCommitFailure);
        }
        Ok(OwnedContactPinOutcomeV1 {
            commit,
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            confirmation: None,
        })
    }
}

pub(super) fn prepare(
    repository: &RepositoryContractModel,
    expected_anchor: StoreAnchor,
    request: &OwnedContactPinRequestV1<'_>,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<PreparedOwnedContactPin, EndpointError> {
    // Read also authenticates the local strong history, root/self binding and
    // every present pin before any idempotent shortcut or fresh encryption.
    let current = read_optional_pinned_contact_history_v2(
        repository,
        expected_anchor,
        request.contact,
        keys,
    )?;
    let digest = if let Some(current) = current {
        if current.as_bytes() == request.candidate.as_bytes() {
            return Ok(PreparedOwnedContactPin {
                transaction: None,
                changed: false,
            });
        }
        if request
            .expected
            .is_none_or(|expected| expected.as_bytes() != current.as_bytes())
        {
            return Err(EndpointError::AuthorizationRollback);
        }
        Some(
            repository
                .pinned_contact_history(identity_commitment(request.contact.identity_root())?)
                .ok_or(EndpointError::RecoveryUnavailable)?
                .history_digest(),
        )
    } else {
        if request.expected.is_some() {
            return Err(EndpointError::AuthorizationRollback);
        }
        None
    };
    let transaction = prepare_pinned_contact_history_v2(
        repository,
        expected_anchor,
        request.contact,
        request.candidate,
        digest,
        keys,
    )?;
    Ok(PreparedOwnedContactPin {
        transaction: Some(transaction),
        changed: true,
    })
}

pub(super) fn read(
    repository: &RepositoryContractModel,
    expected_anchor: StoreAnchor,
    contact: VerifiedContact,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<Option<CanonicalIdentityHistoryV2>, EndpointError> {
    read_optional_pinned_contact_history_v2(repository, expected_anchor, contact, keys)
}

// No caller reference, key or private role remains in a queued command. These
// signed histories are bounded public metadata, not plaintext message bodies.
#[cfg(feature = "native-linux-integration-evidence")]
pub(super) struct QueuedContactPin {
    contact: VerifiedContact,
    candidate: CanonicalIdentityHistoryV2,
    expected: Option<CanonicalIdentityHistoryV2>,
}

#[cfg(feature = "native-linux-integration-evidence")]
impl QueuedContactPin {
    pub(super) fn copy_request(request: &OwnedContactPinRequestV1<'_>) -> Self {
        Self {
            contact: request.contact,
            candidate: request.candidate.clone(),
            expected: request.expected.cloned(),
        }
    }

    pub(super) fn borrow(&self) -> OwnedContactPinRequestV1<'_> {
        OwnedContactPinRequestV1 {
            contact: self.contact,
            candidate: &self.candidate,
            expected: self.expected.as_ref(),
        }
    }
}

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
fn native_transaction_backing(
    transaction: Option<&RepositoryTransaction>,
) -> Result<usize, EndpointError> {
    transaction.map_or(Ok(0), |value| {
        value
            .backing_bound_v1()
            .map_err(|_| EndpointError::EnvelopeBounds)
    })
}
#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
fn native_history_backing(
    history: Option<&CanonicalIdentityHistoryV2>,
) -> Result<usize, EndpointError> {
    // Fixed wire-private history capacities; account for the Box even on absence.
    let heap = history.map_or(0, |_| super::restored_roles::contact_history_bound());
    (std::mem::size_of::<Option<CanonicalIdentityHistoryV2>>() + 64)
        .checked_add(heap)
        .ok_or(EndpointError::EnvelopeBounds)
}
#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
impl PreparedContactOperation {
    pub(super) fn native_backing_bound(&self) -> Result<usize, EndpointError> {
        let heap = match self {
            Self::Pin(value) => native_transaction_backing(value.transaction.as_ref())?,
            Self::ReceivedRevocation { pin, receipt } => {
                native_transaction_backing(pin.transaction.as_ref())?
                    .checked_add(receipt.capacity())
                    .ok_or(EndpointError::EnvelopeBounds)?
            }
            Self::Revocation(value) => native_transaction_backing(value.transaction.as_ref())?
                .checked_add(value.result.native_backing_bound()?)
                .ok_or(EndpointError::EnvelopeBounds)?,
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            Self::Confirmed(value) => value
                .native_backing_bound()?
                .checked_add(64)
                .ok_or(EndpointError::EnvelopeBounds)?,
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            Self::Journal(value) => value
                .native_backing_bound()?
                .checked_add(64)
                .ok_or(EndpointError::EnvelopeBounds)?,
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            Self::Abandon(value) => value
                .native_backing_bound()?
                .checked_add(64)
                .ok_or(EndpointError::EnvelopeBounds)?,
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            Self::CheckAbandonment(_) => {
                std::mem::size_of::<super::ContactAbandonmentCheckV1>() + 64
            }
            Self::History(value) => native_history_backing(value.as_ref().as_ref())?,
            Self::Comparison(value) => value
                .native_backing_bound()?
                .checked_add(64)
                .ok_or(EndpointError::EnvelopeBounds)?,
        };
        std::mem::size_of::<Self>()
            .checked_add(heap)
            .ok_or(EndpointError::EnvelopeBounds)
    }
}
#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
impl ContactOperationResult {
    pub(super) fn native_backing_bound(&self) -> Result<usize, EndpointError> {
        let heap = match self {
            Self::ReceivedRevocation { receipt, .. } => receipt.capacity(),
            #[cfg(feature = "native-device-recovery-quic-evidence")]
            Self::PrivateRevocationPath(result) => {
                result.backing() + std::mem::size_of_val(result.as_ref()) + 64
            }
            Self::VerifiedRevocationReceipt | Self::CancelledPendingRevocation(_) => 0,
            Self::PendingRevocations(entries) => entries
                .capacity()
                .checked_mul(std::mem::size_of::<PendingRevocationV1>())
                .ok_or(EndpointError::EnvelopeBounds)?,
            Self::Pinned(value) => {
                #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
                {
                    value.confirmation.as_ref().map_or(0, |_| {
                        std::mem::size_of::<super::contact_confirmation_intent::Receipt>() + 64
                    })
                }
                #[cfg(not(feature = "native-linux-contact-ceremony-prompt-evidence"))]
                {
                    let _ = value;
                    0
                }
            }
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            Self::Journal(value) => value
                .native_backing_bound()?
                .checked_add(64)
                .ok_or(EndpointError::EnvelopeBounds)?,
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            Self::Abandoned(_) => std::mem::size_of::<super::ContactJournalEntryV1>() + 64,
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            Self::AbandonmentChecked(_) => {
                std::mem::size_of::<super::ContactAbandonmentCheckV1>() + 64
            }
            Self::History(value) => native_history_backing(value.as_ref().as_ref())?,
            Self::RevocationNotice(bytes) => bytes.capacity(),
            Self::Comparison(value) => value
                .native_backing_bound()?
                .checked_add(64)
                .ok_or(EndpointError::EnvelopeBounds)?,
        };
        std::mem::size_of::<Self>()
            .checked_add(heap)
            .ok_or(EndpointError::EnvelopeBounds)
    }
}

#[cfg(feature = "native-linux-integration-evidence")]
pub(super) struct ContactOwner<'a> {
    pub(super) history: &'a CanonicalIdentityHistoryV2,
    pub(super) device: DeviceId,
    pub(super) route_key: &'a <RouteKem as hpke::kem::Kem>::PrivateKey,
    pub(super) authorization: &'a ed25519_dalek::SigningKey,
}

#[cfg(feature = "native-linux-integration-evidence")]
#[derive(Clone, Copy)]
pub(super) enum ContactOperation<'a> {
    Pin(&'a OwnedContactPinRequestV1<'a>),
    RevokeDevice(&'a CanonicalIdentityHistoryV2, DeviceId),
    SealRevocation {
        contact: IdentityRoot,
        recipient: DeviceId,
        lost: DeviceId,
        request_receipt: bool,
    },
    ReceiveRevocation {
        notice: &'a [u8],
        return_receipt: bool,
    },
    VerifyRevocationReceipt {
        contact: IdentityRoot,
        recipient: DeviceId,
        notice_digest: [u8; 32],
        receipt: &'a [u8],
    },
    ListPendingRevocations,
    #[cfg(all(target_os = "linux", feature = "native-device-recovery-quic-evidence"))]
    PrivateRevocationPath(super::ContactRevocationPathRequestV1<'a>),
    CancelPendingRevocation {
        contact: IdentityRoot,
        recipient: DeviceId,
        lost: DeviceId,
    },
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    Confirmed(&'a super::ConfirmedContact),
    #[cfg(all(
        feature = "native-linux-contact-ceremony-prompt-evidence",
        feature = "native-linux-authentication-host-evidence"
    ))]
    ConfirmedAbandonment(&'a super::ConfirmedAbandonment),
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    Journal(&'a super::ContactJournalRequestV1),
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    Abandon(&'a super::ContactJournalEntryV1),
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    CheckAbandonment(&'a super::ContactJournalEntryV1),
    Read(VerifiedContact),
    Compare(
        &'a super::ClientContactCandidateV1,
        wobbegong_secure_identity::InviteDirectionV1,
        u64,
    ),
}

#[cfg(feature = "native-linux-integration-evidence")]
impl ContactOperation<'_> {
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    pub(super) fn check_current(self) -> Result<(), EndpointError> {
        match self {
            #[cfg(feature = "native-linux-authentication-host-evidence")]
            Self::ConfirmedAbandonment(value) => value
                .check_entered()
                .map_err(|_| EndpointError::AuthorizationRejected),
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            Self::Confirmed(value) => value
                .check()
                .map_err(|_| EndpointError::AuthorizationRejected),
            Self::Pin(_)
            | Self::RevokeDevice(..)
            | Self::Read(_)
            | Self::Compare(..)
            | Self::SealRevocation { .. }
            | Self::ReceiveRevocation { .. }
            | Self::VerifyRevocationReceipt { .. }
            | Self::ListPendingRevocations
            | Self::CancelPendingRevocation { .. } => Ok(()),
            Self::Journal(_) | Self::Abandon(_) | Self::CheckAbandonment(_) => Ok(()),
            #[cfg(all(target_os = "linux", feature = "native-device-recovery-quic-evidence"))]
            Self::PrivateRevocationPath(_) => Ok(()),
        }
    }
    pub(super) async fn drive<F, T, E>(
        self,
        future: std::pin::Pin<&mut F>,
        refused: fn() -> E,
    ) -> Result<T, E>
    where
        F: std::future::Future<Output = Result<T, E>>,
    {
        #[cfg(not(feature = "native-linux-contact-ceremony-prompt-evidence"))]
        {
            let _ = (self, refused);
            future.await
        }
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        {
            let mut future = future;
            std::future::poll_fn(|cx| {
                self.check_current().map_err(|_| refused())?;
                let result = future.as_mut().poll(cx);
                self.check_current().map_err(|_| refused())?;
                result
            })
            .await
        }
    }
    #[cfg(test)]
    pub(super) fn pinning(self) -> bool {
        match self {
            #[cfg(all(
                feature = "native-linux-contact-ceremony-prompt-evidence",
                feature = "native-linux-authentication-host-evidence"
            ))]
            Self::ConfirmedAbandonment(_) => true,
            Self::Pin(_)
            | Self::RevokeDevice(..)
            | Self::ReceiveRevocation { .. }
            | Self::VerifyRevocationReceipt { .. }
            | Self::CancelPendingRevocation { .. } => true,
            Self::SealRevocation {
                request_receipt, ..
            } => request_receipt,
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            Self::Confirmed(_) => true,
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            Self::Abandon(_) => true,
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            Self::Journal(_) | Self::CheckAbandonment(_) => false,
            Self::Read(_) | Self::Compare(..) | Self::ListPendingRevocations => false,
            #[cfg(all(target_os = "linux", feature = "native-device-recovery-quic-evidence"))]
            Self::PrivateRevocationPath(_) => true,
        }
    }
}

#[cfg(feature = "native-linux-integration-evidence")]
pub(super) enum ContactOperationResult {
    Pinned(OwnedContactPinOutcomeV1),
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    Journal(Box<super::ContactJournalPageV1>),
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    Abandoned(Box<super::ContactJournalEntryV1>),
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    AbandonmentChecked(Box<super::ContactAbandonmentCheckV1>),
    History(Box<Option<CanonicalIdentityHistoryV2>>),
    RevocationNotice(Vec<u8>),
    ReceivedRevocation {
        outcome: OwnedContactPinOutcomeV1,
        receipt: Vec<u8>,
    },
    VerifiedRevocationReceipt,
    PendingRevocations(Vec<PendingRevocationV1>),
    #[cfg(all(target_os = "linux", feature = "native-device-recovery-quic-evidence"))]
    PrivateRevocationPath(Box<super::ContactRevocationPathResultV1>),
    CancelledPendingRevocation(bool),
    Comparison(Box<super::client_contact::CurrentContact>),
}

#[cfg(feature = "native-linux-integration-evidence")]
pub(super) enum PreparedContactOperation {
    Pin(PreparedOwnedContactPin),
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    Confirmed(Box<super::contact_confirmation_intent::Plan>),
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    Journal(Box<super::ContactJournalPageV1>),
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    Abandon(Box<super::contact_confirmation_intent::recovery::Abandon>),
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    CheckAbandonment(Box<super::ContactAbandonmentCheckV1>),
    History(Box<Option<CanonicalIdentityHistoryV2>>),
    Revocation(PreparedRevocation),
    ReceivedRevocation {
        pin: PreparedOwnedContactPin,
        receipt: Vec<u8>,
    },
    Comparison(Box<super::client_contact::CurrentContact>),
}

#[cfg(feature = "native-linux-integration-evidence")]
pub(super) struct PreparedRevocation {
    result: ContactOperationResult,
    transaction: Option<RepositoryTransaction>,
    commit_required: bool,
}

#[cfg(feature = "native-linux-integration-evidence")]
impl PreparedRevocation {
    pub(super) fn prepare(
        result: ContactOperationResult,
        transaction: Option<RepositoryTransaction>,
    ) -> PreparedContactOperation {
        PreparedContactOperation::Revocation(Self {
            result,
            commit_required: transaction.is_some(),
            transaction,
        })
    }

    fn finish(
        self,
        commit: Option<ContractCommit>,
    ) -> Result<ContactOperationResult, EndpointError> {
        if self.transaction.is_some() || self.commit_required != commit.is_some() {
            return Err(EndpointError::RepositoryCommitFailure);
        }
        Ok(self.result)
    }
}

#[cfg(feature = "native-linux-integration-evidence")]
impl PreparedContactOperation {
    pub(super) fn take_transaction(&mut self) -> Option<RepositoryTransaction> {
        match self {
            Self::Pin(prepared) => prepared.take_transaction(),
            Self::ReceivedRevocation { pin, .. } => pin.take_transaction(),
            Self::Revocation(prepared) => prepared.transaction.take(),
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            Self::Confirmed(prepared) => prepared.take_transaction(),
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            Self::Abandon(prepared) => prepared.take_transaction(),
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            Self::Journal(_) | Self::CheckAbandonment(_) => None,
            Self::History(_) | Self::Comparison(_) => None,
        }
    }

    #[cfg(any(test, feature = "native-linux-contact-ceremony-prompt-evidence"))]
    pub(super) fn needs_contact_application(&self) -> bool {
        match self {
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            Self::Confirmed(plan) => plan.needs_application(),
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            Self::Journal(_) | Self::Abandon(_) | Self::CheckAbandonment(_) => false,
            Self::Pin(_)
            | Self::History(_)
            | Self::Comparison(_)
            | Self::Revocation(_)
            | Self::ReceivedRevocation { .. } => false,
        }
    }

    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    pub(super) fn advance_contact_application(
        self,
        commit: ContractCommit,
        model: &RepositoryContractModel,
        local: &CanonicalIdentityHistoryV2,
        operation: ContactOperation<'_>,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<Self, EndpointError> {
        let (Self::Confirmed(plan), ContactOperation::Confirmed(original)) = (self, operation)
        else {
            return Err(EndpointError::AuthorizationRejected);
        };
        original
            .advance(*plan, commit, model, local, keys)
            .map(Box::new)
            .map(Self::Confirmed)
    }

    pub(super) fn finish(
        self,
        commit: Option<ContractCommit>,
    ) -> Result<ContactOperationResult, EndpointError> {
        match self {
            Self::Pin(prepared) => prepared.finish(commit).map(ContactOperationResult::Pinned),
            Self::ReceivedRevocation { pin, receipt } => {
                Ok(ContactOperationResult::ReceivedRevocation {
                    outcome: pin.finish(commit)?,
                    receipt,
                })
            }
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            Self::Journal(page) => {
                if commit.is_some() {
                    return Err(EndpointError::RepositoryCommitFailure);
                }
                Ok(ContactOperationResult::Journal(page))
            }
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            Self::CheckAbandonment(checked) => {
                if commit.is_some() {
                    return Err(EndpointError::RepositoryCommitFailure);
                }
                Ok(ContactOperationResult::AbandonmentChecked(checked))
            }
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            Self::Abandon(prepared) => (*prepared)
                .finish(commit)
                .map(Box::new)
                .map(ContactOperationResult::Abandoned),
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            Self::Confirmed(prepared) => {
                Ok(ContactOperationResult::Pinned(OwnedContactPinOutcomeV1 {
                    confirmation: Some(Box::new((*prepared).finish(commit)?)),
                    commit,
                }))
            }
            Self::History(history) if commit.is_none() => {
                Ok(ContactOperationResult::History(history))
            }
            Self::Comparison(current) if commit.is_none() => {
                Ok(ContactOperationResult::Comparison(current))
            }
            Self::Revocation(prepared) => prepared.finish(commit),
            Self::History(_) | Self::Comparison(_) => Err(EndpointError::RepositoryCommitFailure),
        }
    }
}

#[cfg(feature = "native-linux-integration-evidence")]
pub(super) fn prepare_revocation(
    repository: &RepositoryContractModel,
    anchor: StoreAnchor,
    history: &CanonicalIdentityHistoryV2,
    device: DeviceId,
    accept_applied_prefix: bool,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<PreparedOwnedContactPin, EndpointError> {
    let transaction = super::device_bound_history::prepare_pinned_contact_revocation(
        repository,
        anchor,
        history,
        device,
        accept_applied_prefix,
        keys,
    )?;
    Ok(PreparedOwnedContactPin {
        changed: transaction.is_some(),
        transaction,
    })
}

#[cfg(feature = "native-linux-integration-evidence")]
fn prepare_received_revocation(
    repository: &RepositoryContractModel,
    anchor: StoreAnchor,
    owner: ContactOwner<'_>,
    notice: &[u8],
    return_receipt: bool,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<PreparedContactOperation, EndpointError> {
    let receiver = contact_revocation::Participant::new(owner.history, owner.device);
    let opened = contact_revocation::open(notice, receiver, owner.route_key)?;
    let pin = prepare_revocation(
        repository,
        anchor,
        &opened.history,
        opened.lost,
        return_receipt,
        keys,
    )?;
    if !return_receipt {
        return Ok(PreparedContactOperation::Pin(pin));
    }
    let exporter = contact_revocation::Participant::new(
        &opened.history,
        opened
            .reply_to
            .ok_or(EndpointError::AuthorizationRejected)?,
    );
    // `finish` publishes the receipt only after the pin commits or matches exactly.
    let receipt =
        contact_revocation::seal_receipt(notice, exporter, receiver, owner.authorization)?;
    Ok(PreparedContactOperation::ReceivedRevocation { pin, receipt })
}

#[cfg(feature = "native-linux-integration-evidence")]
pub(super) fn prepare_operation(
    repository: &RepositoryContractModel,
    anchor: StoreAnchor,
    operation: ContactOperation<'_>,
    owner: ContactOwner<'_>,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<PreparedContactOperation, EndpointError> {
    let outbox = || RevocationOutbox::new(repository, anchor, owner.device, keys);
    match operation {
        #[cfg(all(target_os = "linux", feature = "native-device-recovery-quic-evidence"))]
        ContactOperation::PrivateRevocationPath(request) => {
            super::owned_revocation_path::prepare(repository, anchor, request, owner, keys)
        }
        #[cfg(all(
            feature = "native-linux-contact-ceremony-prompt-evidence",
            feature = "native-linux-authentication-host-evidence"
        ))]
        ContactOperation::ConfirmedAbandonment(original) => original
            .prepare(repository, anchor, keys)
            .map(Box::new)
            .map(PreparedContactOperation::Abandon),
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        ContactOperation::Journal(request) => {
            super::contact_confirmation_intent::recovery::read(repository, anchor, request, keys)
                .map(Box::new)
                .map(PreparedContactOperation::Journal)
        }
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        ContactOperation::CheckAbandonment(entry) => {
            super::contact_confirmation_intent::recovery::check_abandonment(
                repository, anchor, entry, keys,
            )
            .map(Box::new)
            .map(PreparedContactOperation::CheckAbandonment)
        }
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        ContactOperation::Abandon(entry) => {
            super::contact_confirmation_intent::recovery::prepare_abandon(
                repository, anchor, entry, keys,
            )
            .map(Box::new)
            .map(PreparedContactOperation::Abandon)
        }
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        ContactOperation::Confirmed(value) => value
            .prepare(repository, anchor, owner.history, keys)
            .map(Box::new)
            .map(PreparedContactOperation::Confirmed),
        ContactOperation::Pin(request) => {
            prepare(repository, anchor, request, keys).map(PreparedContactOperation::Pin)
        }
        ContactOperation::RevokeDevice(history, device) => {
            prepare_revocation(repository, anchor, history, device, false, keys)
                .map(PreparedContactOperation::Pin)
        }
        ContactOperation::SealRevocation {
            contact,
            recipient,
            lost,
            request_receipt,
        } => {
            let peer = super::device_bound_history::read_pinned_root_history(
                repository, anchor, contact, keys,
            )?;
            let (notice, transaction) = if request_receipt {
                outbox()?.export(owner.history, &peer, recipient, lost)?
            } else {
                let target = contact_revocation::Participant::new(&peer, recipient);
                (
                    contact_revocation::seal(owner.history, lost, target, None)?,
                    None,
                )
            };
            Ok(PreparedRevocation::prepare(
                ContactOperationResult::RevocationNotice(notice),
                transaction,
            ))
        }
        ContactOperation::ReceiveRevocation {
            notice,
            return_receipt,
        } => prepare_received_revocation(repository, anchor, owner, notice, return_receipt, keys),
        ContactOperation::VerifyRevocationReceipt {
            contact,
            recipient,
            notice_digest,
            receipt,
        } => {
            let peer = super::device_bound_history::read_pinned_root_history(
                repository, anchor, contact, keys,
            )?;
            contact_revocation::verify_receipt(
                receipt,
                notice_digest,
                contact_revocation::Participant::new(owner.history, owner.device),
                contact_revocation::Participant::new(&peer, recipient),
                owner.route_key,
            )?;
            let transaction = outbox()?.confirm(contact, recipient, notice_digest)?;
            Ok(PreparedRevocation::prepare(
                ContactOperationResult::VerifiedRevocationReceipt,
                transaction,
            ))
        }
        ContactOperation::ListPendingRevocations => Ok(PreparedRevocation::prepare(
            ContactOperationResult::PendingRevocations(outbox()?.pending()?),
            None,
        )),
        ContactOperation::CancelPendingRevocation {
            contact,
            recipient,
            lost,
        } => {
            let transaction = outbox()?.cancel(contact, recipient, lost)?;
            Ok(PreparedRevocation::prepare(
                ContactOperationResult::CancelledPendingRevocation(transaction.is_some()),
                transaction,
            ))
        }
        ContactOperation::Read(contact) => read(repository, anchor, contact, keys)
            .map(|history| PreparedContactOperation::History(Box::new(history))),
        ContactOperation::Compare(candidate, direction, current_bucket) => {
            super::client_contact::inspect(
                repository,
                anchor,
                candidate,
                direction,
                current_bucket,
                keys,
            )
            .map(|current| PreparedContactOperation::Comparison(Box::new(current)))
        }
    }
}
