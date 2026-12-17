//! Account-local ownership of the exact encrypted notice used for each retry.

use super::{
    DeviceId, EndpointError, EvidenceStorageKeys, RepositoryContractModel, RepositoryTransaction,
    StoreAnchor, aead_open, aead_seal, contact_revocation, map_repository_error,
    sealed_value_nonce, state_aead_nonce,
};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use wobbegong_secure_identity::IdentityRoot;
use wobbegong_secure_identity_wire::device_bound::CanonicalIdentityHistoryV2;
use wobbegong_secure_repository::{
    MAX_PENDING_CONTACT_REVOCATION_SEALED_BYTES_V1, OpaqueStateHandle, PendingContactRevocationV1,
    RepositoryMutation, SealedState,
};
use zeroize::Zeroizing;

const OPERATION_DOMAIN: &[u8] = b"wobbegong/secure-v1/revocation-outbox-operation/v1\0";
const RECEIPT_DOMAIN: &[u8] = b"wobbegong/secure-v1/revocation-outbox-receipt/v1\0";
const STATE_DOMAIN: &[u8] = b"wobbegong/secure-v1/revocation-outbox-state/v1\0";
const METADATA_BYTES: usize = 3 * 32;
const RETRY_MAGIC: &[u8; 8] = b"WBGNRTR1";
const RETRY_BYTES: usize = RETRY_MAGIC.len() + 1 + 8;
pub(super) const MAX_RETRY_ATTEMPTS: u8 = 8;
#[cfg(feature = "native-device-recovery-quic-evidence")]
const INITIAL_RETRY_DELAY_MS: u64 = 30_000;
#[cfg(feature = "native-device-recovery-quic-evidence")]
const MAX_RETRY_DELAY_MS: u64 = 300_000;
const _: () = assert!(
    METADATA_BYTES
        + RETRY_BYTES
        + contact_revocation::MAX_CONTACT_REVOCATION_NOTICE_BYTES_V2
        + 1
        + super::AEAD_NONCE_BYTES
        + super::AEAD_TAG_BYTES
        <= MAX_PENDING_CONTACT_REVOCATION_SEALED_BYTES_V1
);

/// A pending notice in this device's unlocked store. Identifiers are for its owner.
#[derive(Clone, Copy)]
pub struct PendingRevocationV1 {
    /// Verified contact's public account root.
    pub contact: IdentityRoot,
    /// Exact device selected for delivery.
    pub recipient: DeviceId,
    /// Local device revoked by this notice.
    pub lost: DeviceId,
    /// SHA-256 of the exact retained notice bytes.
    pub notice_digest: [u8; 32],
}

#[derive(Clone, Copy)]
struct RetryState {
    attempts: u8,
    next_due_ms: u64,
}

struct OpenedNotice {
    target: PendingRevocationV1,
    plaintext: Zeroizing<Vec<u8>>,
    notice_offset: usize,
    #[cfg(feature = "native-device-recovery-quic-evidence")]
    retry: Option<RetryState>,
}

impl OpenedNotice {
    fn notice(&self) -> &[u8] {
        &self.plaintext[self.notice_offset..]
    }
}

#[cfg(feature = "native-device-recovery-quic-evidence")]
pub(super) enum RetrySelection {
    Reserved {
        notice: Vec<u8>,
        target: PendingRevocationV1,
        previous_attempts: u8,
        transaction: RepositoryTransaction,
    },
    Waiting {
        next_due_ms: Option<u64>,
        pending: bool,
        unroutable: bool,
    },
}

pub(super) struct Outbox<'a, 'keys> {
    repository: &'a RepositoryContractModel,
    anchor: StoreAnchor,
    local_device: DeviceId,
    keys: &'a EvidenceStorageKeys<'keys>,
}

impl<'a, 'keys> Outbox<'a, 'keys> {
    pub(super) fn new(
        repository: &'a RepositoryContractModel,
        anchor: StoreAnchor,
        local_device: DeviceId,
        keys: &'a EvidenceStorageKeys<'keys>,
    ) -> Result<Self, EndpointError> {
        repository
            .verify_anchor(anchor)
            .map_err(map_repository_error)?;
        Ok(Self {
            repository,
            anchor,
            local_device,
            keys,
        })
    }

    pub(super) fn export(
        &self,
        local: &CanonicalIdentityHistoryV2,
        peer: &CanonicalIdentityHistoryV2,
        recipient: DeviceId,
        lost: DeviceId,
    ) -> Result<(Vec<u8>, Option<RepositoryTransaction>), EndpointError> {
        let target = contact_revocation::Participant::new(peer, recipient);
        target.route_key()?;
        let contact = peer.current_manifest().manifest().identity_root();
        let operation = self.operation(contact, recipient, lost)?;
        if let Some(record) = self.repository.pending_contact_revocation(operation) {
            return Ok((self.open(record)?.notice().to_vec(), None));
        }

        let notice = contact_revocation::seal(local, lost, target, Some(self.local_device))?;
        let record = self.seal_record(
            PendingRevocationV1 {
                contact,
                recipient,
                lost,
                notice_digest: Sha256::digest(&notice).into(),
            },
            &notice,
            None,
        )?;
        let transaction = self.transaction(RepositoryMutation::StageContactRevocationV1(
            Box::new(record),
        ))?;
        Ok((notice, Some(transaction)))
    }

    pub(super) fn pending(&self) -> Result<Vec<PendingRevocationV1>, EndpointError> {
        self.repository
            .pending_contact_revocations()
            .map(|record| self.open(record).map(|opened| opened.target))
            .collect()
    }

    #[cfg(feature = "native-device-recovery-quic-evidence")]
    pub(super) fn reserve_due(
        &self,
        targets: &[(IdentityRoot, DeviceId)],
        now_ms: u64,
    ) -> Result<RetrySelection, EndpointError> {
        if now_ms == 0 {
            return Err(EndpointError::InvalidExpiry);
        }
        let mut pending = false;
        let mut unroutable = false;
        let mut next_due_ms: Option<u64> = None;
        for record in self.repository.pending_contact_revocations() {
            let opened = self.open(record)?;
            if !targets.contains(&(opened.target.contact, opened.target.recipient)) {
                unroutable = true;
                continue;
            }
            pending = true;
            let attempts = opened.retry.map_or(0, |retry| retry.attempts);
            if attempts == MAX_RETRY_ATTEMPTS {
                continue;
            }
            if let Some(retry) = opened.retry.filter(|retry| retry.next_due_ms > now_ms) {
                next_due_ms =
                    Some(next_due_ms.map_or(retry.next_due_ms, |next| next.min(retry.next_due_ms)));
                continue;
            }
            let wait_ms = (INITIAL_RETRY_DELAY_MS << attempts.min(4)).min(MAX_RETRY_DELAY_MS);
            let schedule = RetryState {
                attempts: attempts + 1,
                next_due_ms: now_ms
                    .checked_add(wait_ms)
                    .ok_or(EndpointError::InvalidExpiry)?,
            };
            let successor = self.seal_record(opened.target, opened.notice(), Some(schedule))?;
            let transaction =
                self.transaction(RepositoryMutation::ReserveContactRevocationRetryV1 {
                    expected_nonce: record.nonce(),
                    record: Box::new(successor),
                })?;
            return Ok(RetrySelection::Reserved {
                notice: opened.notice().to_vec(),
                target: opened.target,
                previous_attempts: attempts,
                transaction,
            });
        }
        Ok(RetrySelection::Waiting {
            next_due_ms,
            pending,
            unroutable,
        })
    }

    // The caller must verify the exact receipt against the device's current pin first.
    pub(super) fn confirm(
        &self,
        contact: IdentityRoot,
        recipient: DeviceId,
        digest: [u8; 32],
    ) -> Result<Option<RepositoryTransaction>, EndpointError> {
        let receipt = self.receipt(contact, recipient, digest)?;
        self.repository
            .pending_contact_revocations()
            .find(|record| record.receipt() == receipt)
            .map(|record| self.remove(record))
            .transpose()
    }

    pub(super) fn cancel(
        &self,
        contact: IdentityRoot,
        recipient: DeviceId,
        lost: DeviceId,
    ) -> Result<Option<RepositoryTransaction>, EndpointError> {
        let operation = self.operation(contact, recipient, lost)?;
        self.repository
            .pending_contact_revocation(operation)
            .map(|record| self.remove(record))
            .transpose()
    }

    fn remove(
        &self,
        record: &PendingContactRevocationV1,
    ) -> Result<RepositoryTransaction, EndpointError> {
        self.open(record)?;
        self.transaction(RepositoryMutation::RemoveContactRevocationV1 {
            operation: record.operation(),
            receipt: record.receipt(),
        })
    }

    fn open(&self, record: &PendingContactRevocationV1) -> Result<OpenedNotice, EndpointError> {
        let invalid = EndpointError::AuthorizationRejected;
        if sealed_value_nonce(record.sealed())? != record.nonce()
            || !self.repository.has_state_aead_nonce(record.nonce())
        {
            return Err(invalid);
        }
        let plaintext = Zeroizing::new(aead_open(
            self.keys.ratchet,
            record.sealed().as_bytes(),
            &self.aad(record.operation(), record.receipt()),
        )?);
        let (metadata, payload) = plaintext.split_at_checked(METADATA_BYTES).ok_or(invalid)?;
        let (retry, notice) = if let Some(state) = payload.strip_prefix(RETRY_MAGIC) {
            let (header, notice) = state
                .split_at_checked(RETRY_BYTES - RETRY_MAGIC.len())
                .ok_or(invalid)?;
            let attempts = header[0];
            let next_due_ms = u64::from_be_bytes(header[1..].try_into().map_err(|_| invalid)?);
            if !(1..=MAX_RETRY_ATTEMPTS).contains(&attempts) || next_due_ms == 0 {
                return Err(invalid);
            }
            (
                Some(RetryState {
                    attempts,
                    next_due_ms,
                }),
                notice,
            )
        } else {
            (None, payload)
        };
        if !contact_revocation::is_reply_capable(notice) {
            return Err(invalid);
        }
        let target = PendingRevocationV1 {
            contact: IdentityRoot::from_bytes(metadata[..32].try_into().map_err(|_| invalid)?)
                .map_err(|_| invalid)?,
            recipient: DeviceId::from_bytes(metadata[32..64].try_into().map_err(|_| invalid)?),
            lost: DeviceId::from_bytes(metadata[64..].try_into().map_err(|_| invalid)?),
            notice_digest: Sha256::digest(notice).into(),
        };
        if self.operation(target.contact, target.recipient, target.lost)? != record.operation()
            || self.receipt(target.contact, target.recipient, target.notice_digest)?
                != record.receipt()
        {
            return Err(invalid);
        }
        let notice_offset = plaintext.len() - notice.len();
        #[cfg(not(feature = "native-device-recovery-quic-evidence"))]
        let _ = retry;
        Ok(OpenedNotice {
            target,
            plaintext,
            notice_offset,
            #[cfg(feature = "native-device-recovery-quic-evidence")]
            retry,
        })
    }

    fn seal_record(
        &self,
        target: PendingRevocationV1,
        notice: &[u8],
        retry: Option<RetryState>,
    ) -> Result<PendingContactRevocationV1, EndpointError> {
        let operation = self.operation(target.contact, target.recipient, target.lost)?;
        let receipt = self.receipt(target.contact, target.recipient, target.notice_digest)?;
        let nonce = state_aead_nonce()?;
        let retry_bytes = if retry.is_some() { RETRY_BYTES } else { 0 };
        let mut plaintext = Zeroizing::new(Vec::with_capacity(
            METADATA_BYTES + retry_bytes + notice.len(),
        ));
        plaintext.extend_from_slice(&target.contact.to_bytes());
        plaintext.extend_from_slice(&target.recipient.to_bytes());
        plaintext.extend_from_slice(&target.lost.to_bytes());
        if let Some(retry) = retry {
            plaintext.extend_from_slice(RETRY_MAGIC);
            plaintext.push(retry.attempts);
            plaintext.extend_from_slice(&retry.next_due_ms.to_be_bytes());
        }
        plaintext.extend_from_slice(notice);
        let sealed = SealedState::from_owned_sealed_bytes(aead_seal(
            self.keys.ratchet,
            nonce.as_bytes(),
            &plaintext,
            &self.aad(operation, receipt),
        )?)
        .map_err(map_repository_error)?;
        PendingContactRevocationV1::new(operation, receipt, nonce, sealed)
            .map_err(map_repository_error)
    }

    fn transaction(
        &self,
        mutation: RepositoryMutation,
    ) -> Result<RepositoryTransaction, EndpointError> {
        RepositoryTransaction::new_canonical(self.repository.profile(), self.anchor, vec![mutation])
            .map_err(map_repository_error)
    }

    fn operation(
        &self,
        contact: IdentityRoot,
        recipient: DeviceId,
        lost: DeviceId,
    ) -> Result<OpaqueStateHandle, EndpointError> {
        self.locator(OPERATION_DOMAIN, contact, recipient, lost.to_bytes())
    }

    fn receipt(
        &self,
        contact: IdentityRoot,
        recipient: DeviceId,
        digest: [u8; 32],
    ) -> Result<OpaqueStateHandle, EndpointError> {
        self.locator(RECEIPT_DOMAIN, contact, recipient, digest)
    }

    fn locator(
        &self,
        domain: &[u8],
        contact: IdentityRoot,
        recipient: DeviceId,
        context: [u8; 32],
    ) -> Result<OpaqueStateHandle, EndpointError> {
        let mut mac = Hmac::<Sha256>::new_from_slice(self.keys.content_wrap)
            .map_err(|_| EndpointError::InvalidStorageKey)?;
        mac.update(domain);
        mac.update(&self.local_device.to_bytes());
        mac.update(&contact.to_bytes());
        mac.update(&recipient.to_bytes());
        mac.update(&context);
        OpaqueStateHandle::from_opaque_bytes(mac.finalize().into_bytes().into())
            .map_err(map_repository_error)
    }

    fn aad(&self, operation: OpaqueStateHandle, receipt: OpaqueStateHandle) -> Vec<u8> {
        let profile = self.repository.profile();
        [
            STATE_DOMAIN,
            &profile.schema_version().to_be_bytes(),
            &profile.wire_profile().to_be_bytes(),
            &self.local_device.to_bytes(),
            &operation.as_bytes(),
            &receipt.as_bytes(),
        ]
        .concat()
    }
}
