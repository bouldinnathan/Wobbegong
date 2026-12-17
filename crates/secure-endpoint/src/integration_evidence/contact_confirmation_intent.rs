//! Fixed native contact-operation persistence. No public approval or replay API.
use super::{
    ClientContactComparisonV1, ContractCommit, EndpointError, EvidenceStorageKeys,
    RepositoryContractModel, RepositoryTransaction, StoreAnchor, aead_open, aead_seal,
    device_bound_history::check_compared_contact_history_v2, opaque_state_handle,
    sealed_value_nonce, state_aead_nonce,
};
use wobbegong_secure_identity::VerifiedContact;
use wobbegong_secure_identity_wire::device_bound::CanonicalIdentityHistoryV2;
use wobbegong_secure_repository::{
    AuthenticatedStoreTip, ContactConfirmationApplyV1, ContactConfirmationBindingV1,
    ContactConfirmationClaimV1, ContactConfirmationIntentV1, ContactConfirmationPhaseV1,
    ContactConfirmationRecordV1, OpaqueStateHandle, RepositoryMutation, RepositoryProfile,
    SealedState, StoreGeneration, WriterEpoch,
};
use zeroize::Zeroizing;

#[cfg(test)]
#[path = "contact_confirmation_intent_tests.rs"]
pub(in crate::integration_evidence) mod tests;

#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
#[path = "contact_confirmation_recovery.rs"]
pub(super) mod recovery;

const PURPOSE: &[u8] = b"wobbegong.secure-v1.contact-confirmation-intent\0";
const PLAIN_VERSION: &[u8; 8] = b"WBCINT01";
const PLAIN_BYTES: usize = 8 + 8 + 16 + 32 + 32;
// Covers overlap while replacing a boxed begin plan with its boxed application
// plan, plus the separately boxed retained receipt. Charged before native enqueue.
#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
pub(super) const RETAINED_ADAPTER_BYTES: usize =
    2 * std::mem::size_of::<Plan>() + std::mem::size_of::<Receipt>();

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct Identity {
    operation: OpaqueStateHandle,
    context: OpaqueStateHandle,
}
impl Identity {
    // The only runtime caller supplies the original admitted prompt commitment.
    // Neither this data identity nor its randomness is human/native authority.
    pub(super) fn fresh(context: [u8; 32]) -> Result<Self, EndpointError> {
        Ok(Self {
            operation: opaque_state_handle()?,
            context: OpaqueStateHandle::from_opaque_bytes(context).map_err(|_| refused())?,
        })
    }
}

// No public constructor, Clone, Debug or extraction of the sealed intent/keys.
pub(super) struct Receipt {
    claim: ContactConfirmationClaimV1,
    binding: ContactConfirmationBindingV1,
    phase: ContactConfirmationPhaseV1,
    commit: ContractCommit,
}
impl Receipt {
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    pub(super) fn applied(&self) -> bool {
        self.phase == ContactConfirmationPhaseV1::Applied
    }

    pub(super) fn matches(&self, identity: Identity) -> bool {
        self.claim.operation() == identity.operation
            && self.binding.context() == identity.context
            && matches!(
                self.phase,
                ContactConfirmationPhaseV1::Applied | ContactConfirmationPhaseV1::AlreadyApplied
            )
            && self.commit.generation() > self.claim.begin_commit().generation()
    }
}

pub(super) enum Plan {
    Begin {
        transaction: Option<RepositoryTransaction>,
        identity: Identity,
        binding: ContactConfirmationBindingV1,
        expected: StoreAnchor,
    },
    Apply {
        transaction: Option<RepositoryTransaction>,
        claim: ContactConfirmationClaimV1,
        binding: ContactConfirmationBindingV1,
        phase: ContactConfirmationPhaseV1,
        expected: StoreAnchor,
    },
    Existing(Receipt),
}
impl Plan {
    pub(super) fn take_transaction(&mut self) -> Option<RepositoryTransaction> {
        match self {
            Self::Begin { transaction, .. } | Self::Apply { transaction, .. } => transaction.take(),
            Self::Existing(_) => None,
        }
    }
    pub(super) fn needs_application(&self) -> bool {
        matches!(self, Self::Begin { .. })
    }
    // Only an actual successful first commit advances this particular plan. A
    // stored Prepared record alone is deliberately rejected by prepare_start.
    pub(super) fn advance(
        self,
        commit: ContractCommit,
        model: &RepositoryContractModel,
        local: &CanonicalIdentityHistoryV2,
        comparison: &ClientContactComparisonV1,
        confirmation: (VerifiedContact, Identity),
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<Self, EndpointError> {
        let Self::Begin {
            transaction: None,
            identity,
            binding,
            expected,
        } = self
        else {
            return Err(refused());
        };
        let (verified, original_identity) = confirmation;
        if identity != original_identity
            || commit.anchor() != expected
            || model.anchor() != expected
        {
            return Err(refused());
        }
        let record = model
            .contact_confirmation(identity.operation)
            .ok_or(refused())?;
        if record.phase() != ContactConfirmationPhaseV1::Prepared
            || record.claim().begin_commit() != commit
            || record.intent().binding() != binding
        {
            return Err(refused());
        }
        authenticate_record(model, record, identity, keys)?;
        let checked =
            check_compared_contact_history_v2(model, expected, local, comparison, verified, keys)?;
        if checked.binding(identity.context)? != binding {
            return Err(refused());
        }
        let history = checked.prepare_pin(keys)?;
        let phase = if history.is_some() {
            ContactConfirmationPhaseV1::Applied
        } else {
            ContactConfirmationPhaseV1::AlreadyApplied
        };
        let claim = record.claim();
        let transaction = RepositoryTransaction::new_canonical(
            model.profile(),
            expected,
            vec![RepositoryMutation::ApplyContactConfirmation(Box::new(
                ContactConfirmationApplyV1::new(claim, history),
            ))],
        )
        .map_err(|_| refused())?;
        Ok(Self::Apply {
            expected: resulting_anchor(&transaction)?,
            transaction: Some(transaction),
            claim,
            binding,
            phase,
        })
    }
    pub(super) fn finish(self, commit: Option<ContractCommit>) -> Result<Receipt, EndpointError> {
        match (self, commit) {
            (
                Self::Apply {
                    transaction: None,
                    claim,
                    binding,
                    phase,
                    expected,
                },
                Some(commit),
            ) if commit.anchor() == expected => Ok(Receipt {
                claim,
                binding,
                phase,
                commit,
            }),
            (Self::Existing(receipt), None) => Ok(receipt),
            _ => Err(refused()),
        }
    }
}

pub(super) fn prepare_start(
    model: &RepositoryContractModel,
    anchor: StoreAnchor,
    local: &CanonicalIdentityHistoryV2,
    comparison: &ClientContactComparisonV1,
    verified: VerifiedContact,
    identity: Identity,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<Plan, EndpointError> {
    let checked =
        check_compared_contact_history_v2(model, anchor, local, comparison, verified, keys)?;
    let binding = checked.binding(identity.context)?;
    let invite_commitment = checked.invite_commitment();
    if let Some(record) = model.contact_confirmation(identity.operation) {
        authenticate_record(model, record, identity, keys)?;
        if model.contact_invite_commitment(identity.operation) != Some(invite_commitment)
            || record.intent().binding() != binding
            || !matches!(
                record.phase(),
                ContactConfirmationPhaseV1::Applied | ContactConfirmationPhaseV1::AlreadyApplied
            )
        {
            return Err(refused());
        }
        let receipt = Receipt {
            claim: record.claim(),
            binding,
            phase: record.phase(),
            commit: record.result_commit().ok_or(refused())?,
        };
        if !receipt.matches(identity) {
            return Err(refused());
        }
        return Ok(Plan::Existing(receipt));
    }
    let owner = model
        .identity_state()
        .ok_or(refused())?
        .local_device_commitment();
    let mut plaintext = Zeroizing::new(Vec::with_capacity(PLAIN_BYTES));
    plaintext.extend_from_slice(PLAIN_VERSION);
    plaintext.extend_from_slice(&anchor.generation().get().to_be_bytes());
    plaintext.extend_from_slice(&anchor.writer_epoch().as_bytes());
    plaintext.extend_from_slice(&anchor.tip().as_bytes());
    plaintext.extend_from_slice(&owner.as_bytes());
    let nonce = state_aead_nonce()?;
    if model.has_state_aead_nonce(nonce) {
        return Err(refused());
    }
    let sealed = SealedState::from_owned_sealed_bytes(aead_seal(
        keys.ratchet,
        nonce.as_bytes(),
        &plaintext,
        &aad(model.profile(), anchor.writer_epoch(), identity, binding),
    )?)
    .map_err(|_| refused())?;
    let intent = ContactConfirmationIntentV1::new(identity.operation, binding, sealed, nonce)
        .map_err(|_| refused())?;
    let transaction = RepositoryTransaction::new_canonical(
        model.profile(),
        anchor,
        vec![RepositoryMutation::BeginContactConfirmationWithInvite {
            intent: Box::new(intent),
            invite_commitment,
        }],
    )
    .map_err(|_| refused())?;
    Ok(Plan::Begin {
        expected: resulting_anchor(&transaction)?,
        transaction: Some(transaction),
        identity,
        binding,
    })
}

fn authenticate_record(
    model: &RepositoryContractModel,
    record: &ContactConfirmationRecordV1,
    identity: Identity,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<(), EndpointError> {
    let intent = record.intent();
    if intent.operation() != identity.operation
        || intent.binding().context() != identity.context
        || intent.binding().local_identity()
            != model
                .identity_state()
                .ok_or(refused())?
                .identity_commitment()
        || !model.has_state_aead_nonce(intent.intent_nonce())
        || sealed_value_nonce(intent.sealed_intent())? != intent.intent_nonce()
    {
        return Err(refused());
    }
    let plaintext = Zeroizing::new(aead_open(
        keys.ratchet,
        intent.sealed_intent().as_bytes(),
        &aad(
            model.profile(),
            model.anchor().writer_epoch(),
            identity,
            intent.binding(),
        ),
    )?);
    if plaintext.len() != PLAIN_BYTES || &plaintext[..8] != PLAIN_VERSION {
        return Err(refused());
    }
    let generation = StoreGeneration::new(u64::from_be_bytes(
        plaintext[8..16].try_into().map_err(|_| refused())?,
    ))
    .map_err(|_| refused())?;
    let epoch =
        WriterEpoch::from_opaque_bytes(plaintext[16..32].try_into().map_err(|_| refused())?)
            .map_err(|_| refused())?;
    let tip = AuthenticatedStoreTip::from_opaque_bytes(
        plaintext[32..64].try_into().map_err(|_| refused())?,
    )
    .map_err(|_| refused())?;
    let owner =
        OpaqueStateHandle::from_opaque_bytes(plaintext[64..96].try_into().map_err(|_| refused())?)
            .map_err(|_| refused())?;
    if epoch != model.anchor().writer_epoch()
        || owner
            != model
                .identity_state()
                .ok_or(refused())?
                .local_device_commitment()
    {
        return Err(refused());
    }
    // Reconstruct the original canonical begin anchor from its authenticated
    // predecessor and exact sealed intent, rather than accepting an arbitrary tip.
    let begin = match model.contact_invite_commitment(identity.operation) {
        Some(invite_commitment) => RepositoryMutation::BeginContactConfirmationWithInvite {
            intent: Box::new(intent.clone()),
            invite_commitment,
        },
        None => RepositoryMutation::BeginContactConfirmation(Box::new(intent.clone())),
    };
    let transaction = RepositoryTransaction::new_canonical(
        model.profile(),
        StoreAnchor::new(generation, epoch, tip),
        vec![begin],
    )
    .map_err(|_| refused())?;
    if record.claim().begin_commit().anchor() != resulting_anchor(&transaction)? {
        return Err(refused());
    }
    Ok(())
}

fn aad(
    profile: RepositoryProfile,
    writer: WriterEpoch,
    identity: Identity,
    binding: ContactConfirmationBindingV1,
) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(PURPOSE.len() + 4 + 16 + 7 * 32 + 1);
    bytes.extend_from_slice(PURPOSE);
    bytes.extend_from_slice(&profile.schema_version().to_be_bytes());
    bytes.extend_from_slice(&profile.wire_profile().to_be_bytes());
    bytes.extend_from_slice(&writer.as_bytes());
    for field in [
        identity.operation,
        binding.local_identity(),
        binding.local_history(),
        binding.peer_identity(),
        binding.candidate_history(),
    ] {
        bytes.extend_from_slice(&field.as_bytes());
    }
    match binding.expected_history() {
        None => bytes.push(0),
        Some(value) => {
            bytes.push(1);
            bytes.extend_from_slice(&value.as_bytes());
        }
    }
    bytes.extend_from_slice(&identity.context.as_bytes());
    bytes
}
fn resulting_anchor(transaction: &RepositoryTransaction) -> Result<StoreAnchor, EndpointError> {
    let before = transaction.expected_anchor();
    let generation =
        StoreGeneration::new(before.generation().get().checked_add(1).ok_or(refused())?)
            .map_err(|_| refused())?;
    Ok(StoreAnchor::new(
        generation,
        before.writer_epoch(),
        transaction.new_store_tip(),
    ))
}
const fn refused() -> EndpointError {
    EndpointError::AuthorizationRejected
}

#[cfg(all(
    target_os = "linux",
    feature = "native-linux-integration-evidence",
    feature = "native-linux-contact-ceremony-prompt-evidence"
))]
impl Plan {
    pub(super) fn native_backing_bound(&self) -> Result<usize, EndpointError> {
        let transaction = match self {
            Self::Begin { transaction, .. } | Self::Apply { transaction, .. } => {
                transaction.as_ref()
            }
            Self::Existing(_) => None,
        };
        let transaction = transaction.map_or(Ok(0), |value| {
            value
                .backing_bound_v1()
                .map_err(|_| EndpointError::EnvelopeBounds)
        })?;
        std::mem::size_of::<Self>()
            .checked_add(transaction)
            .ok_or(EndpointError::EnvelopeBounds)
    }
}
