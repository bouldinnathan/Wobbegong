//! Additive internal tags 37–39/42 and ordered nonempty snapshot tails 9/11.
use super::snapshot_codec::{decode_anchor, encode_anchor, insert_canonical};
use super::transaction_codec::{
    Decoder, Encoder, decode_handle, decode_pinned_contact_history, encode_pinned_contact_history,
};
use super::{
    BTreeMap, ContactConfirmationApplyV1, ContactConfirmationBindingV1, ContactConfirmationClaimV1,
    ContactConfirmationIntentV1, ContactConfirmationPhaseV1, ContactConfirmationRecordV1,
    ContractCommit, MAX_CONTACT_CONFIRMATION_INTENT_BYTES, MAX_CONTACT_CONFIRMATION_INTENTS,
    OpaqueStateHandle, RepositoryContractModel, RepositoryError, SealedState, StateAeadNonce,
};

pub(super) fn encode_intent(
    out: &mut Encoder,
    intent: &ContactConfirmationIntentV1,
) -> Result<(), RepositoryError> {
    intent.validate()?;
    for field in [
        intent.operation,
        intent.binding.local,
        intent.binding.local_history,
        intent.binding.peer,
        intent.binding.candidate,
    ] {
        out.bytes(&field.as_bytes())?;
    }
    match intent.binding.expected {
        Some(value) => {
            out.u8(1)?;
            out.bytes(&value.as_bytes())?;
        }
        None => out.u8(0)?,
    }
    out.bytes(&intent.binding.context.as_bytes())?;
    out.bytes(&intent.nonce.as_bytes())?;
    out.sealed(&intent.sealed)
}
pub(super) fn decode_intent(
    input: &mut Decoder<'_>,
) -> Result<ContactConfirmationIntentV1, RepositoryError> {
    let operation = decode_handle(input)?;
    let local = decode_handle(input)?;
    let local_history = decode_handle(input)?;
    let peer = decode_handle(input)?;
    let candidate = decode_handle(input)?;
    let expected = match input.u8()? {
        0 => None,
        1 => Some(decode_handle(input)?),
        _ => return Err(invalid()),
    };
    let context = decode_handle(input)?;
    let nonce = StateAeadNonce::from_opaque_bytes(input.array()?)?;
    let length = input.length(MAX_CONTACT_CONFIRMATION_INTENT_BYTES)?;
    let sealed = SealedState::from_sealed_bytes(input.copying_bytes(length, 1)?)?;
    ContactConfirmationIntentV1::new(
        operation,
        ContactConfirmationBindingV1::new(
            local,
            local_history,
            peer,
            candidate,
            expected,
            context,
        )?,
        sealed,
        nonce,
    )
}
pub(super) fn encode_claim(
    out: &mut Encoder,
    claim: ContactConfirmationClaimV1,
) -> Result<(), RepositoryError> {
    out.bytes(&claim.operation.as_bytes())?;
    encode_anchor(out, claim.begin.anchor())
}
pub(super) fn decode_claim(
    input: &mut Decoder<'_>,
) -> Result<ContactConfirmationClaimV1, RepositoryError> {
    let operation = decode_handle(input)?;
    let anchor = decode_anchor(input)?;
    Ok(ContactConfirmationClaimV1::new(
        operation,
        ContractCommit {
            generation: anchor.generation(),
            anchor,
        },
    ))
}
pub(super) fn encode_apply(
    out: &mut Encoder,
    apply: &ContactConfirmationApplyV1,
) -> Result<(), RepositoryError> {
    encode_claim(out, apply.claim)?;
    match &apply.history {
        None => out.u8(0),
        Some(history) => {
            out.u8(1)?;
            encode_pinned_contact_history(out, history)
        }
    }
}
pub(super) fn decode_apply(
    input: &mut Decoder<'_>,
) -> Result<ContactConfirmationApplyV1, RepositoryError> {
    let claim = decode_claim(input)?;
    let history = match input.u8()? {
        0 => None,
        1 => Some(decode_pinned_contact_history(input)?),
        _ => return Err(invalid()),
    };
    Ok(ContactConfirmationApplyV1::new(claim, history))
}
pub(super) fn encode_extension(
    out: &mut Encoder,
    model: &RepositoryContractModel,
) -> Result<(), RepositoryError> {
    out.u32_len(model.contact_confirmations.len())?;
    for record in model.contact_confirmations.values() {
        encode_intent(out, &record.intent)?;
        encode_anchor(out, record.begin.anchor())?;
        let phase = match record.phase {
            ContactConfirmationPhaseV1::Prepared => 0,
            ContactConfirmationPhaseV1::Applied => 1,
            ContactConfirmationPhaseV1::AlreadyApplied => 2,
            ContactConfirmationPhaseV1::Abandoned => 3,
        };
        out.u8(phase)?;
        if let Some(terminal) = record.terminal {
            encode_anchor(out, terminal.anchor())?;
        }
    }
    Ok(())
}
pub(super) fn decode_extension(
    input: &mut Decoder<'_>,
) -> Result<BTreeMap<OpaqueStateHandle, ContactConfirmationRecordV1>, RepositoryError> {
    let count = input.tree_count::<OpaqueStateHandle, ContactConfirmationRecordV1>(
        MAX_CONTACT_CONFIRMATION_INTENTS,
    )?;
    if count == 0 {
        return Err(invalid());
    }
    let mut records = BTreeMap::new();
    for _ in 0..count {
        let intent = decode_intent(input)?;
        let anchor = decode_anchor(input)?;
        let begin = ContractCommit {
            generation: anchor.generation(),
            anchor,
        };
        let phase = match input.u8()? {
            0 => ContactConfirmationPhaseV1::Prepared,
            1 => ContactConfirmationPhaseV1::Applied,
            2 => ContactConfirmationPhaseV1::AlreadyApplied,
            3 => ContactConfirmationPhaseV1::Abandoned,
            _ => return Err(invalid()),
        };
        let terminal = if phase == ContactConfirmationPhaseV1::Prepared {
            None
        } else {
            let anchor = decode_anchor(input)?;
            Some(ContractCommit {
                generation: anchor.generation(),
                anchor,
            })
        };
        insert_canonical(
            &mut records,
            intent.operation,
            ContactConfirmationRecordV1 {
                intent,
                begin,
                terminal,
                phase,
            },
        )?;
    }
    Ok(records)
}

pub(super) fn encode_invite_commitments(
    out: &mut Encoder,
    model: &RepositoryContractModel,
) -> Result<(), RepositoryError> {
    out.u32_len(model.contact_invite_commitments.len())?;
    for (operation, commitment) in &model.contact_invite_commitments {
        out.bytes(&operation.as_bytes())?;
        out.bytes(&commitment.as_bytes())?;
    }
    Ok(())
}

pub(super) fn decode_invite_commitments(
    input: &mut Decoder<'_>,
) -> Result<BTreeMap<OpaqueStateHandle, OpaqueStateHandle>, RepositoryError> {
    let count = input
        .tree_count::<OpaqueStateHandle, OpaqueStateHandle>(MAX_CONTACT_CONFIRMATION_INTENTS)?;
    if count == 0 {
        return Err(invalid());
    }
    let mut commitments = BTreeMap::new();
    for _ in 0..count {
        insert_canonical(
            &mut commitments,
            decode_handle(input)?,
            decode_handle(input)?,
        )?;
    }
    Ok(commitments)
}
const fn invalid() -> RepositoryError {
    RepositoryError::InvalidContactConfirmation
}
