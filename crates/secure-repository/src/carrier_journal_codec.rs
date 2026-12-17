//! Additive carrier journal transaction tags 34/35 and snapshot tail 7.

use super::carrier_journal::{definitive_from_state, validate_definitive};
use super::snapshot_codec::{decode_anchor, encode_anchor, insert_canonical};
use super::transaction_codec::{
    Decoder, Encoder, decode_attempt_state, decode_operation, encode_attempt_state,
};
use super::{
    BTreeMap, CarrierCallBegin, CarrierCallClaim, CarrierCallCompletion, CarrierCallKind,
    CarrierCallOutcome, CarrierCallPhase, CarrierCallRecord, DurableOperationId,
    MAX_CARRIER_CALL_RECORDS, RepositoryContractModel, RepositoryError,
    attempt_state_from_reconciliation,
};

fn invalid() -> RepositoryError {
    RepositoryError::InvalidCarrierJournal
}

fn encode_kind(out: &mut Encoder, kind: CarrierCallKind) -> Result<(), RepositoryError> {
    out.u8(match kind {
        CarrierCallKind::Submit => 0,
        CarrierCallKind::Cancel => 1,
        CarrierCallKind::Reconcile => 2,
    })
}

fn decode_kind(input: &mut Decoder<'_>) -> Result<CarrierCallKind, RepositoryError> {
    match input.u8()? {
        0 => Ok(CarrierCallKind::Submit),
        1 => Ok(CarrierCallKind::Cancel),
        2 => Ok(CarrierCallKind::Reconcile),
        _ => Err(invalid()),
    }
}

fn decode_bool(input: &mut Decoder<'_>) -> Result<bool, RepositoryError> {
    match input.u8()? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(invalid()),
    }
}

pub(super) fn encode_begin(
    out: &mut Encoder,
    begin: &CarrierCallBegin,
) -> Result<(), RepositoryError> {
    CarrierCallBegin::new(
        begin.operation_id,
        begin.sequence,
        begin.expected_revision,
        begin.kind,
    )?;
    out.bytes(&begin.operation_id.as_bytes())?;
    out.u32(begin.sequence)?;
    out.u64(begin.expected_revision)?;
    encode_kind(out, begin.kind)
}

pub(super) fn decode_begin(input: &mut Decoder<'_>) -> Result<CarrierCallBegin, RepositoryError> {
    CarrierCallBegin::new(
        decode_operation(input)?,
        input.u32()?,
        input.u64()?,
        decode_kind(input)?,
    )
}

fn encode_claim(out: &mut Encoder, claim: CarrierCallClaim) -> Result<(), RepositoryError> {
    out.bytes(&claim.operation_id.as_bytes())?;
    out.u32(claim.sequence)?;
    out.u64(claim.revision)?;
    encode_anchor(out, claim.anchor)
}

fn decode_claim(input: &mut Decoder<'_>) -> Result<CarrierCallClaim, RepositoryError> {
    Ok(CarrierCallClaim {
        operation_id: decode_operation(input)?,
        sequence: input.u32()?,
        revision: input.u64()?,
        anchor: decode_anchor(input)?,
    })
}

pub(super) fn encode_completion(
    out: &mut Encoder,
    value: &CarrierCallCompletion,
) -> Result<(), RepositoryError> {
    CarrierCallCompletion::new(value.claim, value.outcome)?;
    encode_claim(out, value.claim)?;
    match value.outcome {
        CarrierCallOutcome::Ambiguous => out.u8(0),
        CarrierCallOutcome::Definitive(result) => {
            out.u8(1)?;
            encode_attempt_state(out, attempt_state_from_reconciliation(result))
        }
    }
}

pub(super) fn decode_completion(
    input: &mut Decoder<'_>,
) -> Result<CarrierCallCompletion, RepositoryError> {
    let claim = decode_claim(input)?;
    let outcome = match input.u8()? {
        0 => CarrierCallOutcome::Ambiguous,
        1 => {
            let result = definitive_from_state(decode_attempt_state(input)?)?;
            validate_definitive(claim.operation_id, result)?;
            CarrierCallOutcome::Definitive(result)
        }
        _ => return Err(invalid()),
    };
    CarrierCallCompletion::new(claim, outcome)
}

pub(super) fn encode_extension(
    out: &mut Encoder,
    model: &RepositoryContractModel,
) -> Result<(), RepositoryError> {
    out.u32_len(model.carrier_calls.len())?;
    for record in model.carrier_calls.values() {
        encode_claim(
            out,
            CarrierCallClaim {
                operation_id: record.operation_id,
                sequence: record.sequence,
                revision: record.revision,
                anchor: record.anchor,
            },
        )?;
        match record.phase {
            CarrierCallPhase::InFlight {
                kind,
                cancellation_pending,
            } => {
                out.u8(0)?;
                encode_kind(out, kind)?;
                out.u8(u8::from(cancellation_pending))?;
            }
            CarrierCallPhase::Uncertain {
                cancellation_pending,
            } => {
                out.u8(1)?;
                out.u8(u8::from(cancellation_pending))?;
            }
            CarrierCallPhase::Resolved => out.u8(2)?,
        }
    }
    Ok(())
}

pub(super) fn decode_extension(
    input: &mut Decoder<'_>,
) -> Result<BTreeMap<(DurableOperationId, u32), CarrierCallRecord>, RepositoryError> {
    let count = input
        .tree_count::<(DurableOperationId, u32), CarrierCallRecord>(MAX_CARRIER_CALL_RECORDS)?;
    if count == 0 {
        return Err(invalid());
    }
    let mut records = BTreeMap::new();
    for _ in 0..count {
        let value = decode_claim(input)?;
        let phase = match input.u8()? {
            0 => CarrierCallPhase::InFlight {
                kind: decode_kind(input)?,
                cancellation_pending: decode_bool(input)?,
            },
            1 => CarrierCallPhase::Uncertain {
                cancellation_pending: decode_bool(input)?,
            },
            2 => CarrierCallPhase::Resolved,
            _ => return Err(invalid()),
        };
        insert_canonical(
            &mut records,
            (value.operation_id, value.sequence),
            CarrierCallRecord {
                operation_id: value.operation_id,
                sequence: value.sequence,
                revision: value.revision,
                anchor: value.anchor,
                phase,
            },
        )?;
    }
    Ok(records)
}
