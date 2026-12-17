//! Additive automatic retry transaction tag 45 and optional snapshot tail 14.
use super::snapshot_codec::insert_canonical;
use super::transaction_codec::{Decoder, Encoder, decode_operation};
use super::{
    BTreeMap, CarrierRetryRecordV1, CarrierRetryReservationV1, DurableOperationId,
    MAX_CARRIER_CALL_RECORDS, RepositoryContractModel, RepositoryError,
};

pub(super) fn encode(
    out: &mut Encoder,
    r: &CarrierRetryReservationV1,
) -> Result<(), RepositoryError> {
    CarrierRetryReservationV1::new(
        r.operation,
        r.sequence,
        r.expected_reservations,
        r.expected_call_revision,
        r.observed_ms,
    )?;
    out.bytes(&r.operation.as_bytes())?;
    out.u32(r.sequence)?;
    out.u32(r.expected_reservations)?;
    out.u64(r.expected_call_revision)?;
    out.u64(r.observed_ms)
}
pub(super) fn decode(
    input: &mut Decoder<'_>,
) -> Result<CarrierRetryReservationV1, RepositoryError> {
    CarrierRetryReservationV1::new(
        decode_operation(input)?,
        input.u32()?,
        input.u32()?,
        input.u64()?,
        input.u64()?,
    )
}
pub(super) fn encode_extension(
    out: &mut Encoder,
    model: &RepositoryContractModel,
) -> Result<(), RepositoryError> {
    out.u32_len(model.carrier_retries.len())?;
    for r in model.carrier_retries.values() {
        out.bytes(&r.operation.as_bytes())?;
        out.u32(r.sequence)?;
        out.u32(r.reservations)?;
        out.u64(r.call_revision)?;
        out.u64(r.observed_ms)?;
        out.u64(r.next_due_ms)?;
    }
    Ok(())
}
pub(super) fn decode_extension(
    input: &mut Decoder<'_>,
) -> Result<BTreeMap<(DurableOperationId, u32), CarrierRetryRecordV1>, RepositoryError> {
    let count = input
        .tree_count::<(DurableOperationId, u32), CarrierRetryRecordV1>(MAX_CARRIER_CALL_RECORDS)?;
    if count == 0 {
        return Err(RepositoryError::InvalidSnapshotEncoding);
    }
    let mut records = BTreeMap::new();
    for _ in 0..count {
        let r = CarrierRetryRecordV1 {
            operation: decode_operation(input)?,
            sequence: input.u32()?,
            reservations: input.u32()?,
            call_revision: input.u64()?,
            observed_ms: input.u64()?,
            next_due_ms: input.u64()?,
        };
        insert_canonical(&mut records, (r.operation, r.sequence), r)?;
    }
    Ok(records)
}
