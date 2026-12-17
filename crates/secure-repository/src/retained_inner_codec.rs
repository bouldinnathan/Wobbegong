//! Additive transaction tag43 and optional canonical snapshot tail12.
use super::snapshot_codec::insert_canonical;
use super::transaction_codec::{Decoder, Encoder, decode_handle};
use super::{
    BTreeMap, DurableOperationId, MAX_OUTBOX_OPERATIONS, MAX_RETAINED_INNER_CAPSULE_BYTES_V1,
    RepositoryContractModel, RepositoryError, RetainedInnerCapsuleV1, SealedState, StateAeadNonce,
};

pub(super) fn encode(
    out: &mut Encoder,
    record: &RetainedInnerCapsuleV1,
) -> Result<(), RepositoryError> {
    out.bytes(&record.operation.as_bytes())?;
    out.bytes(&record.event.as_bytes())?;
    out.bytes(&record.nonce.as_bytes())?;
    out.sealed(&record.sealed)
}
pub(super) fn decode(input: &mut Decoder<'_>) -> Result<RetainedInnerCapsuleV1, RepositoryError> {
    let operation = DurableOperationId::from_opaque_bytes(input.array()?)
        .map_err(|_| RepositoryError::InvalidEventCommit)?;
    let event = decode_handle(input)?;
    let nonce = StateAeadNonce::from_opaque_bytes(input.array()?)?;
    let length = input.length(MAX_RETAINED_INNER_CAPSULE_BYTES_V1)?;
    let sealed = SealedState::from_sealed_bytes(input.copying_bytes(length, 1)?)?;
    RetainedInnerCapsuleV1::new(event, operation, nonce, sealed)
}
pub(super) fn encode_extension(
    out: &mut Encoder,
    model: &RepositoryContractModel,
) -> Result<(), RepositoryError> {
    out.u32_len(model.retained_inner.len())?;
    for record in model.retained_inner.values() {
        encode(out, record)?;
    }
    Ok(())
}
pub(super) fn decode_extension(
    input: &mut Decoder<'_>,
) -> Result<BTreeMap<DurableOperationId, RetainedInnerCapsuleV1>, RepositoryError> {
    let count =
        input.tree_count::<DurableOperationId, RetainedInnerCapsuleV1>(MAX_OUTBOX_OPERATIONS)?;
    if count == 0 {
        return Err(RepositoryError::InvalidEventCommit);
    }
    let mut records = BTreeMap::new();
    for _ in 0..count {
        let record = decode(input)?;
        insert_canonical(&mut records, record.operation, record)?;
    }
    Ok(records)
}
