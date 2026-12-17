//! Optional snapshot tail13 and transaction tag44; empty legacy encodings unchanged.
use super::snapshot_codec::insert_canonical;
use super::transaction_codec::{Decoder, Encoder, decode_handle};
use super::{
    BTreeMap, DurableOperationId, MAX_ROUTE_FAILOVER_BINDING_BYTES_V1, RepositoryContractModel,
    RepositoryError, RouteFailoverBindingV1, SealedState, StateAeadNonce,
};
pub(super) fn encode(out: &mut Encoder, r: &RouteFailoverBindingV1) -> Result<(), RepositoryError> {
    out.bytes(&r.operation.as_bytes())?;
    out.u32(r.sequence)?;
    out.bytes(&r.event.as_bytes())?;
    out.bytes(&r.nonce.as_bytes())?;
    out.sealed(&r.sealed)
}
pub(super) fn decode(input: &mut Decoder<'_>) -> Result<RouteFailoverBindingV1, RepositoryError> {
    let operation = DurableOperationId::from_opaque_bytes(input.array()?)
        .map_err(|_| RepositoryError::InvalidCarrierJournal)?;
    let sequence = input.u32()?;
    let event = decode_handle(input)?;
    let nonce = StateAeadNonce::from_opaque_bytes(input.array()?)?;
    let length = input.length(MAX_ROUTE_FAILOVER_BINDING_BYTES_V1)?;
    let sealed = SealedState::from_sealed_bytes(input.copying_bytes(length, 1)?)?;
    RouteFailoverBindingV1::new(event, operation, sequence, nonce, sealed)
}
pub(super) fn encode_extension(
    out: &mut Encoder,
    model: &RepositoryContractModel,
) -> Result<(), RepositoryError> {
    out.u32_len(model.route_failovers.len())?;
    for record in model.route_failovers.values() {
        encode(out, record)?;
    }
    Ok(())
}
pub(super) fn decode_extension(
    input: &mut Decoder<'_>,
) -> Result<BTreeMap<(DurableOperationId, u32), RouteFailoverBindingV1>, RepositoryError> {
    let count = input.tree_count::<(DurableOperationId, u32), RouteFailoverBindingV1>(
        super::route_failover::MAX_BINDINGS,
    )?;
    if count == 0 {
        return Err(RepositoryError::InvalidCarrierJournal);
    }
    let mut records = BTreeMap::new();
    for _ in 0..count {
        let record = decode(input)?;
        insert_canonical(&mut records, (record.operation, record.sequence), record)?;
    }
    Ok(records)
}
