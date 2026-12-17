//! Additive internal transaction tag40 and optional canonical snapshot tail10.
use super::snapshot_codec::insert_canonical;
use super::transaction_codec::{Decoder, Encoder, decode_handle};
use super::{
    BTreeMap, MAX_STORED_ROUTE_BYTES_V1, MAX_STORED_ROUTES_V1, OpaqueStateHandle,
    RepositoryContractModel, RepositoryError, SealedState, StateAeadNonce, StoredRouteRecordV1,
};
pub(super) fn encode(
    out: &mut Encoder,
    record: &StoredRouteRecordV1,
) -> Result<(), RepositoryError> {
    out.bytes(&record.scope.as_bytes())?;
    out.bytes(&record.local_identity.as_bytes())?;
    out.bytes(&record.local_device.as_bytes())?;
    out.bytes(&record.peer_identity.as_bytes())?;
    out.u64(record.epoch)?;
    out.bytes(&record.commitment.as_bytes())?;
    out.bytes(&record.nonce.as_bytes())?;
    out.sealed(&record.sealed)
}
pub(super) fn decode(input: &mut Decoder<'_>) -> Result<StoredRouteRecordV1, RepositoryError> {
    let scope = decode_handle(input)?;
    let identity = decode_handle(input)?;
    let device = decode_handle(input)?;
    let peer = decode_handle(input)?;
    let epoch = input.u64()?;
    let commitment = decode_handle(input)?;
    let nonce = StateAeadNonce::from_opaque_bytes(input.array()?)?;
    let length = input.length(MAX_STORED_ROUTE_BYTES_V1)?;
    let sealed = SealedState::from_sealed_bytes(input.copying_bytes(length, 1)?)?;
    StoredRouteRecordV1::new(
        scope, identity, device, peer, epoch, commitment, sealed, nonce,
    )
}
pub(super) fn encode_extension(
    out: &mut Encoder,
    model: &RepositoryContractModel,
) -> Result<(), RepositoryError> {
    out.u32_len(model.stored_routes.len())?;
    for record in model.stored_routes.values() {
        encode(out, record)?;
    }
    Ok(())
}
pub(super) fn decode_extension(
    input: &mut Decoder<'_>,
) -> Result<BTreeMap<OpaqueStateHandle, StoredRouteRecordV1>, RepositoryError> {
    let count = input.tree_count::<OpaqueStateHandle, StoredRouteRecordV1>(MAX_STORED_ROUTES_V1)?;
    if count == 0 {
        return Err(RepositoryError::InvalidRouteState);
    }
    let mut records = BTreeMap::new();
    for _ in 0..count {
        let record = decode(input)?;
        insert_canonical(&mut records, record.scope, record)?;
    }
    Ok(records)
}
