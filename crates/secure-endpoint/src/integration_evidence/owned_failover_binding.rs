//! Fixed authenticated binding between an original inner and one later wrapper.
use super::{
    CarrierOperationId, DeviceId, Digest, EndpointError, EvidenceStorageKeys, OpaqueStateHandle,
    RepositoryContractModel, RepositoryMutation, SealedSubmission, Sha256, Zeroizing, rejected,
    sent_ack_context,
};
use wobbegong_secure_repository::RouteFailoverBindingV1;
const MAGIC: &[u8; 8] = b"WBGFLVR1";
const LENGTH: usize = 8 + 8 * 32 + 4 + 8;
const SEALED: usize = LENGTH + 1 + super::super::AEAD_NONCE_BYTES + super::super::AEAD_TAG_BYTES;

pub(super) struct Binding<'a> {
    pub(super) claim: OpaqueStateHandle,
    pub(super) context: &'a sent_ack_context::Context,
    pub(super) operation: CarrierOperationId,
    pub(super) device: DeviceId,
    pub(super) sequence: u32,
    pub(super) inner: &'a [u8],
    pub(super) submission: &'a SealedSubmission,
}
fn aad(model: &RepositoryContractModel, b: &Binding<'_>) -> Result<Vec<u8>, EndpointError> {
    let event = model.event_commit(b.claim).ok_or_else(rejected)?;
    let mut bytes = b"wobbegong.secure-v1.route-failover\0".to_vec();
    bytes.extend_from_slice(&model.profile().schema_version().to_be_bytes());
    bytes.extend_from_slice(&model.profile().wire_profile().to_be_bytes());
    bytes.extend_from_slice(&model.anchor().writer_epoch().as_bytes());
    bytes.extend_from_slice(&b.claim.as_bytes());
    bytes.extend_from_slice(&event.content_handle().as_bytes());
    bytes.extend_from_slice(&event.contract_commit().generation().get().to_be_bytes());
    Ok(bytes)
}
fn prefix(b: &Binding<'_>) -> Zeroizing<Vec<u8>> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(LENGTH));
    bytes.extend_from_slice(MAGIC);
    for v in [
        b.claim.as_bytes(),
        b.operation.as_bytes(),
        b.context.event_digest,
        b.context.peer_identity().to_bytes(),
        b.device.to_bytes(),
        Sha256::digest(b.inner).into(),
        Sha256::digest(b.submission.ciphertext().as_bytes()).into(),
    ] {
        bytes.extend_from_slice(&v);
    }
    bytes
}
pub(super) fn seal(
    model: &RepositoryContractModel,
    b: &Binding<'_>,
    commitment: [u8; 32],
    epoch: u64,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<[RepositoryMutation; 2], EndpointError> {
    let mut plain = prefix(b);
    plain.extend_from_slice(&commitment);
    plain.extend_from_slice(&b.sequence.to_be_bytes());
    plain.extend_from_slice(&epoch.to_be_bytes());
    let nonce = super::super::state_aead_nonce()?;
    let sealed = super::super::sealed_state(&super::super::aead_seal(
        keys.ratchet,
        nonce.as_bytes(),
        &plain,
        &aad(model, b)?,
    )?)?;
    let record = RouteFailoverBindingV1::new(b.claim, b.operation, b.sequence, nonce, sealed)
        .map_err(|_| rejected())?;
    Ok([
        RepositoryMutation::ClaimStateAeadNonce(nonce),
        RepositoryMutation::RecordRouteFailoverV1(record),
    ])
}
pub(super) fn open(
    model: &RepositoryContractModel,
    b: &Binding<'_>,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<([u8; 32], u64), EndpointError> {
    let record = model
        .route_failover_v1(b.operation, b.sequence)
        .ok_or_else(rejected)?;
    if record.event() != b.claim
        || record.operation() != b.operation
        || record.sequence() != b.sequence
        || record.sealed().as_bytes().len() != SEALED
        || !model.has_state_aead_nonce(record.nonce())
        || super::super::sealed_value_nonce(record.sealed())? != record.nonce()
    {
        return Err(rejected());
    }
    let plain = Zeroizing::new(super::super::aead_open(
        keys.ratchet,
        record.sealed().as_bytes(),
        &aad(model, b)?,
    )?);
    let expected = prefix(b);
    if plain.len() != LENGTH
        || !plain.starts_with(&expected)
        || plain[264..268] != b.sequence.to_be_bytes()
    {
        return Err(rejected());
    }
    let commitment: [u8; 32] = plain[232..264].try_into().map_err(|_| rejected())?;
    let epoch = u64::from_be_bytes(plain[268..276].try_into().map_err(|_| rejected())?);
    if commitment == [0; 32] || epoch == 0 {
        return Err(rejected());
    }
    Ok((commitment, epoch))
}
