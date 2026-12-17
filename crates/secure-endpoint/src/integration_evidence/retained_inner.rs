//! Seal the actual original Olm frame with its immutable fanout bindings.
//! Presence of a capsule never grants permission to submit or change a route.
use super::EvidenceStorageKeys;
use super::{
    AtomicDmEvidenceRequest, CarrierOperationId, Digest, EndpointError, MAX_PATH_INNER_BYTES_V1,
    OpaqueStateHandle, PairwiseSessionRecord, RepositoryContractModel, RepositoryMutation,
    SealedSubmission, Sha256, Zeroizing, aead_seal, sealed_state, sent_ack_context,
    state_aead_nonce,
};
use wobbegong_secure_repository::{
    MAX_RETAINED_INNER_CAPSULE_BYTES_V1, RetainedInnerCapsuleV1, StoreGeneration,
};
const MAGIC: &[u8; 8] = b"WBGOINR1";
const DOMAIN: &[u8] = b"wobbegong.secure-v1.retained-inner\0";
const HEADER: usize = 8 + 9 * 32 + 8 + 4;
pub(super) const SEALED_OVERHEAD: usize =
    HEADER + 1 + super::AEAD_NONCE_BYTES + super::AEAD_TAG_BYTES;
const MAX_SEALED: usize = MAX_PATH_INNER_BYTES_V1 + SEALED_OVERHEAD;
const _: () = assert!(MAX_SEALED == MAX_RETAINED_INNER_CAPSULE_BYTES_V1);

fn aad(
    repository: &RepositoryContractModel,
    event: OpaqueStateHandle,
    content: OpaqueStateHandle,
    operation: CarrierOperationId,
    generation: StoreGeneration,
) -> Vec<u8> {
    let mut bytes = DOMAIN.to_vec();
    bytes.extend_from_slice(&repository.profile().schema_version().to_be_bytes());
    bytes.extend_from_slice(&repository.profile().wire_profile().to_be_bytes());
    bytes.extend_from_slice(&repository.anchor().writer_epoch().as_bytes());
    bytes.extend_from_slice(&event.as_bytes());
    bytes.extend_from_slice(&content.as_bytes());
    bytes.extend_from_slice(&operation.as_bytes());
    bytes.extend_from_slice(&generation.get().to_be_bytes());
    bytes
}

pub(super) fn mutations(
    repository: &RepositoryContractModel,
    request: &AtomicDmEvidenceRequest<'_>,
    content: OpaqueStateHandle,
    event_digest: [u8; 32],
    session: &PairwiseSessionRecord,
    submission: &SealedSubmission,
    inner: &[u8],
) -> Result<[RepositoryMutation; 2], EndpointError> {
    if inner.is_empty() || inner.len() > MAX_PATH_INNER_BYTES_V1 || session.version == 0 {
        return Err(EndpointError::EnvelopeBounds);
    }
    let event =
        sent_ack_context::event_claim(request.event.author_identity, request.event.event_id)?;
    let operation = submission.durable_operation_id();
    let mut plain = Zeroizing::new(Vec::with_capacity(HEADER + inner.len()));
    plain.extend_from_slice(MAGIC);
    for binding in [
        event.as_bytes(),
        operation.as_bytes(),
        event_digest,
        session.recipient_identity.to_bytes(),
        session.recipient_device.to_bytes(),
        session.recipient_olm_identity_key,
        session.ratchet_handle.as_bytes(),
        session.prekey_claim.as_bytes(),
        Sha256::digest(submission.ciphertext().as_bytes()).into(),
    ] {
        plain.extend_from_slice(&binding);
    }
    plain.extend_from_slice(&session.version.to_be_bytes());
    plain.extend_from_slice(
        &u32::try_from(inner.len())
            .map_err(|_| EndpointError::EnvelopeBounds)?
            .to_be_bytes(),
    );
    plain.extend_from_slice(inner);
    let generation = StoreGeneration::new(
        repository
            .anchor()
            .generation()
            .get()
            .checked_add(1)
            .ok_or(EndpointError::InvalidSessionState)?,
    )
    .map_err(|_| EndpointError::InvalidSessionState)?;
    let nonce = state_aead_nonce()?;
    let sealed = sealed_state(&aead_seal(
        request.keys.ratchet,
        nonce.as_bytes(),
        &plain,
        &aad(repository, event, content, operation, generation),
    )?)?;
    let record = RetainedInnerCapsuleV1::new(event, operation, nonce, sealed)
        .map_err(|_| EndpointError::RepositoryCommitFailure)?;
    Ok([
        RepositoryMutation::ClaimStateAeadNonce(nonce),
        RepositoryMutation::RecordRetainedInnerV1(record),
    ])
}

fn decrypt(
    repository: &RepositoryContractModel,
    operation: CarrierOperationId,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<Zeroizing<Vec<u8>>, EndpointError> {
    let record = repository
        .retained_inner_v1(operation)
        .ok_or(EndpointError::AuthorizationRejected)?;
    let event = repository
        .event_commit(record.event())
        .ok_or(EndpointError::AuthorizationRejected)?;
    if !(SEALED_OVERHEAD + 1..=MAX_SEALED).contains(&record.sealed().as_bytes().len())
        || super::sealed_value_nonce(record.sealed())? != record.nonce()
        || !repository.has_state_aead_nonce(record.nonce())
    {
        return Err(EndpointError::AuthorizationRejected);
    }
    Ok(Zeroizing::new(super::aead_open(
        keys.ratchet,
        record.sealed().as_bytes(),
        &aad(
            repository,
            record.event(),
            event.content_handle(),
            operation,
            event.contract_commit().generation(),
        ),
    )?))
}

pub(super) struct OpenedInner {
    plaintext: Zeroizing<Vec<u8>>,
}
impl OpenedInner {
    pub(super) fn inner(&self) -> &[u8] {
        &self.plaintext[HEADER..]
    }
}

fn validate_header(
    bytes: &[u8],
    bindings: &[[u8; 32]; 9],
    version: u64,
) -> Result<(), EndpointError> {
    if !(HEADER + 1..=HEADER + MAX_PATH_INNER_BYTES_V1).contains(&bytes.len())
        || &bytes[..8] != MAGIC
        || version == 0
    {
        return Err(EndpointError::AuthorizationRejected);
    }
    for (index, binding) in bindings.iter().enumerate() {
        if &bytes[8 + index * 32..8 + (index + 1) * 32] != binding {
            return Err(EndpointError::AuthorizationRejected);
        }
    }
    let stored_version = u64::from_be_bytes(
        bytes[296..304]
            .try_into()
            .map_err(|_| EndpointError::EnvelopeBounds)?,
    );
    let length = usize::try_from(u32::from_be_bytes(
        bytes[304..HEADER]
            .try_into()
            .map_err(|_| EndpointError::EnvelopeBounds)?,
    ))
    .map_err(|_| EndpointError::EnvelopeBounds)?;
    if stored_version != version
        || length == 0
        || length > MAX_PATH_INNER_BYTES_V1
        || HEADER.checked_add(length) != Some(bytes.len())
    {
        return Err(EndpointError::AuthorizationRejected);
    }
    Ok(())
}

// Caller supplies a context authenticated through sent_ack_context, after its
// own current-owner/peer authorization. This creates no send or route authority.
pub(super) fn open(
    repository: &RepositoryContractModel,
    claim: OpaqueStateHandle,
    context: &sent_ack_context::Context,
    operation: CarrierOperationId,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<OpenedInner, EndpointError> {
    let row = context
        .recipients
        .iter()
        .find(|r| r.operation == operation)
        .ok_or(EndpointError::AuthorizationRejected)?;
    let record = repository
        .retained_inner_v1(operation)
        .ok_or(EndpointError::AuthorizationRejected)?;
    if record.event() != claim || record.operation() != operation {
        return Err(EndpointError::AuthorizationRejected);
    }
    let original = repository
        .outbox_intent(operation)
        .ok_or(EndpointError::AuthorizationRejected)?
        .submission();
    let plaintext = decrypt(repository, operation, keys)?;
    validate_header(
        &plaintext,
        &[
            claim.as_bytes(),
            operation.as_bytes(),
            context.event_digest,
            context.peer_identity().to_bytes(),
            row.device.to_bytes(),
            row.olm,
            row.ratchet.as_bytes(),
            row.prekey.as_bytes(),
            Sha256::digest(original.ciphertext().as_bytes()).into(),
        ],
        row.version,
    )?;
    let opened = OpenedInner { plaintext };
    super::decode_canonical_olm_message_frame_v1(opened.inner(), MAX_PATH_INNER_BYTES_V1)
        .map_err(|_| EndpointError::AuthorizationRejected)?;
    Ok(opened)
}

#[cfg(test)]
pub(super) fn open_control(
    repository: &RepositoryContractModel,
    operation: CarrierOperationId,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<Zeroizing<Vec<u8>>, EndpointError> {
    decrypt(repository, operation, keys)
}

#[cfg(test)]
mod parser_tests {
    use super::*;
    fn fixture() -> (Vec<u8>, [[u8; 32]; 9]) {
        let bindings = std::array::from_fn(|i| [u8::try_from(i + 1).unwrap(); 32]);
        let inner = super::super::encode_native_olm(0, b"public opaque framing fixture").unwrap();
        let mut bytes = MAGIC.to_vec();
        for binding in bindings {
            bytes.extend_from_slice(&binding);
        }
        bytes.extend_from_slice(&1u64.to_be_bytes());
        bytes.extend_from_slice(&u32::try_from(inner.len()).unwrap().to_be_bytes());
        bytes.extend_from_slice(&inner);
        (bytes, bindings)
    }
    #[test]
    fn capsule_header_refuses_each_binding_version_length_and_truncation() {
        let (bytes, bindings) = fixture();
        validate_header(&bytes, &bindings, 1).unwrap();
        for length in 0..bytes.len() {
            assert!(validate_header(&bytes[..length], &bindings, 1).is_err());
        }
        for index in 0..9 {
            let mut wrong = bindings;
            wrong[index][0] ^= 1;
            assert!(validate_header(&bytes, &wrong, 1).is_err());
        }
        assert!(validate_header(&bytes, &bindings, 0).is_err());
        assert!(validate_header(&bytes, &bindings, 2).is_err());
        for length in [
            0,
            u32::MAX,
            u32::try_from(MAX_PATH_INNER_BYTES_V1 + 1).unwrap(),
        ] {
            let mut wrong = bytes.clone();
            wrong[304..HEADER].copy_from_slice(&length.to_be_bytes());
            assert!(validate_header(&wrong, &bindings, 1).is_err());
        }
        let mut wrong = bytes.clone();
        wrong[0] ^= 1;
        assert!(validate_header(&wrong, &bindings, 1).is_err());
        let mut wrong = bytes;
        wrong.push(0);
        assert!(validate_header(&wrong, &bindings, 1).is_err());
    }
}
