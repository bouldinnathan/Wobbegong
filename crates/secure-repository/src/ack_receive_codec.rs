//! Exact additive tags 32/33 and snapshot tail 6; legacy bytes stay unchanged.

use super::ack_receive::{
    MAX_RECEIVED_ACK_RESULT_BYTES, MAX_SENT_ACK_CONTEXT_BYTES, ReceivedDeviceAckBatch,
    ReceivedDeviceAckRecord, SentEventAckContext, SentEventAckRecord,
};
use super::transaction_codec::{
    Decoder, Encoder, decode_handle, decode_operation, decode_ratchet_advance,
    encode_ratchet_advance,
};
use super::{
    BTreeMap, ContractCommit, MAX_EVENT_COMMITS, MAX_OUTBOX_OPERATIONS, OpaqueAckClaim,
    OpaqueStateHandle, RepositoryContractModel, RepositoryError, SealedState, StateAeadNonce,
};

pub(super) fn encode_context(
    out: &mut Encoder,
    context: &SentEventAckContext,
) -> Result<(), RepositoryError> {
    context.validate()?;
    out.bytes(&context.event.as_bytes())?;
    out.bytes(&context.nonce.as_bytes())?;
    out.sealed(&context.sealed)
}

fn bounded_sealed(input: &mut Decoder<'_>, maximum: usize) -> Result<SealedState, RepositoryError> {
    let length = input.length(maximum)?;
    SealedState::from_sealed_bytes(input.copying_bytes(length, 1)?)
}

pub(super) fn decode_context(
    input: &mut Decoder<'_>,
) -> Result<SentEventAckContext, RepositoryError> {
    let event = decode_handle(input)?;
    let nonce = StateAeadNonce::from_opaque_bytes(input.array()?)?;
    SentEventAckContext::new(
        event,
        nonce,
        bounded_sealed(input, MAX_SENT_ACK_CONTEXT_BYTES)?,
    )
}

pub(super) fn encode_batch(
    out: &mut Encoder,
    batch: &ReceivedDeviceAckBatch,
) -> Result<(), RepositoryError> {
    batch.validate()?;
    out.bytes(&batch.replay.as_bytes())?;
    out.bytes(&batch.request_digest)?;
    out.bytes(&batch.event.as_bytes())?;
    out.bytes(&batch.operation.as_bytes())?;
    out.bytes(&batch.device_claim.as_bytes())?;
    encode_ratchet_advance(out, &batch.ratchet)?;
    out.sealed(&batch.result)?;
    out.bytes(&batch.result_nonce.as_bytes())
}

pub(super) fn decode_batch(
    input: &mut Decoder<'_>,
) -> Result<ReceivedDeviceAckBatch, RepositoryError> {
    input.charge(super::snapshot_backing::collection(2))?;
    ReceivedDeviceAckBatch::new(
        decode_handle(input)?,
        input.array()?,
        decode_handle(input)?,
        decode_operation(input)?,
        OpaqueAckClaim::from_opaque_bytes(input.array()?)?,
        decode_ratchet_advance(input)?,
        bounded_sealed(input, MAX_RECEIVED_ACK_RESULT_BYTES)?,
        StateAeadNonce::from_opaque_bytes(input.array()?)?,
    )
}

pub(super) fn encode_extension(
    out: &mut Encoder,
    model: &RepositoryContractModel,
) -> Result<(), RepositoryError> {
    out.u32_len(model.sent_event_ack_contexts.len())?;
    for record in model.sent_event_ack_contexts.values() {
        encode_context(out, &record.context)?;
        super::snapshot_codec::encode_anchor(out, record.commit.anchor())?;
    }
    out.u32_len(model.received_device_acks.len())?;
    for record in model.received_device_acks.values() {
        out.bytes(&record.replay.as_bytes())?;
        out.bytes(&record.request_digest)?;
        out.bytes(&record.event.as_bytes())?;
        out.bytes(&record.operation.as_bytes())?;
        out.bytes(&record.device_claim.as_bytes())?;
        out.bytes(&record.ratchet.as_bytes())?;
        out.u64(record.version)?;
        out.sealed(&record.result)?;
        out.bytes(&record.result_nonce.as_bytes())?;
        super::snapshot_codec::encode_anchor(out, record.commit.anchor())?;
    }
    Ok(())
}

type Extension = (
    BTreeMap<OpaqueStateHandle, SentEventAckRecord>,
    BTreeMap<OpaqueStateHandle, ReceivedDeviceAckRecord>,
);
pub(super) fn decode_extension(input: &mut Decoder<'_>) -> Result<Extension, RepositoryError> {
    let mut sent = BTreeMap::new();
    let mut received = BTreeMap::new();
    for _ in 0..input.tree_count::<OpaqueStateHandle, SentEventAckRecord>(MAX_EVENT_COMMITS)? {
        let context = decode_context(input)?;
        let anchor = super::snapshot_codec::decode_anchor(input)?;
        let key = context.event;
        super::snapshot_codec::insert_canonical(
            &mut sent,
            key,
            SentEventAckRecord {
                context,
                commit: ContractCommit {
                    generation: anchor.generation(),
                    anchor,
                },
            },
        )?;
    }
    for _ in
        0..input.tree_count::<OpaqueStateHandle, ReceivedDeviceAckRecord>(MAX_OUTBOX_OPERATIONS)?
    {
        let replay = decode_handle(input)?;
        let request_digest = input.array()?;
        let event = decode_handle(input)?;
        let operation = decode_operation(input)?;
        let device_claim = OpaqueAckClaim::from_opaque_bytes(input.array()?)?;
        let ratchet = decode_handle(input)?;
        let version = input.u64()?;
        let result = bounded_sealed(input, MAX_RECEIVED_ACK_RESULT_BYTES)?;
        let result_nonce = StateAeadNonce::from_opaque_bytes(input.array()?)?;
        let anchor = super::snapshot_codec::decode_anchor(input)?;
        let record = ReceivedDeviceAckRecord {
            replay,
            request_digest,
            event,
            operation,
            device_claim,
            ratchet,
            version,
            result,
            result_nonce,
            commit: ContractCommit {
                generation: anchor.generation(),
                anchor,
            },
        };
        super::snapshot_codec::insert_canonical(&mut received, replay, record)?;
    }
    if sent.is_empty() {
        return Err(RepositoryError::InvalidSnapshotEncoding);
    }
    Ok((sent, received))
}
