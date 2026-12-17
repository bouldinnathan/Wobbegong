//! Additive internal transaction tag36 and canonical optional snapshot tail8.
use super::snapshot_codec::{decode_anchor, encode_anchor, insert_canonical};
use super::transaction_codec::{Decoder, Encoder, decode_handle, decode_operation};
use super::{
    BTreeMap, ContractCommit, DurableOperationId, FileExportIntentV1, FileExportRecordV1,
    FileExportSourceV1, MAX_FILE_EXPORT_INTENTS, MAX_FILE_EXPORT_PACKAGE_BYTES,
    MAX_FILE_EXPORT_TOTAL_BYTES, RepositoryContractModel, RepositoryError, SealedState,
};

pub(super) fn encode_intent(
    out: &mut Encoder,
    intent: &FileExportIntentV1,
) -> Result<(), RepositoryError> {
    if intent.package.as_bytes().len() > MAX_FILE_EXPORT_PACKAGE_BYTES {
        return Err(RepositoryError::InvalidFileExportIntent);
    }
    out.bytes(&intent.operation.as_bytes())?;
    let (tag, claim) = match intent.source {
        FileExportSourceV1::Dm(claim) => (0, claim),
        FileExportSourceV1::IncomingAck(claim) => (1, claim),
    };
    out.u8(tag)?;
    out.bytes(&claim.as_bytes())?;
    out.bytes(&intent.context.as_bytes())?;
    out.sealed(&intent.package)?;
    out.bytes(&intent.authorization)
}
pub(super) fn decode_intent(
    input: &mut Decoder<'_>,
) -> Result<FileExportIntentV1, RepositoryError> {
    let operation = decode_operation(input)?;
    let tag = input.u8()?;
    let claim = decode_handle(input)?;
    let source = match tag {
        0 => FileExportSourceV1::Dm(claim),
        1 => FileExportSourceV1::IncomingAck(claim),
        _ => return Err(RepositoryError::InvalidFileExportIntent),
    };
    let context = decode_handle(input)?;
    let len = input.length(MAX_FILE_EXPORT_PACKAGE_BYTES)?;
    let package = SealedState::from_sealed_bytes(input.copying_bytes(len, 1)?)?;
    let authorization = input.array()?;
    FileExportIntentV1::new(operation, source, context, package, authorization)
}
pub(super) fn encode_extension(
    out: &mut Encoder,
    model: &RepositoryContractModel,
) -> Result<(), RepositoryError> {
    out.u32_len(model.file_export_intents.len())?;
    for record in model.file_export_intents.values() {
        encode_intent(out, &record.intent)?;
        encode_anchor(out, record.commit.anchor())?;
    }
    Ok(())
}
pub(super) fn decode_extension(
    input: &mut Decoder<'_>,
) -> Result<BTreeMap<DurableOperationId, FileExportRecordV1>, RepositoryError> {
    let count =
        input.tree_count::<DurableOperationId, FileExportRecordV1>(MAX_FILE_EXPORT_INTENTS)?;
    if count == 0 {
        return Err(RepositoryError::InvalidFileExportIntent);
    }
    let mut records = BTreeMap::new();
    let mut total = 0usize;
    for _ in 0..count {
        let intent = decode_intent(input)?;
        total = total
            .checked_add(intent.package.as_bytes().len())
            .ok_or(RepositoryError::InvalidFileExportIntent)?;
        if total > MAX_FILE_EXPORT_TOTAL_BYTES {
            return Err(RepositoryError::InvalidFileExportIntent);
        }
        let anchor = decode_anchor(input)?;
        let commit = ContractCommit {
            generation: anchor.generation(),
            anchor,
        };
        insert_canonical(
            &mut records,
            intent.operation,
            FileExportRecordV1 { intent, commit },
        )?;
    }
    Ok(records)
}
