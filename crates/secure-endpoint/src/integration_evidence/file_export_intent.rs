//! Exact package retention under native custody; no filesystem or delivery claim.
#[cfg(test)]
#[path = "file_export_intent_tests.rs"]
mod tests;
use super::{
    ContractCommit, DeviceId, EncodedEncryptedFilePackageV1, EndpointError, EvidenceStorageKeys,
    ExpiryBucket, OwnedCarrierIntentV1, RecipientRoute, RepositoryContractModel,
    RepositoryTransaction, SealedSubmission, StoreAnchor,
    decode_canonical_encrypted_file_package_v1, file_package, owned_carrier_dispatch, owned_dm,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use std::fmt::{Debug, Formatter};
use wobbegong_carrier_api::DurableOperationId;
use wobbegong_secure_repository::{
    FileExportIntentV1, FileExportRecordV1, FileExportSourceV1, MAX_FILE_EXPORT_PACKAGE_BYTES,
    OpaqueStateHandle, RepositoryMutation, SealedState,
};
use zeroize::Zeroize;

/// Persistent evidence is not production sending, publication or `LocalDurable`.
pub const PRODUCTION_PERSISTENT_FILE_EXPORT_ENABLED: bool = false;
const CONTEXT: &[u8] = b"wobbegong.secure-v1.single-file-export-intent\0";
const AUTHORIZATION: &[u8] = b"wobbegong.secure-v1.single-file-export-authorization\0";

/// Exact committed package. Retain these bytes for explicit file reconciliation.
/// No filename, worker, native key or external-effect/delivery receipt is exposed.
pub struct PreparedFileExportV1 {
    operation: DurableOperationId,
    commit: ContractCommit,
    package: EncodedEncryptedFilePackageV1,
}
impl Debug for PreparedFileExportV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("PreparedFileExportV1([redacted])")
    }
}
impl Drop for PreparedFileExportV1 {
    fn drop(&mut self) {
        self.package.0.zeroize();
    }
}
impl PreparedFileExportV1 {
    /// Exact original operation; not permission to submit it again.
    #[must_use]
    pub const fn operation(&self) -> DurableOperationId {
        self.operation
    }
    /// Original installation commit, retained unchanged by inspection and retry.
    #[must_use]
    pub const fn commit(&self) -> ContractCommit {
        self.commit
    }
    /// Exact opaque package; inspection may return expired bytes for local recovery.
    #[must_use]
    pub const fn package(&self) -> &EncodedEncryptedFilePackageV1 {
        &self.package
    }
}

pub(super) struct Plan {
    transaction: Option<RepositoryTransaction>,
    record: FileExportRecordV1,
    fresh: bool,
}
impl Plan {
    pub(super) fn take_transaction(&mut self) -> Option<RepositoryTransaction> {
        self.transaction.take()
    }
    pub(super) fn finish(
        self,
        commit: Option<ContractCommit>,
        model: &RepositoryContractModel,
        owner: DeviceId,
        authorization: &VerifyingKey,
    ) -> Result<PreparedFileExportV1, EndpointError> {
        if self.transaction.is_some()
            || (self.fresh && commit != Some(self.record.commit()))
            || (!self.fresh && commit.is_some())
            || model.file_export_intent(self.record.intent().operation()) != Some(&self.record)
        {
            return Err(rejected());
        }
        inspect(
            model,
            model.anchor(),
            self.record.intent().operation(),
            owner,
            authorization,
        )
    }
}
const fn rejected() -> EndpointError {
    EndpointError::AuthorizationRejected
}

pub(super) fn inspect(
    model: &RepositoryContractModel,
    expected: StoreAnchor,
    operation: DurableOperationId,
    owner: DeviceId,
    authorization: &VerifyingKey,
) -> Result<PreparedFileExportV1, EndpointError> {
    model.verify_anchor(expected).map_err(|_| rejected())?;
    let record = model.file_export_intent(operation).ok_or(rejected())?;
    authorization
        .verify_strict(
            &statement(
                model,
                record.commit().generation().get(),
                owner,
                record.intent(),
            ),
            &Signature::from_bytes(record.intent().authorization()),
        )
        .map_err(|_| rejected())?;
    let bytes = record.intent().package().as_bytes();
    let parsed = decode_canonical_encrypted_file_package_v1(bytes, MAX_FILE_EXPORT_PACKAGE_BYTES)
        .map_err(|_| rejected())?;
    let original = model.exact_attempt(operation, 1).ok_or(rejected())?;
    if parsed.expiry_bucket() != original.expiry().unix_ms_bucket() {
        return Err(rejected());
    }
    Ok(PreparedFileExportV1 {
        operation,
        commit: record.commit(),
        package: EncodedEncryptedFilePackageV1(bytes.to_vec()),
    })
}

pub(super) fn prepare(
    model: &RepositoryContractModel,
    expected: StoreAnchor,
    intent: &OwnedCarrierIntentV1<'_>,
    keys: &EvidenceStorageKeys<'_>,
    owner: &owned_dm::OwnedSender<'_>,
    original: &SealedSubmission,
    now_ms: u64,
) -> Result<Plan, EndpointError> {
    // This is AFTER native managed-worker comparison. Reauthenticate exact
    // original endpoint source/eligibility and full route under fresh custody.
    let checked =
        owned_carrier_dispatch::prepare_file_export(model, expected, intent, keys, owner, now_ms)?;
    if checked != *original {
        return Err(rejected());
    }
    let (source, route) = match intent {
        // Source discovery alone cannot authorize a new route-bearing export.
        OwnedCarrierIntentV1::RestoredDm { .. } => return Err(rejected()),
        OwnedCarrierIntentV1::Dm { request, .. } => (
            request.file_export_source(owner)?,
            request.file_export_route(&checked)?,
        ),
        OwnedCarrierIntentV1::IncomingAck(request) => {
            (request.file_export_source(), request.file_export_route())
        }
    };
    prepare_authenticated(
        model,
        expected,
        source,
        owner.device,
        owner.authorization,
        route,
        &checked,
        now_ms,
    )
}

#[allow(clippy::too_many_arguments)]
fn prepare_authenticated(
    model: &RepositoryContractModel,
    expected: StoreAnchor,
    source: FileExportSourceV1,
    owner: DeviceId,
    authorization: &SigningKey,
    route: &RecipientRoute,
    original: &SealedSubmission,
    now_ms: u64,
) -> Result<Plan, EndpointError> {
    model.verify_anchor(expected).map_err(|_| rejected())?;
    let operation = original.durable_operation_id();
    let current = ExpiryBucket::new(now_ms)?;
    if current >= route.expiry
        || route.direction != super::RouteDirection::Outbound
        || original.expiry().unix_ms_bucket() != route.expiry.get()
        || original.lane() != route.lane
        || original.opaque_route_handle().as_bytes() != route.route_handle.to_bytes()
    {
        return Err(rejected());
    }
    let context = context(source, owner, route, original)?;
    if let Some(record) = model.file_export_intent(operation) {
        if record.intent().source() != source || record.intent().context() != context {
            return Err(rejected());
        }
        drop(inspect(
            model,
            expected,
            operation,
            owner,
            &authorization.verifying_key(),
        )?);
        return Ok(Plan {
            transaction: None,
            record: record.clone(),
            fresh: false,
        });
    }
    let mut package = file_package::seal_encrypted_file_package_for_evidence_v1(
        std::slice::from_ref(original),
        route,
        current,
    )
    .map_err(|_| rejected())?;
    let sealed = SealedState::from_sealed_bytes(package.as_bytes()).map_err(|_| rejected());
    package.0.zeroize();
    let sealed = sealed?;
    let generation = expected
        .generation()
        .get()
        .checked_add(1)
        .ok_or(rejected())?;
    // The repository enforces shape/coupling, not endpoint authorization. Bind
    // exact retained bytes using the existing device role under a unique domain.
    let signature = authorization
        .sign(&statement_parts(
            model,
            generation,
            owner,
            operation,
            source,
            context,
            sealed.as_bytes(),
        ))
        .to_bytes();
    let intent = FileExportIntentV1::new(operation, source, context, sealed, signature)
        .map_err(|_| rejected())?;
    let transaction = RepositoryTransaction::new_canonical(
        model.profile(),
        expected,
        vec![RepositoryMutation::RecordFileExportIntent(Box::new(intent))],
    )
    .map_err(|_| rejected())?;
    let mut projected = model.clone();
    projected
        .transact(transaction.clone())
        .map_err(|_| rejected())?;
    let record = projected
        .file_export_intent(operation)
        .ok_or(rejected())?
        .clone();
    Ok(Plan {
        transaction: Some(transaction),
        record,
        fresh: true,
    })
}

fn statement(
    model: &RepositoryContractModel,
    generation: u64,
    owner: DeviceId,
    intent: &FileExportIntentV1,
) -> Vec<u8> {
    statement_parts(
        model,
        generation,
        owner,
        intent.operation(),
        intent.source(),
        intent.context(),
        intent.package().as_bytes(),
    )
}

#[allow(clippy::too_many_arguments)]
fn statement_parts(
    model: &RepositoryContractModel,
    generation: u64,
    owner: DeviceId,
    operation: DurableOperationId,
    source: FileExportSourceV1,
    context: OpaqueStateHandle,
    package: &[u8],
) -> Vec<u8> {
    let mut bytes = AUTHORIZATION.to_vec();
    bytes.extend_from_slice(&model.profile().schema_version().to_be_bytes());
    bytes.extend_from_slice(&model.profile().wire_profile().to_be_bytes());
    bytes.extend_from_slice(&model.anchor().writer_epoch().as_bytes());
    bytes.extend_from_slice(&generation.to_be_bytes());
    bytes.extend_from_slice(&owner.to_bytes());
    bytes.extend_from_slice(&operation.as_bytes());
    let (kind, claim) = match source {
        FileExportSourceV1::Dm(claim) => (0, claim),
        FileExportSourceV1::IncomingAck(claim) => (1, claim),
    };
    bytes.push(kind);
    bytes.extend_from_slice(&claim.as_bytes());
    bytes.extend_from_slice(&context.as_bytes());
    bytes.extend_from_slice(&(package.len() as u64).to_be_bytes());
    bytes.extend_from_slice(&Sha256::digest(package));
    bytes
}

fn context(
    source: FileExportSourceV1,
    owner: DeviceId,
    route: &RecipientRoute,
    original: &SealedSubmission,
) -> Result<OpaqueStateHandle, EndpointError> {
    let mut hash = Sha256::new();
    hash.update(CONTEXT);
    let (kind, claim) = match source {
        FileExportSourceV1::Dm(value) => (0u8, value),
        FileExportSourceV1::IncomingAck(value) => (1u8, value),
    };
    hash.update([kind]);
    hash.update(claim.as_bytes());
    hash.update(owner.to_bytes());
    hash.update(original.durable_operation_id().as_bytes());
    hash.update(original.opaque_route_handle().as_bytes());
    hash.update([original.lane() as u8]);
    hash.update(original.expiry().unix_ms_bucket().to_be_bytes());
    hash.update(route.recipient_device.to_bytes());
    hash.update(route.recipient_prekey);
    hash.update(route.route_epoch.to_be_bytes());
    hash.update([route.direction as u8]);
    hash.update(route.route_handle.to_bytes());
    hash.update([route.lane as u8]);
    hash.update(route.expiry.get().to_be_bytes());
    hash.update((original.ciphertext().as_bytes().len() as u64).to_be_bytes());
    hash.update(original.ciphertext().as_bytes());
    OpaqueStateHandle::from_opaque_bytes(hash.finalize().into()).map_err(|_| rejected())
}
