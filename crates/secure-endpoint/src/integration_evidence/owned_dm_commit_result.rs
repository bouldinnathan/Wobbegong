//! Fixed native result selection releases separate returned submission copies.
use super::{
    AtomicDmEvidenceCommit, ContractCommit, EndpointError, PreparedOwnedDm, RepositoryTransaction,
};
use crate::integration_evidence::{
    ClientDmCommitEvidenceV1, client_dm_commit_evidence::ClientDmCommitMetadata,
};

// Internal implementation choice, never an input supplied by the client.
pub(in crate::integration_evidence) enum DmOutput {
    Full,
    Client,
}
pub(in crate::integration_evidence) enum PreparedDmOutput {
    Full(PreparedOwnedDm),
    Client {
        transaction: Option<RepositoryTransaction>,
        retained_commit: Option<ContractCommit>,
        metadata: ClientDmCommitMetadata,
    },
}
pub(in crate::integration_evidence) enum DmCommitOutput {
    Full(AtomicDmEvidenceCommit),
    Client(ClientDmCommitEvidenceV1),
}
impl DmOutput {
    pub(in crate::integration_evidence) fn prepare(
        self,
        prepared: PreparedOwnedDm,
    ) -> Result<PreparedDmOutput, EndpointError> {
        match self {
            Self::Full => Ok(PreparedDmOutput::Full(prepared)),
            Self::Client => {
                let PreparedOwnedDm {
                    transaction,
                    retained_commit,
                    content_handle,
                    canonical_event_digest,
                    submissions,
                } = prepared;
                let metadata = ClientDmCommitMetadata::consume(
                    content_handle,
                    canonical_event_digest,
                    submissions,
                )?;
                // Moves the original transaction unchanged. The separate
                // returned submission allocation is gone before any await.
                Ok(PreparedDmOutput::Client {
                    transaction,
                    retained_commit,
                    metadata,
                })
            }
        }
    }
}
impl PreparedDmOutput {
    #[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
    pub(in crate::integration_evidence) fn check_native_preparation(
        &self,
    ) -> Result<(), EndpointError> {
        let limit = crate::integration_evidence::restored_roles::dm_preparation_limit()
            .map_err(|()| EndpointError::EnvelopeBounds)?;
        let (transaction, retained, returned) = match self {
            Self::Full(value) => {
                let mut bytes = value
                    .submissions
                    .capacity()
                    .checked_mul(std::mem::size_of::<super::SealedSubmission>())
                    .and_then(|n| n.checked_add(64))
                    .ok_or(EndpointError::EnvelopeBounds)?;
                for submission in &value.submissions {
                    bytes = bytes
                        .checked_add(submission.ciphertext().as_bytes().len())
                        .and_then(|n| n.checked_add(64))
                        .ok_or(EndpointError::EnvelopeBounds)?;
                }
                (&value.transaction, &value.retained_commit, bytes)
            }
            Self::Client {
                transaction,
                retained_commit,
                ..
            } => (transaction, retained_commit, 0),
        };
        if transaction.is_some() == retained.is_some() {
            return Err(EndpointError::RepositoryCommitFailure);
        }
        let remaining = returned
            .checked_add(std::mem::size_of::<Self>())
            .and_then(|bytes| limit.checked_sub(bytes))
            .ok_or(EndpointError::EnvelopeBounds)?;
        if let Some(transaction) = transaction {
            transaction
                .check_backing_limit_v1(remaining)
                .map_err(|_| EndpointError::EnvelopeBounds)?;
        }
        Ok(())
    }

    pub(in crate::integration_evidence) fn take_transaction(
        &mut self,
    ) -> Option<RepositoryTransaction> {
        match self {
            Self::Full(prepared) => prepared.take_transaction(),
            Self::Client { transaction, .. } => transaction.take(),
        }
    }
    pub(in crate::integration_evidence) fn finish(
        self,
        new_commit: Option<ContractCommit>,
    ) -> Result<DmCommitOutput, EndpointError> {
        match self {
            Self::Full(prepared) => prepared.finish(new_commit).map(DmCommitOutput::Full),
            Self::Client {
                transaction,
                retained_commit,
                metadata,
            } => {
                // Same state requirement as PreparedOwnedDm::finish: the
                // transaction was consumed and exactly one original commit exists.
                if transaction.is_some() || retained_commit.is_some() == new_commit.is_some() {
                    return Err(EndpointError::RepositoryCommitFailure);
                }
                let commit = retained_commit
                    .or(new_commit)
                    .ok_or(EndpointError::RepositoryCommitFailure)?;
                Ok(DmCommitOutput::Client(metadata.finish(commit)))
            }
        }
    }
}
impl DmCommitOutput {
    pub(in crate::integration_evidence) fn into_full(
        self,
    ) -> Result<AtomicDmEvidenceCommit, EndpointError> {
        match self {
            Self::Full(value) => Ok(value),
            Self::Client(_) => Err(EndpointError::RepositoryCommitFailure),
        }
    }
    pub(in crate::integration_evidence) fn into_client(
        self,
    ) -> Result<ClientDmCommitEvidenceV1, EndpointError> {
        match self {
            Self::Client(value) => Ok(value),
            Self::Full(_) => Err(EndpointError::RepositoryCommitFailure),
        }
    }
}
