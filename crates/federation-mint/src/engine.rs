use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;

use crate::canonical::{CanonicalEncode, issuance_request_bytes, metadata_vector_bytes};
use crate::hooks::ReviewedMintCryptography;
use crate::model::{
    AuthenticatedTime, BeneficiaryAuthorization, BeneficiaryBinding, BlindedBatch, CombinedBatch,
    Digest, LiabilityPartition, MemberId, MintConfig, MintShareRecord, OutputPermit,
    PublicMetadata, QuorumPolicy, ResourceClass, ShareRecordKey,
};
use crate::repository::{
    CapacityPreflightOutcome, InsertOutcome, MintTimeFence, ShareRepository,
    ShareRetentionFootprint, ShareRetentionLimits, ShareRetentionStatus, TimeFenceOutcome,
};

const METADATA_DOMAIN: &[u8] = b"wobbegong/public-metadata-vector-digest/v1";
const PERMIT_DOMAIN: &[u8] = b"wobbegong/output-permit-digest/v1";
const REQUEST_DOMAIN: &[u8] = b"wobbegong/mint-share-request-digest/v1";
const MAX_COMPONENT_BYTES: usize = 128;
const HARD_MAX_BATCH_ITEMS: usize = 65_536;
const HARD_MAX_BLOB_BYTES: usize = 1_048_576;
const HARD_MAX_COMBINED_BYTES: usize = 16_777_216;
const ISSUE_FIXED_CRYPTO_WORK_UNITS: usize = 9;
const COMBINE_FIXED_CRYPTO_WORK_UNITS: usize = 8;
pub const MAX_MINT_ROSTER_MEMBERS: usize = 256;
pub const MAX_ACCEPTED_CANONICAL_VERSIONS: usize = 64;
pub const MAX_SHARED_COHORT_CONTEXTS: usize = 1_024;
pub const MAX_AUTHENTICATED_TIME_EVIDENCE_BYTES: usize = 65_536;
pub const MAX_MINT_BATCH_TOTAL_BYTES: usize = 16_777_216;
pub const MAX_MINT_CRYPTO_WORK_UNITS: usize = 8_192;
pub const MAX_RETAINED_MINT_SHARE_RECORDS: u64 = 1_000_000;
pub const MAX_RETAINED_MINT_SHARE_VARIABLE_BYTES: u64 = 256 * 1024 * 1024;
pub const DEFAULT_MAX_RETAINED_MINT_SHARE_RECORDS: u64 = 250_000;
pub const DEFAULT_MAX_RETAINED_MINT_SHARE_VARIABLE_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MintError {
    InvalidConfiguration(String),
    FrozenAfterAmbiguousWrite,
    Repository(String),
    Cryptography(String),
    WrongCryptographicSuite,
    MalformedIdentifier,
    EmptyBatch,
    TooManyBatchItems {
        got: usize,
        maximum: usize,
    },
    BatchTotalBytesExceeded {
        got: usize,
        maximum: usize,
    },
    CryptoWorkLimitExceeded {
        got: usize,
        maximum: usize,
    },
    MetadataCountMismatch {
        expected: usize,
        actual: usize,
    },
    MetadataMismatch {
        position: usize,
    },
    NonHomogeneousMetadata {
        position: usize,
    },
    InvalidResourceClass {
        position: usize,
    },
    UnsupportedCanonicalVersion {
        position: usize,
        version: u16,
    },
    WrongFederation {
        position: usize,
    },
    WrongMintKey {
        position: usize,
    },
    WrongMintEpoch {
        position: usize,
    },
    ZeroDenomination {
        position: usize,
    },
    InvalidMetadataHorizon {
        position: usize,
    },
    UnauthorizedCohortContext {
        position: usize,
    },
    ArithmeticOverflow,
    ZeroOutputCeiling,
    OutputCeilingExceeded {
        requested: u64,
        ceiling: u64,
    },
    LiabilityNotCommitted,
    LiabilityUnitsMismatch {
        liability: u64,
        ceiling: u64,
    },
    LiabilityRetiresTooEarly {
        retirement: u64,
        expiry: u64,
    },
    WrongRosterEpoch,
    WrongRosterDigest,
    MissingFinalityEvidence,
    BlobTooLarge {
        field: &'static str,
        got: usize,
        maximum: usize,
    },
    EmptyBlob {
        field: &'static str,
    },
    BatchCommitmentMismatch,
    ResponseKeyMismatch,
    BeneficiaryAuthorizationMismatch,
    BeneficiaryClassMismatch,
    BeneficiaryCeilingExceeded,
    BeneficiaryExpiryExceeded,
    PermitNotAnchorFinal,
    InvalidBeneficiaryAuthorization,
    InvalidPartiallyBlindBinding {
        position: usize,
    },
    MintingWindowClosed {
        position: usize,
    },
    InvalidAuthenticatedTime,
    InvalidAuthenticatedTimeEvidence,
    TimeRollback {
        supplied: u64,
        current: u64,
    },
    AuthorityEpochRollback {
        supplied: u64,
        current: u64,
    },
    AmbiguousTimeFencePersistence,
    ShareRepositoryFull {
        attempted_records: u64,
        maximum_records: u64,
        attempted_variable_bytes: u64,
        maximum_variable_bytes: u64,
    },
    ShareRepositoryCapacityIndeterminate,
    ShareRepositoryRetentionPolicyMismatch {
        expected: ShareRetentionLimits,
        current: ShareRetentionLimits,
    },
    CorruptShareRepositoryRetentionStatus,
    EmptyShare,
    ShareTooLarge {
        got: usize,
        maximum: usize,
    },
    InvalidMemberShare {
        member_id: MemberId,
    },
    CompetingBatch,
    AmbiguousPersistence,
    CorruptPersistedShare,
    UnknownRosterMember(MemberId),
    DuplicateRosterMember(MemberId),
    ShareBindingMismatch(MemberId),
    Subthreshold {
        got: usize,
        required: usize,
    },
    TooManyShares {
        got: usize,
        maximum: usize,
    },
    LiabilityRetentionEnded,
    EmptyCombinedSignature,
    CombinedSignatureTooLarge {
        got: usize,
        maximum: usize,
    },
}

impl fmt::Display for MintError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl Error for MintError {}

struct PreparedRequest {
    key: ShareRecordKey,
    permit_digest: Digest,
    request_digest: Digest,
    beneficiary_binding: BeneficiaryBinding,
    requested_units: u64,
}

/// One roster member's non-equivocating mint-share service.
pub struct MintMember<C, R> {
    config: MintConfig,
    cryptography: C,
    repository: R,
    frozen: bool,
}

impl<C: ReviewedMintCryptography, R: ShareRepository> MintMember<C, R> {
    /// Constructs a member with a pinned reviewed suite and the same roster
    /// policy used by clearing.
    ///
    /// # Errors
    ///
    /// Returns [`MintError::InvalidConfiguration`] for unsafe quorum or resource
    /// bounds, or [`MintError::WrongCryptographicSuite`] if the injected suite
    /// does not match the federation policy pin.
    pub fn new(config: MintConfig, cryptography: C, repository: R) -> Result<Self, MintError> {
        validate_config(&config)?;
        if cryptography.suite_id() != config.reviewed_suite_id {
            return Err(MintError::WrongCryptographicSuite);
        }
        Ok(Self {
            config,
            cryptography,
            repository,
            frozen: false,
        })
    }

    #[must_use]
    pub const fn config(&self) -> &MintConfig {
        &self.config
    }

    #[must_use]
    pub const fn is_frozen(&self) -> bool {
        self.frozen
    }

    #[must_use]
    pub fn into_parts(self) -> (C, R) {
        (self.cryptography, self.repository)
    }

    /// Verifies and durably persists this member's one share before returning
    /// it. An exact retry receives the persisted bytes; a competing request for
    /// the permit is rejected.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed or escalating metadata, invalid permit or
    /// beneficiary evidence, a nonconforming partially blind proof, a storage
    /// failure, a competing batch, or an unresolved ambiguous write. The latter
    /// freezes all further signing by this instance.
    pub fn issue_share(
        &mut self,
        permit: &OutputPermit,
        authorization: &BeneficiaryAuthorization,
        batch: &BlindedBatch,
        time: &AuthenticatedTime,
    ) -> Result<MintShareRecord, MintError> {
        if self.frozen {
            return Err(MintError::FrozenAfterAmbiguousWrite);
        }
        if permit.permit_id.is_zero() {
            return Err(MintError::MalformedIdentifier);
        }
        let key = ShareRecordKey {
            permit_id: permit.permit_id,
            member_id: self.config.local_member,
        };
        if let Some(existing) = self.repository.get(key).map_err(repository_error)? {
            validate_aggregate_request_bounds(&self.config, batch, ISSUE_FIXED_CRYPTO_WORK_UNITS)?;
            let prepared = self.prepare_request(permit, authorization, batch)?;
            return self.resolve_existing(existing, &prepared, permit, batch);
        }

        validate_authenticated_time_shape(&self.config, time)?;
        validate_aggregate_request_bounds(&self.config, batch, ISSUE_FIXED_CRYPTO_WORK_UNITS)?;
        self.preflight_share_capacity()?;
        let prepared = self.prepare_request(permit, authorization, batch)?;
        validate_minting_window(permit, time.unix_seconds)?;
        self.verify_request_cryptography(
            permit,
            authorization,
            batch,
            &prepared.beneficiary_binding,
        )?;
        self.verify_authenticated_time(time)?;
        self.advance_time_fence(time)?;
        let share = self
            .cryptography
            .create_member_share(
                self.config.local_member,
                prepared.request_digest,
                permit,
                &prepared.beneficiary_binding,
                batch,
            )
            .map_err(cryptography_error)?;
        validate_share_size(&self.config, &share)?;
        let valid = self
            .cryptography
            .verify_member_share(
                self.config.local_member,
                prepared.request_digest,
                permit,
                batch,
                &share,
            )
            .map_err(cryptography_error)?;
        if !valid {
            return Err(MintError::InvalidMemberShare {
                member_id: self.config.local_member,
            });
        }

        let record = MintShareRecord {
            key: prepared.key,
            federation_id: self.config.federation_id,
            mint_key_id: self.config.mint_key_id,
            mint_epoch: self.config.mint_epoch,
            roster_epoch: self.config.quorum.roster_epoch,
            permit_digest: prepared.permit_digest,
            request_digest: prepared.request_digest,
            blinded_batch_commitment: batch.commitment,
            beneficiary_authorization_id: authorization.authorization_id,
            requested_units: prepared.requested_units,
            liability: permit.liability,
            share,
        };
        self.persist_share(record, &prepared, permit, batch)
    }

    /// Validates and combines a threshold of distinct same-roster shares using
    /// only the injected reviewed combiner.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid request, expired liability retention,
    /// duplicate/foreign/mismatched/invalid shares, a subthreshold set, or an
    /// invalid combined output.
    pub fn combine_shares(
        &mut self,
        permit: &OutputPermit,
        authorization: &BeneficiaryAuthorization,
        batch: &BlindedBatch,
        shares: &[MintShareRecord],
        time: &AuthenticatedTime,
    ) -> Result<CombinedBatch, MintError> {
        if self.frozen {
            return Err(MintError::FrozenAfterAmbiguousWrite);
        }
        if shares.len() > self.config.quorum.members.len() {
            return Err(MintError::TooManyShares {
                got: shares.len(),
                maximum: self.config.quorum.members.len(),
            });
        }
        let combine_work = COMBINE_FIXED_CRYPTO_WORK_UNITS
            .checked_add(shares.len())
            .ok_or(MintError::ArithmeticOverflow)?;
        validate_aggregate_request_bounds(&self.config, batch, combine_work)?;
        validate_authenticated_time_shape(&self.config, time)?;
        let prepared = self.prepare_request(permit, authorization, batch)?;
        if time.unix_seconds >= permit.liability.retirement_not_before {
            return Err(MintError::LiabilityRetentionEnded);
        }
        validate_minting_window(permit, time.unix_seconds)?;
        self.verify_request_cryptography(
            permit,
            authorization,
            batch,
            &prepared.beneficiary_binding,
        )?;
        self.verify_authenticated_time(time)?;

        let mut members = BTreeSet::new();
        let mut ordered = shares.to_vec();
        ordered.sort_by_key(|record| record.key.member_id);
        for record in &ordered {
            let member_id = record.key.member_id;
            if !self.config.quorum.members.contains(&member_id) {
                return Err(MintError::UnknownRosterMember(member_id));
            }
            if !members.insert(member_id) {
                return Err(MintError::DuplicateRosterMember(member_id));
            }
            if !record_binding_matches(record, &prepared, &self.config, permit, batch) {
                return Err(MintError::ShareBindingMismatch(member_id));
            }
            validate_share_size(&self.config, &record.share)?;
            let valid = self
                .cryptography
                .verify_member_share(
                    member_id,
                    prepared.request_digest,
                    permit,
                    batch,
                    &record.share,
                )
                .map_err(cryptography_error)?;
            if !valid {
                return Err(MintError::InvalidMemberShare { member_id });
            }
        }
        if ordered.len() < self.config.quorum.threshold {
            return Err(MintError::Subthreshold {
                got: ordered.len(),
                required: self.config.quorum.threshold,
            });
        }
        self.advance_time_fence(time)?;
        let threshold_signature = self
            .cryptography
            .combine_member_shares(prepared.request_digest, permit, batch, &ordered)
            .map_err(cryptography_error)?;
        if threshold_signature.is_empty() {
            return Err(MintError::EmptyCombinedSignature);
        }
        if threshold_signature.len() > self.config.max_combined_signature_bytes {
            return Err(MintError::CombinedSignatureTooLarge {
                got: threshold_signature.len(),
                maximum: self.config.max_combined_signature_bytes,
            });
        }
        Ok(CombinedBatch {
            permit_id: permit.permit_id,
            request_digest: prepared.request_digest,
            blinded_batch_commitment: batch.commitment,
            requested_units: prepared.requested_units,
            liability: permit.liability,
            contributing_members: members.into_iter().collect(),
            threshold_signature,
        })
    }

    fn share_retention_limits(&self) -> ShareRetentionLimits {
        ShareRetentionLimits {
            max_records: self.config.max_retained_share_records,
            max_variable_bytes: self.config.max_retained_share_variable_bytes,
        }
    }

    fn maximum_share_footprint(&self) -> Result<ShareRetentionFootprint, MintError> {
        Ok(ShareRetentionFootprint {
            records: 1,
            variable_bytes: u64::try_from(self.config.max_share_bytes)
                .map_err(|_| MintError::ArithmeticOverflow)?,
        })
    }

    fn preflight_share_capacity(&mut self) -> Result<(), MintError> {
        let footprint = self.maximum_share_footprint()?;
        let expected = self.share_retention_limits();
        match self
            .repository
            .preflight_insert(footprint)
            .map_err(repository_error)?
        {
            CapacityPreflightOutcome::Available(status) => {
                validate_retention_status(status, expected)?;
                if !retention_capacity_fits(status, footprint)? {
                    return Err(MintError::CorruptShareRepositoryRetentionStatus);
                }
                Ok(())
            }
            CapacityPreflightOutcome::Full(status) => {
                validate_retention_status(status, expected)?;
                if retention_capacity_fits(status, footprint)? {
                    return Err(MintError::CorruptShareRepositoryRetentionStatus);
                }
                Err(retention_full_error(status, footprint)?)
            }
            CapacityPreflightOutcome::Indeterminate => {
                Err(MintError::ShareRepositoryCapacityIndeterminate)
            }
        }
    }

    fn persist_share(
        &mut self,
        record: MintShareRecord,
        prepared: &PreparedRequest,
        permit: &OutputPermit,
        batch: &BlindedBatch,
    ) -> Result<MintShareRecord, MintError> {
        let expected = self.share_retention_limits();
        let footprint = ShareRetentionFootprint {
            records: 1,
            variable_bytes: u64::try_from(record.share.len())
                .map_err(|_| MintError::ArithmeticOverflow)?,
        };
        match self
            .repository
            .insert_if_absent_capped(&record, expected)
            .map_err(repository_error)?
        {
            InsertOutcome::Inserted(status) => {
                if validate_retention_status(status, expected).is_err()
                    || status.usage.records < footprint.records
                    || status.usage.variable_bytes < footprint.variable_bytes
                {
                    self.frozen = true;
                    return Err(MintError::CorruptShareRepositoryRetentionStatus);
                }
                Ok(record)
            }
            InsertOutcome::Existing(existing) => {
                self.resolve_existing(*existing, prepared, permit, batch)
            }
            InsertOutcome::Full(status) => {
                validate_retention_status(status, expected)?;
                if retention_capacity_fits(status, footprint)? {
                    return Err(MintError::CorruptShareRepositoryRetentionStatus);
                }
                Err(retention_full_error(status, footprint)?)
            }
            InsertOutcome::PolicyMismatch { current } => {
                if current == expected {
                    Err(MintError::CorruptShareRepositoryRetentionStatus)
                } else {
                    Err(MintError::ShareRepositoryRetentionPolicyMismatch { expected, current })
                }
            }
            InsertOutcome::Indeterminate => Err(MintError::ShareRepositoryCapacityIndeterminate),
            InsertOutcome::Ambiguous => self.resolve_ambiguous(prepared, permit, batch),
        }
    }

    fn prepare_request(
        &self,
        permit: &OutputPermit,
        authorization: &BeneficiaryAuthorization,
        batch: &BlindedBatch,
    ) -> Result<PreparedRequest, MintError> {
        let requested_units = validate_request_shape(&self.config, permit, authorization, batch)?;
        let computed_commitment = self
            .cryptography
            .blinded_batch_commitment(&batch.items, batch.response_key_commitment)
            .map_err(cryptography_error)?;
        if computed_commitment.is_zero()
            || computed_commitment != batch.commitment
            || computed_commitment != permit.blinded_batch_commitment
        {
            return Err(MintError::BatchCommitmentMismatch);
        }
        let metadata_digest = self.digest(
            METADATA_DOMAIN,
            &metadata_vector_bytes(&permit.expected_metadata),
        )?;
        let permit_digest = self.digest(PERMIT_DOMAIN, &permit.canonical_bytes())?;
        let beneficiary_binding = BeneficiaryBinding {
            authorization_id: authorization.authorization_id,
            beneficiary_key_commitment: authorization.beneficiary_key_commitment,
            permit_id: permit.permit_id,
            blinded_batch_commitment: batch.commitment,
            response_key_commitment: batch.response_key_commitment,
            metadata_digest,
            requested_units,
            output_ceiling: permit.output_ceiling,
            mint_epoch: self.config.mint_epoch,
        };
        let request_digest = self.digest(
            REQUEST_DOMAIN,
            &issuance_request_bytes(permit_digest, authorization, &beneficiary_binding, batch),
        )?;
        Ok(PreparedRequest {
            key: ShareRecordKey {
                permit_id: permit.permit_id,
                member_id: self.config.local_member,
            },
            permit_digest,
            request_digest,
            beneficiary_binding,
            requested_units,
        })
    }

    fn digest(&self, domain: &'static [u8], bytes: &[u8]) -> Result<Digest, MintError> {
        let digest = self
            .cryptography
            .digest(domain, bytes)
            .map_err(cryptography_error)?;
        if digest.is_zero() {
            return Err(MintError::MalformedIdentifier);
        }
        Ok(digest)
    }

    fn verify_request_cryptography(
        &self,
        permit: &OutputPermit,
        authorization: &BeneficiaryAuthorization,
        batch: &BlindedBatch,
        binding: &BeneficiaryBinding,
    ) -> Result<(), MintError> {
        let final_permit = self
            .cryptography
            .verify_anchor_final_output_permit(permit)
            .map_err(cryptography_error)?;
        if !final_permit {
            return Err(MintError::PermitNotAnchorFinal);
        }
        let beneficiary_valid = self
            .cryptography
            .verify_beneficiary_authorization(authorization, binding)
            .map_err(cryptography_error)?;
        if !beneficiary_valid {
            return Err(MintError::InvalidBeneficiaryAuthorization);
        }
        for (position, (item, expected)) in batch
            .items
            .iter()
            .zip(&permit.expected_metadata)
            .enumerate()
        {
            let valid = self
                .cryptography
                .verify_partially_blind_binding(
                    item,
                    expected,
                    position,
                    batch.items.len(),
                    batch.commitment,
                )
                .map_err(cryptography_error)?;
            if !valid {
                return Err(MintError::InvalidPartiallyBlindBinding { position });
            }
        }
        Ok(())
    }

    fn verify_authenticated_time(&self, time: &AuthenticatedTime) -> Result<(), MintError> {
        let valid = self
            .cryptography
            .verify_authenticated_time(
                self.config.federation_id,
                self.config.mint_key_id,
                self.config.mint_epoch,
                self.config.quorum.roster_epoch,
                time,
            )
            .map_err(cryptography_error)?;
        if !valid {
            return Err(MintError::InvalidAuthenticatedTimeEvidence);
        }
        Ok(())
    }

    fn advance_time_fence(&mut self, time: &AuthenticatedTime) -> Result<(), MintError> {
        let supplied = MintTimeFence {
            unix_seconds: time.unix_seconds,
            authority_epoch: time.authority_epoch,
        };
        match self
            .repository
            .advance_time_fence(supplied)
            .map_err(repository_error)?
        {
            TimeFenceOutcome::Advanced => Ok(()),
            TimeFenceOutcome::Rollback { current }
                if supplied.unix_seconds < current.unix_seconds =>
            {
                Err(MintError::TimeRollback {
                    supplied: supplied.unix_seconds,
                    current: current.unix_seconds,
                })
            }
            TimeFenceOutcome::Rollback { current } => Err(MintError::AuthorityEpochRollback {
                supplied: supplied.authority_epoch,
                current: current.authority_epoch,
            }),
            TimeFenceOutcome::Ambiguous => {
                self.frozen = true;
                Err(MintError::AmbiguousTimeFencePersistence)
            }
        }
    }

    fn resolve_existing(
        &mut self,
        existing: MintShareRecord,
        prepared: &PreparedRequest,
        permit: &OutputPermit,
        batch: &BlindedBatch,
    ) -> Result<MintShareRecord, MintError> {
        if existing.key != prepared.key
            || !record_binding_matches(&existing, prepared, &self.config, permit, batch)
        {
            return Err(MintError::CompetingBatch);
        }
        if validate_share_size(&self.config, &existing.share).is_err() {
            self.frozen = true;
            return Err(MintError::CorruptPersistedShare);
        }
        let valid = self
            .cryptography
            .verify_member_share(
                existing.key.member_id,
                prepared.request_digest,
                permit,
                batch,
                &existing.share,
            )
            .map_err(cryptography_error)?;
        if !valid {
            self.frozen = true;
            return Err(MintError::CorruptPersistedShare);
        }
        Ok(existing)
    }

    fn resolve_ambiguous(
        &mut self,
        prepared: &PreparedRequest,
        permit: &OutputPermit,
        batch: &BlindedBatch,
    ) -> Result<MintShareRecord, MintError> {
        if let Ok(Some(existing)) = self.repository.get(prepared.key) {
            self.resolve_existing(existing, prepared, permit, batch)
        } else {
            self.frozen = true;
            Err(MintError::AmbiguousPersistence)
        }
    }
}

fn validate_retention_status(
    status: ShareRetentionStatus,
    expected: ShareRetentionLimits,
) -> Result<(), MintError> {
    if status.limits != expected {
        return Err(MintError::ShareRepositoryRetentionPolicyMismatch {
            expected,
            current: status.limits,
        });
    }
    if status.usage.records > status.limits.max_records
        || status.usage.variable_bytes > status.limits.max_variable_bytes
    {
        return Err(MintError::CorruptShareRepositoryRetentionStatus);
    }
    Ok(())
}

fn attempted_retention(
    status: ShareRetentionStatus,
    footprint: ShareRetentionFootprint,
) -> Result<(u64, u64), MintError> {
    let records = status
        .usage
        .records
        .checked_add(footprint.records)
        .ok_or(MintError::ArithmeticOverflow)?;
    let variable_bytes = status
        .usage
        .variable_bytes
        .checked_add(footprint.variable_bytes)
        .ok_or(MintError::ArithmeticOverflow)?;
    Ok((records, variable_bytes))
}

fn retention_capacity_fits(
    status: ShareRetentionStatus,
    footprint: ShareRetentionFootprint,
) -> Result<bool, MintError> {
    let (records, variable_bytes) = attempted_retention(status, footprint)?;
    Ok(records <= status.limits.max_records && variable_bytes <= status.limits.max_variable_bytes)
}

fn retention_full_error(
    status: ShareRetentionStatus,
    footprint: ShareRetentionFootprint,
) -> Result<MintError, MintError> {
    let (attempted_records, attempted_variable_bytes) = attempted_retention(status, footprint)?;
    Ok(MintError::ShareRepositoryFull {
        attempted_records,
        maximum_records: status.limits.max_records,
        attempted_variable_bytes,
        maximum_variable_bytes: status.limits.max_variable_bytes,
    })
}

fn validate_config(config: &MintConfig) -> Result<(), MintError> {
    if config.federation_id.is_zero()
        || config.mint_key_id.is_zero()
        || config.local_member.is_zero()
    {
        return Err(invalid_config("zero identifier"));
    }
    if !valid_component(&config.reviewed_suite_id) {
        return Err(invalid_config("invalid reviewed suite identifier"));
    }
    if config.accepted_canonical_versions.is_empty() {
        return Err(invalid_config("no accepted canonical version"));
    }
    if config.accepted_canonical_versions.len() > MAX_ACCEPTED_CANONICAL_VERSIONS {
        return Err(invalid_config("too many accepted canonical versions"));
    }
    if config.allowed_shared_cohort_contexts.is_empty() {
        return Err(invalid_config("no allowed cohort context"));
    }
    if config.allowed_shared_cohort_contexts.len() > MAX_SHARED_COHORT_CONTEXTS {
        return Err(invalid_config("too many allowed cohort contexts"));
    }
    if config
        .allowed_shared_cohort_contexts
        .iter()
        .any(Digest::is_zero)
    {
        return Err(invalid_config("invalid cohort context set"));
    }
    validate_quorum(&config.quorum)?;
    if !config.quorum.members.contains(&config.local_member) {
        return Err(invalid_config("local member is outside the roster"));
    }
    validate_limit(
        config.max_batch_items,
        HARD_MAX_BATCH_ITEMS,
        "batch item limit",
    )?;
    validate_limit(
        config.max_batch_total_bytes,
        MAX_MINT_BATCH_TOTAL_BYTES,
        "aggregate batch byte limit",
    )?;
    if config.max_crypto_work_units <= ISSUE_FIXED_CRYPTO_WORK_UNITS
        || config.max_crypto_work_units > MAX_MINT_CRYPTO_WORK_UNITS
    {
        return Err(invalid_config("cryptographic work limit"));
    }
    for (value, name) in [
        (config.max_blinded_message_bytes, "blinded message limit"),
        (config.max_binding_proof_bytes, "binding proof limit"),
        (
            config.max_authorization_signature_bytes,
            "authorization signature limit",
        ),
        (
            config.max_finality_evidence_bytes,
            "finality evidence limit",
        ),
        (config.max_share_bytes, "share limit"),
    ] {
        validate_limit(value, HARD_MAX_BLOB_BYTES, name)?;
    }
    validate_u64_limit(
        config.max_retained_share_records,
        MAX_RETAINED_MINT_SHARE_RECORDS,
        "retained share record limit",
    )?;
    validate_u64_limit(
        config.max_retained_share_variable_bytes,
        MAX_RETAINED_MINT_SHARE_VARIABLE_BYTES,
        "retained share variable-byte limit",
    )?;
    if config.max_retained_share_variable_bytes
        < u64::try_from(config.max_share_bytes).map_err(|_| MintError::ArithmeticOverflow)?
    {
        return Err(invalid_config(
            "retained share byte limit is below one maximum share",
        ));
    }
    validate_limit(
        config.max_authenticated_time_evidence_bytes,
        MAX_AUTHENTICATED_TIME_EVIDENCE_BYTES,
        "authenticated time evidence limit",
    )?;
    validate_limit(
        config.max_combined_signature_bytes,
        HARD_MAX_COMBINED_BYTES,
        "combined signature limit",
    )?;
    Ok(())
}

fn validate_quorum(policy: &QuorumPolicy) -> Result<(), MintError> {
    let member_count = policy.members.len();
    if member_count == 0
        || member_count > MAX_MINT_ROSTER_MEMBERS
        || policy.roster_digest.is_zero()
        || policy.roster_epoch.0 == 0
    {
        return Err(invalid_config("invalid clearing/mint roster"));
    }
    if policy.members.iter().any(MemberId::is_zero) {
        return Err(invalid_config("zero roster member"));
    }
    if policy.threshold == 0 || policy.threshold > member_count {
        return Err(invalid_config("threshold is outside the roster"));
    }
    if policy.threshold <= policy.max_byzantine {
        return Err(invalid_config("threshold does not exceed Byzantine bound"));
    }
    let twice_threshold = policy
        .threshold
        .checked_mul(2)
        .ok_or(MintError::ArithmeticOverflow)?;
    let intersection_bound = member_count
        .checked_add(policy.max_byzantine)
        .ok_or(MintError::ArithmeticOverflow)?;
    if twice_threshold <= intersection_bound {
        return Err(invalid_config("quorum intersection is unsafe"));
    }
    let faults = policy
        .max_byzantine
        .checked_add(policy.max_unavailable)
        .ok_or(MintError::ArithmeticOverflow)?;
    let live_honest = member_count
        .checked_sub(faults)
        .ok_or_else(|| invalid_config("fault bounds exceed roster"))?;
    if policy.threshold > live_honest {
        return Err(invalid_config(
            "threshold is unavailable within fault bounds",
        ));
    }
    Ok(())
}

fn validate_authenticated_time_shape(
    config: &MintConfig,
    time: &AuthenticatedTime,
) -> Result<(), MintError> {
    if time.unix_seconds == 0 || time.authority_epoch == 0 {
        return Err(MintError::InvalidAuthenticatedTime);
    }
    validate_blob(
        &time.evidence,
        config.max_authenticated_time_evidence_bytes,
        "authenticated time evidence",
    )
}

fn validate_aggregate_request_bounds(
    config: &MintConfig,
    batch: &BlindedBatch,
    additional_crypto_work: usize,
) -> Result<(), MintError> {
    if batch.items.len() > config.max_batch_items {
        return Err(MintError::TooManyBatchItems {
            got: batch.items.len(),
            maximum: config.max_batch_items,
        });
    }
    let mut total_bytes = 0_usize;
    for item in &batch.items {
        total_bytes = total_bytes
            .checked_add(item.blinded_message.len())
            .and_then(|total| total.checked_add(item.binding_proof.len()))
            .ok_or(MintError::ArithmeticOverflow)?;
        if total_bytes > config.max_batch_total_bytes {
            return Err(MintError::BatchTotalBytesExceeded {
                got: total_bytes,
                maximum: config.max_batch_total_bytes,
            });
        }
    }
    let crypto_work = batch
        .items
        .len()
        .checked_add(additional_crypto_work)
        .ok_or(MintError::ArithmeticOverflow)?;
    if crypto_work > config.max_crypto_work_units {
        return Err(MintError::CryptoWorkLimitExceeded {
            got: crypto_work,
            maximum: config.max_crypto_work_units,
        });
    }
    Ok(())
}

fn validate_limit(value: usize, hard_maximum: usize, name: &str) -> Result<(), MintError> {
    if value == 0 || value > hard_maximum {
        return Err(invalid_config(name));
    }
    Ok(())
}

fn validate_u64_limit(value: u64, hard_maximum: u64, name: &str) -> Result<(), MintError> {
    if value == 0 || value > hard_maximum {
        return Err(invalid_config(name));
    }
    Ok(())
}

fn validate_request_shape(
    config: &MintConfig,
    permit: &OutputPermit,
    authorization: &BeneficiaryAuthorization,
    batch: &BlindedBatch,
) -> Result<u64, MintError> {
    validate_permit_envelope(config, permit, authorization, batch)?;
    let (requested_units, maximum_expiry) = validate_batch_metadata(config, permit, batch)?;
    if requested_units > permit.output_ceiling {
        return Err(MintError::OutputCeilingExceeded {
            requested: requested_units,
            ceiling: permit.output_ceiling,
        });
    }
    if permit.liability.retirement_not_before < maximum_expiry {
        return Err(MintError::LiabilityRetiresTooEarly {
            retirement: permit.liability.retirement_not_before,
            expiry: maximum_expiry,
        });
    }
    if batch.commitment != permit.blinded_batch_commitment {
        return Err(MintError::BatchCommitmentMismatch);
    }
    if batch.response_key_commitment != permit.response_key_commitment {
        return Err(MintError::ResponseKeyMismatch);
    }
    validate_beneficiary_shape(
        permit,
        authorization,
        &permit.expected_metadata[0],
        requested_units,
        maximum_expiry,
    )?;
    Ok(requested_units)
}

fn validate_permit_envelope(
    config: &MintConfig,
    permit: &OutputPermit,
    authorization: &BeneficiaryAuthorization,
    batch: &BlindedBatch,
) -> Result<(), MintError> {
    if permit.permit_id.is_zero()
        || permit.blinded_batch_commitment.is_zero()
        || permit.beneficiary_authorization_id.is_zero()
        || permit.beneficiary_key_commitment.is_zero()
        || permit.response_key_commitment.is_zero()
    {
        return Err(MintError::MalformedIdentifier);
    }
    if permit.expected_metadata.is_empty() || batch.items.is_empty() {
        return Err(MintError::EmptyBatch);
    }
    if batch.items.len() > config.max_batch_items {
        return Err(MintError::TooManyBatchItems {
            got: batch.items.len(),
            maximum: config.max_batch_items,
        });
    }
    if permit.expected_metadata.len() != batch.items.len() {
        return Err(MintError::MetadataCountMismatch {
            expected: permit.expected_metadata.len(),
            actual: batch.items.len(),
        });
    }
    if permit.output_ceiling == 0 {
        return Err(MintError::ZeroOutputCeiling);
    }
    if permit.roster_epoch != config.quorum.roster_epoch {
        return Err(MintError::WrongRosterEpoch);
    }
    if permit.clearing_and_mint_roster_digest != config.quorum.roster_digest {
        return Err(MintError::WrongRosterDigest);
    }
    if permit.liability.partition != LiabilityPartition::BearerOrMintPending {
        return Err(MintError::LiabilityNotCommitted);
    }
    if permit.liability.units != permit.output_ceiling {
        return Err(MintError::LiabilityUnitsMismatch {
            liability: permit.liability.units,
            ceiling: permit.output_ceiling,
        });
    }
    validate_blob(
        &permit.anchor_finality_evidence,
        config.max_finality_evidence_bytes,
        "anchor finality evidence",
    )?;
    validate_blob(
        &authorization.signature,
        config.max_authorization_signature_bytes,
        "beneficiary signature",
    )?;
    Ok(())
}

fn validate_batch_metadata(
    config: &MintConfig,
    permit: &OutputPermit,
    batch: &BlindedBatch,
) -> Result<(u64, u64), MintError> {
    let first = &permit.expected_metadata[0];
    let mut requested_units = 0_u64;
    let mut maximum_expiry = 0_u64;
    for (position, (expected, item)) in permit
        .expected_metadata
        .iter()
        .zip(&batch.items)
        .enumerate()
    {
        validate_metadata(config, expected, position)?;
        if position > 0 && !same_lineage(first, expected) {
            return Err(MintError::NonHomogeneousMetadata { position });
        }
        if item.public_metadata != *expected {
            return Err(MintError::MetadataMismatch { position });
        }
        validate_blob(
            &item.blinded_message,
            config.max_blinded_message_bytes,
            "blinded message",
        )?;
        validate_blob(
            &item.binding_proof,
            config.max_binding_proof_bytes,
            "partially blind binding proof",
        )?;
        requested_units = requested_units
            .checked_add(expected.denomination)
            .ok_or(MintError::ArithmeticOverflow)?;
        maximum_expiry = maximum_expiry.max(expected.expiry);
    }
    Ok((requested_units, maximum_expiry))
}

fn validate_metadata(
    config: &MintConfig,
    metadata: &PublicMetadata,
    position: usize,
) -> Result<(), MintError> {
    if !config
        .accepted_canonical_versions
        .contains(&metadata.canonical_version)
    {
        return Err(MintError::UnsupportedCanonicalVersion {
            position,
            version: metadata.canonical_version,
        });
    }
    if metadata.federation_id != config.federation_id {
        return Err(MintError::WrongFederation { position });
    }
    if metadata.mint_key_id != config.mint_key_id {
        return Err(MintError::WrongMintKey { position });
    }
    if metadata.mint_epoch != config.mint_epoch {
        return Err(MintError::WrongMintEpoch { position });
    }
    if !valid_resource_class(&metadata.resource_class) {
        return Err(MintError::InvalidResourceClass { position });
    }
    if metadata.denomination == 0 {
        return Err(MintError::ZeroDenomination { position });
    }
    if metadata.expiry == 0 || metadata.backing_horizon == 0 {
        return Err(MintError::InvalidMetadataHorizon { position });
    }
    if !config
        .allowed_shared_cohort_contexts
        .contains(&metadata.shared_cohort_context)
    {
        return Err(MintError::UnauthorizedCohortContext { position });
    }
    Ok(())
}

fn validate_beneficiary_shape(
    permit: &OutputPermit,
    authorization: &BeneficiaryAuthorization,
    metadata: &PublicMetadata,
    requested_units: u64,
    maximum_expiry: u64,
) -> Result<(), MintError> {
    if authorization.authorization_id.is_zero()
        || authorization.beneficiary_key_commitment.is_zero()
        || authorization.authorization_id != permit.beneficiary_authorization_id
        || authorization.beneficiary_key_commitment != permit.beneficiary_key_commitment
        || authorization.permit_id != permit.permit_id
        || authorization.blinded_batch_commitment != permit.blinded_batch_commitment
        || authorization.response_key_commitment != permit.response_key_commitment
    {
        return Err(MintError::BeneficiaryAuthorizationMismatch);
    }
    if authorization.resource_class != metadata.resource_class {
        return Err(MintError::BeneficiaryClassMismatch);
    }
    if requested_units > authorization.maximum_units
        || permit.output_ceiling > authorization.maximum_units
    {
        return Err(MintError::BeneficiaryCeilingExceeded);
    }
    if maximum_expiry > authorization.maximum_expiry {
        return Err(MintError::BeneficiaryExpiryExceeded);
    }
    Ok(())
}

fn validate_minting_window(permit: &OutputPermit, now: u64) -> Result<(), MintError> {
    for (position, metadata) in permit.expected_metadata.iter().enumerate() {
        if now >= metadata.expiry || now >= metadata.backing_horizon {
            return Err(MintError::MintingWindowClosed { position });
        }
    }
    Ok(())
}

fn record_binding_matches(
    record: &MintShareRecord,
    prepared: &PreparedRequest,
    config: &MintConfig,
    permit: &OutputPermit,
    batch: &BlindedBatch,
) -> bool {
    record.key.permit_id == prepared.key.permit_id
        && record.federation_id == config.federation_id
        && record.mint_key_id == config.mint_key_id
        && record.mint_epoch == config.mint_epoch
        && record.roster_epoch == config.quorum.roster_epoch
        && record.permit_digest == prepared.permit_digest
        && record.request_digest == prepared.request_digest
        && record.blinded_batch_commitment == batch.commitment
        && record.beneficiary_authorization_id == prepared.beneficiary_binding.authorization_id
        && record.requested_units == prepared.requested_units
        && record.liability == permit.liability
}

fn same_lineage(left: &PublicMetadata, right: &PublicMetadata) -> bool {
    left.canonical_version == right.canonical_version
        && left.federation_id == right.federation_id
        && left.mint_key_id == right.mint_key_id
        && left.mint_epoch == right.mint_epoch
        && left.resource_class == right.resource_class
        && left.vintage == right.vintage
        && left.expiry == right.expiry
        && left.backing_policy_generation == right.backing_policy_generation
        && left.backing_horizon == right.backing_horizon
        && left.shared_cohort_context == right.shared_cohort_context
}

fn valid_resource_class(resource_class: &ResourceClass) -> bool {
    match resource_class {
        ResourceClass::Store { quality } => valid_component(quality),
        ResourceClass::Bandwidth { lane, slo } => valid_component(lane) && valid_component(slo),
        ResourceClass::Cpu { compatibility } | ResourceClass::Gpu { compatibility } => {
            valid_component(compatibility)
        }
    }
}

fn valid_component(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_COMPONENT_BYTES
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'/' | b':')
        })
}

fn validate_blob(bytes: &[u8], maximum: usize, field: &'static str) -> Result<(), MintError> {
    if bytes.is_empty() {
        return Err(MintError::EmptyBlob { field });
    }
    if bytes.len() > maximum {
        return Err(MintError::BlobTooLarge {
            field,
            got: bytes.len(),
            maximum,
        });
    }
    Ok(())
}

fn validate_share_size(config: &MintConfig, share: &[u8]) -> Result<(), MintError> {
    if share.is_empty() {
        return Err(MintError::EmptyShare);
    }
    if share.len() > config.max_share_bytes {
        return Err(MintError::ShareTooLarge {
            got: share.len(),
            maximum: config.max_share_bytes,
        });
    }
    Ok(())
}

fn invalid_config(message: &str) -> MintError {
    MintError::InvalidConfiguration(message.to_owned())
}

fn repository_error(error: impl Error) -> MintError {
    MintError::Repository(error.to_string())
}

fn cryptography_error(error: impl Error) -> MintError {
    MintError::Cryptography(error.to_string())
}
