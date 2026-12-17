use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use wobbegong_federation_mint::{
    AuthenticatedTime, BeneficiaryAuthorization, BeneficiaryBinding, BlindedBatch,
    BlindedNoteRequest, CanonicalEncode, CapacityPreflightOutcome,
    DEFAULT_MAX_RETAINED_MINT_SHARE_RECORDS, DEFAULT_MAX_RETAINED_MINT_SHARE_VARIABLE_BYTES,
    Digest, Encoder, FederationId, InsertOutcome, LiabilityCommitment, LiabilityPartition,
    MAX_ACCEPTED_CANONICAL_VERSIONS, MAX_AUTHENTICATED_TIME_EVIDENCE_BYTES,
    MAX_MINT_BATCH_TOTAL_BYTES, MAX_MINT_CRYPTO_WORK_UNITS, MAX_MINT_ROSTER_MEMBERS,
    MAX_RETAINED_MINT_SHARE_RECORDS, MAX_RETAINED_MINT_SHARE_VARIABLE_BYTES,
    MAX_SHARED_COHORT_CONTEXTS, MemberId, MintConfig, MintEpoch, MintError, MintKeyId, MintMember,
    MintShareRecord, MintTimeFence, OutputPermit, OutputReason, PermitId, PublicMetadata,
    QuorumPolicy, ResourceClass, ReviewedMintCryptography, RosterEpoch, ShareRecordKey,
    ShareRepository, ShareRetentionFootprint, ShareRetentionLimits, ShareRetentionStatus,
    ShareRetentionUsage, TimeFenceOutcome,
};

const METADATA_DOMAIN: &[u8] = b"wobbegong/public-metadata-vector-digest/v1";

fn bytes(value: u8) -> [u8; 32] {
    [value; 32]
}

fn digest(value: u8) -> Digest {
    Digest::new(bytes(value))
}

fn member(value: u8) -> MemberId {
    MemberId::new(bytes(value))
}

fn indexed_member(value: u16) -> MemberId {
    let mut value_bytes = [0_u8; 32];
    value_bytes[30..].copy_from_slice(&value.to_be_bytes());
    MemberId::new(value_bytes)
}

fn indexed_digest(value: u16) -> Digest {
    let mut value_bytes = [0_u8; 32];
    value_bytes[30..].copy_from_slice(&value.to_be_bytes());
    Digest::new(value_bytes)
}

#[derive(Clone, Debug)]
struct TestCrypto {
    share_calls: Arc<AtomicUsize>,
    hook_calls: Arc<AtomicUsize>,
}

impl Default for TestCrypto {
    fn default() -> Self {
        Self {
            share_calls: Arc::new(AtomicUsize::new(0)),
            hook_calls: Arc::new(AtomicUsize::new(0)),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TestCryptoError;

impl fmt::Display for TestCryptoError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("test cryptography error")
    }
}

impl Error for TestCryptoError {}

impl ReviewedMintCryptography for TestCrypto {
    type Error = TestCryptoError;

    fn suite_id(&self) -> &'static str {
        "test-reviewed-suite"
    }

    fn digest(
        &self,
        domain: &'static [u8],
        canonical_message: &[u8],
    ) -> Result<Digest, Self::Error> {
        self.hook_calls.fetch_add(1, Ordering::SeqCst);
        Ok(test_digest(domain, canonical_message))
    }

    fn blinded_batch_commitment(
        &self,
        items: &[BlindedNoteRequest],
        response_key_commitment: Digest,
    ) -> Result<Digest, Self::Error> {
        self.hook_calls.fetch_add(1, Ordering::SeqCst);
        Ok(batch_commitment_parts(items, response_key_commitment))
    }

    fn verify_anchor_final_output_permit(
        &self,
        permit: &OutputPermit,
    ) -> Result<bool, Self::Error> {
        self.hook_calls.fetch_add(1, Ordering::SeqCst);
        Ok(permit.anchor_finality_evidence == b"anchor-final")
    }

    fn verify_authenticated_time(
        &self,
        federation_id: FederationId,
        mint_key_id: MintKeyId,
        mint_epoch: MintEpoch,
        roster_epoch: RosterEpoch,
        time: &AuthenticatedTime,
    ) -> Result<bool, Self::Error> {
        self.hook_calls.fetch_add(1, Ordering::SeqCst);
        Ok(time.evidence
            == authenticated_time_evidence(
                federation_id,
                mint_key_id,
                mint_epoch,
                roster_epoch,
                time.unix_seconds,
                time.authority_epoch,
            ))
    }

    fn verify_beneficiary_authorization(
        &self,
        authorization: &BeneficiaryAuthorization,
        binding: &BeneficiaryBinding,
    ) -> Result<bool, Self::Error> {
        self.hook_calls.fetch_add(1, Ordering::SeqCst);
        Ok(authorization.signature == beneficiary_signature(binding))
    }

    fn verify_partially_blind_binding(
        &self,
        item: &BlindedNoteRequest,
        expected: &PublicMetadata,
        position: usize,
        batch_len: usize,
        _batch_commitment: Digest,
    ) -> Result<bool, Self::Error> {
        self.hook_calls.fetch_add(1, Ordering::SeqCst);
        let hidden_metadata = test_digest(
            b"test/hidden-public-metadata/v1",
            &expected.canonical_bytes(),
        );
        let Some(prefix) = item.blinded_message.get(..32) else {
            return Ok(false);
        };
        if prefix != hidden_metadata.as_bytes() {
            return Ok(false);
        }
        Ok(item.binding_proof == item_proof(item, position, batch_len))
    }

    fn create_member_share(
        &self,
        member_id: MemberId,
        request_digest: Digest,
        _permit: &OutputPermit,
        _beneficiary_binding: &BeneficiaryBinding,
        batch: &BlindedBatch,
    ) -> Result<Vec<u8>, Self::Error> {
        self.hook_calls.fetch_add(1, Ordering::SeqCst);
        self.share_calls.fetch_add(1, Ordering::SeqCst);
        Ok(member_share_bytes(
            member_id,
            request_digest,
            batch.commitment,
        ))
    }

    fn verify_member_share(
        &self,
        member_id: MemberId,
        request_digest: Digest,
        _permit: &OutputPermit,
        batch: &BlindedBatch,
        share: &[u8],
    ) -> Result<bool, Self::Error> {
        self.hook_calls.fetch_add(1, Ordering::SeqCst);
        Ok(share == member_share_bytes(member_id, request_digest, batch.commitment))
    }

    fn combine_member_shares(
        &self,
        request_digest: Digest,
        _permit: &OutputPermit,
        batch: &BlindedBatch,
        shares: &[MintShareRecord],
    ) -> Result<Vec<u8>, Self::Error> {
        self.hook_calls.fetch_add(1, Ordering::SeqCst);
        let mut input = Vec::new();
        input.extend_from_slice(request_digest.as_bytes());
        input.extend_from_slice(batch.commitment.as_bytes());
        for share in shares {
            input.extend_from_slice(share.key.member_id.as_bytes());
            input.extend_from_slice(&share.share);
        }
        Ok(test_digest(b"test/combined-share/v1", &input)
            .as_bytes()
            .to_vec())
    }
}

fn test_digest(domain: &[u8], message: &[u8]) -> Digest {
    let mut state = [0_u8; 32];
    for (index, byte) in domain.iter().chain(message).enumerate() {
        let slot = index % 32;
        state[slot] = state[slot]
            .wrapping_mul(31)
            .wrapping_add(*byte)
            .wrapping_add(u8::try_from(index % 251).expect("bounded"));
        let other = (slot * 7 + 11) % 32;
        state[other] ^= byte.rotate_left(u32::try_from(index % 8).expect("bounded"));
    }
    if state == [0; 32] {
        state[0] = 1;
    }
    Digest::new(state)
}

fn metadata_vector_bytes(metadata: &[PublicMetadata]) -> Vec<u8> {
    let mut encoder = Encoder::new();
    encoder.string("wobbegong/public-metadata-vector/v1");
    encoder.length(metadata.len());
    for item in metadata {
        encoder.item(item);
    }
    encoder.finish()
}

fn batch_commitment(batch: &BlindedBatch) -> Digest {
    batch_commitment_parts(&batch.items, batch.response_key_commitment)
}

fn batch_commitment_parts(items: &[BlindedNoteRequest], response_key_commitment: Digest) -> Digest {
    let canonical = BlindedBatch {
        commitment: Digest::new([0; 32]),
        response_key_commitment,
        items: items.to_vec(),
    };
    test_digest(
        b"test/blinded-batch-commitment/v1",
        &canonical.canonical_bytes(),
    )
}

fn beneficiary_signature(binding: &BeneficiaryBinding) -> Vec<u8> {
    test_digest(b"test/beneficiary-signature/v1", &binding.canonical_bytes())
        .as_bytes()
        .to_vec()
}

fn authenticated_time_evidence(
    federation_id: FederationId,
    mint_key_id: MintKeyId,
    mint_epoch: MintEpoch,
    roster_epoch: RosterEpoch,
    unix_seconds: u64,
    authority_epoch: u64,
) -> Vec<u8> {
    let mut encoder = Encoder::new();
    encoder.string("test/authenticated-mint-time/v1");
    encoder.item(&federation_id);
    encoder.item(&mint_key_id);
    encoder.item(&mint_epoch);
    encoder.item(&roster_epoch);
    encoder.u64(unix_seconds);
    encoder.u64(authority_epoch);
    test_digest(b"test/time-authority/v1", &encoder.finish())
        .as_bytes()
        .to_vec()
}

fn authenticated_time(unix_seconds: u64) -> AuthenticatedTime {
    authenticated_time_at(unix_seconds, 11)
}

fn authenticated_time_at(unix_seconds: u64, authority_epoch: u64) -> AuthenticatedTime {
    AuthenticatedTime {
        unix_seconds,
        authority_epoch,
        evidence: authenticated_time_evidence(
            FederationId::new(bytes(20)),
            MintKeyId::new(bytes(21)),
            MintEpoch(7),
            RosterEpoch(3),
            unix_seconds,
            authority_epoch,
        ),
    }
}

fn item_proof(item: &BlindedNoteRequest, position: usize, batch_len: usize) -> Vec<u8> {
    let mut input = Vec::new();
    input.extend_from_slice(&item.blinded_message);
    input.extend_from_slice(
        &u64::try_from(position)
            .expect("test position")
            .to_be_bytes(),
    );
    input.extend_from_slice(
        &u64::try_from(batch_len)
            .expect("test batch length")
            .to_be_bytes(),
    );
    test_digest(b"test/partially-blind-proof/v1", &input)
        .as_bytes()
        .to_vec()
}

fn note_request(
    public_metadata: PublicMetadata,
    hidden_metadata: &PublicMetadata,
    position: usize,
    batch_len: usize,
) -> BlindedNoteRequest {
    let hidden_digest = test_digest(
        b"test/hidden-public-metadata/v1",
        &hidden_metadata.canonical_bytes(),
    );
    let mut item = BlindedNoteRequest {
        public_metadata,
        blinded_message: hidden_digest
            .as_bytes()
            .iter()
            .copied()
            .chain([42, 7])
            .collect(),
        binding_proof: Vec::new(),
    };
    item.binding_proof = item_proof(&item, position, batch_len);
    item
}

fn member_share_bytes(
    member_id: MemberId,
    request_digest: Digest,
    batch_commitment: Digest,
) -> Vec<u8> {
    let mut input = Vec::new();
    input.extend_from_slice(member_id.as_bytes());
    input.extend_from_slice(request_digest.as_bytes());
    input.extend_from_slice(batch_commitment.as_bytes());
    test_digest(b"test/member-share/v1", &input)
        .as_bytes()
        .to_vec()
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum InsertMode {
    #[default]
    Normal,
    AmbiguousCommitted,
    AmbiguousUnresolved,
    Indeterminate,
    RaceToFull,
    PolicyMismatch,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum CapacityMode {
    #[default]
    Normal,
    Indeterminate,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum TimeFenceMode {
    #[default]
    Normal,
    AmbiguousCommitted,
}

#[derive(Clone, Debug)]
struct RepositoryState {
    records: BTreeMap<ShareRecordKey, MintShareRecord>,
    limits: ShareRetentionLimits,
    external_usage: ShareRetentionUsage,
    next_capacity_mode: CapacityMode,
    next_mode: InsertMode,
    next_time_fence_mode: TimeFenceMode,
    preflight_calls: usize,
    insert_calls: usize,
    time_fence_calls: usize,
    time_fence: Option<MintTimeFence>,
}

impl Default for RepositoryState {
    fn default() -> Self {
        Self {
            records: BTreeMap::new(),
            limits: ShareRetentionLimits {
                max_records: DEFAULT_MAX_RETAINED_MINT_SHARE_RECORDS,
                max_variable_bytes: DEFAULT_MAX_RETAINED_MINT_SHARE_VARIABLE_BYTES,
            },
            external_usage: ShareRetentionUsage::default(),
            next_capacity_mode: CapacityMode::default(),
            next_mode: InsertMode::default(),
            next_time_fence_mode: TimeFenceMode::default(),
            preflight_calls: 0,
            insert_calls: 0,
            time_fence_calls: 0,
            time_fence: None,
        }
    }
}

#[derive(Clone, Debug, Default)]
struct TestRepository {
    state: Arc<Mutex<RepositoryState>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TestRepositoryError;

impl fmt::Display for TestRepositoryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("test repository error")
    }
}

impl Error for TestRepositoryError {}

impl TestRepository {
    fn with_mode(mode: InsertMode) -> Self {
        let repository = Self::default();
        repository.state.lock().expect("test lock").next_mode = mode;
        repository
    }

    fn with_time_fence_mode(mode: TimeFenceMode) -> Self {
        let repository = Self::default();
        repository
            .state
            .lock()
            .expect("test lock")
            .next_time_fence_mode = mode;
        repository
    }

    fn with_limits(limits: ShareRetentionLimits) -> Self {
        let repository = Self::default();
        repository.state.lock().expect("test lock").limits = limits;
        repository
    }

    fn with_capacity_mode(mode: CapacityMode) -> Self {
        let repository = Self::default();
        repository
            .state
            .lock()
            .expect("test lock")
            .next_capacity_mode = mode;
        repository
    }

    fn set_next_insert_mode(&self, mode: InsertMode) {
        self.state.lock().expect("test lock").next_mode = mode;
    }

    fn record_count(&self) -> usize {
        self.state.lock().expect("test lock").records.len()
    }

    fn insert_calls(&self) -> usize {
        self.state.lock().expect("test lock").insert_calls
    }

    fn preflight_calls(&self) -> usize {
        self.state.lock().expect("test lock").preflight_calls
    }

    fn time_fence_calls(&self) -> usize {
        self.state.lock().expect("test lock").time_fence_calls
    }

    fn time_fence(&self) -> Option<MintTimeFence> {
        self.state.lock().expect("test lock").time_fence
    }
}

fn repository_status(state: &RepositoryState) -> ShareRetentionStatus {
    let record_bytes = state
        .records
        .values()
        .map(|record| u64::try_from(record.share.len()).expect("bounded test share"))
        .sum::<u64>();
    ShareRetentionStatus {
        limits: state.limits,
        usage: ShareRetentionUsage {
            records: u64::try_from(state.records.len()).expect("bounded test records")
                + state.external_usage.records,
            variable_bytes: record_bytes + state.external_usage.variable_bytes,
        },
    }
}

fn repository_capacity_fits(
    status: ShareRetentionStatus,
    footprint: ShareRetentionFootprint,
) -> bool {
    status
        .usage
        .records
        .checked_add(footprint.records)
        .is_some_and(|records| records <= status.limits.max_records)
        && status
            .usage
            .variable_bytes
            .checked_add(footprint.variable_bytes)
            .is_some_and(|bytes| bytes <= status.limits.max_variable_bytes)
}

impl ShareRepository for TestRepository {
    type Error = TestRepositoryError;

    fn get(&mut self, key: ShareRecordKey) -> Result<Option<MintShareRecord>, Self::Error> {
        Ok(self
            .state
            .lock()
            .expect("test lock")
            .records
            .get(&key)
            .cloned())
    }

    fn preflight_insert(
        &mut self,
        footprint: ShareRetentionFootprint,
    ) -> Result<CapacityPreflightOutcome, Self::Error> {
        let mut state = self.state.lock().expect("test lock");
        state.preflight_calls += 1;
        if std::mem::take(&mut state.next_capacity_mode) == CapacityMode::Indeterminate {
            return Ok(CapacityPreflightOutcome::Indeterminate);
        }
        let status = repository_status(&state);
        if repository_capacity_fits(status, footprint) {
            Ok(CapacityPreflightOutcome::Available(status))
        } else {
            Ok(CapacityPreflightOutcome::Full(status))
        }
    }

    fn insert_if_absent_capped(
        &mut self,
        record: &MintShareRecord,
        expected_limits: ShareRetentionLimits,
    ) -> Result<InsertOutcome, Self::Error> {
        let mut state = self.state.lock().expect("test lock");
        state.insert_calls += 1;
        if let Some(existing) = state.records.get(&record.key) {
            return Ok(InsertOutcome::Existing(Box::new(existing.clone())));
        }
        let mode = std::mem::take(&mut state.next_mode);
        if mode == InsertMode::Indeterminate {
            return Ok(InsertOutcome::Indeterminate);
        }
        if mode == InsertMode::PolicyMismatch {
            state.limits.max_records = state.limits.max_records.saturating_sub(1);
        }
        if mode == InsertMode::RaceToFull {
            let status = repository_status(&state);
            state.external_usage.records = state
                .limits
                .max_records
                .saturating_sub(status.usage.records);
        }
        if state.limits != expected_limits {
            return Ok(InsertOutcome::PolicyMismatch {
                current: state.limits,
            });
        }
        let status = repository_status(&state);
        let footprint = ShareRetentionFootprint {
            records: 1,
            variable_bytes: u64::try_from(record.share.len()).expect("bounded test share"),
        };
        if !repository_capacity_fits(status, footprint) {
            return Ok(InsertOutcome::Full(status));
        }
        match mode {
            InsertMode::Normal => {
                state.records.insert(record.key, record.clone());
                Ok(InsertOutcome::Inserted(repository_status(&state)))
            }
            InsertMode::AmbiguousCommitted => {
                state.records.insert(record.key, record.clone());
                Ok(InsertOutcome::Ambiguous)
            }
            InsertMode::AmbiguousUnresolved => Ok(InsertOutcome::Ambiguous),
            InsertMode::Indeterminate | InsertMode::RaceToFull | InsertMode::PolicyMismatch => {
                unreachable!("handled before insert")
            }
        }
    }

    fn advance_time_fence(
        &mut self,
        supplied: MintTimeFence,
    ) -> Result<TimeFenceOutcome, Self::Error> {
        let mut state = self.state.lock().expect("test lock");
        state.time_fence_calls += 1;
        if let Some(current) = state.time_fence
            && (supplied.unix_seconds < current.unix_seconds
                || supplied.authority_epoch < current.authority_epoch)
        {
            return Ok(TimeFenceOutcome::Rollback { current });
        }
        match std::mem::take(&mut state.next_time_fence_mode) {
            TimeFenceMode::Normal => {
                state.time_fence = Some(supplied);
                Ok(TimeFenceOutcome::Advanced)
            }
            TimeFenceMode::AmbiguousCommitted => {
                state.time_fence = Some(supplied);
                Ok(TimeFenceOutcome::Ambiguous)
            }
        }
    }
}

#[derive(Clone, Debug)]
struct Fixture {
    config: MintConfig,
    permit: OutputPermit,
    authorization: BeneficiaryAuthorization,
    batch: BlindedBatch,
}

fn metadata(denomination: u64) -> PublicMetadata {
    PublicMetadata {
        canonical_version: 1,
        federation_id: FederationId::new(bytes(20)),
        mint_key_id: MintKeyId::new(bytes(21)),
        mint_epoch: MintEpoch(7),
        resource_class: ResourceClass::Gpu {
            compatibility: "cuda-sm80".into(),
        },
        denomination,
        vintage: 4,
        expiry: 1_000,
        backing_policy_generation: 9,
        backing_horizon: 1_200,
        shared_cohort_context: digest(30),
    }
}

fn config(local_member: MemberId) -> MintConfig {
    let members = (1..=4).map(member).collect();
    MintConfig {
        federation_id: FederationId::new(bytes(20)),
        mint_key_id: MintKeyId::new(bytes(21)),
        mint_epoch: MintEpoch(7),
        local_member,
        reviewed_suite_id: "test-reviewed-suite".into(),
        accepted_canonical_versions: BTreeSet::from([1]),
        allowed_shared_cohort_contexts: BTreeSet::from([digest(30)]),
        quorum: QuorumPolicy {
            roster_epoch: RosterEpoch(3),
            roster_digest: digest(31),
            members,
            threshold: 3,
            max_byzantine: 1,
            max_unavailable: 0,
        },
        max_batch_items: 16,
        max_batch_total_bytes: 16_384,
        max_crypto_work_units: 128,
        max_blinded_message_bytes: 1_024,
        max_binding_proof_bytes: 1_024,
        max_authorization_signature_bytes: 1_024,
        max_finality_evidence_bytes: 1_024,
        max_authenticated_time_evidence_bytes: 1_024,
        max_share_bytes: 1_024,
        max_retained_share_records: DEFAULT_MAX_RETAINED_MINT_SHARE_RECORDS,
        max_retained_share_variable_bytes: DEFAULT_MAX_RETAINED_MINT_SHARE_VARIABLE_BYTES,
        max_combined_signature_bytes: 4_096,
    }
}

fn fixture(local_member: MemberId) -> Fixture {
    fixture_with_denominations(local_member, &[40, 60], 100)
}

fn fixture_with_denominations(
    local_member: MemberId,
    denominations: &[u64],
    output_ceiling: u64,
) -> Fixture {
    let expected_metadata: Vec<_> = denominations.iter().copied().map(metadata).collect();
    let mut batch = BlindedBatch {
        commitment: Digest::new([0; 32]),
        response_key_commitment: digest(34),
        items: expected_metadata
            .iter()
            .cloned()
            .enumerate()
            .map(|(position, metadata)| {
                note_request(metadata.clone(), &metadata, position, denominations.len())
            })
            .collect(),
    };
    batch.commitment = batch_commitment(&batch);
    let permit = OutputPermit {
        permit_id: PermitId::new(bytes(40)),
        reason: OutputReason::EarnedWork,
        expected_metadata,
        output_ceiling,
        blinded_batch_commitment: batch.commitment,
        beneficiary_authorization_id: digest(41),
        beneficiary_key_commitment: digest(42),
        response_key_commitment: batch.response_key_commitment,
        roster_epoch: RosterEpoch(3),
        clearing_and_mint_roster_digest: digest(31),
        liability: LiabilityCommitment {
            partition: LiabilityPartition::BearerOrMintPending,
            units: output_ceiling,
            retirement_not_before: 1_500,
        },
        anchor_finality_evidence: b"anchor-final".to_vec(),
    };
    let mut authorization = BeneficiaryAuthorization {
        authorization_id: permit.beneficiary_authorization_id,
        beneficiary_key_commitment: permit.beneficiary_key_commitment,
        permit_id: permit.permit_id,
        blinded_batch_commitment: batch.commitment,
        response_key_commitment: batch.response_key_commitment,
        resource_class: permit.expected_metadata[0].resource_class.clone(),
        maximum_units: output_ceiling,
        maximum_expiry: 1_000,
        signature: Vec::new(),
    };
    authorization.signature = signature_for(&permit, &authorization, &batch);
    Fixture {
        config: config(local_member),
        permit,
        authorization,
        batch,
    }
}

fn signature_for(
    permit: &OutputPermit,
    authorization: &BeneficiaryAuthorization,
    batch: &BlindedBatch,
) -> Vec<u8> {
    let metadata_digest = test_digest(
        METADATA_DOMAIN,
        &metadata_vector_bytes(&permit.expected_metadata),
    );
    let requested_units = permit
        .expected_metadata
        .iter()
        .map(|metadata| metadata.denomination)
        .sum();
    beneficiary_signature(&BeneficiaryBinding {
        authorization_id: authorization.authorization_id,
        beneficiary_key_commitment: authorization.beneficiary_key_commitment,
        permit_id: permit.permit_id,
        blinded_batch_commitment: batch.commitment,
        response_key_commitment: batch.response_key_commitment,
        metadata_digest,
        requested_units,
        output_ceiling: permit.output_ceiling,
        mint_epoch: MintEpoch(7),
    })
}

fn rebind(fixture: &mut Fixture) {
    fixture.batch.commitment = batch_commitment(&fixture.batch);
    fixture.permit.blinded_batch_commitment = fixture.batch.commitment;
    fixture.authorization.blinded_batch_commitment = fixture.batch.commitment;
    fixture.authorization.signature =
        signature_for(&fixture.permit, &fixture.authorization, &fixture.batch);
}

fn change_permit_id(fixture: &mut Fixture, value: u8) {
    fixture.permit.permit_id = PermitId::new(bytes(value));
    fixture.authorization.permit_id = fixture.permit.permit_id;
    fixture.authorization.signature =
        signature_for(&fixture.permit, &fixture.authorization, &fixture.batch);
}

fn change_horizons(fixture: &mut Fixture, expiry: u64, backing_horizon: u64) {
    let batch_len = fixture.permit.expected_metadata.len();
    for (position, expected) in fixture.permit.expected_metadata.iter_mut().enumerate() {
        expected.expiry = expiry;
        expected.backing_horizon = backing_horizon;
        fixture.batch.items[position] =
            note_request(expected.clone(), expected, position, batch_len);
    }
    fixture.authorization.maximum_expiry = expiry;
    fixture.permit.liability.retirement_not_before = expiry.max(backing_horizon) + 500;
    rebind(fixture);
}

fn constrain_to_one_retained_share(fixture: &mut Fixture) -> ShareRetentionLimits {
    let limits = ShareRetentionLimits {
        max_records: 1,
        max_variable_bytes: 32,
    };
    fixture.config.max_share_bytes = 32;
    fixture.config.max_retained_share_records = limits.max_records;
    fixture.config.max_retained_share_variable_bytes = limits.max_variable_bytes;
    limits
}

#[test]
fn unsafe_same_roster_quorum_bounds_are_rejected() {
    let base = fixture(member(1));
    let unsafe_policies = [
        QuorumPolicy {
            threshold: 2,
            ..base.config.quorum.clone()
        },
        QuorumPolicy {
            threshold: 4,
            ..base.config.quorum.clone()
        },
        QuorumPolicy {
            threshold: 3,
            max_byzantine: 1,
            max_unavailable: 1,
            ..base.config.quorum
        },
    ];
    for policy in unsafe_policies {
        let mut candidate = config(member(1));
        candidate.quorum = policy;
        assert!(matches!(
            MintMember::new(candidate, TestCrypto::default(), TestRepository::default()),
            Err(MintError::InvalidConfiguration(_))
        ));
    }
}

#[test]
fn hard_configuration_collection_caps_are_rejected() {
    let mut oversized_roster = config(indexed_member(1));
    oversized_roster.quorum.members = (1..=u16::try_from(MAX_MINT_ROSTER_MEMBERS + 1).unwrap())
        .map(indexed_member)
        .collect();
    oversized_roster.quorum.threshold = 129;
    oversized_roster.quorum.max_byzantine = 0;
    oversized_roster.quorum.max_unavailable = 0;

    let mut oversized_versions = config(member(1));
    oversized_versions.accepted_canonical_versions =
        (1..=u16::try_from(MAX_ACCEPTED_CANONICAL_VERSIONS + 1).unwrap()).collect();

    let mut oversized_contexts = config(member(1));
    oversized_contexts.allowed_shared_cohort_contexts =
        (1..=u16::try_from(MAX_SHARED_COHORT_CONTEXTS + 1).unwrap())
            .map(indexed_digest)
            .collect();

    let mut oversized_time_evidence_limit = config(member(1));
    oversized_time_evidence_limit.max_authenticated_time_evidence_bytes =
        MAX_AUTHENTICATED_TIME_EVIDENCE_BYTES + 1;

    let mut oversized_batch_byte_limit = config(member(1));
    oversized_batch_byte_limit.max_batch_total_bytes = MAX_MINT_BATCH_TOTAL_BYTES + 1;

    let mut oversized_crypto_work_limit = config(member(1));
    oversized_crypto_work_limit.max_crypto_work_units = MAX_MINT_CRYPTO_WORK_UNITS + 1;

    let mut oversized_retained_record_limit = config(member(1));
    oversized_retained_record_limit.max_retained_share_records =
        MAX_RETAINED_MINT_SHARE_RECORDS + 1;

    let mut oversized_retained_byte_limit = config(member(1));
    oversized_retained_byte_limit.max_retained_share_variable_bytes =
        MAX_RETAINED_MINT_SHARE_VARIABLE_BYTES + 1;

    let mut undersized_retained_byte_limit = config(member(1));
    undersized_retained_byte_limit.max_retained_share_variable_bytes = 1;

    for candidate in [
        oversized_roster,
        oversized_versions,
        oversized_contexts,
        oversized_time_evidence_limit,
        oversized_batch_byte_limit,
        oversized_crypto_work_limit,
        oversized_retained_record_limit,
        oversized_retained_byte_limit,
        undersized_retained_byte_limit,
    ] {
        assert!(matches!(
            MintMember::new(candidate, TestCrypto::default(), TestRepository::default()),
            Err(MintError::InvalidConfiguration(_))
        ));
    }
}

#[test]
fn aggregate_batch_bytes_reject_before_crypto_or_durable_state() {
    let fixture = fixture(member(1));
    let normal_bytes: usize = fixture
        .batch
        .items
        .iter()
        .map(|item| item.blinded_message.len() + item.binding_proof.len())
        .sum();
    let mut bounded_config = fixture.config.clone();
    bounded_config.max_batch_total_bytes = normal_bytes;
    let cryptography = TestCrypto::default();
    let hook_calls = cryptography.hook_calls.clone();
    let share_calls = cryptography.share_calls.clone();
    let repository = TestRepository::default();
    let repository_view = repository.clone();
    let mut mint = MintMember::new(bounded_config, cryptography, repository).expect("safe config");

    let mut oversized_batch = fixture.batch.clone();
    oversized_batch.items[0].binding_proof.push(0);
    assert_eq!(
        mint.issue_share(
            &fixture.permit,
            &fixture.authorization,
            &oversized_batch,
            &authenticated_time(100),
        )
        .expect_err("aggregate bytes fail before request cryptography"),
        MintError::BatchTotalBytesExceeded {
            got: normal_bytes + 1,
            maximum: normal_bytes,
        }
    );
    assert_eq!(hook_calls.load(Ordering::SeqCst), 0);
    assert_eq!(share_calls.load(Ordering::SeqCst), 0);
    assert_eq!(repository_view.record_count(), 0);
    assert_eq!(repository_view.insert_calls(), 0);
    assert_eq!(repository_view.time_fence(), None);

    mint.issue_share(
        &fixture.permit,
        &fixture.authorization,
        &fixture.batch,
        &authenticated_time(100),
    )
    .expect("failed oversized request consumed no state");
    assert_eq!(share_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn aggregate_crypto_work_rejects_before_any_hook_or_durable_state() {
    let fixture = fixture(member(1));
    let mut bounded_config = fixture.config.clone();
    let normal_work = fixture.batch.items.len() + 9;
    bounded_config.max_crypto_work_units = normal_work;
    let cryptography = TestCrypto::default();
    let hook_calls = cryptography.hook_calls.clone();
    let share_calls = cryptography.share_calls.clone();
    let repository = TestRepository::default();
    let repository_view = repository.clone();
    let mut mint = MintMember::new(bounded_config, cryptography, repository).expect("safe config");

    let mut too_much_work = fixture.batch.clone();
    too_much_work.items.push(fixture.batch.items[0].clone());
    assert_eq!(
        mint.issue_share(
            &fixture.permit,
            &fixture.authorization,
            &too_much_work,
            &authenticated_time(100),
        )
        .expect_err("work cap fails before shape cryptography"),
        MintError::CryptoWorkLimitExceeded {
            got: normal_work + 1,
            maximum: normal_work,
        }
    );
    assert_eq!(hook_calls.load(Ordering::SeqCst), 0);
    assert_eq!(share_calls.load(Ordering::SeqCst), 0);
    assert_eq!(repository_view.record_count(), 0);
    assert_eq!(repository_view.insert_calls(), 0);
    assert_eq!(repository_view.time_fence(), None);

    mint.issue_share(
        &fixture.permit,
        &fixture.authorization,
        &fixture.batch,
        &authenticated_time(100),
    )
    .expect("failed over-work request consumed no state");
    assert_eq!(share_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn fresh_share_requires_bounded_valid_authenticated_time_evidence() {
    let fixture = fixture(member(1));
    let cryptography = TestCrypto::default();
    let share_calls = cryptography.share_calls.clone();
    let repository = TestRepository::default();
    let repository_view = repository.clone();
    let mut mint = MintMember::new(fixture.config, cryptography, repository).expect("safe config");

    let mut invalid_evidence = authenticated_time(100);
    invalid_evidence.evidence[0] ^= 1;
    assert_eq!(
        mint.issue_share(
            &fixture.permit,
            &fixture.authorization,
            &fixture.batch,
            &invalid_evidence,
        )
        .expect_err("unauthenticated caller time must fail"),
        MintError::InvalidAuthenticatedTimeEvidence
    );

    let oversized_evidence = AuthenticatedTime {
        unix_seconds: 100,
        authority_epoch: 11,
        evidence: vec![7; 1_025],
    };
    assert_eq!(
        mint.issue_share(
            &fixture.permit,
            &fixture.authorization,
            &fixture.batch,
            &oversized_evidence,
        )
        .expect_err("oversized authority proof must fail before verification"),
        MintError::BlobTooLarge {
            field: "authenticated time evidence",
            got: 1_025,
            maximum: 1_024,
        }
    );

    let zero_time = AuthenticatedTime {
        unix_seconds: 0,
        authority_epoch: 11,
        evidence: vec![1],
    };
    assert_eq!(
        mint.issue_share(
            &fixture.permit,
            &fixture.authorization,
            &fixture.batch,
            &zero_time,
        )
        .expect_err("zero is reserved and cannot enter the time fence"),
        MintError::InvalidAuthenticatedTime
    );
    assert_eq!(share_calls.load(Ordering::SeqCst), 0);
    assert_eq!(repository_view.record_count(), 0);
    assert_eq!(repository_view.insert_calls(), 0);

    mint.issue_share(
        &fixture.permit,
        &fixture.authorization,
        &fixture.batch,
        &authenticated_time(100),
    )
    .expect("invalid attempts did not consume the permit or watermark");
    assert_eq!(share_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn fresh_share_time_fence_survives_restart_and_horizons_are_end_exclusive() {
    let first = fixture(member(1));
    let cryptography = TestCrypto::default();
    let share_calls = cryptography.share_calls.clone();
    let repository = TestRepository::default();
    let repository_view = repository.clone();
    let mut mint = MintMember::new(first.config.clone(), cryptography.clone(), repository)
        .expect("safe config");
    mint.issue_share(
        &first.permit,
        &first.authorization,
        &first.batch,
        &authenticated_time(500),
    )
    .expect("first fresh share advances the durable fence");

    let (_, repository) = mint.into_parts();
    let mut reopened = MintMember::new(first.config, cryptography, repository).expect("reopen");

    let mut second = fixture(member(1));
    change_permit_id(&mut second, 43);
    assert_eq!(
        reopened
            .issue_share(
                &second.permit,
                &second.authorization,
                &second.batch,
                &authenticated_time_at(501, 10),
            )
            .expect_err("a later timestamp cannot mask authority-key rollback"),
        MintError::AuthorityEpochRollback {
            supplied: 10,
            current: 11,
        }
    );
    assert_eq!(
        reopened
            .issue_share(
                &second.permit,
                &second.authorization,
                &second.batch,
                &authenticated_time(499),
            )
            .expect_err("restart cannot roll authenticated time backward"),
        MintError::TimeRollback {
            supplied: 499,
            current: 500,
        }
    );

    let mut expiry_boundary = fixture(member(1));
    change_permit_id(&mut expiry_boundary, 44);
    assert_eq!(
        reopened
            .issue_share(
                &expiry_boundary.permit,
                &expiry_boundary.authorization,
                &expiry_boundary.batch,
                &authenticated_time(1_000),
            )
            .expect_err("expiry itself is outside the minting window"),
        MintError::MintingWindowClosed { position: 0 }
    );

    let mut backing_boundary = fixture(member(1));
    change_permit_id(&mut backing_boundary, 45);
    change_horizons(&mut backing_boundary, 2_000, 900);
    assert_eq!(
        reopened
            .issue_share(
                &backing_boundary.permit,
                &backing_boundary.authorization,
                &backing_boundary.batch,
                &authenticated_time(900),
            )
            .expect_err("backing horizon itself is outside the minting window"),
        MintError::MintingWindowClosed { position: 0 }
    );

    reopened
        .issue_share(
            &second.permit,
            &second.authorization,
            &second.batch,
            &authenticated_time(500),
        )
        .expect("equal authenticated time is safe after a failed attempt");
    assert_eq!(share_calls.load(Ordering::SeqCst), 2);
    assert_eq!(repository_view.record_count(), 2);
    assert_eq!(repository_view.insert_calls(), 2);
    assert_eq!(
        repository_view.time_fence(),
        Some(MintTimeFence {
            unix_seconds: 500,
            authority_epoch: 11,
        })
    );
}

#[test]
fn ambiguous_time_fence_freezes_before_signing_and_recovers_after_restart() {
    let fixture = fixture(member(1));
    let cryptography = TestCrypto::default();
    let share_calls = cryptography.share_calls.clone();
    let repository = TestRepository::with_time_fence_mode(TimeFenceMode::AmbiguousCommitted);
    let repository_view = repository.clone();
    let mut mint = MintMember::new(fixture.config.clone(), cryptography.clone(), repository)
        .expect("safe config");

    assert_eq!(
        mint.issue_share(
            &fixture.permit,
            &fixture.authorization,
            &fixture.batch,
            &authenticated_time(500),
        )
        .expect_err("uncertain watermark commit cannot permit signing"),
        MintError::AmbiguousTimeFencePersistence
    );
    assert!(mint.is_frozen());
    assert_eq!(share_calls.load(Ordering::SeqCst), 0);
    assert_eq!(repository_view.record_count(), 0);

    let (_, repository) = mint.into_parts();
    let mut reopened = MintMember::new(fixture.config, cryptography, repository).expect("reopen");
    assert_eq!(
        reopened
            .issue_share(
                &fixture.permit,
                &fixture.authorization,
                &fixture.batch,
                &authenticated_time_at(501, 10),
            )
            .expect_err("ambiguous committed epoch fence survives restart"),
        MintError::AuthorityEpochRollback {
            supplied: 10,
            current: 11,
        }
    );
    assert_eq!(
        reopened
            .issue_share(
                &fixture.permit,
                &fixture.authorization,
                &fixture.batch,
                &authenticated_time(499),
            )
            .expect_err("read durable watermark after restart"),
        MintError::TimeRollback {
            supplied: 499,
            current: 500,
        }
    );
    reopened
        .issue_share(
            &fixture.permit,
            &fixture.authorization,
            &fixture.batch,
            &authenticated_time(500),
        )
        .expect("equal time safely resumes after restart");
    assert_eq!(share_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn exact_retry_and_restart_return_only_the_persisted_share() {
    let fixture = fixture(member(1));
    let cryptography = TestCrypto::default();
    let share_calls = cryptography.share_calls.clone();
    let repository = TestRepository::default();
    let repository_view = repository.clone();
    let mut mint = MintMember::new(fixture.config.clone(), cryptography.clone(), repository)
        .expect("safe config");
    let time = authenticated_time(100);

    let first = mint
        .issue_share(
            &fixture.permit,
            &fixture.authorization,
            &fixture.batch,
            &time,
        )
        .expect("valid share");
    let retry = mint
        .issue_share(
            &fixture.permit,
            &fixture.authorization,
            &fixture.batch,
            &time,
        )
        .expect("exact retry");
    assert_eq!(retry, first);
    assert_eq!(share_calls.load(Ordering::SeqCst), 1);
    assert_eq!(repository_view.record_count(), 1);
    assert_eq!(repository_view.insert_calls(), 1);

    let (_, repository) = mint.into_parts();
    let mut reopened = MintMember::new(fixture.config, cryptography, repository).expect("reopen");
    let deliberately_invalid_late_time = AuthenticatedTime {
        unix_seconds: 1_400,
        authority_epoch: 0,
        evidence: Vec::new(),
    };
    assert_eq!(
        reopened
            .issue_share(
                &fixture.permit,
                &fixture.authorization,
                &fixture.batch,
                &deliberately_invalid_late_time,
            )
            .expect("late delivery of same persisted share"),
        first
    );
    assert_eq!(share_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn exact_retry_at_retained_share_limit_survives_restart() {
    let mut fixture = fixture(member(1));
    let limits = constrain_to_one_retained_share(&mut fixture);
    let cryptography = TestCrypto::default();
    let share_calls = cryptography.share_calls.clone();
    let repository = TestRepository::with_limits(limits);
    let repository_view = repository.clone();
    let mut mint = MintMember::new(fixture.config.clone(), cryptography.clone(), repository)
        .expect("matching pinned capacity");
    let first = mint
        .issue_share(
            &fixture.permit,
            &fixture.authorization,
            &fixture.batch,
            &authenticated_time(100),
        )
        .expect("one exact 32-byte share fills both limits");
    assert_eq!(repository_view.record_count(), 1);
    assert_eq!(repository_view.preflight_calls(), 1);
    assert_eq!(repository_view.time_fence_calls(), 1);

    let (_, repository) = mint.into_parts();
    let mut reopened = MintMember::new(fixture.config, cryptography, repository).expect("restart");
    let invalid_late_time = AuthenticatedTime {
        unix_seconds: 10_000,
        authority_epoch: 0,
        evidence: Vec::new(),
    };
    assert_eq!(
        reopened
            .issue_share(
                &fixture.permit,
                &fixture.authorization,
                &fixture.batch,
                &invalid_late_time,
            )
            .expect("retained retry bypasses capacity and time gates"),
        first
    );
    assert_eq!(share_calls.load(Ordering::SeqCst), 1);
    assert_eq!(repository_view.preflight_calls(), 1);
    assert_eq!(repository_view.insert_calls(), 1);
    assert_eq!(repository_view.time_fence_calls(), 1);
}

#[test]
fn full_retained_share_store_short_circuits_crypto_and_time_fence() {
    let mut fixture = fixture(member(1));
    let limits = constrain_to_one_retained_share(&mut fixture);
    let cryptography = TestCrypto::default();
    let hook_calls = cryptography.hook_calls.clone();
    let share_calls = cryptography.share_calls.clone();
    let repository = TestRepository::with_limits(limits);
    let repository_view = repository.clone();
    let mut mint = MintMember::new(fixture.config.clone(), cryptography, repository)
        .expect("matching pinned capacity");
    mint.issue_share(
        &fixture.permit,
        &fixture.authorization,
        &fixture.batch,
        &authenticated_time(100),
    )
    .expect("first share fills repository");

    let mut fresh = fixture;
    change_permit_id(&mut fresh, 41);
    let hooks_before = hook_calls.load(Ordering::SeqCst);
    assert_eq!(
        mint.issue_share(
            &fresh.permit,
            &fresh.authorization,
            &fresh.batch,
            &authenticated_time(101),
        )
        .expect_err("fresh key cannot exceed the retained cap"),
        MintError::ShareRepositoryFull {
            attempted_records: 2,
            maximum_records: 1,
            attempted_variable_bytes: 64,
            maximum_variable_bytes: 32,
        }
    );
    assert_eq!(hook_calls.load(Ordering::SeqCst), hooks_before);
    assert_eq!(share_calls.load(Ordering::SeqCst), 1);
    assert_eq!(repository_view.preflight_calls(), 2);
    assert_eq!(repository_view.insert_calls(), 1);
    assert_eq!(repository_view.time_fence_calls(), 1);
    assert_eq!(repository_view.record_count(), 1);
}

#[test]
fn indeterminate_capacity_preflight_fails_before_crypto_and_is_retryable() {
    let fixture = fixture(member(1));
    let cryptography = TestCrypto::default();
    let hook_calls = cryptography.hook_calls.clone();
    let repository = TestRepository::with_capacity_mode(CapacityMode::Indeterminate);
    let repository_view = repository.clone();
    let mut mint = MintMember::new(fixture.config, cryptography, repository).expect("safe config");
    assert_eq!(
        mint.issue_share(
            &fixture.permit,
            &fixture.authorization,
            &fixture.batch,
            &authenticated_time(100),
        )
        .expect_err("unknown capacity fails closed"),
        MintError::ShareRepositoryCapacityIndeterminate
    );
    assert_eq!(hook_calls.load(Ordering::SeqCst), 0);
    assert_eq!(repository_view.preflight_calls(), 1);
    assert_eq!(repository_view.insert_calls(), 0);
    assert_eq!(repository_view.time_fence_calls(), 0);
    assert!(!mint.is_frozen());

    mint.issue_share(
        &fixture.permit,
        &fixture.authorization,
        &fixture.batch,
        &authenticated_time(100),
    )
    .expect("a definitely read-only indeterminate result is safely retryable");
}

#[test]
fn advisory_preflight_race_is_caught_by_atomic_capped_insert_and_restart() {
    let mut fixture = fixture(member(1));
    let limits = constrain_to_one_retained_share(&mut fixture);
    let cryptography = TestCrypto::default();
    let share_calls = cryptography.share_calls.clone();
    let repository = TestRepository::with_limits(limits);
    repository.set_next_insert_mode(InsertMode::RaceToFull);
    let repository_view = repository.clone();
    let mut mint = MintMember::new(fixture.config.clone(), cryptography.clone(), repository)
        .expect("matching pinned capacity");
    let expected = MintError::ShareRepositoryFull {
        attempted_records: 2,
        maximum_records: 1,
        attempted_variable_bytes: 32,
        maximum_variable_bytes: 32,
    };
    assert_eq!(
        mint.issue_share(
            &fixture.permit,
            &fixture.authorization,
            &fixture.batch,
            &authenticated_time(100),
        )
        .expect_err("concurrent writer wins after advisory preflight"),
        expected
    );
    assert_eq!(share_calls.load(Ordering::SeqCst), 1);
    assert_eq!(repository_view.preflight_calls(), 1);
    assert_eq!(repository_view.insert_calls(), 1);
    assert_eq!(repository_view.time_fence_calls(), 1);
    assert_eq!(repository_view.record_count(), 0);
    assert!(!mint.is_frozen());

    let (_, repository) = mint.into_parts();
    let mut reopened = MintMember::new(fixture.config, cryptography, repository).expect("restart");
    assert_eq!(
        reopened
            .issue_share(
                &fixture.permit,
                &fixture.authorization,
                &fixture.batch,
                &authenticated_time(100),
            )
            .expect_err("durable full status rejects before a second signature"),
        expected
    );
    assert_eq!(share_calls.load(Ordering::SeqCst), 1);
    assert_eq!(repository_view.preflight_calls(), 2);
    assert_eq!(repository_view.insert_calls(), 1);
    assert_eq!(repository_view.time_fence_calls(), 1);
}

#[test]
fn final_indeterminate_capacity_is_distinct_from_ambiguous_persistence() {
    let fixture = fixture(member(1));
    let cryptography = TestCrypto::default();
    let share_calls = cryptography.share_calls.clone();
    let repository = TestRepository::default();
    repository.set_next_insert_mode(InsertMode::Indeterminate);
    let repository_view = repository.clone();
    let mut mint = MintMember::new(fixture.config, cryptography, repository).expect("safe config");
    assert_eq!(
        mint.issue_share(
            &fixture.permit,
            &fixture.authorization,
            &fixture.batch,
            &authenticated_time(100),
        )
        .expect_err("capacity could not be established before any insert"),
        MintError::ShareRepositoryCapacityIndeterminate
    );
    assert_eq!(share_calls.load(Ordering::SeqCst), 1);
    assert_eq!(repository_view.record_count(), 0);
    assert_eq!(repository_view.time_fence_calls(), 1);
    assert!(!mint.is_frozen());

    mint.issue_share(
        &fixture.permit,
        &fixture.authorization,
        &fixture.batch,
        &authenticated_time(100),
    )
    .expect("definitely uncommitted insert is safely retryable");
    assert_eq!(share_calls.load(Ordering::SeqCst), 2);
}

#[test]
fn repository_retention_policy_is_pinned_before_crypto() {
    let fixture = fixture(member(1));
    let expected = ShareRetentionLimits {
        max_records: fixture.config.max_retained_share_records,
        max_variable_bytes: fixture.config.max_retained_share_variable_bytes,
    };
    let current = ShareRetentionLimits {
        max_records: expected.max_records - 1,
        max_variable_bytes: expected.max_variable_bytes,
    };
    let cryptography = TestCrypto::default();
    let hook_calls = cryptography.hook_calls.clone();
    let repository = TestRepository::with_limits(current);
    let repository_view = repository.clone();
    let mut mint = MintMember::new(fixture.config, cryptography, repository).expect("safe config");
    assert_eq!(
        mint.issue_share(
            &fixture.permit,
            &fixture.authorization,
            &fixture.batch,
            &authenticated_time(100),
        )
        .expect_err("repository cannot silently change the configured cap"),
        MintError::ShareRepositoryRetentionPolicyMismatch { expected, current }
    );
    assert_eq!(hook_calls.load(Ordering::SeqCst), 0);
    assert_eq!(repository_view.preflight_calls(), 1);
    assert_eq!(repository_view.time_fence_calls(), 0);
}

#[test]
fn atomic_insert_rechecks_pinned_policy_after_advisory_preflight() {
    let fixture = fixture(member(1));
    let expected = ShareRetentionLimits {
        max_records: fixture.config.max_retained_share_records,
        max_variable_bytes: fixture.config.max_retained_share_variable_bytes,
    };
    let current = ShareRetentionLimits {
        max_records: expected.max_records - 1,
        max_variable_bytes: expected.max_variable_bytes,
    };
    let cryptography = TestCrypto::default();
    let share_calls = cryptography.share_calls.clone();
    let repository = TestRepository::default();
    repository.set_next_insert_mode(InsertMode::PolicyMismatch);
    let repository_view = repository.clone();
    let mut mint = MintMember::new(fixture.config, cryptography, repository).expect("safe config");
    assert_eq!(
        mint.issue_share(
            &fixture.permit,
            &fixture.authorization,
            &fixture.batch,
            &authenticated_time(100),
        )
        .expect_err("atomic insert detects a policy change after preflight"),
        MintError::ShareRepositoryRetentionPolicyMismatch { expected, current }
    );
    assert_eq!(share_calls.load(Ordering::SeqCst), 1);
    assert_eq!(repository_view.preflight_calls(), 1);
    assert_eq!(repository_view.insert_calls(), 1);
    assert_eq!(repository_view.time_fence_calls(), 1);
    assert_eq!(repository_view.record_count(), 0);
    assert!(!mint.is_frozen());
}

#[test]
fn a_competing_request_for_one_permit_is_rejected_without_resigning() {
    let fixture = fixture(member(1));
    let cryptography = TestCrypto::default();
    let share_calls = cryptography.share_calls.clone();
    let mut mint = MintMember::new(fixture.config, cryptography, TestRepository::default())
        .expect("safe config");
    mint.issue_share(
        &fixture.permit,
        &fixture.authorization,
        &fixture.batch,
        &authenticated_time(100),
    )
    .expect("first batch");

    let mut competing = fixture.authorization;
    competing.signature[0] ^= 1;
    assert_eq!(
        mint.issue_share(
            &fixture.permit,
            &competing,
            &fixture.batch,
            &authenticated_time(100),
        )
        .expect_err("different signed request cannot replace the batch"),
        MintError::CompetingBatch
    );
    assert_eq!(share_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn hidden_public_value_escalations_fail_the_reviewed_binding_hook() {
    let base = metadata(40);
    let mut variants = Vec::new();

    let mut higher_value = base.clone();
    higher_value.denomination = 400;
    variants.push(("higher denomination", higher_value));

    let mut stronger_class = base.clone();
    stronger_class.resource_class = ResourceClass::Gpu {
        compatibility: "cuda-sm100".into(),
    };
    variants.push(("stronger class", stronger_class));

    let mut later_expiry = base.clone();
    later_expiry.expiry = 10_000;
    variants.push(("later expiry", later_expiry));

    let mut different_backing_generation = base.clone();
    different_backing_generation.backing_policy_generation = 10;
    variants.push(("different backing generation", different_backing_generation));

    let mut later_backing_horizon = base.clone();
    later_backing_horizon.backing_horizon = 10_000;
    variants.push(("later backing horizon", later_backing_horizon));

    let mut unique_context = base;
    unique_context.shared_cohort_context = digest(99);
    variants.push(("different cohort context", unique_context));

    for (label, hidden_metadata) in variants {
        let mut fixture = fixture(member(1));
        let public_metadata = fixture.permit.expected_metadata[0].clone();
        fixture.batch.items[0] = note_request(
            public_metadata,
            &hidden_metadata,
            0,
            fixture.batch.items.len(),
        );
        rebind(&mut fixture);
        let mut mint = MintMember::new(
            fixture.config,
            TestCrypto::default(),
            TestRepository::default(),
        )
        .expect("safe config");
        assert!(
            matches!(
                mint.issue_share(
                    &fixture.permit,
                    &fixture.authorization,
                    &fixture.batch,
                    &authenticated_time(100),
                ),
                Err(MintError::InvalidPartiallyBlindBinding { position: 0 })
            ),
            "hidden {label} escalation must fail"
        );
    }
}

#[test]
fn extra_positions_and_aggregate_ceiling_escalations_fail() {
    let mut extra = fixture(member(1));
    let extra_metadata = metadata(1);
    extra
        .batch
        .items
        .push(note_request(extra_metadata.clone(), &extra_metadata, 2, 3));
    rebind(&mut extra);
    let mut mint = MintMember::new(
        extra.config,
        TestCrypto::default(),
        TestRepository::default(),
    )
    .expect("safe config");
    assert!(matches!(
        mint.issue_share(
            &extra.permit,
            &extra.authorization,
            &extra.batch,
            &authenticated_time(100),
        ),
        Err(MintError::MetadataCountMismatch {
            expected: 2,
            actual: 3
        })
    ));

    let over_ceiling = fixture_with_denominations(member(1), &[60, 60], 100);
    let mut mint = MintMember::new(
        over_ceiling.config,
        TestCrypto::default(),
        TestRepository::default(),
    )
    .expect("safe config");
    assert_eq!(
        mint.issue_share(
            &over_ceiling.permit,
            &over_ceiling.authorization,
            &over_ceiling.batch,
            &authenticated_time(100),
        )
        .expect_err("aggregate value exceeds permit"),
        MintError::OutputCeilingExceeded {
            requested: 120,
            ceiling: 100,
        }
    );
}

#[test]
fn beneficiary_response_key_and_provisional_permit_substitution_fail() {
    let fixture = fixture(member(1));
    let mut substituted_beneficiary = fixture.authorization.clone();
    substituted_beneficiary.beneficiary_key_commitment = digest(90);
    let mut mint = MintMember::new(
        fixture.config.clone(),
        TestCrypto::default(),
        TestRepository::default(),
    )
    .expect("safe config");
    assert_eq!(
        mint.issue_share(
            &fixture.permit,
            &substituted_beneficiary,
            &fixture.batch,
            &authenticated_time(100),
        )
        .expect_err("beneficiary substitution"),
        MintError::BeneficiaryAuthorizationMismatch
    );

    let mut substituted_response = fixture.clone();
    substituted_response.batch.response_key_commitment = digest(91);
    rebind(&mut substituted_response);
    let mut mint = MintMember::new(
        substituted_response.config,
        TestCrypto::default(),
        TestRepository::default(),
    )
    .expect("safe config");
    assert_eq!(
        mint.issue_share(
            &substituted_response.permit,
            &substituted_response.authorization,
            &substituted_response.batch,
            &authenticated_time(100),
        )
        .expect_err("response key substitution"),
        MintError::ResponseKeyMismatch
    );

    let mut provisional = fixture;
    provisional.permit.anchor_finality_evidence = b"provisional".to_vec();
    provisional.authorization.signature = signature_for(
        &provisional.permit,
        &provisional.authorization,
        &provisional.batch,
    );
    let mut mint = MintMember::new(
        provisional.config,
        TestCrypto::default(),
        TestRepository::default(),
    )
    .expect("safe config");
    assert_eq!(
        mint.issue_share(
            &provisional.permit,
            &provisional.authorization,
            &provisional.batch,
            &authenticated_time(100),
        )
        .expect_err("provisional permit"),
        MintError::PermitNotAnchorFinal
    );
}

#[test]
fn ambiguous_committed_insert_returns_only_read_back_share() {
    let fixture = fixture(member(1));
    let cryptography = TestCrypto::default();
    let share_calls = cryptography.share_calls.clone();
    let repository = TestRepository::with_mode(InsertMode::AmbiguousCommitted);
    let repository_view = repository.clone();
    let mut mint = MintMember::new(fixture.config, cryptography, repository).expect("safe config");
    let share = mint
        .issue_share(
            &fixture.permit,
            &fixture.authorization,
            &fixture.batch,
            &authenticated_time(100),
        )
        .expect("read-back resolves exact committed record");
    assert!(!mint.is_frozen());
    assert_eq!(share_calls.load(Ordering::SeqCst), 1);
    assert_eq!(repository_view.record_count(), 1);
    assert_eq!(share.liability.units, fixture.permit.output_ceiling);
}

#[test]
fn unresolved_ambiguous_insert_freezes_without_a_second_share() {
    let fixture = fixture(member(1));
    let cryptography = TestCrypto::default();
    let share_calls = cryptography.share_calls.clone();
    let repository = TestRepository::with_mode(InsertMode::AmbiguousUnresolved);
    let repository_view = repository.clone();
    let mut mint = MintMember::new(fixture.config, cryptography, repository).expect("safe config");
    assert_eq!(
        mint.issue_share(
            &fixture.permit,
            &fixture.authorization,
            &fixture.batch,
            &authenticated_time(100),
        )
        .expect_err("ambiguous state cannot return an unpersisted share"),
        MintError::AmbiguousPersistence
    );
    assert!(mint.is_frozen());
    assert_eq!(share_calls.load(Ordering::SeqCst), 1);
    assert_eq!(repository_view.record_count(), 0);
    assert_eq!(
        mint.issue_share(
            &fixture.permit,
            &fixture.authorization,
            &fixture.batch,
            &authenticated_time(100),
        )
        .expect_err("frozen signer cannot retry"),
        MintError::FrozenAfterAmbiguousWrite
    );
    assert_eq!(share_calls.load(Ordering::SeqCst), 1);
}

fn issue_roster_shares(fixture: &Fixture, members: &[u8]) -> Vec<MintShareRecord> {
    members
        .iter()
        .map(|member_number| {
            let mut local_config = fixture.config.clone();
            local_config.local_member = member(*member_number);
            let mut mint = MintMember::new(
                local_config,
                TestCrypto::default(),
                TestRepository::default(),
            )
            .expect("safe member config");
            mint.issue_share(
                &fixture.permit,
                &fixture.authorization,
                &fixture.batch,
                &authenticated_time(100),
            )
            .expect("member share")
        })
        .collect()
}

#[test]
fn threshold_combination_rejects_every_invalid_share_set() {
    let fixture = fixture(member(1));
    let shares = issue_roster_shares(&fixture, &[1, 2, 3]);
    let mut mint = MintMember::new(
        fixture.config.clone(),
        TestCrypto::default(),
        TestRepository::default(),
    )
    .expect("safe config");
    let combined = mint
        .combine_shares(
            &fixture.permit,
            &fixture.authorization,
            &fixture.batch,
            &shares,
            &authenticated_time(100),
        )
        .expect("threshold combines");
    assert_eq!(
        combined.contributing_members,
        vec![member(1), member(2), member(3)]
    );
    assert_eq!(combined.liability, fixture.permit.liability);

    assert_eq!(
        mint.combine_shares(
            &fixture.permit,
            &fixture.authorization,
            &fixture.batch,
            &shares[..2],
            &authenticated_time(100),
        )
        .expect_err("subthreshold set"),
        MintError::Subthreshold {
            got: 2,
            required: 3,
        }
    );

    let duplicate = vec![shares[0].clone(), shares[0].clone(), shares[1].clone()];
    assert_eq!(
        mint.combine_shares(
            &fixture.permit,
            &fixture.authorization,
            &fixture.batch,
            &duplicate,
            &authenticated_time(100),
        )
        .expect_err("duplicate member"),
        MintError::DuplicateRosterMember(member(1))
    );

    let mut foreign = shares.clone();
    foreign[2].key.member_id = member(99);
    assert_eq!(
        mint.combine_shares(
            &fixture.permit,
            &fixture.authorization,
            &fixture.batch,
            &foreign,
            &authenticated_time(100),
        )
        .expect_err("foreign member"),
        MintError::UnknownRosterMember(member(99))
    );

    let mut mismatched = shares.clone();
    mismatched[1].request_digest = digest(88);
    assert_eq!(
        mint.combine_shares(
            &fixture.permit,
            &fixture.authorization,
            &fixture.batch,
            &mismatched,
            &authenticated_time(100),
        )
        .expect_err("mismatched request"),
        MintError::ShareBindingMismatch(member(2))
    );

    let mut invalid = shares;
    invalid[1].share[0] ^= 1;
    assert_eq!(
        mint.combine_shares(
            &fixture.permit,
            &fixture.authorization,
            &fixture.batch,
            &invalid,
            &authenticated_time(100),
        )
        .expect_err("invalid share"),
        MintError::InvalidMemberShare {
            member_id: member(2),
        }
    );
}

#[test]
fn combination_rejects_more_shares_than_the_bounded_roster_before_validation() {
    let fixture = fixture(member(1));
    let one_share = issue_roster_shares(&fixture, &[1])
        .pop()
        .expect("one member share");
    let oversized = vec![one_share; fixture.config.quorum.members.len() + 1];
    let mut mint = MintMember::new(
        fixture.config.clone(),
        TestCrypto::default(),
        TestRepository::default(),
    )
    .expect("safe config");
    let deliberately_invalid_time = AuthenticatedTime {
        unix_seconds: 0,
        authority_epoch: 0,
        evidence: Vec::new(),
    };

    assert_eq!(
        mint.combine_shares(
            &fixture.permit,
            &fixture.authorization,
            &fixture.batch,
            &oversized,
            &deliberately_invalid_time,
        )
        .expect_err("share count is rejected before cloning or cryptography"),
        MintError::TooManyShares { got: 5, maximum: 4 }
    );
}

#[test]
fn fresh_combination_uses_end_exclusive_time_and_a_restart_safe_fence() {
    let fixture = fixture(member(1));
    let shares = issue_roster_shares(&fixture, &[1, 2, 3]);
    let mut mint = MintMember::new(
        fixture.config.clone(),
        TestCrypto::default(),
        TestRepository::default(),
    )
    .expect("safe config");
    let first = mint
        .combine_shares(
            &fixture.permit,
            &fixture.authorization,
            &fixture.batch,
            &shares,
            &authenticated_time(500),
        )
        .expect("valid fresh combination");

    let (cryptography, repository) = mint.into_parts();
    let mut reopened = MintMember::new(fixture.config, cryptography, repository).expect("reopen");
    assert_eq!(
        reopened
            .combine_shares(
                &fixture.permit,
                &fixture.authorization,
                &fixture.batch,
                &shares,
                &authenticated_time(499),
            )
            .expect_err("combiner time cannot roll back after restart"),
        MintError::TimeRollback {
            supplied: 499,
            current: 500,
        }
    );
    assert_eq!(
        reopened
            .combine_shares(
                &fixture.permit,
                &fixture.authorization,
                &fixture.batch,
                &shares,
                &authenticated_time(1_000),
            )
            .expect_err("expiry equality rejects a fresh combination"),
        MintError::MintingWindowClosed { position: 0 }
    );
    assert_eq!(
        reopened
            .combine_shares(
                &fixture.permit,
                &fixture.authorization,
                &fixture.batch,
                &shares,
                &authenticated_time(1_500),
            )
            .expect_err("liability-retirement equality rejects fresh combination"),
        MintError::LiabilityRetentionEnded
    );
    assert_eq!(
        reopened
            .combine_shares(
                &fixture.permit,
                &fixture.authorization,
                &fixture.batch,
                &shares,
                &authenticated_time(500),
            )
            .expect("equal-time deterministic retry remains allowed"),
        first
    );
}

#[test]
fn entire_permit_ceiling_remains_pending_when_requested_sum_is_smaller() {
    let fixture = fixture_with_denominations(member(1), &[40, 40], 100);
    let mut mint = MintMember::new(
        fixture.config,
        TestCrypto::default(),
        TestRepository::default(),
    )
    .expect("safe config");
    let record = mint
        .issue_share(
            &fixture.permit,
            &fixture.authorization,
            &fixture.batch,
            &authenticated_time(100),
        )
        .expect("bounded batch");
    assert_eq!(record.requested_units, 80);
    assert_eq!(record.liability.units, 100);
    assert_eq!(
        record.liability.partition,
        LiabilityPartition::BearerOrMintPending
    );
    assert_eq!(record.liability, fixture.permit.liability);
}
