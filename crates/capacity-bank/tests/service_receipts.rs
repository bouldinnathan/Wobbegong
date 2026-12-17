use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use wobbegong_capacity_bank::{
    DurableServiceReceiptVerifier, DurableServiceReceiptVerifierError, ExactServiceReceiptObject,
    MAX_CANONICAL_BYTES, RELAY_VERIFIED_BYTES_CLASS, ReviewedServiceEconomicMapping,
    ServiceReceiptApplyDisposition, ServiceReceiptError, ServiceReceiptKind, ServiceReceiptPolicy,
    ServiceReceiptProjection, ServiceReceiptSourceBinding, ServiceReceiptSourceClaimError,
    ServiceReceiptVerifier, ServiceUnitPolicy, apply_service_receipt_projection,
    decode_service_receipt_command, exact_relay_service_receipt, exact_work_service_receipt,
    project_relay_service_receipt, project_work_service_receipt,
    replay_service_receipt_projections,
};
use wobbegong_federation_economics::{
    AuthenticatedTransitionTime, BeneficiaryId, ClearedRedemptionRequest, ClearingAuthorizationId,
    CreditTerms, EconomicTransitionAuthorization, EconomicTransitionVerifier, Economy,
    GenesisBackingAuthorization, GenesisBackingVerifier, GenesisId, GenesisRequest, IssuanceRatio,
    JobSettlementReceipt, Lifecycle, Nullifier, PermitId, PurposeId, RedemptionPurpose,
    SharedIssuanceContext,
};
use wobbegong_federation_state_store::{
    ApplyError, ApplyOutcome, CommandKey, CommandStatus, ExternalFinality, FederationStateStore,
    StoreError, StoreLimits, TransitionDisposition,
};
use wobbegong_relay_pool::{
    DeliveryVerification, OperatorId as RelayOperatorId, PhysicalLinkId, RelayDeliveryEvidence,
    RelayId, RelaySettlementReceipt,
};
use wobbegong_work_verification::{
    AuthenticatedWorkTime, CompatibilityClass, EarnedWorkPermit, EarnedWorkReceipt, OperatorId,
    ResourceKind, WorkId,
};

const RECEIPT_COMMAND_DOMAIN: &str = "wobbegong/capacity-bank/service-receipt-command/v2";

#[derive(Clone, Debug)]
struct TestPolicy {
    recovered_sources: BTreeSet<(u8, Vec<u8>)>,
    policy_generation: u64,
}

impl Default for TestPolicy {
    fn default() -> Self {
        Self {
            recovered_sources: BTreeSet::new(),
            policy_generation: 1,
        }
    }
}

impl TestPolicy {
    fn for_projections(projections: &[&ServiceReceiptProjection]) -> Self {
        let recovered_sources = projections
            .iter()
            .map(|projection| {
                (
                    kind_tag(projection.exact_receipt().kind()),
                    projection.exact_receipt().source_receipt().to_vec(),
                )
            })
            .collect();
        Self {
            recovered_sources,
            ..Self::default()
        }
    }

    fn for_exact(exact: &ExactServiceReceiptObject) -> Self {
        Self {
            recovered_sources: [(kind_tag(exact.kind()), exact.source_receipt().to_vec())]
                .into_iter()
                .collect(),
            ..Self::default()
        }
    }
}

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "wobbegong-capacity-receipts-{}-{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl EconomicTransitionVerifier for TestPolicy {
    fn verify_economic_transition(
        &self,
        canonical_transition: &[u8],
        evidence: &[u8],
    ) -> Option<[u8; 32]> {
        (evidence == b"authenticated-service-receipt")
            .then(|| digest(b"economic-transition", canonical_transition))
    }
}

impl ServiceReceiptPolicy for TestPolicy {
    fn service_receipt_policy_generation_commitment(&self) -> [u8; 32] {
        if self.policy_generation == 0 {
            return [0; 32];
        }
        digest(
            b"service-receipt-policy-generation",
            &self.policy_generation.to_be_bytes(),
        )
    }

    fn verify_recovered_service_source(
        &self,
        kind: ServiceReceiptKind,
        canonical_source_receipt: &[u8],
    ) -> bool {
        self.recovered_sources
            .contains(&(kind_tag(kind), canonical_source_receipt.to_vec()))
    }

    fn derive_service_receipt_source_nullifier(
        &self,
        kind: ServiceReceiptKind,
        canonical_source_receipt: &[u8],
    ) -> Option<[u8; 32]> {
        let mut input = vec![kind_tag(kind)];
        input.extend_from_slice(canonical_source_receipt);
        Some(digest(b"service-source-nullifier", &input))
    }

    fn derive_service_receipt_authorization_id(
        &self,
        kind: ServiceReceiptKind,
        canonical_exact_receipt: &[u8],
    ) -> Option<[u8; 32]> {
        let mut input = vec![kind_tag(kind)];
        input.extend_from_slice(canonical_exact_receipt);
        Some(digest(b"receipt-authorization-id", &input))
    }

    fn verify_service_receipt(
        &self,
        kind: ServiceReceiptKind,
        canonical_exact_receipt: &[u8],
        authorization: &EconomicTransitionAuthorization,
    ) -> Option<[u8; 32]> {
        if authorization.evidence != b"authenticated-service-receipt" {
            return None;
        }
        let mut input = vec![kind_tag(kind)];
        input.extend_from_slice(canonical_exact_receipt);
        input.extend_from_slice(&authorization.authorization_id);
        input.extend_from_slice(&authorization.unix_seconds.to_be_bytes());
        input.extend_from_slice(&authorization.authority_epoch.to_be_bytes());
        Some(digest(b"receipt-verification", &input))
    }

    fn verify_service_economic_mapping(
        &self,
        kind: ServiceReceiptKind,
        mapping: &ReviewedServiceEconomicMapping,
    ) -> bool {
        match (kind, mapping.source(), mapping.unit_policy()) {
            (
                ServiceReceiptKind::Work,
                ServiceReceiptSourceBinding::Work {
                    operator: source_operator,
                    resource: ResourceKind::Cpu,
                    compatibility,
                },
                ServiceUnitPolicy::ExactVerifiedUnits,
            ) => {
                source_operator == operator(12).as_bytes()
                    && compatibility == "cpu/x86_64/v1"
                    && mapping.economic_resource_class() == "cpu/x86_64/v1"
                    && mapping.earned_beneficiary() == BeneficiaryId(300)
                    && mapping.review_evidence() == b"reviewed-work-exact-mapping"
            }
            (
                ServiceReceiptKind::Work,
                ServiceReceiptSourceBinding::Work {
                    operator: source_operator,
                    resource: ResourceKind::Cpu,
                    compatibility,
                },
                ServiceUnitPolicy::ReviewedConversion {
                    maximum_overhead: 20,
                    maximum_earned_units: 100,
                },
            ) => {
                source_operator == operator(12).as_bytes()
                    && compatibility == "cpu/x86_64/v1"
                    && mapping.economic_resource_class() == "cpu/x86_64/v1"
                    && mapping.earned_beneficiary() == BeneficiaryId(300)
                    && mapping.review_evidence() == b"reviewed-work-conversion"
            }
            (
                ServiceReceiptKind::Relay,
                ServiceReceiptSourceBinding::RelayBandwidth {
                    operator: source_operator,
                    bandwidth_class,
                },
                ServiceUnitPolicy::ExactVerifiedUnits,
            ) => {
                source_operator == relay_operator(33).as_bytes()
                    && bandwidth_class == RELAY_VERIFIED_BYTES_CLASS
                    && mapping.economic_resource_class() == RELAY_VERIFIED_BYTES_CLASS
                    && mapping.earned_beneficiary() == BeneficiaryId(300)
                    && mapping.review_evidence() == b"reviewed-relay-byte-mapping"
            }
            _ => false,
        }
    }
}

struct ConsumeThenIndeterminate<V> {
    inner: V,
    fail_once: bool,
}

impl<V: EconomicTransitionVerifier> EconomicTransitionVerifier for ConsumeThenIndeterminate<V> {
    fn verify_economic_transition(
        &self,
        canonical_transition: &[u8],
        evidence: &[u8],
    ) -> Option<[u8; 32]> {
        self.inner
            .verify_economic_transition(canonical_transition, evidence)
    }
}

impl<V: ServiceReceiptPolicy> ServiceReceiptPolicy for ConsumeThenIndeterminate<V> {
    fn service_receipt_policy_generation_commitment(&self) -> [u8; 32] {
        self.inner.service_receipt_policy_generation_commitment()
    }

    fn verify_recovered_service_source(
        &self,
        kind: ServiceReceiptKind,
        canonical_source_receipt: &[u8],
    ) -> bool {
        self.inner
            .verify_recovered_service_source(kind, canonical_source_receipt)
    }

    fn derive_service_receipt_source_nullifier(
        &self,
        kind: ServiceReceiptKind,
        canonical_source_receipt: &[u8],
    ) -> Option<[u8; 32]> {
        self.inner
            .derive_service_receipt_source_nullifier(kind, canonical_source_receipt)
    }

    fn derive_service_receipt_authorization_id(
        &self,
        kind: ServiceReceiptKind,
        canonical_exact_receipt: &[u8],
    ) -> Option<[u8; 32]> {
        self.inner
            .derive_service_receipt_authorization_id(kind, canonical_exact_receipt)
    }

    fn verify_service_receipt(
        &self,
        kind: ServiceReceiptKind,
        canonical_exact_receipt: &[u8],
        authorization: &EconomicTransitionAuthorization,
    ) -> Option<[u8; 32]> {
        self.inner
            .verify_service_receipt(kind, canonical_exact_receipt, authorization)
    }

    fn verify_service_economic_mapping(
        &self,
        kind: ServiceReceiptKind,
        mapping: &ReviewedServiceEconomicMapping,
    ) -> bool {
        self.inner.verify_service_economic_mapping(kind, mapping)
    }
}

impl<V: ServiceReceiptVerifier> ServiceReceiptVerifier for ConsumeThenIndeterminate<V> {
    fn claim_service_receipt_source(
        &mut self,
        source_nullifier: wobbegong_capacity_bank::ServiceReceiptSourceNullifier,
        canonical_projection: &[u8],
    ) -> Result<
        wobbegong_capacity_bank::ServiceReceiptSourceClaimOutcome,
        ServiceReceiptSourceClaimError,
    > {
        let outcome = self
            .inner
            .claim_service_receipt_source(source_nullifier, canonical_projection)?;
        if self.fail_once {
            self.fail_once = false;
            Err(ServiceReceiptSourceClaimError::Persistence)
        } else {
            Ok(outcome)
        }
    }
}

struct ProducerUnavailable<V>(V);

impl<V: EconomicTransitionVerifier> EconomicTransitionVerifier for ProducerUnavailable<V> {
    fn verify_economic_transition(
        &self,
        canonical_transition: &[u8],
        evidence: &[u8],
    ) -> Option<[u8; 32]> {
        self.0
            .verify_economic_transition(canonical_transition, evidence)
    }
}

impl<V: ServiceReceiptPolicy> ServiceReceiptPolicy for ProducerUnavailable<V> {
    fn service_receipt_policy_generation_commitment(&self) -> [u8; 32] {
        self.0.service_receipt_policy_generation_commitment()
    }

    fn verify_recovered_service_source(
        &self,
        _kind: ServiceReceiptKind,
        _canonical_source_receipt: &[u8],
    ) -> bool {
        false
    }

    fn derive_service_receipt_source_nullifier(
        &self,
        kind: ServiceReceiptKind,
        canonical_source_receipt: &[u8],
    ) -> Option<[u8; 32]> {
        self.0
            .derive_service_receipt_source_nullifier(kind, canonical_source_receipt)
    }

    fn derive_service_receipt_authorization_id(
        &self,
        kind: ServiceReceiptKind,
        canonical_exact_receipt: &[u8],
    ) -> Option<[u8; 32]> {
        self.0
            .derive_service_receipt_authorization_id(kind, canonical_exact_receipt)
    }

    fn verify_service_receipt(
        &self,
        kind: ServiceReceiptKind,
        canonical_exact_receipt: &[u8],
        authorization: &EconomicTransitionAuthorization,
    ) -> Option<[u8; 32]> {
        self.0
            .verify_service_receipt(kind, canonical_exact_receipt, authorization)
    }

    fn verify_service_economic_mapping(
        &self,
        kind: ServiceReceiptKind,
        mapping: &ReviewedServiceEconomicMapping,
    ) -> bool {
        self.0.verify_service_economic_mapping(kind, mapping)
    }
}

impl<V: ServiceReceiptVerifier> ServiceReceiptVerifier for ProducerUnavailable<V> {
    fn claim_service_receipt_source(
        &mut self,
        source_nullifier: wobbegong_capacity_bank::ServiceReceiptSourceNullifier,
        canonical_projection: &[u8],
    ) -> Result<
        wobbegong_capacity_bank::ServiceReceiptSourceClaimOutcome,
        ServiceReceiptSourceClaimError,
    > {
        self.0
            .claim_service_receipt_source(source_nullifier, canonical_projection)
    }
}

impl GenesisBackingVerifier for TestPolicy {
    fn verify_genesis_backing(
        &self,
        canonical_backing_claim: &[u8],
        evidence: &[u8],
    ) -> Option<[u8; 32]> {
        (evidence == b"test-backing").then(|| digest(b"genesis-backing", canonical_backing_claim))
    }
}

fn kind_tag(kind: ServiceReceiptKind) -> u8 {
    match kind {
        ServiceReceiptKind::Work => 1,
        ServiceReceiptKind::Relay => 2,
    }
}

fn digest(domain: &[u8], message: &[u8]) -> [u8; 32] {
    fn lane(mut state: u64, bytes: &[u8]) -> u64 {
        for byte in bytes {
            state ^= u64::from(*byte);
            state = state.wrapping_mul(0x0000_0100_0000_01b3);
            state ^= state.rotate_left(17);
        }
        state
    }

    let mut output = [0_u8; 32];
    let mut state = lane(0xcbf2_9ce4_8422_2325, domain);
    state = lane(state, message);
    for (index, chunk) in output.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        state = lane(state ^ u64::try_from(index).unwrap(), message);
        chunk.copy_from_slice(&state.to_be_bytes());
    }
    output
}

fn bytes(value: u8) -> [u8; 32] {
    let mut result = [value; 32];
    result[0] = value.wrapping_add(17);
    result[31] = value.wrapping_add(29);
    result
}

fn operator(value: u8) -> OperatorId {
    OperatorId::from_policy_digest(bytes(value)).unwrap()
}

fn relay_operator(value: u8) -> RelayOperatorId {
    RelayOperatorId::from_digest(bytes(value)).unwrap()
}

fn work_receipt() -> EarnedWorkReceipt {
    EarnedWorkReceipt {
        permit: EarnedWorkPermit {
            permit_id: WorkId::new(10).unwrap(),
            assignment_id: WorkId::new(11).unwrap(),
            beneficiary: operator(12),
            resource: ResourceKind::Cpu,
            compatibility: CompatibilityClass::new("cpu/x86_64/v1").unwrap(),
            units: 80,
            terminal_horizon_ms: 50_000,
        },
        output_commitment: bytes(13),
        authenticated_time: AuthenticatedWorkTime::new(
            13_000,
            3,
            b"authenticated-work-permit".to_vec(),
        )
        .unwrap(),
    }
}

fn relay_receipt() -> RelaySettlementReceipt {
    let reservation_id = RelayId::new(30).unwrap();
    let consumer_allocation_id = RelayId::new(31).unwrap();
    RelaySettlementReceipt {
        reservation_id,
        consumer_allocation_id,
        offer_id: RelayId::new(32).unwrap(),
        offer_generation: 2,
        offer_operator: relay_operator(33),
        physical_link: PhysicalLinkId::from_digest(bytes(34)).unwrap(),
        consumer_allocation_commitment: bytes(35),
        consumer_allocation_terminal_horizon_ms: 30_000,
        evidence: RelayDeliveryEvidence {
            reservation_id,
            consumer_allocation_id,
            delivered_bytes: 80,
            interval_start_ms: 10_000,
            interval_end_ms: 12_000,
            delivered_duration_ms: 2_000,
            verification: DeliveryVerification::Accepted,
        },
        settled_at_ms: 12_000,
        settlement_authority_epoch: 4,
        verified_bytes: 80,
    }
}

fn settlement_request(
    purpose_id: u128,
    earned_permit: u128,
    refund_permit: u128,
) -> wobbegong_federation_economics::JobSettlementRequest {
    wobbegong_federation_economics::JobSettlementRequest {
        purpose_id: PurposeId(purpose_id),
        useful_service: 80,
        overhead: 0,
        earned: 80,
        refund: 20,
        burn: 0,
        issuance_ratio: IssuanceRatio::new(1, 1).unwrap(),
        earned_permit_id: Some(PermitId(earned_permit)),
        refund_permit_id: Some(PermitId(refund_permit)),
        earned_beneficiary: BeneficiaryId(300),
        refund_beneficiary: BeneficiaryId(400),
    }
}

fn work_mapping(
    receipt: &EarnedWorkReceipt,
    unit_policy: ServiceUnitPolicy,
    evidence: &[u8],
) -> ReviewedServiceEconomicMapping {
    ReviewedServiceEconomicMapping::new(
        ServiceReceiptSourceBinding::for_work(receipt),
        "cpu/x86_64/v1",
        BeneficiaryId(300),
        unit_policy,
        evidence.to_vec(),
    )
    .unwrap()
}

fn relay_mapping(receipt: &RelaySettlementReceipt) -> ReviewedServiceEconomicMapping {
    ReviewedServiceEconomicMapping::new(
        ServiceReceiptSourceBinding::for_relay(receipt),
        RELAY_VERIFIED_BYTES_CLASS,
        BeneficiaryId(300),
        ServiceUnitPolicy::ExactVerifiedUnits,
        b"reviewed-relay-byte-mapping".to_vec(),
    )
    .unwrap()
}

fn authorization_for(
    exact: &ExactServiceReceiptObject,
    unix_seconds: u64,
    authority_epoch: u64,
) -> EconomicTransitionAuthorization {
    let canonical = exact.canonical_bytes().unwrap();
    let authorization_id = TestPolicy::default()
        .derive_service_receipt_authorization_id(exact.kind(), &canonical)
        .unwrap();
    EconomicTransitionAuthorization {
        authorization_id,
        unix_seconds,
        authority_epoch,
        evidence: b"authenticated-service-receipt".to_vec(),
    }
}

fn terms(resource_class: &str, horizon: u64) -> CreditTerms {
    CreditTerms {
        canonical_version: 1,
        federation_id: "test-federation".into(),
        mint_key_id: "test-mint".into(),
        token_epoch: 1,
        resource_class: resource_class.into(),
        vintage: 1,
        expiry: horizon,
        backing_policy_generation: 1,
        backing_horizon: horizon,
        shared_issuance_context: SharedIssuanceContext::new(bytes(20)),
    }
}

fn funded_job_economy(resource_class: &str, horizon: u64, purpose_ids: &[u128]) -> Economy {
    let mut economy = Economy::new();
    let credit_terms = terms(resource_class, horizon);
    let total = 100_u64
        .checked_mul(u64::try_from(purpose_ids.len()).unwrap())
        .unwrap();
    economy
        .issue_backed_genesis_authorized(
            GenesisRequest {
                genesis_id: GenesisId(1),
                permit_id: PermitId(1),
                terms: credit_terms.clone(),
                units: total,
                backing_units: total,
                beneficiary: BeneficiaryId(400),
            },
            &GenesisBackingAuthorization {
                backing_source_id: bytes(21),
                evidence: b"test-backing".to_vec(),
            },
            &TestPolicy::default(),
        )
        .unwrap();
    for (index, purpose_id) in purpose_ids.iter().copied().enumerate() {
        let marker = u8::try_from(index).unwrap().wrapping_add(22);
        economy
            .redeem(ClearedRedemptionRequest {
                authorization_id: ClearingAuthorizationId::new(bytes(marker)),
                purpose_id: PurposeId(purpose_id),
                purpose: RedemptionPurpose::JobBudget,
                nullifiers: vec![Nullifier::new(bytes(marker.wrapping_add(32)))],
                terms: credit_terms.clone(),
                units: 100,
                accepted_at: 1,
                transition_time: AuthenticatedTransitionTime {
                    unix_seconds: 2,
                    authority_epoch: 1,
                    evidence_commitment: bytes(marker.wrapping_add(64)),
                },
                lifecycle: Lifecycle {
                    work_or_window_end: 10,
                    evidence: 1,
                    appeal: 1,
                    settlement: 10,
                    output_mint_delivery: 1,
                    safety: 1,
                },
                beneficiary: BeneficiaryId(400),
            })
            .unwrap();
    }
    economy
}

fn store_limits() -> StoreLimits {
    StoreLimits {
        max_command_bytes: 64 * 1_024,
        max_commands: 16,
        max_total_command_bytes: 512 * 1_024,
    }
}

fn create_durable_verifier(
    directory: impl AsRef<Path>,
    projections: &[&ServiceReceiptProjection],
) -> DurableServiceReceiptVerifier<TestPolicy> {
    DurableServiceReceiptVerifier::create(
        directory,
        store_limits(),
        TestPolicy::for_projections(projections),
    )
    .unwrap()
}

fn open_durable_verifier(
    directory: impl AsRef<Path>,
    projections: &[&ServiceReceiptProjection],
) -> DurableServiceReceiptVerifier<TestPolicy> {
    DurableServiceReceiptVerifier::open_existing(
        directory,
        store_limits(),
        TestPolicy::for_projections(projections),
    )
    .unwrap()
}

fn locally_applied(disposition: ServiceReceiptApplyDisposition) -> JobSettlementReceipt {
    let TransitionDisposition::Applied(ApplyOutcome::LocallyApplied { value, .. }) = disposition
    else {
        panic!("fresh valid receipt must be locally applied");
    };
    value
}

fn work_projection(
    purpose_id: u128,
    earned_permit: u128,
    refund_permit: u128,
) -> wobbegong_capacity_bank::ServiceReceiptProjection {
    let receipt = work_receipt();
    let request = settlement_request(purpose_id, earned_permit, refund_permit);
    let mapping = work_mapping(
        &receipt,
        ServiceUnitPolicy::ExactVerifiedUnits,
        b"reviewed-work-exact-mapping",
    );
    let exact = exact_work_service_receipt(&receipt, request.clone(), mapping.clone()).unwrap();
    let authorization = authorization_for(&exact, 13, 3);
    let policy = TestPolicy::for_exact(&exact);
    project_work_service_receipt(&receipt, request, mapping, authorization, &policy).unwrap()
}

#[test]
fn work_receipt_round_trips_claims_and_settles_exactly_once() {
    let projection = work_projection(100, 200, 201);
    let decoded = decode_service_receipt_command(projection.canonical_command()).unwrap();
    assert_eq!(decoded, projection);
    assert_eq!(decoded.exact_receipt().kind(), ServiceReceiptKind::Work);

    let directory = TestDirectory::new();
    let outer_path = directory.path().join("outer");
    let claims_path = directory.path().join("claims");
    let mut outer = FederationStateStore::create(&outer_path, store_limits()).unwrap();
    let mut verifier = create_durable_verifier(&claims_path, &[&projection]);
    let mut economy = funded_job_economy("cpu/x86_64/v1", 50, &[100]);
    let settled = locally_applied(
        apply_service_receipt_projection(&mut outer, &mut economy, &decoded, &mut verifier)
            .unwrap(),
    );
    assert_eq!(settled.earned_permit.as_ref().unwrap().units, 80);
    assert_eq!(settled.refund_permit.as_ref().unwrap().units, 20);
    assert!(
        economy.is_economic_transition_authorization_used(decoded.authorization().authorization_id)
    );
    economy.validate().unwrap();

    assert!(matches!(
        apply_service_receipt_projection(&mut outer, &mut economy, &decoded, &mut verifier)
            .unwrap(),
        TransitionDisposition::Applied(ApplyOutcome::ExactReplay { .. })
    ));

    drop(outer);
    let mut reopened_outer =
        FederationStateStore::open_existing(&outer_path, store_limits()).unwrap();
    let mut rebuilt = funded_job_economy("cpu/x86_64/v1", 50, &[100]);
    let replay =
        replay_service_receipt_projections(&mut reopened_outer, &mut rebuilt, &mut verifier)
            .unwrap();
    let TransitionDisposition::Applied(report) = replay else {
        panic!("valid retained command must replay");
    };
    assert_eq!(report.previously_applied_replayed, 1);
    rebuilt.validate().unwrap();
}

#[test]
fn work_time_evidence_is_preserved_in_the_source_lineage() {
    let first = work_projection(100, 200, 201);
    let mut changed_receipt = work_receipt();
    changed_receipt.authenticated_time.evidence = b"different-authenticated-work-proof".to_vec();
    let request = settlement_request(100, 200, 201);
    let mapping = work_mapping(
        &changed_receipt,
        ServiceUnitPolicy::ExactVerifiedUnits,
        b"reviewed-work-exact-mapping",
    );
    let exact =
        exact_work_service_receipt(&changed_receipt, request.clone(), mapping.clone()).unwrap();
    let authorization = authorization_for(&exact, 13, 3);
    let policy = TestPolicy::for_exact(&exact);
    let second =
        project_work_service_receipt(&changed_receipt, request, mapping, authorization, &policy)
            .unwrap();
    assert_ne!(
        first.exact_receipt().source_receipt(),
        second.exact_receipt().source_receipt()
    );
    assert_ne!(first.source_nullifier(), second.source_nullifier());
}

#[test]
fn same_source_cannot_settle_two_purposes_even_after_restart() {
    let first = work_projection(100, 200, 201);
    let second = work_projection(101, 202, 203);
    assert_eq!(first.source_nullifier(), second.source_nullifier());
    assert_ne!(
        first.authorization().authorization_id,
        second.authorization().authorization_id
    );

    let directory = TestDirectory::new();
    let outer_path = directory.path().join("outer");
    let claims_path = directory.path().join("claims");
    let mut outer = FederationStateStore::create(&outer_path, store_limits()).unwrap();
    let mut verifier = create_durable_verifier(&claims_path, &[&first]);
    let mut economy = funded_job_economy("cpu/x86_64/v1", 50, &[100, 101]);
    locally_applied(
        apply_service_receipt_projection(&mut outer, &mut economy, &first, &mut verifier).unwrap(),
    );
    let retained = economy.clone();
    assert!(matches!(
        apply_service_receipt_projection(&mut outer, &mut economy, &second, &mut verifier),
        Err(StoreError::ConflictingCommand(_))
    ));
    assert_eq!(economy, retained);
    drop(outer);
    drop(verifier);

    let mut reopened = open_durable_verifier(&claims_path, &[&first]);
    let mut reopened_outer =
        FederationStateStore::open_existing(&outer_path, store_limits()).unwrap();
    let mut rebuilt = funded_job_economy("cpu/x86_64/v1", 50, &[100, 101]);
    assert!(matches!(
        replay_service_receipt_projections(&mut reopened_outer, &mut rebuilt, &mut reopened)
            .unwrap(),
        TransitionDisposition::Applied(_)
    ));
    assert_eq!(rebuilt, retained);
    assert!(matches!(
        apply_service_receipt_projection(&mut reopened_outer, &mut rebuilt, &second, &mut reopened,),
        Err(StoreError::ConflictingCommand(_))
    ));
    rebuilt.validate().unwrap();
}

#[test]
fn missing_recovered_producer_state_cannot_cross_into_economics() {
    let projection = work_projection(100, 200, 201);
    let directory = TestDirectory::new();
    let outer_path = directory.path().join("outer");
    let claims_path = directory.path().join("claims");
    let mut outer = FederationStateStore::create(&outer_path, store_limits()).unwrap();
    let mut verifier =
        DurableServiceReceiptVerifier::create(&claims_path, store_limits(), TestPolicy::default())
            .unwrap();
    let mut economy = funded_job_economy("cpu/x86_64/v1", 50, &[100]);
    let before = economy.clone();
    assert_eq!(
        apply_service_receipt_projection(&mut outer, &mut economy, &projection, &mut verifier,)
            .unwrap(),
        TransitionDisposition::Rejected(ServiceReceiptError::RecoveredSourceUnavailable)
    );
    assert_eq!(economy, before);
    assert_eq!(outer.snapshot().commands.len(), 0);
}

#[test]
fn definite_inner_claim_capacity_failure_rejects_the_outer_intent() {
    let projection = work_projection(100, 200, 201);
    let directory = TestDirectory::new();
    let outer_path = directory.path().join("outer");
    let claims_path = directory.path().join("claims");
    let mut outer = FederationStateStore::create(&outer_path, store_limits()).unwrap();
    let claim_limits = StoreLimits {
        max_command_bytes: 1,
        max_commands: 1,
        max_total_command_bytes: 1,
    };
    let mut verifier = DurableServiceReceiptVerifier::create(
        &claims_path,
        claim_limits,
        TestPolicy::for_projections(&[&projection]),
    )
    .unwrap();
    let mut economy = funded_job_economy("cpu/x86_64/v1", 50, &[100]);
    let before = economy.clone();
    assert_eq!(
        apply_service_receipt_projection(&mut outer, &mut economy, &projection, &mut verifier,)
            .unwrap(),
        TransitionDisposition::Rejected(ServiceReceiptError::SourceClaim(
            ServiceReceiptSourceClaimError::ClaimStoreCapacityExceeded,
        ))
    );
    assert_eq!(economy, before);
    assert!(matches!(
        outer
            .command(CommandKey::new(*projection.source_nullifier().as_bytes()))
            .unwrap()
            .status(),
        CommandStatus::Rejected { .. }
    ));
}

#[test]
fn existing_claim_store_never_silently_becomes_genesis_when_missing() {
    let directory = TestDirectory::new();
    let missing = directory.path().join("missing-claims");
    assert!(matches!(
        DurableServiceReceiptVerifier::open_existing(
            &missing,
            store_limits(),
            TestPolicy::default(),
        ),
        Err(DurableServiceReceiptVerifierError::MissingExistingStore)
    ));

    let projection = work_projection(100, 200, 201);
    let truncated = directory.path().join("truncated-claims");
    let verifier = create_durable_verifier(&truncated, &[&projection]);
    drop(verifier);
    std::fs::OpenOptions::new()
        .write(true)
        .open(truncated.join("federation-state-store.journal"))
        .unwrap()
        .set_len(0)
        .unwrap();
    assert!(matches!(
        DurableServiceReceiptVerifier::open_existing(
            &truncated,
            store_limits(),
            TestPolicy::for_projections(&[&projection]),
        ),
        Err(DurableServiceReceiptVerifierError::Store(
            StoreError::CorruptJournal(_)
        ))
    ));

    let oversized = directory.path().join("oversized-genesis");
    let verifier = create_durable_verifier(&oversized, &[&projection]);
    drop(verifier);
    std::fs::OpenOptions::new()
        .write(true)
        .open(oversized.join("service-receipt-claims.genesis"))
        .unwrap()
        .set_len(1_048_576)
        .unwrap();
    assert!(matches!(
        DurableServiceReceiptVerifier::open_existing(
            &oversized,
            store_limits(),
            TestPolicy::for_projections(&[&projection]),
        ),
        Err(DurableServiceReceiptVerifierError::InvalidGenesis)
    ));
}

#[test]
fn claim_genesis_truncation_and_corruption_never_repair_or_reset_the_store() {
    let directory = TestDirectory::new();
    let path = directory.path().join("genesis-corruption");
    drop(
        DurableServiceReceiptVerifier::create(&path, store_limits(), TestPolicy::default())
            .unwrap(),
    );
    let genesis_path = path.join("service-receipt-claims.genesis");
    let journal_path = path.join("federation-state-store.journal");
    let original = std::fs::read(&genesis_path).unwrap();
    let journal = std::fs::read(&journal_path).unwrap();
    assert_ne!(original.len(), 0);
    let mut cases = Vec::new();
    for cut in 0..original.len() {
        cases.push(original[..cut].to_vec());
    }
    for index in 0..original.len() {
        let mut corrupt = original.clone();
        corrupt[index] ^= 1;
        cases.push(corrupt);
    }
    let mut trailing = original.clone();
    trailing.push(0);
    cases.push(trailing);
    for candidate in cases {
        std::fs::write(&genesis_path, &candidate).unwrap();
        assert!(matches!(
            DurableServiceReceiptVerifier::open_existing(
                &path,
                store_limits(),
                TestPolicy::default(),
            ),
            Err(DurableServiceReceiptVerifierError::InvalidGenesis)
        ));
        assert_eq!(std::fs::read(&genesis_path).unwrap(), candidate);
        assert_eq!(std::fs::read(&journal_path).unwrap(), journal);
    }
    std::fs::write(&genesis_path, &original).unwrap();
    let _reopened =
        DurableServiceReceiptVerifier::open_existing(&path, store_limits(), TestPolicy::default())
            .expect("original complete genesis remains recoverable");
    assert_eq!(std::fs::read(&genesis_path).unwrap(), original);
    assert_eq!(std::fs::read(&journal_path).unwrap(), journal);
}

#[test]
fn claim_store_pins_a_nonzero_policy_derivation_generation() {
    let directory = TestDirectory::new();
    let zero_path = directory.path().join("zero-policy");
    let zero_policy = TestPolicy {
        policy_generation: 0,
        ..TestPolicy::default()
    };
    assert!(matches!(
        DurableServiceReceiptVerifier::create(&zero_path, store_limits(), zero_policy),
        Err(DurableServiceReceiptVerifierError::InvalidPolicyGenerationCommitment)
    ));
    assert!(!zero_path.exists());

    let claims_path = directory.path().join("claims");
    let verifier =
        DurableServiceReceiptVerifier::create(&claims_path, store_limits(), TestPolicy::default())
            .unwrap();
    drop(verifier);
    let changed_policy = TestPolicy {
        policy_generation: 2,
        ..TestPolicy::default()
    };
    assert!(matches!(
        DurableServiceReceiptVerifier::open_existing(&claims_path, store_limits(), changed_policy,),
        Err(DurableServiceReceiptVerifierError::InvalidGenesis)
    ));
}

#[test]
fn retained_claim_reauthenticates_the_complete_recovered_source() {
    let projection = work_projection(100, 200, 201);
    let directory = TestDirectory::new();
    let claims_path = directory.path().join("claims");
    let mut verifier = create_durable_verifier(&claims_path, &[&projection]);
    verifier
        .claim_service_receipt_source(
            projection.source_nullifier(),
            projection.canonical_command(),
        )
        .unwrap();
    drop(verifier);

    assert!(matches!(
        DurableServiceReceiptVerifier::open_existing(
            &claims_path,
            store_limits(),
            TestPolicy::default(),
        ),
        Err(DurableServiceReceiptVerifierError::InvalidRetainedClaim(
            ServiceReceiptError::RecoveredSourceUnavailable
        ))
    ));

    // Failed producer lookup is retryable: recovery did not tombstone the
    // retained claim while its authoritative producer store was unavailable.
    let reopened = open_durable_verifier(&claims_path, &[&projection]);
    drop(reopened);
}

#[test]
fn ambiguous_inner_claim_leaves_outer_pending_and_restart_exact_replays() {
    let projection = work_projection(100, 200, 201);
    let directory = TestDirectory::new();
    let outer_path = directory.path().join("outer");
    let claims_path = directory.path().join("claims");
    let mut outer = FederationStateStore::create(&outer_path, store_limits()).unwrap();
    let durable = create_durable_verifier(&claims_path, &[&projection]);
    let mut verifier = ConsumeThenIndeterminate {
        inner: durable,
        fail_once: true,
    };
    let key = CommandKey::new(*projection.source_nullifier().as_bytes());
    let before = funded_job_economy("cpu/x86_64/v1", 50, &[100]);
    let mut economy = before.clone();
    assert_eq!(
        apply_service_receipt_projection(&mut outer, &mut economy, &projection, &mut verifier,)
            .unwrap(),
        TransitionDisposition::Indeterminate(ServiceReceiptError::SourceClaim(
            ServiceReceiptSourceClaimError::Persistence,
        ))
    );
    assert_eq!(economy, before);
    assert_eq!(
        outer.command(key).unwrap().status(),
        CommandStatus::PendingApplication
    );
    assert!(outer.replay_required());
    drop(outer);
    drop(verifier);

    let mut reopened_claims = open_durable_verifier(&claims_path, &[&projection]);
    let mut reopened_outer =
        FederationStateStore::open_existing(&outer_path, store_limits()).unwrap();
    assert!(reopened_outer.replay_required());
    let mut rebuilt = before;
    let TransitionDisposition::Applied(report) =
        replay_service_receipt_projections(&mut reopened_outer, &mut rebuilt, &mut reopened_claims)
            .unwrap()
    else {
        panic!("exact inner-claim replay must finish the pending outer command");
    };
    assert_eq!(report.pending_recovered, 1);
    assert!(
        rebuilt
            .is_economic_transition_authorization_used(projection.authorization().authorization_id)
    );
    rebuilt.validate().unwrap();
}

#[test]
fn transient_producer_outage_cannot_tombstone_a_pending_outer_intent() {
    let projection = work_projection(100, 200, 201);
    let directory = TestDirectory::new();
    let outer_path = directory.path().join("outer");
    let claims_path = directory.path().join("claims");
    let mut outer = FederationStateStore::create(&outer_path, store_limits()).unwrap();
    let durable = create_durable_verifier(&claims_path, &[&projection]);
    let mut consume_then_fail = ConsumeThenIndeterminate {
        inner: durable,
        fail_once: true,
    };
    let baseline = funded_job_economy("cpu/x86_64/v1", 50, &[100]);
    let mut economy = baseline.clone();
    assert!(matches!(
        apply_service_receipt_projection(
            &mut outer,
            &mut economy,
            &projection,
            &mut consume_then_fail,
        )
        .unwrap(),
        TransitionDisposition::Indeterminate(_)
    ));
    drop(outer);
    drop(consume_then_fail);

    let claims = open_durable_verifier(&claims_path, &[&projection]);
    let mut unavailable = ProducerUnavailable(claims);
    let mut reopened_outer =
        FederationStateStore::open_existing(&outer_path, store_limits()).unwrap();
    let key = CommandKey::new(*projection.source_nullifier().as_bytes());
    assert_eq!(
        replay_service_receipt_projections(&mut reopened_outer, &mut economy, &mut unavailable,)
            .unwrap(),
        TransitionDisposition::Indeterminate(ServiceReceiptError::RecoveredSourceUnavailable)
    );
    assert_eq!(economy, baseline);
    assert_eq!(
        reopened_outer.command(key).unwrap().status(),
        CommandStatus::PendingApplication
    );
    drop(reopened_outer);
    drop(unavailable);

    let mut recovered_claims = open_durable_verifier(&claims_path, &[&projection]);
    let mut recovered_outer =
        FederationStateStore::open_existing(&outer_path, store_limits()).unwrap();
    let TransitionDisposition::Applied(report) = replay_service_receipt_projections(
        &mut recovered_outer,
        &mut economy,
        &mut recovered_claims,
    )
    .unwrap() else {
        panic!("restored producer lookup must finish the retained outer intent");
    };
    assert_eq!(report.pending_recovered, 1);
    economy.validate().unwrap();
}

#[test]
fn complete_outer_journal_rebuild_preserves_local_not_anchor_final_status() {
    let projection = work_projection(100, 200, 201);
    let directory = TestDirectory::new();
    let outer_path = directory.path().join("outer");
    let claims_path = directory.path().join("claims");
    let mut outer = FederationStateStore::create(&outer_path, store_limits()).unwrap();
    let mut verifier = create_durable_verifier(&claims_path, &[&projection]);
    let mut staged = funded_job_economy("cpu/x86_64/v1", 50, &[100]);
    let applied =
        apply_service_receipt_projection(&mut outer, &mut staged, &projection, &mut verifier)
            .unwrap();
    let TransitionDisposition::Applied(ApplyOutcome::LocallyApplied { value, receipt }) = applied
    else {
        panic!("fresh source must be locally applied");
    };
    assert_eq!(value.earned_permit.unwrap().units, 80);
    assert_eq!(
        receipt.external_finality,
        ExternalFinality::RequiresFullStateAnchorFinality
    );
    drop(outer);
    drop(verifier);

    let mut reopened_claims = open_durable_verifier(&claims_path, &[&projection]);
    let mut reopened_outer =
        FederationStateStore::open_existing(&outer_path, store_limits()).unwrap();
    let mut rebuilt = funded_job_economy("cpu/x86_64/v1", 50, &[100]);
    let TransitionDisposition::Applied(report) =
        replay_service_receipt_projections(&mut reopened_outer, &mut rebuilt, &mut reopened_claims)
            .unwrap()
    else {
        panic!("complete outer journal must rebuild");
    };
    assert_eq!(report.previously_applied_replayed, 1);
    rebuilt.validate().unwrap();
}

#[test]
fn wrong_source_beneficiary_and_resource_fail_closed() {
    let receipt = work_receipt();
    let request = settlement_request(100, 200, 201);

    let wrong_source = ReviewedServiceEconomicMapping::new(
        ServiceReceiptSourceBinding::Work {
            operator: *receipt.permit.beneficiary.as_bytes(),
            resource: ResourceKind::Gpu,
            compatibility: "cpu/x86_64/v1".into(),
        },
        "cpu/x86_64/v1",
        BeneficiaryId(300),
        ServiceUnitPolicy::ExactVerifiedUnits,
        b"reviewed-work-exact-mapping".to_vec(),
    )
    .unwrap();
    assert_eq!(
        exact_work_service_receipt(&receipt, request.clone(), wrong_source),
        Err(ServiceReceiptError::EconomicMappingMismatch)
    );

    let wrong_resource = ReviewedServiceEconomicMapping::new(
        ServiceReceiptSourceBinding::for_work(&receipt),
        "gpu/other/v1",
        BeneficiaryId(300),
        ServiceUnitPolicy::ExactVerifiedUnits,
        b"reviewed-work-exact-mapping".to_vec(),
    )
    .unwrap();
    let exact =
        exact_work_service_receipt(&receipt, request.clone(), wrong_resource.clone()).unwrap();
    let authorization = authorization_for(&exact, 13, 3);
    let policy = TestPolicy::for_exact(&exact);
    assert_eq!(
        project_work_service_receipt(
            &receipt,
            request.clone(),
            wrong_resource,
            authorization,
            &policy,
        ),
        Err(ServiceReceiptError::EconomicMappingVerificationFailed)
    );

    let mut redirected = request.clone();
    redirected.earned_beneficiary = BeneficiaryId(999);
    let redirected_mapping = ReviewedServiceEconomicMapping::new(
        ServiceReceiptSourceBinding::for_work(&receipt),
        "cpu/x86_64/v1",
        BeneficiaryId(999),
        ServiceUnitPolicy::ExactVerifiedUnits,
        b"reviewed-work-exact-mapping".to_vec(),
    )
    .unwrap();
    let exact =
        exact_work_service_receipt(&receipt, redirected.clone(), redirected_mapping.clone())
            .unwrap();
    let authorization = authorization_for(&exact, 13, 3);
    let policy = TestPolicy::for_exact(&exact);
    assert_eq!(
        project_work_service_receipt(
            &receipt,
            redirected,
            redirected_mapping,
            authorization,
            &policy,
        ),
        Err(ServiceReceiptError::EconomicMappingVerificationFailed)
    );
}

#[test]
fn unit_expansion_requires_an_explicit_bounded_conversion_review() {
    let receipt = work_receipt();
    let request = settlement_request(100, 200, 201);
    let exact_mapping = work_mapping(
        &receipt,
        ServiceUnitPolicy::ExactVerifiedUnits,
        b"reviewed-work-exact-mapping",
    );
    let mut expanded = request;
    expanded.overhead = 20;
    expanded.earned = 100;
    expanded.refund = 0;
    expanded.refund_permit_id = None;
    assert_eq!(
        exact_work_service_receipt(&receipt, expanded.clone(), exact_mapping),
        Err(ServiceReceiptError::UnsupportedUnitConversion)
    );

    let conversion = work_mapping(
        &receipt,
        ServiceUnitPolicy::ReviewedConversion {
            maximum_overhead: 20,
            maximum_earned_units: 100,
        },
        b"reviewed-work-conversion",
    );
    let exact = exact_work_service_receipt(&receipt, expanded.clone(), conversion.clone()).unwrap();
    let authorization = authorization_for(&exact, 13, 3);
    let policy = TestPolicy::for_exact(&exact);
    let projection =
        project_work_service_receipt(&receipt, expanded, conversion, authorization, &policy)
            .unwrap();
    let directory = TestDirectory::new();
    let outer_path = directory.path().join("outer");
    let claims_path = directory.path().join("claims");
    let mut outer = FederationStateStore::create(&outer_path, store_limits()).unwrap();
    let mut verifier = create_durable_verifier(&claims_path, &[&projection]);
    let mut economy = funded_job_economy("cpu/x86_64/v1", 50, &[100]);
    let settled = locally_applied(
        apply_service_receipt_projection(&mut outer, &mut economy, &projection, &mut verifier)
            .unwrap(),
    );
    assert_eq!(settled.earned_permit.unwrap().units, 100);
    assert!(settled.refund_permit.is_none());
}

#[test]
fn relay_receipt_applies_only_to_reviewed_bandwidth_terms() {
    let receipt = relay_receipt();
    let request = settlement_request(100, 200, 201);
    let mapping = relay_mapping(&receipt);
    let exact = exact_relay_service_receipt(receipt, request.clone(), mapping.clone()).unwrap();
    let authorization = authorization_for(&exact, 13, 4);
    let policy = TestPolicy::for_exact(&exact);
    let projection =
        project_relay_service_receipt(receipt, request, mapping, authorization, &policy).unwrap();
    let decoded = decode_service_receipt_command(projection.canonical_command()).unwrap();
    let directory = TestDirectory::new();
    let outer_path = directory.path().join("outer");
    let claims_path = directory.path().join("claims");
    let mut outer = FederationStateStore::create(&outer_path, store_limits()).unwrap();
    let mut verifier = create_durable_verifier(&claims_path, &[&projection]);
    let mut economy = funded_job_economy(RELAY_VERIFIED_BYTES_CLASS, 30, &[100]);
    let settled = locally_applied(
        apply_service_receipt_projection(&mut outer, &mut economy, &decoded, &mut verifier)
            .unwrap(),
    );
    let earned = settled.earned_permit.unwrap();
    assert_eq!(earned.units, 80);
    assert_eq!(earned.terms.resource_class, RELAY_VERIFIED_BYTES_CLASS);

    let mut rolled_back = authorization_for(&exact, 13, 3);
    assert_eq!(
        project_relay_service_receipt(
            receipt,
            settlement_request(100, 200, 201),
            relay_mapping(&receipt),
            rolled_back.clone(),
            &policy,
        ),
        Err(ServiceReceiptError::AuthorizationOutsideSourceHorizon)
    );
    rolled_back.authority_epoch = 4;
    let mut malformed = receipt;
    malformed.evidence.verification = DeliveryVerification::PendingOrInconclusive;
    assert_eq!(
        project_relay_service_receipt(
            malformed,
            settlement_request(100, 200, 201),
            relay_mapping(&malformed),
            rolled_back,
            &policy,
        ),
        Err(ServiceReceiptError::InvalidSourceReceipt)
    );
}

#[test]
fn authorization_horizon_and_decoder_boundaries_fail_closed() {
    let receipt = work_receipt();
    let request = settlement_request(100, 200, 201);
    let mapping = work_mapping(
        &receipt,
        ServiceUnitPolicy::ExactVerifiedUnits,
        b"reviewed-work-exact-mapping",
    );
    let exact = exact_work_service_receipt(&receipt, request.clone(), mapping.clone()).unwrap();
    let at_horizon = authorization_for(&exact, 50, 3);
    let policy = TestPolicy::for_exact(&exact);
    assert_eq!(
        project_work_service_receipt(&receipt, request, mapping, at_horizon, &policy,),
        Err(ServiceReceiptError::AuthorizationOutsideSourceHorizon)
    );

    let projection = work_projection(100, 200, 201);
    let valid = projection.canonical_command();
    for end in 0..valid.len() {
        assert!(
            decode_service_receipt_command(&valid[..end]).is_err(),
            "truncation at {end} unexpectedly decoded"
        );
    }

    let mut trailing = valid.to_vec();
    trailing.push(0);
    assert_eq!(
        decode_service_receipt_command(&trailing),
        Err(ServiceReceiptError::InvalidCommand)
    );
    assert_eq!(
        decode_service_receipt_command(&vec![0; MAX_CANONICAL_BYTES + 1]),
        Err(ServiceReceiptError::InvalidCommand)
    );

    let mut wrong_domain = valid.to_vec();
    wrong_domain[4] ^= 1;
    assert_eq!(
        decode_service_receipt_command(&wrong_domain),
        Err(ServiceReceiptError::InvalidCommand)
    );

    let exact_length_offset = 4 + RECEIPT_COMMAND_DOMAIN.len();
    let mut oversized_nested = valid.to_vec();
    oversized_nested[exact_length_offset..exact_length_offset + 4]
        .copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(
        decode_service_receipt_command(&oversized_nested),
        Err(ServiceReceiptError::InvalidCommand)
    );

    let exact_start = exact_length_offset + 4;
    let exact_domain_length = usize::try_from(u32::from_be_bytes(
        valid[exact_start..exact_start + 4].try_into().unwrap(),
    ))
    .unwrap();
    let kind_offset = exact_start + 4 + exact_domain_length;
    let mut unknown_kind = valid.to_vec();
    unknown_kind[kind_offset] = u8::MAX;
    assert_eq!(
        decode_service_receipt_command(&unknown_kind),
        Err(ServiceReceiptError::InvalidCommand)
    );

    let source_length_offset = kind_offset + 1;
    let source_length = usize::try_from(u32::from_be_bytes(
        valid[source_length_offset..source_length_offset + 4]
            .try_into()
            .unwrap(),
    ))
    .unwrap();
    let source_units_offset = source_length_offset + 4 + source_length;
    let mut inconsistent_units = valid.to_vec();
    inconsistent_units[source_units_offset + 7] ^= 1;
    assert!(decode_service_receipt_command(&inconsistent_units).is_err());

    let optional_tag_offset = earned_permit_tag_offset(valid, exact_start);
    let mut unknown_optional_tag = valid.to_vec();
    unknown_optional_tag[optional_tag_offset] = 3;
    assert_eq!(
        decode_service_receipt_command(&unknown_optional_tag),
        Err(ServiceReceiptError::InvalidCommand)
    );
}

fn earned_permit_tag_offset(command: &[u8], exact_start: usize) -> usize {
    let mut offset = exact_start;
    let exact_domain_length = read_len(command, &mut offset);
    offset += exact_domain_length;
    offset += 1;
    let source_length = read_len(command, &mut offset);
    offset += source_length;
    offset += 4 * 8;
    offset += 1 + 32 + 1;
    let compatibility_length = read_len(command, &mut offset);
    offset += compatibility_length;
    let economic_class_length = read_len(command, &mut offset);
    offset += economic_class_length;
    offset += 16;
    offset += 1;
    let mapping_evidence_length = read_len(command, &mut offset);
    offset += mapping_evidence_length;
    offset += 16 + 7 * 8;
    offset
}

fn read_len(bytes: &[u8], offset: &mut usize) -> usize {
    let value = usize::try_from(u32::from_be_bytes(
        bytes[*offset..*offset + 4].try_into().unwrap(),
    ))
    .unwrap();
    *offset += 4;
    value
}

#[test]
fn outer_store_rejects_competing_bytes_under_the_source_key() {
    let first = work_projection(100, 200, 201);
    let second = work_projection(101, 202, 203);
    let directory = TestDirectory::new();
    let mut store = FederationStateStore::create(directory.path(), store_limits()).unwrap();
    let key = CommandKey::new(*first.source_nullifier().as_bytes());
    store
        .apply_checked::<(), ServiceReceiptError>(
            key,
            first.canonical_command(),
            |_| Ok(()),
            |_| (),
        )
        .unwrap();
    assert!(matches!(
        store.apply_checked::<(), ServiceReceiptError>(
            key,
            second.canonical_command(),
            |_| Ok(()),
            |_| (),
        ),
        Err(ApplyError::Store(StoreError::ConflictingCommand(conflict))) if conflict == key
    ));
}
