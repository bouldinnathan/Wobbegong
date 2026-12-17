use std::cell::Cell;

use wobbegong_federation_economics::{
    AccountingError, AuthenticatedTransitionTime, BeneficiaryId, BondResolution, CapacityLockId,
    ClearedRedemptionRequest, ClearingAuthorizationId, CreditTerms,
    EconomicTransitionAuthorization, EconomicTransitionVerifier, Economy, FundingResolution,
    GenesisBackingAuthorization, GenesisBackingVerifier, GenesisId, GenesisRequest,
    HARD_MAX_RETAINED_STATE_RECORDS, HARD_MAX_RETAINED_STATE_VARIABLE_BYTES, IssuanceRatio,
    JobSettlementReceipt, JobSettlementRequest, Lifecycle, MAX_CREDIT_TERM_COMPONENT_BYTES,
    MAX_REDEMPTION_NULLIFIERS, MAX_RESERVATION_BONDS, MAX_RESERVATION_CAPACITY_LOCKS,
    MintProjectionClaim, Nullifier, OutputReason, PermitId, PurposeId, RedemptionPurpose,
    ReservationId, ReservationOutcome, ReservationRequest, ReservationSettlementReceipt,
    ReservationSettlementRequest, ReserveBondRequest, ReserveSlotId, RetainedStateLimits,
    SharedIssuanceContext,
};

#[derive(Clone, Copy)]
struct TestEconomicVerifier;

#[derive(Default)]
struct CountingEconomicVerifier {
    genesis_calls: Cell<u64>,
    transition_calls: Cell<u64>,
}

const REVIEWED_TEST_EVIDENCE: &[u8] = b"reviewed-test-economic-evidence";

impl GenesisBackingVerifier for TestEconomicVerifier {
    fn verify_genesis_backing(
        &self,
        canonical_backing_claim: &[u8],
        evidence: &[u8],
    ) -> Option<[u8; 32]> {
        (evidence == REVIEWED_TEST_EVIDENCE)
            .then(|| test_commitment(b"genesis-backing", canonical_backing_claim))
    }
}

impl EconomicTransitionVerifier for TestEconomicVerifier {
    fn verify_economic_transition(
        &self,
        canonical_transition: &[u8],
        evidence: &[u8],
    ) -> Option<[u8; 32]> {
        (evidence == REVIEWED_TEST_EVIDENCE)
            .then(|| test_commitment(b"economic-transition", canonical_transition))
    }
}

impl GenesisBackingVerifier for CountingEconomicVerifier {
    fn verify_genesis_backing(
        &self,
        canonical_backing_claim: &[u8],
        evidence: &[u8],
    ) -> Option<[u8; 32]> {
        self.genesis_calls.set(self.genesis_calls.get() + 1);
        (evidence == REVIEWED_TEST_EVIDENCE)
            .then(|| test_commitment(b"genesis-backing", canonical_backing_claim))
    }
}

impl EconomicTransitionVerifier for CountingEconomicVerifier {
    fn verify_economic_transition(
        &self,
        canonical_transition: &[u8],
        evidence: &[u8],
    ) -> Option<[u8; 32]> {
        self.transition_calls.set(self.transition_calls.get() + 1);
        (evidence == REVIEWED_TEST_EVIDENCE)
            .then(|| test_commitment(b"economic-transition", canonical_transition))
    }
}

fn test_commitment(domain: &[u8], message: &[u8]) -> [u8; 32] {
    let mut state = 0xcbf2_9ce4_8422_2325_u64;
    for byte in domain.iter().chain(message) {
        state ^= u64::from(*byte);
        state = state.wrapping_mul(0x0000_0100_0000_01b3);
        state ^= state.rotate_left(17);
    }
    let mut output = [0; 32];
    for (index, chunk) in output.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        let lane = state
            .wrapping_add(u64::try_from(index).expect("small lane"))
            .rotate_left(u32::try_from(index * 11).expect("small rotation"));
        chunk.copy_from_slice(&lane.to_be_bytes());
    }
    output
}

fn economic_authorization(id: u128, unix_seconds: u64) -> EconomicTransitionAuthorization {
    EconomicTransitionAuthorization {
        authorization_id: digest_bytes(id),
        unix_seconds,
        authority_epoch: 1,
        evidence: REVIEWED_TEST_EVIDENCE.to_vec(),
    }
}

trait TestEconomyAuthorizationExt {
    fn issue_backed_genesis(
        &mut self,
        request: GenesisRequest,
    ) -> Result<wobbegong_federation_economics::OutputPermit, AccountingError>;

    fn settle_job(
        &mut self,
        request: JobSettlementRequest,
    ) -> Result<JobSettlementReceipt, AccountingError>;

    fn create_reservation(
        &mut self,
        request: ReservationRequest,
    ) -> Result<ReservationId, AccountingError>;

    fn settle_reservation(
        &mut self,
        request: ReservationSettlementRequest,
    ) -> Result<ReservationSettlementReceipt, AccountingError>;
}

impl TestEconomyAuthorizationExt for Economy {
    fn issue_backed_genesis(
        &mut self,
        request: GenesisRequest,
    ) -> Result<wobbegong_federation_economics::OutputPermit, AccountingError> {
        let authorization = GenesisBackingAuthorization {
            backing_source_id: digest_bytes(1_000_000 + request.genesis_id.0),
            evidence: REVIEWED_TEST_EVIDENCE.to_vec(),
        };
        Economy::issue_backed_genesis_authorized(
            self,
            request,
            &authorization,
            &TestEconomicVerifier,
        )
    }

    fn settle_job(
        &mut self,
        request: JobSettlementRequest,
    ) -> Result<JobSettlementReceipt, AccountingError> {
        let unix_seconds = self
            .purpose_settlement_window(request.purpose_id)
            .map_or(1, |(start, _)| start);
        let authorization = economic_authorization(2_000_000 + request.purpose_id.0, unix_seconds);
        Economy::settle_job_authorized(self, request, &authorization, &TestEconomicVerifier)
    }

    fn create_reservation(
        &mut self,
        request: ReservationRequest,
    ) -> Result<ReservationId, AccountingError> {
        let watermark = self
            .authenticated_time_watermark()
            .map_or(1, |value| value.unix_seconds);
        let unix_seconds = watermark.max(request.lifecycle.work_or_window_end.saturating_sub(1));
        let authorization =
            economic_authorization(3_000_000 + request.reservation_id.0, unix_seconds);
        Economy::create_reservation_authorized(self, request, &authorization, &TestEconomicVerifier)
    }

    fn settle_reservation(
        &mut self,
        request: ReservationSettlementRequest,
    ) -> Result<ReservationSettlementReceipt, AccountingError> {
        let unix_seconds = self
            .reservation_settlement_window(request.reservation_id)
            .map_or(1, |(start, _)| start);
        let authorization =
            economic_authorization(4_000_000 + request.reservation_id.0, unix_seconds);
        Economy::settle_reservation_authorized(self, request, &authorization, &TestEconomicVerifier)
    }
}

fn digest_bytes(value: u128) -> [u8; 32] {
    let mut bytes = [0; 32];
    bytes[16..].copy_from_slice(&value.to_be_bytes());
    bytes
}

fn nullifier(value: u128) -> Nullifier {
    Nullifier::new(digest_bytes(value))
}

fn authorization_id(value: u128) -> ClearingAuthorizationId {
    ClearingAuthorizationId::new(digest_bytes(value))
}

fn authenticated_transition_time(unix_seconds: u64) -> AuthenticatedTransitionTime {
    authenticated_transition_time_at(unix_seconds, 1)
}

fn authenticated_transition_time_at(
    unix_seconds: u64,
    authority_epoch: u64,
) -> AuthenticatedTransitionTime {
    AuthenticatedTransitionTime {
        unix_seconds,
        authority_epoch,
        evidence_commitment: digest_bytes(
            u128::from(unix_seconds) + u128::from(authority_epoch) * 10_000,
        ),
    }
}

fn terms(class: &str, vintage: u64, expiry: u64, backing_generation: u64) -> CreditTerms {
    CreditTerms {
        canonical_version: 1,
        federation_id: "test-federation".into(),
        mint_key_id: "mint-epoch-7".into(),
        token_epoch: 7,
        resource_class: class.into(),
        vintage,
        expiry,
        backing_policy_generation: backing_generation,
        backing_horizon: expiry + 100,
        shared_issuance_context: SharedIssuanceContext::new([0x55; 32]),
    }
}

fn retained_state_genesis_request(id: u128, credit_terms: CreditTerms) -> GenesisRequest {
    GenesisRequest {
        genesis_id: GenesisId(id),
        permit_id: PermitId(id),
        terms: credit_terms,
        units: 10,
        backing_units: 10,
        beneficiary: BeneficiaryId(id),
    }
}

fn backing_authorization(id: u128) -> GenesisBackingAuthorization {
    GenesisBackingAuthorization {
        backing_source_id: digest_bytes(id),
        evidence: REVIEWED_TEST_EVIDENCE.to_vec(),
    }
}

fn lifecycle(end: u64) -> Lifecycle {
    Lifecycle {
        work_or_window_end: end,
        evidence: 2,
        appeal: 3,
        settlement: 2,
        output_mint_delivery: 2,
        safety: 1,
    }
}

fn empty_lifecycle(end: u64) -> Lifecycle {
    Lifecycle {
        work_or_window_end: end,
        evidence: 0,
        appeal: 0,
        settlement: 0,
        output_mint_delivery: 0,
        safety: 0,
    }
}

fn one_tick_settlement_lifecycle(end: u64) -> Lifecycle {
    Lifecycle {
        work_or_window_end: end,
        evidence: 0,
        appeal: 0,
        settlement: 1,
        output_mint_delivery: 0,
        safety: 0,
    }
}

fn backed_economy(credit_terms: &CreditTerms, units: u64) -> Economy {
    let mut economy = Economy::new();
    economy
        .issue_backed_genesis(GenesisRequest {
            genesis_id: GenesisId(1),
            permit_id: PermitId(1),
            terms: credit_terms.clone(),
            units,
            backing_units: units,
            beneficiary: BeneficiaryId(1),
        })
        .expect("valid backed genesis");
    economy
}

fn redeem(
    economy: &mut Economy,
    purpose_id: u128,
    purpose: RedemptionPurpose,
    nullifier_value: u128,
    units: u64,
    credit_terms: &CreditTerms,
    end: u64,
) -> Result<PurposeId, AccountingError> {
    let watermark = economy.authenticated_time_watermark();
    let transition_at = watermark.map_or(1, |value| value.unix_seconds);
    let authority_epoch = watermark.map_or(1, |value| value.authority_epoch);
    economy.redeem(ClearedRedemptionRequest {
        authorization_id: authorization_id(purpose_id),
        purpose_id: PurposeId(purpose_id),
        purpose,
        nullifiers: vec![nullifier(nullifier_value)],
        terms: credit_terms.clone(),
        units,
        accepted_at: 1,
        transition_time: authenticated_transition_time_at(transition_at, authority_epoch),
        lifecycle: lifecycle(end),
        beneficiary: BeneficiaryId(purpose_id),
    })
}

#[test]
fn genesis_is_fully_backed_and_idempotent() {
    let credit_terms = terms("GPU:A100", 4, 1_000, 9);
    let request = GenesisRequest {
        genesis_id: GenesisId(9),
        permit_id: PermitId(9),
        terms: credit_terms.clone(),
        units: 500,
        backing_units: 600,
        beneficiary: BeneficiaryId(3),
    };
    let mut economy = Economy::new();
    let permit = economy
        .issue_backed_genesis(request.clone())
        .expect("genesis succeeds");
    assert_eq!(permit.reason, OutputReason::GenesisSponsor);
    assert_eq!(permit.units, 500);
    assert_eq!(permit.terms.canonical_version, 1);
    assert_eq!(
        permit.terms.shared_issuance_context,
        SharedIssuanceContext::new([0x55; 32])
    );
    assert_eq!(economy.position(&credit_terms).assets.available, 500);
    assert_eq!(
        economy
            .position(&credit_terms)
            .liabilities
            .bearer_or_mint_pending,
        500
    );
    assert_eq!(
        economy.position(&credit_terms).eligible_liability_backing,
        600
    );
    assert_eq!(
        economy.issue_backed_genesis(request).expect("retry"),
        permit
    );
    economy.validate().expect("invariants hold");
}

#[test]
fn retained_state_configuration_cannot_exceed_hard_ceilings() {
    assert_eq!(
        RetainedStateLimits::new(HARD_MAX_RETAINED_STATE_RECORDS + 1, 0)
            .expect_err("record hard cap"),
        AccountingError::RetainedStateLimitAboveHardMaximum {
            dimension: "records",
            configured: HARD_MAX_RETAINED_STATE_RECORDS + 1,
            hard_maximum: HARD_MAX_RETAINED_STATE_RECORDS,
        }
    );
    assert_eq!(
        RetainedStateLimits::new(0, HARD_MAX_RETAINED_STATE_VARIABLE_BYTES + 1)
            .expect_err("byte hard cap"),
        AccountingError::RetainedStateLimitAboveHardMaximum {
            dimension: "variable bytes",
            configured: HARD_MAX_RETAINED_STATE_VARIABLE_BYTES + 1,
            hard_maximum: HARD_MAX_RETAINED_STATE_VARIABLE_BYTES,
        }
    );
}

#[test]
fn retained_record_limit_allows_exact_retry_and_rejects_fresh_state_before_proof() {
    let credit_terms = terms("STORE:LIMITED", 1, 1_000, 1);
    let request = retained_state_genesis_request(1, credit_terms.clone());
    let authorization = backing_authorization(10_001);
    let limits =
        RetainedStateLimits::new(5, HARD_MAX_RETAINED_STATE_VARIABLE_BYTES).expect("valid limits");
    let mut economy = Economy::with_retained_state_limits(limits);
    let verifier = CountingEconomicVerifier::default();
    let permit = economy
        .issue_backed_genesis_authorized(request.clone(), &authorization, &verifier)
        .expect("first retained state reaches the exact record limit");
    assert_eq!(economy.retained_state_usage().records(), 5);
    assert_eq!(verifier.genesis_calls.get(), 1);

    let mut retry_authorization = authorization.clone();
    retry_authorization.evidence = b"retry does not re-run proof".to_vec();
    assert_eq!(
        economy
            .issue_backed_genesis_authorized(request, &retry_authorization, &verifier,)
            .expect("exact retry at limit"),
        permit
    );
    assert_eq!(verifier.genesis_calls.get(), 1);

    let before = economy.clone();
    assert_eq!(
        economy
            .issue_backed_genesis_authorized(
                retained_state_genesis_request(2, credit_terms),
                &backing_authorization(10_002),
                &verifier,
            )
            .expect_err("fresh state cannot pass the retained-record cap"),
        AccountingError::RetainedStateRecordLimitExceeded {
            attempted: 9,
            maximum: 5,
        }
    );
    assert_eq!(verifier.genesis_calls.get(), 1);
    assert_eq!(economy, before);
    economy.validate().expect("retained usage remains exact");
}

#[test]
fn retained_variable_byte_limit_is_exact_retry_safe_and_atomic() {
    let credit_terms = terms("STORE:BYTE-LIMIT", 1, 1_000, 1);
    let term_bytes = u64::try_from(
        credit_terms.federation_id.len()
            + credit_terms.mint_key_id.len()
            + credit_terms.resource_class.len(),
    )
    .expect("small term bytes");
    let byte_limit = term_bytes * 3;
    let limits = RetainedStateLimits::new(HARD_MAX_RETAINED_STATE_RECORDS, byte_limit)
        .expect("valid limits");
    let mut economy = Economy::with_retained_state_limits(limits);
    let verifier = CountingEconomicVerifier::default();
    let request = retained_state_genesis_request(10, credit_terms.clone());
    let authorization = backing_authorization(20_010);
    economy
        .issue_backed_genesis_authorized(request.clone(), &authorization, &verifier)
        .expect("first request fills byte budget exactly");
    assert_eq!(economy.retained_state_usage().variable_bytes(), byte_limit);
    economy
        .issue_backed_genesis_authorized(request, &authorization, &verifier)
        .expect("exact retry remains available at byte limit");

    let before = economy.clone();
    assert_eq!(
        economy
            .issue_backed_genesis_authorized(
                retained_state_genesis_request(11, credit_terms),
                &backing_authorization(20_011),
                &verifier,
            )
            .expect_err("fresh variable state exceeds byte budget before proof"),
        AccountingError::RetainedStateVariableByteLimitExceeded {
            attempted: byte_limit + term_bytes * 2,
            maximum: byte_limit,
        }
    );
    assert_eq!(verifier.genesis_calls.get(), 1);
    assert_eq!(economy, before);
    economy.validate().expect("byte accounting remains exact");
}

#[test]
fn genesis_requires_a_verified_globally_one_use_backing_source() {
    let credit_terms = terms("STORE:COLD", 4, 1_000, 9);
    let first_request = GenesisRequest {
        genesis_id: GenesisId(40),
        permit_id: PermitId(40),
        terms: credit_terms.clone(),
        units: 50,
        backing_units: 50,
        beneficiary: BeneficiaryId(40),
    };
    let source_id = digest_bytes(40_000);
    let valid_authorization = GenesisBackingAuthorization {
        backing_source_id: source_id,
        evidence: REVIEWED_TEST_EVIDENCE.to_vec(),
    };
    let mut economy = Economy::new();
    let first = economy
        .issue_backed_genesis_authorized(
            first_request.clone(),
            &valid_authorization,
            &TestEconomicVerifier,
        )
        .expect("reviewed backing source");
    assert_eq!(first.units, 50);
    assert_eq!(
        economy
            .genesis_backing_claim(source_id)
            .expect("permanent claim")
            .genesis_id,
        GenesisId(40)
    );

    let forged_retry = GenesisBackingAuthorization {
        backing_source_id: source_id,
        evidence: b"forged but harmless exact retry".to_vec(),
    };
    assert_eq!(
        economy
            .issue_backed_genesis_authorized(
                first_request.clone(),
                &forged_retry,
                &TestEconomicVerifier,
            )
            .expect("an exact applied retry creates no new value"),
        first
    );

    let retained = economy.clone();
    let second_request = GenesisRequest {
        genesis_id: GenesisId(41),
        permit_id: PermitId(41),
        terms: credit_terms.clone(),
        units: 50,
        backing_units: 50,
        beneficiary: BeneficiaryId(41),
    };
    assert_eq!(
        economy
            .issue_backed_genesis_authorized(
                second_request,
                &valid_authorization,
                &TestEconomicVerifier,
            )
            .expect_err("one backing source cannot issue twice"),
        AccountingError::GenesisBackingSourceAlreadyUsed(source_id)
    );
    assert_eq!(economy, retained);

    let forged = GenesisBackingAuthorization {
        backing_source_id: digest_bytes(41_000),
        evidence: b"forged".to_vec(),
    };
    assert_eq!(
        economy
            .issue_backed_genesis_authorized(
                GenesisRequest {
                    genesis_id: GenesisId(42),
                    permit_id: PermitId(42),
                    terms: credit_terms,
                    units: 50,
                    backing_units: 50,
                    beneficiary: BeneficiaryId(42),
                },
                &forged,
                &TestEconomicVerifier,
            )
            .expect_err("caller-declared backing is not authority"),
        AccountingError::InvalidGenesisBackingAuthorization
    );
    assert_eq!(economy, retained);
    economy.validate().expect("claims remain internally linked");
}

#[test]
fn economic_output_has_one_permanent_exact_mint_projection_claim() {
    let credit_terms = terms("STORE:HOT", 4, 1_000, 9);
    let mut economy = backed_economy(&credit_terms, 100);
    let claim = MintProjectionClaim {
        economic_permit_id: PermitId(1),
        mint_permit_id: digest_bytes(500),
        exact_projection_commitment: digest_bytes(501),
    };

    assert_eq!(
        economy
            .claim_output_for_mint(claim.clone())
            .expect("first claim"),
        claim
    );
    assert_eq!(economy.mint_projection_claim(PermitId(1)), Some(&claim));
    assert_eq!(
        economy
            .claim_output_for_mint(claim.clone())
            .expect("exact retry"),
        claim
    );

    let retained = economy.clone();
    let mut changed_mint_id = claim.clone();
    changed_mint_id.mint_permit_id[0] ^= 1;
    assert_eq!(
        economy
            .claim_output_for_mint(changed_mint_id)
            .expect_err("one output cannot choose a second mint permit ID"),
        AccountingError::ConflictingMintProjectionClaim(PermitId(1))
    );
    assert_eq!(economy, retained);

    let mut changed_projection = claim.clone();
    changed_projection.exact_projection_commitment[0] ^= 1;
    assert_eq!(
        economy
            .claim_output_for_mint(changed_projection)
            .expect_err("one output cannot change its full projection"),
        AccountingError::ConflictingMintProjectionClaim(PermitId(1))
    );
    assert_eq!(economy, retained);

    economy
        .issue_backed_genesis(GenesisRequest {
            genesis_id: GenesisId(2),
            permit_id: PermitId(2),
            terms: credit_terms,
            units: 10,
            backing_units: 10,
            beneficiary: BeneficiaryId(2),
        })
        .expect("second output");
    let before_reused_mint_id = economy.clone();
    assert_eq!(
        economy
            .claim_output_for_mint(MintProjectionClaim {
                economic_permit_id: PermitId(2),
                mint_permit_id: claim.mint_permit_id,
                exact_projection_commitment: digest_bytes(502),
            })
            .expect_err("one mint permit ID cannot name two economic outputs"),
        AccountingError::MintPermitIdAlreadyClaimed {
            mint_permit_id: claim.mint_permit_id,
            economic_permit_id: PermitId(1),
        }
    );
    assert_eq!(economy, before_reused_mint_id);
    economy.validate().expect("claim indexes remain consistent");
}

#[test]
fn malformed_or_unknown_mint_projection_claim_is_atomic() {
    let credit_terms = terms("CPU:WASI", 1, 500, 1);
    let mut economy = backed_economy(&credit_terms, 10);
    let before = economy.clone();
    assert_eq!(
        economy
            .claim_output_for_mint(MintProjectionClaim {
                economic_permit_id: PermitId(1),
                mint_permit_id: [0; 32],
                exact_projection_commitment: digest_bytes(2),
            })
            .expect_err("zero mint ID"),
        AccountingError::InvalidMintProjectionClaim
    );
    assert_eq!(economy, before);
    assert_eq!(
        economy
            .claim_output_for_mint(MintProjectionClaim {
                economic_permit_id: PermitId(99),
                mint_permit_id: digest_bytes(3),
                exact_projection_commitment: digest_bytes(4),
            })
            .expect_err("unknown output"),
        AccountingError::UnknownOutputPermit(PermitId(99))
    );
    assert_eq!(economy, before);
}

#[test]
fn canonical_version_and_context_are_distinct_non_relabelable_positions() {
    let base = terms("STORE:HOT", 5, 500, 2);
    let mut other_version = base.clone();
    other_version.canonical_version = 2;
    let mut other_context = base.clone();
    other_context.shared_issuance_context = SharedIssuanceContext::new([0x77; 32]);

    let mut economy = Economy::new();
    let base_permit = economy
        .issue_backed_genesis(GenesisRequest {
            genesis_id: GenesisId(1),
            permit_id: PermitId(1),
            terms: base.clone(),
            units: 100,
            backing_units: 100,
            beneficiary: BeneficiaryId(1),
        })
        .expect("base lineage");
    let version_permit = economy
        .issue_backed_genesis(GenesisRequest {
            genesis_id: GenesisId(2),
            permit_id: PermitId(2),
            terms: other_version.clone(),
            units: 30,
            backing_units: 30,
            beneficiary: BeneficiaryId(2),
        })
        .expect("different canonical version");
    let context_permit = economy
        .issue_backed_genesis(GenesisRequest {
            genesis_id: GenesisId(3),
            permit_id: PermitId(3),
            terms: other_context.clone(),
            units: 40,
            backing_units: 40,
            beneficiary: BeneficiaryId(3),
        })
        .expect("different cohort context");

    assert_eq!(economy.position(&base).assets.available, 100);
    assert_eq!(economy.position(&other_version).assets.available, 30);
    assert_eq!(economy.position(&other_context).assets.available, 40);
    assert_eq!(base_permit.terms, base);
    assert_eq!(version_permit.terms, other_version);
    assert_eq!(context_permit.terms, other_context);

    let mut relabeled_version = base.clone();
    relabeled_version.canonical_version = 3;
    let before = economy.clone();
    assert!(matches!(
        redeem(
            &mut economy,
            10,
            RedemptionPurpose::JobBudget,
            10,
            10,
            &relabeled_version,
            100,
        ),
        Err(AccountingError::InsufficientAvailableValue { .. })
    ));
    assert_eq!(economy, before);

    let mut relabeled_context = base;
    relabeled_context.shared_issuance_context = SharedIssuanceContext::new([0x88; 32]);
    assert!(matches!(
        redeem(
            &mut economy,
            11,
            RedemptionPurpose::JobBudget,
            11,
            10,
            &relabeled_context,
            100,
        ),
        Err(AccountingError::InsufficientAvailableValue { .. })
    ));
    assert_eq!(economy, before);
    economy.validate().expect("separate positions conserve");
}

#[test]
fn zero_version_or_context_is_rejected_atomically() {
    let valid = terms("CPU:WASI", 1, 500, 1);
    let mut invalid_terms = Vec::new();
    let mut zero_version = valid.clone();
    zero_version.canonical_version = 0;
    invalid_terms.push(zero_version);
    let mut zero_context = valid;
    zero_context.shared_issuance_context = SharedIssuanceContext::new([0; 32]);
    invalid_terms.push(zero_context);

    for (id, credit_terms) in [1_u128, 2].into_iter().zip(invalid_terms) {
        let mut economy = Economy::new();
        let before = economy.clone();
        assert_eq!(
            economy
                .issue_backed_genesis(GenesisRequest {
                    genesis_id: GenesisId(id),
                    permit_id: PermitId(id),
                    terms: credit_terms,
                    units: 10,
                    backing_units: 10,
                    beneficiary: BeneficiaryId(1),
                })
                .expect_err("invalid lineage metadata"),
            AccountingError::InvalidCreditTerms
        );
        assert_eq!(economy, before);
    }
}

#[test]
fn oversized_credit_terms_and_nullifier_sets_fail_atomically() {
    let mut oversized_terms = terms("CPU:WASI", 1, 500, 1);
    oversized_terms.federation_id = "f".repeat(MAX_CREDIT_TERM_COMPONENT_BYTES + 1);
    let mut economy = Economy::new();
    let before = economy.clone();
    assert_eq!(
        economy.issue_backed_genesis(GenesisRequest {
            genesis_id: GenesisId(1),
            permit_id: PermitId(1),
            terms: oversized_terms,
            units: 10,
            backing_units: 10,
            beneficiary: BeneficiaryId(1),
        }),
        Err(AccountingError::InvalidCreditTerms)
    );
    assert_eq!(economy, before);

    let credit_terms = terms("CPU:WASI", 1, 500, 1);
    let mut economy = backed_economy(&credit_terms, 100);
    let before = economy.clone();
    let nullifiers = (0..=MAX_REDEMPTION_NULLIFIERS)
        .map(|index| nullifier(index as u128 + 1))
        .collect::<Vec<_>>();
    assert_eq!(
        economy.redeem(ClearedRedemptionRequest {
            authorization_id: authorization_id(2),
            purpose_id: PurposeId(2),
            purpose: RedemptionPurpose::JobBudget,
            nullifiers,
            terms: credit_terms,
            units: 1,
            accepted_at: 1,
            transition_time: authenticated_transition_time(1),
            lifecycle: lifecycle(100),
            beneficiary: BeneficiaryId(2),
        }),
        Err(AccountingError::ControlPlaneLimitExceeded {
            field: "redemption nullifiers",
            got: MAX_REDEMPTION_NULLIFIERS + 1,
            maximum: MAX_REDEMPTION_NULLIFIERS,
        })
    );
    assert_eq!(economy, before);
}

#[test]
fn oversized_reservation_collections_fail_before_lookup_or_allocation() {
    let mut economy = Economy::new();
    let before = economy.clone();
    assert_eq!(
        economy.create_reservation(ReservationRequest {
            reservation_id: ReservationId(1),
            funding_id: PurposeId(1),
            bond_ids: vec![PurposeId(1); MAX_RESERVATION_BONDS + 1],
            capacity_lock_ids: vec![CapacityLockId(1)],
            lifecycle: lifecycle(100),
            minimum_bond_units: 1,
        }),
        Err(AccountingError::ControlPlaneLimitExceeded {
            field: "reservation bonds",
            got: MAX_RESERVATION_BONDS + 1,
            maximum: MAX_RESERVATION_BONDS,
        })
    );
    assert_eq!(economy, before);

    assert_eq!(
        economy.create_reservation(ReservationRequest {
            reservation_id: ReservationId(1),
            funding_id: PurposeId(1),
            bond_ids: vec![PurposeId(1)],
            capacity_lock_ids: vec![CapacityLockId(1); MAX_RESERVATION_CAPACITY_LOCKS + 1],
            lifecycle: lifecycle(100),
            minimum_bond_units: 1,
        }),
        Err(AccountingError::ControlPlaneLimitExceeded {
            field: "reservation capacity locks",
            got: MAX_RESERVATION_CAPACITY_LOCKS + 1,
            maximum: MAX_RESERVATION_CAPACITY_LOCKS,
        })
    );
    assert_eq!(economy, before);

    let resolution = BondResolution {
        bond_id: PurposeId(1),
        provider_return: 0,
        compensation: 0,
        burn: 0,
        return_permit_id: None,
        compensation_permit_id: None,
        provider_beneficiary: BeneficiaryId(1),
        compensation_beneficiary: BeneficiaryId(2),
    };
    assert_eq!(
        economy.settle_reservation(ReservationSettlementRequest {
            reservation_id: ReservationId(1),
            outcome: ReservationOutcome::Expired,
            funding: FundingResolution {
                provider_settlement: 0,
                consumer_refund: 0,
                burn: 0,
                settlement_permit_id: None,
                refund_permit_id: None,
                provider_beneficiary: BeneficiaryId(1),
                consumer_beneficiary: BeneficiaryId(2),
            },
            bonds: vec![resolution; MAX_RESERVATION_BONDS + 1],
        }),
        Err(AccountingError::ControlPlaneLimitExceeded {
            field: "reservation bond resolutions",
            got: MAX_RESERVATION_BONDS + 1,
            maximum: MAX_RESERVATION_BONDS,
        })
    );
    assert_eq!(economy, before);
}

#[test]
fn underbacked_genesis_and_overflow_are_atomic() {
    let credit_terms = terms("BW:BULK", 1, 1_000, 1);
    let mut economy = Economy::new();
    let before = economy.clone();
    let error = economy
        .issue_backed_genesis(GenesisRequest {
            genesis_id: GenesisId(1),
            permit_id: PermitId(1),
            terms: credit_terms.clone(),
            units: 10,
            backing_units: 9,
            beneficiary: BeneficiaryId(1),
        })
        .expect_err("underbacked issuance must fail");
    assert!(matches!(error, AccountingError::InsufficientBacking { .. }));
    assert_eq!(economy, before);

    economy
        .issue_backed_genesis(GenesisRequest {
            genesis_id: GenesisId(2),
            permit_id: PermitId(2),
            terms: credit_terms.clone(),
            units: u64::MAX,
            backing_units: u64::MAX,
            beneficiary: BeneficiaryId(1),
        })
        .expect("largest representable issue is valid");
    let before = economy.clone();
    assert_eq!(
        economy
            .issue_backed_genesis(GenesisRequest {
                genesis_id: GenesisId(3),
                permit_id: PermitId(3),
                terms: credit_terms,
                units: 1,
                backing_units: 1,
                beneficiary: BeneficiaryId(1),
            })
            .expect_err("overflow must fail"),
        AccountingError::ArithmeticOverflow
    );
    assert_eq!(economy, before);
}

#[test]
fn cleared_authorization_is_typed_one_use_and_idempotent() {
    let credit_terms = terms("STORE:HOT", 5, 500, 2);
    let other_vintage = terms("STORE:HOT", 6, 500, 2);
    let mut economy = backed_economy(&credit_terms, 100);
    let wrong_type = ClearedRedemptionRequest {
        authorization_id: authorization_id(10),
        purpose_id: PurposeId(10),
        purpose: RedemptionPurpose::JobBudget,
        nullifiers: vec![nullifier(1), nullifier(2)],
        terms: other_vintage,
        units: 20,
        accepted_at: 1,
        transition_time: authenticated_transition_time(1),
        lifecycle: lifecycle(100),
        beneficiary: BeneficiaryId(10),
    };
    let before = economy.clone();
    assert!(matches!(
        economy.redeem(wrong_type),
        Err(AccountingError::InsufficientAvailableValue { .. })
    ));
    assert_eq!(economy, before);

    let request = ClearedRedemptionRequest {
        authorization_id: authorization_id(11),
        purpose_id: PurposeId(11),
        purpose: RedemptionPurpose::JobBudget,
        nullifiers: vec![nullifier(1)],
        terms: credit_terms.clone(),
        units: 25,
        accepted_at: 1,
        transition_time: authenticated_transition_time(1),
        lifecycle: lifecycle(100),
        beneficiary: BeneficiaryId(11),
    };
    economy.redeem(request.clone()).expect("first redemption");
    assert_eq!(
        economy.redeem(request).expect("identical retry"),
        PurposeId(11)
    );
    assert!(economy.is_nullifier_spent(nullifier(1)));
    assert!(economy.is_authorization_consumed(authorization_id(11)));
    let position = economy.position(&credit_terms);
    assert_eq!(position.assets.available, 75);
    assert_eq!(position.assets.job_input_locked, 25);
    assert_eq!(position.liabilities.bearer_or_mint_pending, 75);
    assert_eq!(position.liabilities.job_unsettled, 25);

    assert!(matches!(
        redeem(
            &mut economy,
            12,
            RedemptionPurpose::ReservationFunding,
            1,
            25,
            &credit_terms,
            100
        ),
        Err(AccountingError::NullifierAlreadySpent(value)) if value == nullifier(1)
    ));
    economy.validate().expect("invariants hold");
}

#[test]
fn duplicate_nullifier_and_near_expiry_fail_without_mutation() {
    let credit_terms = terms("CPU:X86", 1, 100, 1);
    let mut economy = backed_economy(&credit_terms, 100);
    let before = economy.clone();
    let duplicate = ClearedRedemptionRequest {
        authorization_id: authorization_id(2),
        purpose_id: PurposeId(2),
        purpose: RedemptionPurpose::JobBudget,
        nullifiers: vec![nullifier(7), nullifier(7)],
        terms: credit_terms.clone(),
        units: 20,
        accepted_at: 1,
        transition_time: authenticated_transition_time(1),
        lifecycle: lifecycle(50),
        beneficiary: BeneficiaryId(2),
    };
    assert_eq!(
        economy.redeem(duplicate).expect_err("duplicate rejected"),
        AccountingError::DuplicateNullifierInRequest
    );
    assert_eq!(economy, before);

    assert!(matches!(
        redeem(
            &mut economy,
            3,
            RedemptionPurpose::JobBudget,
            8,
            10,
            &credit_terms,
            95
        ),
        Err(AccountingError::LifecycleExceedsHorizon { .. })
    ));
    assert_eq!(economy, before);

    let backwards_lifecycle = ClearedRedemptionRequest {
        authorization_id: authorization_id(4),
        purpose_id: PurposeId(4),
        purpose: RedemptionPurpose::JobBudget,
        nullifiers: vec![nullifier(9)],
        terms: credit_terms,
        units: 10,
        accepted_at: 50,
        transition_time: authenticated_transition_time(50),
        lifecycle: empty_lifecycle(49),
        beneficiary: BeneficiaryId(4),
    };
    assert!(matches!(
        economy.redeem(backwards_lifecycle),
        Err(AccountingError::LifecycleEndsBeforeAcceptance { .. })
    ));
    assert_eq!(economy, before);
}

#[test]
fn authenticated_import_time_is_fresh_end_exclusive_and_restart_safe() {
    let credit_terms = terms("CPU:X86", 1, 100, 1);
    let mut economy = backed_economy(&credit_terms, 100);
    let request = |id: u128, transition_at: u64, authority_epoch: u64, work_end: u64| {
        ClearedRedemptionRequest {
            authorization_id: authorization_id(id),
            purpose_id: PurposeId(id),
            purpose: RedemptionPurpose::JobBudget,
            nullifiers: vec![nullifier(id)],
            terms: credit_terms.clone(),
            units: 10,
            accepted_at: 10,
            transition_time: authenticated_transition_time_at(transition_at, authority_epoch),
            lifecycle: empty_lifecycle(work_end),
            beneficiary: BeneficiaryId(id),
        }
    };

    let first = request(20, 50, 5, 80);
    economy.redeem(first.clone()).expect("first import");
    economy
        .redeem(request(21, 60, 6, 80))
        .expect("newer time and authority epoch");
    assert_eq!(
        economy.authenticated_time_watermark(),
        Some(wobbegong_federation_economics::AuthenticatedTimeWatermark {
            unix_seconds: 60,
            authority_epoch: 6,
        })
    );
    assert_eq!(
        economy
            .redeem(first)
            .expect("exact stored retry bypasses fresh-time checks"),
        PurposeId(20)
    );

    let mut reopened = economy.clone();
    let before = reopened.clone();
    assert_eq!(
        reopened
            .redeem(request(22, 59, 6, 80))
            .expect_err("restart cannot roll time backward"),
        AccountingError::AuthenticatedTimeRollback {
            supplied: 59,
            current: 60,
        }
    );
    assert_eq!(reopened, before);

    assert_eq!(
        reopened
            .redeem(request(23, 60, 5, 80))
            .expect_err("equal-time older authority key cannot return"),
        AccountingError::AuthenticatedAuthorityEpochRollback {
            supplied: 5,
            current: 6,
        }
    );
    assert_eq!(reopened, before);

    assert_eq!(
        reopened
            .redeem(request(24, 70, 7, 70))
            .expect_err("work/window end is exclusive"),
        AccountingError::TransitionOutsideWorkWindow {
            transition_at: 70,
            work_or_window_end: 70,
        }
    );
    assert_eq!(reopened, before);

    assert_eq!(
        reopened
            .redeem(request(25, 100, 7, 100))
            .expect_err("source horizon is exclusive"),
        AccountingError::TransitionOutsideSourceHorizon {
            transition_at: 100,
            horizon: 100,
        }
    );
    assert_eq!(reopened, before);

    let mut invalid_evidence = request(26, 61, 7, 80);
    invalid_evidence.transition_time.evidence_commitment = [0; 32];
    assert_eq!(
        reopened
            .redeem(invalid_evidence)
            .expect_err("unverified time cannot advance state"),
        AccountingError::InvalidAuthenticatedTransitionTime
    );
    assert_eq!(reopened, before);

    reopened
        .redeem(request(27, 60, 6, 80))
        .expect("equal fresh time and authority epoch are permitted");
    assert_eq!(
        reopened.authenticated_time_watermark(),
        before.authenticated_time_watermark()
    );
}

#[test]
fn source_refunds_and_bond_returns_cannot_be_redirected() {
    let credit_terms = terms("GPU:A100", 1, 1_000, 1);
    let mut economy = backed_economy(&credit_terms, 250);
    redeem(
        &mut economy,
        10,
        RedemptionPurpose::JobBudget,
        10,
        50,
        &credit_terms,
        500,
    )
    .expect("job funding");
    let before = economy.clone();
    assert!(matches!(
        economy.settle_job(JobSettlementRequest {
            purpose_id: PurposeId(10),
            useful_service: 0,
            overhead: 0,
            earned: 0,
            refund: 50,
            burn: 0,
            issuance_ratio: IssuanceRatio::new(1, 2).expect("ratio"),
            earned_permit_id: None,
            refund_permit_id: Some(PermitId(20)),
            earned_beneficiary: BeneficiaryId(20),
            refund_beneficiary: BeneficiaryId(999),
        }),
        Err(AccountingError::BeneficiaryMismatch { .. })
    ));
    assert_eq!(economy, before);

    redeem(
        &mut economy,
        11,
        RedemptionPurpose::ReservationFunding,
        11,
        100,
        &credit_terms,
        500,
    )
    .expect("reservation funding");
    redeem(
        &mut economy,
        12,
        RedemptionPurpose::ReservationBond,
        12,
        50,
        &credit_terms,
        500,
    )
    .expect("reservation bond");
    economy
        .create_reservation(ReservationRequest {
            reservation_id: ReservationId(1),
            funding_id: PurposeId(11),
            bond_ids: vec![PurposeId(12)],
            capacity_lock_ids: vec![CapacityLockId(1)],
            lifecycle: lifecycle(500),
            minimum_bond_units: 50,
        })
        .expect("reservation");

    let settlement = ReservationSettlementRequest {
        reservation_id: ReservationId(1),
        outcome: ReservationOutcome::Cancelled,
        funding: FundingResolution {
            provider_settlement: 0,
            consumer_refund: 100,
            burn: 0,
            settlement_permit_id: None,
            refund_permit_id: Some(PermitId(21)),
            provider_beneficiary: BeneficiaryId(20),
            consumer_beneficiary: BeneficiaryId(999),
        },
        bonds: vec![BondResolution {
            bond_id: PurposeId(12),
            provider_return: 50,
            compensation: 0,
            burn: 0,
            return_permit_id: Some(PermitId(22)),
            compensation_permit_id: None,
            provider_beneficiary: BeneficiaryId(12),
            compensation_beneficiary: BeneficiaryId(11),
        }],
    };
    let before = economy.clone();
    assert!(matches!(
        economy.settle_reservation(settlement.clone()),
        Err(AccountingError::BeneficiaryMismatch { .. })
    ));
    assert_eq!(economy, before);

    let mut redirected_bond = settlement;
    redirected_bond.funding.consumer_beneficiary = BeneficiaryId(11);
    redirected_bond.bonds[0].provider_beneficiary = BeneficiaryId(999);
    assert!(matches!(
        economy.settle_reservation(redirected_bond),
        Err(AccountingError::BeneficiaryMismatch { .. })
    ));
    assert_eq!(economy, before);
}

#[test]
fn job_settlement_enforces_decay_and_exact_conservation() {
    let credit_terms = terms("BW:BULK", 1, 1_000, 1);
    let mut economy = backed_economy(&credit_terms, 100);
    redeem(
        &mut economy,
        10,
        RedemptionPurpose::JobBudget,
        10,
        100,
        &credit_terms,
        500,
    )
    .expect("job funding");
    let ratio = IssuanceRatio::new(1, 2).expect("valid ratio");
    let request = JobSettlementRequest {
        purpose_id: PurposeId(10),
        useful_service: 50,
        overhead: 10,
        earned: 30,
        refund: 40,
        burn: 30,
        issuance_ratio: ratio,
        earned_permit_id: Some(PermitId(10)),
        refund_permit_id: Some(PermitId(11)),
        earned_beneficiary: BeneficiaryId(20),
        refund_beneficiary: BeneficiaryId(10),
    };
    let receipt = economy
        .settle_job(request.clone())
        .expect("conserving settlement");
    assert_eq!(receipt.burned, 30);
    assert_eq!(
        receipt.earned_permit.as_ref().map(|permit| permit.reason),
        Some(OutputReason::EarnedWork)
    );
    assert_eq!(
        receipt.refund_permit.as_ref().map(|permit| permit.reason),
        Some(OutputReason::TerminalRefund)
    );
    assert_eq!(
        receipt.earned_permit.as_ref().map(|permit| &permit.terms),
        Some(&credit_terms)
    );
    assert_eq!(
        receipt.refund_permit.as_ref().map(|permit| &permit.terms),
        Some(&credit_terms)
    );
    assert_eq!(
        economy.settle_job(request).expect("idempotent retry"),
        receipt
    );
    let position = economy.position(&credit_terms);
    assert_eq!(position.assets.available, 70);
    assert_eq!(position.liabilities.bearer_or_mint_pending, 70);
    assert_eq!(position.eligible_liability_backing, 100);
    economy.validate().expect("invariants hold");

    let mut conflicting = receipt_to_job_request(PurposeId(10), ratio);
    conflicting.earned = 29;
    conflicting.burn = 31;
    assert_eq!(
        economy
            .settle_job(conflicting)
            .expect_err("conflicting retry rejected"),
        AccountingError::ConflictingRetry
    );
}

fn reviewed_job_fixture() -> (Economy, CreditTerms, JobSettlementRequest) {
    let credit_terms = terms("CPU:WASI", 1, 1_000, 1);
    let mut economy = backed_economy(&credit_terms, 200);
    economy
        .redeem(ClearedRedemptionRequest {
            authorization_id: authorization_id(70),
            purpose_id: PurposeId(70),
            purpose: RedemptionPurpose::JobBudget,
            nullifiers: vec![nullifier(70)],
            terms: credit_terms.clone(),
            units: 100,
            accepted_at: 1,
            transition_time: authenticated_transition_time_at(60, 1),
            lifecycle: lifecycle(100),
            beneficiary: BeneficiaryId(70),
        })
        .expect("job funding");
    let request = JobSettlementRequest {
        purpose_id: PurposeId(70),
        useful_service: 50,
        overhead: 10,
        earned: 30,
        refund: 40,
        burn: 30,
        issuance_ratio: IssuanceRatio::new(1, 2).expect("ratio"),
        earned_permit_id: Some(PermitId(70)),
        refund_permit_id: Some(PermitId(71)),
        earned_beneficiary: BeneficiaryId(700),
        refund_beneficiary: BeneficiaryId(70),
    };
    (economy, credit_terms, request)
}

#[test]
fn retained_record_limit_short_circuits_transition_verification_atomically() {
    let credit_terms = terms("CPU:STATE-LIMIT", 1, 1_000, 1);
    let limits =
        RetainedStateLimits::new(8, HARD_MAX_RETAINED_STATE_VARIABLE_BYTES).expect("valid limits");
    let mut economy = Economy::with_retained_state_limits(limits);
    economy
        .issue_backed_genesis_authorized(
            retained_state_genesis_request(1, credit_terms.clone()),
            &backing_authorization(30_001),
            &TestEconomicVerifier,
        )
        .expect("five genesis records");
    economy
        .redeem(ClearedRedemptionRequest {
            authorization_id: authorization_id(70),
            purpose_id: PurposeId(70),
            purpose: RedemptionPurpose::JobBudget,
            nullifiers: vec![nullifier(70)],
            terms: credit_terms,
            units: 10,
            accepted_at: 1,
            transition_time: authenticated_transition_time_at(60, 1),
            lifecycle: lifecycle(100),
            beneficiary: BeneficiaryId(70),
        })
        .expect("three redemption records reach the limit");
    assert_eq!(economy.retained_state_usage().records(), 8);

    let request = JobSettlementRequest {
        purpose_id: PurposeId(70),
        useful_service: 5,
        overhead: 1,
        earned: 3,
        refund: 4,
        burn: 3,
        issuance_ratio: IssuanceRatio::new(1, 2).expect("ratio"),
        earned_permit_id: Some(PermitId(70)),
        refund_permit_id: Some(PermitId(71)),
        earned_beneficiary: BeneficiaryId(700),
        refund_beneficiary: BeneficiaryId(70),
    };
    let authorization = economic_authorization(30_070, 105);
    let verifier = CountingEconomicVerifier::default();
    let before = economy.clone();
    assert_eq!(
        economy
            .settle_job_authorized(request, &authorization, &verifier)
            .expect_err("state limit is checked before outcome proof"),
        AccountingError::RetainedStateRecordLimitExceeded {
            attempted: 14,
            maximum: 8,
        }
    );
    assert_eq!(verifier.transition_calls.get(), 0);
    assert_eq!(economy, before);
    economy.validate().expect("rejection is atomic");
}

#[test]
fn job_outcome_authority_rejects_bad_phase_backdate_and_forgery_atomically() {
    let (mut economy, _, request) = reviewed_job_fixture();
    for (time, expected) in [
        (
            104,
            AccountingError::TransitionBeforeSettlementPhase {
                transition_at: 104,
                settlement_starts_at: 105,
            },
        ),
        (
            107,
            AccountingError::TransitionOutsideSettlementPhase {
                transition_at: 107,
                settlement_ends_at: 107,
            },
        ),
    ] {
        let before = economy.clone();
        assert_eq!(
            economy
                .settle_job_authorized(
                    request.clone(),
                    &economic_authorization(70_000 + u128::from(time), time),
                    &TestEconomicVerifier,
                )
                .expect_err("phase boundary must reject"),
            expected
        );
        assert_eq!(economy, before);
    }

    let before_backdate = economy.clone();
    assert_eq!(
        economy
            .settle_job_authorized(
                request.clone(),
                &economic_authorization(70_050, 59),
                &TestEconomicVerifier,
            )
            .expect_err("authenticated clock cannot roll back"),
        AccountingError::AuthenticatedTimeRollback {
            supplied: 59,
            current: 60,
        }
    );
    assert_eq!(economy, before_backdate);

    let mut forged = economic_authorization(70_100, 105);
    forged.authority_epoch = 2;
    forged.evidence = b"forged".to_vec();
    let before_forgery = economy.clone();
    assert_eq!(
        economy
            .settle_job_authorized(request.clone(), &forged, &TestEconomicVerifier)
            .expect_err("raw outcome data cannot mint"),
        AccountingError::InvalidEconomicTransitionAuthorization
    );
    assert_eq!(economy, before_forgery);
}

#[test]
fn job_outcome_authority_is_global_one_use_epoch_fenced_and_retry_safe() {
    let (mut economy, credit_terms, request) = reviewed_job_fixture();
    let outcome_id = digest_bytes(70_100);
    let mut valid = economic_authorization(70_100, 105);
    valid.authority_epoch = 2;
    let receipt = economy
        .settle_job_authorized(request.clone(), &valid, &TestEconomicVerifier)
        .expect("reviewed outcome");
    assert!(economy.is_economic_transition_authorization_used(outcome_id));
    assert_eq!(
        economy.authenticated_time_watermark(),
        Some(wobbegong_federation_economics::AuthenticatedTimeWatermark {
            unix_seconds: 105,
            authority_epoch: 2,
        })
    );

    let mut harmless_retry = valid;
    harmless_retry.evidence = b"not reverified on exact applied retry".to_vec();
    assert_eq!(
        economy
            .settle_job_authorized(request.clone(), &harmless_retry, &TestEconomicVerifier)
            .expect("exact retry"),
        receipt
    );
    let mut changed = request;
    changed.earned -= 1;
    changed.burn += 1;
    assert_eq!(
        economy
            .settle_job_authorized(
                changed,
                &economic_authorization(70_100, 105),
                &TestEconomicVerifier,
            )
            .expect_err("changed replay"),
        AccountingError::ConflictingRetry
    );

    redeem(
        &mut economy,
        72,
        RedemptionPurpose::JobBudget,
        72,
        100,
        &credit_terms,
        200,
    )
    .expect("second job");
    let second_request = JobSettlementRequest {
        purpose_id: PurposeId(72),
        useful_service: 0,
        overhead: 0,
        earned: 0,
        refund: 100,
        burn: 0,
        issuance_ratio: IssuanceRatio::new(1, 2).expect("ratio"),
        earned_permit_id: None,
        refund_permit_id: Some(PermitId(72)),
        earned_beneficiary: BeneficiaryId(720),
        refund_beneficiary: BeneficiaryId(72),
    };
    let mut reused = economic_authorization(70_100, 205);
    reused.authority_epoch = 2;
    let retained = economy.clone();
    assert_eq!(
        economy
            .settle_job_authorized(second_request.clone(), &reused, &TestEconomicVerifier)
            .expect_err("authorization ID is global one-use"),
        AccountingError::EconomicTransitionAuthorizationAlreadyUsed(outcome_id)
    );
    assert_eq!(economy, retained);

    let lower_epoch = economic_authorization(72_000, 205);
    assert_eq!(
        economy
            .settle_job_authorized(second_request, &lower_epoch, &TestEconomicVerifier)
            .expect_err("authority epoch cannot roll back at a newer time"),
        AccountingError::AuthenticatedAuthorityEpochRollback {
            supplied: 1,
            current: 2,
        }
    );
    assert_eq!(economy, retained);
    economy
        .validate()
        .expect("durable claim and watermark survive");
}

fn receipt_to_job_request(purpose_id: PurposeId, ratio: IssuanceRatio) -> JobSettlementRequest {
    JobSettlementRequest {
        purpose_id,
        useful_service: 50,
        overhead: 10,
        earned: 30,
        refund: 40,
        burn: 30,
        issuance_ratio: ratio,
        earned_permit_id: Some(PermitId(10)),
        refund_permit_id: Some(PermitId(11)),
        earned_beneficiary: BeneficiaryId(20),
        refund_beneficiary: BeneficiaryId(10),
    }
}

#[test]
fn exhaustive_small_job_partitions_match_the_equations() {
    let credit_terms = terms("CPU:WASI", 1, 100, 1);
    let ratio = IssuanceRatio::new(1, 2).expect("ratio");
    for total in 1..=7 {
        for useful in 0..=total + 1 {
            for overhead in 0..=2 {
                for earned in 0..=total + 1 {
                    for refund in 0..=total + 1 {
                        for burn in 0..=total + 1 {
                            let mut economy = backed_economy(&credit_terms, total);
                            economy
                                .redeem(ClearedRedemptionRequest {
                                    authorization_id: authorization_id(2),
                                    purpose_id: PurposeId(2),
                                    purpose: RedemptionPurpose::JobBudget,
                                    nullifiers: vec![nullifier(2)],
                                    terms: credit_terms.clone(),
                                    units: total,
                                    accepted_at: 1,
                                    transition_time: authenticated_transition_time(1),
                                    lifecycle: one_tick_settlement_lifecycle(50),
                                    beneficiary: BeneficiaryId(2),
                                })
                                .expect("funding");
                            let before = economy.clone();
                            let request = JobSettlementRequest {
                                purpose_id: PurposeId(2),
                                useful_service: useful,
                                overhead,
                                earned,
                                refund,
                                burn,
                                issuance_ratio: ratio,
                                earned_permit_id: (earned > 0).then_some(PermitId(10)),
                                refund_permit_id: (refund > 0).then_some(PermitId(11)),
                                earned_beneficiary: BeneficiaryId(1),
                                refund_beneficiary: BeneficiaryId(2),
                            };
                            let charged = useful.checked_add(overhead);
                            let valid = charged.is_some_and(|charged| {
                                charged <= total
                                    && earned + refund + burn == total
                                    && refund <= total - charged
                                    && earned <= charged / 2
                                    && earned + refund <= total - (charged - charged / 2)
                            });
                            let result = economy.settle_job(request);
                            assert_eq!(
                                result.is_ok(),
                                valid,
                                "T={total} S={useful} O={overhead} E={earned} R={refund} B={burn}"
                            );
                            if valid {
                                economy.validate().expect("valid transition");
                            } else {
                                assert_eq!(economy, before, "failed transition must be atomic");
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn provider_bond_sources_are_one_use_and_same_class() {
    let gpu = terms("GPU:A100", 1, 1_000, 1);
    let bw = terms("BW:BULK", 1, 1_000, 1);
    let mut economy = backed_economy(&gpu, 300);
    economy
        .issue_backed_genesis(GenesisRequest {
            genesis_id: GenesisId(2),
            permit_id: PermitId(2),
            terms: bw.clone(),
            units: 100,
            backing_units: 100,
            beneficiary: BeneficiaryId(2),
        })
        .expect("second class");
    redeem(
        &mut economy,
        10,
        RedemptionPurpose::ReservationFunding,
        10,
        100,
        &gpu,
        500,
    )
    .expect("funding");
    redeem(
        &mut economy,
        11,
        RedemptionPurpose::ReservationBond,
        11,
        50,
        &bw,
        500,
    )
    .expect("wrong-class bond can exist but cannot cover GPU");

    let request = ReservationRequest {
        reservation_id: ReservationId(1),
        funding_id: PurposeId(10),
        bond_ids: vec![PurposeId(11)],
        capacity_lock_ids: vec![CapacityLockId(1)],
        lifecycle: lifecycle(500),
        minimum_bond_units: 50,
    };
    let before = economy.clone();
    assert_eq!(
        economy
            .create_reservation(request)
            .expect_err("weak class cannot cover GPU"),
        AccountingError::BondClassMismatch
    );
    assert_eq!(economy, before);

    let reserve_request = ReserveBondRequest {
        purpose_id: PurposeId(12),
        reserve_slot: ReserveSlotId(77),
        terms: gpu.clone(),
        units: 50,
        accepted_at: 1,
        lifecycle: lifecycle(500),
        beneficiary: BeneficiaryId(12),
    };
    economy
        .fund_bond_from_reserve(reserve_request.clone())
        .expect("one-use reserve bond");
    assert_eq!(
        economy
            .fund_bond_from_reserve(reserve_request)
            .expect("identical retry"),
        PurposeId(12)
    );
    let before = economy.clone();
    assert!(matches!(
        economy.fund_bond_from_reserve(ReserveBondRequest {
            purpose_id: PurposeId(13),
            reserve_slot: ReserveSlotId(77),
            terms: gpu,
            units: 50,
            accepted_at: 1,
            lifecycle: lifecycle(500),
            beneficiary: BeneficiaryId(13),
        }),
        Err(AccountingError::ReserveSlotAlreadyUsed(ReserveSlotId(77)))
    ));
    assert_eq!(economy, before);
}

#[test]
fn reservation_locks_bonds_and_capacity_once() {
    let credit_terms = terms("STORE:WARM", 1, 1_000, 1);
    let mut economy = backed_economy(&credit_terms, 500);
    redeem(
        &mut economy,
        10,
        RedemptionPurpose::ReservationFunding,
        10,
        100,
        &credit_terms,
        500,
    )
    .expect("funding");
    redeem(
        &mut economy,
        11,
        RedemptionPurpose::ReservationBond,
        11,
        50,
        &credit_terms,
        500,
    )
    .expect("bond");
    let request = ReservationRequest {
        reservation_id: ReservationId(1),
        funding_id: PurposeId(10),
        bond_ids: vec![PurposeId(11)],
        capacity_lock_ids: vec![CapacityLockId(1)],
        lifecycle: lifecycle(500),
        minimum_bond_units: 50,
    };
    economy
        .create_reservation(request.clone())
        .expect("reservation");
    assert_eq!(
        economy
            .create_reservation(request)
            .expect("idempotent retry"),
        ReservationId(1)
    );

    redeem(
        &mut economy,
        12,
        RedemptionPurpose::ReservationFunding,
        12,
        100,
        &credit_terms,
        500,
    )
    .expect("second funding");
    let before = economy.clone();
    assert_eq!(
        economy
            .create_reservation(ReservationRequest {
                reservation_id: ReservationId(2),
                funding_id: PurposeId(12),
                bond_ids: vec![PurposeId(11)],
                capacity_lock_ids: vec![CapacityLockId(2)],
                lifecycle: lifecycle(500),
                minimum_bond_units: 50,
            })
            .expect_err("same bond cannot cover another contract"),
        AccountingError::BondAlreadyAssigned(PurposeId(11))
    );
    assert_eq!(economy, before);
}

#[test]
fn reservation_horizon_and_coverage_rejections_are_atomic() {
    let credit_terms = terms("GPU:L4", 1, 100, 1);
    let mut economy = backed_economy(&credit_terms, 200);
    redeem(
        &mut economy,
        10,
        RedemptionPurpose::ReservationFunding,
        10,
        100,
        &credit_terms,
        80,
    )
    .expect("funding");
    redeem(
        &mut economy,
        11,
        RedemptionPurpose::ReservationBond,
        11,
        20,
        &credit_terms,
        80,
    )
    .expect("bond");
    let before = economy.clone();
    assert!(matches!(
        economy.create_reservation(ReservationRequest {
            reservation_id: ReservationId(1),
            funding_id: PurposeId(10),
            bond_ids: vec![PurposeId(11)],
            capacity_lock_ids: vec![CapacityLockId(1)],
            lifecycle: lifecycle(85),
            minimum_bond_units: 20,
        }),
        Err(AccountingError::LifecycleExceedsHorizon { .. })
    ));
    assert_eq!(economy, before);

    assert!(matches!(
        economy.create_reservation(ReservationRequest {
            reservation_id: ReservationId(2),
            funding_id: PurposeId(10),
            bond_ids: vec![PurposeId(11)],
            capacity_lock_ids: vec![CapacityLockId(2)],
            lifecycle: lifecycle(80),
            minimum_bond_units: 21,
        }),
        Err(AccountingError::InsufficientBondCoverage {
            required: 21,
            provided: 20
        })
    ));
    assert_eq!(economy, before);
}

#[test]
fn reservation_outcome_exactly_conserves_funding_and_bonds() {
    let credit_terms = terms("GPU:A100", 1, 1_000, 1);
    let mut economy = backed_economy(&credit_terms, 500);
    redeem(
        &mut economy,
        10,
        RedemptionPurpose::ReservationFunding,
        10,
        100,
        &credit_terms,
        500,
    )
    .expect("funding");
    redeem(
        &mut economy,
        11,
        RedemptionPurpose::ReservationBond,
        11,
        50,
        &credit_terms,
        500,
    )
    .expect("bond");
    economy
        .create_reservation(ReservationRequest {
            reservation_id: ReservationId(1),
            funding_id: PurposeId(10),
            bond_ids: vec![PurposeId(11)],
            capacity_lock_ids: vec![CapacityLockId(1)],
            lifecycle: lifecycle(500),
            minimum_bond_units: 50,
        })
        .expect("reservation");
    let request = ReservationSettlementRequest {
        reservation_id: ReservationId(1),
        outcome: ReservationOutcome::Defaulted,
        funding: FundingResolution {
            provider_settlement: 20,
            consumer_refund: 80,
            burn: 0,
            settlement_permit_id: Some(PermitId(20)),
            refund_permit_id: Some(PermitId(21)),
            provider_beneficiary: BeneficiaryId(20),
            consumer_beneficiary: BeneficiaryId(10),
        },
        bonds: vec![BondResolution {
            bond_id: PurposeId(11),
            provider_return: 10,
            compensation: 30,
            burn: 10,
            return_permit_id: Some(PermitId(22)),
            compensation_permit_id: Some(PermitId(23)),
            provider_beneficiary: BeneficiaryId(11),
            compensation_beneficiary: BeneficiaryId(23),
        }],
    };
    let receipt = economy
        .settle_reservation(request.clone())
        .expect("exact outcome");
    assert_eq!(receipt.funding_burned, 0);
    assert_eq!(receipt.bond_burned, 10);
    assert_eq!(receipt.output_permits.len(), 4);
    assert_eq!(
        economy
            .settle_reservation(request)
            .expect("idempotent retry"),
        receipt
    );
    let position = economy.position(&credit_terms);
    assert_eq!(position.assets.available, 490);
    assert_eq!(position.assets.reservation_input_locked, 0);
    assert_eq!(position.assets.bond_input_locked, 0);
    assert_eq!(position.liabilities.bearer_or_mint_pending, 490);
    assert_eq!(position.liabilities.reservation_unsettled, 0);
    assert_eq!(position.liabilities.bond_unsettled, 0);
    assert_eq!(position.eligible_liability_backing, 500);
    economy.validate().expect("invariants hold");
}

fn reviewed_reservation_fixture() -> (Economy, ReservationRequest, ReservationSettlementRequest) {
    let credit_terms = terms("STORE:WARM", 1, 1_000, 1);
    let mut economy = backed_economy(&credit_terms, 150);
    redeem(
        &mut economy,
        80,
        RedemptionPurpose::ReservationFunding,
        80,
        100,
        &credit_terms,
        120,
    )
    .expect("funding");
    redeem(
        &mut economy,
        81,
        RedemptionPurpose::ReservationBond,
        81,
        50,
        &credit_terms,
        120,
    )
    .expect("bond");
    let reservation = ReservationRequest {
        reservation_id: ReservationId(80),
        funding_id: PurposeId(80),
        bond_ids: vec![PurposeId(81)],
        capacity_lock_ids: vec![CapacityLockId(80)],
        lifecycle: lifecycle(100),
        minimum_bond_units: 50,
    };
    let settlement = ReservationSettlementRequest {
        reservation_id: ReservationId(80),
        outcome: ReservationOutcome::Cancelled,
        funding: FundingResolution {
            provider_settlement: 0,
            consumer_refund: 100,
            burn: 0,
            settlement_permit_id: None,
            refund_permit_id: Some(PermitId(80)),
            provider_beneficiary: BeneficiaryId(800),
            consumer_beneficiary: BeneficiaryId(80),
        },
        bonds: vec![BondResolution {
            bond_id: PurposeId(81),
            provider_return: 50,
            compensation: 0,
            burn: 0,
            return_permit_id: Some(PermitId(81)),
            compensation_permit_id: None,
            provider_beneficiary: BeneficiaryId(81),
            compensation_beneficiary: BeneficiaryId(80),
        }],
    };
    (economy, reservation, settlement)
}

#[test]
fn reservation_creation_and_outcome_require_fresh_reviewed_phase_authority() {
    let (mut economy, reservation, settlement) = reviewed_reservation_fixture();
    let before_late = economy.clone();
    assert_eq!(
        economy
            .create_reservation_authorized(
                reservation.clone(),
                &economic_authorization(80_000, 100),
                &TestEconomicVerifier,
            )
            .expect_err("admission window end is exclusive"),
        AccountingError::TransitionOutsideWorkWindow {
            transition_at: 100,
            work_or_window_end: 100,
        }
    );
    assert_eq!(economy, before_late);

    let mut forged_creation = economic_authorization(80_000, 99);
    forged_creation.evidence = b"forged".to_vec();
    assert_eq!(
        economy
            .create_reservation_authorized(
                reservation.clone(),
                &forged_creation,
                &TestEconomicVerifier,
            )
            .expect_err("raw lock IDs do not authorize a reservation"),
        AccountingError::InvalidEconomicTransitionAuthorization
    );
    assert_eq!(economy, before_late);

    let creation = economic_authorization(80_000, 99);
    economy
        .create_reservation_authorized(reservation, &creation, &TestEconomicVerifier)
        .expect("reviewed creation");

    for (time, expected) in [
        (
            104,
            AccountingError::TransitionBeforeSettlementPhase {
                transition_at: 104,
                settlement_starts_at: 105,
            },
        ),
        (
            107,
            AccountingError::TransitionOutsideSettlementPhase {
                transition_at: 107,
                settlement_ends_at: 107,
            },
        ),
    ] {
        let before = economy.clone();
        assert_eq!(
            economy
                .settle_reservation_authorized(
                    settlement.clone(),
                    &economic_authorization(81_000 + u128::from(time), time),
                    &TestEconomicVerifier,
                )
                .expect_err("settlement phase is exact and end-exclusive"),
            expected
        );
        assert_eq!(economy, before);
    }

    let mut reused_creation = creation;
    reused_creation.unix_seconds = 105;
    let before_reuse = economy.clone();
    assert_eq!(
        economy
            .settle_reservation_authorized(
                settlement.clone(),
                &reused_creation,
                &TestEconomicVerifier,
            )
            .expect_err("creation authority cannot authorize an outcome"),
        AccountingError::EconomicTransitionAuthorizationAlreadyUsed(digest_bytes(80_000))
    );
    assert_eq!(economy, before_reuse);

    let mut forged_outcome = economic_authorization(82_000, 105);
    forged_outcome.evidence = b"forged".to_vec();
    assert_eq!(
        economy
            .settle_reservation_authorized(
                settlement.clone(),
                &forged_outcome,
                &TestEconomicVerifier,
            )
            .expect_err("raw outcome split cannot produce permits"),
        AccountingError::InvalidEconomicTransitionAuthorization
    );
    assert_eq!(economy, before_reuse);

    economy
        .settle_reservation_authorized(
            settlement,
            &economic_authorization(82_000, 105),
            &TestEconomicVerifier,
        )
        .expect("reviewed terminal outcome");
    assert!(economy.is_economic_transition_authorization_used(digest_bytes(82_000)));
    economy.validate().expect("claims link to both transitions");
}

#[test]
fn nonconserving_reservation_outcome_cannot_partially_commit() {
    let credit_terms = terms("STORE:COLD", 1, 1_000, 1);
    let mut economy = backed_economy(&credit_terms, 200);
    redeem(
        &mut economy,
        10,
        RedemptionPurpose::ReservationFunding,
        10,
        100,
        &credit_terms,
        500,
    )
    .expect("funding");
    redeem(
        &mut economy,
        11,
        RedemptionPurpose::ReservationBond,
        11,
        50,
        &credit_terms,
        500,
    )
    .expect("bond");
    economy
        .create_reservation(ReservationRequest {
            reservation_id: ReservationId(1),
            funding_id: PurposeId(10),
            bond_ids: vec![PurposeId(11)],
            capacity_lock_ids: vec![CapacityLockId(1)],
            lifecycle: lifecycle(500),
            minimum_bond_units: 50,
        })
        .expect("reservation");
    let before = economy.clone();
    let error = economy
        .settle_reservation(ReservationSettlementRequest {
            reservation_id: ReservationId(1),
            outcome: ReservationOutcome::Fulfilled,
            funding: FundingResolution {
                provider_settlement: 100,
                consumer_refund: 1,
                burn: 0,
                settlement_permit_id: Some(PermitId(20)),
                refund_permit_id: Some(PermitId(21)),
                provider_beneficiary: BeneficiaryId(20),
                consumer_beneficiary: BeneficiaryId(10),
            },
            bonds: vec![BondResolution {
                bond_id: PurposeId(11),
                provider_return: 50,
                compensation: 0,
                burn: 0,
                return_permit_id: Some(PermitId(22)),
                compensation_permit_id: None,
                provider_beneficiary: BeneficiaryId(11),
                compensation_beneficiary: BeneficiaryId(23),
            }],
        })
        .expect_err("funding cannot produce 101 from 100");
    assert!(matches!(error, AccountingError::NonConservingSplit { .. }));
    assert_eq!(economy, before);
}

#[test]
fn exhaustive_small_reservation_partitions_conserve_or_reject_atomically() {
    let credit_terms = terms("BW:REALTIME", 1, 100, 1);
    for settlement in 0..=4 {
        for refund in 0..=4 {
            for funding_burn in 0..=4 {
                for bond_return in 0..=3 {
                    for compensation in 0..=3 {
                        for bond_burn in 0..=3 {
                            let mut economy = backed_economy(&credit_terms, 7);
                            economy
                                .redeem(ClearedRedemptionRequest {
                                    authorization_id: authorization_id(10),
                                    purpose_id: PurposeId(10),
                                    purpose: RedemptionPurpose::ReservationFunding,
                                    nullifiers: vec![nullifier(10)],
                                    terms: credit_terms.clone(),
                                    units: 4,
                                    accepted_at: 1,
                                    transition_time: authenticated_transition_time(1),
                                    lifecycle: one_tick_settlement_lifecycle(50),
                                    beneficiary: BeneficiaryId(10),
                                })
                                .expect("funding");
                            economy
                                .redeem(ClearedRedemptionRequest {
                                    authorization_id: authorization_id(11),
                                    purpose_id: PurposeId(11),
                                    purpose: RedemptionPurpose::ReservationBond,
                                    nullifiers: vec![nullifier(11)],
                                    terms: credit_terms.clone(),
                                    units: 3,
                                    accepted_at: 1,
                                    transition_time: authenticated_transition_time(1),
                                    lifecycle: one_tick_settlement_lifecycle(50),
                                    beneficiary: BeneficiaryId(11),
                                })
                                .expect("bond");
                            economy
                                .create_reservation(ReservationRequest {
                                    reservation_id: ReservationId(1),
                                    funding_id: PurposeId(10),
                                    bond_ids: vec![PurposeId(11)],
                                    capacity_lock_ids: vec![CapacityLockId(1)],
                                    lifecycle: one_tick_settlement_lifecycle(50),
                                    minimum_bond_units: 3,
                                })
                                .expect("reservation");
                            let before = economy.clone();
                            let request = ReservationSettlementRequest {
                                reservation_id: ReservationId(1),
                                outcome: ReservationOutcome::Expired,
                                funding: FundingResolution {
                                    provider_settlement: settlement,
                                    consumer_refund: refund,
                                    burn: funding_burn,
                                    settlement_permit_id: (settlement > 0).then_some(PermitId(20)),
                                    refund_permit_id: (refund > 0).then_some(PermitId(21)),
                                    provider_beneficiary: BeneficiaryId(20),
                                    consumer_beneficiary: BeneficiaryId(10),
                                },
                                bonds: vec![BondResolution {
                                    bond_id: PurposeId(11),
                                    provider_return: bond_return,
                                    compensation,
                                    burn: bond_burn,
                                    return_permit_id: (bond_return > 0).then_some(PermitId(22)),
                                    compensation_permit_id: (compensation > 0)
                                        .then_some(PermitId(23)),
                                    provider_beneficiary: BeneficiaryId(11),
                                    compensation_beneficiary: BeneficiaryId(23),
                                }],
                            };
                            let valid = settlement + refund + funding_burn == 4
                                && bond_return + compensation + bond_burn == 3;
                            let result = economy.settle_reservation(request);
                            assert_eq!(
                                result.is_ok(),
                                valid,
                                "funding={settlement}/{refund}/{funding_burn}, bond={bond_return}/{compensation}/{bond_burn}"
                            );
                            if valid {
                                economy.validate().expect("valid transition");
                            } else {
                                assert_eq!(economy, before, "failure must be atomic");
                            }
                        }
                    }
                }
            }
        }
    }
}
