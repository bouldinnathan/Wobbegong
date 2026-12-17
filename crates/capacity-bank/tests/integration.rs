use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use wobbegong_capacity_bank::{
    AuthenticatedEconomicsTime, AuthenticatedUnixTimeWindow, CapacityBankError,
    EconomicsProjection, InstallationNamespace, LedgerStorePhysicalVerifier,
    MintPermitCommitmentVerifier, MintProjectionContext, OutputCommitmentVerifier,
    PhysicalCapacityVerifier, PhysicalProjection, PhysicalProjectionPolicyError,
    PhysicalProjectionRejection, PurposeContext, RelayReservationContext,
    ReviewedPhysicalProjectionPolicy, WorkProjectionContext, canonical_mint_permit_id_source,
    exact_mint_permit_object, exact_purpose_object, exact_relay_projection_object,
    exact_work_projection_object, physical_reservation_claim, project_anchor_final_output_permit,
    project_anchor_final_redemption as project_anchor_final_redemption_with_time,
    project_relay_capacity, project_work_capacity, reject_local_apply_as_external_final,
};
use wobbegong_federation_clearing::{
    AuthorizationId, AuthorizationRecord, AuthorizationView, CanonicalEncode, DestinationId,
    Digest, FederationId, Finality, Horizon, MintKeyId, Nullifier as ClearingNullifier, Purpose,
    RequestId, ResourceClass,
};
use wobbegong_federation_economics::{
    BeneficiaryId, ClearingAuthorizationId, Economy, GenesisBackingAuthorization,
    GenesisBackingVerifier, GenesisId, GenesisRequest, Lifecycle, Nullifier as EconomicNullifier,
    OutputPermit as EconomicOutputPermit, PermitId, PurposeId, RedemptionPurpose,
};
use wobbegong_federation_mint::{
    AuthenticatedTime, BeneficiaryAuthorization, BeneficiaryBinding, BlindedBatch,
    BlindedNoteRequest, CapacityPreflightOutcome, DEFAULT_MAX_RETAINED_MINT_SHARE_RECORDS,
    DEFAULT_MAX_RETAINED_MINT_SHARE_VARIABLE_BYTES, Digest as MintDigest, InsertOutcome, MemberId,
    MintConfig, MintEpoch, MintMember, MintShareRecord, MintTimeFence,
    OutputReason as MintOutputReason, QuorumPolicy, ReviewedMintCryptography, RosterEpoch,
    ShareRecordKey, ShareRepository, ShareRetentionFootprint, ShareRetentionLimits,
    ShareRetentionStatus, ShareRetentionUsage, TimeFenceOutcome,
};
use wobbegong_federation_state_store::{
    ApplyOutcome, CommandKey, ExternalFinality, FederationStateStore, StoreLimits,
};
use wobbegong_relay_pool::{
    AuthenticatedRelayTime, FailureDomainId, OperatorId as RelayOperatorId, PhysicalLinkId,
    PrivacyClass, PrivacyRequirement, QualificationPolicy, RelayControlVerifier, RelayError,
    RelayId, RelayLane, RelayMeasurement, RelayOffer, RelayPool, RelayReservationRequest,
    RelayReservationVerifier, RelayTimePoint, RelayTimeVerifier,
};
use wobbegong_resource_ledger::{
    BandwidthBps, ConcurrencySlots, CpuMillicores, DelegationId, InstallationLimits, LedgerError,
    LedgerSnapshot, LedgerStore, PacketsPerSecond, Reservation, ReservationClass, ReservationId,
    ReservationRequest, ReservationStatus, ResourceVector, TimeWindow,
};
use wobbegong_work_verification::{
    AssignmentParties, AuthenticatedWorkTime, CompatibilityClass, DataPolicy, FundingAuthorization,
    OperatorId, ResourceKind as WorkResourceKind, RunnerId, VerificationPolicy,
    WorkAssignmentRejection, WorkAssignmentVerifier, WorkCoordinator, WorkId, WorkUnitManifest,
};

#[derive(Clone, Copy)]
struct TestVerifier;

struct TestRelayControlVerifier;

struct TestRelayReservationVerifier;

struct TestWorkAssignmentVerifier;

impl RelayTimeVerifier for TestRelayControlVerifier {
    fn verify_relay_time(
        &self,
        _time: &AuthenticatedRelayTime,
        canonical_time: &[u8],
        evidence: &[u8],
    ) -> bool {
        !canonical_time.is_empty() && evidence == b"authenticated-relay-time"
    }
}

impl RelayTimeVerifier for TestRelayReservationVerifier {
    fn verify_relay_time(
        &self,
        _time: &AuthenticatedRelayTime,
        canonical_time: &[u8],
        evidence: &[u8],
    ) -> bool {
        !canonical_time.is_empty() && evidence == b"authenticated-relay-time"
    }
}

impl WorkAssignmentVerifier for TestWorkAssignmentVerifier {
    fn verify_and_consume_assignment(
        &mut self,
        canonical_assignment: &[u8],
        time: &AuthenticatedWorkTime,
    ) -> Result<(), WorkAssignmentRejection> {
        if !canonical_assignment.is_empty()
            && time.unix_ms == 10_300
            && time.authority_epoch == 9
            && time.evidence == b"authenticated-work-admission"
        {
            Ok(())
        } else {
            Err(WorkAssignmentRejection::InvalidProofOrPolicy)
        }
    }
}

impl RelayReservationVerifier for TestRelayReservationVerifier {
    fn verify_reservation_admission(
        &self,
        request: &RelayReservationRequest,
        offer: &RelayOffer,
        admitted_at: RelayTimePoint,
        canonical_admission: &[u8],
        proof: &[u8],
    ) -> bool {
        request.consumer_allocation_commitment == bytes(117)
            && request.offer_id == offer.offer_id
            && admitted_at
                == (RelayTimePoint {
                    unix_ms: 10_200,
                    authority_epoch: 9,
                })
            && !canonical_admission.is_empty()
            && proof == b"authenticated-relay-reservation"
    }
}

impl RelayControlVerifier for TestRelayControlVerifier {
    fn verify_offer_admission(
        &self,
        _offer: &RelayOffer,
        _admitted_at: RelayTimePoint,
        canonical_offer: &[u8],
        proof: &[u8],
    ) -> bool {
        !canonical_offer.is_empty() && proof == b"authenticated-relay-control"
    }

    fn verify_observer_measurement(
        &self,
        _offer: &RelayOffer,
        _measurement: &RelayMeasurement,
        _authenticated_at: RelayTimePoint,
        canonical_measurement: &[u8],
        proof: &[u8],
    ) -> bool {
        !canonical_measurement.is_empty() && proof == b"authenticated-relay-control"
    }
}

impl OutputCommitmentVerifier for TestVerifier {
    fn verify_anchor_final_authorization(
        &self,
        canonical_authorization_record: &[u8],
        finality_evidence: &[u8],
    ) -> bool {
        finality_evidence == test_digest(b"clearing-anchor-final", canonical_authorization_record)
    }

    fn verify_output_commitment(
        &self,
        expected_commitment: &[u8; 32],
        canonical_exact_purpose_object: &[u8],
    ) -> bool {
        expected_commitment == &test_digest(b"purpose", canonical_exact_purpose_object)
    }

    fn verify_authenticated_economics_time(
        &self,
        canonical_authorization_record: &[u8],
        canonical_exact_purpose_object: &[u8],
        time: &AuthenticatedEconomicsTime,
    ) -> Option<[u8; 32]> {
        let expected = economics_time_evidence(
            canonical_authorization_record,
            canonical_exact_purpose_object,
            time.unix_seconds,
            time.authority_epoch,
        );
        (time.evidence == expected).then(|| {
            let mut message = expected;
            message.extend_from_slice(canonical_authorization_record);
            message.extend_from_slice(canonical_exact_purpose_object);
            test_digest(b"economics-time-commitment", &message)
        })
    }
}

impl MintPermitCommitmentVerifier for TestVerifier {
    fn derive_mint_permit_id(&self, canonical_economic_source: &[u8]) -> Option<[u8; 32]> {
        Some(test_digest(b"mint-source-id", canonical_economic_source))
    }

    fn verify_upstream_anchor_finality(
        &self,
        economic_permit: &EconomicOutputPermit,
        anchor_finality_evidence: &[u8],
    ) -> bool {
        economic_permit.permit_id.0 != 0 && anchor_finality_evidence == [116; 32]
    }

    fn verify_liability_retirement_horizon(
        &self,
        economic_permit: &EconomicOutputPermit,
        retirement_not_before: u64,
    ) -> bool {
        economic_permit.terms.expiry.checked_add(100) == Some(retirement_not_before)
    }

    fn verify_exact_mint_permit(
        &self,
        canonical_exact_mint_permit: &[u8],
        proof: &[u8],
    ) -> Option<[u8; 32]> {
        (proof == test_digest(b"mint-projection", canonical_exact_mint_permit))
            .then(|| test_digest(b"mint-projection-claim", canonical_exact_mint_permit))
    }
}

impl GenesisBackingVerifier for TestVerifier {
    fn verify_genesis_backing(
        &self,
        canonical_backing_claim: &[u8],
        evidence: &[u8],
    ) -> Option<[u8; 32]> {
        (evidence == b"reviewed-capacity-test-backing")
            .then(|| test_digest(b"genesis-backing", canonical_backing_claim))
    }
}

fn genesis_backing_authorization(genesis_id: GenesisId) -> GenesisBackingAuthorization {
    GenesisBackingAuthorization {
        backing_source_id: test_digest(b"genesis-source", &genesis_id.0.to_be_bytes()),
        evidence: b"reviewed-capacity-test-backing".to_vec(),
    }
}

fn test_digest(domain: &[u8], message: &[u8]) -> [u8; 32] {
    fn mix(mut state: u64, bytes: &[u8]) -> u64 {
        for byte in bytes {
            state ^= u64::from(*byte);
            state = state.wrapping_mul(0x0000_0100_0000_01b3);
            state ^= state.rotate_left(19);
        }
        state
    }
    let mut output = [0u8; 32];
    let mut state = mix(0xcbf2_9ce4_8422_2325, domain);
    state = mix(state, message);
    for (lane, chunk) in output.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        let lane = u64::try_from(lane).unwrap();
        state = mix(state ^ lane.wrapping_mul(0x9e37_79b9_7f4a_7c15), message);
        chunk.copy_from_slice(&state.to_be_bytes());
    }
    output
}

fn bytes(value: u8) -> [u8; 32] {
    let mut result = [value; 32];
    result[0] = value.wrapping_add(101);
    result[31] = value.wrapping_add(203);
    result
}

static NEXT_TEST_DIRECTORY: AtomicU64 = AtomicU64::new(1);

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new(label: &str) -> Self {
        let sequence = NEXT_TEST_DIRECTORY.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "wobbegong-capacity-bank-{label}-{}-{sequence}",
            std::process::id()
        ));
        std::fs::create_dir(&path).unwrap();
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

fn lifecycle() -> Lifecycle {
    Lifecycle {
        work_or_window_end: 920,
        evidence: 10,
        appeal: 10,
        settlement: 10,
        output_mint_delivery: 10,
        safety: 10,
    }
}

fn context(id: u128) -> PurposeContext {
    PurposeContext {
        purpose_id: PurposeId(id),
        lifecycle: lifecycle(),
        beneficiary: BeneficiaryId(id + 1_000),
    }
}

fn authorization(purpose: Purpose, finality: Finality) -> AuthorizationView {
    AuthorizationView {
        record: AuthorizationRecord {
            authorization_id: AuthorizationId(bytes(1)),
            request_id: RequestId(bytes(2)),
            nullifiers: vec![ClearingNullifier(bytes(10)), ClearingNullifier(bytes(11))],
            amount: 25,
            accepted_at: 900,
            accepted_authority_epoch: 1,
            accepted_time_evidence_commitment: Digest(bytes(7)),
            horizon: Horizon {
                canonical_version: 1,
                federation_id: FederationId(bytes(3)),
                mint_key_id: MintKeyId(bytes(4)),
                token_epoch: 5,
                resource_class: ResourceClass::Store {
                    quality: "durable.standard".into(),
                },
                vintage: 800,
                expiry: 1_000,
                backing_policy_generation: 23,
                backing_horizon: 980,
                shared_issuance_context: Digest(bytes(5)),
            },
            purpose,
            output_commitment: Digest::ZERO,
            destination: DestinationId("member-a/purpose/42".into()),
            response_key_commitment: Digest(bytes(6)),
            transition_sequence: 7,
        },
        finality,
    }
}

fn commit_view(view: &mut AuthorizationView, purpose_context: PurposeContext) {
    let object = exact_purpose_object(view, purpose_context).unwrap();
    view.record.output_commitment =
        Digest(test_digest(b"purpose", &object.canonical_bytes().unwrap()));
}

fn clearing_finality_evidence(view: &AuthorizationView) -> Vec<u8> {
    test_digest(b"clearing-anchor-final", &view.record.canonical_bytes()).to_vec()
}

fn economics_time_evidence(
    authorization: &[u8],
    exact_purpose: &[u8],
    unix_seconds: u64,
    authority_epoch: u64,
) -> Vec<u8> {
    let mut message = Vec::with_capacity(authorization.len() + exact_purpose.len() + 16);
    message.extend_from_slice(authorization);
    message.extend_from_slice(exact_purpose);
    message.extend_from_slice(&unix_seconds.to_be_bytes());
    message.extend_from_slice(&authority_epoch.to_be_bytes());
    test_digest(b"economics-current-time", &message).to_vec()
}

fn authenticated_economics_time(
    view: &AuthorizationView,
    purpose_context: PurposeContext,
    unix_seconds: u64,
    authority_epoch: u64,
) -> AuthenticatedEconomicsTime {
    let exact = exact_purpose_object(view, purpose_context)
        .and_then(|object| object.canonical_bytes())
        .unwrap_or_default();
    let authorization = view.record.canonical_bytes();
    AuthenticatedEconomicsTime {
        unix_seconds,
        authority_epoch,
        evidence: economics_time_evidence(&authorization, &exact, unix_seconds, authority_epoch),
    }
}

fn project_anchor_final_redemption(
    view: &AuthorizationView,
    purpose_context: PurposeContext,
    finality_evidence: &[u8],
    verifier: TestVerifier,
) -> Result<EconomicsProjection, CapacityBankError> {
    let time = authenticated_economics_time(view, purpose_context, 901, 1);
    project_anchor_final_redemption_with_time(
        view,
        purpose_context,
        finality_evidence,
        &time,
        &verifier,
    )
}

fn project_with_test_finality(
    view: &AuthorizationView,
    purpose_context: PurposeContext,
) -> Result<EconomicsProjection, CapacityBankError> {
    project_anchor_final_redemption(
        view,
        purpose_context,
        &clearing_finality_evidence(view),
        TestVerifier,
    )
}

#[test]
fn anchor_final_projection_preserves_full_width_values_and_redeems_economically() {
    let purpose_context = context(100);
    let mut view = authorization(Purpose::ReservationBond, Finality::AnchorFinal);
    commit_view(&mut view, purpose_context);
    let projection = project_with_test_finality(&view, purpose_context).unwrap();

    assert_eq!(
        projection.request.authorization_id,
        ClearingAuthorizationId::new(bytes(1))
    );
    assert_eq!(
        projection.request.nullifiers,
        vec![
            EconomicNullifier::new(bytes(10)),
            EconomicNullifier::new(bytes(11))
        ]
    );
    assert_eq!(projection.request.units, 25);
    assert_eq!(
        projection.request.purpose,
        RedemptionPurpose::ReservationBond
    );
    assert_eq!(projection.request.terms.backing_policy_generation, 23);
    assert_eq!(projection.request.terms.backing_horizon, 980);
    assert_eq!(projection.request.terms.terminal_horizon(), 980);
    assert_eq!(
        projection.request.terms.federation_id,
        hex::encode(bytes(3))
    );
    assert_eq!(projection.request.terms.mint_key_id, hex::encode(bytes(4)));
    assert_ne!(projection.canonical_command.len(), 0);

    let mut economy = Economy::new();
    let genesis: EconomicOutputPermit = economy
        .issue_backed_genesis_authorized(
            GenesisRequest {
                genesis_id: GenesisId(1),
                permit_id: PermitId(1),
                terms: projection.request.terms.clone(),
                units: projection.request.units,
                backing_units: projection.request.units,
                beneficiary: purpose_context.beneficiary,
            },
            &genesis_backing_authorization(GenesisId(1)),
            &TestVerifier,
        )
        .unwrap();
    assert_eq!(genesis.units, 25);
    assert_eq!(
        economy.redeem(projection.request.clone()).unwrap(),
        purpose_context.purpose_id
    );
    assert!(economy.is_authorization_consumed(ClearingAuthorizationId::new(bytes(1))));
    assert!(economy.is_nullifier_spent(EconomicNullifier::new(bytes(10))));
    economy.validate().unwrap();

    // The local accounting transition is deliberately not promoted to external
    // finality by this adapter.
    assert_eq!(
        reject_local_apply_as_external_final(),
        Err(CapacityBankError::ExternalFinalityRequiresCompositeAnchor)
    );
}

#[test]
fn economics_import_uses_clearing_acceptance_and_authenticated_current_time() {
    let purpose_context = context(125);
    let mut view = authorization(Purpose::JobBudget, Finality::AnchorFinal);
    commit_view(&mut view, purpose_context);
    let finality = clearing_finality_evidence(&view);
    let retained = view.clone();

    let before_acceptance = authenticated_economics_time(&view, purpose_context, 899, 1);
    assert_eq!(
        project_anchor_final_redemption_with_time(
            &view,
            purpose_context,
            &finality,
            &before_acceptance,
            &TestVerifier,
        ),
        Err(CapacityBankError::EconomicsTransitionPredatesAcceptance)
    );
    assert_eq!(view, retained);

    let mut newer_acceptance_epoch = view.clone();
    newer_acceptance_epoch.record.accepted_authority_epoch = 2;
    newer_acceptance_epoch
        .record
        .accepted_time_evidence_commitment = Digest(bytes(8));
    let older_epoch_time =
        authenticated_economics_time(&newer_acceptance_epoch, purpose_context, 901, 1);
    assert_eq!(
        project_anchor_final_redemption_with_time(
            &newer_acceptance_epoch,
            purpose_context,
            &clearing_finality_evidence(&newer_acceptance_epoch),
            &older_epoch_time,
            &TestVerifier,
        ),
        Err(CapacityBankError::EconomicsAuthorityEpochPredatesAcceptance)
    );

    let at_work_end = authenticated_economics_time(&view, purpose_context, 920, 1);
    assert_eq!(
        project_anchor_final_redemption_with_time(
            &view,
            purpose_context,
            &finality,
            &at_work_end,
            &TestVerifier,
        ),
        Err(CapacityBankError::EconomicsTransitionOutsideWorkWindow)
    );

    let at_source_horizon = authenticated_economics_time(&view, purpose_context, 980, 1);
    assert_eq!(
        project_anchor_final_redemption_with_time(
            &view,
            purpose_context,
            &finality,
            &at_source_horizon,
            &TestVerifier,
        ),
        Err(CapacityBankError::EconomicsTransitionOutsideSourceHorizon)
    );

    let mut forged = authenticated_economics_time(&view, purpose_context, 901, 1);
    forged.evidence[0] ^= 1;
    assert_eq!(
        project_anchor_final_redemption_with_time(
            &view,
            purpose_context,
            &finality,
            &forged,
            &TestVerifier,
        ),
        Err(CapacityBankError::AuthenticatedEconomicsTimeMismatch)
    );

    let malformed = AuthenticatedEconomicsTime {
        unix_seconds: 901,
        authority_epoch: 1,
        evidence: Vec::new(),
    };
    assert_eq!(
        project_anchor_final_redemption_with_time(
            &view,
            purpose_context,
            &finality,
            &malformed,
            &TestVerifier,
        ),
        Err(CapacityBankError::InvalidAuthenticatedEconomicsTime)
    );

    let valid = authenticated_economics_time(&view, purpose_context, 901, 7);
    let projected = project_anchor_final_redemption_with_time(
        &view,
        purpose_context,
        &finality,
        &valid,
        &TestVerifier,
    )
    .expect("fresh reviewed time");
    assert_eq!(projected.request.accepted_at, view.record.accepted_at);
    assert_eq!(projected.request.transition_time.unix_seconds, 901);
    assert_eq!(projected.request.transition_time.authority_epoch, 7);
    assert_ne!(
        projected.request.transition_time.evidence_commitment,
        [0; 32]
    );
    assert_eq!(view, retained);
}

#[test]
fn canonical_economics_command_is_exactly_replayed_by_composite_state_store() {
    let purpose_context = context(150);
    let mut view = authorization(Purpose::JobBudget, Finality::AnchorFinal);
    commit_view(&mut view, purpose_context);
    let projection = project_with_test_finality(&view, purpose_context).unwrap();
    let directory = TestDirectory::new("composite-state");
    let command_limit = u32::try_from(projection.canonical_command.len() + 128).unwrap();
    let mut store = FederationStateStore::create(
        directory.path(),
        StoreLimits {
            max_command_bytes: command_limit,
            max_commands: 8,
            max_total_command_bytes: u64::from(command_limit) * 8,
        },
    )
    .unwrap();
    let key = CommandKey::new(view.record.authorization_id.0);
    let mut applications = 0_u8;
    let first = store
        .apply(key, &projection.canonical_command, |stored| {
            applications += 1;
            assert_eq!(stored.key().as_bytes(), &view.record.authorization_id.0);
            assert_eq!(stored.canonical_bytes(), projection.canonical_command);
            Ok::<_, &'static str>(projection.request.authorization_id)
        })
        .unwrap();
    let ApplyOutcome::LocallyApplied { value, receipt } = first else {
        panic!("first composite application must execute");
    };
    assert_eq!(value, ClearingAuthorizationId::new(bytes(1)));
    assert_eq!(receipt.key.as_bytes(), &bytes(1));
    assert_eq!(
        receipt.external_finality,
        ExternalFinality::RequiresFullStateAnchorFinality
    );

    let replay = store
        .apply(
            key,
            &projection.canonical_command,
            |_| -> Result<ClearingAuthorizationId, &'static str> {
                panic!("exact durable retry must not execute economics twice")
            },
        )
        .unwrap();
    let ApplyOutcome::ExactReplay { receipt } = replay else {
        panic!("second composite application must be exact replay");
    };
    assert_eq!(applications, 1);
    assert_eq!(receipt.key.as_bytes(), &view.record.authorization_id.0);
    assert_eq!(
        receipt.external_finality,
        ExternalFinality::RequiresFullStateAnchorFinality
    );
    drop(store);

    let mut reopened = FederationStateStore::open_existing(
        directory.path(),
        StoreLimits {
            max_command_bytes: command_limit,
            max_commands: 8,
            max_total_command_bytes: u64::from(command_limit) * 8,
        },
    )
    .unwrap();
    assert!(reopened.replay_required());
    let mut rebuilt = Vec::new();
    let report = reopened
        .replay_all(|stored| {
            rebuilt.push((stored.key(), stored.canonical_bytes().to_vec()));
            Ok::<_, &'static str>(())
        })
        .unwrap();
    assert_eq!(report.previously_applied_replayed, 1);
    assert_eq!(report.pending_recovered, 0);
    assert_eq!(rebuilt, vec![(key, projection.canonical_command.clone())]);
    let retried = reopened
        .apply(
            key,
            &projection.canonical_command,
            |_| -> Result<(), &'static str> {
                panic!("recovered exact retry must not apply economics again")
            },
        )
        .unwrap();
    let ApplyOutcome::ExactReplay {
        receipt: recovered_receipt,
    } = retried
    else {
        panic!("recovered command must remain an exact retry");
    };
    assert_eq!(recovered_receipt, receipt);
}

#[test]
fn every_clearing_purpose_maps_exactly_including_reservation_bond() {
    for (index, (clearing, economic)) in [
        (Purpose::JobBudget, RedemptionPurpose::JobBudget),
        (Purpose::ExchangeInput, RedemptionPurpose::ExchangeInput),
        (
            Purpose::ReservationFunding,
            RedemptionPurpose::ReservationFunding,
        ),
        (Purpose::ReservationBond, RedemptionPurpose::ReservationBond),
    ]
    .into_iter()
    .enumerate()
    {
        let purpose_context = context(200 + index as u128);
        let mut view = authorization(clearing, Finality::AnchorFinal);
        commit_view(&mut view, purpose_context);
        let projected = project_with_test_finality(&view, purpose_context).unwrap();
        assert_eq!(projected.request.purpose, economic);
        assert_eq!(projected.exact_purpose.purpose, clearing);
    }
}

#[test]
fn provisional_or_commitment_mismatched_authorizations_fail_closed() {
    let purpose_context = context(300);
    let mut provisional = authorization(Purpose::JobBudget, Finality::Provisional);
    commit_view(&mut provisional, purpose_context);
    assert_eq!(
        project_anchor_final_redemption(
            &provisional,
            purpose_context,
            &clearing_finality_evidence(&provisional),
            TestVerifier
        ),
        Err(CapacityBankError::ProvisionalAuthorization)
    );

    let mut final_view = provisional.clone();
    final_view.finality = Finality::AnchorFinal;
    assert_eq!(
        project_anchor_final_redemption(&final_view, purpose_context, &[], TestVerifier),
        Err(CapacityBankError::InvalidAuthorizationFinalityEvidence)
    );
    assert_eq!(
        project_anchor_final_redemption(&final_view, purpose_context, &[1; 32], TestVerifier),
        Err(CapacityBankError::AuthorizationFinalityMismatch)
    );
    let changed_context = PurposeContext {
        beneficiary: BeneficiaryId(purpose_context.beneficiary.0 + 1),
        ..purpose_context
    };
    assert_eq!(
        project_with_test_finality(&final_view, changed_context),
        Err(CapacityBankError::OutputCommitmentMismatch)
    );

    for mutate in [
        |view: &mut AuthorizationView| view.record.amount += 1,
        |view: &mut AuthorizationView| view.record.horizon.backing_policy_generation += 1,
        |view: &mut AuthorizationView| view.record.horizon.backing_horizon += 1,
        |view: &mut AuthorizationView| view.record.nullifiers[1].0[17] ^= 1,
    ] {
        let mut tampered = final_view.clone();
        mutate(&mut tampered);
        assert_eq!(
            project_with_test_finality(&tampered, purpose_context),
            Err(CapacityBankError::OutputCommitmentMismatch)
        );
    }

    let mut duplicates = final_view;
    duplicates.record.nullifiers[1] = duplicates.record.nullifiers[0];
    assert!(matches!(
        project_with_test_finality(&duplicates, purpose_context),
        Err(CapacityBankError::InvalidAuthorization(_))
    ));
}

#[test]
fn typed_resource_encoding_is_unambiguous() {
    let purpose_context = context(400);
    let mut first = authorization(Purpose::JobBudget, Finality::AnchorFinal);
    first.record.horizon.resource_class = ResourceClass::Bandwidth {
        lane: "a:b".into(),
        slo: "c".into(),
    };
    commit_view(&mut first, purpose_context);
    let first = project_with_test_finality(&first, purpose_context).unwrap();

    let mut second = authorization(Purpose::JobBudget, Finality::AnchorFinal);
    second.record.horizon.resource_class = ResourceClass::Bandwidth {
        lane: "a".into(),
        slo: "b:c".into(),
    };
    commit_view(&mut second, purpose_context);
    let second = project_with_test_finality(&second, purpose_context).unwrap();
    assert_ne!(
        first.request.terms.resource_class,
        second.request.terms.resource_class
    );
}

fn resource_snapshot(class: ReservationClass, resources: ResourceVector) -> LedgerSnapshot {
    let reservation = Reservation {
        id: ReservationId(7),
        idempotency_key: "capacity-bank/test/7".into(),
        owner: "provider-a".into(),
        class,
        window: TimeWindow::new(250, 500).unwrap(),
        resources,
        status: ReservationStatus::Active,
        delegation_id: None,
        delegation_claim_generation: None,
        created_generation: 2,
        terminal_generation: None,
    };
    LedgerSnapshot {
        generation: 3,
        limits: InstallationLimits {
            capacity: resources,
            protected_headroom: ResourceVector::ZERO,
        },
        reconciliation_required: false,
        reservations: BTreeMap::from([(reservation.id, reservation)]),
    }
}

fn unix_window() -> AuthenticatedUnixTimeWindow {
    AuthenticatedUnixTimeWindow::new(10_250, 10_500, b"clock-conversion/valid/v1".to_vec()).unwrap()
}

fn relay_time(unix_ms: u64) -> AuthenticatedRelayTime {
    AuthenticatedRelayTime::new(unix_ms, 9, b"authenticated-relay-time".to_vec()).unwrap()
}

fn relay_context(reservation_id: u128) -> RelayReservationContext {
    RelayReservationContext {
        reservation_id: RelayId::new(reservation_id).unwrap(),
        consumer_allocation_id: RelayId::new(reservation_id + 1).unwrap(),
        lane: RelayLane::Event,
        privacy: PrivacyRequirement::AnonymityOnly,
        admission_time_ms: 10_200,
        admission_time_authority_epoch: 9,
        consumer_allocation_commitment: bytes(117),
        consumer_allocation_terminal_horizon_ms: 10_600,
        consumer_allocation_finality_evidence: vec![119; 32],
    }
}

fn work_context(
    assignment_id: WorkId,
    manifest: WorkUnitManifest,
    funding: FundingAuthorization,
    parties: AssignmentParties,
) -> WorkProjectionContext {
    WorkProjectionContext {
        assignment_id,
        manifest,
        funding,
        parties,
        admission_time: AuthenticatedWorkTime::new(
            10_300,
            9,
            b"authenticated-work-admission".to_vec(),
        )
        .unwrap(),
        funding_finality_evidence: vec![118; 32],
    }
}

fn sample_work_context(
    provider: OperatorId,
    compatibility: CompatibilityClass,
) -> WorkProjectionContext {
    let requester = work_operator(21);
    work_context(
        WorkId::new(3).unwrap(),
        WorkUnitManifest {
            manifest_id: WorkId::new(1).unwrap(),
            requester,
            runner: RunnerId::new("runner/cpu/v1").unwrap(),
            resource: WorkResourceKind::Cpu,
            compatibility,
            issuance_ceiling: 100,
            deadline_ms: 10_400,
            max_copies: 1,
            input_commitment: bytes(40),
            output_schema_commitment: bytes(41),
            data_policy: DataPolicy::PublicNonSensitive,
            verification: VerificationPolicy {
                roster: (30..38).map(work_operator).collect(),
                quorum: 5,
                max_byzantine: 1,
                max_unavailable: 1,
                comparator: "exact/v1",
            },
        },
        FundingAuthorization {
            budget_id: WorkId::new(2).unwrap(),
            requester,
            resource: WorkResourceKind::Cpu,
            compatibility,
            max_units: 100,
            terminal_horizon_ms: 10_600,
            anchor_final: true,
        },
        AssignmentParties {
            scheduler: work_operator(22),
            provider,
            beneficiary: work_operator(23),
        },
    )
}

#[derive(Default)]
struct TestPhysicalVerifier {
    live_claims: BTreeMap<(InstallationNamespace, ReservationId), Vec<u8>>,
    consumed: BTreeMap<(InstallationNamespace, ReservationId), Vec<u8>>,
    live_offer: Option<RelayOffer>,
}

impl TestPhysicalVerifier {
    fn new(snapshot: &LedgerSnapshot, namespace: InstallationNamespace) -> Self {
        let claim = physical_reservation_claim(snapshot, ReservationId(7), namespace).unwrap();
        Self {
            live_claims: BTreeMap::from([(
                (namespace, ReservationId(7)),
                claim.canonical_bytes().unwrap(),
            )]),
            consumed: BTreeMap::new(),
            live_offer: None,
        }
    }

    fn with_offer(
        snapshot: &LedgerSnapshot,
        namespace: InstallationNamespace,
        offer: RelayOffer,
    ) -> Self {
        Self {
            live_offer: Some(offer),
            ..Self::new(snapshot, namespace)
        }
    }

    fn mark_not_live(&mut self, namespace: InstallationNamespace, id: ReservationId) {
        self.live_claims.remove(&(namespace, id));
    }
}

impl PhysicalCapacityVerifier for TestPhysicalVerifier {
    fn verify_and_consume_projection(
        &mut self,
        projection: PhysicalProjection<'_>,
        canonical: &[u8],
        proof: &[u8],
    ) -> Result<(), PhysicalProjectionRejection> {
        let recomputed = match projection {
            PhysicalProjection::Work(exact) => exact.canonical_bytes(),
            PhysicalProjection::Relay(exact) => exact.canonical_bytes(),
        }
        .map_err(|_| PhysicalProjectionRejection::InvalidProofOrPolicy)?;
        if recomputed != canonical
            || projection.target_window().conversion_evidence() != b"clock-conversion/valid/v1"
            || proof != test_digest(b"physical-role", canonical)
        {
            return Err(PhysicalProjectionRejection::InvalidProofOrPolicy);
        }
        match projection {
            PhysicalProjection::Work(exact)
                if exact.context.funding_finality_evidence != [118; 32]
                    || exact.claim.owner != "provider-a"
                    || exact.context.parties.provider != work_operator(20) =>
            {
                return Err(PhysicalProjectionRejection::InvalidProofOrPolicy);
            }
            PhysicalProjection::Relay(exact)
                if exact.context.consumer_allocation_finality_evidence != [119; 32]
                    || exact.context.consumer_allocation_commitment != bytes(117)
                    || self.live_offer.as_ref() != Some(&exact.offer) =>
            {
                return Err(PhysicalProjectionRejection::InvalidProofOrPolicy);
            }
            _ => {}
        }

        let claim = projection.claim();
        let key = (claim.installation_namespace, claim.reservation_id);
        if let Some(existing) = self.consumed.get(&key) {
            return if existing == canonical {
                Ok(())
            } else {
                Err(PhysicalProjectionRejection::AlreadyConsumed)
            };
        }
        let live = self
            .live_claims
            .get(&key)
            .ok_or(PhysicalProjectionRejection::RootNotLive)?;
        if live != &claim.canonical_bytes().unwrap() {
            return Err(PhysicalProjectionRejection::RootNotLive);
        }
        self.consumed.insert(key, canonical.to_vec());
        Ok(())
    }
}

struct TestStorePolicy;

impl ReviewedPhysicalProjectionPolicy for TestStorePolicy {
    fn verify_and_commit_projection(
        &mut self,
        projection: PhysicalProjection<'_>,
        canonical: &[u8],
        proof: &[u8],
    ) -> Result<DelegationId, PhysicalProjectionPolicyError> {
        let recomputed = match projection {
            PhysicalProjection::Work(exact) => exact.canonical_bytes(),
            PhysicalProjection::Relay(exact) => exact.canonical_bytes(),
        }
        .map_err(|_| PhysicalProjectionPolicyError::InvalidProofOrPolicy)?;
        let role_is_authorized = match projection {
            PhysicalProjection::Work(exact) => {
                exact.claim.owner == "provider-a"
                    && exact.context.parties.provider == work_operator(20)
                    && exact.context.funding_finality_evidence == [118; 32]
            }
            PhysicalProjection::Relay(exact) => {
                exact.context.consumer_allocation_commitment == bytes(117)
                    && exact.context.consumer_allocation_finality_evidence == [119; 32]
                    && exact.offer.operator == RelayOperatorId::from_digest(bytes(70)).unwrap()
                    && exact.offer.physical_link == PhysicalLinkId::from_digest(bytes(71)).unwrap()
            }
        };
        if recomputed != canonical
            || !role_is_authorized
            || projection.target_window().conversion_evidence() != b"clock-conversion/valid/v1"
            || proof != test_digest(b"physical-role", canonical)
        {
            return Err(PhysicalProjectionPolicyError::InvalidProofOrPolicy);
        }
        DelegationId::new(test_digest(b"root-delegation", canonical))
            .ok_or(PhysicalProjectionPolicyError::InvalidProofOrPolicy)
    }
}

fn work_projection_proof(
    snapshot: &LedgerSnapshot,
    namespace: InstallationNamespace,
    context: WorkProjectionContext,
    target_window: AuthenticatedUnixTimeWindow,
) -> Vec<u8> {
    let exact = exact_work_projection_object(
        snapshot,
        ReservationId(7),
        namespace,
        context,
        target_window,
    )
    .unwrap();
    test_digest(b"physical-role", &exact.canonical_bytes().unwrap()).to_vec()
}

fn relay_projection_proof(
    snapshot: &LedgerSnapshot,
    namespace: InstallationNamespace,
    offer: RelayOffer,
    context: RelayReservationContext,
    target_window: AuthenticatedUnixTimeWindow,
) -> Vec<u8> {
    let exact = exact_relay_projection_object(
        snapshot,
        ReservationId(7),
        namespace,
        offer,
        context,
        target_window,
    )
    .unwrap();
    test_digest(b"physical-role", &exact.canonical_bytes().unwrap()).to_vec()
}

fn work_operator(value: u8) -> OperatorId {
    OperatorId::from_policy_digest(bytes(value)).unwrap()
}

fn relay_offer(offer_id: u128) -> RelayOffer {
    RelayOffer {
        offer_id: RelayId::new(offer_id).unwrap(),
        operator: RelayOperatorId::from_digest(bytes(70)).unwrap(),
        physical_link: PhysicalLinkId::from_digest(bytes(71)).unwrap(),
        failure_domain: FailureDomainId::from_digest(bytes(72)).unwrap(),
        generation: 1,
        advertised_bps: 2_000,
        protected_headroom_bps: 100,
        lanes: BTreeSet::from([RelayLane::Event]),
        privacy: PrivacyClass::AnonymityOverlay,
        expires_at_ms: 11_000,
    }
}

fn cpu_work_projection_context() -> (WorkProjectionContext, RunnerId) {
    let provider = work_operator(20);
    let compatibility = CompatibilityClass::new("cpu/x86_64/v1").unwrap();
    let runner = RunnerId::new("runner/cpu/v1").unwrap();
    let requester = work_operator(21);
    let manifest = WorkUnitManifest {
        manifest_id: WorkId::new(1).unwrap(),
        requester,
        runner,
        resource: WorkResourceKind::Cpu,
        compatibility,
        issuance_ceiling: 100,
        deadline_ms: 10_400,
        max_copies: 1,
        input_commitment: bytes(40),
        output_schema_commitment: bytes(41),
        data_policy: DataPolicy::PublicNonSensitive,
        verification: VerificationPolicy {
            roster: (30..38).map(work_operator).collect(),
            quorum: 5,
            max_byzantine: 1,
            max_unavailable: 1,
            comparator: "exact/v1",
        },
    };
    let funding = FundingAuthorization {
        budget_id: WorkId::new(2).unwrap(),
        requester,
        resource: WorkResourceKind::Cpu,
        compatibility,
        max_units: 100,
        terminal_horizon_ms: 10_600,
        anchor_final: true,
    };
    let parties = AssignmentParties {
        scheduler: work_operator(22),
        provider,
        beneficiary: work_operator(23),
    };
    (
        work_context(WorkId::new(3).unwrap(), manifest, funding, parties),
        runner,
    )
}

#[test]
fn root_cpu_reservation_projects_into_and_is_consumed_by_work_verification() {
    let resources = ResourceVector {
        cpu: CpuMillicores::new(1_000),
        concurrency: ConcurrencySlots::new(1),
        ..ResourceVector::ZERO
    };
    let snapshot = resource_snapshot(ReservationClass::CpuCompute, resources);
    let namespace = InstallationNamespace::new(55).unwrap();
    let (context, runner) = cpu_work_projection_context();
    let target_window = unix_window();
    let proof = work_projection_proof(&snapshot, namespace, context.clone(), target_window.clone());
    let mut physical = TestPhysicalVerifier::new(&snapshot, namespace);
    let projected = project_work_capacity(
        &snapshot,
        ReservationId(7),
        namespace,
        context.clone(),
        target_window.clone(),
        &proof,
        &mut physical,
    )
    .unwrap();
    assert_eq!(projected.exact_projection().claim.resources, resources);
    assert_eq!(projected.exact_projection().resource, WorkResourceKind::Cpu);
    assert_eq!(projected.exact_projection().claim.observed_generation, 3);
    assert_eq!(projected.exact_projection().target_window, target_window);

    let mut coordinator = WorkCoordinator::default();
    coordinator.allow_runner(runner);
    projected
        .clone()
        .assign(&mut coordinator, &mut TestWorkAssignmentVerifier)
        .unwrap();

    // An exact root-journal retry is safe and can reproduce only the same full
    // assignment, even into a rebuilt coordinator.
    let retry = project_work_capacity(
        &snapshot,
        ReservationId(7),
        namespace,
        context.clone(),
        unix_window(),
        &proof,
        &mut physical,
    )
    .unwrap();
    let mut rebuilt = WorkCoordinator::default();
    rebuilt.allow_runner(runner);
    retry
        .assign(&mut rebuilt, &mut TestWorkAssignmentVerifier)
        .unwrap();

    // Retaining the same IDs while relabeling any immutable manifest field is
    // a different root projection, not an idempotent retry.
    let mut changed_context = context;
    changed_context.manifest.input_commitment[0] ^= 1;
    let changed_proof =
        work_projection_proof(&snapshot, namespace, changed_context.clone(), unix_window());
    assert_eq!(
        project_work_capacity(
            &snapshot,
            ReservationId(7),
            namespace,
            changed_context,
            unix_window(),
            &changed_proof,
            &mut physical,
        ),
        Err(CapacityBankError::PhysicalProjectionAlreadyConsumed)
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn root_bandwidth_reservation_projects_into_and_is_consumed_by_relay_pool() {
    let resources = ResourceVector {
        ingress: BandwidthBps::new(1_000),
        egress: BandwidthBps::new(1_000),
        packet_rate: PacketsPerSecond::new(10_000),
        concurrency: ConcurrencySlots::new(32),
        ..ResourceVector::ZERO
    };
    let snapshot = resource_snapshot(ReservationClass::Bandwidth, resources);
    let namespace = InstallationNamespace::new(56).unwrap();
    let offer = relay_offer(1);
    let context = relay_context(100);
    let target_window = unix_window();
    let proof = relay_projection_proof(
        &snapshot,
        namespace,
        offer.clone(),
        context.clone(),
        target_window.clone(),
    );
    let mut physical = TestPhysicalVerifier::with_offer(&snapshot, namespace, offer.clone());
    let projected = project_relay_capacity(
        &snapshot,
        ReservationId(7),
        namespace,
        offer.clone(),
        context.clone(),
        target_window,
        &proof,
        &mut physical,
    )
    .unwrap();
    assert_eq!(projected.exact_projection().claim.resources, resources);
    assert_eq!(projected.exact_projection().reserved_bps, 1_000);

    let observers: Vec<_> = (60..68)
        .map(|value| RelayOperatorId::from_digest(bytes(value)).unwrap())
        .collect();
    let offer_id = offer.offer_id;
    let mut pool = RelayPool::new(QualificationPolicy {
        observer_roster: observers.iter().copied().collect(),
        quorum: 5,
        max_byzantine: 1,
        max_unavailable: 1,
        maximum_rtt_ms: 100,
        maximum_loss_ppm: 10_000,
        maximum_measurement_lifetime_ms: 800,
        maximum_time_forward_jump_ms: 1_000,
        maximum_offers: 16,
        maximum_reservations: 1_024,
    })
    .unwrap();
    pool.register_offer(
        offer.clone(),
        &relay_time(10_100),
        b"authenticated-relay-control",
        &TestRelayControlVerifier,
    )
    .unwrap();
    for observer in observers.into_iter().take(5) {
        pool.record_measurement(
            offer_id,
            RelayMeasurement {
                observer,
                offer_generation: 1,
                lower_bound_bps: 1_500,
                rtt_ms: 20,
                loss_ppm: 100,
                measured_at_ms: 10_150,
                valid_until_ms: 10_900,
            },
            &relay_time(10_150),
            b"authenticated-relay-control",
            &TestRelayControlVerifier,
        )
        .unwrap();
    }
    let accepted = projected
        .clone()
        .reserve(
            &mut pool,
            &relay_time(10_200),
            b"authenticated-relay-reservation",
            &TestRelayReservationVerifier,
        )
        .unwrap();
    assert_eq!(accepted.request.starts_at_ms, 10_250);
    assert_eq!(accepted.request.ends_at_ms, 10_500);
    assert_eq!(accepted.request.reserved_bps, 1_000);
    assert_eq!(accepted.request.consumer_allocation_commitment, bytes(117));
    assert_eq!(
        accepted.request.consumer_allocation_terminal_horizon_ms,
        10_600
    );

    let retry = project_relay_capacity(
        &snapshot,
        ReservationId(7),
        namespace,
        offer.clone(),
        context,
        unix_window(),
        &proof,
        &mut physical,
    )
    .unwrap();
    assert_eq!(
        retry
            .reserve(
                &mut pool,
                &relay_time(10_200),
                b"authenticated-relay-reservation",
                &TestRelayReservationVerifier,
            )
            .unwrap(),
        accepted
    );

    let mut relabeled_pool = RelayPool::new(QualificationPolicy {
        observer_roster: (60..68)
            .map(|value| RelayOperatorId::from_digest(bytes(value)).unwrap())
            .collect(),
        quorum: 5,
        max_byzantine: 1,
        max_unavailable: 1,
        maximum_rtt_ms: 100,
        maximum_loss_ppm: 10_000,
        maximum_measurement_lifetime_ms: 800,
        maximum_time_forward_jump_ms: 1_000,
        maximum_offers: 16,
        maximum_reservations: 1_024,
    })
    .unwrap();
    let mut relabeled = offer;
    relabeled.failure_domain = FailureDomainId::from_digest(bytes(73)).unwrap();
    relabeled_pool
        .register_offer(
            relabeled,
            &relay_time(10_100),
            b"authenticated-relay-control",
            &TestRelayControlVerifier,
        )
        .unwrap();
    assert_eq!(
        projected.reserve(
            &mut relabeled_pool,
            &relay_time(10_200),
            b"authenticated-relay-reservation",
            &TestRelayReservationVerifier,
        ),
        Err(RelayError::OfferBindingMismatch)
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn physical_projection_rejects_stale_tampered_or_colliding_claims() {
    let resources = ResourceVector {
        ingress: BandwidthBps::new(1_000),
        egress: BandwidthBps::new(1_000),
        ..ResourceVector::ZERO
    };
    let namespace = InstallationNamespace::new(77).unwrap();
    let valid = resource_snapshot(ReservationClass::Bandwidth, resources);
    let offer = relay_offer(200);
    let context = relay_context(300);
    let proof = relay_projection_proof(
        &valid,
        namespace,
        offer.clone(),
        context.clone(),
        unix_window(),
    );
    let mut physical = TestPhysicalVerifier::with_offer(&valid, namespace, offer.clone());
    let mut tampered = valid.clone();
    tampered
        .reservations
        .get_mut(&ReservationId(7))
        .unwrap()
        .resources
        .packet_rate = PacketsPerSecond::new(1);
    assert_eq!(
        project_relay_capacity(
            &tampered,
            ReservationId(7),
            namespace,
            offer.clone(),
            context.clone(),
            unix_window(),
            &proof,
            &mut physical,
        ),
        Err(CapacityBankError::PhysicalProofMismatch)
    );

    let mut released = resource_snapshot(ReservationClass::Bandwidth, resources);
    let reservation = released.reservations.get_mut(&ReservationId(7)).unwrap();
    reservation.status = ReservationStatus::Released;
    reservation.terminal_generation = Some(3);
    assert_eq!(
        physical_reservation_claim(&released, ReservationId(7), namespace),
        Err(CapacityBankError::PhysicalReservationNotActive)
    );

    let mut reconciling = resource_snapshot(ReservationClass::Bandwidth, resources);
    reconciling.reconciliation_required = true;
    assert_eq!(
        physical_reservation_claim(&reconciling, ReservationId(7), namespace),
        Err(CapacityBankError::ResourceLedgerRequiresReconciliation)
    );

    let mut mismatched_index = valid.clone();
    mismatched_index
        .reservations
        .get_mut(&ReservationId(7))
        .unwrap()
        .id = ReservationId(8);
    assert_eq!(
        physical_reservation_claim(&mismatched_index, ReservationId(7), namespace),
        Err(CapacityBankError::InvalidPhysicalReservation)
    );

    let exact = exact_relay_projection_object(
        &valid,
        ReservationId(7),
        namespace,
        offer.clone(),
        context.clone(),
        unix_window(),
    )
    .unwrap();
    let mut colliding = context.clone();
    colliding.reservation_id = RelayId::new(exact.projected_id.get()).unwrap();
    assert_eq!(
        exact_relay_projection_object(
            &valid,
            ReservationId(7),
            namespace,
            offer.clone(),
            colliding,
            unix_window(),
        ),
        Err(CapacityBankError::RelayIdentifierCollision)
    );

    let mut horizon_equal = context.clone();
    horizon_equal.consumer_allocation_terminal_horizon_ms = unix_window().end_ms();
    assert_eq!(
        exact_relay_projection_object(
            &valid,
            ReservationId(7),
            namespace,
            offer.clone(),
            horizon_equal,
            unix_window(),
        ),
        Err(CapacityBankError::InvalidRelayFundingAllocation)
    );
    let mut offer_expiring_at_window_end = offer.clone();
    offer_expiring_at_window_end.expires_at_ms = unix_window().end_ms();
    assert_eq!(
        exact_relay_projection_object(
            &valid,
            ReservationId(7),
            namespace,
            offer_expiring_at_window_end,
            context.clone(),
            unix_window(),
        ),
        Err(CapacityBankError::InvalidRelayOfferProjection)
    );

    let other_namespace = InstallationNamespace::new(78).unwrap();
    let other = exact_relay_projection_object(
        &valid,
        ReservationId(7),
        other_namespace,
        offer,
        context,
        unix_window(),
    )
    .unwrap();
    assert_ne!(exact.projected_id, other.projected_id);

    // Bandwidth has exactly one downstream earning role until a shared
    // cross-role projection journal is deployed.
    assert_eq!(
        exact_work_projection_object(
            &valid,
            ReservationId(7),
            namespace,
            sample_work_context(
                work_operator(20),
                CompatibilityClass::new("cpu/v1").unwrap(),
            ),
            unix_window(),
        ),
        Err(CapacityBankError::PhysicalClassMismatch)
    );

    let stale_context = relay_context(400);
    let stale_offer = relay_offer(201);
    let stale_proof = relay_projection_proof(
        &valid,
        namespace,
        stale_offer.clone(),
        stale_context.clone(),
        unix_window(),
    );
    let mut stale = TestPhysicalVerifier::with_offer(&valid, namespace, stale_offer.clone());
    stale.mark_not_live(namespace, ReservationId(7));
    assert_eq!(
        project_relay_capacity(
            &valid,
            ReservationId(7),
            namespace,
            stale_offer,
            stale_context,
            unix_window(),
            &stale_proof,
            &mut stale,
        ),
        Err(CapacityBankError::PhysicalReservationNoLongerLive)
    );

    let cpu_snapshot = resource_snapshot(
        ReservationClass::CpuCompute,
        ResourceVector {
            cpu: CpuMillicores::new(500),
            ..ResourceVector::ZERO
        },
    );
    let wrong_provider_context = sample_work_context(
        work_operator(90),
        CompatibilityClass::new("cpu/v1").unwrap(),
    );
    let cpu_proof = work_projection_proof(
        &cpu_snapshot,
        namespace,
        wrong_provider_context.clone(),
        unix_window(),
    );
    let mut cpu_verifier = TestPhysicalVerifier::new(&cpu_snapshot, namespace);
    assert_eq!(
        project_work_capacity(
            &cpu_snapshot,
            ReservationId(7),
            namespace,
            wrong_provider_context,
            unix_window(),
            &cpu_proof,
            &mut cpu_verifier,
        ),
        Err(CapacityBankError::PhysicalProofMismatch)
    );

    let valid_work_context = sample_work_context(
        work_operator(20),
        CompatibilityClass::new("cpu/v1").unwrap(),
    );
    let valid_work_proof = work_projection_proof(
        &cpu_snapshot,
        namespace,
        valid_work_context.clone(),
        unix_window(),
    );
    let work = project_work_capacity(
        &cpu_snapshot,
        ReservationId(7),
        namespace,
        valid_work_context,
        unix_window(),
        &valid_work_proof,
        &mut cpu_verifier,
    )
    .unwrap();
    assert_ne!(work.exact_projection().projected_id, exact.projected_id);
}

#[test]
#[allow(clippy::too_many_lines)]
fn ledger_store_backed_projection_is_durable_idempotent_and_release_safe() {
    let directory = TestDirectory::new("delegated-root");
    let resources = ResourceVector {
        cpu: CpuMillicores::new(500),
        ..ResourceVector::ZERO
    };
    let limits = InstallationLimits {
        capacity: resources,
        protected_headroom: ResourceVector::ZERO,
    };
    let mut store = LedgerStore::create(directory.path(), limits).unwrap();
    let bootstrap = store.snapshot().unwrap();
    assert!(bootstrap.reconciliation_required);
    // This test fixture represents an authoritative initial host scan that
    // found no pre-existing allocations; opening the journal alone is not a
    // reconciliation result.
    store
        .reconcile_untracked(bootstrap.generation, Vec::new())
        .unwrap();
    let reconciled_generation = store.snapshot().unwrap().generation;
    let reservation = store
        .reserve(ReservationRequest {
            expected_generation: reconciled_generation,
            idempotency_key: "capacity-bank/delegated/1".into(),
            owner: "provider-a".into(),
            class: ReservationClass::CpuCompute,
            window: TimeWindow::new(250, 500).unwrap(),
            resources,
        })
        .unwrap();
    let namespace = InstallationNamespace::new(88).unwrap();
    let context = sample_work_context(
        work_operator(20),
        CompatibilityClass::new("cpu/v1").unwrap(),
    );
    let initial = store.snapshot().unwrap();
    let exact = exact_work_projection_object(
        &initial,
        reservation.id,
        namespace,
        context.clone(),
        unix_window(),
    )
    .unwrap();
    let proof = test_digest(b"physical-role", &exact.canonical_bytes().unwrap()).to_vec();

    // The store-backed verifier owns one configured installation namespace;
    // a caller cannot relabel the same local root record into another global
    // namespace even when the injected policy itself does not inspect it.
    let wrong_namespace = InstallationNamespace::new(89).unwrap();
    let wrong_exact = exact_work_projection_object(
        &initial,
        reservation.id,
        wrong_namespace,
        context.clone(),
        unix_window(),
    )
    .unwrap();
    let wrong_proof =
        test_digest(b"physical-role", &wrong_exact.canonical_bytes().unwrap()).to_vec();
    {
        let mut verifier = LedgerStorePhysicalVerifier::new(&mut store, namespace, TestStorePolicy);
        assert_eq!(
            project_work_capacity(
                &initial,
                reservation.id,
                wrong_namespace,
                context.clone(),
                unix_window(),
                &wrong_proof,
                &mut verifier,
            ),
            Err(CapacityBankError::PhysicalReservationNoLongerLive)
        );
    }
    assert_eq!(
        store
            .snapshot()
            .unwrap()
            .reservations
            .get(&reservation.id)
            .unwrap()
            .status,
        ReservationStatus::Active
    );
    {
        let mut verifier = LedgerStorePhysicalVerifier::new(&mut store, namespace, TestStorePolicy);
        project_work_capacity(
            &initial,
            reservation.id,
            namespace,
            context.clone(),
            unix_window(),
            &proof,
            &mut verifier,
        )
        .unwrap();
    }

    let delegated = store.snapshot().unwrap();
    let retained = delegated.reservations.get(&reservation.id).unwrap();
    assert_eq!(retained.status, ReservationStatus::Delegated);
    assert_eq!(
        retained.delegation_claim_generation,
        Some(initial.generation)
    );
    assert!(retained.delegation_id.is_some());
    let fresh_exact = exact_work_projection_object(
        &delegated,
        reservation.id,
        namespace,
        context.clone(),
        unix_window(),
    )
    .unwrap();
    assert_eq!(
        fresh_exact.canonical_bytes().unwrap(),
        exact.canonical_bytes().unwrap()
    );

    // A fresh verifier instance and a stale original proof reproduce the exact
    // result because the ledger retained the pre-delegation claim generation.
    {
        let mut verifier = LedgerStorePhysicalVerifier::new(&mut store, namespace, TestStorePolicy);
        project_work_capacity(
            &delegated,
            reservation.id,
            namespace,
            context.clone(),
            unix_window(),
            &proof,
            &mut verifier,
        )
        .unwrap();
    }
    let mut changed = context.clone();
    changed.manifest.output_schema_commitment[0] ^= 1;
    let changed_exact = exact_work_projection_object(
        &delegated,
        reservation.id,
        namespace,
        changed.clone(),
        unix_window(),
    )
    .unwrap();
    let changed_proof =
        test_digest(b"physical-role", &changed_exact.canonical_bytes().unwrap()).to_vec();
    {
        let mut verifier = LedgerStorePhysicalVerifier::new(&mut store, namespace, TestStorePolicy);
        assert_eq!(
            project_work_capacity(
                &delegated,
                reservation.id,
                namespace,
                changed,
                unix_window(),
                &changed_proof,
                &mut verifier,
            ),
            Err(CapacityBankError::PhysicalProjectionAlreadyConsumed)
        );
    }
    assert!(matches!(
        store.release(reservation.id, delegated.generation),
        Err(LedgerError::ReservationDelegated(id)) if id == reservation.id
    ));
    assert!(matches!(
        store.reserve(ReservationRequest {
            expected_generation: delegated.generation,
            idempotency_key: "capacity-bank/overlap".into(),
            owner: "provider-b".into(),
            class: ReservationClass::CpuCompute,
            window: TimeWindow::new(250, 500).unwrap(),
            resources,
        }),
        Err(LedgerError::CapacityExceeded(_))
    ));
    drop(store);

    let mut reopened = LedgerStore::open_existing(directory.path(), limits).unwrap();
    let restart = reopened.snapshot().unwrap();
    assert!(restart.reconciliation_required);
    assert_eq!(
        restart
            .reservations
            .get(&reservation.id)
            .unwrap()
            .delegation_claim_generation,
        Some(initial.generation)
    );
    reopened
        .reconcile_untracked(restart.generation, Vec::new())
        .unwrap();
    let reconciled = reopened.snapshot().unwrap();
    let replay_exact = exact_work_projection_object(
        &reconciled,
        reservation.id,
        namespace,
        context.clone(),
        unix_window(),
    )
    .unwrap();
    assert_eq!(
        replay_exact.canonical_bytes().unwrap(),
        exact.canonical_bytes().unwrap()
    );
    let mut verifier = LedgerStorePhysicalVerifier::new(&mut reopened, namespace, TestStorePolicy);
    project_work_capacity(
        &reconciled,
        reservation.id,
        namespace,
        context,
        unix_window(),
        &proof,
        &mut verifier,
    )
    .unwrap();
}

fn economic_genesis_output() -> (Economy, EconomicOutputPermit) {
    let purpose_context = context(800);
    let mut view = authorization(Purpose::JobBudget, Finality::AnchorFinal);
    commit_view(&mut view, purpose_context);
    let projection = project_with_test_finality(&view, purpose_context).unwrap();
    let mut economy = Economy::new();
    let permit = economy
        .issue_backed_genesis_authorized(
            GenesisRequest {
                genesis_id: GenesisId(800),
                permit_id: PermitId(801),
                terms: projection.request.terms,
                units: 25,
                backing_units: 25,
                beneficiary: purpose_context.beneficiary,
            },
            &genesis_backing_authorization(GenesisId(800)),
            &TestVerifier,
        )
        .unwrap();
    (economy, permit)
}

fn mint_context(permit: &EconomicOutputPermit) -> MintProjectionContext {
    let mint_permit_id = test_digest(
        b"mint-source-id",
        &canonical_mint_permit_id_source(permit).unwrap(),
    );
    let mut context = MintProjectionContext {
        upstream_anchor_final: true,
        mint_permit_id,
        liability_retirement_not_before: permit.terms.expiry + 100,
        denominations: vec![10, 15],
        blinded_batch_commitment: bytes(111),
        beneficiary_authorization_id: bytes(112),
        beneficiary_key_commitment: bytes(113),
        response_key_commitment: bytes(114),
        roster_epoch: 9,
        clearing_and_mint_roster_digest: bytes(115),
        anchor_finality_evidence: vec![116; 32],
        commitment_proof: vec![0; 32],
    };
    reprove_mint_context(permit, &mut context);
    context
}

fn reprove_mint_context(permit: &EconomicOutputPermit, context: &mut MintProjectionContext) {
    let exact = exact_mint_permit_object(permit, context).unwrap();
    context.commitment_proof =
        test_digest(b"mint-projection", &exact.canonical_bytes().unwrap()).to_vec();
}

#[derive(Debug)]
struct TestMintError;

impl std::fmt::Display for TestMintError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("test mint error")
    }
}

impl std::error::Error for TestMintError {}

struct TestMintCryptography;

fn mint_time_evidence(
    federation_id: wobbegong_federation_mint::FederationId,
    mint_key_id: wobbegong_federation_mint::MintKeyId,
    mint_epoch: MintEpoch,
    roster_epoch: RosterEpoch,
    unix_seconds: u64,
    authority_epoch: u64,
) -> Vec<u8> {
    let mut canonical = b"wobbegong/capacity-bank/test-mint-time/v1".to_vec();
    canonical.extend_from_slice(federation_id.as_bytes());
    canonical.extend_from_slice(mint_key_id.as_bytes());
    canonical.extend_from_slice(&mint_epoch.0.to_be_bytes());
    canonical.extend_from_slice(&roster_epoch.0.to_be_bytes());
    canonical.extend_from_slice(&unix_seconds.to_be_bytes());
    canonical.extend_from_slice(&authority_epoch.to_be_bytes());
    test_digest(b"mint-authenticated-time", &canonical).to_vec()
}

impl ReviewedMintCryptography for TestMintCryptography {
    type Error = TestMintError;

    fn suite_id(&self) -> &'static str {
        "test-reviewed-suite/v1"
    }

    fn digest(
        &self,
        domain: &'static [u8],
        canonical_message: &[u8],
    ) -> Result<MintDigest, Self::Error> {
        Ok(MintDigest::new(test_digest(domain, canonical_message)))
    }

    fn blinded_batch_commitment(
        &self,
        _items: &[BlindedNoteRequest],
        _response_key_commitment: MintDigest,
    ) -> Result<MintDigest, Self::Error> {
        Ok(MintDigest::new(bytes(111)))
    }

    fn verify_anchor_final_output_permit(
        &self,
        permit: &wobbegong_federation_mint::OutputPermit,
    ) -> Result<bool, Self::Error> {
        Ok(!permit.anchor_finality_evidence.is_empty())
    }

    fn verify_authenticated_time(
        &self,
        federation_id: wobbegong_federation_mint::FederationId,
        mint_key_id: wobbegong_federation_mint::MintKeyId,
        mint_epoch: MintEpoch,
        roster_epoch: RosterEpoch,
        time: &AuthenticatedTime,
    ) -> Result<bool, Self::Error> {
        Ok(time.evidence
            == mint_time_evidence(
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
        _authorization: &BeneficiaryAuthorization,
        _binding: &BeneficiaryBinding,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }

    fn verify_partially_blind_binding(
        &self,
        item: &BlindedNoteRequest,
        expected: &wobbegong_federation_mint::PublicMetadata,
        _position: usize,
        _batch_len: usize,
        _batch_commitment: MintDigest,
    ) -> Result<bool, Self::Error> {
        Ok(item.public_metadata == *expected)
    }

    fn create_member_share(
        &self,
        member_id: MemberId,
        request_digest: MintDigest,
        _permit: &wobbegong_federation_mint::OutputPermit,
        _beneficiary_binding: &BeneficiaryBinding,
        _batch: &BlindedBatch,
    ) -> Result<Vec<u8>, Self::Error> {
        let mut share = member_id.as_bytes().to_vec();
        share.extend_from_slice(request_digest.as_bytes());
        Ok(share)
    }

    fn verify_member_share(
        &self,
        member_id: MemberId,
        request_digest: MintDigest,
        _permit: &wobbegong_federation_mint::OutputPermit,
        _batch: &BlindedBatch,
        share: &[u8],
    ) -> Result<bool, Self::Error> {
        let mut expected = member_id.as_bytes().to_vec();
        expected.extend_from_slice(request_digest.as_bytes());
        Ok(share == expected)
    }

    fn combine_member_shares(
        &self,
        _request_digest: MintDigest,
        _permit: &wobbegong_federation_mint::OutputPermit,
        _batch: &BlindedBatch,
        shares: &[MintShareRecord],
    ) -> Result<Vec<u8>, Self::Error> {
        Ok(vec![u8::try_from(shares.len()).unwrap(); 32])
    }
}

#[derive(Default)]
struct TestShareRepository {
    records: BTreeMap<ShareRecordKey, MintShareRecord>,
    time_watermark: Option<MintTimeFence>,
}

impl TestShareRepository {
    fn retention_status(&self) -> ShareRetentionStatus {
        ShareRetentionStatus {
            limits: ShareRetentionLimits {
                max_records: DEFAULT_MAX_RETAINED_MINT_SHARE_RECORDS,
                max_variable_bytes: DEFAULT_MAX_RETAINED_MINT_SHARE_VARIABLE_BYTES,
            },
            usage: ShareRetentionUsage {
                records: u64::try_from(self.records.len()).expect("small test repository"),
                variable_bytes: self
                    .records
                    .values()
                    .map(|record| u64::try_from(record.share.len()).expect("small test share"))
                    .sum(),
            },
        }
    }
}

impl ShareRepository for TestShareRepository {
    type Error = std::convert::Infallible;

    fn get(&mut self, key: ShareRecordKey) -> Result<Option<MintShareRecord>, Self::Error> {
        Ok(self.records.get(&key).cloned())
    }

    fn preflight_insert(
        &mut self,
        footprint: ShareRetentionFootprint,
    ) -> Result<CapacityPreflightOutcome, Self::Error> {
        let status = self.retention_status();
        let fits = status.usage.records + footprint.records <= status.limits.max_records
            && status.usage.variable_bytes + footprint.variable_bytes
                <= status.limits.max_variable_bytes;
        Ok(if fits {
            CapacityPreflightOutcome::Available(status)
        } else {
            CapacityPreflightOutcome::Full(status)
        })
    }

    fn insert_if_absent_capped(
        &mut self,
        record: &MintShareRecord,
        expected_limits: ShareRetentionLimits,
    ) -> Result<InsertOutcome, Self::Error> {
        if let Some(existing) = self.records.get(&record.key) {
            Ok(InsertOutcome::Existing(Box::new(existing.clone())))
        } else {
            let status = self.retention_status();
            if status.limits != expected_limits {
                return Ok(InsertOutcome::PolicyMismatch {
                    current: status.limits,
                });
            }
            let variable_bytes =
                u64::try_from(record.share.len()).expect("small test share length");
            if status.usage.records + 1 > status.limits.max_records
                || status.usage.variable_bytes + variable_bytes > status.limits.max_variable_bytes
            {
                return Ok(InsertOutcome::Full(status));
            }
            self.records.insert(record.key, record.clone());
            Ok(InsertOutcome::Inserted(self.retention_status()))
        }
    }

    fn advance_time_fence(
        &mut self,
        supplied: MintTimeFence,
    ) -> Result<TimeFenceOutcome, Self::Error> {
        if let Some(current) = self.time_watermark
            && (supplied.unix_seconds < current.unix_seconds
                || supplied.authority_epoch < current.authority_epoch)
        {
            return Ok(TimeFenceOutcome::Rollback { current });
        }
        self.time_watermark = Some(supplied);
        Ok(TimeFenceOutcome::Advanced)
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn anchor_final_economic_output_projects_exactly_and_reaches_mint_share_issuance() {
    let (mut economy, economic) = economic_genesis_output();
    let context = mint_context(&economic);
    let projection = project_anchor_final_output_permit(
        &mut economy,
        economic.permit_id,
        &context,
        &TestVerifier,
    )
    .unwrap();
    assert_eq!(
        economy.mint_projection_claim(economic.permit_id),
        Some(&projection.claim)
    );
    assert_eq!(
        project_anchor_final_output_permit(
            &mut economy,
            economic.permit_id,
            &context,
            &TestVerifier,
        )
        .expect("exact projection retry"),
        projection
    );
    assert_eq!(projection.permit.reason, MintOutputReason::GenesisSponsor);
    assert_eq!(projection.permit.output_ceiling, economic.units);
    assert_eq!(projection.permit.liability.units, economic.units);
    assert_eq!(
        projection.permit.permit_id.as_bytes(),
        &context.mint_permit_id
    );
    assert_eq!(
        projection.permit.liability.retirement_not_before,
        economic.terms.expiry + 100
    );
    assert_eq!(projection.exact_permit.terminal_horizon, 980);
    assert_eq!(projection.exact_permit.beneficiary, economic.beneficiary.0);
    assert_eq!(
        projection
            .permit
            .expected_metadata
            .iter()
            .map(|metadata| metadata.denomination)
            .collect::<Vec<_>>(),
        vec![10, 15]
    );
    assert!(projection.permit.expected_metadata.iter().all(|metadata| {
        metadata.backing_policy_generation == economic.terms.backing_policy_generation
            && metadata.backing_horizon == economic.terms.backing_horizon
            && metadata.expiry == economic.terms.expiry
    }));

    let members: BTreeSet<_> = (120..123)
        .map(|value| MemberId::new(bytes(value)))
        .collect();
    let local_member = *members.first().unwrap();
    let first_metadata = projection.permit.expected_metadata[0].clone();
    let mut member = MintMember::new(
        MintConfig {
            federation_id: first_metadata.federation_id,
            mint_key_id: first_metadata.mint_key_id,
            mint_epoch: MintEpoch(first_metadata.mint_epoch.0),
            local_member,
            reviewed_suite_id: "test-reviewed-suite/v1".into(),
            accepted_canonical_versions: BTreeSet::from([1]),
            allowed_shared_cohort_contexts: BTreeSet::from([first_metadata.shared_cohort_context]),
            quorum: QuorumPolicy {
                roster_epoch: RosterEpoch(context.roster_epoch),
                roster_digest: MintDigest::new(context.clearing_and_mint_roster_digest),
                members,
                threshold: 2,
                max_byzantine: 0,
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
        },
        TestMintCryptography,
        TestShareRepository::default(),
    )
    .unwrap();
    let batch = BlindedBatch {
        commitment: projection.permit.blinded_batch_commitment,
        response_key_commitment: projection.permit.response_key_commitment,
        items: projection
            .permit
            .expected_metadata
            .iter()
            .cloned()
            .map(|public_metadata| BlindedNoteRequest {
                public_metadata,
                blinded_message: vec![1; 32],
                binding_proof: vec![2; 32],
            })
            .collect(),
    };
    let authorization = BeneficiaryAuthorization {
        authorization_id: projection.permit.beneficiary_authorization_id,
        beneficiary_key_commitment: projection.permit.beneficiary_key_commitment,
        permit_id: projection.permit.permit_id,
        blinded_batch_commitment: projection.permit.blinded_batch_commitment,
        response_key_commitment: projection.permit.response_key_commitment,
        resource_class: first_metadata.resource_class,
        maximum_units: economic.units,
        maximum_expiry: economic.terms.expiry,
        signature: vec![3; 32],
    };
    let time = AuthenticatedTime {
        unix_seconds: 900,
        authority_epoch: 1,
        evidence: mint_time_evidence(
            first_metadata.federation_id,
            first_metadata.mint_key_id,
            MintEpoch(first_metadata.mint_epoch.0),
            RosterEpoch(context.roster_epoch),
            900,
            1,
        ),
    };
    let share = member
        .issue_share(&projection.permit, &authorization, &batch, &time)
        .unwrap();
    assert_eq!(share.requested_units, economic.units);
    assert_eq!(share.liability.units, economic.units);
}

#[test]
fn mint_projection_rejects_missing_finality_and_any_changed_committed_field() {
    let (mut economy, economic) = economic_genesis_output();
    let context = mint_context(&economic);
    let mut provisional = context.clone();
    provisional.upstream_anchor_final = false;
    assert_eq!(
        project_anchor_final_output_permit(
            &mut economy,
            economic.permit_id,
            &provisional,
            &TestVerifier,
        ),
        Err(CapacityBankError::MintUpstreamNotAnchorFinal)
    );

    let mut wrong_total = context.clone();
    wrong_total.denominations[1] = 16;
    assert_eq!(
        project_anchor_final_output_permit(
            &mut economy,
            economic.permit_id,
            &wrong_total,
            &TestVerifier,
        ),
        Err(CapacityBankError::InvalidMintProjectionContext)
    );

    let mut retained_underfill = context.clone();
    retained_underfill.denominations[1] = 14;
    retained_underfill.commitment_proof = test_digest(
        b"mint-projection",
        &exact_mint_permit_object(&economic, &retained_underfill)
            .unwrap()
            .canonical_bytes()
            .unwrap(),
    )
    .to_vec();
    let underfilled = project_anchor_final_output_permit(
        &mut economy,
        economic.permit_id,
        &retained_underfill,
        &TestVerifier,
    )
    .unwrap();
    assert_eq!(underfilled.permit.output_ceiling, 25);
    assert_eq!(underfilled.permit.liability.units, 25);
    assert_eq!(
        underfilled
            .permit
            .expected_metadata
            .iter()
            .map(|metadata| metadata.denomination)
            .sum::<u64>(),
        24
    );

    let mut wrong_mint_id = context.clone();
    wrong_mint_id.mint_permit_id[0] ^= 1;
    assert_eq!(
        project_anchor_final_output_permit(
            &mut economy,
            economic.permit_id,
            &wrong_mint_id,
            &TestVerifier,
        ),
        Err(CapacityBankError::MintPermitIdDerivationMismatch)
    );

    for mutate in [
        |context: &mut MintProjectionContext| context.blinded_batch_commitment[0] ^= 1,
        |context: &mut MintProjectionContext| context.beneficiary_key_commitment[0] ^= 1,
        |context: &mut MintProjectionContext| context.response_key_commitment[0] ^= 1,
    ] {
        let mut changed = context.clone();
        mutate(&mut changed);
        assert_eq!(
            project_anchor_final_output_permit(
                &mut economy,
                economic.permit_id,
                &changed,
                &TestVerifier,
            ),
            Err(CapacityBankError::MintProjectionCommitmentMismatch)
        );
    }
}

#[test]
fn mint_projection_rejects_forged_finality_horizon_and_economic_lineage() {
    let (mut economy, economic) = economic_genesis_output();
    let context = mint_context(&economic);
    let mut forged_finality = context.clone();
    forged_finality.anchor_finality_evidence[0] ^= 1;
    assert_eq!(
        project_anchor_final_output_permit(
            &mut economy,
            economic.permit_id,
            &forged_finality,
            &TestVerifier,
        ),
        Err(CapacityBankError::MintUpstreamNotAnchorFinal)
    );

    let mut short_retirement = context.clone();
    short_retirement.liability_retirement_not_before = economic.terms.expiry;
    assert_eq!(
        project_anchor_final_output_permit(
            &mut economy,
            economic.permit_id,
            &short_retirement,
            &TestVerifier,
        ),
        Err(CapacityBankError::InvalidMintProjectionContext)
    );

    let mut wrong_retirement = context.clone();
    wrong_retirement.liability_retirement_not_before += 1;
    assert_eq!(
        project_anchor_final_output_permit(
            &mut economy,
            economic.permit_id,
            &wrong_retirement,
            &TestVerifier,
        ),
        Err(CapacityBankError::MintRetirementPolicyMismatch)
    );

    let mut uppercase = economic.clone();
    uppercase.terms.federation_id.make_ascii_uppercase();
    assert_eq!(
        exact_mint_permit_object(&uppercase, &context),
        Err(CapacityBankError::InvalidEconomicOutputPermit)
    );

    let mut mismatched_reason = economic.clone();
    mismatched_reason.reason = wobbegong_federation_economics::OutputReason::EarnedWork;
    assert_eq!(
        exact_mint_permit_object(&mismatched_reason, &context),
        Err(CapacityBankError::InvalidEconomicOutputPermit)
    );

    let mut extended = economic;
    extended.terminal_horizon += 1;
    assert_eq!(
        exact_mint_permit_object(&extended, &context),
        Err(CapacityBankError::InvalidEconomicOutputPermit)
    );
}

#[test]
fn one_economic_output_cannot_authorize_two_validly_reproved_mint_projections() {
    let (mut economy, economic) = economic_genesis_output();
    let context = mint_context(&economic);
    let first = project_anchor_final_output_permit(
        &mut economy,
        economic.permit_id,
        &context,
        &TestVerifier,
    )
    .expect("first exact projection");
    let retry = project_anchor_final_output_permit(
        &mut economy,
        economic.permit_id,
        &context,
        &TestVerifier,
    )
    .expect("exact retry");
    assert_eq!(retry, first);
    assert_eq!(retry.canonical_command, first.canonical_command);
    assert_eq!(retry.claim, first.claim);

    let retained = economy.clone();
    let mut changed_id = context.clone();
    changed_id.mint_permit_id[0] ^= 1;
    reprove_mint_context(&economic, &mut changed_id);
    assert_eq!(
        project_anchor_final_output_permit(
            &mut economy,
            economic.permit_id,
            &changed_id,
            &TestVerifier,
        ),
        Err(CapacityBankError::MintPermitIdDerivationMismatch)
    );
    assert_eq!(economy, retained);

    for mutate in [
        |changed: &mut MintProjectionContext| changed.blinded_batch_commitment[0] ^= 1,
        |changed: &mut MintProjectionContext| changed.denominations[1] -= 1,
        |changed: &mut MintProjectionContext| changed.beneficiary_authorization_id[0] ^= 1,
        |changed: &mut MintProjectionContext| changed.beneficiary_key_commitment[0] ^= 1,
        |changed: &mut MintProjectionContext| changed.response_key_commitment[0] ^= 1,
        |changed: &mut MintProjectionContext| changed.roster_epoch += 1,
        |changed: &mut MintProjectionContext| changed.clearing_and_mint_roster_digest[0] ^= 1,
    ] {
        let mut changed = context.clone();
        mutate(&mut changed);
        reprove_mint_context(&economic, &mut changed);
        assert_eq!(
            project_anchor_final_output_permit(
                &mut economy,
                economic.permit_id,
                &changed,
                &TestVerifier,
            ),
            Err(CapacityBankError::MintProjectionAlreadyClaimed)
        );
        assert_eq!(economy, retained);
    }

    assert_eq!(
        project_anchor_final_output_permit(&mut economy, PermitId(999), &context, &TestVerifier,),
        Err(CapacityBankError::UnknownEconomicOutputPermit)
    );
    assert_eq!(economy, retained);
}
