use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use wobbegong_relay_pool::{
    AuthenticatedRelayTime, DeliveryVerification, FailureDomainId, FundingFinality,
    MAX_RELAY_JOURNAL_BYTES, OperatorId, PhysicalCapacityCommitment, PhysicalLinkId, PrivacyClass,
    PrivacyRequirement, QualificationPolicy, RelayControlVerifier, RelayDeliveryEvidence,
    RelayDeliveryVerifier, RelayError, RelayId, RelayLane, RelayMeasurement, RelayOffer,
    RelayPoolStore, RelayRecoveryMode, RelayRecoveryTip, RelayRecoveryTipVerifier,
    RelayReservation, RelayReservationRequest, RelayReservationState, RelayReservationVerifier,
    RelaySettlementReceipt, RelayStoreError, RelayTerminalVerifier, RelayTimePoint,
    RelayTimeVerifier,
};

const JOURNAL_FILE: &str = "relay-pool.journal";
const FRAME_MAGIC: &[u8; 8] = b"WOBRLY01";
const HEADER_BYTES: usize = 24;
const TRAILER_BYTES: usize = 8;
const PROOF: &[u8] = b"authenticated-test-proof";

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(1);

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new(label: &str) -> Self {
        let sequence = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "wobbegong-relay-recovery-{label}-{}-{sequence}",
            std::process::id()
        ));
        fs::create_dir(&path).expect("create isolated relay fixture");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn journal(&self) -> PathBuf {
        self.0.join(JOURNAL_FILE)
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct AllowVerifier;

impl RelayTimeVerifier for AllowVerifier {
    fn verify_relay_time(
        &self,
        _time: &AuthenticatedRelayTime,
        canonical_time: &[u8],
        evidence: &[u8],
    ) -> bool {
        !canonical_time.is_empty() && evidence == PROOF
    }
}

impl RelayControlVerifier for AllowVerifier {
    fn verify_offer_admission(
        &self,
        _offer: &RelayOffer,
        _admitted_at: RelayTimePoint,
        canonical_offer: &[u8],
        proof: &[u8],
    ) -> bool {
        !canonical_offer.is_empty() && proof == PROOF
    }

    fn verify_observer_measurement(
        &self,
        _offer: &RelayOffer,
        _measurement: &RelayMeasurement,
        _authenticated_at: RelayTimePoint,
        canonical_measurement: &[u8],
        proof: &[u8],
    ) -> bool {
        !canonical_measurement.is_empty() && proof == PROOF
    }
}

impl RelayReservationVerifier for AllowVerifier {
    fn verify_reservation_admission(
        &self,
        _request: &RelayReservationRequest,
        _offer: &RelayOffer,
        _admitted_at: RelayTimePoint,
        canonical_admission: &[u8],
        proof: &[u8],
    ) -> bool {
        !canonical_admission.is_empty() && proof == PROOF
    }
}

impl RelayDeliveryVerifier for AllowVerifier {
    fn verify_accepted_delivery(
        &self,
        _reservation: &RelayReservation,
        _evidence: &RelayDeliveryEvidence,
        _settled_at: RelayTimePoint,
        canonical_settlement: &[u8],
        proof: &[u8],
    ) -> bool {
        !canonical_settlement.is_empty() && proof == PROOF
    }
}

impl RelayTerminalVerifier for AllowVerifier {
    fn verify_no_delivery_transition(
        &self,
        _reservation: &RelayReservation,
        _terminal: RelayReservationState,
        _closed_at: RelayTimePoint,
        canonical_transition: &[u8],
        proof: &[u8],
    ) -> bool {
        !canonical_transition.is_empty() && proof == PROOF
    }
}

impl RelayRecoveryTipVerifier for AllowVerifier {
    fn verify_recovery_tip(
        &self,
        generation: u64,
        canonical_snapshot: &[u8],
        canonical_tip: &[u8],
        evidence: &[u8],
    ) -> bool {
        evidence == PROOF
            && !canonical_snapshot.is_empty()
            && canonical_tip.starts_with(b"wobbegong/relay-recovery-tip/v1")
            && canonical_tip.ends_with(canonical_snapshot)
            && canonical_tip
                .windows(8)
                .any(|bytes| bytes == generation.to_be_bytes())
    }
}

fn relay_id(value: u128) -> RelayId {
    RelayId::new(value).expect("nonzero test relay ID")
}

fn operator(byte: u8) -> OperatorId {
    OperatorId::from_digest([byte; 32]).expect("nonzero test operator")
}

fn link(byte: u8) -> PhysicalLinkId {
    PhysicalLinkId::from_digest([byte; 32]).expect("nonzero test link")
}

fn policy() -> QualificationPolicy {
    QualificationPolicy {
        observer_roster: BTreeSet::from([operator(2), operator(3), operator(4)]),
        quorum: 2,
        max_byzantine: 0,
        max_unavailable: 0,
        maximum_rtt_ms: 500,
        maximum_loss_ppm: 50_000,
        maximum_measurement_lifetime_ms: 10_000,
        maximum_time_forward_jump_ms: 10_000,
        maximum_offers: 32,
        maximum_reservations: 128,
    }
}

fn offer() -> RelayOffer {
    RelayOffer {
        offer_id: relay_id(10),
        operator: operator(1),
        physical_link: link(1),
        failure_domain: FailureDomainId::from_digest([9; 32]).unwrap(),
        generation: 1,
        advertised_bps: 10_000_000,
        protected_headroom_bps: 1_000_000,
        lanes: BTreeSet::from([RelayLane::Control, RelayLane::Event, RelayLane::UserBlob]),
        privacy: PrivacyClass::AnonymityOverlay,
        expires_at_ms: 9_000,
    }
}

fn time(unix_ms: u64) -> AuthenticatedRelayTime {
    AuthenticatedRelayTime::new(unix_ms, 1, PROOF.to_vec()).unwrap()
}

fn measurement(observer_byte: u8, measured_at_ms: u64, lower_bound_bps: u64) -> RelayMeasurement {
    RelayMeasurement {
        observer: operator(observer_byte),
        offer_generation: 1,
        lower_bound_bps,
        rtt_ms: 20,
        loss_ppm: 100,
        measured_at_ms,
        valid_until_ms: 8_000,
    }
}

fn request(sequence: u8, starts_at_ms: u64, ends_at_ms: u64) -> RelayReservationRequest {
    RelayReservationRequest {
        reservation_id: relay_id(100 + u128::from(sequence)),
        offer_id: relay_id(10),
        consumer_allocation_id: relay_id(200 + u128::from(sequence)),
        physical_reservation_id: relay_id(300 + u128::from(sequence)),
        physical_capacity: PhysicalCapacityCommitment::InstallationLedgerCommitted,
        funding_finality: FundingFinality::AnchorFinal,
        consumer_allocation_commitment: [sequence; 32],
        consumer_allocation_terminal_horizon_ms: 8_500,
        lane: RelayLane::UserBlob,
        privacy: PrivacyRequirement::AnonymityOnly,
        starts_at_ms,
        ends_at_ms,
        reserved_bps: 500_000,
    }
}

fn prepare_qualified_store(directory: &TestDirectory) -> (RelayPoolStore, RelayOffer) {
    let verifier = AllowVerifier;
    let relay_offer = offer();
    let mut store = RelayPoolStore::create(directory.path(), policy()).unwrap();
    store
        .register_offer(relay_offer.clone(), &time(100), PROOF, &verifier)
        .unwrap();
    store
        .record_measurement(
            relay_offer.offer_id,
            measurement(2, 110, 8_000_000),
            &time(110),
            PROOF,
            &verifier,
        )
        .unwrap();
    store
        .record_measurement(
            relay_offer.offer_id,
            measurement(3, 111, 9_000_000),
            &time(111),
            PROOF,
            &verifier,
        )
        .unwrap();
    (store, relay_offer)
}

fn populate_every_outcome(
    directory: &TestDirectory,
) -> (
    RelayPoolStore,
    [RelayReservationRequest; 4],
    RelayDeliveryEvidence,
    RelaySettlementReceipt,
) {
    let verifier = AllowVerifier;
    let (mut store, _) = prepare_qualified_store(directory);
    let requests = [
        request(1, 200, 400),
        request(2, 200, 400),
        request(3, 200, 320),
        request(4, 200, 600),
    ];
    for (index, request) in requests.iter().copied().enumerate() {
        store
            .reserve(
                request,
                &time(120 + u64::try_from(index).unwrap()),
                PROOF,
                &verifier,
            )
            .unwrap();
    }
    let evidence = RelayDeliveryEvidence {
        reservation_id: requests[0].reservation_id,
        consumer_allocation_id: requests[0].consumer_allocation_id,
        delivered_bytes: 5_000,
        interval_start_ms: 200,
        interval_end_ms: 300,
        delivered_duration_ms: 100,
        verification: DeliveryVerification::Accepted,
    };
    let receipt = store
        .settle_delivery(evidence, &time(300), PROOF, &verifier)
        .unwrap();
    store
        .close_without_delivery(
            requests[1].reservation_id,
            RelayReservationState::Cancelled,
            &time(301),
            PROOF,
            &verifier,
        )
        .unwrap();
    store
        .close_without_delivery(
            requests[2].reservation_id,
            RelayReservationState::Expired,
            &time(320),
            PROOF,
            &verifier,
        )
        .unwrap();
    (store, requests, evidence, receipt)
}

#[test]
fn restart_rebuilds_every_outcome_replay_set_capacity_and_time_watermark() {
    let directory = TestDirectory::new("complete-state");
    let verifier = AllowVerifier;
    let (store, requests, evidence, receipt) = populate_every_outcome(&directory);
    let before = store.snapshot().unwrap();
    let generation = store.generation();
    assert_eq!(generation, 10);
    assert_eq!(before.authenticated_time_watermark().unix_ms, 320);
    assert_eq!(
        store.qualified_capacity(relay_id(10), 500).unwrap(),
        7_000_000
    );
    assert_eq!(
        store.scale_report(500, 0).unwrap().demand_upper_bound_bps,
        500_000
    );
    let canonical_receipt = receipt.canonical_bytes();
    assert!(canonical_receipt.starts_with(b"wobbegong/relay-provisional-settlement-receipt/v1"));
    drop(store);

    let mut recovered = RelayPoolStore::open_local_unanchored(directory.path(), policy()).unwrap();
    assert_eq!(recovered.generation(), generation);
    assert_eq!(recovered.snapshot().unwrap(), before);
    let directly_recovered_receipt = recovered
        .settlement_receipt(requests[0].reservation_id)
        .unwrap()
        .expect("settled receipt was rebuilt");
    assert_eq!(directly_recovered_receipt, receipt);
    assert_eq!(
        directly_recovered_receipt.canonical_bytes(),
        canonical_receipt
    );
    assert_eq!(
        recovered.snapshot().unwrap().authenticated_time_watermark(),
        RelayTimePoint {
            unix_ms: 320,
            authority_epoch: 1
        }
    );
    assert_eq!(
        recovered
            .scale_report(500, 0)
            .unwrap()
            .demand_upper_bound_bps,
        500_000
    );

    // Exact retries use the rebuilt retained records without moving durable
    // generation or requiring a newer authenticated-time watermark.
    recovered
        .register_offer(offer(), &time(100), PROOF, &verifier)
        .unwrap();
    recovered
        .record_measurement(
            relay_id(10),
            measurement(2, 110, 8_000_000),
            &time(110),
            PROOF,
            &verifier,
        )
        .unwrap();
    recovered
        .reserve(requests[3], &time(123), PROOF, &verifier)
        .unwrap();
    let replayed_receipt = recovered
        .settle_delivery(evidence, &time(300), PROOF, &verifier)
        .unwrap();
    assert_eq!(replayed_receipt, receipt);
    assert_eq!(replayed_receipt.canonical_bytes(), canonical_receipt);
    recovered
        .close_without_delivery(
            requests[1].reservation_id,
            RelayReservationState::Cancelled,
            &time(301),
            PROOF,
            &verifier,
        )
        .unwrap();
    recovered
        .close_without_delivery(
            requests[2].reservation_id,
            RelayReservationState::Expired,
            &time(320),
            PROOF,
            &verifier,
        )
        .unwrap();
    assert_eq!(recovered.generation(), generation);

    assert_recovered_replay_sets(&mut recovered, &requests, &verifier);
    assert_eq!(recovered.generation(), generation);
    assert_eq!(recovered.snapshot().unwrap(), before);
}

fn assert_recovered_replay_sets(
    recovered: &mut RelayPoolStore,
    requests: &[RelayReservationRequest; 4],
    verifier: &AllowVerifier,
) {
    let mut reused_allocation = request(9, 400, 700);
    reused_allocation.consumer_allocation_id = requests[0].consumer_allocation_id;
    assert!(matches!(
        recovered.reserve(reused_allocation, &time(321), PROOF, verifier),
        Err(RelayStoreError::Transition(
            RelayError::ConsumerAllocationAlreadyUsed
        ))
    ));
    let mut reused_commitment = request(10, 400, 700);
    reused_commitment.consumer_allocation_commitment = requests[1].consumer_allocation_commitment;
    assert!(matches!(
        recovered.reserve(reused_commitment, &time(321), PROOF, verifier),
        Err(RelayStoreError::Transition(
            RelayError::ConsumerAllocationAlreadyUsed
        ))
    ));
    let mut reused_physical = request(11, 400, 700);
    reused_physical.physical_reservation_id = requests[2].physical_reservation_id;
    assert!(matches!(
        recovered.reserve(reused_physical, &time(321), PROOF, verifier),
        Err(RelayStoreError::Transition(
            RelayError::PhysicalReservationAlreadyUsed
        ))
    ));
}

#[test]
fn partial_header_length_is_checked_before_any_complement_byte_arrives() {
    for complement_bytes in 0..8 {
        for payload_length in [1_u64, u64::MAX] {
            let directory = TestDirectory::new("partial-length");
            drop(RelayPoolStore::create(directory.path(), policy()).unwrap());
            let original = fs::read(directory.journal()).unwrap();
            let mut candidate = original.clone();
            candidate.extend_from_slice(FRAME_MAGIC);
            candidate.extend_from_slice(&payload_length.to_le_bytes());
            candidate.extend_from_slice(&(!payload_length).to_le_bytes()[..complement_bytes]);
            rewrite(&directory.journal(), &candidate);
            let result = RelayPoolStore::open_local_unanchored(directory.path(), policy());
            if payload_length == u64::MAX {
                assert!(matches!(result, Err(RelayStoreError::CorruptJournal(_))));
                assert_eq!(fs::read(directory.journal()).unwrap(), candidate);
            } else {
                let _recovered = result.expect("bounded partial header recovers");
                assert_eq!(fs::read(directory.journal()).unwrap(), original);
            }
        }
    }
}

#[test]
fn only_an_exact_incomplete_final_frame_is_repaired() {
    let directory = TestDirectory::new("torn-tail");
    let (store, _) = prepare_qualified_store(&directory);
    let expected = store.snapshot().unwrap();
    let expected_tip = store.recovery_tip().unwrap();
    let generation = store.generation();
    let complete_length = fs::metadata(directory.journal()).unwrap().len();
    drop(store);

    let mut journal = OpenOptions::new()
        .append(true)
        .open(directory.journal())
        .unwrap();
    journal.write_all(&FRAME_MAGIC[..7]).unwrap();
    journal.sync_all().unwrap();
    drop(journal);

    let recovered = RelayPoolStore::open_verified(
        directory.path(),
        policy(),
        &expected_tip,
        PROOF,
        &AllowVerifier,
    )
    .unwrap();
    assert_eq!(
        recovered.recovery_mode(),
        RelayRecoveryMode::ExternallyVerifiedTip
    );
    assert_eq!(recovered.snapshot().unwrap(), expected);
    assert_eq!(recovered.generation(), generation);
    assert_eq!(
        fs::metadata(directory.journal()).unwrap().len(),
        complete_length
    );
    drop(recovered);

    let mut journal = OpenOptions::new()
        .append(true)
        .open(directory.journal())
        .unwrap();
    journal.write_all(b"BAD").unwrap();
    journal.sync_all().unwrap();
    drop(journal);
    assert!(matches!(
        RelayPoolStore::open_local_unanchored(directory.path(), policy()),
        Err(RelayStoreError::CorruptJournal(_))
    ));
}

#[test]
fn incomplete_or_empty_initializer_fails_closed() {
    let empty = TestDirectory::new("empty-existing");
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(empty.journal())
        .unwrap();
    assert!(matches!(
        RelayPoolStore::open_local_unanchored(empty.path(), policy()),
        Err(RelayStoreError::CorruptJournal(_))
    ));

    let torn = TestDirectory::new("torn-initializer");
    let mut journal = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(torn.journal())
        .unwrap();
    journal.write_all(&FRAME_MAGIC[..5]).unwrap();
    journal.sync_all().unwrap();
    drop(journal);
    assert!(matches!(
        RelayPoolStore::open_local_unanchored(torn.path(), policy()),
        Err(RelayStoreError::CorruptJournal(_))
    ));
}

#[test]
fn checksum_corruption_and_unknown_snapshot_versions_are_rejected() {
    let corrupt_directory = TestDirectory::new("checksum-corrupt");
    let (store, _) = prepare_qualified_store(&corrupt_directory);
    drop(store);
    let mut bytes = fs::read(corrupt_directory.journal()).unwrap();
    *bytes.last_mut().unwrap() ^= 0xff;
    rewrite(&corrupt_directory.journal(), &bytes);
    assert!(matches!(
        RelayPoolStore::open_local_unanchored(corrupt_directory.path(), policy()),
        Err(RelayStoreError::CorruptJournal(_))
    ));

    let version_directory = TestDirectory::new("unknown-version");
    let store = RelayPoolStore::create(version_directory.path(), policy()).unwrap();
    drop(store);
    let mut bytes = fs::read(version_directory.journal()).unwrap();
    let payload_length = frame_payload_length(&bytes, 0);
    bytes[HEADER_BYTES..HEADER_BYTES + 2].copy_from_slice(&99_u16.to_le_bytes());
    rewrite_frame_checksum(&mut bytes, 0, payload_length);
    rewrite(&version_directory.journal(), &bytes);
    assert!(matches!(
        RelayPoolStore::open_local_unanchored(version_directory.path(), policy()),
        Err(RelayStoreError::UnsupportedSnapshotVersion(99))
    ));
}

#[test]
fn generation_gaps_policy_changes_and_concurrent_owners_fail_closed() {
    let locked_directory = TestDirectory::new("exclusive");
    let store = RelayPoolStore::create(locked_directory.path(), policy()).unwrap();
    assert!(matches!(
        RelayPoolStore::open_local_unanchored(locked_directory.path(), policy()),
        Err(RelayStoreError::AlreadyOpen(_))
    ));
    drop(store);

    let mut changed_policy = policy();
    changed_policy.maximum_offers -= 1;
    assert!(matches!(
        RelayPoolStore::open_local_unanchored(locked_directory.path(), changed_policy),
        Err(RelayStoreError::PolicyMismatch)
    ));

    let generation_directory = TestDirectory::new("generation-gap");
    let (store, _) = prepare_qualified_store(&generation_directory);
    drop(store);
    let mut bytes = fs::read(generation_directory.journal()).unwrap();
    let first_payload_length = frame_payload_length(&bytes, 0);
    let second_frame = HEADER_BYTES + first_payload_length + TRAILER_BYTES;
    let second_payload_length = frame_payload_length(&bytes, second_frame);
    let generation_offset = second_frame + HEADER_BYTES + 2;
    bytes[generation_offset..generation_offset + 8].copy_from_slice(&9_u64.to_le_bytes());
    rewrite_frame_checksum(&mut bytes, second_frame, second_payload_length);
    rewrite(&generation_directory.journal(), &bytes);
    assert!(matches!(
        RelayPoolStore::open_local_unanchored(generation_directory.path(), policy()),
        Err(RelayStoreError::CorruptJournal(_))
    ));
}

#[test]
fn create_and_open_existing_never_reset_a_missing_or_existing_journal() {
    let missing = TestDirectory::new("missing-journal");
    assert!(matches!(
        RelayPoolStore::open_local_unanchored(missing.path(), policy()),
        Err(RelayStoreError::MissingJournal(_))
    ));
    assert!(!missing.journal().exists());

    let store = RelayPoolStore::create(missing.path(), policy()).unwrap();
    let durable_length = fs::metadata(missing.journal()).unwrap().len();
    assert!(durable_length > 0);
    assert!(matches!(
        RelayPoolStore::create(missing.path(), policy()),
        Err(RelayStoreError::AlreadyOpen(_))
    ));
    drop(store);
    assert!(matches!(
        RelayPoolStore::create(missing.path(), policy()),
        Err(RelayStoreError::AlreadyInitialized(_))
    ));
    assert_eq!(
        fs::metadata(missing.journal()).unwrap().len(),
        durable_length
    );
}

#[test]
fn exact_authenticated_tip_rejects_complete_prefix_rollback() {
    let directory = TestDirectory::new("expected-tip-rollback");
    let verifier = AllowVerifier;
    let (mut store, _) = prepare_qualified_store(&directory);
    let prefix_tip = store.recovery_tip().unwrap();
    let prefix_length = fs::metadata(directory.journal()).unwrap().len();
    store
        .reserve(request(1, 200, 400), &time(120), PROOF, &verifier)
        .unwrap();
    let latest_tip = store.recovery_tip().unwrap();
    let retained = latest_tip.canonical_bytes();
    assert_eq!(
        RelayRecoveryTip::from_canonical_bytes(&retained).unwrap(),
        latest_tip
    );
    drop(store);

    OpenOptions::new()
        .write(true)
        .open(directory.journal())
        .unwrap()
        .set_len(prefix_length)
        .unwrap();
    assert!(matches!(
        RelayPoolStore::open_verified(directory.path(), policy(), &latest_tip, PROOF, &verifier),
        Err(RelayStoreError::RecoveryTipMismatch { .. })
    ));
    assert_eq!(
        fs::metadata(directory.journal()).unwrap().len(),
        prefix_length
    );

    let recovered =
        RelayPoolStore::open_verified(directory.path(), policy(), &prefix_tip, PROOF, &verifier)
            .unwrap();
    assert_eq!(
        recovered.recovery_mode(),
        RelayRecoveryMode::ExternallyVerifiedTip
    );
    assert_eq!(recovered.recovery_tip().unwrap(), prefix_tip);
}

#[test]
fn verified_open_requires_evidence_and_exact_verifier_acceptance() {
    struct RejectTip;
    impl RelayRecoveryTipVerifier for RejectTip {
        fn verify_recovery_tip(
            &self,
            _generation: u64,
            _canonical_snapshot: &[u8],
            _canonical_tip: &[u8],
            _evidence: &[u8],
        ) -> bool {
            false
        }
    }

    let directory = TestDirectory::new("tip-verifier");
    let store = RelayPoolStore::create(directory.path(), policy()).unwrap();
    let tip = store.recovery_tip().unwrap();
    drop(store);
    assert!(matches!(
        RelayPoolStore::open_verified(directory.path(), policy(), &tip, b"", &AllowVerifier),
        Err(RelayStoreError::RecoveryTipEvidenceRequired)
    ));
    assert!(matches!(
        RelayPoolStore::open_verified(directory.path(), policy(), &tip, PROOF, &RejectTip),
        Err(RelayStoreError::RecoveryTipAuthenticationFailed)
    ));
}

#[test]
fn no_op_or_multi_record_successors_cannot_be_smuggled_by_rechecksumming() {
    let directory = TestDirectory::new("invalid-successor");
    let (store, _) = prepare_qualified_store(&directory);
    drop(store);
    let bytes = fs::read(directory.journal()).unwrap();
    let starts = frame_starts(&bytes);
    let last_start = *starts.last().unwrap();
    let mut duplicate = bytes[last_start..].to_vec();
    let generation_offset = HEADER_BYTES + 2;
    let previous_generation = u64::from_le_bytes(
        duplicate[generation_offset..generation_offset + 8]
            .try_into()
            .unwrap(),
    );
    duplicate[generation_offset..generation_offset + 8]
        .copy_from_slice(&(previous_generation + 1).to_le_bytes());
    let duplicate_payload_length = frame_payload_length(&duplicate, 0);
    rewrite_frame_checksum(&mut duplicate, 0, duplicate_payload_length);
    let mut journal = OpenOptions::new()
        .append(true)
        .open(directory.journal())
        .unwrap();
    journal.write_all(&duplicate).unwrap();
    journal.sync_all().unwrap();
    drop(journal);

    assert!(matches!(
        RelayPoolStore::open_local_unanchored(directory.path(), policy()),
        Err(RelayStoreError::CorruptJournal(_))
    ));
}

#[test]
fn invalid_receipt_and_validly_reencoded_forgery_fail_closed_at_their_boundaries() {
    let invalid = TestDirectory::new("invalid-receipt");
    let (store, _, _, _) = populate_every_outcome(&invalid);
    drop(store);
    let mut invalid_bytes = fs::read(invalid.journal()).unwrap();
    let invalid_start = *frame_starts(&invalid_bytes).last().unwrap();
    let invalid_payload_length = frame_payload_length(&invalid_bytes, invalid_start);
    let payload_start = invalid_start + HEADER_BYTES;
    let payload_end = payload_start + invalid_payload_length;
    let original = 5_000_u128.to_le_bytes();
    let replacement = 4_000_u128.to_le_bytes();
    let receipt_value = invalid_bytes[payload_start..payload_end]
        .windows(original.len())
        .rposition(|window| window == original)
        .expect("receipt verified-byte field is present")
        + payload_start;
    invalid_bytes[receipt_value..receipt_value + replacement.len()].copy_from_slice(&replacement);
    rewrite_frame_checksum(&mut invalid_bytes, invalid_start, invalid_payload_length);
    rewrite(&invalid.journal(), &invalid_bytes);
    assert!(matches!(
        RelayPoolStore::open_local_unanchored(invalid.path(), policy()),
        Err(RelayStoreError::CorruptJournal(_))
    ));

    // A malicious party can rewrite an entire structurally valid local
    // history, including both copies of the claimed bytes in each later full
    // snapshot. Local-only recovery is intentionally not authentication; the
    // externally retained exact tip is what rejects this forgery.
    let forged = TestDirectory::new("forged-valid-receipt");
    let (store, requests, _, genuine_receipt) = populate_every_outcome(&forged);
    let genuine_tip = store.recovery_tip().unwrap();
    drop(store);
    let mut forged_bytes = fs::read(forged.journal()).unwrap();
    let starts = frame_starts(&forged_bytes);
    let mut replacements = 0_usize;
    for frame_start in starts {
        let payload_length = frame_payload_length(&forged_bytes, frame_start);
        let start = frame_start + HEADER_BYTES;
        let end = start + payload_length;
        let mut position = start;
        while position + original.len() <= end {
            if forged_bytes[position..position + original.len()] == original {
                forged_bytes[position..position + replacement.len()].copy_from_slice(&replacement);
                replacements += 1;
                position += replacement.len();
            } else {
                position += 1;
            }
        }
        if forged_bytes[start..end]
            .windows(replacement.len())
            .any(|window| window == replacement)
        {
            rewrite_frame_checksum(&mut forged_bytes, frame_start, payload_length);
        }
    }
    assert!(replacements >= 2);
    rewrite(&forged.journal(), &forged_bytes);

    let locally_recovered = RelayPoolStore::open_local_unanchored(forged.path(), policy()).unwrap();
    let forged_receipt = locally_recovered
        .settlement_receipt(requests[0].reservation_id)
        .unwrap()
        .unwrap();
    assert_ne!(forged_receipt, genuine_receipt);
    assert_eq!(forged_receipt.verified_bytes, 4_000);
    assert_eq!(
        locally_recovered.recovery_mode(),
        RelayRecoveryMode::LocalUnanchored
    );
    drop(locally_recovered);
    assert!(matches!(
        RelayPoolStore::open_verified(forged.path(), policy(), &genuine_tip, PROOF, &AllowVerifier),
        Err(RelayStoreError::RecoveryTipMismatch { .. })
    ));
}

#[test]
fn journal_quota_and_external_length_drift_fail_before_state_use() {
    let quota = TestDirectory::new("journal-quota");
    let store = RelayPoolStore::create(quota.path(), policy()).unwrap();
    drop(store);
    OpenOptions::new()
        .write(true)
        .open(quota.journal())
        .unwrap()
        .set_len(MAX_RELAY_JOURNAL_BYTES + 1)
        .unwrap();
    assert!(matches!(
        RelayPoolStore::open_local_unanchored(quota.path(), policy()),
        Err(RelayStoreError::JournalQuotaExceeded { .. })
    ));

    let drift = TestDirectory::new("journal-length-drift");
    let (mut store, _) = prepare_qualified_store(&drift);
    OpenOptions::new()
        .append(true)
        .open(drift.journal())
        .unwrap()
        .write_all(&FRAME_MAGIC[..1])
        .unwrap();
    assert!(matches!(
        store.snapshot(),
        Err(RelayStoreError::JournalLengthDrift { .. })
    ));
    assert!(matches!(
        store.reserve(request(1, 200, 400), &time(120), PROOF, &AllowVerifier),
        Err(RelayStoreError::JournalLengthDrift { .. })
    ));
}

fn frame_starts(bytes: &[u8]) -> Vec<usize> {
    let mut starts = Vec::new();
    let mut position = 0;
    while position < bytes.len() {
        starts.push(position);
        let payload_length = frame_payload_length(bytes, position);
        position += HEADER_BYTES + payload_length + TRAILER_BYTES;
    }
    assert_eq!(position, bytes.len());
    starts
}

fn frame_payload_length(bytes: &[u8], frame_start: usize) -> usize {
    assert_eq!(
        &bytes[frame_start..frame_start + FRAME_MAGIC.len()],
        FRAME_MAGIC
    );
    u64::from_le_bytes(bytes[frame_start + 8..frame_start + 16].try_into().unwrap())
        .try_into()
        .unwrap()
}

fn rewrite_frame_checksum(bytes: &mut [u8], frame_start: usize, payload_length: usize) {
    let payload_start = frame_start + HEADER_BYTES;
    let payload_end = payload_start + payload_length;
    let checksum = checksum(&bytes[payload_start..payload_end]);
    bytes[payload_end..payload_end + TRAILER_BYTES].copy_from_slice(&checksum.to_le_bytes());
}

fn rewrite(path: &Path, bytes: &[u8]) {
    let mut journal = OpenOptions::new().write(true).open(path).unwrap();
    journal.seek(SeekFrom::Start(0)).unwrap();
    journal.write_all(bytes).unwrap();
    journal
        .set_len(u64::try_from(bytes.len()).unwrap())
        .unwrap();
    journal.sync_all().unwrap();
}

fn checksum(bytes: &[u8]) -> u64 {
    let mut value = 0xcbf2_9ce4_8422_2325_u64;
    for byte in bytes {
        value ^= u64::from(*byte);
        value = value.wrapping_mul(0x0100_0000_01b3);
    }
    value
}
