use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::rc::Rc;

use wobbegong_federation_clearing::{
    AnchorId, AnchorObservation, AnchorPolicy, AnchorReceipt, AnchorReport,
    AuthenticatedClearingTime, BearerNote, CANONICAL_NOTE_VERSION, CanonicalEncode, Checkpoint,
    CheckpointPackage, ClearingConfig, ClearingEngine, ClearingError, DestinationId, Digest,
    FederationId, Finality, FinalizedCheckpoint, HARD_MAX_ANCHOR_ROSTER_MEMBERS,
    HARD_MAX_AUTHENTICATED_TIME_EVIDENCE_BYTES, HARD_MAX_CHECKPOINT_SNAPSHOT_BYTES,
    HARD_MAX_PERSISTED_ENVELOPE_BYTES, HARD_MAX_REDEMPTION_CRYPTO_WORK_UNITS,
    HARD_MAX_REDEMPTION_REQUEST_BYTES, HARD_MAX_SUPPORTED_CANONICAL_VERSIONS,
    MemoryStateRepository, MintKeyId, PresentedNote, Purpose, RedemptionRequest, ResourceClass,
    StateRepository, StoreError, StoredSnapshot, TokenNonce, VerificationHooks,
    select_latest_anchor_final, validate_finalized_checkpoint,
};

const NOW: u64 = 900;
const NOTE_EXPIRY: u64 = 1_000;
const REQUEST_EXPIRY: u64 = 950;
const AUTHORITY_EPOCH: u64 = 19;

type NoteMutation = Box<dyn Fn(&mut PresentedNote)>;
type RequestMutation = Box<dyn Fn(&mut RedemptionRequest)>;
type ErrorPredicate = fn(&ClearingError) -> bool;

/// Deliberately non-cryptographic test double.  Production code cannot obtain a
/// verifier from this crate and must inject real, audited primitives.
#[derive(Debug, Clone, Copy, Default)]
struct FakeVerification;

impl FakeVerification {
    fn pseudo_digest(domain: &[u8], message: &[u8]) -> Digest {
        fn mix(mut state: u64, bytes: &[u8]) -> u64 {
            for byte in bytes {
                state ^= u64::from(*byte);
                state = state.wrapping_mul(0x0000_0100_0000_01b3);
                state ^= state.rotate_left(17);
            }
            state
        }

        let mut output = [0u8; 32];
        let mut state = mix(0xcbf2_9ce4_8422_2325, domain);
        state = mix(state, &(domain.len() as u64).to_be_bytes());
        state = mix(state, message);
        for lane in 0..4u64 {
            state = mix(
                state ^ lane.wrapping_mul(0x9e37_79b9_7f4a_7c15),
                &(message.len() as u64).to_be_bytes(),
            );
            let lane = usize::try_from(lane).expect("four digest lanes fit usize");
            output[lane * 8..(lane + 1) * 8].copy_from_slice(&state.to_be_bytes());
        }
        Digest(output)
    }

    fn joined(domain: &[u8], parts: &[&[u8]]) -> Digest {
        let mut message = Vec::new();
        for part in parts {
            let length = u32::try_from(part.len()).expect("test input length fits u32");
            message.extend_from_slice(&length.to_be_bytes());
            message.extend_from_slice(part);
        }
        Self::pseudo_digest(domain, &message)
    }

    fn note_signature(note: &BearerNote) -> Vec<u8> {
        Self::joined(
            b"test/note-signature",
            &[note.mint_key_id.as_bytes(), &note.canonical_message()],
        )
        .0
        .to_vec()
    }

    fn redemption_commitment(public_key: &[u8], opening: &[u8]) -> Digest {
        Self::joined(b"test/redemption-commitment", &[public_key, opening])
    }

    fn holder_signature(public_key: &[u8], binding: &[u8]) -> Vec<u8> {
        Self::joined(b"test/holder-signature", &[public_key, binding])
            .0
            .to_vec()
    }

    fn challenge(federation: FederationId, expiry: u64, nonce: u64) -> Vec<u8> {
        let nonce_bytes = nonce.to_be_bytes();
        let expiry_bytes = expiry.to_be_bytes();
        let mac = Self::joined(
            b"test/challenge",
            &[federation.as_bytes(), &expiry_bytes, &nonce_bytes],
        );
        let mut challenge = nonce_bytes.to_vec();
        challenge.extend_from_slice(&mac.0);
        challenge
    }

    fn authenticated_time_evidence(unix_seconds: u64, authority_epoch: u64) -> Vec<u8> {
        Self::joined(
            b"test/authenticated-clearing-time-evidence",
            &[&unix_seconds.to_be_bytes(), &authority_epoch.to_be_bytes()],
        )
        .0
        .to_vec()
    }

    fn quorum_certificate(checkpoint: &Checkpoint) -> Vec<u8> {
        Self::pseudo_digest(b"test/clearing-qc", &checkpoint.canonical_bytes())
            .0
            .to_vec()
    }

    fn checkpoint_digest(checkpoint: &Checkpoint) -> Digest {
        Self::pseudo_digest(
            b"wobbegong/checkpoint-digest/v1",
            &checkpoint.canonical_bytes(),
        )
    }

    fn anchor_receipt(package: &CheckpointPackage, anchor_id: AnchorId) -> AnchorReceipt {
        let mut receipt = AnchorReceipt {
            anchor_id,
            anchor_epoch: package.checkpoint.anchor_epoch,
            federation_id: package.checkpoint.federation_id,
            checkpoint_digest: Self::checkpoint_digest(&package.checkpoint),
            state_sequence: package.checkpoint.state_sequence,
            full_state_root: package.checkpoint.full_state_root,
            signature: Vec::new(),
        };
        receipt.signature = Self::joined(
            b"test/anchor-receipt",
            &[anchor_id.as_bytes(), &receipt.canonical_message()],
        )
        .0
        .to_vec();
        receipt
    }
}

impl VerificationHooks for FakeVerification {
    fn digest(&self, domain: &'static [u8], message: &[u8]) -> Digest {
        Self::pseudo_digest(domain, message)
    }

    fn verify_note_signature(
        &self,
        mint_key_id: &MintKeyId,
        canonical_note_message: &[u8],
        signature: &[u8],
    ) -> bool {
        // Recreate the test signature from the key supplied separately and the
        // canonical message.  The mint key is included by the caller below.
        signature.len() == 32
            && signature
                == Self::joined(
                    b"test/note-signature",
                    &[mint_key_id.as_bytes(), canonical_note_message],
                )
                .as_bytes()
    }

    fn verify_redemption_key_opening(
        &self,
        commitment: &Digest,
        redemption_public_key: &[u8],
        opening: &[u8],
    ) -> bool {
        commitment == &Self::redemption_commitment(redemption_public_key, opening)
    }

    fn verify_holder_signature(
        &self,
        redemption_public_key: &[u8],
        canonical_redemption_binding: &[u8],
        signature: &[u8],
    ) -> bool {
        signature == Self::holder_signature(redemption_public_key, canonical_redemption_binding)
    }

    fn verify_challenge(
        &self,
        federation_id: &FederationId,
        challenge: &[u8],
        request_expiry: u64,
        now: u64,
    ) -> bool {
        if challenge.len() != 40 || now > request_expiry {
            return false;
        }
        let mut nonce = [0u8; 8];
        nonce.copy_from_slice(&challenge[..8]);
        challenge == Self::challenge(*federation_id, request_expiry, u64::from_be_bytes(nonce))
    }

    fn verify_authenticated_time(
        &self,
        canonical_timed_redemption: &[u8],
        time: &AuthenticatedClearingTime,
    ) -> Option<Digest> {
        (time.evidence
            == Self::authenticated_time_evidence(time.unix_seconds, time.authority_epoch))
        .then(|| {
            Self::joined(
                b"test/authenticated-clearing-time-commitment",
                &[
                    canonical_timed_redemption,
                    &time.unix_seconds.to_be_bytes(),
                    &time.authority_epoch.to_be_bytes(),
                    &time.evidence,
                ],
            )
        })
    }

    fn verify_clearing_quorum_certificate(
        &self,
        canonical_checkpoint: &[u8],
        certificate: &[u8],
    ) -> bool {
        certificate == Self::pseudo_digest(b"test/clearing-qc", canonical_checkpoint).as_bytes()
    }

    fn verify_anchor_receipt(
        &self,
        anchor_id: &AnchorId,
        canonical_receipt_message: &[u8],
        signature: &[u8],
    ) -> bool {
        signature
            == Self::joined(
                b"test/anchor-receipt",
                &[anchor_id.as_bytes(), canonical_receipt_message],
            )
            .as_bytes()
    }
}

#[derive(Debug, Clone)]
struct CountingVerification {
    calls: Rc<Cell<usize>>,
}

impl CountingVerification {
    fn new() -> (Self, Rc<Cell<usize>>) {
        let calls = Rc::new(Cell::new(0));
        (
            Self {
                calls: calls.clone(),
            },
            calls,
        )
    }

    fn bump(&self) {
        self.calls.set(self.calls.get() + 1);
    }
}

impl VerificationHooks for CountingVerification {
    fn digest(&self, domain: &'static [u8], message: &[u8]) -> Digest {
        self.bump();
        FakeVerification.digest(domain, message)
    }

    fn verify_note_signature(
        &self,
        mint_key_id: &MintKeyId,
        canonical_note_message: &[u8],
        signature: &[u8],
    ) -> bool {
        self.bump();
        FakeVerification.verify_note_signature(mint_key_id, canonical_note_message, signature)
    }

    fn verify_redemption_key_opening(
        &self,
        commitment: &Digest,
        redemption_public_key: &[u8],
        opening: &[u8],
    ) -> bool {
        self.bump();
        FakeVerification.verify_redemption_key_opening(commitment, redemption_public_key, opening)
    }

    fn verify_holder_signature(
        &self,
        redemption_public_key: &[u8],
        canonical_redemption_binding: &[u8],
        signature: &[u8],
    ) -> bool {
        self.bump();
        FakeVerification.verify_holder_signature(
            redemption_public_key,
            canonical_redemption_binding,
            signature,
        )
    }

    fn verify_challenge(
        &self,
        federation_id: &FederationId,
        challenge: &[u8],
        request_expiry: u64,
        now: u64,
    ) -> bool {
        self.bump();
        FakeVerification.verify_challenge(federation_id, challenge, request_expiry, now)
    }

    fn verify_authenticated_time(
        &self,
        canonical_timed_redemption: &[u8],
        time: &AuthenticatedClearingTime,
    ) -> Option<Digest> {
        self.bump();
        FakeVerification.verify_authenticated_time(canonical_timed_redemption, time)
    }

    fn verify_clearing_quorum_certificate(
        &self,
        canonical_checkpoint: &[u8],
        certificate: &[u8],
    ) -> bool {
        self.bump();
        FakeVerification.verify_clearing_quorum_certificate(canonical_checkpoint, certificate)
    }

    fn verify_anchor_receipt(
        &self,
        anchor_id: &AnchorId,
        canonical_receipt_message: &[u8],
        signature: &[u8],
    ) -> bool {
        self.bump();
        FakeVerification.verify_anchor_receipt(anchor_id, canonical_receipt_message, signature)
    }
}

#[derive(Debug, Clone, Copy)]
struct PanicVerification;

impl VerificationHooks for PanicVerification {
    fn digest(&self, _domain: &'static [u8], _message: &[u8]) -> Digest {
        panic!("oversized control-plane input reached digest verification")
    }

    fn verify_note_signature(
        &self,
        _mint_key_id: &MintKeyId,
        _canonical_note_message: &[u8],
        _signature: &[u8],
    ) -> bool {
        panic!("oversized control-plane input reached note verification")
    }

    fn verify_redemption_key_opening(
        &self,
        _commitment: &Digest,
        _redemption_public_key: &[u8],
        _opening: &[u8],
    ) -> bool {
        panic!("oversized control-plane input reached opening verification")
    }

    fn verify_holder_signature(
        &self,
        _redemption_public_key: &[u8],
        _canonical_redemption_binding: &[u8],
        _signature: &[u8],
    ) -> bool {
        panic!("oversized control-plane input reached holder verification")
    }

    fn verify_challenge(
        &self,
        _federation_id: &FederationId,
        _challenge: &[u8],
        _request_expiry: u64,
        _now: u64,
    ) -> bool {
        panic!("oversized control-plane input reached challenge verification")
    }

    fn verify_authenticated_time(
        &self,
        _canonical_timed_redemption: &[u8],
        _time: &AuthenticatedClearingTime,
    ) -> Option<Digest> {
        panic!("oversized control-plane input reached time verification")
    }

    fn verify_clearing_quorum_certificate(
        &self,
        _canonical_checkpoint: &[u8],
        _certificate: &[u8],
    ) -> bool {
        panic!("oversized control-plane input reached quorum verification")
    }

    fn verify_anchor_receipt(
        &self,
        _anchor_id: &AnchorId,
        _canonical_receipt_message: &[u8],
        _signature: &[u8],
    ) -> bool {
        panic!("oversized control-plane input reached receipt verification")
    }
}

fn id(byte: u8) -> [u8; 32] {
    [byte; 32]
}

fn authenticated_time(unix_seconds: u64) -> AuthenticatedClearingTime {
    authenticated_time_at_epoch(unix_seconds, AUTHORITY_EPOCH)
}

fn authenticated_time_at_epoch(
    unix_seconds: u64,
    authority_epoch: u64,
) -> AuthenticatedClearingTime {
    AuthenticatedClearingTime {
        unix_seconds,
        authority_epoch,
        evidence: FakeVerification::authenticated_time_evidence(unix_seconds, authority_epoch),
    }
}

fn indexed_id(index: usize) -> [u8; 32] {
    let mut value = [0_u8; 32];
    value[..8].copy_from_slice(
        &u64::try_from(index)
            .expect("test index fits u64")
            .to_be_bytes(),
    );
    value
}

fn config() -> ClearingConfig {
    ClearingConfig {
        federation_id: FederationId(id(1)),
        supported_canonical_versions: BTreeSet::from([CANONICAL_NOTE_VERSION]),
        mint_epoch: 7,
        clearing_epoch: 11,
        policy_epoch: 13,
        max_notes_per_redemption: 64,
        max_crypto_blob_length: 4_096,
        max_redemption_request_bytes: 1_048_576,
        max_redemption_crypto_work_units: 512,
        max_checkpoint_snapshot_bytes: 1_048_576,
        max_persisted_envelope_bytes: 4_194_304,
        max_request_lifetime: 100,
        anchor_policy: AnchorPolicy {
            anchor_epoch: 17,
            roster: (40..45).map(|byte| AnchorId(id(byte))).collect(),
            receipt_threshold: 3,
            max_byzantine: 1,
            max_unavailable: 1,
        },
    }
}

fn engine() -> ClearingEngine<FakeVerification, MemoryStateRepository> {
    ClearingEngine::open(config(), FakeVerification, MemoryStateRepository::default()).unwrap()
}

fn presented_note(seed: u8, denomination: u64) -> PresentedNote {
    let public_key = vec![seed; 32];
    let opening = vec![seed.wrapping_add(1); 32];
    let mut note = BearerNote {
        canonical_version: CANONICAL_NOTE_VERSION,
        federation_id: FederationId(id(1)),
        mint_key_id: MintKeyId(id(2)),
        token_epoch: 5,
        resource_class: ResourceClass::Store {
            quality: "durable.standard".into(),
        },
        denomination,
        vintage: 800,
        expiry: NOTE_EXPIRY,
        backing_policy_generation: 23,
        backing_horizon: 980,
        shared_issuance_context: Digest(id(3)),
        token_nonce: TokenNonce(id(seed)),
        redemption_public_key_commitment: FakeVerification::redemption_commitment(
            &public_key,
            &opening,
        ),
        threshold_signature: Vec::new(),
    };
    note.threshold_signature = FakeVerification::note_signature(&note);
    PresentedNote {
        note,
        redemption_public_key: public_key,
        commitment_opening: opening,
        holder_signature: vec![0; 32],
    }
}

fn request(notes: Vec<PresentedNote>, nonce: u64) -> RedemptionRequest {
    RedemptionRequest {
        federation_id: FederationId(id(1)),
        policy_epoch: 13,
        notes,
        purpose: Purpose::JobBudget,
        output_commitment: Digest(id(20)),
        destination: DestinationId("site-a/job/42".into()),
        challenge: FakeVerification::challenge(FederationId(id(1)), REQUEST_EXPIRY, nonce),
        request_expiry: REQUEST_EXPIRY,
        response_encryption_key: vec![21; 32],
    }
}

fn resign<R: StateRepository>(
    engine: &ClearingEngine<FakeVerification, R>,
    request: &mut RedemptionRequest,
) {
    let binding = engine
        .redemption_binding(request)
        .unwrap()
        .canonical_bytes();
    for note in &mut request.notes {
        note.holder_signature =
            FakeVerification::holder_signature(&note.redemption_public_key, &binding);
    }
}

fn resign_note(note: &mut PresentedNote) {
    note.note.threshold_signature = FakeVerification::note_signature(&note.note);
}

fn anchor_ids() -> Vec<AnchorId> {
    config().anchor_policy.roster.into_iter().collect()
}

fn finalize<R: StateRepository>(
    engine: &mut ClearingEngine<FakeVerification, R>,
) -> wobbegong_federation_clearing::FinalizedCheckpoint {
    let candidate = engine.checkpoint_candidate().unwrap();
    let package = engine
        .seal_checkpoint(FakeVerification::quorum_certificate(&candidate))
        .unwrap();
    let receipts = anchor_ids()
        .into_iter()
        .take(3)
        .map(|anchor| FakeVerification::anchor_receipt(&package, anchor))
        .collect();
    engine.finalize_checkpoint(receipts).unwrap()
}

#[test]
fn canonical_note_fields_are_all_mint_signed() {
    let original = presented_note(5, 10);
    assert_eq!(
        original.note.canonical_message(),
        original.note.clone().canonical_message()
    );

    let mutations: Vec<NoteMutation> = vec![
        Box::new(|note| note.note.denomination += 1),
        Box::new(|note| note.note.expiry += 1),
        Box::new(|note| {
            note.note.resource_class = ResourceClass::Store {
                quality: "durable.premium".into(),
            }
        }),
        Box::new(|note| note.note.shared_issuance_context = Digest(id(99))),
        Box::new(|note| note.note.token_epoch += 1),
        Box::new(|note| note.note.backing_policy_generation += 1),
        Box::new(|note| note.note.backing_horizon += 1),
    ];

    for (index, mutate) in mutations.into_iter().enumerate() {
        let mut clearing = engine();
        let mut changed = original.clone();
        mutate(&mut changed);
        assert_ne!(
            changed.note.canonical_message(),
            original.note.canonical_message()
        );
        // Keep the holder binding valid so the rejection proves the complete
        // immutable note message is covered by the mint signature.
        let mut redemption = request(vec![changed], 100 + index as u64);
        resign(&clearing, &mut redemption);
        assert!(matches!(
            clearing.redeem(&redemption, &authenticated_time(NOW)),
            Err(ClearingError::InvalidNoteSignature { index: 0 })
        ));
    }
}

#[test]
fn complete_note_and_request_verification_rejects_each_bad_proof() {
    let cases: Vec<(RequestMutation, ErrorPredicate)> = vec![
        (
            Box::new(|request| request.notes[0].note.threshold_signature[0] ^= 1),
            |error| matches!(error, ClearingError::InvalidNoteSignature { index: 0 }),
        ),
        (
            Box::new(|request| request.notes[0].commitment_opening[0] ^= 1),
            |error| {
                matches!(
                    error,
                    ClearingError::InvalidRedemptionKeyOpening { index: 0 }
                )
            },
        ),
        (
            Box::new(|request| request.notes[0].holder_signature[0] ^= 1),
            |error| matches!(error, ClearingError::InvalidHolderSignature { index: 0 }),
        ),
    ];

    for (index, (mutate, expected)) in cases.into_iter().enumerate() {
        let mut clearing = engine();
        let mut redemption = request(vec![presented_note(6, 10)], 200 + index as u64);
        resign(&clearing, &mut redemption);
        mutate(&mut redemption);
        let error = clearing
            .redeem(&redemption, &authenticated_time(NOW))
            .unwrap_err();
        assert!(expected(&error), "unexpected error: {error:?}");
    }

    let mut clearing = engine();
    let mut bad_challenge = request(vec![presented_note(7, 10)], 210);
    bad_challenge.challenge[12] ^= 1;
    resign(&clearing, &mut bad_challenge);
    assert!(matches!(
        clearing.redeem(&bad_challenge, &authenticated_time(NOW)),
        Err(ClearingError::InvalidChallenge)
    ));

    let mut clearing = engine();
    let mut expired_note = presented_note(8, 10);
    expired_note.note.expiry = NOW - 1;
    resign_note(&mut expired_note);
    let mut redemption = request(vec![expired_note], 211);
    resign(&clearing, &mut redemption);
    assert!(matches!(
        clearing.redeem(&redemption, &authenticated_time(NOW)),
        Err(ClearingError::NoteTerminalHorizonPassed { index: 0, .. })
    ));

    let mut clearing = engine();
    let mut expired_backing = presented_note(68, 10);
    expired_backing.note.backing_horizon = NOW - 1;
    resign_note(&mut expired_backing);
    let mut redemption = request(vec![expired_backing], 214);
    resign(&clearing, &mut redemption);
    assert!(matches!(
        clearing.redeem(&redemption, &authenticated_time(NOW)),
        Err(ClearingError::NoteTerminalHorizonPassed {
            index: 0,
            terminal_horizon
        }) if terminal_horizon == NOW - 1
    ));

    let mut clearing = engine();
    let mut expired_request = request(vec![presented_note(9, 10)], 212);
    expired_request.request_expiry = NOW - 1;
    expired_request.challenge = FakeVerification::challenge(
        expired_request.federation_id,
        expired_request.request_expiry,
        212,
    );
    resign(&clearing, &mut expired_request);
    assert!(matches!(
        clearing.redeem(&expired_request, &authenticated_time(NOW)),
        Err(ClearingError::RequestExpired { .. })
    ));

    let mut clearing = engine();
    let mut empty_signature = request(vec![presented_note(10, 10)], 213);
    resign(&clearing, &mut empty_signature);
    empty_signature.notes[0].note.threshold_signature.clear();
    assert!(matches!(
        clearing.redeem(&empty_signature, &authenticated_time(NOW)),
        Err(ClearingError::InvalidBlobLength {
            field: "threshold mint signature",
            ..
        })
    ));
}

#[test]
fn nullifier_is_destination_independent_and_blocks_all_rebinding() {
    let mut clearing = engine();
    let note = presented_note(11, 10);
    let nullifier = clearing.derive_nullifier(&note.note);
    let mut original = request(vec![note.clone()], 300);
    resign(&clearing, &mut original);
    clearing
        .redeem(&original, &authenticated_time(NOW))
        .unwrap();

    for (index, (destination, purpose)) in [
        ("site-b/job/42", Purpose::JobBudget),
        ("site-a/exchange/7", Purpose::ExchangeInput),
        ("site-c/reservation/9", Purpose::ReservationFunding),
        ("site-d/reservation-bond/10", Purpose::ReservationBond),
    ]
    .into_iter()
    .enumerate()
    {
        let index_u64 = u64::try_from(index).expect("four rebound cases fit u64");
        let index_u8 = u8::try_from(index).expect("four rebound cases fit u8");
        let mut rebound = request(vec![note.clone()], 301 + index_u64);
        rebound.destination = DestinationId(destination.into());
        rebound.purpose = purpose;
        rebound.output_commitment = Digest(id(30 + index_u8));
        resign(&clearing, &mut rebound);
        assert_eq!(clearing.derive_nullifier(&rebound.notes[0].note), nullifier);
        assert!(matches!(
            clearing.redeem(&rebound, &authenticated_time(NOW)),
            Err(ClearingError::NullifierAlreadySpent)
        ));
    }
    assert_eq!(clearing.state().transition_sequence, 1);
}

#[test]
fn exact_replay_is_idempotent_without_a_second_transition() {
    let mut clearing = engine();
    let mut redemption = request(vec![presented_note(12, 7)], 400);
    resign(&clearing, &mut redemption);
    let first = clearing
        .redeem(&redemption, &authenticated_time(NOW))
        .unwrap();
    assert_eq!(first.record.accepted_at, NOW);
    assert_ne!(
        first.record.accepted_at, redemption.request_expiry,
        "the holder-controlled request expiry is not the acceptance time"
    );
    let mut backdated_record = first.record.clone();
    backdated_record.accepted_at -= 1;
    assert_ne!(
        first.record.canonical_bytes(),
        backdated_record.canonical_bytes(),
        "acceptance time is covered by canonical authorization evidence"
    );
    let root_after_first = clearing.current_state_root();
    let second = clearing
        .redeem(&redemption, &authenticated_time(NOW))
        .unwrap();
    assert_eq!(first, second);
    let after_expiry = clearing
        .redeem(&redemption, &authenticated_time(NOTE_EXPIRY + 500))
        .unwrap();
    assert_eq!(first, after_expiry);
    assert_eq!(clearing.state().transition_sequence, 1);
    assert_eq!(clearing.current_state_root(), root_after_first);
}

#[test]
fn authenticated_time_watermark_blocks_backdating_but_not_exact_replay() {
    let mut clearing = engine();
    let mut first = request(vec![presented_note(77, 7)], 401);
    resign(&clearing, &mut first);
    let accepted = clearing.redeem(&first, &authenticated_time(NOW)).unwrap();
    assert_eq!(accepted.record.accepted_at, NOW);
    assert_eq!(accepted.record.accepted_authority_epoch, AUTHORITY_EPOCH);
    assert_ne!(
        accepted.record.accepted_time_evidence_commitment,
        Digest::ZERO
    );
    assert_eq!(clearing.state().time_watermark, NOW);
    assert_eq!(
        clearing.state().time_authority_epoch_watermark,
        AUTHORITY_EPOCH
    );

    let deliberately_invalid_replay_time = AuthenticatedClearingTime {
        unix_seconds: 0,
        authority_epoch: 0,
        evidence: Vec::new(),
    };
    assert_eq!(
        clearing
            .redeem(&first, &deliberately_invalid_replay_time)
            .unwrap(),
        accepted,
        "an exact replay returns retained state without requiring a fresh time proof"
    );
    assert_eq!(
        clearing
            .redeem(&first, &authenticated_time(NOTE_EXPIRY + 500))
            .unwrap()
            .record
            .accepted_at,
        NOW,
        "replay time cannot rewrite or backdate clearing-authenticated provenance"
    );
    assert_eq!(clearing.state().time_watermark, NOW);

    let mut backdated = request(vec![presented_note(78, 7)], 402);
    resign(&clearing, &mut backdated);
    let root = clearing.current_state_root();
    assert!(matches!(
        clearing.redeem(&backdated, &authenticated_time(NOW - 1)),
        Err(ClearingError::AuthenticatedTimeRollback {
            now,
            watermark
        }) if now == NOW - 1 && watermark == NOW
    ));
    assert_eq!(clearing.state().transition_sequence, 1);
    assert_eq!(clearing.state().time_watermark, NOW);
    assert_eq!(
        clearing.state().time_authority_epoch_watermark,
        AUTHORITY_EPOCH
    );
    assert_eq!(clearing.current_state_root(), root);

    let (_, repository) = clearing.into_parts();
    let mut reopened = ClearingEngine::open(config(), FakeVerification, repository).unwrap();
    assert_eq!(reopened.state().time_watermark, NOW);
    assert_eq!(
        reopened.authenticated_time_watermark().authority_epoch,
        AUTHORITY_EPOCH
    );
    resign(&reopened, &mut backdated);
    assert!(matches!(
        reopened.redeem(&backdated, &authenticated_time(NOW - 1)),
        Err(ClearingError::AuthenticatedTimeRollback { .. })
    ));
    reopened
        .redeem(&backdated, &authenticated_time(NOW))
        .expect("equal authenticated time is nondecreasing");
    assert_eq!(reopened.state().transition_sequence, 2);
    assert_eq!(reopened.state().time_watermark, NOW);
}

#[test]
fn authenticated_authority_epoch_is_component_wise_monotonic_across_restart() {
    let mut clearing = engine();
    let mut first = request(vec![presented_note(85, 7)], 407);
    resign(&clearing, &mut first);
    clearing
        .redeem(&first, &authenticated_time_at_epoch(NOW, AUTHORITY_EPOCH))
        .unwrap();

    let (_, repository) = clearing.into_parts();
    let mut reopened = ClearingEngine::open(config(), FakeVerification, repository).unwrap();
    let mut second = request(vec![presented_note(86, 7)], 408);
    resign(&reopened, &mut second);
    assert!(matches!(
        reopened.redeem(
            &second,
            &authenticated_time_at_epoch(NOW + 1, AUTHORITY_EPOCH - 1),
        ),
        Err(ClearingError::AuthenticatedAuthorityEpochRollback {
            supplied,
            watermark
        }) if supplied == AUTHORITY_EPOCH - 1 && watermark == AUTHORITY_EPOCH
    ));
    assert_eq!(reopened.state().transition_sequence, 1);

    reopened
        .redeem(
            &second,
            &authenticated_time_at_epoch(NOW, AUTHORITY_EPOCH + 1),
        )
        .expect("equal time with a forward authority epoch is component-wise monotonic");
    assert_eq!(reopened.state().transition_sequence, 2);
    assert_eq!(reopened.state().time_watermark, NOW);
    assert_eq!(
        reopened.state().time_authority_epoch_watermark,
        AUTHORITY_EPOCH + 1
    );

    let mut third = request(vec![presented_note(87, 7)], 409);
    resign(&reopened, &mut third);
    assert!(matches!(
        reopened.redeem(
            &third,
            &authenticated_time_at_epoch(NOW + 1, AUTHORITY_EPOCH),
        ),
        Err(ClearingError::AuthenticatedAuthorityEpochRollback { .. })
    ));
}

#[test]
fn zero_authenticated_time_cannot_create_an_authorization() {
    let mut clearing = engine();
    let mut redemption = request(vec![presented_note(88, 7)], 406);
    resign(&clearing, &mut redemption);
    let root = clearing.current_state_root();

    assert!(matches!(
        clearing.redeem(&redemption, &authenticated_time(0)),
        Err(ClearingError::ZeroAuthenticatedTime)
    ));
    assert_eq!(clearing.state().transition_sequence, 0);
    assert_eq!(clearing.state().time_watermark, 0);
    assert_eq!(clearing.current_state_root(), root);
}

#[test]
fn fresh_redemption_requires_bounded_nonzero_verifying_time_evidence() {
    let mut clearing = engine();
    let mut redemption = request(vec![presented_note(89, 7)], 410);
    resign(&clearing, &mut redemption);
    let root = clearing.current_state_root();

    let zero_epoch = authenticated_time_at_epoch(NOW, 0);
    assert!(matches!(
        clearing.redeem(&redemption, &zero_epoch),
        Err(ClearingError::ZeroAuthenticatedTimeAuthorityEpoch)
    ));

    let mut empty = authenticated_time(NOW);
    empty.evidence.clear();
    assert!(matches!(
        clearing.redeem(&redemption, &empty),
        Err(ClearingError::EmptyAuthenticatedTimeEvidence)
    ));

    let mut invalid = authenticated_time(NOW);
    invalid.evidence[0] ^= 1;
    assert!(matches!(
        clearing.redeem(&redemption, &invalid),
        Err(ClearingError::InvalidAuthenticatedTimeEvidence)
    ));
    assert_eq!(clearing.state().transition_sequence, 0);
    assert_eq!(clearing.current_state_root(), root);

    let signer = engine();
    let mut oversized_request = request(vec![presented_note(90, 7)], 411);
    resign(&signer, &mut oversized_request);
    let (verification, calls) = CountingVerification::new();
    let mut bounded =
        ClearingEngine::open(config(), verification, MemoryStateRepository::default()).unwrap();
    let bounded_root = bounded.current_state_root();
    calls.set(0);
    let oversized = AuthenticatedClearingTime {
        unix_seconds: NOW,
        authority_epoch: AUTHORITY_EPOCH,
        evidence: vec![0; HARD_MAX_AUTHENTICATED_TIME_EVIDENCE_BYTES + 1],
    };
    assert!(matches!(
        bounded.redeem(&oversized_request, &oversized),
        Err(ClearingError::AuthenticatedTimeEvidenceTooLarge {
            got,
            maximum: HARD_MAX_AUTHENTICATED_TIME_EVIDENCE_BYTES
        }) if got == HARD_MAX_AUTHENTICATED_TIME_EVIDENCE_BYTES + 1
    ));
    assert_eq!(calls.get(), 0, "oversized time evidence reached a hook");
    assert_eq!(bounded.current_state_root(), bounded_root);
}

#[test]
fn fresh_redemptions_use_end_exclusive_request_and_source_horizons() {
    let mut request_expiry_engine = engine();
    let mut at_request_expiry = request(vec![presented_note(79, 7)], 403);
    resign(&request_expiry_engine, &mut at_request_expiry);
    assert!(matches!(
        request_expiry_engine.redeem(&at_request_expiry, &authenticated_time(REQUEST_EXPIRY)),
        Err(ClearingError::RequestExpired {
            expiry: REQUEST_EXPIRY
        })
    ));
    assert_eq!(request_expiry_engine.state().transition_sequence, 0);
    assert_eq!(request_expiry_engine.state().time_watermark, 0);

    let mut source_horizon_engine = engine();
    let mut at_source_horizon = request(vec![presented_note(80, 7)], 404);
    at_source_horizon.request_expiry = 1_000;
    at_source_horizon.challenge = FakeVerification::challenge(
        at_source_horizon.federation_id,
        at_source_horizon.request_expiry,
        404,
    );
    resign(&source_horizon_engine, &mut at_source_horizon);
    assert!(matches!(
        source_horizon_engine.redeem(&at_source_horizon, &authenticated_time(980)),
        Err(ClearingError::NoteTerminalHorizonPassed {
            index: 0,
            terminal_horizon: 980
        })
    ));
    assert_eq!(source_horizon_engine.state().transition_sequence, 0);
    assert_eq!(source_horizon_engine.state().time_watermark, 0);
}

#[test]
fn a_fresh_challenge_cannot_authorize_two_different_requests() {
    let mut clearing = engine();
    let mut first = request(vec![presented_note(70, 7)], 405);
    resign(&clearing, &mut first);
    clearing.redeem(&first, &authenticated_time(NOW)).unwrap();

    let mut second = request(vec![presented_note(71, 7)], 406);
    second.challenge = first.challenge.clone();
    resign(&clearing, &mut second);
    assert!(matches!(
        clearing.redeem(&second, &authenticated_time(NOW)),
        Err(ClearingError::ChallengeAlreadyUsed)
    ));
    assert_eq!(clearing.state().transition_sequence, 1);
}

#[test]
fn duplicate_notes_and_mixed_horizons_are_rejected_but_denominations_can_differ() {
    let mut duplicate_engine = engine();
    let duplicate = presented_note(13, 5);
    let mut duplicate_request = request(vec![duplicate.clone(), duplicate], 500);
    resign(&duplicate_engine, &mut duplicate_request);
    assert!(matches!(
        duplicate_engine.redeem(&duplicate_request, &authenticated_time(NOW)),
        Err(ClearingError::DuplicateNullifier)
    ));

    let mut valid_engine = engine();
    let mut valid = request(vec![presented_note(14, 5), presented_note(15, 11)], 501);
    resign(&valid_engine, &mut valid);
    let authorization = valid_engine
        .redeem(&valid, &authenticated_time(NOW))
        .unwrap();
    assert_eq!(authorization.record.amount, 16);

    let mutations: Vec<NoteMutation> = vec![
        Box::new(|note| note.note.mint_key_id = MintKeyId(id(61))),
        Box::new(|note| note.note.token_epoch += 1),
        Box::new(|note| note.note.vintage += 1),
        Box::new(|note| note.note.expiry += 1),
        Box::new(|note| note.note.shared_issuance_context = Digest(id(62))),
        Box::new(|note| note.note.backing_policy_generation += 1),
        Box::new(|note| note.note.backing_horizon += 1),
        Box::new(|note| {
            note.note.resource_class = ResourceClass::Bandwidth {
                lane: "bulk".into(),
                slo: "best-effort".into(),
            }
        }),
    ];
    for (index, mutate) in mutations.into_iter().enumerate() {
        let mut clearing = engine();
        let first = presented_note(16, 5);
        let mut second = presented_note(17, 6);
        mutate(&mut second);
        resign_note(&mut second);
        let mut mixed = request(vec![first, second], 510 + index as u64);
        resign(&clearing, &mut mixed);
        assert!(matches!(
            clearing.redeem(&mixed, &authenticated_time(NOW)),
            Err(ClearingError::MixedHorizon { index: 1 })
        ));
    }
}

#[test]
fn reservation_bond_is_a_distinct_one_use_purpose_with_nonextending_horizon() {
    let mut clearing = engine();
    let note = presented_note(72, 25);
    let mut bond = request(vec![note.clone()], 607);
    bond.purpose = Purpose::ReservationBond;
    bond.destination = DestinationId("site-a/provider/reservation-bond/7".into());
    bond.output_commitment = Digest(id(73));
    resign(&clearing, &mut bond);

    let authorization = clearing.redeem(&bond, &authenticated_time(NOW)).unwrap();
    assert_eq!(authorization.record.purpose, Purpose::ReservationBond);
    assert_eq!(authorization.record.horizon.backing_policy_generation, 23);
    assert_eq!(authorization.record.horizon.backing_horizon, 980);
    assert_eq!(authorization.record.horizon.terminal_horizon(), 980);

    let mut generic_budget = request(vec![note], 608);
    resign(&clearing, &mut generic_budget);
    assert!(matches!(
        clearing.redeem(&generic_budget, &authenticated_time(NOW)),
        Err(ClearingError::NullifierAlreadySpent)
    ));
}

#[test]
fn denomination_sum_is_checked() {
    let mut clearing = engine();
    let mut redemption = request(
        vec![presented_note(18, u64::MAX), presented_note(19, 1)],
        600,
    );
    resign(&clearing, &mut redemption);
    assert!(matches!(
        clearing.redeem(&redemption, &authenticated_time(NOW)),
        Err(ClearingError::ArithmeticOverflow)
    ));
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FaultMode {
    Normal,
    FailBeforeWriteOnce,
    CommitThenAmbiguousOnce,
    DivergeOnce,
}

#[derive(Debug)]
struct FaultState {
    inner: MemoryStateRepository,
    mode: FaultMode,
}

#[derive(Debug, Clone)]
struct ControlledRepository(Rc<RefCell<FaultState>>);

impl ControlledRepository {
    fn new() -> (Self, Rc<RefCell<FaultState>>) {
        let shared = Rc::new(RefCell::new(FaultState {
            inner: MemoryStateRepository::default(),
            mode: FaultMode::Normal,
        }));
        (Self(shared.clone()), shared)
    }
}

impl StateRepository for ControlledRepository {
    fn load(&mut self) -> Result<Option<StoredSnapshot>, StoreError> {
        self.0.borrow_mut().inner.load()
    }

    fn compare_and_swap(
        &mut self,
        expected_revision: Option<u64>,
        bytes: &[u8],
    ) -> Result<u64, StoreError> {
        let mut state = self.0.borrow_mut();
        let mode = state.mode;
        state.mode = FaultMode::Normal;
        match mode {
            FaultMode::Normal => state.inner.compare_and_swap(expected_revision, bytes),
            FaultMode::FailBeforeWriteOnce => Err(StoreError::Io("injected failure".into())),
            FaultMode::CommitThenAmbiguousOnce => {
                state.inner.compare_and_swap(expected_revision, bytes)?;
                Err(StoreError::Ambiguous("lost acknowledgement".into()))
            }
            FaultMode::DivergeOnce => {
                state
                    .inner
                    .compare_and_swap(expected_revision, b"divergent bytes")?;
                Err(StoreError::Ambiguous("different writer won".into()))
            }
        }
    }
}

#[test]
fn failed_persistence_never_publishes_a_transition() {
    let (repository, control) = ControlledRepository::new();
    let mut clearing = ClearingEngine::open(config(), FakeVerification, repository).unwrap();
    let genesis_root = clearing.current_state_root();
    control.borrow_mut().mode = FaultMode::FailBeforeWriteOnce;
    let mut redemption = request(vec![presented_note(20, 10)], 700);
    resign(&clearing, &mut redemption);
    assert!(matches!(
        clearing.redeem(&redemption, &authenticated_time(NOW)),
        Err(ClearingError::Persistence(StoreError::Io(_)))
    ));
    assert_eq!(clearing.state().transition_sequence, 0);
    assert_eq!(clearing.state().time_watermark, 0);
    assert_eq!(clearing.current_state_root(), genesis_root);
    assert!(!clearing.is_frozen());

    // A safe retry commits exactly once.
    clearing
        .redeem(&redemption, &authenticated_time(NOW))
        .unwrap();
    assert_eq!(clearing.state().transition_sequence, 1);
    assert_eq!(clearing.state().time_watermark, NOW);
}

#[test]
fn ambiguous_committed_write_is_reloaded_and_adopted_idempotently() {
    let (repository, control) = ControlledRepository::new();
    let mut clearing = ClearingEngine::open(config(), FakeVerification, repository).unwrap();
    control.borrow_mut().mode = FaultMode::CommitThenAmbiguousOnce;
    let mut redemption = request(vec![presented_note(21, 10)], 710);
    resign(&clearing, &mut redemption);
    let authorization = clearing
        .redeem(&redemption, &authenticated_time(NOW))
        .unwrap();
    assert_eq!(clearing.state().transition_sequence, 1);

    let (_, repository) = clearing.into_parts();
    let reopened = ClearingEngine::open(config(), FakeVerification, repository).unwrap();
    assert_eq!(
        reopened
            .authorization(&authorization.record.authorization_id)
            .unwrap(),
        authorization
    );
}

#[test]
fn concurrent_cas_race_converges_for_exact_replay_and_freezes_conflicting_state() {
    let (repository, control) = ControlledRepository::new();
    let mut winner = ClearingEngine::open(config(), FakeVerification, repository.clone()).unwrap();
    let mut exact_racer =
        ClearingEngine::open(config(), FakeVerification, repository.clone()).unwrap();
    let mut conflicting_racer =
        ClearingEngine::open(config(), FakeVerification, repository).unwrap();

    let note = presented_note(74, 10);
    let mut original = request(vec![note.clone()], 715);
    resign(&winner, &mut original);
    let mut redirected = request(vec![note], 716);
    redirected.destination = DestinationId("site-z/redirected".into());
    resign(&conflicting_racer, &mut redirected);

    let accepted = winner.redeem(&original, &authenticated_time(NOW)).unwrap();
    let converged = exact_racer
        .redeem(&original, &authenticated_time(NOW))
        .unwrap();
    assert_eq!(accepted, converged);
    assert!(!exact_racer.is_frozen());

    // This stale engine cannot publish a competing destination binding.  The
    // durable bytes differ from both its parent and its proposed child, so it
    // freezes and requires a clean reopen instead of guessing.
    assert!(matches!(
        conflicting_racer.redeem(&redirected, &authenticated_time(NOW)),
        Err(ClearingError::PersistenceDivergence)
    ));
    assert!(conflicting_racer.is_frozen());
    assert_eq!(control.borrow().inner.snapshot().unwrap().revision, 1);
}

#[test]
fn divergent_durable_bytes_freeze_the_engine() {
    let (repository, control) = ControlledRepository::new();
    let mut clearing = ClearingEngine::open(config(), FakeVerification, repository).unwrap();
    control.borrow_mut().mode = FaultMode::DivergeOnce;
    let mut redemption = request(vec![presented_note(22, 10)], 720);
    resign(&clearing, &mut redemption);
    assert!(matches!(
        clearing.redeem(&redemption, &authenticated_time(NOW)),
        Err(ClearingError::PersistenceDivergence)
    ));
    assert!(clearing.is_frozen());
    assert!(matches!(
        clearing.redeem(&redemption, &authenticated_time(NOW)),
        Err(ClearingError::Frozen)
    ));
}

#[test]
fn sealed_checkpoint_is_crash_safe_and_finality_changes_only_at_threshold() {
    let mut clearing = engine();
    let mut redemption = request(vec![presented_note(23, 10)], 800);
    resign(&clearing, &mut redemption);
    let provisional = clearing
        .redeem(&redemption, &authenticated_time(NOW))
        .unwrap();
    assert_eq!(provisional.finality, Finality::Provisional);

    let candidate = clearing.checkpoint_candidate().unwrap();
    let package = clearing
        .seal_checkpoint(FakeVerification::quorum_certificate(&candidate))
        .unwrap();
    assert_eq!(
        clearing
            .redeem(&redemption, &authenticated_time(NOW))
            .unwrap(),
        provisional,
        "exact replay remains idempotent while sealed"
    );

    let mut new_request = request(vec![presented_note(24, 10)], 801);
    resign(&clearing, &mut new_request);
    assert!(matches!(
        clearing.redeem(&new_request, &authenticated_time(NOW)),
        Err(ClearingError::CheckpointInProgress)
    ));

    let ids = anchor_ids();
    let insufficient = ids[..2]
        .iter()
        .map(|anchor| FakeVerification::anchor_receipt(&package, *anchor))
        .collect();
    assert!(matches!(
        clearing.finalize_checkpoint(insufficient),
        Err(ClearingError::InsufficientAnchorReceipts {
            got: 2,
            required: 3
        })
    ));
    assert!(clearing.pending_checkpoint().is_some());
    assert_eq!(
        clearing
            .authorization(&provisional.record.authorization_id)
            .unwrap()
            .finality,
        Finality::Provisional
    );

    let sufficient = ids[..3]
        .iter()
        .map(|anchor| FakeVerification::anchor_receipt(&package, *anchor))
        .collect();
    clearing.finalize_checkpoint(sufficient).unwrap();
    assert!(clearing.pending_checkpoint().is_none());
    assert_eq!(
        clearing
            .redeem(&redemption, &authenticated_time(NOW))
            .unwrap()
            .finality,
        Finality::AnchorFinal
    );

    let (_, repository) = clearing.into_parts();
    let reopened = ClearingEngine::open(config(), FakeVerification, repository).unwrap();
    assert_eq!(reopened.last_anchor_final_sequence(), 1);
    assert!(reopened.last_finalized_checkpoint().is_some());
    assert_eq!(
        reopened
            .authorization(&provisional.record.authorization_id)
            .unwrap()
            .finality,
        Finality::AnchorFinal
    );
}

#[test]
fn crash_reopen_preserves_a_sealed_checkpoint_and_transition_lock() {
    let mut clearing = engine();
    let mut first = request(vec![presented_note(25, 10)], 810);
    resign(&clearing, &mut first);
    clearing.redeem(&first, &authenticated_time(NOW)).unwrap();
    let candidate = clearing.checkpoint_candidate().unwrap();
    let package = clearing
        .seal_checkpoint(FakeVerification::quorum_certificate(&candidate))
        .unwrap();
    let (_, repository) = clearing.into_parts();

    let mut reopened = ClearingEngine::open(config(), FakeVerification, repository).unwrap();
    assert_eq!(reopened.pending_checkpoint(), Some(&package));
    let mut second = request(vec![presented_note(26, 10)], 811);
    resign(&reopened, &mut second);
    assert!(matches!(
        reopened.redeem(&second, &authenticated_time(NOW)),
        Err(ClearingError::CheckpointInProgress)
    ));
    let receipts = anchor_ids()[..3]
        .iter()
        .map(|anchor| FakeVerification::anchor_receipt(&package, *anchor))
        .collect();
    reopened.finalize_checkpoint(receipts).unwrap();
}

#[test]
fn anchor_policy_rejects_unsafe_or_unavailable_thresholds() {
    let mut policy = config().anchor_policy;
    policy.receipt_threshold = 2;
    assert!(policy.validate().is_err());

    let mut policy = config().anchor_policy;
    policy.receipt_threshold = 4;
    assert!(policy.validate().is_err());

    let mut policy = config().anchor_policy;
    policy.max_unavailable = 4;
    assert!(policy.validate().is_err());
}

#[test]
fn clearing_control_plane_configuration_is_hard_bounded() {
    let mut oversized_versions = config();
    oversized_versions.supported_canonical_versions =
        (0..=u16::try_from(HARD_MAX_SUPPORTED_CANONICAL_VERSIONS).expect("version cap fits u16"))
            .collect();
    assert!(oversized_versions.validate().is_err());

    let mut oversized_roster = config();
    oversized_roster.anchor_policy.roster = (0..=HARD_MAX_ANCHOR_ROSTER_MEMBERS)
        .map(|index| AnchorId(indexed_id(index)))
        .collect();
    assert!(oversized_roster.validate().is_err());

    let mut oversized_snapshot_limit = config();
    oversized_snapshot_limit.max_checkpoint_snapshot_bytes = HARD_MAX_CHECKPOINT_SNAPSHOT_BYTES + 1;
    assert!(oversized_snapshot_limit.validate().is_err());

    let mut oversized_envelope_limit = config();
    oversized_envelope_limit.max_persisted_envelope_bytes = HARD_MAX_PERSISTED_ENVELOPE_BYTES + 1;
    assert!(oversized_envelope_limit.validate().is_err());

    let mut oversized_request_limit = config();
    oversized_request_limit.max_redemption_request_bytes = HARD_MAX_REDEMPTION_REQUEST_BYTES + 1;
    assert!(oversized_request_limit.validate().is_err());

    let mut oversized_work_limit = config();
    oversized_work_limit.max_redemption_crypto_work_units =
        HARD_MAX_REDEMPTION_CRYPTO_WORK_UNITS + 1;
    assert!(oversized_work_limit.validate().is_err());

    let mut envelope_below_snapshot = config();
    envelope_below_snapshot.max_persisted_envelope_bytes =
        envelope_below_snapshot.max_checkpoint_snapshot_bytes - 1;
    assert!(envelope_below_snapshot.validate().is_err());
}

#[test]
fn aggregate_request_budget_precedes_crypto_on_fresh_and_semantic_replay_paths() {
    let signer = engine();
    let mut compact = request(vec![presented_note(90, 10)], 1_200);
    resign(&signer, &mut compact);

    let mut bounded = config();
    bounded.max_redemption_request_bytes = 768;
    let (verification, calls) = CountingVerification::new();
    let mut clearing = ClearingEngine::open(
        bounded.clone(),
        verification,
        MemoryStateRepository::default(),
    )
    .unwrap();
    let root_before = clearing.current_state_root();
    calls.set(0);
    let mut oversized_fresh = compact.clone();
    oversized_fresh.notes[0].holder_signature.extend([0; 512]);
    assert!(matches!(
        clearing.redeem(&oversized_fresh, &authenticated_time(NOW)),
        Err(ClearingError::RedemptionRequestTooLarge { maximum: 768, .. })
    ));
    assert_eq!(calls.get(), 0, "fresh rejection reached a crypto hook");
    assert_eq!(clearing.current_state_root(), root_before);

    // Accept the compact semantic request, then bloat only a detached proof.
    // Its binding/request ID is unchanged, so the aggregate gate must still run
    // before the engine's exact-replay lookup and before proof verification.
    clearing.redeem(&compact, &authenticated_time(NOW)).unwrap();
    let root_after_acceptance = clearing.current_state_root();
    calls.set(0);
    let mut oversized_replay = compact;
    oversized_replay.notes[0].holder_signature.extend([0; 512]);
    assert!(matches!(
        clearing.redeem(&oversized_replay, &authenticated_time(NOW)),
        Err(ClearingError::RedemptionRequestTooLarge { maximum: 768, .. })
    ));
    assert_eq!(calls.get(), 0, "replay rejection reached a crypto hook");
    assert_eq!(clearing.current_state_root(), root_after_acceptance);
}

#[test]
fn aggregate_crypto_work_budget_precedes_per_note_allocation_and_hooks() {
    let signer = engine();
    let mut redemption = request(vec![presented_note(91, 10), presented_note(92, 10)], 1_201);
    resign(&signer, &mut redemption);

    let mut bounded = config();
    bounded.max_redemption_crypto_work_units = 11; // 4 * one note + 8 base calls.
    let (verification, calls) = CountingVerification::new();
    let mut clearing =
        ClearingEngine::open(bounded, verification, MemoryStateRepository::default()).unwrap();
    let root_before = clearing.current_state_root();
    calls.set(0);
    assert!(matches!(
        clearing.redeem(&redemption, &authenticated_time(NOW)),
        Err(ClearingError::RedemptionCryptoWorkExceeded {
            got: 16,
            maximum: 11
        })
    ));
    assert_eq!(calls.get(), 0, "work rejection reached a crypto hook");
    assert_eq!(clearing.current_state_root(), root_before);
}

#[test]
fn oversized_persisted_envelope_is_rejected_before_json_parsing() {
    let mut bounded = config();
    bounded.max_checkpoint_snapshot_bytes = 1;
    bounded.max_persisted_envelope_bytes = 128;
    let repository = MemoryStateRepository::from_snapshot(StoredSnapshot {
        revision: 7,
        bytes: vec![b'!'; 129],
    });
    assert!(matches!(
        ClearingEngine::open(bounded, PanicVerification, repository),
        Err(ClearingError::PersistedEnvelopeTooLarge {
            got: 129,
            maximum: 128
        })
    ));

    let mut bounded = config();
    bounded.max_checkpoint_snapshot_bytes = 1;
    bounded.max_persisted_envelope_bytes = 128;
    let (repository, control) = ControlledRepository::new();
    assert!(matches!(
        ClearingEngine::open(bounded, FakeVerification, repository),
        Err(ClearingError::PersistedEnvelopeTooLarge { maximum: 128, .. })
    ));
    assert!(control.borrow().inner.snapshot().is_none());
}

#[test]
fn oversized_checkpoint_inputs_are_rejected_before_parsing_or_crypto() {
    let mut bounded = config();
    bounded.max_checkpoint_snapshot_bytes = 64;
    let checkpoint = Checkpoint {
        schema_version: 1,
        federation_id: bounded.federation_id,
        state_sequence: 1,
        previous_checkpoint_hash: Digest::ZERO,
        full_state_root: Digest::ZERO,
        transition_chain_hash: Digest::ZERO,
        clearing_epoch: bounded.clearing_epoch,
        mint_epoch: bounded.mint_epoch,
        policy_epoch: bounded.policy_epoch,
        anchor_epoch: bounded.anchor_policy.anchor_epoch,
    };
    let package = CheckpointPackage {
        checkpoint,
        state_snapshot: vec![b'!'; 65],
        clearing_quorum_certificate: vec![1; 32],
    };
    let oversized_snapshot = FinalizedCheckpoint {
        package: package.clone(),
        receipts: Vec::new(),
    };
    assert!(matches!(
        validate_finalized_checkpoint(&bounded, &PanicVerification, &oversized_snapshot),
        Err(ClearingError::CheckpointSnapshotTooLarge {
            got: 65,
            maximum: 64
        })
    ));

    let template = AnchorReceipt {
        anchor_id: *bounded
            .anchor_policy
            .roster
            .first()
            .expect("nonempty anchor roster"),
        anchor_epoch: bounded.anchor_policy.anchor_epoch,
        federation_id: bounded.federation_id,
        checkpoint_digest: Digest::ZERO,
        state_sequence: 1,
        full_state_root: Digest::ZERO,
        signature: vec![1; 32],
    };
    let too_many_receipts = FinalizedCheckpoint {
        package: CheckpointPackage {
            state_snapshot: b"not json".to_vec(),
            ..package
        },
        receipts: vec![template; bounded.anchor_policy.roster.len() + 1],
    };
    assert!(matches!(
        validate_finalized_checkpoint(&bounded, &PanicVerification, &too_many_receipts),
        Err(ClearingError::TooManyAnchorReceipts { got: 6, maximum: 5 })
    ));
}

#[test]
fn oversized_checkpoint_operations_leave_engine_state_unchanged() {
    let mut tiny_snapshot_config = config();
    tiny_snapshot_config.max_checkpoint_snapshot_bytes = 1;
    let mut clearing = ClearingEngine::open(
        tiny_snapshot_config,
        FakeVerification,
        MemoryStateRepository::default(),
    )
    .unwrap();
    let mut redemption = request(vec![presented_note(75, 10)], 812);
    resign(&clearing, &mut redemption);
    clearing
        .redeem(&redemption, &authenticated_time(NOW))
        .unwrap();
    let state_root_before_seal = clearing.current_state_root();
    let candidate = clearing.checkpoint_candidate().unwrap();
    assert!(matches!(
        clearing.seal_checkpoint(FakeVerification::quorum_certificate(&candidate)),
        Err(ClearingError::CheckpointSnapshotTooLarge { maximum: 1, .. })
    ));
    assert!(clearing.pending_checkpoint().is_none());
    assert_eq!(clearing.current_state_root(), state_root_before_seal);

    let mut clearing = engine();
    let mut redemption = request(vec![presented_note(76, 10)], 813);
    resign(&clearing, &mut redemption);
    clearing
        .redeem(&redemption, &authenticated_time(NOW))
        .unwrap();
    let candidate = clearing.checkpoint_candidate().unwrap();
    let package = clearing
        .seal_checkpoint(FakeVerification::quorum_certificate(&candidate))
        .unwrap();
    let state_root_before_finalize = clearing.current_state_root();
    let pending_before = clearing.pending_checkpoint().cloned();
    let receipt = FakeVerification::anchor_receipt(&package, anchor_ids()[0]);
    let got = config().anchor_policy.roster.len() + 1;
    assert!(matches!(
        clearing.finalize_checkpoint(vec![receipt; got]),
        Err(ClearingError::TooManyAnchorReceipts { got: 6, maximum: 5 })
    ));
    assert_eq!(clearing.pending_checkpoint().cloned(), pending_before);
    assert!(clearing.last_finalized_checkpoint().is_none());
    assert_eq!(clearing.current_state_root(), state_root_before_finalize);
}

fn two_finalized_checkpoints() -> (
    wobbegong_federation_clearing::FinalizedCheckpoint,
    wobbegong_federation_clearing::FinalizedCheckpoint,
) {
    let mut clearing = engine();
    let mut first = request(vec![presented_note(27, 10)], 900);
    resign(&clearing, &mut first);
    clearing.redeem(&first, &authenticated_time(NOW)).unwrap();
    let older = finalize(&mut clearing);

    let mut second = request(vec![presented_note(28, 10)], 901);
    resign(&clearing, &mut second);
    clearing.redeem(&second, &authenticated_time(NOW)).unwrap();
    let latest = finalize(&mut clearing);
    (older, latest)
}

#[test]
fn anchor_recovery_selects_latest_or_freezes_never_stale() {
    let (older, latest) = two_finalized_checkpoints();
    let ids = anchor_ids();
    // One honest outage plus one Byzantine silence still leaves an honest latest
    // receipt holder available.  The maximum valid report is provably latest.
    let observations = vec![
        AnchorObservation {
            anchor_id: ids[0],
            report: AnchorReport::Unavailable,
        },
        AnchorObservation {
            anchor_id: ids[1],
            report: AnchorReport::Unavailable,
        },
        AnchorObservation {
            anchor_id: ids[2],
            report: AnchorReport::Finalized(Box::new(latest.clone())),
        },
        AnchorObservation {
            anchor_id: ids[3],
            report: AnchorReport::Finalized(Box::new(older.clone())),
        },
        AnchorObservation {
            anchor_id: ids[4],
            report: AnchorReport::NoFinalizedCheckpoint,
        },
    ];
    let selected = select_latest_anchor_final(&config(), &FakeVerification, &observations)
        .unwrap()
        .unwrap();
    assert_eq!(
        selected.package.checkpoint.state_sequence,
        latest.package.checkpoint.state_sequence
    );

    // If the remaining latest holder is also unavailable, the bounds are
    // exceeded.  Even though two anchors offer a valid older package, recovery
    // freezes instead of rolling state back.
    let unsafe_observations = vec![
        AnchorObservation {
            anchor_id: ids[0],
            report: AnchorReport::Unavailable,
        },
        AnchorObservation {
            anchor_id: ids[1],
            report: AnchorReport::Unavailable,
        },
        AnchorObservation {
            anchor_id: ids[2],
            report: AnchorReport::Unavailable,
        },
        AnchorObservation {
            anchor_id: ids[3],
            report: AnchorReport::Finalized(Box::new(older.clone())),
        },
        AnchorObservation {
            anchor_id: ids[4],
            report: AnchorReport::Finalized(Box::new(older)),
        },
    ];
    assert!(matches!(
        select_latest_anchor_final(&config(), &FakeVerification, &unsafe_observations),
        Err(ClearingError::LatestCheckpointCannotBeEstablished { .. })
    ));
}

#[test]
fn tampered_checkpoint_snapshot_qc_and_receipts_are_rejected() {
    let (_, valid) = two_finalized_checkpoints();

    let mut bad_snapshot = valid.clone();
    bad_snapshot.package.state_snapshot[0] ^= 1;
    assert!(validate_finalized_checkpoint(&config(), &FakeVerification, &bad_snapshot).is_err());

    let mut bad_qc = valid.clone();
    bad_qc.package.clearing_quorum_certificate[0] ^= 1;
    assert!(matches!(
        validate_finalized_checkpoint(&config(), &FakeVerification, &bad_qc),
        Err(ClearingError::InvalidClearingQuorumCertificate)
    ));

    let mut bad_receipt = valid.clone();
    bad_receipt.receipts[0].signature[0] ^= 1;
    assert!(matches!(
        validate_finalized_checkpoint(&config(), &FakeVerification, &bad_receipt),
        Err(ClearingError::InvalidAnchorReceipt(_))
    ));

    let mut duplicate_receipt = valid.clone();
    duplicate_receipt.receipts[1] = duplicate_receipt.receipts[0].clone();
    assert!(matches!(
        validate_finalized_checkpoint(&config(), &FakeVerification, &duplicate_receipt),
        Err(ClearingError::DuplicateAnchorReceipt(_))
    ));

    let mut bad_root = valid.clone();
    bad_root.package.checkpoint.full_state_root = Digest(id(200));
    bad_root.package.clearing_quorum_certificate =
        FakeVerification::quorum_certificate(&bad_root.package.checkpoint);
    assert!(matches!(
        validate_finalized_checkpoint(&config(), &FakeVerification, &bad_root),
        Err(ClearingError::CheckpointStateRootMismatch)
    ));

    let mut backdated_acceptance = valid.clone();
    let mut snapshot: serde_json::Value =
        serde_json::from_slice(&backdated_acceptance.package.state_snapshot)
            .expect("valid retained state JSON");
    let first_record = snapshot["authorizations"]
        .as_object_mut()
        .and_then(|records| records.values_mut().next())
        .expect("checkpoint retains an authorization");
    first_record["accepted_at"] = serde_json::json!(NOW - 1);
    backdated_acceptance.package.state_snapshot =
        serde_json::to_vec(&snapshot).expect("tampered retained state JSON");
    assert!(matches!(
        validate_finalized_checkpoint(&config(), &FakeVerification, &backdated_acceptance),
        Err(ClearingError::CheckpointStateRootMismatch)
    ));
}

#[test]
fn persisted_current_state_must_append_to_retained_finalized_state() {
    let mut retained_engine = engine();
    let mut retained_request = request(vec![presented_note(81, 10)], 920);
    resign(&retained_engine, &mut retained_request);
    retained_engine
        .redeem(&retained_request, &authenticated_time(NOW))
        .unwrap();
    finalize(&mut retained_engine);
    let (_, retained_repository) = retained_engine.into_parts();
    let retained_snapshot = retained_repository
        .snapshot()
        .expect("retained repository snapshot")
        .clone();

    let mut alternate_engine = engine();
    let mut alternate_request = request(vec![presented_note(82, 10)], 921);
    resign(&alternate_engine, &mut alternate_request);
    alternate_engine
        .redeem(&alternate_request, &authenticated_time(NOW))
        .unwrap();
    finalize(&mut alternate_engine);
    let (_, alternate_repository) = alternate_engine.into_parts();
    let alternate_snapshot = alternate_repository
        .snapshot()
        .expect("alternate repository snapshot");

    let mut mixed: serde_json::Value =
        serde_json::from_slice(&retained_snapshot.bytes).expect("retained envelope JSON");
    let alternate: serde_json::Value =
        serde_json::from_slice(&alternate_snapshot.bytes).expect("alternate envelope JSON");
    mixed["state"] = alternate["state"].clone();
    let mixed_bytes = serde_json::to_vec(&mixed).expect("mixed envelope JSON");
    let repository = MemoryStateRepository::from_snapshot(StoredSnapshot {
        revision: retained_snapshot.revision,
        bytes: mixed_bytes,
    });
    assert!(matches!(
        ClearingEngine::open(config(), FakeVerification, repository),
        Err(ClearingError::CorruptState(message))
            if message.contains("does not append to the retained last-final checkpoint")
    ));

    let mut watermark_only: serde_json::Value =
        serde_json::from_slice(&retained_snapshot.bytes).expect("retained envelope JSON");
    let watermark = watermark_only["state"]["time_watermark"]
        .as_u64()
        .expect("serialized time watermark");
    watermark_only["state"]["time_watermark"] = serde_json::json!(watermark + 1);
    let repository = MemoryStateRepository::from_snapshot(StoredSnapshot {
        revision: retained_snapshot.revision,
        bytes: serde_json::to_vec(&watermark_only).expect("watermark envelope JSON"),
    });
    assert!(matches!(
        ClearingEngine::open(config(), FakeVerification, repository),
        Err(ClearingError::CorruptState(message))
            if message.contains("time watermark does not match latest authorization acceptance time")
    ));

    let mut epoch_watermark_only: serde_json::Value =
        serde_json::from_slice(&retained_snapshot.bytes).expect("retained envelope JSON");
    let epoch = epoch_watermark_only["state"]["time_authority_epoch_watermark"]
        .as_u64()
        .expect("serialized authority epoch watermark");
    epoch_watermark_only["state"]["time_authority_epoch_watermark"] = serde_json::json!(epoch + 1);
    let repository = MemoryStateRepository::from_snapshot(StoredSnapshot {
        revision: retained_snapshot.revision,
        bytes: serde_json::to_vec(&epoch_watermark_only).expect("epoch watermark envelope JSON"),
    });
    assert!(matches!(
        ClearingEngine::open(config(), FakeVerification, repository),
        Err(ClearingError::CorruptState(message))
            if message.contains("authority-epoch watermark does not match")
    ));

    // Old empty-genesis snapshots can decode with zero defaults, but a legacy
    // nonempty snapshot has no authenticated epoch/proof provenance and must
    // fail closed instead of silently blessing caller-selected timestamps.
    let mut legacy_nonempty: serde_json::Value =
        serde_json::from_slice(&retained_snapshot.bytes).expect("retained envelope JSON");
    legacy_nonempty["state"]
        .as_object_mut()
        .expect("state object")
        .remove("time_authority_epoch_watermark");
    for record in legacy_nonempty["state"]["authorizations"]
        .as_object_mut()
        .expect("authorization map")
        .values_mut()
    {
        let object = record.as_object_mut().expect("authorization object");
        object.remove("accepted_authority_epoch");
        object.remove("accepted_time_evidence_commitment");
    }
    let repository = MemoryStateRepository::from_snapshot(StoredSnapshot {
        revision: retained_snapshot.revision,
        bytes: serde_json::to_vec(&legacy_nonempty).expect("legacy envelope JSON"),
    });
    assert!(matches!(
        ClearingEngine::open(config(), FakeVerification, repository),
        Err(ClearingError::CorruptState(message))
            if message.contains("authorization has invalid content")
    ));
}

#[test]
fn recovered_checkpoint_cannot_replace_a_different_local_prefix() {
    let mut finalized_engine = engine();
    let mut finalized_request = request(vec![presented_note(83, 10)], 922);
    resign(&finalized_engine, &mut finalized_request);
    finalized_engine
        .redeem(&finalized_request, &authenticated_time(NOW))
        .unwrap();
    let finalized = finalize(&mut finalized_engine);

    let mut local = engine();
    let mut competing_request = request(vec![presented_note(84, 10)], 923);
    resign(&local, &mut competing_request);
    let competing = local
        .redeem(&competing_request, &authenticated_time(NOW))
        .unwrap();
    let root = local.current_state_root();
    assert!(matches!(
        local.install_recovered_checkpoint(finalized),
        Err(ClearingError::RecoveryDoesNotExtendLocalState)
    ));
    assert_eq!(local.state().transition_sequence, 1);
    assert_eq!(local.state().time_watermark, NOW);
    assert_eq!(local.current_state_root(), root);
    assert_eq!(
        local
            .authorization(&competing.record.authorization_id)
            .expect("local prefix retained"),
        competing
    );
}

#[test]
fn recovered_checkpoints_must_be_installed_in_direct_parent_order() {
    let (older, latest) = two_finalized_checkpoints();

    let mut direct_jump = engine();
    assert!(matches!(
        direct_jump.install_recovered_checkpoint(latest.clone()),
        Err(ClearingError::RecoveryDoesNotExtendLocalFinal)
    ));

    let mut ordered = engine();
    ordered.install_recovered_checkpoint(older).unwrap();
    ordered
        .install_recovered_checkpoint(latest.clone())
        .unwrap();
    let root = ordered.current_state_root();
    ordered
        .install_recovered_checkpoint(latest)
        .expect("exact recovery replay is idempotent");
    assert_eq!(ordered.current_state_root(), root);
    assert_eq!(ordered.last_anchor_final_sequence(), 2);
}
