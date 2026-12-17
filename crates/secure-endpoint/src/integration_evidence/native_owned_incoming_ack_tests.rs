//! Native ACK queue fixtures, not carrier dispatch or sender-side ACK application.
//! Live bodies require the parent's two opt-ins and disposable private root.

#[path = "native_owned_incoming_ack_crash_tests.rs"]
mod crash_tests;

#[path = "native_owned_received_ack_tests.rs"]
mod received_ack_tests;

#[path = "native_owned_carrier_dispatch_tests.rs"]
mod carrier_dispatch_tests;

use super::*;
use crate::integration_evidence::{
    MAX_DEVICE_ACK_EVENT_BYTES_V1, MAX_OLM_MESSAGE_FRAME_BYTES_V1, MAX_PATH_HPKE_FRAME_BYTES_V1,
    OwnedIncomingAckOutcomeV1, OwnedIncomingAckRequestV1, RouteAead, RouteKdf, RouteKem,
    decode_canonical_device_ack_v1, decode_canonical_olm_message_frame_v1,
    decode_canonical_path_hpke_frame_v1, device_ack_authorization_statement, owned_dm, route_aad,
    route_info,
};
use hpke::{Deserializable, OpModeR, kem::Kem as KemTrait, single_shot_open};
use wobbegong_secure_repository::{AttemptState, QueuedIncomingAck};
use wobbegong_secure_wire::{DecodeLimits as CarrierDecodeLimits, decode_canonical_v1};

const ROUNDTRIP: &str = "native-owned-incoming-ack-roundtrip.ready";
const CANCELLATION: &str = "native-owned-incoming-ack-cancellation.ready";
const PUBLICATION: &str = "native-owned-incoming-ack-publication.ready";

#[derive(Clone)]
struct Intent {
    claim: OpaqueStateHandle,
    peer: VerifiedContact,
    route: RecipientRoute,
}

impl Intent {
    fn new(fixture: &Fixture, packet: &Packet) -> Self {
        Self {
            claim: packet.claim(),
            peer: fixture.sender.contact,
            route: fixture.sender.route(),
        }
    }

    fn request(&self) -> OwnedIncomingAckRequestV1<'_> {
        checked(OwnedIncomingAckRequestV1::new(
            self.claim,
            self.peer,
            checked(ExpiryBucket::new(800)),
            &self.route,
        ))
    }
}

async fn owner_queue(
    owner: &mut Owner,
    request: &OwnedIncomingAckRequestV1<'_>,
) -> Result<OwnedIncomingAckOutcomeV1, NativeLifecycleErrorV1> {
    match owner {
        Owner::First(owner) => owner
            .prepare_and_commit_incoming_ack_v1(request)
            .await
            .map_err(NativeLifecycleErrorV1::Session),
        Owner::Recovered(owner) => owner
            .prepare_and_commit_incoming_ack_v1(request)
            .await
            .map_err(NativeLifecycleErrorV1::RecoveredSession),
    }
}

async fn controller_queue(
    controller: &Controller,
    request: &OwnedIncomingAckRequestV1<'_>,
) -> Result<OwnedIncomingAckOutcomeV1, NativeLifecycleErrorV1> {
    match controller {
        Controller::First(owner) => owner.prepare_and_commit_incoming_ack_v1(request).await,
        Controller::Recovered(owner) => owner.prepare_and_commit_incoming_ack_v1(request).await,
    }
}

async fn queue(party: &Party, intent: &Intent) -> OwnedIncomingAckOutcomeV1 {
    let mut owner = Owner::open(party).await;
    let result = checked(owner_queue(&mut owner, &intent.request()).await);
    owner.lock();
    owner.assert_cleared(false);
    incoming_released(party.id).await;
    result
}

// Fixed recovered-setup diagnostics only; the child filters campaign IDs.
pub(super) fn ack_restore_setup_phase(root: &Path, id: u16, step: u8) {
    restored_queue::setup_phase(root, id, step);
}

// Fixed first-role diagnostics; sender IDs map back only at their final release.
pub(super) fn ack_first_setup_phase(root: &Path, id: u16, step: u8) {
    match id {
        1000 | 1030 | 1033 | 1036 | 1039 => restored_queue::setup_phase(root, id, step),
        1002 | 1032 | 1035 | 1038 | 1041 if step == 25 => {
            restored_queue::setup_phase(root, id - 2, 26);
        }
        _ => (),
    }
}

struct Case {
    fixture: Fixture,
    packet: Packet,
    received: OwnedIncomingOutcomeV1,
    intent: Intent,
}

impl Case {
    async fn new(root: &Path, id: u16, kind: Kind) -> Self {
        let fixture = Box::pin(Fixture::new(root, id, kind)).await;
        Self::from_fixture(root, id, fixture).await
    }

    async fn from_fixture(root: &Path, id: u16, fixture: Fixture) -> Self {
        restored_queue::setup_phase(root, id, 20);
        let packet = fixture.send(151, true).await;
        restored_queue::setup_phase(root, id, 21);
        let received = fixture.receiver.receive(&packet).await;
        restored_queue::setup_phase(root, id, 22);
        assert!(!received.is_duplicate());
        let intent = Intent::new(&fixture, &packet);
        Self {
            fixture,
            packet,
            received,
            intent,
        }
    }

    async fn queue(&self) -> OwnedIncomingAckOutcomeV1 {
        queue(&self.fixture.receiver, &self.intent).await
    }

    async fn stored(&self) -> AckStored {
        stored(&self.fixture.receiver, &self.packet).await
    }

    async fn receive_retry(&self, before: &AckStored) {
        same_outcome(
            &self.received,
            &self.fixture.receiver.receive(&self.packet).await,
        );
        unchanged(&before.base, &self.stored().await.base);
    }
}

struct AckStored {
    base: Stored,
    queued: Option<QueuedIncomingAck>,
    submission: Option<SealedSubmission>,
    ratchet_version: u64,
    ack_digest: [u8; 32],
}

// Independent projection of the existing V2 pending-ACK AAD. Plaintext and
// wrapping keys stay inside the native custody callback; only its digest leaves.
fn pending_digest(
    model: &RepositoryContractModel,
    keys: &EvidenceStorageKeys<'_>,
    party: &Party,
    packet: &Packet,
    receipt: &IncomingCommitRecord,
) -> [u8; 32] {
    let mut aad = b"wobbegong.secure-v1.restartable-incoming-ack\0".to_vec();
    aad.extend_from_slice(&model.anchor().writer_epoch().as_bytes());
    aad.extend_from_slice(&party.contact.identity_root().to_bytes());
    aad.extend_from_slice(&party.device.to_bytes());
    aad.extend_from_slice(&packet.claim().as_bytes());
    aad.extend_from_slice(&receipt.content_handle().as_bytes());
    aad.extend_from_slice(&receipt.ratchet_handle().as_bytes());
    aad.extend_from_slice(&receipt.ratchet_version().to_be_bytes());
    aad.push(u8::from(receipt.first_use_prekey_claim().is_some()));
    if let Some(prekey) = receipt.first_use_prekey_claim() {
        aad.extend_from_slice(&prekey.as_bytes());
    }
    aad.push(u8::from(receipt.local_account_revision().is_some()));
    if let Some(revision) = receipt.local_account_revision() {
        aad.extend_from_slice(&revision.to_be_bytes());
    }
    let plain = Zeroizing::new(checked(aead_open(
        keys.ratchet,
        receipt.pending_ack().sealed_state().as_bytes(),
        &aad,
    )));
    let bounded = plain.len() >= 180 && &plain[..8] == b"WBGIACK2";
    assert!(
        bounded,
        "native pending ACK V2 frame is missing or truncated"
    );
    let length = usize::try_from(u32::from_be_bytes(plain[176..180].try_into().unwrap())).unwrap();
    assert!(length <= MAX_DEVICE_ACK_EVENT_BYTES_V1);
    assert_eq!(plain.len(), 180 + length);
    let context = plain[8..40] == packet.peer.identity_root().to_bytes()
        && plain[40..72] == packet.sender.to_bytes()
        && plain[72..104] == ConversationId::from_bytes([41; 32]).to_bytes()
        && plain[136..168] == packet.digest;
    assert!(
        context,
        "native pending ACK context differs from the received event"
    );
    assert!(receipt.matches_request_digest(plain[104..136].try_into().unwrap()));
    Sha256::digest(&plain[180..]).into()
}

fn queued_projection(
    model: &RepositoryContractModel,
    packet: &Packet,
    receipt: &IncomingCommitRecord,
) -> (Option<QueuedIncomingAck>, Option<SealedSubmission>) {
    let Some(queued) = model.queued_incoming_ack(packet.claim()) else {
        return (None, None);
    };
    assert_eq!(queued.pending_ack_nonce(), receipt.pending_ack().nonce());
    assert!(queued.ratchet_version() > receipt.ratchet_version());
    assert!(model.has_state_aead_nonce(queued.result_nonce()));
    assert_ne!(queued.sealed_result().as_bytes().len(), 0);
    let outbox = model.outbox_intent(queued.operation_id()).unwrap();
    assert_eq!(outbox.expected_device_acknowledgements(), 0);
    let exact = model.exact_attempt(queued.operation_id(), 1) == Some(outbox.submission());
    assert!(exact, "native ACK initial attempt differs from its outbox");
    assert_eq!(
        model.attempt_state(queued.operation_id(), 1),
        Some(AttemptState::IntentPersisted)
    );
    assert!(model.exact_attempt(queued.operation_id(), 2).is_none());
    assert_eq!(model.verified_device_ack_count(queued.operation_id()), 0);
    (Some(queued.clone()), Some(outbox.submission().clone()))
}

async fn stored(party: &Party, packet: &Packet) -> AckStored {
    incoming_released(party.id).await;
    let mut repository = checked(LinuxEncryptedRepository::open(party.config.clone()).await);
    let expected = repository.anchor();
    let projection = checked(
        repository
            .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                let keys = checked(EvidenceStorageKeys::new(
                    native_keys[0],
                    native_keys[1],
                    native_keys[2],
                ));
                let receipt = model.incoming_commit(packet.claim()).unwrap().clone();
                verify_content(model, &keys, packet, &receipt);
                let ack_digest = pending_digest(model, &keys, party, packet, &receipt);
                let ratchet_version = model.ratchet_version(receipt.ratchet_handle()).unwrap();
                let (queued, submission) = queued_projection(model, packet, &receipt);
                AckStored {
                    base: Stored {
                        bytes: checked(encode_snapshot_v1(model)).as_bytes().to_vec(),
                        anchor: model.anchor(),
                        account: model.local_olm_account().cloned(),
                        identity: model.identity_state().unwrap().clone(),
                        history: model.identity_history_state().unwrap().clone(),
                        receipt: Some(receipt),
                        incoming_count: model.incoming_commit_handles().len(),
                    },
                    queued,
                    submission,
                    ratchet_version,
                    ack_digest,
                }
            })
            .await,
    );
    drop(repository);
    incoming_released(party.id).await;
    projection
}

fn advanced(before: &AckStored, after: &AckStored) {
    assert!(before.queued.is_none());
    let queued = after.queued.as_ref().unwrap();
    assert_eq!(
        after.base.anchor.generation().get(),
        before.base.anchor.generation().get() + 1
    );
    assert_eq!(
        after.base.anchor.writer_epoch(),
        before.base.anchor.writer_epoch()
    );
    assert_eq!(queued.contract_commit().anchor(), after.base.anchor);
    assert_eq!(after.ratchet_version, before.ratchet_version + 1);
    assert_eq!(queued.ratchet_version(), after.ratchet_version);
    assert_eq!(after.base.identity, before.base.identity);
    assert_eq!(after.base.history, before.base.history);
    assert_eq!(after.base.account, before.base.account);
    assert_eq!(after.base.incoming_count, before.base.incoming_count);
    assert_eq!(after.base.receipt, before.base.receipt);
    let same_ack = after.ack_digest == before.ack_digest;
    assert!(
        same_ack,
        "native ACK queue replaced the retained signed obligation"
    );
}

fn matches_stored(outcome: &OwnedIncomingAckOutcomeV1, stored: &AckStored) {
    let queued = stored.queued.as_ref().unwrap();
    assert_eq!(outcome.contract_commit(), queued.contract_commit());
    assert_eq!(
        outcome.submission().durable_operation_id(),
        queued.operation_id()
    );
    let exact = Some(outcome.submission()) == stored.submission.as_ref();
    assert!(
        exact,
        "native ACK publication differs from its persisted outbox"
    );
    assert!(!outcome.may_report_local_durable());
}

fn same_queue(first: &OwnedIncomingAckOutcomeV1, retry: &OwnedIncomingAckOutcomeV1) {
    assert!(retry.is_duplicate());
    assert_eq!(first.contract_commit(), retry.contract_commit());
    let exact = first.submission() == retry.submission();
    assert!(
        exact,
        "native ACK retry changed its exact sealed submission"
    );
    assert!(!first.may_report_local_durable());
    assert!(!retry.may_report_local_durable());
}

// Called only while peer custody holds the borrowed plaintext; returns no data.
fn verify_ack_event(case: &Case, stored: &AckStored, plaintext: &[u8]) {
    let digest: [u8; 32] = Sha256::digest(plaintext).into();
    let exact = digest == stored.ack_digest;
    assert!(
        exact,
        "native queue did not encrypt its exact retained signed ACK"
    );
    let ack = checked(decode_canonical_device_ack_v1(
        plaintext,
        MAX_DEVICE_ACK_EVENT_BYTES_V1,
    ))
    .to_event();
    assert_eq!(ack.acknowledged_event_id(), case.packet.event);
    assert_eq!(ack.acknowledging_device(), case.fixture.receiver.device);
    assert_eq!(
        ack.acknowledging_identity(),
        case.fixture.receiver.contact.identity_root()
    );
    let historical = checked(owned_dm::historical_manifest(
        &case.fixture.receiver.history,
        ack.acknowledging_manifest_generation(),
    ));
    checked(verify_device_authorization(
        &historical,
        ack.acknowledging_device(),
        &device_ack_authorization_statement(&ack),
        ack.authorization_signature(),
    ));
}

// Genuine peer-side cryptography, scoped to restored native sender custody.
// The disposable restored session is not committed or used to apply an ACK.
async fn verify_ack(case: &Case, outcome: &OwnedIncomingAckOutcomeV1, stored: &AckStored) {
    let sender = &case.fixture.sender;
    incoming_released(sender.id).await;
    let mut repository = checked(LinuxEncryptedRepository::open(sender.config.clone()).await);
    let expected = repository.anchor();
    let before = snapshot(&repository);
    checked(
        repository
            .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                let keys = checked(EvidenceStorageKeys::new(
                    native_keys[0],
                    native_keys[1],
                    native_keys[2],
                ));
                let held = checked(restore_roles(model, expected.as_store_anchor(), &keys));
                let submission = outcome.submission();
                let envelope = checked(decode_canonical_v1(
                    submission.ciphertext().as_bytes(),
                    CarrierDecodeLimits::default(),
                ));
                let path = checked(decode_canonical_path_hpke_frame_v1(
                    envelope.envelope().exact_canonical_ciphertext_bytes(),
                    MAX_PATH_HPKE_FRAME_BYTES_V1,
                ));
                let encapsulated = checked(<RouteKem as KemTrait>::EncappedKey::from_bytes(
                    &path.encapsulated_key(),
                ));
                let inner =
                    Zeroizing::new(checked(single_shot_open::<RouteAead, RouteKdf, RouteKem>(
                        &OpModeR::Base,
                        &held.roles.route,
                        &encapsulated,
                        &route_info(&case.intent.route),
                        path.ciphertext(),
                        &route_aad(submission.durable_operation_id(), &case.intent.route),
                    )));
                let frame = checked(decode_canonical_olm_message_frame_v1(
                    &inner,
                    MAX_OLM_MESSAGE_FRAME_BYTES_V1,
                ));
                assert_eq!(frame.message_type(), 1);
                let message = checked(OlmMessage::from_parts(
                    frame.message_type(),
                    frame.native_bytes(),
                ));
                let mut endpoint = checked(owned_dm::discover(
                    model,
                    &OwnedSender {
                        account: &held.roles.olm,
                        authorization: &held.roles.authorization,
                        history: &held.history,
                        device: held.roles.device,
                    },
                    &case.fixture.receiver.history,
                    &keys,
                ));
                let session = endpoint
                    .sessions
                    .get_mut(&case.fixture.receiver.device)
                    .unwrap();
                let plaintext = Zeroizing::new(checked(session.session.decrypt(&message)));
                verify_ack_event(case, stored, &plaintext);
                assert!(
                    model
                        .outbox_intent(submission.durable_operation_id())
                        .is_none()
                );
                assert!(
                    model
                        .exact_attempt(submission.durable_operation_id(), 1)
                        .is_none()
                );
                assert_eq!(
                    model.verified_device_ack_count(submission.durable_operation_id()),
                    0
                );
                assert_eq!(
                    model.verified_device_ack_count(case.packet.submission.durable_operation_id()),
                    0
                );
            })
            .await,
    );
    let same = snapshot(&repository) == before;
    assert!(same, "fixture ACK decryption mutated the native sender");
    drop(repository);
    incoming_released(sender.id).await;
}

async fn invalid_claim_refusal(case: &Case, before: &AckStored) {
    let mut invalid = case.intent.clone();
    invalid.claim = checked(OpaqueStateHandle::from_opaque_bytes([0xe7; 32]));
    assert_ne!(invalid.claim, case.intent.claim);
    let mut owner = Owner::open(&case.fixture.receiver).await;
    assert_refused(
        case.fixture.receiver.kind,
        owner_queue(&mut owner, &invalid.request()).await,
        true,
    );
    owner.assert_cleared(true);
    incoming_released(case.fixture.receiver.id).await;
    owner.assert_sticky(&case.fixture.receiver).await;
    unchanged(&before.base, &case.stored().await.base);
}

async fn roundtrip_case(root: &Path, id: u16, kind: Kind) {
    let mut case = Box::pin(Case::new(root, id, kind)).await;
    let before = case.stored().await;
    assert!(before.queued.is_none());
    assert_eq!(before.base.account.as_ref().unwrap().revision(), 2);
    case.fixture.receiver.inventory(0).await;
    let first = case.queue().await;
    assert!(!first.is_duplicate());
    let committed = case.stored().await;
    advanced(&before, &committed);
    matches_stored(&first, &committed);
    verify_ack(&case, &first, &committed).await;
    same_queue(&first, &case.queue().await);
    unchanged(&committed.base, &case.stored().await.base);
    case.receive_retry(&committed).await;
    invalid_claim_refusal(&case, &committed).await;
    same_queue(&first, &case.queue().await);
    unchanged(&committed.base, &case.stored().await.base);

    let packet = case.fixture.send(152, false).await;
    let old_packet = std::mem::replace(&mut case.packet, packet);
    let received = case.fixture.receiver.receive(&case.packet).await;
    let old_received = std::mem::replace(&mut case.received, received);
    let intent = Intent::new(&case.fixture, &case.packet);
    let old_intent = std::mem::replace(&mut case.intent, intent);
    let later = case.stored().await;
    assert_eq!(later.base.account, committed.base.account);
    assert_eq!(later.ratchet_version, committed.ratchet_version + 1);
    let receipt = later.base.receipt.as_ref().unwrap();
    assert!(receipt.first_use_prekey_claim().is_none());
    assert!(receipt.local_account_revision().is_none());
    let second = case.queue().await;
    assert!(!second.is_duplicate());
    let final_state = case.stored().await;
    advanced(&later, &final_state);
    matches_stored(&second, &final_state);
    verify_ack(&case, &second, &final_state).await;
    same_queue(&second, &case.queue().await);
    same_queue(&first, &queue(&case.fixture.receiver, &old_intent).await);
    case.receive_retry(&final_state).await;
    same_outcome(
        &old_received,
        &case.fixture.receiver.receive(&old_packet).await,
    );
    unchanged(&final_state.base, &case.stored().await.base);
    case.fixture.receiver.inventory(0).await;
    case.fixture
        .receiver
        .prove_account(&case.fixture.bundles[0], true)
        .await;
    case.fixture.released().await;
}

#[derive(Clone, Copy)]
enum QueueMode {
    New,
    Retained,
}

impl QueueMode {
    fn retained(self) -> bool {
        matches!(self, Self::Retained)
    }
}

async fn retained_setup(case: &Case, mode: QueueMode) -> Option<OwnedIncomingAckOutcomeV1> {
    if mode.retained() {
        Some(case.queue().await)
    } else {
        None
    }
}

async fn cancellation_case(root: &Path, id: u16, kind: Kind, mode: QueueMode, point: Point) {
    let case = Box::pin(Case::new(root, id, kind)).await;
    let original = retained_setup(&case, mode).await;
    let before = case.stored().await;
    let mut owner = Owner::open(&case.fixture.receiver).await;
    cancel_at(point, owner_queue(&mut owner, &case.intent.request())).await;
    owner.assert_cleared(true);
    incoming_released(case.fixture.receiver.id).await;
    assert_refused(
        kind,
        owner_queue(&mut owner, &case.intent.request()).await,
        true,
    );
    owner.assert_sticky(&case.fixture.receiver).await;
    let interrupted = case.stored().await;
    let committed = !mode.retained()
        && matches!(
            point,
            Point::IncomingAckCommitResolved | Point::IncomingAckChecked
        );
    if committed {
        advanced(&before, &interrupted);
    } else {
        unchanged(&before.base, &interrupted.base);
    }
    let retained = mode.retained() || committed;
    assert_eq!(interrupted.queued.is_some(), retained);
    let retried = case.queue().await;
    assert_eq!(retried.is_duplicate(), retained);
    if let Some(original) = original {
        same_queue(&original, &retried);
    }
    if retained {
        matches_stored(&retried, &interrupted);
    }
    let reconciled = case.stored().await;
    matches_stored(&retried, &reconciled);
    if retained {
        unchanged(&interrupted.base, &reconciled.base);
    } else {
        advanced(&interrupted, &reconciled);
    }
    verify_ack(&case, &retried, &reconciled).await;
    case.receive_retry(&reconciled).await;
    same_queue(&retried, &case.queue().await);
    unchanged(&reconciled.base, &case.stored().await.base);
    case.fixture
        .receiver
        .prove_account(&case.fixture.bundles[0], true)
        .await;
    case.fixture.released().await;
}

async fn publication_case(root: &Path, id: u16, kind: Kind, mode: QueueMode, local: &LocalSet) {
    let case = Box::pin(Case::new(root, id, kind)).await;
    let original = retained_setup(&case, mode).await;
    let before = case.stored().await;
    let (controller, observer) = Controller::new(local, kind);
    observer.observe(NativeLifecycleObservationV1::Active);
    tokio::task::yield_now().await;
    controller.unlock(&case.fixture.receiver).await;
    let (guard, reached) = recovery_faults::revoke_checked_incoming_ack(observer.clone());
    assert!(matches!(
        controller_queue(&controller, &case.intent.request()).await,
        Err(NativeLifecycleErrorV1::Interrupted)
    ));
    checked(checked(timeout(BOUND, reached).await));
    drop(guard);
    incoming_released(case.fixture.receiver.id).await;
    controller.assert_locked();
    // Manual lock changes revision but leaves observation Active: the locked
    // role returns Unavailable. Unknown/SessionLocked instead fail admission.
    assert_refused(
        kind,
        controller_queue(&controller, &case.intent.request()).await,
        false,
    );
    for observation in [
        NativeLifecycleObservationV1::Unknown,
        NativeLifecycleObservationV1::SessionLocked,
    ] {
        observer.observe(observation);
        tokio::task::yield_now().await;
        assert!(matches!(
            controller_queue(&controller, &case.intent.request()).await,
            Err(NativeLifecycleErrorV1::NotReady)
        ));
        controller.assert_locked();
    }
    observer.observe(NativeLifecycleObservationV1::Active);
    tokio::task::yield_now().await;
    assert_refused(
        kind,
        controller_queue(&controller, &case.intent.request()).await,
        false,
    );
    controller.assert_locked();
    let interrupted = case.stored().await;
    if mode.retained() {
        unchanged(&before.base, &interrupted.base);
    } else {
        advanced(&before, &interrupted);
    }
    controller.unlock(&case.fixture.receiver).await;
    let retried = checked(controller_queue(&controller, &case.intent.request()).await);
    assert!(retried.is_duplicate());
    if let Some(original) = original {
        same_queue(&original, &retried);
    }
    controller.shutdown().await;
    let reconciled = case.stored().await;
    matches_stored(&retried, &reconciled);
    unchanged(&interrupted.base, &reconciled.base);
    verify_ack(&case, &retried, &reconciled).await;
    case.receive_retry(&reconciled).await;
    same_queue(&retried, &case.queue().await);
    unchanged(&reconciled.base, &case.stored().await.base);
    case.fixture
        .receiver
        .prove_account(&case.fixture.bundles[0], true)
        .await;
    case.fixture.released().await;
}

#[tokio::test(flavor = "current_thread")]
async fn portable_native_ack_queue_locked_owner_and_queue_never_implicitly_unlock() {
    let peer = portable_owner();
    let manifest = peer.manifest().unwrap();
    let device = peer.local_device().unwrap();
    let route = checked(RecipientRoute::from_parts(
        device,
        manifest
            .device(device)
            .unwrap()
            .credential()
            .keys()
            .route_prekey_x25519(),
        1,
        RouteDirection::Outbound,
        OpaqueRouteHandle::from_bytes([11; 32]),
        Lane::Standard,
        checked(ExpiryBucket::new(900)),
    ));
    let intent = Intent {
        claim: checked(OpaqueStateHandle::from_opaque_bytes([12; 32])),
        peer: verified(&peer),
        route,
    };
    for kind in [Kind::First, Kind::Recovered] {
        let mut owner = Owner::locked(kind);
        assert_refused(
            kind,
            owner_queue(&mut owner, &intent.request()).await,
            false,
        );
        owner.assert_cleared(false);
    }
    let local = LocalSet::new();
    checked(
        timeout(
            BOUND,
            local.run_until(async {
                for kind in [Kind::First, Kind::Recovered] {
                    let (controller, observer) = Controller::new(&local, kind);
                    assert!(matches!(
                        controller_queue(&controller, &intent.request()).await,
                        Err(NativeLifecycleErrorV1::NotReady)
                    ));
                    controller.assert_locked();
                    observer.observe(NativeLifecycleObservationV1::Active);
                    tokio::task::yield_now().await;
                    assert_refused(
                        kind,
                        controller_queue(&controller, &intent.request()).await,
                        false,
                    );
                    controller.assert_locked();
                    controller.shutdown().await;
                }
            }),
        )
        .await,
    );
    for enabled in [
        crate::integration_evidence::PRODUCTION_OWNED_INCOMING_ACK_ENABLED,
        crate::integration_evidence::PRODUCTION_OWNED_INCOMING_ENABLED,
        crate::integration_evidence::PRODUCTION_REMOTE_SEND_ENABLED,
    ] {
        assert!(!std::hint::black_box(enabled));
    }
}

#[tokio::test(flavor = "current_thread")]
async fn native_ack_queue_roundtrip_restart_and_exact_retry() {
    let Some(root) = test_root(ROUNDTRIP) else {
        return;
    };
    for (kind, id) in [(Kind::First, 102), (Kind::Recovered, 105)] {
        checked(timeout(CASE_BOUND, Box::pin(roundtrip_case(&root, id, kind))).await);
    }
    complete(
        &root,
        ROUNDTRIP,
        b"native-owned-incoming-ack-roundtrip-v1:2\n",
    );
}

#[tokio::test(flavor = "current_thread")]
async fn native_ack_queue_cancellation_cut_matrix() {
    let Some(root) = test_root(CANCELLATION) else {
        return;
    };
    let mut index = 0_u16;
    for kind in [Kind::First, Kind::Recovered] {
        for mode in [QueueMode::New, QueueMode::Retained] {
            for point in [
                Point::IncomingAckBegun,
                Point::IncomingAckPrepared,
                Point::IncomingAckCommitResolved,
                Point::IncomingAckChecked,
            ] {
                let id = 192_u16.checked_add(index.checked_mul(3).unwrap()).unwrap();
                checked(
                    timeout(
                        CASE_BOUND,
                        Box::pin(cancellation_case(&root, id, kind, mode, point)),
                    )
                    .await,
                );
                index = index.checked_add(1).unwrap();
            }
        }
    }
    assert_eq!(index, 16);
    complete(
        &root,
        CANCELLATION,
        b"native-owned-incoming-ack-cancellation-v1:16\n",
    );
}

#[tokio::test(flavor = "current_thread")]
async fn native_ack_queue_same_poll_lifecycle_revocation_suppresses_output() {
    let Some(root) = test_root(PUBLICATION) else {
        return;
    };
    let local = LocalSet::new();
    let mut index = 0_u16;
    for kind in [Kind::First, Kind::Recovered] {
        for mode in [QueueMode::New, QueueMode::Retained] {
            let id = 108_u16.checked_add(index.checked_mul(3).unwrap()).unwrap();
            checked(
                timeout(
                    CASE_BOUND,
                    local.run_until(Box::pin(publication_case(&root, id, kind, mode, &local))),
                )
                .await,
            );
            index = index.checked_add(1).unwrap();
        }
    }
    assert_eq!(index, 4);
    complete(
        &root,
        PUBLICATION,
        b"native-owned-incoming-ack-publication-v1:4\n",
    );
}

#[path = "native_owned_ack_restore_tests.rs"]
mod restored_queue;

// Actual native custody and managed worker controls; never included in portable passes.
#[cfg(all(
    feature = "native-linux-file-io-evidence",
    feature = "native-linux-supervised-carrier-evidence"
))]
mod automatic_coordinator_native {
    use super::*;
    use crate::integration_evidence::{ManagedCarrierProxyV1, NativeOutboxCoordinatorV1};
    use std::{
        rc::Rc,
        time::{SystemTime, UNIX_EPOCH},
    };
    use wobbegong_carrier_host::{WorkerDeadlinesV1, WorkerRuntimeV1};
    use wobbegong_secure_repository::CarrierCallPhase;

    const BWRAP_SHA256: [u8; 32] = [
        0x33, 0x51, 0x6b, 0x9c, 0xd1, 0xfa, 0x64, 0x32, 0x30, 0x7a, 0xd7, 0x1f, 0x23, 0x76, 0x5f,
        0xa3, 0x06, 0x04, 0xb0, 0xa8, 0xd7, 0x69, 0xda, 0xc0, 0xd2, 0xba, 0x05, 0x4e, 0x85, 0xae,
        0xec, 0x83,
    ];

    fn runtime() -> WorkerRuntimeV1 {
        let Some(path) = std::env::var_os("WOBBEGONG_PROXY_WORKER_ARTIFACT") else {
            coordinator_worker_admission("WORKER_PATH_ENV");
            panic!("explicit own-build worker admission required");
        };
        let opened = File::open(&path);
        if opened.is_err() {
            coordinator_worker_admission("WORKER_OPEN");
        }
        let source = checked(opened);
        let metadata = source.metadata();
        if metadata.is_err() {
            coordinator_worker_admission("WORKER_METADATA");
        }
        let length = checked(metadata).len();
        if !(64..=64 * 1024 * 1024).contains(&length) {
            coordinator_worker_admission("WORKER_LENGTH");
        }
        assert!((64..=64 * 1024 * 1024).contains(&length));
        let mut hasher = Sha256::new();
        let mut source = source.take(length + 1);
        let mut buffer = [0; 16_384];
        let mut total = 0;
        loop {
            let read = source.read(&mut buffer);
            if read.is_err() {
                coordinator_worker_admission("WORKER_READ");
            }
            let count = checked(read);
            if count == 0 {
                break;
            }
            total += u64::try_from(count).unwrap();
            hasher.update(&buffer[..count]);
        }
        if total != length {
            coordinator_worker_admission("WORKER_LENGTH_CHANGED");
        }
        assert_eq!(total, length);
        let worker = File::open(path);
        if worker.is_err() {
            coordinator_worker_admission("WORKER_REOPEN");
        }
        let bubblewrap = File::open("/usr/bin/bwrap");
        if bubblewrap.is_err() {
            coordinator_worker_admission("BWRAP_OPEN");
        }
        // The fixed external runner has independently admitted this own-build
        // artifact. Computing its digest is not downloaded-release authorization.
        let staged = WorkerRuntimeV1::stage_authorized_local_build(
            checked(worker),
            hasher.finalize().into(),
            checked(bubblewrap),
            BWRAP_SHA256,
        );
        if staged.is_err() {
            coordinator_worker_admission("WORKER_STAGE");
        }
        checked(staged)
    }

    fn coordinator_worker_admission(stage: &'static str) {
        eprintln!("NATIVE_COORDINATOR_WORKER_ADMISSION_{stage}");
    }

    fn now_ms() -> u64 {
        checked(u64::try_from(
            checked(SystemTime::now().duration_since(UNIX_EPOCH)).as_millis(),
        ))
    }

    async fn fresh_message(case: &Case, event: u8, route_expiry: u64) -> SealedSubmission {
        let now = now_ms();
        let original = case.fixture.sender.route();
        let routes = [checked(RecipientRoute::from_parts(
            original.recipient_device(),
            original.recipient_prekey(),
            original.route_epoch(),
            original.direction(),
            original.route_handle(),
            original.lane(),
            checked(ExpiryBucket::new(route_expiry)),
        ))];
        let party = &case.fixture.receiver;
        let request = checked(OwnedDmRequestV1::new(
            ConversationId::from_bytes([41; 32]),
            EventId::from_bytes([event; 32]),
            party.history.current_manifest().manifest().generation(),
            NEXT_BODY,
            case.fixture.sender.contact,
            checked(ExpiryBucket::new(now)),
            &routes,
            &[],
            now,
        ));
        let mut owner = Owner::open(party).await;
        let sent = match &mut owner {
            Owner::First(owner) => checked(owner.prepare_and_commit_dm_v1(&request).await),
            Owner::Recovered(owner) => checked(owner.prepare_and_commit_dm_v1(&request).await),
        };
        assert_eq!(sent.submissions().len(), 1);
        let submission = sent.submissions()[0].clone();
        owner.lock();
        owner.assert_cleared(false);
        incoming_released(party.id).await;
        submission
    }

    fn driver(controller: &Controller) -> NativeOutboxCoordinatorV1 {
        checked(match controller {
            Controller::First(owner) => owner.outbox_coordinator_v1(),
            Controller::Recovered(owner) => owner.outbox_coordinator_v1(),
        })
    }

    async fn exercise(local: &LocalSet, case: Rc<Case>, cancel: bool) {
        // Public artifacts only. Preserve the independent cleanup owner even if
        // the requester panics, times out or is aborted at a durable claim.
        let runtime = runtime();
        let deadlines = checked(WorkerDeadlinesV1::new(
            Duration::from_secs(5),
            Duration::from_secs(5),
            Duration::from_secs(5),
        ));
        let (proxy, mut cleanup) =
            checked(ManagedCarrierProxyV1::spawn_in(local, runtime, deadlines));
        let task_case = Rc::clone(&case);
        let (controller, observer) = Controller::new(local, case.fixture.receiver.kind);
        observer.observe(NativeLifecycleObservationV1::Active);
        let mut task = local.spawn_local(async move {
            tokio::task::yield_now().await;
            controller.unlock(&task_case.fixture.receiver).await;
            checked(match &controller {
                Controller::First(owner) => owner.attach_supervised_carrier_v1(proxy).await,
                Controller::Recovered(owner) => owner.attach_supervised_carrier_v1(proxy).await,
            });
            let coordinator = driver(&controller);
            let mut running = Box::pin(coordinator.run());
            if cancel {
                let (guard, reached) = recovery_faults::arm(Point::CarrierClaimed);
                tokio::select! {
                    result = reached => checked(result),
                    _ = &mut running => panic!("coordinator stopped before durable claim"),
                    () = sleep(BOUND) => panic!("coordinator claim deadline"),
                }
                drop(running);
                drop(guard);
                // The controller remains alive: cancellation itself must fence
                // pending work, not depend on controller destruction. A durable
                // claim leaves the original native owner sticky-Fenced; lock
                // must not turn that uncertain operation into reusable custody.
                checked(timeout(BOUND, async {
                    loop {
                        let fenced = match &controller {
                            Controller::First(owner) => owner.state() == FirstDeviceUnlockStateV1::Fenced,
                            Controller::Recovered(owner) => owner.state() == RecoveredDeviceUnlockStateV1::Fenced,
                        };
                        if fenced { break; }
                        tokio::task::yield_now().await;
                    }
                }).await);
                match &controller {
                    Controller::First(owner) => assert_eq!(owner.state(), FirstDeviceUnlockStateV1::Fenced),
                    Controller::Recovered(owner) => assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Fenced),
                }
            } else {
                for _ in 0..3 {
                    let (guard, reached) = recovery_faults::observe_carrier_commit();
                    tokio::select! {
                        result = reached => checked(result),
                        _ = &mut running => panic!("coordinator stopped before durable completions"),
                        () = sleep(BOUND) => panic!("coordinator completion deadline"),
                    }
                    drop(guard);
                }
                // Let the completed reply reach the driver; this does not renew
                // either idle time or any outstanding operation deadline.
                tokio::select! {
                    _ = &mut running => panic!("coordinator stopped before lock"),
                    () = sleep(Duration::from_millis(1100)) => (),
                }
                observer.lock();
                assert!(checked(timeout(BOUND, running).await).is_err());
            }
            controller.shutdown().await;
        });
        let result = if let Ok(result) = timeout(CASE_BOUND, &mut task).await {
            Some(result)
        } else {
            task.abort();
            let _ = task.await;
            None
        };
        carrier_dispatch_tests::managed_tests::reap(&mut cleanup).await;
        checked(result.expect("native coordinator requester deadline"));
        case.fixture.released().await;
    }

    async fn case(local: &LocalSet, root: &Path, id: u16, kind: Kind, cancel: bool) {
        // The established session and fresh routes share one admitted expiry.
        // Keep the original two-minute horizon and the separate expired route.
        let route_expiry = now_ms().checked_add(120_000).unwrap();
        let case = Rc::new(checked(
            timeout(
                CASE_BOUND,
                Box::pin(async {
                    let fixture =
                        Box::pin(Fixture::with_prekey_expiry(root, id, kind, route_expiry)).await;
                    Box::pin(Case::from_fixture(root, id, fixture)).await
                }),
            )
            .await,
        ));
        let first = fresh_message(&case, 221, route_expiry).await;
        let mut submissions = vec![first];
        if !cancel {
            submissions.push(fresh_message(&case, 222, route_expiry).await);
            let routes = [case.fixture.sender.route()];
            submissions.push(
                send(
                    &case.fixture.receiver,
                    &case.fixture.sender,
                    223,
                    NEXT_BODY,
                    &routes,
                    &[],
                )
                .await
                .submission,
            );
        }
        exercise(local, Rc::clone(&case), cancel).await;
        let model = carrier_dispatch_tests::dispatch_stored(&case).await;
        for (index, submission) in submissions.iter().enumerate() {
            let operation = submission.durable_operation_id();
            let exact = model.exact_attempt(operation, 1) == Some(submission);
            assert!(exact, "coordinator changed retained bytes");
            assert!(model.exact_attempt(operation, 2).is_none());
            assert_eq!(model.verified_device_ack_count(operation), 0);
            if cancel {
                assert!(matches!(
                    model.carrier_call(operation, 1).unwrap().phase(),
                    CarrierCallPhase::InFlight { .. }
                ));
                assert_eq!(
                    model.carrier_retry_v1(operation, 1).unwrap().reservations(),
                    1
                );
            } else if index == 2 {
                assert_eq!(
                    model.attempt_state(operation, 1),
                    Some(AttemptState::Expired)
                );
                assert!(model.carrier_retry_v1(operation, 1).is_none());
            } else {
                assert!(matches!(
                    model.attempt_state(operation, 1),
                    Some(AttemptState::CarrierAccepted(_))
                ));
                assert_eq!(
                    model.carrier_retry_v1(operation, 1).unwrap().reservations(),
                    1
                );
            }
        }
        case.fixture.released().await;
    }

    #[test]
    #[ignore = "requires disposable native custody, explicit worker and independent process cleanup"]
    fn native_automatic_coordinator_managed_roundtrip_and_cancel() {
        assert_eq!(
            std::env::var_os("WOBBEGONG_RUN_NATIVE_MANAGED_DISPATCH_TEST").as_deref(),
            Some(OsStr::new("1"))
        );
        let root = test_root("native-automatic-coordinator.ready")
            .expect("private native campaign required");
        let executor = checked(
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build(),
        );
        let local = LocalSet::new();
        local.block_on(&executor, async {
            for (index, kind) in [Kind::First, Kind::Recovered].into_iter().enumerate() {
                for cancel in [false, true] {
                    let id = 4100 + u16::try_from(index).unwrap() * 6 + u16::from(cancel) * 3;
                    case(&local, &root, id, kind, cancel).await;
                }
            }
        });
        complete(
            &root,
            "native-automatic-coordinator.ready",
            b"native-automatic-coordinator-v1:4\n",
        );
    }
}
