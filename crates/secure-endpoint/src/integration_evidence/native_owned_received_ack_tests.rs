//! Native sender-side ACK application; fixed synthetic messages and private roots.
//! Cancellation is future-drop evidence, never process-death or production proof.

use super::*;
use crate::integration_evidence::{OwnedReceivedAckOutcomeV1, OwnedReceivedAckRequestV1};
use wobbegong_secure_repository::{
    EventCommitRecord, OutboxIntent, ReceivedDeviceAckRecord, RepositoryError, RepositoryMutation,
    SentEventAckContext,
};

#[path = "native_owned_received_ack_crash_tests.rs"]
mod crash_tests;

#[path = "native_receipt_membership_tests.rs"]
mod membership_tests;

#[path = "native_peer_process_tests.rs"]
mod peer_process_tests;

#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
#[path = "native_contact_invitation_custody_tests.rs"]
mod invitation_custody;

#[cfg(feature = "native-linux-supervised-carrier-evidence")]
#[path = "native_file_import_tests.rs"]
mod file_import_tests;

#[cfg(feature = "native-linux-supervised-carrier-evidence")]
#[path = "native_file_package_tests.rs"]
mod package_tests;

const RECEIVED_ROUNDTRIP: &str = "native-owned-received-ack-roundtrip.ready";
const RECEIVED_CANCELLATION: &str = "native-owned-received-ack-cancellation.ready";
const RECEIVED_PUBLICATION: &str = "native-owned-received-ack-publication.ready";

#[derive(Clone)]
struct AckInput {
    peer: VerifiedContact,
    sender: DeviceId,
    conversation: ConversationId,
    route: RecipientRoute,
    operation: DurableOperationId,
    bytes: Vec<u8>,
}

impl AckInput {
    fn request(&self) -> OwnedReceivedAckRequestV1<'_> {
        checked(OwnedReceivedAckRequestV1::new(
            self.conversation,
            self.peer,
            self.sender,
            checked(ExpiryBucket::new(800)),
            &self.route,
            self.operation,
            &self.bytes,
        ))
    }
}

async fn owner_apply(
    owner: &mut Owner,
    input: &AckInput,
) -> Result<OwnedReceivedAckOutcomeV1, NativeLifecycleErrorV1> {
    match owner {
        Owner::First(owner) => owner
            .receive_and_commit_ack_v1(&input.request())
            .await
            .map_err(NativeLifecycleErrorV1::Session),
        Owner::Recovered(owner) => owner
            .receive_and_commit_ack_v1(&input.request())
            .await
            .map_err(NativeLifecycleErrorV1::RecoveredSession),
    }
}

async fn controller_apply(
    controller: &Controller,
    input: &AckInput,
) -> Result<OwnedReceivedAckOutcomeV1, NativeLifecycleErrorV1> {
    match controller {
        Controller::First(controller) => {
            controller.receive_and_commit_ack_v1(&input.request()).await
        }
        Controller::Recovered(controller) => {
            controller.receive_and_commit_ack_v1(&input.request()).await
        }
    }
}

struct AckPacket {
    receipt: crate::integration_evidence::ClientDmCommitEvidenceV1,
    original: Packet,
    received: OwnedIncomingOutcomeV1,
    queued: OwnedIncomingAckOutcomeV1,
    input: AckInput,
    digest: [u8; 32],
}

struct ReceivedCase {
    fixture: Fixture,
    prime: Packet,
    prime_received: OwnedIncomingOutcomeV1,
    ack: AckPacket,
}

async fn reply_and_queue(fixture: &Fixture, event: u8) -> AckPacket {
    let routes = [fixture.sender.route()];
    let (original, send_receipt) = send_with_receipt(
        &fixture.receiver,
        &fixture.sender,
        event,
        NEXT_BODY,
        &routes,
        &[],
    )
    .await;
    let received = fixture.sender.receive(&original).await;
    assert!(!received.is_duplicate());
    let before = stored(&fixture.sender, &original).await;
    assert!(before.base.account.is_none());
    let receipt = before.base.receipt.as_ref().unwrap();
    assert!(receipt.first_use_prekey_claim().is_none());
    assert!(receipt.local_account_revision().is_none());
    let intent = Intent {
        claim: original.claim(),
        peer: fixture.receiver.contact,
        route: fixture.receiver.route(),
    };
    let queued = queue(&fixture.sender, &intent).await;
    assert!(!queued.is_duplicate());
    let after = stored(&fixture.sender, &original).await;
    advanced(&before, &after);
    matches_stored(&queued, &after);
    let submission = queued.submission();
    AckPacket {
        receipt: send_receipt,
        original,
        received,
        input: AckInput {
            peer: fixture.sender.contact,
            sender: fixture.sender.device,
            conversation: ConversationId::from_bytes([41; 32]),
            route: fixture.receiver.route(),
            operation: submission.durable_operation_id(),
            bytes: submission.ciphertext().as_bytes().to_vec(),
        },
        queued,
        digest: after.ack_digest,
    }
}

impl ReceivedCase {
    async fn new(root: &Path, id: u16, kind: Kind) -> Self {
        let fixture = Box::pin(Fixture::new(root, id, kind)).await;
        // Event seeds remain fixed u8 values, independent of custody identifiers.
        let prime = fixture.send(171, true).await;
        let prime_received = fixture.receiver.receive(&prime).await;
        assert!(!prime_received.is_duplicate());
        let ack = reply_and_queue(&fixture, 172).await;
        Self {
            fixture,
            prime,
            prime_received,
            ack,
        }
    }

    async fn apply(&self, input: &AckInput) -> OwnedReceivedAckOutcomeV1 {
        let mut owner = Owner::open(&self.fixture.receiver).await;
        let result = checked(owner_apply(&mut owner, input).await);
        owner.lock();
        owner.assert_cleared(false);
        incoming_released(self.fixture.receiver.id).await;
        result
    }

    async fn read(&self, ack: &AckPacket) -> ReceivedStored {
        read_received(&self.fixture.receiver, &self.prime, ack).await
    }

    async fn assert_original_retries(&self, ack: &AckPacket, expected: &ReceivedStored) {
        same_outcome(
            &self.prime_received,
            &self.fixture.receiver.receive(&self.prime).await,
        );
        same_received_store(expected, &self.read(ack).await);
        let peer_before = stored(&self.fixture.sender, &ack.original).await;
        same_outcome(
            &ack.received,
            &self.fixture.sender.receive(&ack.original).await,
        );
        let intent = Intent {
            claim: ack.original.claim(),
            peer: self.fixture.receiver.contact,
            route: self.fixture.receiver.route(),
        };
        same_queue(&ack.queued, &queue(&self.fixture.sender, &intent).await);
        let peer_after = stored(&self.fixture.sender, &ack.original).await;
        unchanged(&peer_before.base, &peer_after.base);
    }
}

#[derive(Eq, PartialEq)]
struct Preserved {
    account: Option<LocalOlmAccountRecord>,
    identity: IdentityStateRecord,
    history: IdentityHistoryStateRecord,
    event: EventCommitRecord,
    context: SentEventAckContext,
    content: EncryptedContentRecord,
    outbox: OutboxIntent,
    attempt: SealedSubmission,
    incoming: Vec<(
        OpaqueStateHandle,
        IncomingCommitRecord,
        Option<QueuedIncomingAck>,
    )>,
}

struct ReceivedStored {
    bytes: Vec<u8>,
    anchor: StoreAnchor,
    preserved: Preserved,
    ratchet: OpaqueStateHandle,
    version: u64,
    credit: usize,
    receipts: Vec<(OpaqueStateHandle, ReceivedDeviceAckRecord)>,
}

fn verify_sent_content(
    model: &RepositoryContractModel,
    keys: &EvidenceStorageKeys<'_>,
    packet: &Packet,
    record: &EventCommitRecord,
) {
    let (plain, _capability) = checked(open_content_for_recovery_digest(
        record.content_handle(),
        model.encrypted_content(record.content_handle()).unwrap(),
        packet.digest,
        keys,
    ));
    let event = checked(decode_canonical_dm_text_v1(
        &plain,
        DmTextDecodeLimits::default(),
    ))
    .to_event();
    let context = event.event_id == packet.event
        && event.conversation_id == ConversationId::from_bytes([41; 32])
        && event.author_identity == packet.peer.identity_root()
        && event.author_device == packet.sender
        && event.author_manifest_generation
            == packet.history.current_manifest().manifest().generation()
        && event.body() == packet.body;
    assert!(
        context,
        "native received ACK changed the original signed event"
    );
    let statement = checked(dm_text_authorization_statement(
        event.conversation_id,
        event.event_id,
        event.author_identity,
        event.author_device,
        event.author_manifest_generation,
        event.body(),
    ));
    checked(verify_device_authorization(
        packet.history.current_manifest().manifest(),
        packet.sender,
        &statement,
        event.authorization_signature,
    ));
}

fn verify_persisted_replay(model: &RepositoryContractModel, claim: OpaqueStateHandle) {
    // Verify the restored replay set on a disposable clone, never the native store.
    let transaction = checked(RepositoryTransaction::new_canonical(
        model.profile(),
        model.anchor(),
        vec![RepositoryMutation::ClaimReplay(claim)],
    ));
    assert_eq!(
        model.clone().transact(transaction),
        Err(RepositoryError::ReplayDetected)
    );
}

fn project_received(
    model: &RepositoryContractModel,
    keys: &EvidenceStorageKeys<'_>,
    prime: &Packet,
    ack: &AckPacket,
) -> ReceivedStored {
    let event = model.event_commit(ack.original.claim()).unwrap().clone();
    verify_sent_content(model, keys, &ack.original, &event);
    let prime_receipt = model.incoming_commit(prime.claim()).unwrap();
    verify_content(model, keys, prime, prime_receipt);
    let operation = ack.original.submission.durable_operation_id();
    assert_eq!(event.operation_ids(), &[operation]);
    let outbox = model.outbox_intent(operation).unwrap().clone();
    let exact = outbox.submission() == &ack.original.submission;
    assert!(
        exact,
        "native received ACK changed the original sealed submission"
    );
    assert_eq!(outbox.expected_device_acknowledgements(), 1);
    assert_eq!(
        model.attempt_state(operation, 1),
        Some(AttemptState::IntentPersisted)
    );
    assert!(model.exact_attempt(operation, 2).is_none());
    assert!(model.outbox_intent(ack.input.operation).is_none());
    assert!(model.exact_attempt(ack.input.operation, 1).is_none());
    assert_eq!(model.verified_device_ack_count(ack.input.operation), 0);
    let incoming = model
        .incoming_commit_handles()
        .map(|claim| {
            (
                claim,
                model.incoming_commit(claim).unwrap().clone(),
                model.queued_incoming_ack(claim).cloned(),
            )
        })
        .collect();
    let receipts: Vec<_> = model
        .received_device_ack_handles()
        .map(|claim| {
            verify_persisted_replay(model, claim);
            let receipt = model.received_device_ack(claim).unwrap().clone();
            assert!(model.has_state_aead_nonce(receipt.result_nonce()));
            assert_ne!(receipt.sealed_result().as_bytes().len(), 0);
            (claim, receipt)
        })
        .collect();
    let ratchet = prime_receipt.ratchet_handle();
    ReceivedStored {
        bytes: checked(encode_snapshot_v1(model)).as_bytes().to_vec(),
        anchor: model.anchor(),
        preserved: Preserved {
            account: model.local_olm_account().cloned(),
            identity: model.identity_state().unwrap().clone(),
            history: model.identity_history_state().unwrap().clone(),
            context: model
                .sent_event_ack_context(ack.original.claim())
                .unwrap()
                .clone(),
            content: model
                .encrypted_content(event.content_handle())
                .unwrap()
                .clone(),
            event,
            outbox,
            attempt: model.exact_attempt(operation, 1).unwrap().clone(),
            incoming,
        },
        ratchet,
        version: model.ratchet_version(ratchet).unwrap(),
        credit: model.verified_device_ack_count(operation),
        receipts,
    }
}

async fn read_received(party: &Party, prime: &Packet, ack: &AckPacket) -> ReceivedStored {
    incoming_released(party.id).await;
    let mut repository = checked(LinuxEncryptedRepository::open(party.config.clone()).await);
    let expected = repository.anchor();
    let result = checked(
        repository
            .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                let keys = checked(EvidenceStorageKeys::new(
                    native_keys[0],
                    native_keys[1],
                    native_keys[2],
                ));
                project_received(model, &keys, prime, ack)
            })
            .await,
    );
    drop(repository);
    incoming_released(party.id).await;
    result
}

fn same_received_store(before: &ReceivedStored, after: &ReceivedStored) {
    let exact = before.bytes == after.bytes;
    assert!(exact, "native received ACK retry changed committed storage");
    assert_eq!(after.anchor, before.anchor);
    assert_eq!(after.version, before.version);
    assert_eq!(after.credit, before.credit);
}

fn advanced_received(before: &ReceivedStored, after: &ReceivedStored) {
    let preserved = before.preserved == after.preserved;
    assert!(
        preserved,
        "native received ACK changed content, outbox, account or pending ACK"
    );
    assert_eq!(
        after.anchor.generation().get(),
        before.anchor.generation().get() + 1
    );
    assert_eq!(after.anchor.writer_epoch(), before.anchor.writer_epoch());
    assert_ne!(after.anchor.tip(), before.anchor.tip());
    assert_eq!(after.ratchet, before.ratchet);
    assert_eq!(after.version, before.version + 1);
    assert_eq!(before.credit, 0);
    assert_eq!(after.credit, 1);
    assert_eq!(after.receipts.len(), before.receipts.len() + 1);
    let operation = after.preserved.outbox.submission().durable_operation_id();
    let applied: Vec<_> = after
        .receipts
        .iter()
        .filter(|(_, receipt)| receipt.operation_id() == operation)
        .collect();
    assert_eq!(applied.len(), 1);
    assert_eq!(applied[0].1.contract_commit().anchor(), after.anchor);
    assert_eq!(applied[0].1.ratchet_version(), after.version);
    for (claim, receipt) in &before.receipts {
        let retained = after.receipts.iter().find(|(other, _)| other == claim);
        let exact = retained.is_some_and(|(_, other)| other == receipt);
        assert!(exact, "later native ACK changed an earlier receipt");
    }
}

fn received_matches(outcome: &OwnedReceivedAckOutcomeV1, state: &ReceivedStored, ack: &AckPacket) {
    let operation = ack.original.submission.durable_operation_id();
    assert!(!outcome.may_report_local_durable());
    assert_eq!(outcome.operation_id(), operation);
    let digest = outcome.canonical_ack_digest() == ack.digest;
    assert!(
        digest,
        "native received ACK differs from the genuine queued ACK"
    );
    let matches: Vec<_> = state
        .receipts
        .iter()
        .filter(|(_, r)| r.operation_id() == operation)
        .collect();
    assert_eq!(matches.len(), 1);
    let receipt = &matches[0].1;
    assert_eq!(receipt.contract_commit(), outcome.contract_commit());
    assert_eq!(receipt.event_claim(), ack.original.claim());
    assert_eq!(receipt.ratchet_handle(), state.ratchet);
    assert!(receipt.ratchet_version() <= state.version);
    assert_eq!(state.credit, 1);
}

fn same_received(first: &OwnedReceivedAckOutcomeV1, retry: &OwnedReceivedAckOutcomeV1) {
    assert!(retry.is_duplicate());
    assert_eq!(retry.contract_commit(), first.contract_commit());
    assert_eq!(retry.operation_id(), first.operation_id());
    let digest = retry.canonical_ack_digest() == first.canonical_ack_digest();
    assert!(digest, "native received ACK retry changed canonical digest");
    assert!(!retry.may_report_local_durable());
}

async fn refusal_control(case: &ReceivedCase, before: &ReceivedStored, corrupt: bool) {
    let mut input = case.ack.input.clone();
    if corrupt {
        let last = input.bytes.len() - 1;
        input.bytes[last] ^= 1;
    } else {
        input.conversation = ConversationId::from_bytes([173; 32]);
    }
    let mut owner = Owner::open(&case.fixture.receiver).await;
    assert_refused(
        case.fixture.receiver.kind,
        owner_apply(&mut owner, &input).await,
        true,
    );
    owner.assert_cleared(true);
    incoming_released(case.fixture.receiver.id).await;
    owner.assert_sticky(&case.fixture.receiver).await;
    assert_refused(
        case.fixture.receiver.kind,
        owner_apply(&mut owner, &case.ack.input).await,
        true,
    );
    same_received_store(before, &case.read(&case.ack).await);
}

async fn observe_receipt(case: &ReceivedCase, packet: &AckPacket, acknowledged: bool) {
    let mut scan = checked(packet.receipt.delivery_receipt_scan_all_v1(
        packet.original.event,
        case.fixture.sender.contact,
        ConversationId::from_bytes([41; 32]),
    ));
    assert_eq!(scan.authenticated_receipt(), None);
    let mut owner = Owner::open(&case.fixture.receiver).await;
    for _ in 0..4 {
        scan = match &mut owner {
            Owner::First(owner) => checked(owner.read_delivery_receipt_page_v1(scan).await),
            Owner::Recovered(owner) => checked(owner.read_delivery_receipt_page_v1(scan).await),
        };
        if scan.authenticated_receipt().is_some() {
            break;
        }
    }
    assert_eq!(scan.authenticated_receipt(), Some(acknowledged));
    assert_eq!(
        scan.authenticated_recipient_counts(),
        Some((u32::from(acknowledged), 1))
    );
    owner.lock();
    incoming_released(case.fixture.receiver.id).await;
}

async fn observe_lifecycle_receipt(case: &ReceivedCase) {
    let local = LocalSet::new();
    local
        .run_until(async {
            let (controller, observer) = Controller::new(&local, case.fixture.receiver.kind);
            observer.observe(NativeLifecycleObservationV1::Active);
            tokio::task::yield_now().await;
            controller.unlock(&case.fixture.receiver).await;
            let query = || {
                checked(case.ack.receipt.delivery_receipt_scan_all_v1(
                    case.ack.original.event,
                    case.fixture.sender.contact,
                    ConversationId::from_bytes([41; 32]),
                ))
            };
            let scan = match &controller {
                Controller::First(owner) => checked(owner.read_delivery_receipt_v1(query()).await),
                Controller::Recovered(owner) => {
                    checked(owner.read_delivery_receipt_v1(query()).await)
                }
            };
            assert_eq!(scan.authenticated_receipt(), Some(true));
            assert_eq!(scan.authenticated_recipient_counts(), Some((1, 1)));
            // The invocation captures its source now. A later lock cannot become
            // a fresh read merely because the caller has not polled it yet.
            match &controller {
                Controller::First(owner) => {
                    let read = owner.read_delivery_receipt_v1(query());
                    observer.observe(NativeLifecycleObservationV1::SessionLocked);
                    assert!(read.await.is_err());
                }
                Controller::Recovered(owner) => {
                    let read = owner.read_delivery_receipt_v1(query());
                    observer.observe(NativeLifecycleObservationV1::SessionLocked);
                    assert!(read.await.is_err());
                }
            }
            controller.shutdown().await;
        })
        .await;
    local.await;
    incoming_released(case.fixture.receiver.id).await;
}

async fn receipt_binding_refusals(case: &ReceivedCase) {
    let before = case.read(&case.ack).await;
    for wrong_event in [false, true] {
        let scan = checked(case.ack.receipt.delivery_receipt_scan_all_v1(
            if wrong_event {
                EventId::from_bytes([231; 32])
            } else {
                case.ack.original.event
            },
            case.fixture.sender.contact,
            if wrong_event {
                ConversationId::from_bytes([41; 32])
            } else {
                ConversationId::from_bytes([232; 32])
            },
        ));
        let mut owner = Owner::open(&case.fixture.receiver).await;
        let refused = match &mut owner {
            Owner::First(owner) => owner.read_delivery_receipt_page_v1(scan).await.is_err(),
            Owner::Recovered(owner) => owner.read_delivery_receipt_page_v1(scan).await.is_err(),
        };
        assert!(refused);
        owner.assert_cleared(true);
        incoming_released(case.fixture.receiver.id).await;
        owner.assert_sticky(&case.fixture.receiver).await;
        same_received_store(&before, &case.read(&case.ack).await);
    }
    observe_receipt(case, &case.ack, true).await;
    same_received_store(&before, &case.read(&case.ack).await);
}

async fn received_roundtrip_case(root: &Path, id: u16, kind: Kind) {
    let case = Box::pin(ReceivedCase::new(root, id, kind)).await;
    let before = case.read(&case.ack).await;
    assert_eq!(before.preserved.account.as_ref().unwrap().revision(), 2);
    assert_eq!(before.receipts.len(), 0);
    observe_receipt(&case, &case.ack, false).await;
    same_received_store(&before, &case.read(&case.ack).await);
    refusal_control(&case, &before, false).await;
    refusal_control(&case, &before, true).await;
    let first = case.apply(&case.ack.input).await;
    assert!(!first.is_duplicate());
    let committed = case.read(&case.ack).await;
    advanced_received(&before, &committed);
    received_matches(&first, &committed, &case.ack);
    observe_receipt(&case, &case.ack, true).await;
    observe_lifecycle_receipt(&case).await;
    receipt_binding_refusals(&case).await;
    same_received_store(&committed, &case.read(&case.ack).await);
    same_received(&first, &case.apply(&case.ack.input).await);
    same_received_store(&committed, &case.read(&case.ack).await);
    case.assert_original_retries(&case.ack, &committed).await;
    let later = reply_and_queue(&case.fixture, 174).await;
    let before_later = case.read(&later).await;
    let second = case.apply(&later.input).await;
    assert!(!second.is_duplicate());
    let after_later = case.read(&later).await;
    advanced_received(&before_later, &after_later);
    received_matches(&second, &after_later, &later);
    observe_receipt(&case, &later, true).await;
    observe_receipt(&case, &case.ack, true).await;
    same_received(&first, &case.apply(&case.ack.input).await);
    same_received(&second, &case.apply(&later.input).await);
    same_received_store(&after_later, &case.read(&later).await);
    let earlier = case.read(&case.ack).await;
    received_matches(&first, &earlier, &case.ack);
    case.assert_original_retries(&later, &after_later).await;
    case.fixture
        .receiver
        .prove_account(&case.fixture.bundles[0], true)
        .await;
    case.fixture.released().await;
}

async fn received_retained_setup(
    case: &ReceivedCase,
    mode: QueueMode,
) -> Option<OwnedReceivedAckOutcomeV1> {
    if mode.retained() {
        Some(case.apply(&case.ack.input).await)
    } else {
        None
    }
}

async fn received_cancellation_case(
    root: &Path,
    id: u16,
    kind: Kind,
    mode: QueueMode,
    point: Point,
) {
    let case = Box::pin(ReceivedCase::new(root, id, kind)).await;
    let original = received_retained_setup(&case, mode).await;
    let before = case.read(&case.ack).await;
    let mut owner = Owner::open(&case.fixture.receiver).await;
    cancel_at(point, owner_apply(&mut owner, &case.ack.input)).await;
    owner.assert_cleared(true);
    incoming_released(case.fixture.receiver.id).await;
    assert_refused(kind, owner_apply(&mut owner, &case.ack.input).await, true);
    owner.assert_sticky(&case.fixture.receiver).await;
    let interrupted = case.read(&case.ack).await;
    let committed = !mode.retained()
        && matches!(
            point,
            Point::ReceivedAckCommitResolved | Point::ReceivedAckChecked
        );
    if committed {
        advanced_received(&before, &interrupted);
    } else {
        same_received_store(&before, &interrupted);
    }
    let retained = mode.retained() || committed;
    assert_eq!(interrupted.credit, usize::from(retained));
    let result = case.apply(&case.ack.input).await;
    assert_eq!(result.is_duplicate(), retained);
    if let Some(original) = original {
        same_received(&original, &result);
    }
    if retained {
        received_matches(&result, &interrupted, &case.ack);
    }
    let after = case.read(&case.ack).await;
    if retained {
        same_received_store(&interrupted, &after);
    } else {
        advanced_received(&interrupted, &after);
    }
    received_matches(&result, &after, &case.ack);
    same_received(&result, &case.apply(&case.ack.input).await);
    same_received_store(&after, &case.read(&case.ack).await);
    case.assert_original_retries(&case.ack, &after).await;
    case.fixture
        .receiver
        .prove_account(&case.fixture.bundles[0], true)
        .await;
    case.fixture.released().await;
}

async fn received_publication_case(
    root: &Path,
    id: u16,
    kind: Kind,
    mode: QueueMode,
    local: &LocalSet,
) {
    let case = Box::pin(ReceivedCase::new(root, id, kind)).await;
    let original = received_retained_setup(&case, mode).await;
    let before = case.read(&case.ack).await;
    let (controller, observer) = Controller::new(local, kind);
    observer.observe(NativeLifecycleObservationV1::Active);
    tokio::task::yield_now().await;
    controller.unlock(&case.fixture.receiver).await;
    let (guard, reached) = recovery_faults::revoke_checked_received_ack(observer.clone());
    assert!(matches!(
        controller_apply(&controller, &case.ack.input).await,
        Err(NativeLifecycleErrorV1::Interrupted)
    ));
    checked(checked(timeout(BOUND, reached).await));
    drop(guard);
    incoming_released(case.fixture.receiver.id).await;
    controller.assert_locked();
    assert_refused(
        kind,
        controller_apply(&controller, &case.ack.input).await,
        false,
    );
    for observation in [
        NativeLifecycleObservationV1::Unknown,
        NativeLifecycleObservationV1::SessionLocked,
    ] {
        observer.observe(observation);
        tokio::task::yield_now().await;
        assert!(matches!(
            controller_apply(&controller, &case.ack.input).await,
            Err(NativeLifecycleErrorV1::NotReady)
        ));
        controller.assert_locked();
    }
    observer.observe(NativeLifecycleObservationV1::Active);
    tokio::task::yield_now().await;
    assert_refused(
        kind,
        controller_apply(&controller, &case.ack.input).await,
        false,
    );
    controller.assert_locked();
    let interrupted = case.read(&case.ack).await;
    if mode.retained() {
        same_received_store(&before, &interrupted);
    } else {
        advanced_received(&before, &interrupted);
    }
    controller.unlock(&case.fixture.receiver).await;
    let result = checked(controller_apply(&controller, &case.ack.input).await);
    assert!(result.is_duplicate());
    if let Some(original) = original {
        same_received(&original, &result);
    }
    controller.shutdown().await;
    let after = case.read(&case.ack).await;
    same_received_store(&interrupted, &after);
    received_matches(&result, &after, &case.ack);
    same_received(&result, &case.apply(&case.ack.input).await);
    same_received_store(&after, &case.read(&case.ack).await);
    case.assert_original_retries(&case.ack, &after).await;
    case.fixture
        .receiver
        .prove_account(&case.fixture.bundles[0], true)
        .await;
    case.fixture.released().await;
}

#[tokio::test(flavor = "current_thread")]
async fn portable_native_received_ack_locked_owner_and_queue_never_implicitly_unlock() {
    let peer = portable_owner();
    let manifest = peer.manifest().unwrap();
    let device = peer.local_device().unwrap();
    let input = AckInput {
        peer: verified(&peer),
        sender: device,
        conversation: ConversationId::from_bytes([41; 32]),
        route: checked(RecipientRoute::from_parts(
            device,
            manifest
                .device(device)
                .unwrap()
                .credential()
                .keys()
                .route_prekey_x25519(),
            1,
            RouteDirection::Outbound,
            OpaqueRouteHandle::from_bytes([175; 32]),
            Lane::Standard,
            checked(ExpiryBucket::new(900)),
        )),
        operation: checked(DurableOperationId::from_opaque_bytes([176; 32])),
        bytes: vec![1],
    };
    for kind in [Kind::First, Kind::Recovered] {
        let mut owner = Owner::locked(kind);
        assert_refused(kind, owner_apply(&mut owner, &input).await, false);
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
                        controller_apply(&controller, &input).await,
                        Err(NativeLifecycleErrorV1::NotReady)
                    ));
                    controller.assert_locked();
                    observer.observe(NativeLifecycleObservationV1::Active);
                    tokio::task::yield_now().await;
                    assert_refused(kind, controller_apply(&controller, &input).await, false);
                    controller.assert_locked();
                    controller.shutdown().await;
                }
            }),
        )
        .await,
    );
    for enabled in [
        crate::integration_evidence::PRODUCTION_OWNED_RECEIVED_ACK_ENABLED,
        crate::integration_evidence::PRODUCTION_OWNED_INCOMING_ACK_ENABLED,
        crate::integration_evidence::PRODUCTION_REMOTE_SEND_ENABLED,
    ] {
        assert!(!std::hint::black_box(enabled));
    }
}

#[tokio::test(flavor = "current_thread")]
async fn native_received_ack_roundtrip_restart_and_exact_retry() {
    let Some(root) = test_root(RECEIVED_ROUNDTRIP) else {
        return;
    };
    for (kind, id) in [(Kind::First, 320), (Kind::Recovered, 323)] {
        checked(
            timeout(
                CASE_BOUND,
                Box::pin(received_roundtrip_case(&root, id, kind)),
            )
            .await,
        );
    }
    complete(
        &root,
        RECEIVED_ROUNDTRIP,
        b"native-owned-received-ack-roundtrip-v1:2\n",
    );
}

#[tokio::test(flavor = "current_thread")]
async fn native_received_ack_cancellation_cut_matrix() {
    let Some(root) = test_root(RECEIVED_CANCELLATION) else {
        return;
    };
    let mut index = 0_u16;
    for kind in [Kind::First, Kind::Recovered] {
        for mode in [QueueMode::New, QueueMode::Retained] {
            for point in [
                Point::ReceivedAckBegun,
                Point::ReceivedAckPrepared,
                Point::ReceivedAckCommitResolved,
                Point::ReceivedAckChecked,
            ] {
                let id = 326_u16.checked_add(index.checked_mul(3).unwrap()).unwrap();
                checked(
                    timeout(
                        CASE_BOUND,
                        Box::pin(received_cancellation_case(&root, id, kind, mode, point)),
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
        RECEIVED_CANCELLATION,
        b"native-owned-received-ack-cancellation-v1:16\n",
    );
}

#[tokio::test(flavor = "current_thread")]
async fn native_received_ack_same_poll_lifecycle_revocation_suppresses_output() {
    let Some(root) = test_root(RECEIVED_PUBLICATION) else {
        return;
    };
    let local = LocalSet::new();
    let mut index = 0_u16;
    for kind in [Kind::First, Kind::Recovered] {
        for mode in [QueueMode::New, QueueMode::Retained] {
            let id = 374_u16.checked_add(index.checked_mul(3).unwrap()).unwrap();
            checked(
                timeout(
                    CASE_BOUND,
                    local.run_until(Box::pin(received_publication_case(
                        &root, id, kind, mode, &local,
                    ))),
                )
                .await,
            );
            index = index.checked_add(1).unwrap();
        }
    }
    assert_eq!(index, 4);
    complete(
        &root,
        RECEIVED_PUBLICATION,
        b"native-owned-received-ack-publication-v1:4\n",
    );
}
