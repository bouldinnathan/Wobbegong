//! Genuine sender-side ACK application; no transport or delivery promotion.
//! All message text is fixed public fixture data and private roles stay scoped.

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
#[path = "native_received_ack_admission_tests.rs"]
mod received_ack_admission;

use super::*;
use crate::integration_evidence::{
    OwnedReceivedAckOutcomeV1, OwnedReceivedAckRequestV1, owned_received_ack,
};

#[derive(Clone)]
struct AckInput {
    conversation: ConversationId,
    peer: VerifiedContact,
    sender: DeviceId,
    current: ExpiryBucket,
    route: RecipientRoute,
    operation: CarrierOperationId,
    bytes: Vec<u8>,
}

impl AckInput {
    fn request(&self) -> Result<OwnedReceivedAckRequestV1<'_>, EndpointError> {
        OwnedReceivedAckRequestV1::new(
            self.conversation,
            self.peer,
            self.sender,
            self.current,
            &self.route,
            self.operation,
            &self.bytes,
        )
    }
}

#[derive(Clone, Copy)]
enum Destination {
    OriginalSender,
    ReplySender,
}

struct AckCase {
    case: Case,
    destination: Destination,
    input: AckInput,
    operation: CarrierOperationId,
    event: OpaqueStateHandle,
    content: OpaqueStateHandle,
    ratchet: OpaqueStateHandle,
    digest: [u8; 32],
}

fn event_claim(root: wobbegong_secure_identity::IdentityRoot, event: EventId) -> OpaqueStateHandle {
    let mut hash = Sha256::new();
    hash.update(crate::integration_evidence::EVENT_REPLAY_DOMAIN);
    hash.update(root.to_bytes());
    hash.update(event.to_bytes());
    checked(OpaqueStateHandle::from_opaque_bytes(hash.finalize().into()))
}

fn ack_digest(plain: &[u8]) -> [u8; 32] {
    let valid_prefix = plain.len() >= 180 && &plain[..8] == b"WBGIACK2";
    assert!(valid_prefix, "genuine pending ACK context is missing");
    let length = usize::try_from(u32::from_be_bytes(plain[176..180].try_into().unwrap())).unwrap();
    assert_eq!(plain.len(), 180 + length);
    checked(decode_canonical_device_ack_v1(
        &plain[180..],
        MAX_DEVICE_ACK_EVENT_BYTES_V1,
    ));
    Sha256::digest(&plain[180..]).into()
}

// Independent V2 AAD projection for the first-device peer's retained intent.
fn peer_pending_plain(case: &Case, claim: OpaqueStateHandle) -> Zeroizing<Vec<u8>> {
    let model = &case.sender.repository;
    let receipt = model.incoming_commit(claim).unwrap();
    let mut aad = b"wobbegong.secure-v1.restartable-incoming-ack\0".to_vec();
    aad.extend_from_slice(&model.anchor().writer_epoch().as_bytes());
    aad.extend_from_slice(
        &case
            .sender
            .owner
            .manifest()
            .unwrap()
            .identity_root()
            .to_bytes(),
    );
    aad.extend_from_slice(&case.sender.owner.local_device().unwrap().to_bytes());
    aad.extend_from_slice(&claim.as_bytes());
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
    Zeroizing::new(checked(aead_open(
        storage_keys().ratchet,
        receipt.pending_ack().sealed_state().as_bytes(),
        &aad,
    )))
}

impl AckCase {
    fn direct(kind: Kind) -> Self {
        Self::from_case(Case::new(kind))
    }

    fn from_case(mut case: Case) -> Self {
        let packet = case.send(151, BODY, true);
        let input = case.input(&packet);
        checked(case.receive(&input));
        let intent = Intent::new(&case, &packet);
        let digest = ack_digest(&pending_plain(&case, intent.claim));
        let queued = checked(queue(&mut case, &intent));
        let submission = queued.submission();
        let input = AckInput {
            conversation: ConversationId::from_bytes([41; 32]),
            peer: case.receiver_contact,
            sender: case.owner.device(),
            current: checked(ExpiryBucket::new(800)),
            route: intent.route,
            operation: submission.durable_operation_id(),
            bytes: submission.ciphertext().as_bytes().to_vec(),
        };
        let event = event_claim(
            case.sender.owner.manifest().unwrap().identity_root(),
            packet.event,
        );
        let content = case
            .sender
            .repository
            .event_commit(event)
            .unwrap()
            .content_handle();
        let ratchet = case
            .sender
            .repository
            .ratchet_handles()
            .find(|handle| {
                checked(crate::integration_evidence::open_ratchet_state(
                    *handle,
                    case.sender.repository.ratchet_state(*handle).unwrap(),
                    &storage_keys(),
                ))
                .device_id
                    == case.owner.device()
            })
            .unwrap();
        Self {
            case,
            destination: Destination::OriginalSender,
            input,
            operation: packet.operation,
            event,
            content,
            ratchet,
            digest,
        }
    }

    fn inverted(kind: Kind) -> Self {
        let (mut case, _, _, _, _) = consumed(kind);
        let reply_event = EventId::from_bytes([182; 32]);
        let event = event_claim(case.receiver_contact.identity_root(), reply_event);
        let receiver = case.owner.device();
        let reply_route = route(
            case.sender.owner.manifest().unwrap(),
            case.sender.owner.local_device().unwrap(),
            202,
        );
        let routes = [reply_route.clone()];
        let request = checked(OwnedDmRequestV1::new(
            ConversationId::from_bytes([41; 32]),
            reply_event,
            case.generation,
            NEXT_BODY,
            verified(&case.sender.owner),
            checked(ExpiryBucket::new(800)),
            &routes,
            &[],
            800,
        ));
        let anchor = case.model.anchor();
        let sent = match &mut case.owner {
            Owner::First(owner) => checked(owner.prepare_and_commit_dm_v1(
                &mut case.model,
                anchor,
                &request,
                &kind.keys(),
            )),
            Owner::Recovered(owner) => checked(owner.prepare_and_commit_dm_v1(
                &mut case.model,
                anchor,
                &request,
                &kind.keys(),
            )),
        };
        assert_eq!(sent.submissions().len(), 1);
        let submission = &sent.submissions()[0];
        let operation = submission.durable_operation_id();
        let input = checked(OwnedIncomingRequestV1::new(
            ConversationId::from_bytes([41; 32]),
            case.receiver_contact,
            receiver,
            checked(ExpiryBucket::new(800)),
            &reply_route,
            operation,
            submission.ciphertext().as_bytes(),
        ));
        let anchor = case.sender.repository.anchor();
        let outcome = checked(case.sender.owner.receive_and_commit_dm_v1(
            &mut case.sender.repository,
            anchor,
            &input,
            &storage_keys(),
        ));
        let same_digest = outcome.canonical_event_digest() == sent.canonical_event_digest();
        assert!(same_digest, "genuine reply changed canonical event");
        assert!(case.sender.repository.local_olm_account().is_none());
        let digest = ack_digest(&peer_pending_plain(&case, event));
        let return_route = case.routes[0].clone();
        let request = checked(OwnedIncomingAckRequestV1::new(
            event,
            case.receiver_contact,
            checked(ExpiryBucket::new(800)),
            &return_route,
        ));
        let anchor = case.sender.repository.anchor();
        let queued = checked(case.sender.owner.prepare_and_commit_incoming_ack_v1(
            &mut case.sender.repository,
            anchor,
            &request,
            &storage_keys(),
        ));
        let submission = queued.submission();
        let input = AckInput {
            conversation: ConversationId::from_bytes([41; 32]),
            peer: verified(&case.sender.owner),
            sender: case.sender.owner.local_device().unwrap(),
            current: checked(ExpiryBucket::new(800)),
            route: return_route,
            operation: submission.durable_operation_id(),
            bytes: submission.ciphertext().as_bytes().to_vec(),
        };
        assert_eq!(case.model.ratchet_handles().len(), 1);
        let ratchet = case.model.ratchet_handles().next().unwrap();
        Self {
            case,
            destination: Destination::ReplySender,
            input,
            operation,
            event,
            content: sent.content_handle(),
            ratchet,
            digest,
        }
    }

    fn model(&self) -> &RepositoryContractModel {
        match self.destination {
            Destination::OriginalSender => &self.case.sender.repository,
            Destination::ReplySender => &self.case.model,
        }
    }

    fn model_mut(&mut self) -> &mut RepositoryContractModel {
        match self.destination {
            Destination::OriginalSender => &mut self.case.sender.repository,
            Destination::ReplySender => &mut self.case.model,
        }
    }

    fn keys(&self) -> EvidenceStorageKeys<'static> {
        match self.destination {
            Destination::OriginalSender => storage_keys(),
            Destination::ReplySender => self.case.kind.keys(),
        }
    }

    fn apply_at(
        &mut self,
        input: &AckInput,
        anchor: StoreAnchor,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<OwnedReceivedAckOutcomeV1, Failure> {
        let request = checked(input.request());
        match self.destination {
            Destination::OriginalSender => self
                .case
                .sender
                .owner
                .receive_and_commit_ack_v1(&mut self.case.sender.repository, anchor, &request, keys)
                .map_err(Failure::First),
            Destination::ReplySender => match &mut self.case.owner {
                Owner::First(owner) => owner
                    .receive_and_commit_ack_v1(&mut self.case.model, anchor, &request, keys)
                    .map_err(Failure::First),
                Owner::Recovered(owner) => owner
                    .receive_and_commit_ack_v1(&mut self.case.model, anchor, &request, keys)
                    .map_err(Failure::Recovered),
            },
        }
    }

    fn apply(&mut self, input: &AckInput) -> Result<OwnedReceivedAckOutcomeV1, Failure> {
        self.apply_at(input, self.model().anchor(), &self.keys())
    }

    fn reopen(&mut self) {
        match self.destination {
            Destination::OriginalSender => {
                self.case.sender.owner.lock();
                self.case.sender = Source::restored(&self.case.sender.repository);
            }
            Destination::ReplySender => self.case.reopen(),
        }
    }

    fn lock(&mut self) {
        match self.destination {
            Destination::OriginalSender => self.case.sender.owner.lock(),
            Destination::ReplySender => self.case.owner.lock(),
        }
    }

    fn assert_fenced(&self) {
        match self.destination {
            Destination::OriginalSender => {
                assert_eq!(
                    self.case.sender.owner.state(),
                    FirstDeviceUnlockStateV1::Fenced
                );
                super::super::super::assert_cleared(&self.case.sender.owner);
            }
            Destination::ReplySender => self.case.owner.assert_cleared(true),
        }
    }

    fn refusal(&self, already_fenced: bool) -> Failure {
        match (self.destination, self.case.kind) {
            (Destination::ReplySender, Kind::Recovered) => {
                Failure::Recovered(RecoveredDeviceError::Fenced)
            }
            _ => Failure::First(if already_fenced {
                FirstDeviceError::Fenced
            } else {
                FirstDeviceError::InvalidState
            }),
        }
    }

    fn assert_refused(&mut self, input: &AckInput) {
        let before = snapshot(self.model());
        assert_eq!(self.apply(input).err(), Some(self.refusal(false)));
        same_snapshot(self.model(), &before);
        self.assert_fenced();
        self.lock();
        assert_eq!(self.apply(input).err(), Some(self.refusal(true)));
        same_snapshot(self.model(), &before);
    }
}

fn same_ack(first: &OwnedReceivedAckOutcomeV1, retry: &OwnedReceivedAckOutcomeV1) {
    assert!(retry.is_duplicate());
    assert_eq!(retry.contract_commit(), first.contract_commit());
    assert_eq!(retry.operation_id(), first.operation_id());
    let exact = retry.canonical_ack_digest() == first.canonical_ack_digest();
    assert!(exact, "ACK retry changed canonical ACK digest");
    assert!(!retry.may_report_local_durable());
}

fn roundtrip(mut fixture: AckCase) {
    let input = fixture.input.clone();
    fixture.reopen();
    let model = fixture.model();
    let anchor = model.anchor();
    let version = model.ratchet_version(fixture.ratchet).unwrap();
    let account = model.local_olm_account().cloned();
    let content = model.encrypted_content(fixture.content).unwrap().clone();
    let event = model.event_commit(fixture.event).unwrap().clone();
    let sent_context = model.sent_event_ack_context(fixture.event).unwrap().clone();
    let outbox = model.outbox_intent(fixture.operation).unwrap().clone();
    let incoming: Vec<_> = model
        .incoming_commit_handles()
        .map(|claim| {
            (
                claim,
                model.incoming_commit(claim).unwrap().clone(),
                model.queued_incoming_ack(claim).cloned(),
            )
        })
        .collect();
    assert_eq!(model.verified_device_ack_count(fixture.operation), 0);
    assert_eq!(model.received_device_ack_handles().len(), 0);
    let outcome = checked(fixture.apply(&input));
    assert!(!outcome.is_duplicate());
    assert!(!outcome.may_report_local_durable());
    assert_eq!(outcome.operation_id(), fixture.operation);
    let exact_digest = outcome.canonical_ack_digest() == fixture.digest;
    assert!(
        exact_digest,
        "applied ACK differs from the genuine queued ACK"
    );
    let model = fixture.model();
    assert_eq!(outcome.contract_commit().anchor(), model.anchor());
    assert_eq!(model.generation().get(), anchor.generation().get() + 1);
    assert_eq!(model.ratchet_version(fixture.ratchet), Some(version + 1));
    assert_eq!(model.local_olm_account(), account.as_ref());
    let content_unchanged = model.encrypted_content(fixture.content) == Some(&content);
    assert!(
        content_unchanged,
        "ACK application changed original content"
    );
    assert_eq!(model.event_commit(fixture.event), Some(&event));
    assert_eq!(
        model.sent_event_ack_context(fixture.event),
        Some(&sent_context)
    );
    let outbox_unchanged = model.outbox_intent(fixture.operation) == Some(&outbox)
        && model.exact_attempt(fixture.operation, 1) == Some(outbox.submission());
    assert!(
        outbox_unchanged,
        "ACK application changed original outbox or attempt"
    );
    assert_eq!(
        model.attempt_state(fixture.operation, 1),
        Some(AttemptState::IntentPersisted)
    );
    assert!(model.outbox_intent(input.operation).is_none());
    assert!(model.exact_attempt(input.operation, 1).is_none());
    assert_eq!(model.incoming_commit_handles().len(), incoming.len());
    for (claim, receipt, queued) in incoming {
        assert_eq!(model.incoming_commit(claim), Some(&receipt));
        assert_eq!(model.queued_incoming_ack(claim), queued.as_ref());
    }
    assert_eq!(model.verified_device_ack_count(fixture.operation), 1);
    assert_eq!(model.received_device_ack_handles().len(), 1);
    let claim = model.received_device_ack_handles().next().unwrap();
    let receipt = model.received_device_ack(claim).unwrap();
    assert_eq!(receipt.event_claim(), fixture.event);
    assert_eq!(receipt.operation_id(), fixture.operation);
    assert_eq!(receipt.ratchet_handle(), fixture.ratchet);
    assert_eq!(receipt.ratchet_version(), version + 1);
    assert_eq!(receipt.contract_commit(), outcome.contract_commit());
    assert!(model.has_state_aead_nonce(receipt.result_nonce()));
    let committed = snapshot(model);
    same_ack(&outcome, &checked(fixture.apply(&input)));
    same_snapshot(fixture.model(), &committed);
    fixture.reopen();
    same_ack(&outcome, &checked(fixture.apply(&input)));
    same_snapshot(fixture.model(), &committed);
}

#[test]
fn genuine_first_sender_applies_ack_from_first_and_recovered_peers_once() {
    for kind in [Kind::First, Kind::Recovered] {
        roundtrip(AckCase::direct(kind));
    }
}

#[test]
fn genuine_first_and_recovered_reply_senders_apply_peer_ack_after_restart_once() {
    for kind in [Kind::First, Kind::Recovered] {
        roundtrip(AckCase::inverted(kind));
    }
}

#[test]
fn wrong_authenticated_context_or_corrupted_carrier_refuses_with_genuine_control() {
    for kind in [Kind::First, Kind::Recovered] {
        for fault in 0..7 {
            let mut fixture = AckCase::inverted(kind);
            let mut changed = fixture.input.clone();
            match fault {
                0 => changed.peer = verified(&Source::new().owner),
                1 => changed.sender = DeviceId::from_bytes([211; 32]),
                2 => changed.conversation = ConversationId::from_bytes([212; 32]),
                3 => changed.operation = checked(CarrierOperationId::from_opaque_bytes([213; 32])),
                4 => {
                    changed.route = route(
                        fixture.case.owner.history().current_manifest().manifest(),
                        fixture.case.owner.device(),
                        214,
                    );
                }
                5 => {
                    let last = changed.bytes.len() - 1;
                    changed.bytes[last] ^= 1;
                }
                6 => changed.route.recipient_prekey = [215; 32],
                _ => unreachable!(),
            }
            fixture.assert_refused(&changed);
            fixture.reopen();
            assert!(!checked(fixture.apply(&fixture.input.clone())).is_duplicate());
        }
    }
}

#[test]
fn supplied_keys_do_not_unlock_and_constructor_refusal_does_not_fence() {
    for kind in [Kind::First, Kind::Recovered] {
        let mut fixture = AckCase::inverted(kind);
        let before = snapshot(fixture.model());
        let mut malformed = fixture.input.clone();
        malformed.bytes.clear();
        assert!(malformed.request().is_err());
        let mut expired = fixture.input.clone();
        expired.current = expired.route.expiry();
        assert_eq!(expired.request().err(), Some(EndpointError::InvalidRoute));
        same_snapshot(fixture.model(), &before);
        fixture.lock();
        let expected = match kind {
            Kind::First => Failure::First(FirstDeviceError::Unavailable),
            Kind::Recovered => Failure::Recovered(RecoveredDeviceError::Unavailable),
        };
        assert_eq!(fixture.apply(&fixture.input.clone()).err(), Some(expected));
        same_snapshot(fixture.model(), &before);
        fixture.reopen();
        assert!(!checked(fixture.apply(&fixture.input.clone())).is_duplicate());
    }
}

fn prepare_received(fixture: &AckCase) -> owned_received_ack::PreparedOwnedReceivedAck {
    let Destination::OriginalSender = fixture.destination else {
        panic!("private preparation fixture uses first-device sender only")
    };
    let held = fixture.case.sender.owner.unlocked.as_ref().unwrap();
    checked(owned_received_ack::prepare(
        fixture.model(),
        fixture.model().anchor(),
        &checked(fixture.input.request()),
        &storage_keys(),
        &OwnedSender {
            account: &held.roles.olm,
            authorization: &held.roles.authorization,
            history: &held.history,
            device: held.roles.device,
        },
        &held.roles.route,
    ))
}

#[test]
fn persisted_receipt_opens_without_original_incoming_ciphertext_after_reopen() {
    let mut fixture = AckCase::direct(Kind::First);
    let applied = checked(fixture.apply(&fixture.input.clone()));
    fixture.reopen();
    fixture.input.bytes.clear();
    let before = snapshot(fixture.model());
    let claim = fixture
        .model()
        .received_device_ack_handles()
        .next()
        .unwrap();
    let record = fixture.model().received_device_ack(claim).unwrap();
    let held = fixture.case.sender.owner.unlocked.as_ref().unwrap();
    let owner = OwnedSender {
        account: &held.roles.olm,
        authorization: &held.roles.authorization,
        history: &held.history,
        device: held.roles.device,
    };
    let (ack, digest) = checked(owned_received_ack::open_record(
        fixture.model(),
        &owner,
        &storage_keys(),
        claim,
        record,
    ));
    assert_eq!(digest, applied.canonical_ack_digest());
    assert_eq!(ack.acknowledging_device, fixture.input.sender);
    assert_eq!(
        ack.acknowledging_identity,
        fixture.input.peer.identity_root()
    );
    // Persisted request metadata supplies AAD, never its own authentication.
    let binding = record.request_binding_digest();
    let mut changed = snapshot(fixture.model());
    let positions: Vec<_> = changed
        .windows(binding.len())
        .enumerate()
        .filter_map(|(index, bytes)| (bytes == binding).then_some(index))
        .collect();
    assert_eq!(
        positions.len(),
        1,
        "request binding must occur exactly once"
    );
    changed[positions[0]] ^= 1;
    let changed = checked(decode_snapshot_v1(&changed, fixture.model().profile()));
    let altered = changed.received_device_ack(claim).unwrap();
    assert_ne!(altered.request_binding_digest(), binding);
    assert!(
        owned_received_ack::open_record(&changed, &owner, &storage_keys(), claim, altered,)
            .is_err()
    );
    assert!(
        owned_received_ack::open_record(fixture.model(), &owner, &target_keys(), claim, record,)
            .is_err()
    );
    let wrong = checked(OpaqueStateHandle::from_opaque_bytes([0xee; 32]));
    assert!(
        owned_received_ack::open_record(fixture.model(), &owner, &storage_keys(), wrong, record,)
            .is_err()
    );
    let wrong_owner = OwnedSender {
        device: DeviceId::from_bytes([0xee; 32]),
        ..owner
    };
    assert!(
        owned_received_ack::open_record(
            fixture.model(),
            &wrong_owner,
            &storage_keys(),
            claim,
            record,
        )
        .is_err()
    );
    assert_eq!(format!("{record:?}"), "ReceivedDeviceAckRecord([REDACTED])");
    same_snapshot(fixture.model(), &before);
}

#[test]
fn reopened_receipt_authentication_requires_original_peer_device_and_conversation() {
    for kind in [Kind::First, Kind::Recovered] {
        let mut fixture = AckCase::direct(kind);
        let applied = checked(fixture.apply(&fixture.input.clone()));
        fixture.reopen();
        fixture.input.bytes.clear();
        let before = snapshot(fixture.model());
        let claim = fixture
            .model()
            .received_device_ack_handles()
            .next()
            .unwrap();
        let record = fixture.model().received_device_ack(claim).unwrap();
        let held = fixture.case.sender.owner.unlocked.as_ref().unwrap();
        let owner = OwnedSender {
            account: &held.roles.olm,
            authorization: &held.roles.authorization,
            history: &held.history,
            device: held.roles.device,
        };
        let history = checked(crate::integration_evidence::read_pinned_contact_history_v2(
            fixture.model(),
            fixture.model().anchor(),
            fixture.input.peer,
            &storage_keys(),
        ));
        let target = owned_received_ack::RetainedAckTarget {
            identity: fixture.input.peer.identity_root(),
            device: fixture.input.sender,
            conversation: fixture.input.conversation,
            history: &history,
        };
        let mut result = checked(owned_received_ack::authenticate_record(
            fixture.model(),
            &owner,
            &storage_keys(),
            target,
            claim,
            record,
            fixture.operation,
        ));
        assert!(result.take_transaction().is_none());
        same_ack(&applied, &checked(result.finish(None)));
        assert_ne!(fixture.operation, fixture.input.operation);
        assert!(
            owned_received_ack::authenticate_record(
                fixture.model(),
                &owner,
                &storage_keys(),
                target,
                claim,
                record,
                fixture.input.operation,
            )
            .is_err()
        );
        for wrong in [
            owned_received_ack::RetainedAckTarget {
                identity: held.history.current_manifest().manifest().identity_root(),
                ..target
            },
            owned_received_ack::RetainedAckTarget {
                device: DeviceId::from_bytes([0xef; 32]),
                ..target
            },
            owned_received_ack::RetainedAckTarget {
                conversation: ConversationId::from_bytes([0xef; 32]),
                ..target
            },
            owned_received_ack::RetainedAckTarget {
                history: &held.history,
                ..target
            },
        ] {
            assert!(
                owned_received_ack::authenticate_record(
                    fixture.model(),
                    &owner,
                    &storage_keys(),
                    wrong,
                    claim,
                    record,
                    fixture.operation,
                )
                .is_err()
            );
            same_snapshot(fixture.model(), &before);
        }
        same_snapshot(fixture.model(), &before);
    }
}

#[test]
fn dropped_preparation_missing_receipt_and_stale_cas_have_no_ack_effect() {
    let mut fixture = AckCase::direct(Kind::First);
    let before = snapshot(fixture.model());
    drop(prepare_received(&fixture));
    assert!(prepare_received(&fixture).finish(None).is_err());
    let mut abandoned = prepare_received(&fixture);
    assert!(abandoned.take_transaction().is_some());
    assert!(abandoned.finish(None).is_err());
    same_snapshot(fixture.model(), &before);
    let mut stale = prepare_received(&fixture);
    let tx = stale.take_transaction().unwrap();
    let unrelated = checked(RepositoryTransaction::new_canonical(
        fixture.model().profile(),
        fixture.model().anchor(),
        vec![RepositoryMutation::ClaimReplay(handle(247))],
    ));
    let unrelated = checked(fixture.model_mut().transact(unrelated));
    let after = snapshot(fixture.model());
    assert_eq!(
        fixture.model_mut().transact(tx),
        Err(RepositoryError::StaleGeneration)
    );
    assert!(stale.finish(Some(unrelated)).is_err());
    same_snapshot(fixture.model(), &after);
    assert_eq!(
        fixture.model().verified_device_ack_count(fixture.operation),
        0
    );
    assert_eq!(fixture.model().received_device_ack_handles().len(), 0);
    fixture.reopen();
    assert!(!checked(fixture.apply(&fixture.input.clone())).is_duplicate());
}

#[test]
fn committed_but_unpublished_ack_reconciles_original_receipt_after_restart() {
    let mut fixture = AckCase::direct(Kind::First);
    let mut prepared = prepare_received(&fixture);
    let tx = prepared.take_transaction().unwrap();
    let commit = checked(fixture.model_mut().transact(tx));
    drop(prepared);
    let committed = snapshot(fixture.model());
    fixture.reopen();
    let retained = checked(fixture.apply(&fixture.input.clone()));
    assert!(retained.is_duplicate());
    assert_eq!(retained.contract_commit(), commit);
    assert_eq!(retained.operation_id(), fixture.operation);
    let exact = retained.canonical_ack_digest() == fixture.digest;
    assert!(exact, "restart lost the committed canonical ACK digest");
    same_snapshot(fixture.model(), &committed);
}

#[test]
fn stale_anchor_and_consumed_role_key_failures_fence_without_partial_effects() {
    for kind in [Kind::First, Kind::Recovered] {
        for fault in 0..3 {
            let mut fixture = AckCase::inverted(kind);
            let anchor = fixture.model().anchor();
            let keys = fixture.keys();
            let bad_keys = match fault {
                0 => checked(EvidenceStorageKeys::new(
                    &[216; 32],
                    keys.ratchet,
                    keys.content_wrap,
                )),
                1 => checked(EvidenceStorageKeys::new(
                    keys.pickle,
                    &[217; 32],
                    keys.content_wrap,
                )),
                _ => keys,
            };
            if fault == 2 {
                let unrelated = checked(RepositoryTransaction::new_canonical(
                    fixture.model().profile(),
                    anchor,
                    vec![RepositoryMutation::ClaimReplay(handle(248))],
                ));
                checked(fixture.model_mut().transact(unrelated));
            }
            let before = snapshot(fixture.model());
            let input = fixture.input.clone();
            assert!(fixture.apply_at(&input, anchor, &bad_keys).is_err());
            fixture.assert_fenced();
            same_snapshot(fixture.model(), &before);
            fixture.reopen();
            assert!(!checked(fixture.apply(&input)).is_duplicate());
        }
    }
}

// A real peer encrypts the fixed retained schema-11 ACK on a disposable clone.
// Invalid device signature and invalid Olm MAC are independent positive controls.
fn forged_peer_packet(fixture: &AckCase, fault: usize) -> AckInput {
    let Destination::ReplySender = fixture.destination else {
        panic!("forged packet fixture requires the first-device peer")
    };
    let case = &fixture.case;
    let plain = peer_pending_plain(case, fixture.event);
    let mut ack = checked(decode_canonical_device_ack_v1(
        &plain[180..],
        MAX_DEVICE_ACK_EVENT_BYTES_V1,
    ))
    .to_event();
    let held = case.sender.owner.unlocked.as_ref().unwrap();
    match fault {
        0 => ack.authorization_signature[0] ^= 1,
        1 | 6 => {}
        2 => ack.acknowledged_event_id = EventId::from_bytes([231; 32]),
        3 => ack.acknowledging_device = DeviceId::from_bytes([232; 32]),
        4 => ack.acknowledging_manifest_generation = u64::MAX,
        5 => ack.acknowledging_identity = verified(&Source::new().owner).identity_root(),
        _ => unreachable!(),
    }
    if fault >= 2 {
        ack.authorization_signature = ed25519_dalek::Signer::sign(
            &held.roles.authorization,
            &device_ack_authorization_statement(&ack),
        )
        .to_bytes();
    }
    let canonical = crate::integration_evidence::encode_canonical_device_ack_v1(&ack);
    let mut endpoint = checked(owned_dm::discover(
        &case.sender.repository,
        &OwnedSender {
            account: &held.roles.olm,
            authorization: &held.roles.authorization,
            history: &held.history,
            device: held.roles.device,
        },
        case.owner.history(),
        &storage_keys(),
    ));
    let session = endpoint.sessions.get_mut(&case.owner.device()).unwrap();
    let message = checked(session.session.encrypt(canonical.as_bytes()));
    let (message_type, mut native) = message.to_parts();
    assert_eq!(message_type, 1);
    if fault == 1 {
        let last = native.len() - 1;
        native[last] ^= 1;
    }
    let inner = checked(encode_olm_message_frame_v1(message_type, &native));
    let operation = checked(CarrierOperationId::from_opaque_bytes([218; 32]));
    let submission = checked(prepare_submission(
        operation,
        &fixture.input.route,
        inner.as_bytes(),
    ));
    let mut input = fixture.input.clone();
    input.operation = operation;
    input.bytes = submission.ciphertext().as_bytes().to_vec();
    input
}

#[test]
fn genuine_path_cannot_authorize_bad_olm_mac_or_bad_device_signature() {
    for kind in [Kind::First, Kind::Recovered] {
        for invalid_mac in [false, true] {
            let mut fixture = AckCase::inverted(kind);
            let peer_before = snapshot(&fixture.case.sender.repository);
            let changed = forged_peer_packet(&fixture, usize::from(invalid_mac));
            same_snapshot(&fixture.case.sender.repository, &peer_before);
            fixture.assert_refused(&changed);
            fixture.reopen();
            assert!(!checked(fixture.apply(&fixture.input.clone())).is_duplicate());
        }
    }
}

#[test]
fn corrupted_sent_context_or_retained_result_cannot_authorize_ack_credit() {
    for retained in [false, true] {
        let mut fixture = AckCase::direct(Kind::First);
        if retained {
            checked(fixture.apply(&fixture.input.clone()));
        }
        let original = if retained {
            let claim = fixture
                .model()
                .received_device_ack_handles()
                .next()
                .unwrap();
            fixture
                .model()
                .received_device_ack(claim)
                .unwrap()
                .sealed_result()
                .as_bytes()
                .to_vec()
        } else {
            fixture
                .model()
                .sent_event_ack_context(fixture.event)
                .unwrap()
                .sealed_context()
                .as_bytes()
                .to_vec()
        };
        let good = fixture.model().clone();
        let mut changed = original.clone();
        let last = changed.len() - 1;
        changed[last] ^= 1;
        let model = replace_blob(fixture.model(), &original, &changed);
        *fixture.model_mut() = model;
        fixture.reopen();
        fixture.assert_refused(&fixture.input.clone());
        *fixture.model_mut() = good;
        fixture.reopen();
        assert_eq!(
            checked(fixture.apply(&fixture.input.clone())).is_duplicate(),
            retained
        );
    }
}

#[test]
fn received_ack_path_remains_evidence_only() {
    let enabled = crate::integration_evidence::PRODUCTION_OWNED_RECEIVED_ACK_ENABLED;
    assert!(!enabled);
    let mut fixture = AckCase::direct(Kind::First);
    let result = checked(fixture.apply(&fixture.input.clone()));
    assert!(!result.may_report_local_durable());
    assert_eq!(
        format!("{result:?}"),
        "OwnedReceivedAckOutcomeV1([REDACTED])"
    );
}

fn scan_receipt(
    f: &AckCase,
) -> (
    crate::integration_evidence::ClientDmCommitEvidenceV1,
    EventId,
) {
    let held = f.case.sender.owner.unlocked.as_ref().unwrap();
    let owner = OwnedSender {
        account: &held.roles.olm,
        authorization: &held.roles.authorization,
        history: &held.history,
        device: held.roles.device,
    };
    let model = f.model();
    let history = checked(crate::integration_evidence::read_pinned_contact_history_v2(
        model,
        model.anchor(),
        f.input.peer,
        &storage_keys(),
    ));
    let context = checked(crate::integration_evidence::sent_ack_context::authenticate(
        model,
        f.event,
        &owner,
        &history,
        f.input.conversation,
        &storage_keys(),
    ));
    let event = model.event_commit(f.event).unwrap();
    // Recover the actual committed model fixture's exact result fields. This
    // private reconstruction is not a product constructor or native permit.
    let receipt = checked(
        AtomicDmEvidenceCommit {
            commit: event.contract_commit(),
            content_handle: event.content_handle(),
            canonical_event_digest: context.event_digest,
            submissions: event
                .operation_ids()
                .iter()
                .map(|op| model.outbox_intent(*op).unwrap().submission().clone())
                .collect(),
        }
        .into_client_commit_evidence_v1(),
    );
    (receipt, context.event)
}

fn scan_page(
    f: &AckCase,
    scan: crate::integration_evidence::client_dm_commit_evidence::ClientDeliveryReceiptScanV1,
) -> Result<
    crate::integration_evidence::client_dm_commit_evidence::ClientDeliveryReceiptScanV1,
    EndpointError,
> {
    let held = f.case.sender.owner.unlocked.as_ref().unwrap();
    let owner = OwnedSender {
        account: &held.roles.olm,
        authorization: &held.roles.authorization,
        history: &held.history,
        device: held.roles.device,
    };
    scan.read_page(f.model(), f.model().anchor(), &owner, &storage_keys())
}

fn add_scan_padding(f: &mut AckCase) {
    use wobbegong_secure_repository::{
        AttemptNonce, DeliveryAttempt, EncryptedContentRecord, EventCommitIntent, OpaqueAckClaim,
        OutboxIntent, RatchetAdvance, ReceivedDeviceAckBatch, SentEventAckContext, StateAeadNonce,
    };
    let template = f
        .model()
        .outbox_intent(f.operation)
        .unwrap()
        .submission()
        .clone();
    let seal = || {
        checked(wobbegong_secure_repository::SealedState::from_sealed_bytes(
            &[1; 32],
        ))
    };
    let nonce = |b| checked(StateAeadNonce::from_opaque_bytes([b; 12]));
    let mut apply = |changes| {
        let model = f.model_mut();
        let tx = checked(RepositoryTransaction::new_canonical(
            model.profile(),
            model.anchor(),
            changes,
        ));
        checked(model.transact(tx));
    };
    apply(vec![
        RepositoryMutation::ConsumePrekey(handle(201)),
        RepositoryMutation::ClaimStateAeadNonce(nonce(200)),
        RepositoryMutation::AdvanceRatchet(checked(RatchetAdvance::new_coupled(
            handle(200),
            0,
            1,
            seal(),
            nonce(200),
            Some(handle(201)),
        ))),
    ]);
    // Structurally valid unrelated model records, deliberately not authentic
    // ACKs. They must neither be opened nor counted for the genuine operation.
    for id in 1..=16_u8 {
        let op = checked(CarrierOperationId::from_opaque_bytes([id; 32]));
        let submission = checked(SealedSubmission::new(
            op,
            template.opaque_route_handle(),
            template.lane(),
            template.expiry(),
            template.ciphertext().clone(),
        ));
        apply(vec![
            RepositoryMutation::ClaimReplay(handle(id)),
            RepositoryMutation::PutEncryptedContent(EncryptedContentRecord::new(
                handle(id),
                seal(),
                seal(),
            )),
            RepositoryMutation::PutOutboxIntent(OutboxIntent::new(submission.clone(), 1)),
            RepositoryMutation::PutDeliveryAttempt(checked(DeliveryAttempt::new(
                op,
                1,
                checked(AttemptNonce::from_opaque_bytes([id; 12])),
                submission,
            ))),
            RepositoryMutation::RecordEventCommit(checked(EventCommitIntent::new(
                handle(id),
                handle(id),
                [id; 32],
                vec![op],
            ))),
            RepositoryMutation::ClaimStateAeadNonce(nonce(id)),
            RepositoryMutation::RecordSentEventAckContext(checked(SentEventAckContext::new(
                handle(id),
                nonce(id),
                seal(),
            ))),
        ]);
        let mut replay = [0; 32];
        replay[31] = id;
        let batch = checked(ReceivedDeviceAckBatch::new(
            checked(OpaqueStateHandle::from_opaque_bytes(replay)),
            [id; 32],
            handle(id),
            op,
            checked(OpaqueAckClaim::from_opaque_bytes([id; 32])),
            checked(RatchetAdvance::new_coupled(
                handle(200),
                u64::from(id),
                u64::from(id) + 1,
                seal(),
                nonce(80 + id),
                None,
            )),
            seal(),
            nonce(120 + id),
        ));
        apply(vec![
            RepositoryMutation::ClaimStateAeadNonce(nonce(80 + id)),
            RepositoryMutation::ClaimStateAeadNonce(nonce(120 + id)),
            RepositoryMutation::CommitReceivedDeviceAck(Box::new(batch)),
        ]);
    }
}

#[test]
fn delivery_scan_continues_exact_snapshot_and_refuses_mid_scan_change() {
    let mut f = AckCase::direct(Kind::First);
    checked(f.apply(&f.input.clone()));
    let genuine = f.model().received_device_ack_handles().next().unwrap();
    add_scan_padding(&mut f);
    f.reopen();
    assert!(
        f.model()
            .received_device_ack_page(f.model().anchor(), None)
            .unwrap()
            .all(|h| h < genuine)
    );
    let (receipt, event) = scan_receipt(&f);
    let start = || {
        checked(receipt.delivery_receipt_scan_v1(
            event,
            f.input.peer,
            f.input.sender,
            f.input.conversation,
            f.operation,
        ))
    };
    let first = checked(scan_page(&f, start()));
    assert_eq!(first.authenticated_receipt(), None);
    let complete = checked(scan_page(&f, first));
    assert_eq!(complete.authenticated_receipt(), Some(true));
    let partial = checked(scan_page(&f, start()));
    assert_eq!(partial.authenticated_receipt(), None);
    let model = f.model_mut();
    let tx = checked(RepositoryTransaction::new_canonical(
        model.profile(),
        model.anchor(),
        vec![RepositoryMutation::ClaimReplay(handle(247))],
    ));
    checked(model.transact(tx));
    assert!(scan_page(&f, partial).is_err());
}

fn extend_receipt_peer(
    fixture: &AckCase,
    prior: &CanonicalIdentityHistoryV2,
    action: TransitionAction,
) -> CanonicalIdentityHistoryV2 {
    let Owner::First(owner) = &fixture.case.owner else {
        panic!("receipt membership fixture requires first-device peer");
    };
    extend_receipt_peer_using(owner, prior, action)
}

fn extend_receipt_peer_using(
    owner: &FirstDeviceUnlockV1,
    prior: &CanonicalIdentityHistoryV2,
    action: TransitionAction,
) -> CanonicalIdentityHistoryV2 {
    let held = owner.unlocked.as_ref().unwrap();
    let current = prior.current_manifest().manifest();
    assert_eq!(
        held.history.current_manifest().manifest().identity_root(),
        current.identity_root()
    );
    let unsigned = DeviceTransitionV3::from_signed_parts(
        current.identity_root(),
        current.generation() + 1,
        current.manifest_hash(),
        held.roles.device,
        action,
        [0; 64],
        [0; 64],
    );
    let recovery = held
        .roles
        .recovery
        .sign(&device_transition_recovery_signing_bytes_v3(&unsigned))
        .to_bytes();
    let recovered = DeviceTransitionV3::from_signed_parts(
        unsigned.identity_root(),
        unsigned.generation(),
        unsigned.predecessor(),
        unsigned.authorizing_device(),
        unsigned.action().clone(),
        recovery,
        [0; 64],
    );
    let authorization = held
        .roles
        .authorization
        .sign(&device_transition_author_signing_bytes_v3(&recovered))
        .to_bytes();
    let signed = DeviceTransitionV3::from_signed_parts(
        unsigned.identity_root(),
        unsigned.generation(),
        unsigned.predecessor(),
        unsigned.authorizing_device(),
        unsigned.action().clone(),
        recovery,
        authorization,
    );
    let mut transitions = prior.transitions().to_vec();
    transitions.push(signed);
    checked(encode_identity_history_v2(
        &checked(DeviceBoundManifestV1::from_genesis(
            prior.genesis_manifest(),
        )),
        &transitions,
    ))
}

fn pin_receipt_peer(fixture: &mut AckCase, history: &CanonicalIdentityHistoryV2) {
    let prior = fixture
        .model()
        .pinned_contact_histories()
        .next()
        .unwrap()
        .history_digest();
    let contact = fixture.input.peer;
    let model = fixture.model_mut();
    let anchor = model.anchor();
    checked(retain_pinned_contact_history_v2(
        model,
        anchor,
        contact,
        history,
        Some(prior),
        &storage_keys(),
    ));
    fixture.reopen();
}

fn receipt_counts(fixture: &AckCase) -> Result<(u32, u32), EndpointError> {
    let (receipt, event) = scan_receipt(fixture);
    let scan = receipt.delivery_receipt_scan_all_v1(
        event,
        fixture.input.peer,
        fixture.input.conversation,
    )?;
    scan_page(fixture, scan)?
        .authenticated_recipient_counts()
        .ok_or(EndpointError::AuthorizationRejected)
}

#[test]
fn delivery_membership_enrollment_preserves_original_denominator_and_late_ack() {
    for already_received in [false, true] {
        let mut fixture = AckCase::direct(Kind::First);
        if already_received {
            checked(fixture.apply(&fixture.input.clone()));
            fixture.reopen();
        }
        let alternate = Source::new();
        let device = alternate.owner.local_device().unwrap();
        let credential = alternate
            .owner
            .manifest()
            .unwrap()
            .device(device)
            .unwrap()
            .credential()
            .clone();
        let enrolled = extend_receipt_peer(
            &fixture,
            fixture.case.owner.history(),
            TransitionAction::Enroll(Box::new(credential)),
        );
        pin_receipt_peer(&mut fixture, &enrolled);
        let before = snapshot(fixture.model());
        assert_eq!(
            checked(receipt_counts(&fixture)),
            (u32::from(already_received), 1)
        );
        same_snapshot(fixture.model(), &before);
        let outcome = checked(fixture.apply(&fixture.input.clone()));
        assert_eq!(outcome.is_duplicate(), already_received);
        fixture.reopen();
        assert_eq!(checked(receipt_counts(&fixture)), (1, 1));
        assert!(checked(fixture.apply(&fixture.input.clone())).is_duplicate());
        assert_eq!(
            fixture.model().verified_device_ack_count(fixture.operation),
            1
        );
    }
}

#[test]
fn delivery_membership_revocation_refuses_instead_of_shrinking_denominator() {
    let mut fixture = AckCase::direct(Kind::First);
    checked(fixture.apply(&fixture.input.clone()));
    fixture.reopen();
    let alternate = Source::new();
    let device = alternate.owner.local_device().unwrap();
    let credential = alternate
        .owner
        .manifest()
        .unwrap()
        .device(device)
        .unwrap()
        .credential()
        .clone();
    let enrolled = extend_receipt_peer(
        &fixture,
        fixture.case.owner.history(),
        TransitionAction::Enroll(Box::new(credential)),
    );
    let capable = extend_receipt_peer(
        &fixture,
        &enrolled,
        TransitionAction::SetRecoveryCapable {
            device_id: device,
            capable: true,
        },
    );
    pin_receipt_peer(&mut fixture, &capable);
    assert_eq!(checked(receipt_counts(&fixture)), (1, 1));
    let original = fixture.case.owner.device();
    let revoked = extend_receipt_peer(&fixture, &capable, TransitionAction::Revoke(original));
    assert!(
        revoked
            .current_manifest()
            .manifest()
            .device(original)
            .unwrap()
            .is_revoked()
    );
    pin_receipt_peer(&mut fixture, &revoked);
    let before = snapshot(fixture.model());
    assert!(receipt_counts(&fixture).is_err());
    same_snapshot(fixture.model(), &before);
    assert_eq!(
        fixture.model().verified_device_ack_count(fixture.operation),
        1
    );
}

#[test]
fn delivery_scan_aggregate_requires_every_original_recipient() {
    for (kind, required) in [(Kind::First, 1), (Kind::Recovered, 2)] {
        let mut f = AckCase::direct(kind);
        let (receipt, event) = scan_receipt(&f);
        let scan = checked(receipt.delivery_receipt_scan_all_v1(
            event,
            f.input.peer,
            f.input.conversation,
        ));
        assert_eq!(scan.authenticated_recipient_counts(), None);
        let absent = checked(scan_page(&f, scan));
        assert_eq!(absent.authenticated_recipient_counts(), Some((0, required)));
        assert_eq!(absent.authenticated_receipt(), Some(false));
        checked(f.apply(&f.input.clone()));
        f.reopen();
        let before = snapshot(f.model());
        let scan = checked(receipt.delivery_receipt_scan_all_v1(
            event,
            f.input.peer,
            f.input.conversation,
        ));
        let present = checked(scan_page(&f, scan));
        assert_eq!(
            present.authenticated_recipient_counts(),
            Some((1, required))
        );
        assert_eq!(present.authenticated_receipt(), Some(required == 1));
        same_snapshot(f.model(), &before);
    }
}

#[cfg(feature = "native-linux-core-unlock-composition-evidence")]
#[test]
fn delivery_counts_require_live_original_restriction_and_refusal_is_sticky() {
    use crate::integration_evidence::client_dm_commit_evidence::ReceiptRestriction;
    use std::{cell::Cell, rc::Rc, time::Duration};
    for kind in [Kind::First, Kind::Recovered] {
        let mut f = AckCase::direct(kind);
        let (receipt, event) = scan_receipt(&f);
        checked(f.apply(&f.input.clone()));
        f.reopen();
        let before = snapshot(f.model());
        let mut scan = checked(receipt.delivery_receipt_scan_all_v1(
            event,
            f.input.peer,
            f.input.conversation,
        ));
        assert!(scan.current_recipient_counts().is_err());
        let live = Rc::new(Cell::new(true));
        let observed = Rc::clone(&live);
        scan.restriction = Some(Rc::new(ReceiptRestriction::new(move || {
            if observed.get() {
                Ok(Duration::from_secs(1))
            } else {
                Err(EndpointError::AuthorizationRejected)
            }
        })));
        assert!(scan.current_recipient_counts().is_err());
        let scan = checked(scan_page(&f, scan));
        let historical = scan.authenticated_recipient_counts().unwrap();
        assert_eq!(scan.current_recipient_counts().unwrap(), historical);
        live.set(false);
        assert!(scan.current_recipient_counts().is_err());
        live.set(true);
        assert!(scan.current_recipient_counts().is_err());
        assert_eq!(scan.authenticated_recipient_counts(), Some(historical));
        same_snapshot(f.model(), &before);
    }
}

#[cfg(feature = "native-linux-core-unlock-composition-evidence")]
#[test]
fn delivery_restriction_rejects_zero_and_late_observation() {
    use crate::integration_evidence::client_dm_commit_evidence::ReceiptRestriction;
    use std::{cell::Cell, rc::Rc, time::Duration};
    let f = AckCase::direct(Kind::First);
    let (receipt, event) = scan_receipt(&f);
    for first_live in [false, true] {
        let scan = checked(receipt.delivery_receipt_scan_all_v1(
            event,
            f.input.peer,
            f.input.conversation,
        ));
        let mut scan = checked(scan_page(&f, scan));
        let calls = Rc::new(Cell::new(0));
        let observed = Rc::clone(&calls);
        scan.restriction = Some(Rc::new(ReceiptRestriction::new(move || {
            let n = observed.get();
            observed.set(n + 1);
            Ok(if first_live && n == 0 {
                Duration::from_secs(1)
            } else {
                Duration::ZERO
            })
        })));
        assert!(scan.current_recipient_counts().is_err());
        assert_eq!(calls.get(), if first_live { 2 } else { 1 });
        assert!(scan.current_recipient_counts().is_err());
        assert_eq!(calls.get(), if first_live { 2 } else { 1 });
    }
}

#[test]
fn delivery_scan_distinguishes_missing_and_authenticated_receipt_after_reopen() {
    for kind in [Kind::First, Kind::Recovered] {
        let mut f = AckCase::direct(kind);
        let (receipt, event) = scan_receipt(&f);
        let start = || {
            checked(receipt.delivery_receipt_scan_v1(
                event,
                f.input.peer,
                f.input.sender,
                f.input.conversation,
                f.operation,
            ))
        };
        let scan = start();
        assert_eq!(scan.authenticated_receipt(), None);
        assert_eq!(
            format!("{scan:?}"),
            "ClientDeliveryReceiptScanV1([redacted])"
        );
        let absent = checked(scan_page(&f, scan));
        assert_eq!(absent.authenticated_receipt(), Some(false));
        assert!(scan_page(&f, absent).is_err());
        checked(f.apply(&f.input.clone()));
        f.reopen();
        let before = snapshot(f.model());
        let scan = checked(receipt.delivery_receipt_scan_v1(
            event,
            f.input.peer,
            f.input.sender,
            f.input.conversation,
            f.operation,
        ));
        let present = checked(scan_page(&f, scan));
        assert_eq!(present.authenticated_receipt(), Some(true));
        assert!(scan_page(&f, present).is_err());
        same_snapshot(f.model(), &before);
    }
}

#[test]
fn delivery_scan_rejects_foreign_original_operation_and_context() {
    let mut f = AckCase::direct(Kind::First);
    checked(f.apply(&f.input.clone()));
    let (receipt, event) = scan_receipt(&f);
    for (event, device, conversation, operation) in [
        (
            EventId::from_bytes([250; 32]),
            f.input.sender,
            f.input.conversation,
            f.operation,
        ),
        (
            event,
            DeviceId::from_bytes([250; 32]),
            f.input.conversation,
            f.operation,
        ),
        (
            event,
            f.input.sender,
            ConversationId::from_bytes([250; 32]),
            f.operation,
        ),
        (
            event,
            f.input.sender,
            f.input.conversation,
            f.input.operation,
        ),
    ] {
        let scan = checked(receipt.delivery_receipt_scan_v1(
            event,
            f.input.peer,
            device,
            conversation,
            operation,
        ));
        assert!(scan_page(&f, scan).is_err());
    }
    assert!(
        receipt
            .delivery_receipt_scan_v1(
                EventId::from_bytes([0; 32]),
                f.input.peer,
                f.input.sender,
                f.input.conversation,
                f.operation
            )
            .is_err()
    );
    let original = f
        .model()
        .sent_event_ack_context(f.event)
        .unwrap()
        .sealed_context()
        .as_bytes()
        .to_vec();
    let mut corrupt = original.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    *f.model_mut() = replace_blob(f.model(), &original, &corrupt);
    let before = snapshot(f.model());
    let scan = checked(receipt.delivery_receipt_scan_v1(
        event,
        f.input.peer,
        f.input.sender,
        f.input.conversation,
        f.operation,
    ));
    assert!(scan_page(&f, scan).is_err());
    same_snapshot(f.model(), &before);
}

#[test]
fn retained_receipt_and_fanout_size_limits_refuse_before_aead_opening() {
    let mut fixture = AckCase::direct(Kind::First);
    let applied = checked(fixture.apply(&fixture.input.clone()));
    fixture.reopen();
    let model = fixture.model();
    let claim = model.received_device_ack_handles().next().unwrap();
    let held = fixture.case.sender.owner.unlocked.as_ref().unwrap();
    let owner = OwnedSender {
        account: &held.roles.olm,
        authorization: &held.roles.authorization,
        history: &held.history,
        device: held.roles.device,
    };
    let history = checked(crate::integration_evidence::read_pinned_contact_history_v2(
        model,
        model.anchor(),
        fixture.input.peer,
        &storage_keys(),
    ));
    let target = owned_received_ack::RetainedAckTarget {
        identity: fixture.input.peer.identity_root(),
        device: fixture.input.sender,
        conversation: fixture.input.conversation,
        history: &history,
    };
    // Independent format projections: version + 12-byte nonce + 16-byte tag;
    // ACK magic/schema bound, or fixed fanout header and at most 32 rows.
    for (original, maximum) in [
        (
            model
                .received_device_ack(claim)
                .unwrap()
                .sealed_result()
                .as_bytes(),
            29 + 8 + MAX_DEVICE_ACK_EVENT_BYTES_V1,
        ),
        (
            model
                .sent_event_ack_context(fixture.event)
                .unwrap()
                .sealed_context()
                .as_bytes(),
            29 + 8 + 32 * 9 + 8 * 2 + 2 + (32 * 7 + 8) * crate::MAX_RECIPIENT_DEVICES,
        ),
    ] {
        for length in [maximum, maximum + 1] {
            let mut bytes = original.to_vec();
            assert!(bytes.len() < maximum);
            bytes.resize(length, 0);
            let changed = replace_blob(model, original, &bytes);
            let before = snapshot(&changed);
            let result = owned_received_ack::authenticate_record(
                &changed,
                &owner,
                &storage_keys(),
                target,
                claim,
                changed.received_device_ack(claim).unwrap(),
                fixture.operation,
            );
            if length > maximum {
                assert!(matches!(result, Err(EndpointError::EnvelopeBounds)));
            } else {
                // The exact ceiling passes the size preflight, then AEAD rejects
                // the corrupted bytes. This is not a valid maximum-size ACK.
                assert!(matches!(result, Err(EndpointError::InvalidSessionState)));
            }
            same_snapshot(&changed, &before);
        }
    }
    let restored = checked(owned_received_ack::authenticate_record(
        model,
        &owner,
        &storage_keys(),
        target,
        claim,
        model.received_device_ack(claim).unwrap(),
        fixture.operation,
    ));
    same_ack(&applied, &checked(restored.finish(None)));
}

#[test]
fn delivery_scan_requires_authentication_despite_present_ack_metadata() {
    let mut f = AckCase::direct(Kind::First);
    checked(f.apply(&f.input.clone()));
    let (receipt, event) = scan_receipt(&f);
    let claim = f.model().received_device_ack_handles().next().unwrap();
    let original = f
        .model()
        .received_device_ack(claim)
        .unwrap()
        .sealed_result()
        .as_bytes()
        .to_vec();
    let mut corrupt = original.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    *f.model_mut() = replace_blob(f.model(), &original, &corrupt);
    assert_eq!(f.model().verified_device_ack_count(f.operation), 1);
    let before = snapshot(f.model());
    let scan = checked(receipt.delivery_receipt_scan_v1(
        event,
        f.input.peer,
        f.input.sender,
        f.input.conversation,
        f.operation,
    ));
    assert!(scan_page(&f, scan).is_err());
    same_snapshot(f.model(), &before);
}

// Independent exact tail-6 projection; no repository mutation visibility or
// runtime legacy migration is introduced by this compatibility fixture.
#[test]
fn legacy_original_send_can_retry_but_cannot_acquire_ack_authority() {
    for kind in [Kind::First, Kind::Recovered] {
        let mut fixture = AckCase::direct(kind);
        let original = fixture.model().clone();
        let record = original.event_commit(fixture.event).unwrap();
        let binding = original.sent_event_ack_context(fixture.event).unwrap();
        assert_eq!(original.received_device_ack_handles().len(), 0);
        let mut tail = vec![6];
        tail.extend_from_slice(&1_u32.to_be_bytes());
        tail.extend_from_slice(&fixture.event.as_bytes());
        tail.extend_from_slice(&binding.nonce().as_bytes());
        tail.extend_from_slice(
            &u32::try_from(binding.sealed_context().as_bytes().len())
                .unwrap()
                .to_be_bytes(),
        );
        tail.extend_from_slice(binding.sealed_context().as_bytes());
        let anchor = record.contract_commit().anchor();
        tail.extend_from_slice(&anchor.generation().get().to_be_bytes());
        tail.extend_from_slice(&anchor.writer_epoch().as_bytes());
        tail.extend_from_slice(&anchor.tip().as_bytes());
        tail.extend_from_slice(&0_u32.to_be_bytes());
        // A new send also retains its encrypted inner fanout in extension 12.
        // Independently project that final extension so truncation constructs
        // the legacy format without either newer source of send evidence.
        let mut operations = record.operation_ids().to_vec();
        operations.sort_unstable();
        tail.push(12);
        tail.extend_from_slice(&u32::try_from(operations.len()).unwrap().to_be_bytes());
        for operation in &operations {
            let retained = original.retained_inner_v1(*operation).unwrap();
            assert_eq!(retained.event(), fixture.event);
            tail.extend_from_slice(&retained.operation().as_bytes());
            tail.extend_from_slice(&retained.event().as_bytes());
            tail.extend_from_slice(&retained.nonce().as_bytes());
            tail.extend_from_slice(
                &u32::try_from(retained.sealed().as_bytes().len())
                    .unwrap()
                    .to_be_bytes(),
            );
            tail.extend_from_slice(retained.sealed().as_bytes());
        }
        let bytes = snapshot(&original);
        assert!(
            bytes.ends_with(&tail),
            "independent final tail projection differs"
        );
        *fixture.model_mut() = checked(decode_snapshot_v1(
            &bytes[..bytes.len() - tail.len()],
            original.profile(),
        ));
        fixture.reopen();
        assert!(
            fixture
                .model()
                .sent_event_ack_context(fixture.event)
                .is_none()
        );
        assert!(
            operations
                .iter()
                .all(|operation| fixture.model().retained_inner_v1(*operation).is_none())
        );
        let legacy = snapshot(fixture.model());
        let retry = fixture.case.send(151, BODY, false);
        assert_eq!(retry.operation, fixture.operation);
        same_snapshot(fixture.model(), &legacy);
        fixture.assert_refused(&fixture.input.clone());
        *fixture.model_mut() = original;
        fixture.reopen();
        assert!(!checked(fixture.apply(&fixture.input.clone())).is_duplicate());
    }
}

fn sent_context_plain(fixture: &AckCase) -> (Vec<u8>, Zeroizing<Vec<u8>>) {
    let model = fixture.model();
    let record = model.event_commit(fixture.event).unwrap();
    let binding = model.sent_event_ack_context(fixture.event).unwrap();
    let mut aad = b"wobbegong.secure-v1.sent-event-ack-context\0".to_vec();
    aad.extend_from_slice(&model.profile().schema_version().to_be_bytes());
    aad.extend_from_slice(&model.profile().wire_profile().to_be_bytes());
    aad.extend_from_slice(&model.anchor().writer_epoch().as_bytes());
    aad.extend_from_slice(&fixture.event.as_bytes());
    aad.extend_from_slice(&record.content_handle().as_bytes());
    aad.extend_from_slice(&record.contract_commit().generation().get().to_be_bytes());
    let plain = Zeroizing::new(checked(aead_open(
        fixture.keys().ratchet,
        binding.sealed_context().as_bytes(),
        &aad,
    )));
    assert!(
        plain.starts_with(b"WBGSACK1"),
        "wrong original-send context fixture"
    );
    let count = usize::from(u16::from_be_bytes(plain[312..314].try_into().unwrap()));
    assert_eq!(plain.len(), 314 + count * 232);
    (aad, plain)
}

// Deliberate nonce reuse below creates authenticated-invalid test inputs only.
// It is not a supported replacement or recovery path.
#[test]
fn authenticated_malformed_original_recipient_context_refuses_before_credit() {
    for fault in 0..20 {
        let mut fixture = AckCase::direct(Kind::Recovered);
        let good = fixture.model().clone();
        let binding = good.sent_event_ack_context(fixture.event).unwrap();
        let (aad, mut plain) = sent_context_plain(&fixture);
        assert_eq!(u16::from_be_bytes(plain[312..314].try_into().unwrap()), 2);
        match fault {
            0 => {
                plain.truncate(313);
            }
            1 => {
                plain.push(0);
            }
            2 => plain[0] ^= 1,
            3 => plain[312..314].copy_from_slice(&0_u16.to_be_bytes()),
            4 => plain[312..314].copy_from_slice(&33_u16.to_be_bytes()),
            5 => plain[136..144].fill(0),
            6 => plain[272..280].fill(0),
            7 => plain[314 + 160..314 + 168].fill(0),
            8 => plain[314 + 32..314 + 64].fill(0),
            9 => plain[314 + 64..314 + 96].fill(0),
            10 => plain[314 + 96..314 + 128].fill(0),
            11 => plain[314 + 128..314 + 160].fill(0),
            12 => plain[314 + 168..314 + 200].fill(0),
            13 => plain[40] ^= 1,
            14 => plain[144] ^= 1,
            15 => plain[208] ^= 1,
            16 => plain[280] ^= 1,
            17 => plain[314 + 200] ^= 1,
            18 => plain.copy_within(314..314 + 32, 314 + 232),
            19 => plain[314..].rotate_left(232),
            _ => unreachable!(),
        }
        let sealed = checked(aead_seal(
            fixture.keys().ratchet,
            binding.nonce().as_bytes(),
            &plain,
            &aad,
        ));
        *fixture.model_mut() = replace_blob(&good, binding.sealed_context().as_bytes(), &sealed);
        fixture.reopen();
        fixture.assert_refused(&fixture.input.clone());
        *fixture.model_mut() = good;
        fixture.reopen();
        assert!(!checked(fixture.apply(&fixture.input.clone())).is_duplicate());
    }
}

#[test]
fn fresh_authenticated_outer_retry_and_later_ratchet_changes_keep_original_ack_receipt() {
    let mut fixture = AckCase::direct(Kind::First);
    let held = fixture.case.sender.owner.unlocked.as_ref().unwrap();
    let owner = OwnedSender {
        account: &held.roles.olm,
        authorization: &held.roles.authorization,
        history: &held.history,
        device: held.roles.device,
    };
    let original = checked(OwnedIncomingRequestV1::new(
        fixture.input.conversation,
        fixture.input.peer,
        fixture.input.sender,
        fixture.input.current,
        &fixture.input.route,
        fixture.input.operation,
        &fixture.input.bytes,
    ));
    let inner = checked(crate::integration_evidence::owned_receive::open_path(
        &original,
        &owner,
        &held.roles.route,
    ));
    let mut refreshed = fixture.input.clone();
    refreshed.route = route(
        fixture.case.sender.owner.manifest().unwrap(),
        held.roles.device,
        223,
    );
    refreshed.operation = checked(CarrierOperationId::from_opaque_bytes([224; 32]));
    let submission = checked(prepare_submission(
        refreshed.operation,
        &refreshed.route,
        &inner,
    ));
    refreshed.bytes = submission.ciphertext().as_bytes().to_vec();
    let first = checked(fixture.apply(&fixture.input.clone()));
    let before = snapshot(fixture.model());
    same_ack(&first, &checked(fixture.apply(&refreshed)));
    same_snapshot(fixture.model(), &before);

    let packet = fixture.case.send(225, NEXT_BODY, false);
    let input = fixture.case.input(&packet);
    checked(fixture.case.receive(&input));
    let intent = Intent::new(&fixture.case, &packet);
    let queued = checked(queue(&mut fixture.case, &intent));
    let submission = queued.submission();
    let mut next = fixture.input.clone();
    next.operation = submission.durable_operation_id();
    next.route = intent.route;
    next.bytes = submission.ciphertext().as_bytes().to_vec();
    let applied = checked(fixture.apply(&next));
    assert_eq!(applied.operation_id(), packet.operation);
    assert!(!applied.is_duplicate());
    let before = snapshot(fixture.model());
    fixture.reopen();
    same_ack(&first, &checked(fixture.apply(&refreshed)));
    same_ack(&applied, &checked(fixture.apply(&next)));
    same_snapshot(fixture.model(), &before);
    assert_eq!(
        fixture.model().verified_device_ack_count(fixture.operation),
        1
    );
    assert_eq!(
        fixture.model().verified_device_ack_count(packet.operation),
        1
    );
}

#[test]
fn recipient_ack_credits_only_its_original_fanout_operation() {
    let mut fixture = AckCase::direct(Kind::Recovered);
    let operations = fixture
        .model()
        .event_commit(fixture.event)
        .unwrap()
        .operation_ids()
        .to_vec();
    assert_eq!(operations.len(), 2);
    checked(fixture.apply(&fixture.input.clone()));
    for operation in operations {
        assert_eq!(
            fixture.model().verified_device_ack_count(operation),
            usize::from(operation == fixture.operation)
        );
    }
    fixture.reopen();
    assert!(checked(fixture.apply(&fixture.input.clone())).is_duplicate());
}

#[test]
fn valid_peer_signature_does_not_authorize_wrong_target_identity_device_or_generation() {
    for kind in [Kind::First, Kind::Recovered] {
        for fault in 2..6 {
            let mut fixture = AckCase::inverted(kind);
            let altered = forged_peer_packet(&fixture, fault);
            fixture.assert_refused(&altered);
            fixture.reopen();
            assert!(!checked(fixture.apply(&fixture.input.clone())).is_duplicate());
        }
    }
}

#[test]
fn reencrypting_the_same_signed_ack_cannot_gain_another_credit_or_advance() {
    for kind in [Kind::First, Kind::Recovered] {
        let mut fixture = AckCase::inverted(kind);
        // This is a genuine later peer-session message, not a damaged replay.
        let reencrypted = forged_peer_packet(&fixture, 6);
        let original = fixture.model().clone();
        let valid = checked(fixture.apply(&reencrypted));
        assert!(!valid.is_duplicate());
        *fixture.model_mut() = original;
        fixture.reopen();
        let first = checked(fixture.apply(&fixture.input.clone()));
        fixture.assert_refused(&reencrypted);
        fixture.reopen();
        same_ack(&first, &checked(fixture.apply(&fixture.input.clone())));
        assert_eq!(
            fixture.model().verified_device_ack_count(fixture.operation),
            1
        );
    }
}

#[test]
fn delivery_membership_recovered_enrollment_keeps_two_original_recipients() {
    for already_received in [false, true] {
        let (case, authorizer) = Case::with_recovery_authorizer(Kind::Recovered);
        let authorizer = authorizer.expect("genuine recovery authorizer required");
        let mut fixture = AckCase::from_case(case);
        assert_ne!(
            authorizer.owner.local_device().unwrap(),
            fixture.case.owner.device()
        );
        if already_received {
            checked(fixture.apply(&fixture.input.clone()));
            fixture.reopen();
        }
        let alternate = Source::new();
        let device = alternate.owner.local_device().unwrap();
        let credential = alternate
            .owner
            .manifest()
            .unwrap()
            .device(device)
            .unwrap()
            .credential()
            .clone();
        let enrolled = extend_receipt_peer_using(
            &authorizer.owner,
            fixture.case.owner.history(),
            TransitionAction::Enroll(Box::new(credential)),
        );
        pin_receipt_peer(&mut fixture, &enrolled);
        let before = snapshot(fixture.model());
        assert_eq!(
            checked(receipt_counts(&fixture)),
            (u32::from(already_received), 2)
        );
        same_snapshot(fixture.model(), &before);
        let applied = checked(fixture.apply(&fixture.input.clone()));
        assert_eq!(applied.is_duplicate(), already_received);
        fixture.reopen();
        assert_eq!(checked(receipt_counts(&fixture)), (1, 2));
        assert!(checked(fixture.apply(&fixture.input.clone())).is_duplicate());
        assert_eq!(
            fixture.model().verified_device_ack_count(fixture.operation),
            1
        );
    }
}

#[test]
fn delivery_membership_recovered_revocation_cannot_shrink_or_credit() {
    for already_received in [false, true] {
        let (case, authorizer) = Case::with_recovery_authorizer(Kind::Recovered);
        let authorizer = authorizer.expect("genuine recovery authorizer required");
        let mut fixture = AckCase::from_case(case);
        if already_received {
            checked(fixture.apply(&fixture.input.clone()));
            fixture.reopen();
        }
        assert_eq!(
            checked(receipt_counts(&fixture)),
            (u32::from(already_received), 2)
        );
        let revoked_device = fixture.case.owner.device();
        assert_ne!(authorizer.owner.local_device().unwrap(), revoked_device);
        let revoked = extend_receipt_peer_using(
            &authorizer.owner,
            fixture.case.owner.history(),
            TransitionAction::Revoke(revoked_device),
        );
        assert!(
            revoked
                .current_manifest()
                .manifest()
                .device(revoked_device)
                .unwrap()
                .is_revoked()
        );
        pin_receipt_peer(&mut fixture, &revoked);
        let before = snapshot(fixture.model());
        assert!(receipt_counts(&fixture).is_err());
        same_snapshot(fixture.model(), &before);
        assert!(fixture.apply(&fixture.input.clone()).is_err());
        same_snapshot(fixture.model(), &before);
        assert_eq!(
            fixture.model().verified_device_ack_count(fixture.operation),
            usize::from(already_received)
        );
        fixture.reopen();
        assert!(receipt_counts(&fixture).is_err());
        same_snapshot(fixture.model(), &before);
    }
}
