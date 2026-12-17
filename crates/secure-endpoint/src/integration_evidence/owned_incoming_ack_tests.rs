//! Genuine portable ACK queue fixtures, not carrier dispatch or ACK application.
//! Public fixture messages only; restored peer keys and plaintext stay in scope.

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
#[path = "native_incoming_ack_admission_tests.rs"]
mod incoming_ack_admission;

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
#[path = "native_carrier_ack_admission_tests.rs"]
mod carrier_admission;

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
#[test]
fn carrier_dispatch_ack_requires_existing_authenticated_queue_without_effects() {
    fn retained(
        case: &Case,
        intent: &Intent,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<SealedSubmission, EndpointError> {
        let Owner::First(owner) = &case.owner else {
            panic!("first-owner fixture")
        };
        let held = owner.unlocked.as_ref().unwrap();
        owned_incoming_ack::retained_for_dispatch(
            &case.model,
            case.model.anchor(),
            &intent.request()?,
            keys,
            &OwnedSender {
                account: &held.roles.olm,
                authorization: &held.roles.authorization,
                history: &held.history,
                device: held.roles.device,
            },
        )
    }
    let (mut case, packet, _, received, intent) = consumed(Kind::First);
    let before = snapshot(&case.model);
    assert!(retained(&case, &intent, &storage_keys()).is_err());
    same_snapshot(&case.model, &before);
    let queued = checked(queue(&mut case, &intent));
    case.reopen();
    let before = snapshot(&case.model);
    assert_eq!(
        &checked(retained(&case, &intent, &storage_keys())),
        queued.submission()
    );
    assert!(retained(&case, &intent, &target_keys()).is_err());
    let mut wrong = intent.clone();
    wrong.claim = checked(OpaqueStateHandle::from_opaque_bytes([0x71; 32]));
    assert!(retained(&case, &wrong, &storage_keys()).is_err());
    same_snapshot(&case.model, &before);
    delete_incoming(&mut case, &packet, received.content_handle());
    case.reopen();
    let deleted = snapshot(&case.model);
    assert_eq!(
        &checked(retained(&case, &intent, &storage_keys())),
        queued.submission()
    );
    same_snapshot(&case.model, &deleted);
    let record = case.model.queued_incoming_ack(intent.claim).unwrap();
    let old = record.sealed_result().as_bytes();
    let mut altered = old.to_vec();
    *altered.last_mut().unwrap() ^= 1;
    case.model = replace_blob(&case.model, old, &altered);
    case.reopen();
    let tampered = snapshot(&case.model);
    assert!(retained(&case, &intent, &storage_keys()).is_err());
    same_snapshot(&case.model, &tampered);
}

#[path = "owned_received_ack_tests.rs"]
mod received_ack_tests;

use super::*;
use crate::integration_evidence::{
    MAX_DEVICE_ACK_EVENT_BYTES_V1, MAX_OLM_MESSAGE_FRAME_BYTES_V1, OwnedIncomingAckOutcomeV1,
    OwnedIncomingAckRequestV1, decode_canonical_device_ack_v1,
    decode_canonical_olm_message_frame_v1, device_ack_authorization_statement, owned_dm,
    owned_incoming_ack,
};
use wobbegong_carrier_api::SealedSubmission;
use wobbegong_secure_repository::AttemptState;

#[derive(Clone)]
struct Intent {
    claim: OpaqueStateHandle,
    peer: VerifiedContact,
    current: ExpiryBucket,
    route: RecipientRoute,
}

impl Intent {
    fn new(case: &Case, packet: &Packet) -> Self {
        let event = signed_event(&case.sender.owner, packet.event.to_bytes()[0], packet.body);
        Self {
            claim: checked(event_replay_claim(&event)),
            peer: verified(&case.sender.owner),
            current: checked(ExpiryBucket::new(800)),
            route: route(
                case.sender.owner.manifest().unwrap(),
                case.sender.owner.local_device().unwrap(),
                201,
            ),
        }
    }

    fn request(&self) -> Result<OwnedIncomingAckRequestV1<'_>, EndpointError> {
        OwnedIncomingAckRequestV1::new(self.claim, self.peer, self.current, &self.route)
    }
}

fn queue_at(
    case: &mut Case,
    expected: StoreAnchor,
    intent: &Intent,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<OwnedIncomingAckOutcomeV1, Failure> {
    let request = checked(intent.request());
    match &mut case.owner {
        Owner::First(owner) => owner
            .prepare_and_commit_incoming_ack_v1(&mut case.model, expected, &request, keys)
            .map_err(Failure::First),
        Owner::Recovered(owner) => owner
            .prepare_and_commit_incoming_ack_v1(&mut case.model, expected, &request, keys)
            .map_err(Failure::Recovered),
    }
}

fn queue(case: &mut Case, intent: &Intent) -> Result<OwnedIncomingAckOutcomeV1, Failure> {
    let expected = case.model.anchor();
    let keys = case.kind.keys();
    queue_at(case, expected, intent, &keys)
}

fn consumed(kind: Kind) -> (Case, Packet, Input, OwnedIncomingOutcomeV1, Intent) {
    let mut case = Case::new(kind);
    let packet = case.send(151, BODY, true);
    let input = case.input(&packet);
    let received = checked(case.receive(&input));
    let intent = Intent::new(&case, &packet);
    (case, packet, input, received, intent)
}

fn assert_refused(case: &mut Case, intent: &Intent) {
    let before = snapshot(&case.model);
    assert_eq!(
        queue(case, intent).err(),
        Some(match case.kind {
            Kind::First => Failure::First(FirstDeviceError::InvalidState),
            Kind::Recovered => Failure::Recovered(RecoveredDeviceError::Fenced),
        })
    );
    case.owner.assert_cleared(true);
    same_snapshot(&case.model, &before);
    case.owner.lock();
    case.owner.assert_cleared(true);
    assert_eq!(
        queue(case, intent).err(),
        Some(match case.kind {
            Kind::First => Failure::First(FirstDeviceError::Fenced),
            Kind::Recovered => Failure::Recovered(RecoveredDeviceError::Fenced),
        })
    );
    same_snapshot(&case.model, &before);
}

fn same_queue(first: &OwnedIncomingAckOutcomeV1, retry: &OwnedIncomingAckOutcomeV1) {
    assert!(!first.may_report_local_durable());
    assert!(!retry.may_report_local_durable());
    assert!(retry.is_duplicate());
    assert_eq!(retry.contract_commit(), first.contract_commit());
    let exact = retry.submission() == first.submission();
    assert!(exact, "ACK retry changed the exact sealed submission");
}

// Independently projects the fixed V2/V1 AAD from public owner/receipt metadata.
// The optional V2 prefix supplies only the historical V1 request binding.
fn pending_aad(case: &Case, claim: OpaqueStateHandle, legacy: Option<&[u8]>) -> Vec<u8> {
    let receipt = case.model.incoming_commit(claim).unwrap();
    let mut aad = if legacy.is_some() {
        b"wobbegong.secure-v1.pending-incoming-ack\0".to_vec()
    } else {
        b"wobbegong.secure-v1.restartable-incoming-ack\0".to_vec()
    };
    aad.extend_from_slice(&case.model.anchor().writer_epoch().as_bytes());
    aad.extend_from_slice(
        &case
            .owner
            .history()
            .current_manifest()
            .manifest()
            .identity_root()
            .to_bytes(),
    );
    aad.extend_from_slice(&case.owner.device().to_bytes());
    if let Some(v2) = legacy {
        aad.extend_from_slice(&v2[8..104]);
    }
    aad.extend_from_slice(&claim.as_bytes());
    if let Some(v2) = legacy {
        aad.extend_from_slice(&v2[104..136]);
    }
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
    aad
}

fn pending_plain(case: &Case, claim: OpaqueStateHandle) -> Zeroizing<Vec<u8>> {
    let pending = case.model.incoming_commit(claim).unwrap().pending_ack();
    let plain = Zeroizing::new(checked(aead_open(
        case.kind.keys().ratchet,
        pending.sealed_state().as_bytes(),
        &pending_aad(case, claim, None),
    )));
    let frame = plain.len() >= 180 && &plain[..8] == b"WBGIACK2";
    assert!(frame, "pending ACK V2 frame is missing or truncated");
    let length = usize::try_from(u32::from_be_bytes(plain[176..180].try_into().unwrap())).unwrap();
    assert_eq!(plain.len(), 180 + length);
    assert!(length <= MAX_DEVICE_ACK_EVENT_BYTES_V1);
    plain
}

fn check_ack(
    case: &Case,
    intent: &Intent,
    submission: &SealedSubmission,
    expected_event: EventId,
    expected_ack: &[u8],
) {
    let before = snapshot(&case.sender.repository);
    let held = case.sender.owner.unlocked.as_ref().unwrap();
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
    let inner = Zeroizing::new(checked(single_shot_open::<RouteAead, RouteKdf, RouteKem>(
        &OpModeR::Base,
        &held.roles.route,
        &encapsulated,
        &route_info(&intent.route),
        path.ciphertext(),
        &route_aad(submission.durable_operation_id(), &intent.route),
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
    let peer_session = endpoint.sessions.get_mut(&case.owner.device()).unwrap();
    let plaintext = Zeroizing::new(checked(peer_session.session.decrypt(&message)));
    let exact = plaintext.as_slice() == expected_ack;
    assert!(
        exact,
        "queue did not encrypt the already signed retained ACK"
    );
    let ack = checked(decode_canonical_device_ack_v1(
        &plaintext,
        MAX_DEVICE_ACK_EVENT_BYTES_V1,
    ))
    .to_event();
    assert_eq!(ack.acknowledged_event_id(), expected_event);
    assert_eq!(ack.acknowledging_device(), case.owner.device());
    assert_eq!(
        ack.acknowledging_identity(),
        case.receiver_contact.identity_root()
    );
    let historical = checked(owned_dm::historical_manifest(
        case.owner.history(),
        ack.acknowledging_manifest_generation(),
    ));
    checked(verify_device_authorization(
        &historical,
        ack.acknowledging_device(),
        &device_ack_authorization_statement(&ack),
        ack.authorization_signature(),
    ));
    // Fixture-only decryption does not apply an ACK claim or advance the sender.
    same_snapshot(&case.sender.repository, &before);
    assert_eq!(
        case.sender
            .repository
            .verified_device_ack_count(submission.durable_operation_id()),
        0
    );
}

fn check_queue_state(case: &Case, intent: &Intent, outcome: &OwnedIncomingAckOutcomeV1) {
    assert!(!outcome.may_report_local_durable());
    let queued = case.model.queued_incoming_ack(intent.claim).unwrap();
    let incoming = case.model.incoming_commit(intent.claim).unwrap();
    assert_eq!(queued.contract_commit(), outcome.contract_commit());
    assert_eq!(
        queued.operation_id(),
        outcome.submission().durable_operation_id()
    );
    assert_eq!(queued.pending_ack_nonce(), incoming.pending_ack().nonce());
    assert!(queued.ratchet_version() > incoming.ratchet_version());
    assert!(case.model.has_state_aead_nonce(queued.result_nonce()));
    let outbox = case.model.outbox_intent(queued.operation_id()).unwrap();
    assert_eq!(outbox.expected_device_acknowledgements(), 0);
    let exact = outbox.submission() == outcome.submission()
        && case.model.exact_attempt(queued.operation_id(), 1) == Some(outcome.submission());
    assert!(exact, "ACK outbox and initial attempt disagree");
    assert_eq!(
        case.model.attempt_state(queued.operation_id(), 1),
        Some(AttemptState::IntentPersisted)
    );
    assert_eq!(
        case.model.verified_device_ack_count(queued.operation_id()),
        0
    );
    assert!(case.model.exact_attempt(queued.operation_id(), 2).is_none());
}

#[test]
fn genuine_both_owners_queue_after_restart_and_retry_exactly_without_carrier_input() {
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, packet, input, received, intent) = consumed(kind);
        let original = case.model.incoming_commit(intent.claim).unwrap().clone();
        let account = case.model.local_olm_account().unwrap().clone();
        let plain = pending_plain(&case, intent.claim);
        let context = plain[8..40] == intent.peer.identity_root().to_bytes()
            && plain[40..72] == case.sender.owner.local_device().unwrap().to_bytes()
            && plain[72..104] == ConversationId::from_bytes([41; 32]).to_bytes()
            && plain[136..168] == packet.digest;
        assert!(context, "V2 pending context is not self-contained");
        assert!(original.matches_request_digest(plain[104..136].try_into().unwrap()));
        case.reopen();
        let anchor = case.model.anchor();
        let queued = checked(queue(&mut case, &intent));
        assert!(!queued.is_duplicate());
        assert_eq!(queued.contract_commit().anchor(), case.model.anchor());
        assert_eq!(case.model.generation().get(), anchor.generation().get() + 1);
        assert_eq!(
            case.model.ratchet_version(original.ratchet_handle()),
            Some(original.ratchet_version() + 1)
        );
        assert_eq!(case.model.local_olm_account(), Some(&account));
        assert_eq!(case.model.incoming_commit(intent.claim), Some(&original));
        check_queue_state(&case, &intent, &queued);
        check_ack(
            &case,
            &intent,
            queued.submission(),
            packet.event,
            &plain[180..],
        );
        let committed = snapshot(&case.model);
        same_queue(&queued, &checked(queue(&mut case, &intent)));
        same_snapshot(&case.model, &committed);
        same_outcome(&received, &checked(case.receive(&input)));
        same_snapshot(&case.model, &committed);
        case.reopen();
        same_queue(&queued, &checked(queue(&mut case, &intent)));
        same_outcome(&received, &checked(case.receive(&input)));
        same_snapshot(&case.model, &committed);
        assert_eq!(
            case.sender
                .repository
                .verified_device_ack_count(packet.operation),
            0
        );
    }
}

#[test]
fn later_incoming_and_ack_each_advance_once_without_reconsuming_private_prekeys() {
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, first_packet, first_input, first_receive, first_intent) = consumed(kind);
        let first_queue = checked(queue(&mut case, &first_intent));
        let account = case.model.local_olm_account().unwrap().clone();
        let packet = case.send(152, NEXT_BODY, false);
        let input = case.input(&packet);
        let second_receive = checked(case.receive(&input));
        let intent = Intent::new(&case, &packet);
        let receipt = case.model.incoming_commit(intent.claim).unwrap().clone();
        assert_eq!(receipt.ratchet_version(), 3);
        assert!(receipt.first_use_prekey_claim().is_none());
        assert!(receipt.local_account_revision().is_none());
        let plain = pending_plain(&case, intent.claim);
        case.reopen();
        let queued = checked(queue(&mut case, &intent));
        assert_eq!(
            case.model.ratchet_version(receipt.ratchet_handle()),
            Some(4)
        );
        assert_eq!(case.model.local_olm_account(), Some(&account));
        check_queue_state(&case, &intent, &queued);
        check_ack(
            &case,
            &intent,
            queued.submission(),
            packet.event,
            &plain[180..],
        );
        let committed = snapshot(&case.model);
        same_queue(&first_queue, &checked(queue(&mut case, &first_intent)));
        same_queue(&queued, &checked(queue(&mut case, &intent)));
        same_outcome(&first_receive, &checked(case.receive(&first_input)));
        same_outcome(&second_receive, &checked(case.receive(&input)));
        same_snapshot(&case.model, &committed);
        assert_eq!(
            case.sender
                .repository
                .verified_device_ack_count(first_packet.operation),
            0
        );
        assert_eq!(
            case.sender
                .repository
                .verified_device_ack_count(packet.operation),
            0
        );
    }
}

fn delete_incoming(case: &mut Case, packet: &Packet, target: OpaqueStateHandle) {
    let event = signed_event(&case.sender.owner, packet.event.to_bytes()[0], packet.body);
    let held = case.sender.owner.unlocked.as_ref().unwrap();
    let manifest = case.sender.owner.manifest().unwrap();
    let commitment = case.sender.owner.deletion_commitment().unwrap();
    let delete_id = EventId::from_bytes([153; 32]);
    let statement = checked(delete_owned_authorization_statement(
        delete_id,
        event.event_id,
        event.author_identity,
        held.roles.device,
        manifest.generation(),
        commitment,
    ));
    let deletion = checked(DeleteOwnedEventV1::from_signed_parts(
        delete_id,
        event.event_id,
        event.author_identity,
        held.roles.device,
        manifest.generation(),
        commitment.to_bytes(),
        held.roles.authorization.sign(&statement).to_bytes(),
    ));
    let keys = case.kind.keys();
    let request = checked(OwnedDeleteEvidenceRequestV1::new(
        case.model.anchor(),
        manifest,
        manifest,
        &event,
        target,
        800,
        &deletion,
        commitment,
        &keys,
    ));
    let result = checked(apply_owned_delete(&mut case.model, &request));
    assert_eq!(result.disposition(), EvidenceEffectDisposition::Applied);
    assert!(!result.may_report_local_durable());
    assert!(case.model.has_tombstone(target));
    assert!(!case.model.has_content_material(target));
}

#[test]
fn owned_deletion_retains_original_incoming_and_exact_queued_ack_results() {
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, packet, input, received, intent) = consumed(kind);
        let queued = checked(queue(&mut case, &intent));
        let original = case.model.incoming_commit(intent.claim).unwrap().clone();
        delete_incoming(&mut case, &packet, received.content_handle());
        assert_eq!(case.model.incoming_commit(intent.claim), Some(&original));
        case.reopen();
        let deleted = snapshot(&case.model);
        same_queue(&queued, &checked(queue(&mut case, &intent)));
        same_outcome(&received, &checked(case.receive(&input)));
        same_snapshot(&case.model, &deleted);
        assert!(!case.model.has_content_material(received.content_handle()));
    }
}

#[test]
fn locked_queue_never_implicitly_unlocks_and_constructor_refusal_does_not_fence() {
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, _, _, _, intent) = consumed(kind);
        let before = snapshot(&case.model);
        let device = case.owner.device();
        for bad in [RouteDirection::Inbound, RouteDirection::Outbound] {
            let mut invalid = intent.clone();
            invalid.route.direction = bad;
            if bad == RouteDirection::Outbound {
                invalid.current = invalid.route.expiry;
            }
            assert_eq!(invalid.request().err(), Some(EndpointError::InvalidRoute));
            assert_eq!(case.owner.device(), device);
            same_snapshot(&case.model, &before);
        }
        case.owner.lock();
        assert_eq!(
            queue(&mut case, &intent).err(),
            Some(match kind {
                Kind::First => Failure::First(FirstDeviceError::Unavailable),
                Kind::Recovered => Failure::Recovered(RecoveredDeviceError::Unavailable),
            })
        );
        case.owner.assert_cleared(false);
        same_snapshot(&case.model, &before);
        case.reopen();
        assert!(!checked(queue(&mut case, &intent)).is_duplicate());
    }
}

#[test]
fn missing_receipt_wrong_peer_device_key_and_expired_session_refuse_atomically() {
    for kind in [Kind::First, Kind::Recovered] {
        for fault in 0..5 {
            let (mut case, _, _, _, intent) = consumed(kind);
            let mut invalid = intent.clone();
            let foreign = Source::new();
            match fault {
                0 => invalid.claim = handle(248),
                1 => {
                    let anchor = case.model.anchor();
                    checked(retain_pinned_contact_history_v2(
                        &mut case.model,
                        anchor,
                        verified(&foreign.owner),
                        foreign.owner.identity_history().unwrap(),
                        None,
                        &kind.keys(),
                    ));
                    invalid.peer = verified(&foreign.owner);
                }
                2 => invalid.route.recipient_device = foreign.owner.local_device().unwrap(),
                3 => {
                    invalid.route.recipient_prekey = route(
                        foreign.owner.manifest().unwrap(),
                        foreign.owner.local_device().unwrap(),
                        202,
                    )
                    .recipient_prekey();
                }
                4 => invalid.route.expiry = checked(ExpiryBucket::new(1_001)),
                _ => unreachable!(),
            }
            assert_refused(&mut case, &invalid);
            case.reopen();
            assert!(!checked(queue(&mut case, &intent)).is_duplicate());
        }
    }
}

#[test]
fn consumed_role_keys_and_cas_are_checked_without_reading_unused_recovered_content_key() {
    for kind in [Kind::First, Kind::Recovered] {
        for fault in 0..4 {
            let (mut case, packet, _, _, intent) = consumed(kind);
            let mut expected = case.model.anchor();
            let ordinary = kind.keys();
            let different = [231; 32];
            let keys = checked(EvidenceStorageKeys::new(
                if fault == 1 {
                    &different
                } else {
                    ordinary.pickle
                },
                if fault == 2 {
                    &different
                } else {
                    ordinary.ratchet
                },
                if fault == 3 {
                    &different
                } else {
                    ordinary.content_wrap
                },
            ));
            if fault == 0 {
                let tx = checked(RepositoryTransaction::new_canonical(
                    case.model.profile(),
                    expected,
                    vec![RepositoryMutation::ClaimReplay(handle(247))],
                ));
                checked(case.model.transact(tx));
            } else {
                expected = case.model.anchor();
            }
            if matches!(kind, Kind::Recovered) && fault == 3 {
                // Ordinary recovered roles authenticate pickle and ratchet keys.
                // This ACK-only operation neither opens content nor restores the
                // first-device deletion authority protected by content_wrap.
                let plain = pending_plain(&case, intent.claim);
                let original = case.model.incoming_commit(intent.claim).unwrap().clone();
                let account = case.model.local_olm_account().unwrap().clone();
                let queued = checked(queue_at(&mut case, expected, &intent, &keys));
                assert!(!queued.is_duplicate());
                check_queue_state(&case, &intent, &queued);
                check_ack(
                    &case,
                    &intent,
                    queued.submission(),
                    packet.event,
                    &plain[180..],
                );
                assert_eq!(case.model.incoming_commit(intent.claim), Some(&original));
                assert_eq!(case.model.local_olm_account(), Some(&account));
                let committed = snapshot(&case.model);
                case.reopen();
                same_queue(&queued, &checked(queue(&mut case, &intent)));
                same_snapshot(&case.model, &committed);
                continue;
            }
            let before = snapshot(&case.model);
            assert_eq!(
                queue_at(&mut case, expected, &intent, &keys).err(),
                Some(match kind {
                    Kind::First => Failure::First(FirstDeviceError::InvalidState),
                    Kind::Recovered => Failure::Recovered(RecoveredDeviceError::Fenced),
                }),
                "fixed key/CAS fault {fault}"
            );
            case.owner.assert_cleared(true);
            same_snapshot(&case.model, &before);
            case.reopen();
            assert!(!checked(queue(&mut case, &intent)).is_duplicate());
        }
    }
}

fn prepared(case: &Case, intent: &Intent) -> owned_incoming_ack::PreparedOwnedIncomingAck {
    let Owner::First(owner) = &case.owner else {
        panic!("first-owner private preparation fixture")
    };
    let held = owner.unlocked.as_ref().unwrap();
    checked(owned_incoming_ack::prepare(
        &case.model,
        case.model.anchor(),
        &checked(intent.request()),
        &storage_keys(),
        &OwnedSender {
            account: &held.roles.olm,
            authorization: &held.roles.authorization,
            history: &held.history,
            device: held.roles.device,
        },
    ))
}

#[test]
fn preparation_drop_missing_receipt_and_stale_cas_publish_no_ack_or_partial_effect() {
    let (mut case, _, _, _, intent) = consumed(Kind::First);
    let before = snapshot(&case.model);
    drop(prepared(&case, &intent));
    same_snapshot(&case.model, &before);
    assert!(prepared(&case, &intent).finish(None).is_err());
    let mut abandoned = prepared(&case, &intent);
    assert!(abandoned.take_transaction().is_some());
    assert!(abandoned.finish(None).is_err());
    same_snapshot(&case.model, &before);
    let mut stale = prepared(&case, &intent);
    let tx = stale.take_transaction().unwrap();
    let unrelated = checked(RepositoryTransaction::new_canonical(
        case.model.profile(),
        case.model.anchor(),
        vec![RepositoryMutation::ClaimReplay(handle(246))],
    ));
    let unrelated_commit = checked(case.model.transact(unrelated));
    let after = snapshot(&case.model);
    assert_eq!(
        case.model.transact(tx),
        Err(RepositoryError::StaleGeneration)
    );
    assert!(stale.finish(Some(unrelated_commit)).is_err());
    same_snapshot(&case.model, &after);
    assert!(case.model.queued_incoming_ack(intent.claim).is_none());
    case.reopen();
    assert!(!checked(queue(&mut case, &intent)).is_duplicate());
}

#[test]
fn committed_but_unpublished_preparation_reconciles_original_receipt_after_restart() {
    let (mut case, _, _, _, intent) = consumed(Kind::First);
    let mut ready = prepared(&case, &intent);
    let transaction = ready.take_transaction().unwrap();
    let commit = checked(case.model.transact(transaction));
    drop(ready);
    let stored = case
        .model
        .queued_incoming_ack(intent.claim)
        .unwrap()
        .clone();
    assert_eq!(stored.contract_commit(), commit);
    let before = snapshot(&case.model);
    case.reopen();
    let retry = checked(queue(&mut case, &intent));
    assert!(retry.is_duplicate());
    assert_eq!(retry.contract_commit(), commit);
    check_queue_state(&case, &intent, &retry);
    same_snapshot(&case.model, &before);
}

// Test-only opaque snapshot replacement preserves all nonce/CAS metadata.
// Authenticated-invalid projections below intentionally reuse the fixture nonce;
// they are adversarial inputs, never runtime nonce or transaction examples.
fn replace_blob(
    model: &RepositoryContractModel,
    original: &[u8],
    replacement: &[u8],
) -> RepositoryContractModel {
    assert_ne!(original.len(), 0);
    let bytes = snapshot(model);
    let positions: Vec<_> = bytes
        .windows(original.len())
        .enumerate()
        .filter_map(|(index, window)| (window == original).then_some(index))
        .collect();
    assert_eq!(positions.len(), 1, "fixture ciphertext must occur once");
    let start = positions[0];
    assert!(start >= 4);
    assert_eq!(
        u32::from_be_bytes(bytes[start - 4..start].try_into().unwrap()),
        u32::try_from(original.len()).unwrap()
    );
    let mut changed = Vec::with_capacity(bytes.len() - original.len() + replacement.len());
    changed.extend_from_slice(&bytes[..start - 4]);
    changed.extend_from_slice(&u32::try_from(replacement.len()).unwrap().to_be_bytes());
    changed.extend_from_slice(replacement);
    changed.extend_from_slice(&bytes[start + original.len()..]);
    let restored = checked(decode_snapshot_v1(&changed, model.profile()));
    assert_eq!(restored.anchor(), model.anchor());
    let canonical = snapshot(&restored) == changed;
    assert!(canonical, "opaque replacement was not canonical");
    restored
}

#[test]
fn pending_ratchet_and_queued_result_ciphertext_corruption_refuse_with_positive_controls() {
    for kind in [Kind::First, Kind::Recovered] {
        for fault in 0..3 {
            let (mut case, _, _, _, intent) = consumed(kind);
            let prior = if fault == 2 {
                Some(checked(queue(&mut case, &intent)))
            } else {
                None
            };
            let valid = snapshot(&case.model);
            let receipt = case.model.incoming_commit(intent.claim).unwrap();
            let original = match fault {
                0 => receipt.pending_ack().sealed_state(),
                1 => case.model.ratchet_state(receipt.ratchet_handle()).unwrap(),
                2 => case
                    .model
                    .queued_incoming_ack(intent.claim)
                    .unwrap()
                    .sealed_result(),
                _ => unreachable!(),
            };
            let mut changed = original.as_bytes().to_vec();
            *changed.last_mut().unwrap() ^= 1;
            case.model = replace_blob(&case.model, original.as_bytes(), &changed);
            case.reopen();
            assert_refused(&mut case, &intent);
            case.model = checked(decode_snapshot_v1(&valid, case.model.profile()));
            case.reopen();
            let success = checked(queue(&mut case, &intent));
            if let Some(prior) = prior {
                same_queue(&prior, &success);
                same_snapshot(&case.model, &valid);
            } else {
                assert!(!success.is_duplicate());
            }
        }
    }
}

#[test]
fn exact_queue_retry_rejects_changed_route_binding_and_retains_original_result() {
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, _, _, _, intent) = consumed(kind);
        let queued = checked(queue(&mut case, &intent));
        let before = snapshot(&case.model);
        for fault in 0..3 {
            let mut changed = intent.clone();
            match fault {
                0 => changed.route.route_epoch += 1,
                1 => changed.route.route_handle = OpaqueRouteHandle::from_bytes([203; 32]),
                2 => changed.route.expiry = checked(ExpiryBucket::new(901)),
                _ => unreachable!(),
            }
            assert_refused(&mut case, &changed);
            case.reopen();
            same_queue(&queued, &checked(queue(&mut case, &intent)));
            same_snapshot(&case.model, &before);
        }
        let mut later = intent.clone();
        later.current = checked(ExpiryBucket::new(850));
        same_queue(&queued, &checked(queue(&mut case, &later)));
        same_snapshot(&case.model, &before);
    }
}

#[test]
fn legacy_v1_exact_receive_retry_is_read_only_but_standalone_ack_queue_refuses() {
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, _, input, received, intent) = consumed(kind);
        let v2 = pending_plain(&case, intent.claim);
        let pending = case
            .model
            .incoming_commit(intent.claim)
            .unwrap()
            .pending_ack();
        let mut v1 = Zeroizing::new(b"WBGIACK1".to_vec());
        v1.extend_from_slice(&v2[136..]);
        let sealed = checked(aead_seal(
            kind.keys().ratchet,
            pending.nonce().as_bytes(),
            &v1,
            &pending_aad(&case, intent.claim, Some(&v2)),
        ));
        case.model = replace_blob(&case.model, pending.sealed_state().as_bytes(), &sealed);
        case.reopen();
        let legacy = snapshot(&case.model);
        same_outcome(&received, &checked(case.receive(&input)));
        same_snapshot(&case.model, &legacy);
        assert_refused(&mut case, &intent);
        case.reopen();
        same_outcome(&received, &checked(case.receive(&input)));
        same_snapshot(&case.model, &legacy);
        assert!(case.model.queued_incoming_ack(intent.claim).is_none());
    }
}

#[test]
fn authenticated_malformed_v2_context_refuses_before_any_ack_queue_effect() {
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, _, _, _, intent) = consumed(kind);
        let valid = snapshot(&case.model);
        let plain = pending_plain(&case, intent.claim);
        for offset in [0, 8, 40, 104, 168, 176, plain.len() - 1] {
            let mut changed = plain.to_vec();
            changed[offset] ^= 1;
            let pending = case
                .model
                .incoming_commit(intent.claim)
                .unwrap()
                .pending_ack();
            let sealed = checked(aead_seal(
                kind.keys().ratchet,
                pending.nonce().as_bytes(),
                &changed,
                &pending_aad(&case, intent.claim, None),
            ));
            case.model = replace_blob(&case.model, pending.sealed_state().as_bytes(), &sealed);
            case.reopen();
            assert_refused(&mut case, &intent);
            case.model = checked(decode_snapshot_v1(&valid, case.model.profile()));
            case.reopen();
        }
        assert!(!checked(queue(&mut case, &intent)).is_duplicate());
    }
}

#[test]
fn ack_queue_production_and_delivery_claims_stay_disabled() {
    assert!(!std::hint::black_box(
        crate::integration_evidence::PRODUCTION_OWNED_INCOMING_ACK_ENABLED
    ));
    assert!(!std::hint::black_box(
        crate::integration_evidence::PRODUCTION_OWNED_INCOMING_ENABLED
    ));
    assert!(!std::hint::black_box(
        crate::integration_evidence::PRODUCTION_REMOTE_SEND_ENABLED
    ));
}

#[path = "owned_ack_source_tests.rs"]
mod restored_source;

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
#[path = "native_restored_ack_admission_tests.rs"]
mod restored_admission;
