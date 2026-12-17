//! Request-free authenticated ACK source discovery, model evidence only.
use super::*;
use crate::integration_evidence::incoming_ack_context;

#[cfg(all(
    target_os = "linux",
    feature = "native-linux-profile-lifecycle-evidence"
))]
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn restored_ack_selected_profile_rechecks_buffered_success_without_owner_turn() {
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, packet, input, received, intent) = consumed(kind);
        let claim = intent.claim;
        checked(queue(&mut case, &intent));
        drop((packet, input, received, intent));
        case.reopen();
        let before = snapshot(&case.model);
        for fault in 10..15 {
            let result = checked(restore_queue(&mut case, claim));
            crate::integration_evidence::first_device::native_custody::check_restored_ack_publication_for_test(
                result, matches!(kind, Kind::Recovered), fault,
            ).await;
            same_snapshot(&case.model, &before);
        }
    }
}

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn restored_ack_buffered_publication_checks_both_facades_without_owner_turn() {
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, packet, input, received, intent) = consumed(kind);
        let claim = intent.claim;
        checked(queue(&mut case, &intent));
        drop((packet, input, received, intent));
        case.reopen();
        let before = snapshot(&case.model);
        for fault in 0..10 {
            let result = checked(restore_queue(&mut case, claim));
            crate::integration_evidence::first_device::native_custody::check_restored_ack_publication_for_test(
                result, matches!(kind, Kind::Recovered), fault,
            ).await;
            same_snapshot(&case.model, &before);
        }
    }
}

fn discover(
    case: &Case,
    expected: StoreAnchor,
    claim: OpaqueStateHandle,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<incoming_ack_context::AuthenticatedAck, EndpointError> {
    let Owner::First(owner) = &case.owner else {
        panic!("first-owner private context fixture")
    };
    let held = owner.unlocked.as_ref().unwrap();
    incoming_ack_context::open_discovered(
        &case.model,
        expected,
        &OwnedSender {
            account: &held.roles.olm,
            authorization: &held.roles.authorization,
            history: &held.history,
            device: held.roles.device,
        },
        keys,
        claim,
    )
}

#[test]
fn queued_claim_restores_authenticated_ack_without_original_request() {
    let (mut case, packet, input, received, intent) = consumed(Kind::First);
    let claim = intent.claim;
    let peer = intent.peer.identity_root();
    let event = packet.event;
    checked(queue(&mut case, &intent));
    drop((packet, input, received, intent));
    case.reopen();
    let anchor = case.model.anchor();
    let claims: Vec<_> = checked(case.model.queued_ack_claims_after_v1(anchor, None, 64)).collect();
    assert!(claims.contains(&claim));
    let before = snapshot(&case.model);
    let source = checked(discover(&case, anchor, claim, &storage_keys()));
    assert_eq!(source.binding.peer, peer);
    assert_eq!(source.ack.acknowledged_event_id, event);
    assert_eq!(source.ack.acknowledging_device, case.owner.device());
    same_snapshot(&case.model, &before);
}

#[test]
fn stale_unknown_wrong_keys_and_tampered_context_refuse_without_mutation() {
    let (mut case, _, _, _, intent) = consumed(Kind::First);
    let stale = case.model.anchor();
    checked(queue(&mut case, &intent));
    case.reopen();
    let anchor = case.model.anchor();
    let before = snapshot(&case.model);
    assert!(discover(&case, stale, intent.claim, &storage_keys()).is_err());
    assert!(discover(&case, anchor, handle(247), &storage_keys()).is_err());
    assert!(discover(&case, anchor, intent.claim, &target_keys()).is_err());
    same_snapshot(&case.model, &before);
    let old = case
        .model
        .incoming_commit(intent.claim)
        .unwrap()
        .pending_ack()
        .sealed_state()
        .as_bytes();
    let mut altered = old.to_vec();
    *altered.last_mut().unwrap() ^= 1;
    case.model = replace_blob(&case.model, old, &altered);
    case.reopen();
    let before = snapshot(&case.model);
    assert!(discover(&case, case.model.anchor(), intent.claim, &storage_keys()).is_err());
    same_snapshot(&case.model, &before);
}

#[test]
fn deleted_incoming_content_preserves_authenticated_ack_obligation() {
    let (mut case, packet, _, received, intent) = consumed(Kind::First);
    checked(queue(&mut case, &intent));
    delete_incoming(&mut case, &packet, received.content_handle());
    case.reopen();
    let before = snapshot(&case.model);
    let source = checked(discover(
        &case,
        case.model.anchor(),
        intent.claim,
        &storage_keys(),
    ));
    assert_eq!(source.ack.acknowledged_event_id, packet.event);
    assert!(!case.model.has_content_material(received.content_handle()));
    same_snapshot(&case.model, &before);
}

fn queued_result_aad(case: &Case, claim: OpaqueStateHandle) -> Vec<u8> {
    let incoming = case.model.incoming_commit(claim).unwrap();
    let queued = case.model.queued_incoming_ack(claim).unwrap();
    let mut aad = b"wobbegong.secure-v1.incoming-ack-queue-result\0".to_vec();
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
    aad.extend_from_slice(&claim.as_bytes());
    aad.extend_from_slice(&incoming.pending_ack().nonce().as_bytes());
    aad.extend_from_slice(&incoming.contract_commit().generation().get().to_be_bytes());
    aad.extend_from_slice(&incoming.contract_commit().anchor().tip().as_bytes());
    aad.extend_from_slice(&incoming.ratchet_handle().as_bytes());
    aad.extend_from_slice(&queued.operation_id().as_bytes());
    aad.extend_from_slice(&queued.ratchet_version().to_be_bytes());
    aad.extend_from_slice(&queued.contract_commit().generation().get().to_be_bytes());
    aad
}

pub(super) fn result_plain(case: &Case, claim: OpaqueStateHandle) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(checked(aead_open(
        case.kind.keys().ratchet,
        case.model
            .queued_incoming_ack(claim)
            .unwrap()
            .sealed_result()
            .as_bytes(),
        &queued_result_aad(case, claim),
    )))
}

// Deliberately reseal a synthetic fixture to test authenticated format parsing;
// this is not an endpoint migration and cannot authorize production nonce reuse.
pub(super) fn replace_result_plain(case: &mut Case, claim: OpaqueStateHandle, plain: &[u8]) {
    let queued = case.model.queued_incoming_ack(claim).unwrap();
    let sealed = checked(aead_seal(
        case.kind.keys().ratchet,
        queued.result_nonce().as_bytes(),
        plain,
        &queued_result_aad(case, claim),
    ));
    case.model = replace_blob(&case.model, queued.sealed_result().as_bytes(), &sealed);
    case.reopen();
}

#[test]
fn original_route_is_sealed_and_legacy_result_retries_without_upgrade() {
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, _, _, _, intent) = consumed(kind);
        let queued = checked(queue(&mut case, &intent));
        case.reopen();
        let plain = result_plain(&case, intent.claim);
        assert_eq!(&plain[..8], b"WBGIAQ02");
        assert_eq!(plain.len(), 218);
        let mut route = Vec::new();
        route.extend_from_slice(&intent.route.recipient_device().to_bytes());
        route.extend_from_slice(&intent.route.recipient_prekey());
        route.extend_from_slice(&intent.route.route_epoch().to_be_bytes());
        route.push(intent.route.direction() as u8);
        route.extend_from_slice(&intent.route.expiry().get().to_be_bytes());
        route.extend_from_slice(&intent.route.route_handle().to_bytes());
        route.push(intent.route.lane() as u8);
        assert!(plain[104..] == route, "sealed route fields differ");
        let unchanged = snapshot(&case.model);
        same_queue(&queued, &checked(queue(&mut case, &intent)));
        same_snapshot(&case.model, &unchanged);
        let mut legacy = Zeroizing::new(plain[..104].to_vec());
        legacy[..8].copy_from_slice(b"WBGIAQ01");
        replace_result_plain(&mut case, intent.claim, &legacy);
        let before = snapshot(&case.model);
        same_queue(&queued, &checked(queue(&mut case, &intent)));
        same_snapshot(&case.model, &before);
        assert_eq!(result_plain(&case, intent.claim).len(), 104);
        assert!(restore_queue(&mut case, intent.claim).is_err());
        case.owner.assert_cleared(true);
        same_snapshot(&case.model, &before);
        case.reopen();
        same_queue(&queued, &checked(queue(&mut case, &intent)));
        let mut changed = intent.clone();
        changed.route.route_epoch += 1;
        assert_refused(&mut case, &changed);
        same_snapshot(&case.model, &before);
    }
}

#[test]
fn authenticated_invalid_retained_route_and_framing_refuse_atomically() {
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, _, _, _, intent) = consumed(kind);
        checked(queue(&mut case, &intent));
        let original = snapshot(&case.model);
        let plain = result_plain(&case, intent.claim);
        for fault in 0..7 {
            let mut changed = Zeroizing::new(plain.to_vec());
            match fault {
                0 => changed[7] = b'3',
                1 => changed[168..176].fill(0),
                2 => changed[176] = RouteDirection::Inbound as u8,
                3 => changed[217] = 1,
                4 => {
                    changed.pop();
                }
                5 => changed.push(0),
                _ => changed[104..136].fill(0),
            }
            replace_result_plain(&mut case, intent.claim, &changed);
            assert_refused(&mut case, &intent);
            case.model = checked(decode_snapshot_v1(&original, case.model.profile()));
            case.reopen();
        }
        assert!(checked(queue(&mut case, &intent)).is_duplicate());
    }
}

fn restore_queue_at(
    case: &mut Case,
    expected: StoreAnchor,
    claim: OpaqueStateHandle,
    current: ExpiryBucket,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<OwnedIncomingAckOutcomeV1, Failure> {
    match &mut case.owner {
        Owner::First(owner) => owner
            .restore_queued_ack_v1(&case.model, expected, claim, current, keys)
            .map_err(Failure::First),
        Owner::Recovered(owner) => owner
            .restore_queued_ack_v1(&case.model, expected, claim, current, keys)
            .map_err(Failure::Recovered),
    }
}

fn restore_queue(
    case: &mut Case,
    claim: OpaqueStateHandle,
) -> Result<OwnedIncomingAckOutcomeV1, Failure> {
    let expected = case.model.anchor();
    let keys = case.kind.keys();
    restore_queue_at(
        case,
        expected,
        claim,
        checked(ExpiryBucket::new(800)),
        &keys,
    )
}

#[test]
fn both_owners_restore_exact_queued_ack_after_dropping_original_request() {
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, packet, input, received, intent) = consumed(kind);
        let queued = checked(queue(&mut case, &intent));
        drop((packet, input, received, intent));
        case.reopen();
        let claims: Vec<_> = checked(case.model.queued_ack_claims_after_v1(
            case.model.anchor(),
            None,
            64,
        ))
        .collect();
        assert_eq!(claims.len(), 1);
        let before = snapshot(&case.model);
        let restored = checked(restore_queue(&mut case, claims[0]));
        same_queue(&queued, &restored);
        assert!(restored.is_duplicate());
        assert!(!restored.may_report_local_durable());
        same_snapshot(&case.model, &before);
        case.reopen();
        same_queue(&queued, &checked(restore_queue(&mut case, claims[0])));
        same_snapshot(&case.model, &before);
    }
}

#[test]
fn restored_queue_missing_stale_expired_wrong_keys_and_locked_owner_refuse() {
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, _, _, _, intent) = consumed(kind);
        let before = snapshot(&case.model);
        assert!(restore_queue(&mut case, intent.claim).is_err());
        case.owner.assert_cleared(true);
        same_snapshot(&case.model, &before);
        case.reopen();
        let stale = case.model.anchor();
        let queued = checked(queue(&mut case, &intent));
        let before = snapshot(&case.model);
        for fault in 0..4 {
            case.reopen();
            let keys = kind.keys();
            let wrong = [231; 32];
            let changed_keys = checked(EvidenceStorageKeys::new(
                keys.pickle,
                &wrong,
                keys.content_wrap,
            ));
            let expected = if fault == 0 {
                stale
            } else {
                case.model.anchor()
            };
            let claim = if fault == 1 {
                handle(247)
            } else {
                intent.claim
            };
            let current = if fault == 2 {
                intent.route.expiry()
            } else {
                intent.current
            };
            let selected_keys = if fault == 3 { &changed_keys } else { &keys };
            assert!(restore_queue_at(&mut case, expected, claim, current, selected_keys).is_err());
            case.owner.assert_cleared(true);
            same_snapshot(&case.model, &before);
        }
        case.reopen();
        case.owner.lock();
        assert!(restore_queue(&mut case, intent.claim).is_err());
        case.owner.assert_cleared(false);
        same_snapshot(&case.model, &before);
        case.reopen();
        same_queue(&queued, &checked(restore_queue(&mut case, intent.claim)));
        same_snapshot(&case.model, &before);
    }
}

#[test]
fn restored_queue_authenticates_pending_and_result_without_rewriting_state() {
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, _, _, _, intent) = consumed(kind);
        let queued = checked(queue(&mut case, &intent));
        let original = snapshot(&case.model);
        for result in [false, true] {
            let sealed = if result {
                case.model
                    .queued_incoming_ack(intent.claim)
                    .unwrap()
                    .sealed_result()
            } else {
                case.model
                    .incoming_commit(intent.claim)
                    .unwrap()
                    .pending_ack()
                    .sealed_state()
            };
            let mut changed = sealed.as_bytes().to_vec();
            *changed.last_mut().unwrap() ^= 1;
            case.model = replace_blob(&case.model, sealed.as_bytes(), &changed);
            case.reopen();
            let before = snapshot(&case.model);
            assert!(restore_queue(&mut case, intent.claim).is_err());
            case.owner.assert_cleared(true);
            same_snapshot(&case.model, &before);
            case.model = checked(decode_snapshot_v1(&original, case.model.profile()));
            case.reopen();
        }
        same_queue(&queued, &checked(restore_queue(&mut case, intent.claim)));
        same_snapshot(&case.model, &original);
    }
}

#[test]
fn both_owners_restore_existing_ack_after_owned_content_deletion() {
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, packet, _, received, intent) = consumed(kind);
        let queued = checked(queue(&mut case, &intent));
        let claim = intent.claim;
        let content = received.content_handle();
        delete_incoming(&mut case, &packet, content);
        drop((packet, received, intent));
        case.reopen();
        let before = snapshot(&case.model);
        same_queue(&queued, &checked(restore_queue(&mut case, claim)));
        assert!(!case.model.has_content_material(content));
        same_snapshot(&case.model, &before);
    }
}
