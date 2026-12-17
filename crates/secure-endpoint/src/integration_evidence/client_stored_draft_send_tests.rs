//! Stored routes joined to real model draft signing/ratchets; no native authority.
use super::super::draft_commit::{decrypt, draft};
use super::*;
use crate::integration_evidence::{ClientMessageDraftV1, ClientStoredDraftSendV1};
#[path = "client_stored_draft_bound_tests.rs"]
mod backing;
#[path = "client_dm_commit_evidence_tests.rs"]
mod receipt;

fn retain(case: &mut Case, contact: VerifiedContact, bootstrap: bool) {
    let q = query(case, 800);
    let bytes = issue_with_bootstrap(case, contact, bootstrap);
    accept(case, bytes.as_bytes(), q).unwrap();
}
fn send_at(
    case: &mut Case,
    original: &ClientMessageDraftV1,
    context: &ClientStoredDraftSendV1,
    expected: StoreAnchor,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<AtomicDmEvidenceCommit, SendError> {
    match &mut case.owner {
        Owner::First(owner) => owner
            .prepare_and_commit_stored_draft_v1(&mut case.model, expected, original, context, keys)
            .map_err(SendError::First),
        Owner::Recovered(owner) => owner
            .prepare_and_commit_stored_draft_v1(&mut case.model, expected, original, context, keys)
            .map_err(SendError::Recovered),
    }
}
fn send(
    case: &mut Case,
    original: &ClientMessageDraftV1,
    event: u8,
    now: u64,
) -> Result<AtomicDmEvidenceCommit, SendError> {
    let context = ClientStoredDraftSendV1::new(
        EventId::from_bytes([event; 32]),
        ExpiryBucket::new(now).unwrap(),
    )
    .unwrap();
    send_at(
        case,
        original,
        &context,
        case.model.anchor(),
        &case.kind.keys(),
    )
}

#[test]
fn stored_draft_commits_decrypts_retries_and_reuses_authenticated_ratchets_for_both_roles() {
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, contact) = setup(kind);
        retain(&mut case, contact, true);
        let plan = case.plan(241, "stored é e\u{301}\0 <b>literal</b>", true);
        let original = draft(&case, &plan.body);
        let before = case.model.anchor();
        let first = send(&mut case, &original, 241, 800).unwrap();
        assert_eq!(
            case.model.anchor().generation().get(),
            before.generation().get() + 1
        );
        decrypt(&mut case, &first, &original, &plan);
        assert_eq!(versions(&case.model), [1]);
        case.restart();
        let before = snapshot(&case.model);
        exact_commit(&first, &send(&mut case, &original, 241, 801).unwrap());
        assert_snapshot_unchanged(&case.model, &before);
        // The same authenticated stored bootstrap is still present. Its existence
        // must not spend a second prekey when the original session is restored.
        let plan = case.plan(242, "next stored draft", false);
        let next = draft(&case, &plan.body);
        let second = send(&mut case, &next, 242, 802).unwrap();
        decrypt(&mut case, &second, &next, &plan);
        assert_eq!(versions(&case.model), [2]);
    }
}

#[test]
fn missing_expired_inbound_or_bootstrapless_routes_never_create_a_partial_send() {
    for kind in [Kind::First, Kind::Recovered] {
        for fault in 0..4 {
            let (mut case, contact) = setup(kind);
            if fault == 2 {
                case.route.direction = RouteDirection::Inbound;
            }
            if fault != 0 {
                retain(&mut case, contact, fault != 3);
            }
            let original = draft(&case, "must remain unapplied");
            let before = snapshot(&case.model);
            let now = if fault == 1 { 900 } else { 800 };
            assert!(send(&mut case, &original, 243, now).is_err());
            assert_snapshot_unchanged(&case.model, &before);
            assert_eq!(versions(&case.model).len(), 0);
            case.owner.assert_cleared(true);
        }
    }
}

#[test]
fn stale_foreign_locked_and_wrong_key_inputs_preserve_the_entire_store() {
    for kind in [Kind::First, Kind::Recovered] {
        for fault in 0..4 {
            let (mut case, contact) = setup(kind);
            let old = case.model.anchor();
            retain(&mut case, contact, true);
            let other = Case::new(kind, true);
            let original = draft(if fault == 1 { &other } else { &case }, "original only");
            if fault == 3 {
                case.owner.lock();
            }
            let before = snapshot(&case.model);
            let context = ClientStoredDraftSendV1::new(
                EventId::from_bytes([244; 32]),
                ExpiryBucket::new(800).unwrap(),
            )
            .unwrap();
            let expected = if fault == 0 { old } else { case.model.anchor() };
            let wrong = EvidenceStorageKeys::new(&[91; 32], &[92; 32], &[93; 32]).unwrap();
            let keys = kind.keys();
            assert!(
                send_at(
                    &mut case,
                    &original,
                    &context,
                    expected,
                    if fault == 2 { &wrong } else { &keys }
                )
                .is_err()
            );
            assert_snapshot_unchanged(&case.model, &before);
            assert_eq!(versions(&case.model).len(), 0);
            case.owner.assert_cleared(fault != 3);
        }
    }
}

#[test]
fn latest_stored_route_is_used_but_cannot_rewrite_an_existing_event() {
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, contact) = setup(kind);
        retain(&mut case, contact, true);
        let original = draft(&case, "immutable stored-route send");
        case.route.route_epoch = 2;
        case.route.route_handle = OpaqueRouteHandle::from_bytes([101; 32]);
        retain(&mut case, contact, true);
        let plan = case.plan(245, original.body(), true);
        let committed = send(&mut case, &original, 245, 800).unwrap();
        decrypt(&mut case, &committed, &original, &plan);
        case.route.route_epoch = 3;
        case.route.route_handle = OpaqueRouteHandle::from_bytes([102; 32]);
        retain(&mut case, contact, false);
        let before = snapshot(&case.model);
        assert!(send(&mut case, &original, 245, 801).is_err());
        assert_snapshot_unchanged(&case.model, &before);
        assert_eq!(versions(&case.model), [1]);
        case.restart();
        let plan = case.plan(246, "next route, existing ratchet", false);
        let next = draft(&case, &plan.body);
        let result = send(&mut case, &next, 246, 802).unwrap();
        decrypt(&mut case, &result, &next, &plan);
        assert_eq!(versions(&case.model), [2]);
    }
}

#[test]
fn peer_membership_change_refuses_old_draft_and_missing_new_device_route() {
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, contact) = setup(kind);
        retain(&mut case, contact, true);
        let original = draft(&case, "original peer membership");
        let prior = case
            .model
            .pinned_contact_histories()
            .next()
            .unwrap()
            .history_digest();
        let (_, offer, selection) = target();
        case.peer
            .live(247, "stored-route peer enrollment fixture", true);
        case.peer.export(&offer, &selection);
        let expected = case.model.anchor();
        retain_pinned_contact_history_v2(
            &mut case.model,
            expected,
            verified(&case.peer.owner),
            case.peer.owner.identity_history().unwrap(),
            Some(prior),
            &kind.keys(),
        )
        .unwrap();
        let before = snapshot(&case.model);
        assert!(send(&mut case, &original, 248, 800).is_err());
        assert_snapshot_unchanged(&case.model, &before);
        case.restart();
        case.route.route_epoch = 2;
        // Only the original device has a current route. A fresh draft cannot
        // silently send to that subset of the newly enrolled active membership.
        retain(&mut case, contact, false);
        let fresh = draft(&case, "whole current peer required");
        let before = snapshot(&case.model);
        assert!(send(&mut case, &fresh, 249, 800).is_err());
        assert_snapshot_unchanged(&case.model, &before);
        assert_eq!(versions(&case.model).len(), 0);
    }
}

#[test]
fn stored_draft_context_rejects_zero_and_redacts_event_and_time() {
    let now = ExpiryBucket::new(800).unwrap();
    assert!(ClientStoredDraftSendV1::new(EventId::from_bytes([0; 32]), now).is_err());
    let context = ClientStoredDraftSendV1::new(EventId::from_bytes([241; 32]), now).unwrap();
    assert_eq!(
        format!("{context:?}"),
        "ClientStoredDraftSendV1([redacted])"
    );
}

#[test]
fn corrupt_stored_route_cannot_mutate_draft_event_or_ratchets() {
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, contact) = setup(kind);
        retain(&mut case, contact, true);
        let original = draft(&case, "corrupt route must refuse");
        let mut hash = Sha256::new();
        hash.update(b"wobbegong.stored-route.scope.v1\0");
        hash.update(verified(&case.peer.owner).identity_root().to_bytes());
        hash.update(case.route.recipient_device().to_bytes());
        hash.update(case.owner.manifest().identity_root().to_bytes());
        hash.update(case.owner.device().to_bytes());
        hash.update([0]);
        let scope = OpaqueStateHandle::from_opaque_bytes(hash.finalize().into()).unwrap();
        let sealed = case
            .model
            .stored_route_v1(scope)
            .unwrap()
            .sealed()
            .as_bytes();
        let good = snapshot(&case.model);
        let matches: Vec<_> = good
            .windows(sealed.len())
            .enumerate()
            .filter_map(|(i, b)| (b == sealed).then_some(i))
            .collect();
        assert_eq!(matches.len(), 1);
        let mut corrupt = good;
        corrupt[matches[0] + sealed.len() - 1] ^= 1;
        case.model =
            wobbegong_secure_repository::decode_snapshot_v1(&corrupt, case.model.profile())
                .unwrap();
        case.restart();
        assert!(send(&mut case, &original, 250, 800).is_err());
        assert_snapshot_unchanged(&case.model, &corrupt);
        assert_eq!(versions(&case.model).len(), 0);
        case.owner.assert_cleared(true);
    }
}

#[test]
fn retry_requires_original_authenticated_retention_and_nonregressing_time() {
    for kind in [Kind::First, Kind::Recovered] {
        for fault in 0..3 {
            let (mut case, contact) = setup(kind);
            retain(&mut case, contact, true);
            let original = draft(&case, "original retention survives restart");
            let first = send(&mut case, &original, 251, 800).unwrap();
            if fault != 0 {
                let claim = crate::integration_evidence::sent_ack_context::event_claim(
                    original.conversation().local_identity(),
                    EventId::from_bytes([251; 32]),
                )
                .unwrap();
                let sealed = if fault == 1 {
                    case.model
                        .recovery_catalog_record(first.content_handle())
                        .unwrap()
                        .sealed_metadata()
                        .as_bytes()
                } else {
                    case.model
                        .sent_event_ack_context(claim)
                        .unwrap()
                        .sealed_context()
                        .as_bytes()
                };
                let mut bytes = snapshot(&case.model);
                let matches: Vec<_> = bytes
                    .windows(sealed.len())
                    .enumerate()
                    .filter_map(|(i, b)| (b == sealed).then_some(i))
                    .collect();
                assert_eq!(matches.len(), 1);
                bytes[matches[0] + sealed.len() - 1] ^= 1;
                case.model =
                    wobbegong_secure_repository::decode_snapshot_v1(&bytes, case.model.profile())
                        .unwrap();
            }
            case.restart();
            let before = snapshot(&case.model);
            assert!(
                send(
                    &mut case,
                    &original,
                    251,
                    if fault == 0 { 799 } else { 801 }
                )
                .is_err()
            );
            assert_snapshot_unchanged(&case.model, &before);
            assert_eq!(versions(&case.model), [1]);
            case.owner.assert_cleared(true);
        }
    }
}

#[test]
fn refreshed_route_cannot_outlive_restored_session_prekey() {
    use crate::integration_evidence::owned_dm::{OwnedSender, Preparation};
    for kind in [Kind::First, Kind::Recovered] {
        for (expiry, now, valid) in [
            (1000, 999, true),
            (1001, 999, false),
            (180_800, 800, false),
            (1000, 1000, false),
        ] {
            let (mut case, contact) = setup(kind);
            assert_eq!(case.bundle.expiry.get(), 1000);
            retain(&mut case, contact, true);
            let original = draft(&case, "public initial expiry control");
            send(&mut case, &original, 241, 800).unwrap();
            assert_eq!(versions(&case.model), [1]);
            case.restart();
            case.route.route_epoch = 2;
            case.route.expiry = ExpiryBucket::new(expiry).unwrap();
            retain(&mut case, contact, false);
            case.restart();
            let next = draft(&case, "public refreshed expiry control");
            let context = ClientStoredDraftSendV1::new(
                EventId::from_bytes([242; 32]),
                ExpiryBucket::new(now).unwrap(),
            )
            .unwrap();
            let before = snapshot(&case.model);
            macro_rules! prepare {
                ($owner:expr) => {{
                    let held = $owner.unlocked.as_ref().unwrap();
                    Preparation::StoredDraft {
                        draft: &next,
                        context: &context,
                    }
                    .prepare(
                        &case.model,
                        case.model.anchor(),
                        &case.kind.keys(),
                        &OwnedSender {
                            account: &held.roles.olm,
                            authorization: &held.roles.authorization,
                            history: &held.history,
                            device: held.roles.device,
                        },
                        &held.roles.route,
                    )
                    .map(|_| ())
                }};
            }
            let result = match &case.owner {
                Owner::First(owner) => prepare!(owner),
                Owner::Recovered(owner) => owner.prepare_stored_draft_boundary_for_test(
                    &case.model,
                    case.model.anchor(),
                    &next,
                    &context,
                    &case.kind.keys(),
                ),
            };
            if valid {
                assert_eq!(result, Ok(()));
            } else if now < expiry {
                assert_eq!(result, Err(EndpointError::InvalidExpiry));
            } else {
                assert!(result.is_err());
            }
            assert_snapshot_unchanged(&case.model, &before);
            assert_eq!(versions(&case.model), [1]);
            let committed = send(&mut case, &next, 242, now);
            assert_eq!(committed.is_ok(), valid);
            if valid {
                assert_eq!(versions(&case.model), [2]);
            } else {
                assert_snapshot_unchanged(&case.model, &before);
                case.owner.assert_cleared(true);
            }
        }
    }
}
