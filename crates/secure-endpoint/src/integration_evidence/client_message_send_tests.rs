//! Real model signing/encryption/atomic commit with controlled delivery inputs.
//! No native custody, authenticated route source, GUI admission or carrier sending.
use super::*;
use crate::integration_evidence::{
    ClientMessageDraftRequestV1, ClientMessageDraftV1, client_conversation, client_message_draft,
};

pub(super) fn draft(case: &Case, body: &str) -> ClientMessageDraftV1 {
    let history = match &case.owner {
        Owner::First(owner) => owner.identity_history().unwrap(),
        Owner::Recovered(owner) => owner.identity_history().unwrap(),
    };
    let context = client_conversation::resolve(
        &case.model,
        case.model.anchor(),
        history,
        case.owner.device(),
        verified(&case.peer.owner),
        &case.kind.keys(),
    )
    .unwrap();
    client_message_draft::prepare(
        &case.model,
        case.model.anchor(),
        history,
        case.owner.device(),
        ClientMessageDraftRequestV1::new(&context, body).unwrap(),
        &case.kind.keys(),
    )
    .unwrap()
}
fn request<'a>(case: &Case, draft: &ClientMessageDraftV1, plan: &'a Plan) -> OwnedDmRequestV1<'a> {
    OwnedDmRequestV1::new(
        draft.conversation().conversation_id(),
        plan.event,
        plan.generation,
        &plan.body,
        verified(&case.peer.owner),
        ExpiryBucket::new(800).unwrap(),
        &plan.routes,
        &plan.bootstrap,
        800,
    )
    .unwrap()
}
fn commit(
    case: &mut Case,
    draft: &ClientMessageDraftV1,
    request: &OwnedDmRequestV1<'_>,
    expected: StoreAnchor,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<AtomicDmEvidenceCommit, SendError> {
    match &mut case.owner {
        Owner::First(owner) => owner
            .prepare_and_commit_draft_v1(&mut case.model, expected, draft, request, keys)
            .map_err(SendError::First),
        Owner::Recovered(owner) => owner
            .prepare_and_commit_draft_v1(&mut case.model, expected, draft, request, keys)
            .map_err(SendError::Recovered),
    }
}
fn apply(
    case: &mut Case,
    draft: &ClientMessageDraftV1,
    plan: &Plan,
) -> Result<AtomicDmEvidenceCommit, SendError> {
    let request = request(case, draft, plan);
    commit(case, draft, &request, plan.expected, &case.kind.keys())
}

pub(super) fn decrypt(
    case: &mut Case,
    result: &AtomicDmEvidenceCommit,
    draft: &ClientMessageDraftV1,
    plan: &Plan,
) {
    assert_eq!(result.submissions().len(), 1);
    assert!(!result.may_report_local_durable());
    assert_eq!(result.contract_commit().anchor(), case.model.anchor());
    let submission = &result.submissions()[0];
    let carrier = decode_canonical_v1(
        submission.ciphertext().as_bytes(),
        CarrierDecodeLimits::default(),
    )
    .unwrap();
    let path = decode_canonical_path_hpke_frame_v1(
        carrier.envelope().exact_canonical_ciphertext_bytes(),
        MAX_PATH_HPKE_FRAME_BYTES_V1,
    )
    .unwrap();
    let enc = <RouteKem as KemTrait>::EncappedKey::from_bytes(&path.encapsulated_key()).unwrap();
    let held = case.peer.owner.unlocked.as_mut().unwrap();
    let inner = Zeroizing::new(
        single_shot_open::<RouteAead, RouteKdf, RouteKem>(
            &OpModeR::Base,
            &held.roles.route,
            &enc,
            &route_info(&case.route),
            path.ciphertext(),
            &route_aad(submission.durable_operation_id(), &case.route),
        )
        .unwrap(),
    );
    let frame =
        decode_canonical_olm_message_frame_v1(&inner, MAX_OLM_MESSAGE_FRAME_BYTES_V1).unwrap();
    let message = OlmMessage::from_parts(frame.message_type(), frame.native_bytes()).unwrap();
    let plaintext = if let Some(session) = &mut case.inbound {
        session.decrypt(&message).unwrap()
    } else {
        let OlmMessage::PreKey(prekey) = message else {
            panic!("initial prekey message");
        };
        let sender = case.owner.manifest().device(case.owner.device()).unwrap();
        let inbound = held
            .roles
            .olm
            .create_inbound_session(
                SessionConfig::version_1(),
                Curve25519PublicKey::from_bytes(sender.credential().keys().olm_curve25519()),
                &prekey,
            )
            .unwrap();
        case.inbound = Some(inbound.session);
        inbound.plaintext
    };
    let plaintext = Zeroizing::new(plaintext);
    let event = decode_canonical_dm_text_v1(&plaintext, DmTextDecodeLimits::default())
        .unwrap()
        .to_event();
    assert_eq!(
        event.conversation_id,
        draft.conversation().conversation_id()
    );
    assert_eq!(event.event_id, plan.event);
    assert_eq!(event.author_identity, draft.conversation().local_identity());
    assert_eq!(event.author_device, case.owner.device());
    assert_eq!(
        event.author_manifest_generation,
        draft.author_manifest_generation()
    );
    assert_eq!(event.body(), draft.body());
    let statement = dm_text_authorization_statement(
        event.conversation_id,
        event.event_id,
        event.author_identity,
        event.author_device,
        event.author_manifest_generation,
        event.body(),
    )
    .unwrap();
    verify_device_authorization(
        case.owner.manifest(),
        case.owner.device(),
        &statement,
        event.authorization_signature,
    )
    .unwrap();
    let digest: [u8; 32] = Sha256::digest(&plaintext).into();
    assert_eq!(digest, result.canonical_event_digest());
}

#[test]
fn exact_draft_commits_decrypts_reopens_and_retries_for_both_roles() {
    for kind in [Kind::First, Kind::Recovered] {
        let mut case = Case::new(kind, true);
        let mut plan = case.plan(231, "é e\u{301}\0 <b>immutable draft</b>", true);
        let original = draft(&case, &plan.body);
        let before = case.model.anchor();
        let first = apply(&mut case, &original, &plan).unwrap();
        assert_eq!(
            case.model.anchor().generation().get(),
            before.generation().get() + 1
        );
        decrypt(&mut case, &first, &original, &plan);
        assert_eq!(versions(&case.model), [1]);
        case.restart();
        plan.expected = case.model.anchor();
        plan.bootstrap.clear();
        let before = snapshot(&case.model);
        exact_commit(&first, &apply(&mut case, &original, &plan).unwrap());
        assert_snapshot_unchanged(&case.model, &before);
        let plan = case.plan(232, "next original draft", false);
        let next = draft(&case, &plan.body);
        let result = apply(&mut case, &next, &plan).unwrap();
        decrypt(&mut case, &result, &next, &plan);
        assert_eq!(versions(&case.model), [2]);
    }
}

#[test]
fn changed_body_conversation_generation_or_peer_refuses_before_any_commit() {
    for kind in [Kind::First, Kind::Recovered] {
        for fault in 0..4 {
            let mut case = Case::new(kind, true);
            let mut plan = case.plan(233, "original intent", true);
            let original = draft(&case, &plan.body);
            let stranger = Source::new();
            if fault == 0 {
                plan.body.push('!');
            }
            if fault == 2 {
                plan.generation += 1;
            }
            let request = OwnedDmRequestV1::new(
                if fault == 1 {
                    ConversationId::from_bytes([44; 32])
                } else {
                    original.conversation().conversation_id()
                },
                plan.event,
                plan.generation,
                &plan.body,
                verified(if fault == 3 {
                    &stranger.owner
                } else {
                    &case.peer.owner
                }),
                ExpiryBucket::new(800).unwrap(),
                &plan.routes,
                &plan.bootstrap,
                800,
            )
            .unwrap();
            let before = snapshot(&case.model);
            assert!(commit(&mut case, &original, &request, plan.expected, &kind.keys()).is_err());
            assert_snapshot_unchanged(&case.model, &before);
            assert_eq!(versions(&case.model).len(), 0);
            case.owner.assert_cleared(true);
        }
    }
}

#[test]
fn foreign_draft_wrong_anchor_and_wrong_wrapping_keys_cannot_authorize_mutation() {
    for kind in [Kind::First, Kind::Recovered] {
        for fault in 0..3 {
            let mut case = Case::new(kind, true);
            let plan = case.plan(234, "fixed original", true);
            let other = Case::new(Kind::First, true);
            let original = draft(if fault == 0 { &other } else { &case }, &plan.body);
            let request = request(&case, &original, &plan);
            let before = snapshot(&case.model);
            let wrong_keys = EvidenceStorageKeys::new(&[7; 32], &[8; 32], &[9; 32]).unwrap();
            let correct_keys = kind.keys();
            assert!(
                commit(
                    &mut case,
                    &original,
                    &request,
                    if fault == 1 {
                        other.model.anchor()
                    } else {
                        plan.expected
                    },
                    if fault == 2 {
                        &wrong_keys
                    } else {
                        &correct_keys
                    }
                )
                .is_err()
            );
            assert_snapshot_unchanged(&case.model, &before);
            case.owner.assert_cleared(true);
        }
    }
}

#[test]
fn authenticated_author_enrollment_invalidates_the_preview_even_for_retained_retry() {
    let mut case = Case::new(Kind::First, true);
    let mut plan = case.plan(235, "original generation", true);
    let original = draft(&case, &plan.body);
    let first = apply(&mut case, &original, &plan).unwrap();
    decrypt(&mut case, &first, &original, &plan);
    let mut source = Source::restored(&case.model);
    source.live(236, "enrollment input", true);
    let (_, offer, selection) = target();
    source.export(&offer, &selection);
    case.model = source.repository;
    plan.expected = case.model.anchor();
    plan.bootstrap.clear();
    let before = snapshot(&case.model);
    let versions_before = versions(&case.model);
    assert!(apply(&mut case, &original, &plan).is_err());
    assert_snapshot_unchanged(&case.model, &before);
    assert_eq!(versions(&case.model), versions_before);
    case.owner.assert_cleared(true);
    // The independent existing exact-retry API retains its established historical
    // semantics; a fresh GUI preview is not a reconciliation receipt.
}

#[test]
fn authenticated_peer_enrollment_invalidates_the_original_preview() {
    for kind in [Kind::First, Kind::Recovered] {
        let mut case = Case::new(kind, true);
        let mut plan = case.plan(237, "original peer", true);
        let original = draft(&case, &plan.body);
        let prior = case
            .model
            .pinned_contact_histories()
            .next()
            .unwrap()
            .history_digest();
        case.peer.live(238, "peer enrollment input", true);
        let (_, offer, selection) = target();
        case.peer.export(&offer, &selection);
        let anchor = case.model.anchor();
        retain_pinned_contact_history_v2(
            &mut case.model,
            anchor,
            verified(&case.peer.owner),
            case.peer.owner.identity_history().unwrap(),
            Some(prior),
            &kind.keys(),
        )
        .unwrap();
        plan.expected = case.model.anchor();
        let before = snapshot(&case.model);
        assert!(apply(&mut case, &original, &plan).is_err());
        assert_snapshot_unchanged(&case.model, &before);
        case.owner.assert_cleared(true);
    }
}

#[test]
fn matching_draft_cannot_bypass_prekey_authentication_or_locked_custody() {
    for kind in [Kind::First, Kind::Recovered] {
        for locked in [false, true] {
            let mut case = Case::new(kind, true);
            let mut plan = case.plan(239, "matching original", true);
            let original = draft(&case, &plan.body);
            if locked {
                case.owner.lock();
            } else {
                plan.bootstrap[0].authorization_signature[0] ^= 1;
            }
            let before = snapshot(&case.model);
            assert!(apply(&mut case, &original, &plan).is_err());
            assert_snapshot_unchanged(&case.model, &before);
            case.owner.assert_cleared(!locked);
        }
    }
}
