//! Genuine owned-send ciphertext, compared with independent recipient HPKE opening.
use super::*;
use crate::integration_evidence::{retained_inner::open_control, sent_ack_context};
use sha2::{Digest, Sha256};

fn recipient_inner(
    case: &Case,
    submission: &wobbegong_carrier_api::SealedSubmission,
) -> Zeroizing<Vec<u8>> {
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
    let encapsulated =
        <RouteKem as KemTrait>::EncappedKey::from_bytes(&path.encapsulated_key()).unwrap();
    let held = case.peer.owner.unlocked.as_ref().unwrap();
    Zeroizing::new(
        single_shot_open::<RouteAead, RouteKdf, RouteKem>(
            &OpModeR::Base,
            &held.roles.route,
            &encapsulated,
            &route_info(&case.route),
            path.ciphertext(),
            &route_aad(submission.durable_operation_id(), &case.route),
        )
        .unwrap(),
    )
}
fn check_capsule(case: &Case, plan: &Plan, commit: &AtomicDmEvidenceCommit) -> Zeroizing<Vec<u8>> {
    let submission = &commit.submissions()[0];
    let operation = submission.durable_operation_id();
    let opened = open_control(&case.model, operation, &case.kind.keys()).unwrap();
    assert_eq!(&opened[..8], b"WBGOINR1");
    let event =
        sent_ack_context::event_claim(case.owner.manifest().identity_root(), plan.event).unwrap();
    let peer = case.peer.owner.unlocked.as_ref().unwrap();
    let expected = [
        event.as_bytes(),
        operation.as_bytes(),
        commit.canonical_event_digest(),
        case.peer
            .owner
            .manifest()
            .unwrap()
            .identity_root()
            .to_bytes(),
        case.route.recipient_device().to_bytes(),
        peer.roles.olm.curve25519_key().to_bytes(),
    ];
    for (index, value) in expected.iter().enumerate() {
        assert!(
            &opened[8 + 32 * index..8 + 32 * (index + 1)] == value,
            "capsule binding differs"
        );
    }
    let ratchet =
        OpaqueStateHandle::from_opaque_bytes(opened[200..232].try_into().unwrap()).unwrap();
    let prekey =
        OpaqueStateHandle::from_opaque_bytes(opened[232..264].try_into().unwrap()).unwrap();
    let version = u64::from_be_bytes(opened[296..304].try_into().unwrap());
    assert!(case.model.ratchet_version(ratchet).unwrap() >= version);
    assert!(case.model.has_prekey_claim(prekey));
    assert!(
        opened[264..296] == Sha256::digest(submission.ciphertext().as_bytes())[..],
        "original outer digest differs"
    );
    let length = u32::from_be_bytes(opened[304..308].try_into().unwrap()) as usize;
    assert_eq!(opened.len(), 308 + length);
    let independent = recipient_inner(case, submission);
    assert!(
        opened[308..] == independent[..],
        "retained inner differs from actual HPKE plaintext"
    );
    decode_canonical_olm_message_frame_v1(&opened[308..], MAX_OLM_MESSAGE_FRAME_BYTES_V1).unwrap();
    opened
}
#[test]
fn original_inner_is_sealed_once_and_survives_both_owner_restarts() {
    for kind in [Kind::First, Kind::Recovered] {
        let mut case = Case::new(kind, true);
        let mut plan = case.plan(231, "public capsule restart control", true);
        let commit = case.apply(&plan).unwrap();
        let opened = check_capsule(&case, &plan, &commit);
        let operation = commit.submissions()[0].durable_operation_id();
        let capsule = case.model.retained_inner_v1(operation).unwrap().clone();
        case.restart();
        plan.expected = case.model.anchor();
        let before = snapshot(&case.model);
        let retried = case.apply(&plan).unwrap();
        exact_commit(&commit, &retried);
        assert_snapshot_unchanged(&case.model, &before);
        assert_eq!(case.model.retained_inner_v1(operation), Some(&capsule));
        assert!(
            open_control(&case.model, operation, &kind.keys()).unwrap()[..] == opened[..],
            "capsule changed after restart"
        );
        let wrong = EvidenceStorageKeys {
            ratchet: &[0x99; 32],
            ..kind.keys()
        };
        assert!(open_control(&case.model, operation, &wrong).is_err());
        assert_snapshot_unchanged(&case.model, &before);
    }
}
#[test]
fn later_send_keeps_original_capsule_and_uses_fresh_nonce() {
    for kind in [Kind::First, Kind::Recovered] {
        let mut case = Case::new(kind, true);
        let first_plan = case.plan(232, "public first capsule", true);
        let first = case.apply(&first_plan).unwrap();
        let original = check_capsule(&case, &first_plan, &first);
        let first_operation = first.submissions()[0].durable_operation_id();
        let first_capsule = case
            .model
            .retained_inner_v1(first_operation)
            .unwrap()
            .clone();
        case.restart();
        let second_plan = case.plan(233, "public next capsule", false);
        let second = case.apply(&second_plan).unwrap();
        check_capsule(&case, &second_plan, &second);
        let second_capsule = case
            .model
            .retained_inner_v1(second.submissions()[0].durable_operation_id())
            .unwrap();
        assert_ne!(first_capsule.nonce(), second_capsule.nonce());
        case.restart();
        assert!(
            open_control(&case.model, first_operation, &kind.keys()).unwrap()[..] == original[..],
            "old inner changed after another send"
        );
        assert_eq!(
            case.model.retained_inner_v1(first_operation),
            Some(&first_capsule)
        );
    }
}

#[test]
fn tampered_capsule_refuses_exact_retry_without_any_state_change() {
    for kind in [Kind::First, Kind::Recovered] {
        let mut case = Case::new(kind, true);
        let mut plan = case.plan(234, "public capsule tamper control", true);
        let commit = case.apply(&plan).unwrap();
        let operation = commit.submissions()[0].durable_operation_id();
        let capsule = case
            .model
            .retained_inner_v1(operation)
            .unwrap()
            .sealed()
            .as_bytes()
            .to_vec();
        let mut bytes = snapshot(&case.model);
        let positions: Vec<_> = bytes
            .windows(capsule.len())
            .enumerate()
            .filter_map(|(i, b)| (b == capsule).then_some(i))
            .collect();
        assert_eq!(positions.len(), 1);
        // Leave record framing and the claimed nonce intact; only AEAD payload
        // changes. Repository opacity alone cannot authenticate this value.
        bytes[positions[0] + 13] ^= 1;
        case.model =
            wobbegong_secure_repository::decode_snapshot_v1(&bytes, case.model.profile()).unwrap();
        case.restart();
        plan.expected = case.model.anchor();
        case.assert_refused(&plan);
    }
}
