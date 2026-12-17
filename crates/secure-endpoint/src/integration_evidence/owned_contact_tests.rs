//! Pure/model contact-intent checks; no native custody or owner authorization permit.

#[path = "client_contact_tests.rs"]
mod candidate_tests;

#[path = "owned_contact_confirmation_tests.rs"]
mod confirmation_tests;

use super::*;
use crate::integration_evidence::device_bound_history::seal_pinned_history_record_v2_for_import;
use crate::integration_evidence::tests::{
    IdentityFixture, identity_fixture, repository, signing, storage_keys,
};
use crate::integration_evidence::{
    FirstDeviceUnlockV1, aead_open, aead_seal, initialize_first_device_v1, sealed_state,
};
use ed25519_dalek::Signer;
use sha2::{Digest, Sha256};
use wobbegong_secure_identity::{
    ContactInvite, DeviceBoundManifestV1, DeviceTransitionV3, TransitionAction,
    device_transition_author_signing_bytes_v3, device_transition_recovery_signing_bytes_v3,
    verify_contact,
};
use wobbegong_secure_identity_wire::device_bound::encode_identity_history_v2;
use wobbegong_secure_identity_wire::{
    DecodeLimits, decode_canonical_identity_history_v1, encode_identity_history_v1,
};
use wobbegong_secure_repository::{
    OpaqueStateHandle, PinnedContactHistoryRecord, RepositoryMutation, StateAeadNonce,
    decode_snapshot_v1, encode_snapshot_v1,
};

struct Peer {
    fixture: IdentityFixture,
    root_seed: u8,
}

impl Peer {
    fn new(seed: u8) -> Self {
        Self {
            fixture: identity_fixture(seed, seed + 1, seed + 2, seed + 10, [seed + 20; 32]),
            root_seed: seed,
        }
    }

    fn verified(&self) -> VerifiedContact {
        let root = self.fixture.manifest.identity_root();
        let material = vec![0x71; 16];
        let mut statement = b"wobbegong.secure-v1.contact-invite\0".to_vec();
        statement.extend_from_slice(&root.to_bytes());
        statement.extend_from_slice(&16_u16.to_be_bytes());
        statement.extend_from_slice(&material);
        let invite = ContactInvite::from_signed_parts(
            root,
            material,
            signing(self.root_seed).sign(&statement).to_bytes(),
        )
        .unwrap();
        verify_contact(root, root.safety_code(), &invite).unwrap()
    }

    fn genesis(&self) -> CanonicalIdentityHistoryV2 {
        encode_identity_history_v2(
            &DeviceBoundManifestV1::from_genesis(&self.fixture.manifest).unwrap(),
            &[],
        )
        .unwrap()
    }

    fn extend(
        &self,
        prior: &CanonicalIdentityHistoryV2,
        action: TransitionAction,
    ) -> CanonicalIdentityHistoryV2 {
        let manifest = prior.current_manifest().manifest();
        let unsigned = DeviceTransitionV3::from_signed_parts(
            manifest.identity_root(),
            manifest.generation() + 1,
            manifest.manifest_hash(),
            self.fixture.device_id,
            action,
            [0; 64],
            [0; 64],
        );
        let recovery = self
            .fixture
            .recovery
            .sign(&device_transition_recovery_signing_bytes_v3(&unsigned))
            .to_bytes();
        let recovery_signed = DeviceTransitionV3::from_signed_parts(
            unsigned.identity_root(),
            unsigned.generation(),
            unsigned.predecessor(),
            unsigned.authorizing_device(),
            unsigned.action().clone(),
            recovery,
            [0; 64],
        );
        let author = self
            .fixture
            .authorization
            .sign(&device_transition_author_signing_bytes_v3(&recovery_signed))
            .to_bytes();
        let signed = DeviceTransitionV3::from_signed_parts(
            unsigned.identity_root(),
            unsigned.generation(),
            unsigned.predecessor(),
            unsigned.authorizing_device(),
            unsigned.action().clone(),
            recovery,
            author,
        );
        let mut transitions = prior.transitions().to_vec();
        transitions.push(signed);
        encode_identity_history_v2(
            &DeviceBoundManifestV1::from_genesis(prior.genesis_manifest()).unwrap(),
            &transitions,
        )
        .unwrap()
    }

    fn enroll(
        &self,
        prior: &CanonicalIdentityHistoryV2,
        added: &Self,
    ) -> CanonicalIdentityHistoryV2 {
        let credential = added
            .fixture
            .manifest
            .device(added.fixture.device_id)
            .unwrap()
            .credential()
            .clone();
        self.extend(prior, TransitionAction::Enroll(Box::new(credential)))
    }
}

fn initialized() -> RepositoryContractModel {
    let mut model = repository();
    let anchor = model.anchor();
    let receipt = initialize_first_device_v1(&mut model, anchor, &storage_keys()).unwrap();
    assert_eq!(receipt.anchor(), model.anchor());
    assert!(!receipt.may_report_local_durable());
    let mut owner = FirstDeviceUnlockV1::locked();
    owner
        .unlock(&model, model.anchor(), Some(&storage_keys()))
        .unwrap();
    assert_eq!(owner.local_device(), Some(receipt.local_device()));
    assert!(owner.identity_history().is_some());
    model
}

fn snapshot(model: &RepositoryContractModel) -> Vec<u8> {
    encode_snapshot_v1(model).unwrap().as_bytes().to_vec()
}

fn reopened(model: &RepositoryContractModel) -> RepositoryContractModel {
    decode_snapshot_v1(&snapshot(model), model.profile()).unwrap()
}

fn pin(
    model: &mut RepositoryContractModel,
    peer: &Peer,
    candidate: &CanonicalIdentityHistoryV2,
    expected: Option<&CanonicalIdentityHistoryV2>,
) -> ContractCommit {
    let request = OwnedContactPinRequestV1::new(peer.verified(), candidate, expected).unwrap();
    let before = snapshot(model);
    let mut prepared = prepare(model, model.anchor(), &request, &storage_keys()).unwrap();
    assert_eq!(snapshot(model), before);
    let transaction = prepared
        .take_transaction()
        .expect("a genuine pin update is required");
    assert!(prepared.take_transaction().is_none());
    let commit = model.transact(transaction).unwrap();
    assert_eq!(
        prepared.finish(Some(commit)).unwrap().contract_commit(),
        Some(commit)
    );
    assert_eq!(
        read(model, model.anchor(), peer.verified(), &storage_keys())
            .unwrap()
            .as_ref(),
        Some(candidate)
    );
    commit
}

fn refuse(
    model: &RepositoryContractModel,
    anchor: StoreAnchor,
    request: &OwnedContactPinRequestV1<'_>,
    keys: &EvidenceStorageKeys<'_>,
    error: EndpointError,
) {
    let before = snapshot(model);
    assert_eq!(prepare(model, anchor, request, keys).err(), Some(error));
    assert_eq!(snapshot(model), before);
}

fn install_record(model: &mut RepositoryContractModel, record: PinnedContactHistoryRecord) {
    // Corrupt/legacy opaque record fixtures are not accepted contact authority.
    let transaction = RepositoryTransaction::new_canonical(
        model.profile(),
        model.anchor(),
        vec![
            RepositoryMutation::ClaimStateAeadNonce(record.history_nonce()),
            RepositoryMutation::PutPinnedContactHistory {
                expected_history_digest: None,
                record,
            },
        ],
    )
    .unwrap();
    model.transact(transaction).unwrap();
}

#[cfg(all(target_os = "linux", feature = "native-device-recovery-quic-evidence"))]
#[test]
fn foreign_private_revocation_notice_refuses_without_receipt_or_mutation() {
    use hpke::{Deserializable, Serializable, kem::Kem as KemTrait};
    use wobbegong_carrier_api::OpaqueRouteHandle;

    let mut model = initialized();
    let pinned = Peer::new(1);
    pin(&mut model, &pinned, &pinned.genesis(), None);

    let foreign = Peer::new(5);
    let lost = Peer::new(9);
    let enrolled = foreign.enroll(&foreign.genesis(), &lost);
    let revoked = foreign.extend(&enrolled, TransitionAction::Revoke(lost.fixture.device_id));

    let route_key = <RouteKem as KemTrait>::PrivateKey::from_bytes(&[83; 32]).unwrap();
    let route_prekey: [u8; 32] = RouteKem::sk_to_pk(&route_key)
        .to_bytes()
        .try_into()
        .unwrap();
    let recipient = identity_fixture(61, 62, 63, 71, route_prekey);
    let recipient_history = encode_identity_history_v2(
        &DeviceBoundManifestV1::from_genesis(&recipient.manifest).unwrap(),
        &[],
    )
    .unwrap();
    let notice = crate::integration_evidence::contact_revocation::seal(
        &revoked,
        lost.fixture.device_id,
        crate::integration_evidence::contact_revocation::Participant::new(
            &recipient_history,
            recipient.device_id,
        ),
        Some(foreign.fixture.device_id),
    )
    .unwrap();
    let opened = crate::integration_evidence::contact_revocation::open(
        &notice,
        crate::integration_evidence::contact_revocation::Participant::new(
            &recipient_history,
            recipient.device_id,
        ),
        &route_key,
    )
    .unwrap();
    assert_eq!(
        opened.history.current_manifest().manifest().identity_root(),
        foreign.fixture.manifest.identity_root()
    );
    assert_eq!(opened.reply_to, Some(foreign.fixture.device_id));
    let inbound = OpaqueRouteHandle::from_opaque_bytes([101; 32]).unwrap();
    let frames = crate::integration_evidence::owned_revocation_path::wrap_notice_for_test(
        &notice,
        recipient.device_id,
        route_prekey,
        inbound,
        120_000,
    )
    .unwrap();
    let path = crate::integration_evidence::ContactRevocationPathV1::new(
        pinned.fixture.manifest.identity_root(),
        pinned.fixture.device_id,
        inbound,
        OpaqueRouteHandle::from_opaque_bytes([102; 32]).unwrap(),
    )
    .unwrap();
    let before = snapshot(&model);
    let mut prepared = crate::integration_evidence::owned_revocation_path::prepare(
        &model,
        model.anchor(),
        crate::integration_evidence::ContactRevocationPathRequestV1::Apply {
            path,
            frames: &frames,
            now_ms: 60_000,
        },
        ContactOwner {
            history: &recipient_history,
            device: recipient.device_id,
            route_key: &route_key,
            authorization: &recipient.authorization,
        },
        &storage_keys(),
    )
    .unwrap();
    assert!(prepared.take_transaction().is_none());
    let ContactOperationResult::PrivateRevocationPath(result) = prepared.finish(None).unwrap()
    else {
        panic!("expected private revocation result");
    };
    assert!(matches!(
        *result,
        crate::integration_evidence::ContactRevocationPathResultV1::Refused
    ));
    assert_eq!(snapshot(&model), before);

    let unpinned_path = crate::integration_evidence::ContactRevocationPathV1::new(
        foreign.fixture.manifest.identity_root(),
        foreign.fixture.device_id,
        inbound,
        OpaqueRouteHandle::from_opaque_bytes([102; 32]).unwrap(),
    )
    .unwrap();
    assert_eq!(
        crate::integration_evidence::owned_revocation_path::prepare(
            &model,
            model.anchor(),
            crate::integration_evidence::ContactRevocationPathRequestV1::Apply {
                path: unpinned_path,
                frames: &frames,
                now_ms: 60_000,
            },
            ContactOwner {
                history: &recipient_history,
                device: recipient.device_id,
                route_key: &route_key,
                authorization: &recipient.authorization,
            },
            &storage_keys(),
        )
        .err(),
        Some(EndpointError::RecoveryUnavailable)
    );
    assert_eq!(snapshot(&model), before);
}

#[test]
fn genuine_local_state_has_authenticated_optional_absence_without_mutation() {
    let model = initialized();
    let peer = Peer::new(1);
    let before = snapshot(&model);
    assert_eq!(
        read(&model, model.anchor(), peer.verified(), &storage_keys()).unwrap(),
        None
    );
    assert_eq!(snapshot(&model), before);
    let empty = repository();
    assert!(read(&empty, empty.anchor(), peer.verified(), &storage_keys()).is_err());
    let candidate = peer.genesis();
    let request = OwnedContactPinRequestV1::new(peer.verified(), &candidate, None).unwrap();
    assert!(prepare(&empty, empty.anchor(), &request, &storage_keys()).is_err());
    assert!(prepare(&model, model.anchor(), &request, &storage_keys()).is_ok());
}

#[test]
fn preparation_is_deferred_and_finish_requires_extraction_and_commit_parity() {
    let mut model = initialized();
    let peer = Peer::new(1);
    let candidate = peer.genesis();
    let request = OwnedContactPinRequestV1::new(peer.verified(), &candidate, None).unwrap();
    let before = snapshot(&model);
    let prepared = prepare(&model, model.anchor(), &request, &storage_keys()).unwrap();
    assert_eq!(
        prepared.finish(None).err(),
        Some(EndpointError::RepositoryCommitFailure)
    );
    let mut prepared = prepare(&model, model.anchor(), &request, &storage_keys()).unwrap();
    let transaction = prepared.take_transaction().unwrap();
    assert!(prepared.take_transaction().is_none());
    drop(transaction);
    assert_eq!(
        prepared.finish(None).err(),
        Some(EndpointError::RepositoryCommitFailure)
    );
    assert_eq!(snapshot(&model), before);
    let mut control = reopened(&model);
    let control_commit = pin(&mut control, &peer, &candidate, None);
    let unextracted = prepare(&model, model.anchor(), &request, &storage_keys()).unwrap();
    assert_eq!(
        unextracted.finish(Some(control_commit)).err(),
        Some(EndpointError::RepositoryCommitFailure)
    );
    assert_eq!(snapshot(&model), before);
    let commit = pin(&mut model, &peer, &candidate, None);
    let unchanged = prepare(&model, model.anchor(), &request, &storage_keys()).unwrap();
    assert_eq!(
        unchanged.finish(Some(commit)).err(),
        Some(EndpointError::RepositoryCommitFailure)
    );
    let mut unchanged = prepare(&model, model.anchor(), &request, &storage_keys()).unwrap();
    assert!(unchanged.take_transaction().is_none());
    assert!(unchanged.finish(None).unwrap().contract_commit().is_none());
}

#[test]
#[cfg(feature = "native-linux-integration-evidence")]
fn queued_contact_intent_owns_only_the_exact_signed_histories_after_caller_drop() {
    let (queued, contact, expected_bytes, candidate_bytes) = {
        let peer = Peer::new(1);
        let added = Peer::new(31);
        let expected = peer.genesis();
        let candidate = peer.enroll(&expected, &added);
        let contact = peer.verified();
        let request = OwnedContactPinRequestV1::new(contact, &candidate, Some(&expected)).unwrap();
        (
            QueuedContactPin::copy_request(&request),
            contact,
            expected.as_bytes().to_vec(),
            candidate.as_bytes().to_vec(),
        )
    };
    let borrowed = queued.borrow();
    assert_eq!(borrowed.contact.identity_root(), contact.identity_root());
    assert_eq!(borrowed.candidate.as_bytes(), candidate_bytes);
    assert_eq!(borrowed.expected.unwrap().as_bytes(), expected_bytes);
    assert!(
        OwnedContactPinRequestV1::new(borrowed.contact, borrowed.candidate, borrowed.expected,)
            .is_ok()
    );
}

#[test]
fn intervening_commit_rejects_the_prepared_pin_without_overwriting_newer_state() {
    let mut model = initialized();
    let peer = Peer::new(1);
    let candidate = peer.genesis();
    let request = OwnedContactPinRequestV1::new(peer.verified(), &candidate, None).unwrap();
    let mut prepared = prepare(&model, model.anchor(), &request, &storage_keys()).unwrap();
    let unrelated = Peer::new(31);
    pin(&mut model, &unrelated, &unrelated.genesis(), None);
    let newer = snapshot(&model);
    assert_eq!(
        model.transact(prepared.take_transaction().unwrap()),
        Err(wobbegong_secure_repository::RepositoryError::StaleGeneration)
    );
    assert_eq!(snapshot(&model), newer);
    assert!(
        read(&model, model.anchor(), peer.verified(), &storage_keys())
            .unwrap()
            .is_none()
    );
    assert!(prepared.finish(None).is_err());
    // A newly authenticated intent still succeeds against the current anchor.
    pin(&mut model, &peer, &candidate, None);
    assert_eq!(
        read(
            &model,
            model.anchor(),
            unrelated.verified(),
            &storage_keys()
        )
        .unwrap(),
        Some(unrelated.genesis())
    );
}

#[test]
fn exact_retry_after_unrelated_commit_and_restart_has_no_fabricated_receipt() {
    let mut model = initialized();
    let peer = Peer::new(1);
    let added = Peer::new(31);
    let predecessor = peer.genesis();
    let candidate = peer.enroll(&predecessor, &added);
    let original = pin(&mut model, &peer, &candidate, None);
    let unrelated = Peer::new(61);
    pin(&mut model, &unrelated, &unrelated.genesis(), None);
    assert_ne!(model.anchor(), original.anchor());
    let model = reopened(&model);
    let before = snapshot(&model);
    for expected in [None, Some(&predecessor), Some(&candidate)] {
        let request = OwnedContactPinRequestV1::new(peer.verified(), &candidate, expected).unwrap();
        let mut prepared = prepare(&model, model.anchor(), &request, &storage_keys()).unwrap();
        assert!(prepared.take_transaction().is_none());
        assert!(prepared.finish(None).unwrap().contract_commit().is_none());
        assert_eq!(snapshot(&model), before);
    }
}

#[test]
fn constructor_refuses_wrong_root_and_authentic_future_or_fork_predecessors() {
    let peer = Peer::new(1);
    let added = Peer::new(31);
    let other = Peer::new(61);
    let genesis = peer.genesis();
    let current = peer.enroll(&genesis, &added);
    let future = peer.enroll(&current, &other);
    let fork = peer.enroll(&genesis, &other);
    assert_ne!(fork, current);
    assert_eq!(fork.genesis_manifest(), current.genesis_manifest());
    assert!(OwnedContactPinRequestV1::new(other.verified(), &current, None).is_err());
    for expected in [&future, &fork, &other.genesis()] {
        assert!(matches!(
            OwnedContactPinRequestV1::new(peer.verified(), &current, Some(expected)),
            Err(EndpointError::AuthorizationRejected)
        ));
    }
    assert!(OwnedContactPinRequestV1::new(peer.verified(), &current, Some(&genesis)).is_ok());
    assert!(OwnedContactPinRequestV1::new(peer.verified(), &future, Some(&current)).is_ok());
}

#[test]
fn writes_require_the_exact_current_history_and_preserve_stale_cas_controls() {
    let mut model = initialized();
    let peer = Peer::new(1);
    let added = Peer::new(31);
    let other = Peer::new(61);
    let genesis = peer.genesis();
    let next = peer.enroll(&genesis, &added);
    let later = peer.enroll(&next, &other);
    let absent_expected =
        OwnedContactPinRequestV1::new(peer.verified(), &next, Some(&genesis)).unwrap();
    refuse(
        &model,
        model.anchor(),
        &absent_expected,
        &storage_keys(),
        EndpointError::AuthorizationRollback,
    );
    pin(&mut model, &peer, &genesis, None);
    let no_expected = OwnedContactPinRequestV1::new(peer.verified(), &next, None).unwrap();
    refuse(
        &model,
        model.anchor(),
        &no_expected,
        &storage_keys(),
        EndpointError::AuthorizationRollback,
    );
    pin(&mut model, &peer, &next, Some(&genesis));
    let stale = OwnedContactPinRequestV1::new(peer.verified(), &later, Some(&genesis)).unwrap();
    refuse(
        &model,
        model.anchor(),
        &stale,
        &storage_keys(),
        EndpointError::AuthorizationRollback,
    );
    pin(&mut model, &peer, &later, Some(&next));
}

#[test]
fn valid_rollback_fork_and_longer_nonprefix_candidates_never_replace_the_pin() {
    let mut model = initialized();
    let peer = Peer::new(1);
    let added = Peer::new(31);
    let other = Peer::new(61);
    let genesis = peer.genesis();
    let current = peer.enroll(&genesis, &added);
    let fork = peer.enroll(&genesis, &other);
    let longer_fork = peer.enroll(&fork, &added);
    pin(&mut model, &peer, &current, None);
    for (candidate, expected) in [
        (&genesis, None),
        (&fork, Some(&genesis)),
        (&longer_fork, Some(&fork)),
    ] {
        let request = OwnedContactPinRequestV1::new(peer.verified(), candidate, expected).unwrap();
        refuse(
            &model,
            model.anchor(),
            &request,
            &storage_keys(),
            EndpointError::AuthorizationRollback,
        );
        assert_eq!(
            read(&model, model.anchor(), peer.verified(), &storage_keys()).unwrap(),
            Some(current.clone())
        );
    }
    let valid_extension = peer.enroll(&current, &other);
    pin(&mut model, &peer, &valid_extension, Some(&current));
}

#[test]
fn exact_candidate_does_not_bypass_anchor_or_storage_authentication() {
    let mut model = initialized();
    let peer = Peer::new(1);
    let candidate = peer.genesis();
    let stale = model.anchor();
    pin(&mut model, &peer, &candidate, None);
    let request = OwnedContactPinRequestV1::new(peer.verified(), &candidate, None).unwrap();
    refuse(
        &model,
        stale,
        &request,
        &storage_keys(),
        EndpointError::RepositoryCommitFailure,
    );
    assert!(read(&model, stale, peer.verified(), &storage_keys()).is_err());
    let wrong = EvidenceStorageKeys::new(&[81; 32], &[82; 32], &[83; 32]).unwrap();
    let before = snapshot(&model);
    assert!(prepare(&model, model.anchor(), &request, &wrong).is_err());
    assert!(read(&model, model.anchor(), peer.verified(), &wrong).is_err());
    assert_eq!(snapshot(&model), before);
    assert!(
        prepare(&model, model.anchor(), &request, &storage_keys())
            .unwrap()
            .finish(None)
            .unwrap()
            .contract_commit()
            .is_none()
    );
}

#[test]
fn present_tampered_pin_refuses_read_and_exact_retry_instead_of_becoming_absent() {
    let pristine = initialized();
    let peer = Peer::new(1);
    let candidate = peer.genesis();
    let record = seal_pinned_history_record_v2_for_import(&candidate, &storage_keys()).unwrap();
    let mut bytes = record.sealed_history().as_bytes().to_vec();
    *bytes.last_mut().unwrap() ^= 1;
    let corrupt = PinnedContactHistoryRecord::new(
        record.contact_identity_commitment(),
        record.current_generation(),
        record.current_manifest_digest(),
        record.history_digest(),
        sealed_state(&bytes).unwrap(),
        record.history_nonce(),
    )
    .unwrap();
    let mut model = reopened(&pristine);
    install_record(&mut model, corrupt);
    let before = snapshot(&model);
    assert!(read(&model, model.anchor(), peer.verified(), &storage_keys()).is_err());
    for expected in [None, Some(&candidate)] {
        let request = OwnedContactPinRequestV1::new(peer.verified(), &candidate, expected).unwrap();
        assert!(prepare(&model, model.anchor(), &request, &storage_keys()).is_err());
        assert_eq!(snapshot(&model), before);
    }
    let mut control = reopened(&pristine);
    install_record(&mut control, record);
    let request = OwnedContactPinRequestV1::new(peer.verified(), &candidate, None).unwrap();
    assert!(
        prepare(&control, control.anchor(), &request, &storage_keys())
            .unwrap()
            .finish(None)
            .unwrap()
            .contract_commit()
            .is_none()
    );
}

#[test]
fn authentic_legacy_pin_is_not_absence_or_a_strong_exact_retry() {
    let pristine = initialized();
    let peer = Peer::new(1);
    let candidate = peer.genesis();
    let legacy = encode_identity_history_v1(&peer.fixture.manifest, &[]).unwrap();
    assert_eq!(
        decode_canonical_identity_history_v1(legacy.as_bytes(), DecodeLimits::default()).unwrap(),
        legacy
    );
    assert_eq!(
        legacy.current_manifest().manifest_hash(),
        candidate.current_manifest().manifest().manifest_hash()
    );
    let identity = identity_commitment(peer.verified().identity_root()).unwrap();
    let manifest =
        OpaqueStateHandle::from_opaque_bytes(peer.fixture.manifest.manifest_hash().to_bytes())
            .unwrap();
    let digest =
        OpaqueStateHandle::from_opaque_bytes(Sha256::digest(legacy.as_bytes()).into()).unwrap();
    let nonce = StateAeadNonce::from_opaque_bytes([211; 12]).unwrap();
    let mut aad = b"wobbegong.secure-v1.recovery-contact-history\0".to_vec();
    aad.extend_from_slice(&identity.as_bytes());
    aad.extend_from_slice(&1_u64.to_be_bytes());
    aad.extend_from_slice(&manifest.as_bytes());
    aad.extend_from_slice(&digest.as_bytes());
    let sealed = sealed_state(
        &aead_seal(
            storage_keys().ratchet,
            nonce.as_bytes(),
            legacy.as_bytes(),
            &aad,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        aead_open(storage_keys().ratchet, sealed.as_bytes(), &aad).unwrap(),
        legacy.as_bytes()
    );
    let record =
        PinnedContactHistoryRecord::new(identity, 1, manifest, digest, sealed, nonce).unwrap();
    let mut model = reopened(&pristine);
    install_record(&mut model, record);
    let before = snapshot(&model);
    assert!(read(&model, model.anchor(), peer.verified(), &storage_keys()).is_err());
    for expected in [None, Some(&candidate)] {
        let request = OwnedContactPinRequestV1::new(peer.verified(), &candidate, expected).unwrap();
        assert!(prepare(&model, model.anchor(), &request, &storage_keys()).is_err());
        assert_eq!(snapshot(&model), before);
    }
    let mut control = reopened(&pristine);
    pin(&mut control, &peer, &candidate, None);
}
