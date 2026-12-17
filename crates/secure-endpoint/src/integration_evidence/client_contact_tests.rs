//! Comparison preparation never pins, mutates or supplies human verification.
use super::*;
use crate::integration_evidence::{
    ClientContactCandidateV1, ClientContactComparisonV1, MAX_CONTACT_INVITE_BYTES_V1,
    client_contact, encode_canonical_contact_invite_v1,
};
use wobbegong_secure_identity::{ExpiringContactInviteV1, InviteDirectionV1};
use wobbegong_secure_identity_wire::device_bound::MAX_IDENTITY_HISTORY_BYTES_V2;

#[cfg(feature = "native-linux-core-unlock-composition-evidence")]
#[test]
fn comparison_backing_counts_simultaneous_native_decode_and_retained_candidate() {
    let bound = client_contact::backing::retained_and_parser_bound();
    // The fixed adapter additionally checks its actual concrete future/wrappers.
    // This catches type growth that would consume their minimum metadata room.
    assert!(bound > 5 * MAX_IDENTITY_HISTORY_BYTES_V2);
    assert!(bound + 8 * 1024 < 752 * 1024);
}

fn invite(peer: &Peer, expiry: u64, direction: InviteDirectionV1) -> Vec<u8> {
    let root = peer.fixture.manifest.identity_root();
    let material = [0x71; 32];
    let mut bytes = b"wobbegong.secure-v1.expiring-contact-invite\0".to_vec();
    bytes.extend_from_slice(&[0, 6, 0, 4]);
    bytes.extend_from_slice(&root.to_bytes());
    bytes.extend_from_slice(&material);
    bytes.extend_from_slice(&expiry.to_be_bytes());
    bytes.push(direction.wire_value());
    let signed = ExpiringContactInviteV1::from_signed_parts(
        root,
        material,
        expiry,
        direction,
        signing(peer.root_seed).sign(&bytes).to_bytes(),
    )
    .unwrap();
    encode_canonical_contact_invite_v1(&signed)
        .as_bytes()
        .to_vec()
}

fn candidate(peer: &Peer, history: &CanonicalIdentityHistoryV2) -> ClientContactCandidateV1 {
    ClientContactCandidateV1::from_canonical(
        &invite(peer, 900, InviteDirectionV1::Offer),
        history.as_bytes(),
    )
    .unwrap()
}

fn inspect(
    model: &RepositoryContractModel,
    value: ClientContactCandidateV1,
) -> Result<ClientContactComparisonV1, EndpointError> {
    client_contact::inspect(
        model,
        model.anchor(),
        &value,
        InviteDirectionV1::Offer,
        800,
        &storage_keys(),
    )
    .map(|current| ClientContactComparisonV1::from_current(value, current))
}

#[test]
fn complete_candidate_preserves_exact_inputs_and_does_not_mutate_or_verify_contact() {
    let model = initialized();
    let before = snapshot(&model);
    let peer = Peer::new(61);
    let genesis = peer.genesis();
    let bytes = invite(&peer, 900, InviteDirectionV1::Offer);
    let value = ClientContactCandidateV1::from_canonical(&bytes, genesis.as_bytes()).unwrap();
    assert_eq!(value.invite_bytes(), bytes);
    assert_eq!(value.history().as_bytes(), genesis.as_bytes());
    assert_eq!(
        value.safety_code(),
        peer.fixture.manifest.identity_root().safety_code()
    );
    assert_eq!(format!("{value:?}"), "ClientContactCandidateV1([redacted])");
    let comparison = inspect(&model, value).unwrap();
    assert!(comparison.previous_history().is_none());
    assert_ne!(
        comparison.local_identity(),
        comparison.candidate().identity_root()
    );
    assert_eq!(comparison.candidate().invite_bytes(), bytes);
    assert_eq!(
        format!("{comparison:?}"),
        "ClientContactComparisonV1([redacted])"
    );
    assert_eq!(snapshot(&model), before);
    assert!(
        model
            .pinned_contact_history(
                identity_commitment(peer.fixture.manifest.identity_root()).unwrap()
            )
            .is_none()
    );
}

#[test]
fn candidate_rejects_mismatched_roots_bad_signatures_and_each_truncated_frame() {
    let peer = Peer::new(61);
    let history = peer.genesis();
    let bytes = invite(&peer, 900, InviteDirectionV1::Offer);
    assert!(
        ClientContactCandidateV1::from_canonical(&bytes, Peer::new(91).genesis().as_bytes())
            .is_err()
    );
    let mut corrupt = bytes.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    assert!(ClientContactCandidateV1::from_canonical(&corrupt, history.as_bytes()).is_err());
    for end in 0..bytes.len() {
        assert!(
            ClientContactCandidateV1::from_canonical(&bytes[..end], history.as_bytes()).is_err()
        );
    }
    for end in 0..history.as_bytes().len() {
        assert!(
            ClientContactCandidateV1::from_canonical(&bytes, &history.as_bytes()[..end]).is_err()
        );
    }
}

#[test]
fn candidate_refuses_noncanonical_trailing_legacy_and_oversized_inputs() {
    let peer = Peer::new(61);
    let history = peer.genesis();
    let bytes = invite(&peer, 900, InviteDirectionV1::Offer);
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(ClientContactCandidateV1::from_canonical(&trailing, history.as_bytes()).is_err());
    let mut alternate = bytes.clone();
    alternate.splice(1..2, [0x18, 0]);
    assert!(ClientContactCandidateV1::from_canonical(&alternate, history.as_bytes()).is_err());
    let mut trailing_history = history.as_bytes().to_vec();
    trailing_history.push(0);
    assert!(ClientContactCandidateV1::from_canonical(&bytes, &trailing_history).is_err());
    let legacy = encode_identity_history_v1(&peer.fixture.manifest, &[]).unwrap();
    assert!(ClientContactCandidateV1::from_canonical(&bytes, legacy.as_bytes()).is_err());
    assert!(matches!(
        ClientContactCandidateV1::from_canonical(
            &vec![1; MAX_CONTACT_INVITE_BYTES_V1 + 1],
            history.as_bytes()
        ),
        Err(EndpointError::EnvelopeBounds)
    ));
    assert!(matches!(
        ClientContactCandidateV1::from_canonical(
            &bytes,
            &vec![1; MAX_IDENTITY_HISTORY_BYTES_V2 + 1]
        ),
        Err(EndpointError::EnvelopeBounds)
    ));
}

#[test]
fn inspection_checks_original_direction_and_expiry_without_trusting_the_clock_argument() {
    let model = initialized();
    let before = snapshot(&model);
    let peer = Peer::new(61);
    let history = peer.genesis();
    for direction in [InviteDirectionV1::Offer, InviteDirectionV1::Response] {
        let value = ClientContactCandidateV1::from_canonical(
            &invite(&peer, 900, direction),
            history.as_bytes(),
        )
        .unwrap();
        for now in [0, 900, u64::MAX] {
            assert!(
                client_contact::inspect(
                    &model,
                    model.anchor(),
                    &value,
                    direction,
                    now,
                    &storage_keys()
                )
                .is_err()
            );
        }
        let opposite = if direction == InviteDirectionV1::Offer {
            InviteDirectionV1::Response
        } else {
            InviteDirectionV1::Offer
        };
        assert!(
            client_contact::inspect(
                &model,
                model.anchor(),
                &value,
                opposite,
                800,
                &storage_keys()
            )
            .is_err()
        );
        assert!(
            client_contact::inspect(
                &model,
                model.anchor(),
                &value,
                direction,
                899,
                &storage_keys()
            )
            .is_ok()
        );
    }
    assert_eq!(snapshot(&model), before);
}

#[test]
fn preparation_authenticates_existing_pin_and_retains_exact_predecessor_without_write() {
    let mut model = initialized();
    let peer = Peer::new(61);
    let initial = peer.genesis();
    pin(&mut model, &peer, &initial, None);
    let before = snapshot(&model);
    let same = inspect(&model, candidate(&peer, &initial)).unwrap();
    assert_eq!(
        same.previous_history().unwrap().as_bytes(),
        initial.as_bytes()
    );
    let extended = peer.enroll(&initial, &Peer::new(91));
    let next = inspect(&model, candidate(&peer, &extended)).unwrap();
    assert_eq!(
        next.previous_history().unwrap().as_bytes(),
        initial.as_bytes()
    );
    assert_eq!(next.candidate().history().as_bytes(), extended.as_bytes());
    assert_eq!(snapshot(&model), before);
    let reopened = reopened(&model);
    let restored = inspect(&reopened, candidate(&peer, &extended)).unwrap();
    assert_eq!(
        restored.previous_history().unwrap().as_bytes(),
        initial.as_bytes()
    );
    assert_eq!(snapshot(&reopened), before);
}

#[test]
fn preparation_refuses_valid_signed_rollback_and_fork_without_mutation() {
    let mut model = initialized();
    let peer = Peer::new(61);
    let initial = peer.genesis();
    let accepted = peer.enroll(&initial, &Peer::new(91));
    pin(&mut model, &peer, &accepted, None);
    let before = snapshot(&model);
    for history in [initial.clone(), peer.enroll(&initial, &Peer::new(121))] {
        assert!(matches!(
            inspect(&model, candidate(&peer, &history)),
            Err(EndpointError::AuthorizationRollback)
        ));
    }
    assert_eq!(snapshot(&model), before);
}

#[test]
fn comparison_preparation_refuses_stale_anchor_wrong_keys_and_absent_local_state() {
    let mut model = initialized();
    let peer = Peer::new(61);
    let history = peer.genesis();
    let value = candidate(&peer, &history);
    let prior = model.anchor();
    pin(&mut model, &peer, &history, None);
    let before = snapshot(&model);
    assert!(
        client_contact::inspect(
            &model,
            prior,
            &value,
            InviteDirectionV1::Offer,
            800,
            &storage_keys()
        )
        .is_err()
    );
    let wrong = EvidenceStorageKeys::new(&[99; 32], &[98; 32], &[97; 32]).unwrap();
    assert!(
        client_contact::inspect(
            &model,
            model.anchor(),
            &value,
            InviteDirectionV1::Offer,
            800,
            &wrong
        )
        .is_err()
    );
    let empty = repository();
    assert!(
        client_contact::inspect(
            &empty,
            empty.anchor(),
            &value,
            InviteDirectionV1::Offer,
            800,
            &storage_keys()
        )
        .is_err()
    );
    assert_eq!(snapshot(&model), before);
}

#[test]
fn comparison_preparation_rejects_its_own_authenticated_identity() {
    let model = initialized();
    let before = snapshot(&model);
    let mut owner = FirstDeviceUnlockV1::locked();
    owner
        .unlock(&model, model.anchor(), Some(&storage_keys()))
        .unwrap();
    let root = owner
        .identity_history()
        .unwrap()
        .current_manifest()
        .manifest()
        .identity_root();
    // Exercise the exact read used by comparison without extracting a private
    // signing role or manufacturing a verification result for the local root.
    assert!(matches!(
        crate::integration_evidence::device_bound_history::read_candidate_contact_history_v2(
            &model,
            model.anchor(),
            root,
            &storage_keys()
        ),
        Err(EndpointError::RecoveryTransferRejected)
    ));
    assert_eq!(snapshot(&model), before);
}

#[test]
fn comparison_does_not_treat_a_present_unauthenticated_pin_as_absence() {
    let mut model = initialized();
    let peer = Peer::new(61);
    let history = peer.genesis();
    let record = seal_pinned_history_record_v2_for_import(&history, &storage_keys()).unwrap();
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
    install_record(&mut model, corrupt);
    let before = snapshot(&model);
    assert!(inspect(&model, candidate(&peer, &history)).is_err());
    assert_eq!(snapshot(&model), before);
}
