//! Authenticated model preparation only; no prompt, native custody or human grant.
use super::*;
use crate::integration_evidence::{
    ClientContactCandidateV1, ClientContactComparisonV1, client_contact,
    device_bound_history::{open_identity_history_record_v2, prepare_compared_contact_history_v2},
    encode_canonical_contact_invite_v1,
};
use wobbegong_secure_identity::{
    ExpiringContactInviteV1, InviteDirectionV1, expiring_contact_invite_statement_v1,
};

#[test]
fn full_transition_and_device_history_pins_updates_and_reconciles_exactly() {
    let (prior, candidate) = crate::integration_evidence::contact_capacity_fixture::histories();
    let peer = Peer::new(61);
    let mut model = initialized();
    let first = comparison(&model, &peer, &prior);
    model
        .transact(prepared(&model, &first, &peer).unwrap().unwrap())
        .unwrap();
    let data = comparison(&model, &peer, &candidate);
    assert_eq!(data.previous_history(), Some(&prior));
    model
        .transact(prepared(&model, &data, &peer).unwrap().unwrap())
        .unwrap();
    assert!(prepared(&model, &data, &peer).unwrap().is_none());
    assert_eq!(
        read(&model, model.anchor(), peer.verified(), &storage_keys()).unwrap(),
        Some(candidate)
    );
    let encoded = crate::integration_evidence::contact_capacity_fixture::invite(&prior, 900);
    assert!(ClientContactCandidateV1::from_canonical(&encoded, prior.as_bytes()).is_ok());
}

fn comparison(
    model: &RepositoryContractModel,
    peer: &Peer,
    history: &CanonicalIdentityHistoryV2,
) -> ClientContactComparisonV1 {
    let root = peer.fixture.manifest.identity_root();
    let direction = InviteDirectionV1::Offer;
    let statement = expiring_contact_invite_statement_v1(root, [0x71; 32], 900, direction).unwrap();
    let invite = ExpiringContactInviteV1::from_signed_parts(
        root,
        [0x71; 32],
        900,
        direction,
        signing(peer.root_seed).sign(&statement).to_bytes(),
    )
    .unwrap();
    let bytes = encode_canonical_contact_invite_v1(&invite);
    let candidate =
        ClientContactCandidateV1::from_canonical(bytes.as_bytes(), history.as_bytes()).unwrap();
    let current = client_contact::inspect(
        model,
        model.anchor(),
        &candidate,
        direction,
        800,
        &storage_keys(),
    )
    .unwrap();
    ClientContactComparisonV1::from_current(candidate, current)
}

fn prepared(
    model: &RepositoryContractModel,
    data: &ClientContactComparisonV1,
    peer: &Peer,
) -> Result<Option<RepositoryTransaction>, EndpointError> {
    let local = open_identity_history_record_v2(model, &storage_keys())?;
    prepare_compared_contact_history_v2(
        model,
        model.anchor(),
        &local,
        data,
        peer.verified(),
        &storage_keys(),
    )
}

#[test]
fn compared_pin_is_deferred_and_exact_reconciliation_never_fabricates_a_commit() {
    let mut model = initialized();
    let peer = Peer::new(61);
    let history = peer.genesis();
    let data = comparison(&model, &peer, &history);
    let before = snapshot(&model);
    let transaction = prepared(&model, &data, &peer).unwrap().unwrap();
    assert_eq!(snapshot(&model), before);
    let commit = model.transact(transaction).unwrap();
    assert_eq!(commit.anchor(), model.anchor());
    let reopened = reopened(&model);
    let after = snapshot(&reopened);
    assert!(prepared(&reopened, &data, &peer).unwrap().is_none());
    assert_eq!(snapshot(&reopened), after);
    assert_eq!(
        read(
            &reopened,
            reopened.anchor(),
            peer.verified(),
            &storage_keys()
        )
        .unwrap(),
        Some(history)
    );
}

#[test]
fn compared_update_uses_exact_authenticated_predecessor_and_store_cas() {
    let mut model = initialized();
    let peer = Peer::new(61);
    let original = peer.genesis();
    pin(&mut model, &peer, &original, None);
    let next = peer.enroll(&original, &Peer::new(91));
    let data = comparison(&model, &peer, &next);
    assert_eq!(data.previous_history(), Some(&original));
    let transaction = prepared(&model, &data, &peer).unwrap().unwrap();
    // An unrelated genuine commit makes the prepared store anchor stale.
    let other = Peer::new(121);
    pin(&mut model, &other, &other.genesis(), None);
    let before = snapshot(&model);
    assert!(model.transact(transaction).is_err());
    assert_eq!(snapshot(&model), before);
    // Retry preparation must authenticate the current state again.
    model
        .transact(prepared(&model, &data, &peer).unwrap().unwrap())
        .unwrap();
    assert_eq!(
        read(&model, model.anchor(), peer.verified(), &storage_keys()).unwrap(),
        Some(next)
    );
    assert!(prepared(&model, &data, &peer).unwrap().is_none());
}

#[test]
fn changed_pin_cannot_substitute_for_the_original_comparison() {
    let mut initial = initialized();
    let peer = Peer::new(61);
    let genesis = peer.genesis();
    let first = peer.enroll(&genesis, &Peer::new(91));
    let fork = peer.enroll(&genesis, &Peer::new(121));
    let absent = comparison(&initial, &peer, &first);
    pin(&mut initial, &peer, &genesis, None);
    let present = comparison(&initial, &peer, &first);
    let mut changed = reopened(&initial);
    pin(&mut changed, &peer, &fork, Some(&genesis));
    for (model, data) in [(&initial, &absent), (&changed, &present)] {
        let before = snapshot(model);
        assert!(prepared(model, data, &peer).is_err());
        assert_eq!(snapshot(model), before);
    }
    let longer = peer.enroll(&first, &Peer::new(151));
    let mut changed = reopened(&initial);
    pin(&mut changed, &peer, &longer, Some(&genesis));
    let before = snapshot(&changed);
    assert!(prepared(&changed, &present, &peer).is_err());
    assert_eq!(snapshot(&changed), before);
    // An actual concurrent installation of the identical candidate is reconcilable.
    pin(&mut initial, &peer, &first, Some(&genesis));
    assert!(prepared(&initial, &absent, &peer).unwrap().is_none());
}

#[test]
fn compared_pin_rechecks_anchor_local_identity_verified_root_and_storage_keys() {
    let mut model = initialized();
    let peer = Peer::new(61);
    let data = comparison(&model, &peer, &peer.genesis());
    let local = open_identity_history_record_v2(&model, &storage_keys()).unwrap();
    let foreign = open_identity_history_record_v2(&initialized(), &storage_keys()).unwrap();
    let stale = model.anchor();
    pin(&mut model, &peer, &peer.genesis(), None);
    let wrong = EvidenceStorageKeys::new(&[81; 32], &[82; 32], &[83; 32]).unwrap();
    let before = snapshot(&model);
    for (anchor, local, verified, keys) in [
        (stale, &local, peer.verified(), storage_keys()),
        (model.anchor(), &foreign, peer.verified(), storage_keys()),
        (
            model.anchor(),
            &local,
            Peer::new(91).verified(),
            storage_keys(),
        ),
        (model.anchor(), &local, peer.verified(), wrong),
    ] {
        assert!(
            prepare_compared_contact_history_v2(&model, anchor, local, &data, verified, &keys)
                .is_err()
        );
        assert_eq!(snapshot(&model), before);
    }
}

fn contact_aad(record: &PinnedContactHistoryRecord) -> Vec<u8> {
    use wobbegong_secure_identity_wire::device_bound::{
        DEVICE_BOUND_PROFILE_ID_V1, IDENTITY_HISTORY_SCHEMA_ID_V2,
    };
    let mut aad = b"wobbegong.secure-v1.device-bound-contact-history\0".to_vec();
    aad.extend_from_slice(&IDENTITY_HISTORY_SCHEMA_ID_V2.to_be_bytes());
    aad.extend_from_slice(&DEVICE_BOUND_PROFILE_ID_V1.to_be_bytes());
    aad.extend_from_slice(&record.contact_identity_commitment().as_bytes());
    aad.extend_from_slice(&record.current_generation().to_be_bytes());
    aad.extend_from_slice(&record.current_manifest_digest().as_bytes());
    aad.extend_from_slice(&record.history_digest().as_bytes());
    aad
}

#[test]
fn exact_metadata_never_bypasses_authenticated_complete_bytes_nonce_length_or_purpose() {
    let original = initialized();
    let peer = Peer::new(61);
    let history = peer.genesis();
    let data = comparison(&original, &peer, &history);
    let record = seal_pinned_history_record_v2_for_import(&history, &storage_keys()).unwrap();
    for alteration in 0..7 {
        let mut bytes = record.sealed_history().as_bytes().to_vec();
        let mut nonce = record.history_nonce();
        match alteration {
            0 => *bytes.last_mut().unwrap() ^= 1,
            1 => {
                bytes.pop();
            }
            2 => bytes.push(0),
            3 => nonce = StateAeadNonce::from_opaque_bytes([231; 12]).unwrap(),
            4 => {
                bytes = aead_seal(
                    storage_keys().ratchet,
                    nonce.as_bytes(),
                    history.as_bytes(),
                    b"wrong-purpose",
                )
                .unwrap();
            }
            5 | 6 => {
                let mut plaintext = history.as_bytes().to_vec();
                if alteration == 5 {
                    *plaintext.last_mut().unwrap() ^= 1;
                } else {
                    plaintext.push(0);
                }
                bytes = aead_seal(
                    storage_keys().ratchet,
                    nonce.as_bytes(),
                    &plaintext,
                    &contact_aad(&record),
                )
                .unwrap();
            }
            _ => unreachable!(),
        }
        let corrupt = PinnedContactHistoryRecord::new(
            record.contact_identity_commitment(),
            record.current_generation(),
            record.current_manifest_digest(),
            record.history_digest(),
            sealed_state(&bytes).unwrap(),
            nonce,
        )
        .unwrap();
        let mut model = reopened(&original);
        install_record(&mut model, corrupt);
        let before = snapshot(&model);
        assert!(
            prepared(&model, &data, &peer).is_err(),
            "alteration {alteration}"
        );
        assert_eq!(snapshot(&model), before);
    }
    let mut model = reopened(&original);
    install_record(&mut model, record);
    assert!(prepared(&model, &data, &peer).unwrap().is_none());
}

#[test]
fn local_ciphertext_is_reauthenticated_even_with_correct_restored_history_and_metadata() {
    let model = initialized();
    let peer = Peer::new(61);
    let data = comparison(&model, &peer, &peer.genesis());
    let local = open_identity_history_record_v2(&model, &storage_keys()).unwrap();
    let sealed = model
        .identity_history_state()
        .unwrap()
        .sealed_history()
        .as_bytes();
    let mut bytes = snapshot(&model);
    let matches: Vec<_> = bytes
        .windows(sealed.len())
        .enumerate()
        .filter_map(|(i, b)| (b == sealed).then_some(i))
        .collect();
    assert_eq!(matches.len(), 1);
    bytes[matches[0] + sealed.len() - 1] ^= 1;
    let altered = decode_snapshot_v1(&bytes, model.profile()).unwrap();
    let before = snapshot(&altered);
    assert!(
        prepare_compared_contact_history_v2(
            &altered,
            altered.anchor(),
            &local,
            &data,
            peer.verified(),
            &storage_keys(),
        )
        .is_err()
    );
    assert_eq!(snapshot(&altered), before);
}
