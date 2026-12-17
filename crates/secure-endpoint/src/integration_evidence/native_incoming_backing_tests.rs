use super::*;
use crate::integration_evidence::{
    OpaqueStateHandle, RatchetAdvance, RepositoryMutation, RepositoryTransaction, SessionConfig,
    owned_dm::{OwnedSender, discover},
    seal_ratchet_state,
    tests::{IdentityFixture, identity_fixture, repository, storage_keys},
    validate_sender_account,
};
use ed25519_dalek::Signer;
use wobbegong_secure_identity::{
    DeviceBoundManifestV1, DeviceTransitionV3, TransitionAction,
    device_transition_author_signing_bytes_v3, device_transition_recovery_signing_bytes_v3,
};
use wobbegong_secure_identity_wire::device_bound::encode_identity_history_v2;

#[test]
fn receive_phases_cover_64_sessions_consumption_and_restore_without_larger_pool() {
    restored_roles::check_incoming().unwrap();
    let peak = discovery_peak(
        512 * 1024,
        MAX_MANIFEST_DEVICES_V1,
        &[Some(48 * 1024); MAX_MANIFEST_DEVICES_V1],
        backing::decoder_scratch(64 * 1024, 48 * 1024).unwrap(),
    )
    .unwrap();
    check_bytes(peak).unwrap();
    assert!(restored_roles::incoming_consumption_bound() < restored_roles::WORKING_BYTES);
    assert!(
        restored_roles::incoming_output_limit().unwrap()
            < restored_roles::incoming_discovery_limit().unwrap()
    );
    assert_eq!(
        discovery_peak(usize::MAX, 1, &[None], 1),
        Err(EndpointError::EnvelopeBounds)
    );
    assert_eq!(check_bytes(usize::MAX), Err(EndpointError::EnvelopeBounds));
    assert_eq!(
        discovery_peak(0, 65, &[None; 65], 0),
        Err(EndpointError::RecipientBounds)
    );
    assert_eq!(
        discovery_peak(0, 64, &[None; 63], 0),
        Err(EndpointError::RecipientBounds)
    );
    println!(
        "incoming discovery peak {peak}; consumption {}; output allowance {}",
        restored_roles::incoming_consumption_bound(),
        restored_roles::incoming_output_limit().unwrap()
    );
}

fn history(fixture: &IdentityFixture) -> CanonicalIdentityHistoryV2 {
    encode_identity_history_v2(
        &DeviceBoundManifestV1::from_genesis(&fixture.manifest).unwrap(),
        &[],
    )
    .unwrap()
}

fn enroll(
    root: &IdentityFixture,
    prior: &CanonicalIdentityHistoryV2,
    added: &IdentityFixture,
) -> CanonicalIdentityHistoryV2 {
    let current = prior.current_manifest().manifest();
    let action = TransitionAction::Enroll(Box::new(
        added
            .manifest
            .device(added.device_id)
            .unwrap()
            .credential()
            .clone(),
    ));
    let unsigned = DeviceTransitionV3::from_signed_parts(
        current.identity_root(),
        current.generation() + 1,
        current.manifest_hash(),
        root.device_id,
        action,
        [0; 64],
        [0; 64],
    );
    let recovery = root
        .recovery
        .sign(&device_transition_recovery_signing_bytes_v3(&unsigned))
        .to_bytes();
    let signed_recovery = DeviceTransitionV3::from_signed_parts(
        unsigned.identity_root(),
        unsigned.generation(),
        unsigned.predecessor(),
        unsigned.authorizing_device(),
        unsigned.action().clone(),
        recovery,
        [0; 64],
    );
    let authorization = root
        .authorization
        .sign(&device_transition_author_signing_bytes_v3(&signed_recovery))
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
    encode_identity_history_v2(
        &DeviceBoundManifestV1::from_genesis(prior.genesis_manifest()).unwrap(),
        &transitions,
    )
    .unwrap()
}

#[test]
fn genuine_full_device_history_and_all_64_authenticated_sessions_are_admitted() {
    let author = identity_fixture(11, 12, 13, 14, [15; 32]);
    let mut root = identity_fixture(19, 21, 23, 24, [25; 32]);
    root.olm_account.generate_one_time_keys(1);
    let mut peer_history = history(&root);
    let mut peers = vec![root];
    for index in 0..63 {
        // Each fixture also derives MLS signing from authorization + 2.
        // Disjoint even pairs avoid cross-device reuse; genesis roles are odd.
        let mut added = identity_fixture(1, 3, 4 * index, index + 32, [index + 32; 32]);
        added.olm_account.generate_one_time_keys(1);
        peer_history = enroll(&peers[0], &peer_history, &added);
        peers.push(added);
    }
    assert_eq!(peers.len(), MAX_MANIFEST_DEVICES_V1);
    let peer = peer_history.current_manifest().manifest();
    assert_eq!(peer.devices().count(), MAX_MANIFEST_DEVICES_V1);
    assert!(peer.devices().count() > crate::MAX_RECIPIENT_DEVICES);
    let author_history = history(&author);
    let keys = storage_keys();
    let mut model = repository();
    let mut mutations = Vec::new();
    for (index, device) in peers.iter().enumerate() {
        let handle =
            OpaqueStateHandle::from_opaque_bytes([u8::try_from(index + 1).unwrap(); 32]).unwrap();
        let claim =
            OpaqueStateHandle::from_opaque_bytes([u8::try_from(index + 128).unwrap(); 32]).unwrap();
        let session = author
            .olm_account
            .create_outbound_session(
                SessionConfig::version_1(),
                device.olm_account.curve25519_key(),
                *device.olm_account.one_time_keys().values().next().unwrap(),
            )
            .unwrap();
        let sender =
            validate_sender_account(&author.olm_account, &author.manifest, author.device_id)
                .unwrap();
        let (sealed, nonce) = seal_ratchet_state(
            handle,
            claim,
            1,
            peer.generation(),
            peer.manifest_hash(),
            peer.identity_root(),
            device.device_id,
            device.olm_account.curve25519_key().to_bytes(),
            crate::ExpiryBucket::new(900).unwrap(),
            sender,
            &session,
            &keys,
        )
        .unwrap();
        mutations.extend([
            RepositoryMutation::AdvanceRatchet(
                RatchetAdvance::new_coupled(handle, 0, 1, sealed, nonce, Some(claim)).unwrap(),
            ),
            RepositoryMutation::ClaimStateAeadNonce(nonce),
            RepositoryMutation::ConsumePrekey(claim),
        ]);
    }
    model
        .transact(
            RepositoryTransaction::new_canonical(model.profile(), model.anchor(), mutations)
                .unwrap(),
        )
        .unwrap();
    let before = wobbegong_secure_repository::encode_snapshot_v1(&model).unwrap();
    check(&model, &peer_history, &keys).unwrap();
    let endpoint = discover(
        &model,
        &OwnedSender {
            account: &author.olm_account,
            authorization: &author.authorization,
            history: &author_history,
            device: author.device_id,
        },
        &peer_history,
        &keys,
    )
    .unwrap();
    assert_eq!(endpoint.sessions.len(), MAX_MANIFEST_DEVICES_V1);
    drop(endpoint);
    assert_eq!(
        before.as_bytes(),
        wobbegong_secure_repository::encode_snapshot_v1(&model)
            .unwrap()
            .as_bytes()
    );
}

#[test]
fn oversized_authenticated_current_and_foreign_pickles_refuse_before_typed_decode() {
    use crate::integration_evidence::{
        RATCHET_AAD_DOMAIN, aead_open, aead_seal, open_ratchet_state, sealed_state,
        sealed_value_nonce,
    };
    let author = identity_fixture(11, 12, 13, 14, [15; 32]);
    let mut peer = identity_fixture(21, 22, 23, 24, [25; 32]);
    let foreign = identity_fixture(31, 32, 33, 34, [35; 32]);
    peer.olm_account.generate_one_time_keys(1);
    let session = author
        .olm_account
        .create_outbound_session(
            SessionConfig::version_1(),
            peer.olm_account.curve25519_key(),
            *peer.olm_account.one_time_keys().values().next().unwrap(),
        )
        .unwrap();
    let keys = storage_keys();
    let handle = OpaqueStateHandle::from_opaque_bytes([201; 32]).unwrap();
    let claim = OpaqueStateHandle::from_opaque_bytes([202; 32]).unwrap();
    let sender =
        validate_sender_account(&author.olm_account, &author.manifest, author.device_id).unwrap();
    let (sealed, _) = seal_ratchet_state(
        handle,
        claim,
        1,
        peer.manifest.generation(),
        peer.manifest.manifest_hash(),
        peer.manifest.identity_root(),
        peer.device_id,
        peer.olm_account.curve25519_key().to_bytes(),
        crate::ExpiryBucket::new(900).unwrap(),
        sender,
        &session,
        &keys,
    )
    .unwrap();
    let length = read_ratchet_state(handle, &sealed, &keys, |_, pickle| Ok(pickle.len())).unwrap();
    let mut aad = RATCHET_AAD_DOMAIN.to_vec();
    aad.extend_from_slice(&handle.as_bytes());
    let mut plain =
        zeroize::Zeroizing::new(aead_open(keys.ratchet, sealed.as_bytes(), &aad).unwrap());
    let header_length = plain.len() - length - 4;
    plain.truncate(header_length);
    plain.extend_from_slice(&(512 * 1024_u32).to_be_bytes());
    plain.extend(std::iter::repeat_n(b'!', 512 * 1024));
    let sealed = sealed_state(&aead_seal(keys.ratchet, [203; 12], &plain, &aad).unwrap()).unwrap();
    assert_eq!(
        read_ratchet_state(handle, &sealed, &keys, |_, pickle| Ok(pickle.len())).unwrap(),
        512 * 1024
    );
    assert!(matches!(
        open_ratchet_state(handle, &sealed, &keys),
        Err(EndpointError::InvalidSessionState)
    ));
    let nonce = sealed_value_nonce(&sealed).unwrap();
    let mut model = repository();
    model
        .transact(
            RepositoryTransaction::new_canonical(
                model.profile(),
                model.anchor(),
                vec![
                    RepositoryMutation::AdvanceRatchet(
                        RatchetAdvance::new_coupled(handle, 0, 1, sealed, nonce, Some(claim))
                            .unwrap(),
                    ),
                    RepositoryMutation::ClaimStateAeadNonce(nonce),
                    RepositoryMutation::ConsumePrekey(claim),
                ],
            )
            .unwrap(),
        )
        .unwrap();
    let before = wobbegong_secure_repository::encode_snapshot_v1(&model).unwrap();
    // The same authenticated large record is first current, then foreign to the
    // requested contact. Neither selection may skip its decoder admission.
    for selected in [&peer, &foreign] {
        assert_eq!(
            check(&model, &history(selected), &keys),
            Err(EndpointError::EnvelopeBounds)
        );
        assert_eq!(
            before.as_bytes(),
            wobbegong_secure_repository::encode_snapshot_v1(&model)
                .unwrap()
                .as_bytes()
        );
    }
}
