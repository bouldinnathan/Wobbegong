use super::*;

#[test]
fn native_preparation_preserves_full_fanout_and_existing_separate_limits() {
    let limit = crate::integration_evidence::restored_roles::dm_preparation_limit().unwrap();
    assert!(limit > CLIENT_STORED_DRAFT_PREPARATION_BYTES_V1);
    assert!(limit < crate::integration_evidence::restored_roles::WORKING_BYTES);
    check_new_under(
        512 * 1024,
        MAX_RECIPIENT_DEVICES,
        MAX_TEXT_BODY_BYTES,
        &[None; MAX_RECIPIENT_DEVICES],
        0,
        limit,
    )
    .unwrap();
    check_new_under(
        512 * 1024,
        MAX_RECIPIENT_DEVICES,
        MAX_TEXT_BODY_BYTES,
        &[Some(48 * 1024); MAX_RECIPIENT_DEVICES],
        decoder_scratch(64 * 1024, 48 * 1024).unwrap(),
        limit,
    )
    .unwrap();
    assert_eq!(
        check_new_under(
            512 * 1024,
            1,
            1,
            &[Some(512 * 1024)],
            decoder_scratch(513 * 1024, 512 * 1024).unwrap(),
            limit
        ),
        Err(EndpointError::EnvelopeBounds)
    );
    assert_eq!(
        check_new(16 * 1024, 32, MAX_TEXT_BODY_BYTES, &[None; 32], 0),
        Err(EndpointError::EnvelopeBounds)
    );
    println!("native DM preparation allowance: {limit}");
}

#[test]
fn authenticated_oversized_pickle_refuses_before_olm_decode_without_mutation() {
    use crate::integration_evidence::{
        RATCHET_AAD_DOMAIN, RatchetAdvance, RepositoryTransaction, SessionConfig, aead_open,
        aead_seal, open_ratchet_state, seal_ratchet_state, sealed_state,
        tests::{identity_fixture, repository, storage_keys},
        validate_sender_account,
    };
    use wobbegong_secure_identity::DeviceBoundManifestV1;
    use wobbegong_secure_identity_wire::device_bound::encode_identity_history_v2;
    let author = identity_fixture(11, 12, 13, 14, [15; 32]);
    let mut peer = identity_fixture(21, 22, 23, 24, [25; 32]);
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
    let history = encode_identity_history_v2(
        &DeviceBoundManifestV1::from_genesis(&peer.manifest).unwrap(),
        &[],
    )
    .unwrap();
    let mut model = repository();
    let transaction = RepositoryTransaction::new_canonical(
        model.profile(),
        model.anchor(),
        vec![RepositoryMutation::AdvanceRatchet(
            RatchetAdvance::new(handle, 0, 1, sealed).unwrap(),
        )],
    )
    .unwrap();
    model.transact(transaction).unwrap();
    let before = wobbegong_secure_repository::encode_snapshot_v1(&model).unwrap();
    assert_eq!(
        check_native(&model, claim, &history, 1, &keys),
        Err(EndpointError::EnvelopeBounds)
    );
    assert_eq!(
        before.as_bytes(),
        wobbegong_secure_repository::encode_snapshot_v1(&model)
            .unwrap()
            .as_bytes()
    );
}
