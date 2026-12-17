use super::*;
use crate::integration_evidence::{
    RATCHET_AAD_DOMAIN, aead_open, aead_seal, open_ratchet_state, sealed_state,
};

#[test]
fn preparation_phases_fit_small_sends_and_refuse_large_fanout_without_overflow() {
    check_history_phase().unwrap();
    for count in [1, 2] {
        check_new(16 * 1024, count, MAX_TEXT_BODY_BYTES, &vec![None; count], 0).unwrap();
        check_new(
            16 * 1024,
            count,
            MAX_TEXT_BODY_BYTES,
            &vec![Some(2048); count],
            decoder_scratch(2560, 2048).unwrap(),
        )
        .unwrap();
    }
    assert_eq!(
        check_new(16 * 1024, 32, MAX_TEXT_BODY_BYTES, &[None; 32], 0),
        Err(EndpointError::EnvelopeBounds)
    );
    assert_eq!(product(128, usize::MAX), Err(EndpointError::EnvelopeBounds));
    assert_eq!(add(&[usize::MAX, 1]), Err(EndpointError::EnvelopeBounds));
    assert_eq!(secret_heap(usize::MAX), Err(EndpointError::EnvelopeBounds));
    assert_eq!(
        serialized_json(usize::MAX),
        Err(EndpointError::EnvelopeBounds)
    );
    assert_eq!(
        decoder_scratch(1, usize::MAX),
        Err(EndpointError::EnvelopeBounds)
    );
    assert!(check_new(0, 0, 1, &[], 0).is_err());
    assert!(check_new(0, 1, usize::MAX, &[None], 0).is_err());
    assert!(check_new(0, 1, 1, &[], 0).is_err());
}

#[test]
fn authenticated_header_preflight_never_accepts_bad_aead_lengths_or_trailing_data() {
    use crate::integration_evidence::tests::{identity_fixture, storage_keys};
    use crate::integration_evidence::{SessionConfig, seal_ratchet_state, validate_sender_account};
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
    let length = read_ratchet_state(handle, &sealed, &keys, |header, pickle| {
        assert_eq!(header.device_id, peer.device_id);
        assert_eq!(header.recipient_identity, peer.manifest.identity_root());
        Ok(pickle.len())
    })
    .unwrap();
    assert!(length < 4096);
    assert!(open_ratchet_state(handle, &sealed, &keys).is_ok());
    let mut aad = RATCHET_AAD_DOMAIN.to_vec();
    aad.extend_from_slice(&handle.as_bytes());
    let plain = zeroize::Zeroizing::new(aead_open(keys.ratchet, sealed.as_bytes(), &aad).unwrap());
    for fault in 0..4 {
        let mut changed = zeroize::Zeroizing::new(plain.to_vec());
        match fault {
            0 => changed.push(1),
            1 => {
                changed.pop();
            }
            2 => changed[8..16].fill(0),
            _ => changed[0] ^= 1,
        }
        let sealed =
            sealed_state(&aead_seal(keys.ratchet, [203; 12], &changed, &aad).unwrap()).unwrap();
        assert!(read_ratchet_state(handle, &sealed, &keys, |_, _| Ok(())).is_err());
        assert!(open_ratchet_state(handle, &sealed, &keys).is_err());
    }
    let mut damaged = sealed.as_bytes().to_vec();
    *damaged.last_mut().unwrap() ^= 1;
    let damaged = sealed_state(&damaged).unwrap();
    assert!(read_ratchet_state(handle, &damaged, &keys, |_, _| Ok(())).is_err());
    assert!(open_ratchet_state(handle, &damaged, &keys).is_err());
}

#[test]
fn oversized_outer_record_is_rejected_before_attempting_its_invalid_aead() {
    use crate::integration_evidence::tests::{identity_fixture, repository, storage_keys};
    use crate::integration_evidence::{RatchetAdvance, RepositoryTransaction};
    use wobbegong_secure_identity::DeviceBoundManifestV1;
    use wobbegong_secure_identity_wire::device_bound::encode_identity_history_v2;
    let peer = identity_fixture(31, 32, 33, 34, [35; 32]);
    let history = encode_identity_history_v2(
        &DeviceBoundManifestV1::from_genesis(&peer.manifest).unwrap(),
        &[],
    )
    .unwrap();
    let mut model = repository();
    let claim = OpaqueStateHandle::from_opaque_bytes([184; 32]).unwrap();
    let handle = OpaqueStateHandle::from_opaque_bytes([185; 32]).unwrap();
    let sealed = sealed_state(&vec![1; 800 * 1024]).unwrap();
    assert!(matches!(
        open_ratchet_state(handle, &sealed, &storage_keys()),
        Err(EndpointError::InvalidSessionState)
    ));
    let transaction = RepositoryTransaction::new_canonical(
        model.profile(),
        model.anchor(),
        vec![RepositoryMutation::AdvanceRatchet(
            RatchetAdvance::new(handle, 0, 1, sealed).unwrap(),
        )],
    )
    .unwrap();
    model.transact(transaction).unwrap();
    assert_eq!(
        check(&model, claim, &history, 1, &storage_keys()),
        Err(EndpointError::EnvelopeBounds)
    );
}
