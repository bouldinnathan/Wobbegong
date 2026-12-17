//! Actual stored-draft entry points; no synthetic admission or native success.
use super::*;
use crate::integration_evidence::{
    RATCHET_AAD_DOMAIN, RatchetAdvance, RepositoryMutation, RepositoryTransaction, aead_open,
    aead_seal, read_ratchet_state, sealed_state,
};
use wobbegong_secure_repository::OpaqueStateHandle;

fn insert(
    case: &mut Case,
    handle: OpaqueStateHandle,
    sealed: crate::integration_evidence::SealedState,
) {
    let transaction = RepositoryTransaction::new_canonical(
        case.model.profile(),
        case.model.anchor(),
        vec![RepositoryMutation::AdvanceRatchet(
            RatchetAdvance::new(handle, 0, 1, sealed).unwrap(),
        )],
    )
    .unwrap();
    case.model.transact(transaction).unwrap();
}

#[test]
fn oversized_ratchet_refuses_before_decryption_and_preserves_both_owner_stores() {
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, contact) = setup(kind);
        retain(&mut case, contact, true);
        let original = draft(&case, "bounded original");
        let clean = snapshot(&case.model);
        let handle = OpaqueStateHandle::from_opaque_bytes([181; 32]).unwrap();
        // Invalid AEAD of a size allowed by the repository, but not this send.
        // The private preflight test separately proves the exact bound error;
        // public owner APIs deliberately collapse errors and fence the owner.
        insert(
            &mut case,
            handle,
            sealed_state(&vec![1; 800 * 1024]).unwrap(),
        );
        case.restart();
        let before = snapshot(&case.model);
        assert!(send(&mut case, &original, 211, 800).is_err());
        assert_snapshot_unchanged(&case.model, &before);
        case.owner.assert_cleared(true);
        case.model =
            wobbegong_secure_repository::decode_snapshot_v1(&clean, case.model.profile()).unwrap();
        case.restart();
        let plan = case.plan(211, original.body(), true);
        let committed = send(&mut case, &original, 211, 800).unwrap();
        decrypt(&mut case, &committed, &original, &plan);
    }
}

#[test]
fn authenticated_oversized_pickle_refuses_but_exact_retry_does_not_scan_unused_ratchets() {
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, contact) = setup(kind);
        retain(&mut case, contact, true);
        let original = draft(&case, "retained original");
        let first = send(&mut case, &original, 212, 800).unwrap();
        let handle = case.model.ratchet_handles().next().unwrap();
        let sealed = case.model.ratchet_state(handle).unwrap();
        let keys = kind.keys();
        let pickle_len =
            read_ratchet_state(handle, sealed, &keys, |_, pickle| Ok(pickle.len())).unwrap();
        let mut aad = RATCHET_AAD_DOMAIN.to_vec();
        aad.extend_from_slice(&handle.as_bytes());
        let mut plain =
            zeroize::Zeroizing::new(aead_open(keys.ratchet, sealed.as_bytes(), &aad).unwrap());
        let length_at = plain.len() - pickle_len - 4;
        plain.truncate(length_at);
        plain.extend_from_slice(&(16_384_u32).to_be_bytes());
        plain.extend_from_slice(&vec![b'A'; 16_384]);
        let extra = OpaqueStateHandle::from_opaque_bytes([182; 32]).unwrap();
        let mut aad = RATCHET_AAD_DOMAIN.to_vec();
        aad.extend_from_slice(&extra.as_bytes());
        let sealed =
            sealed_state(&aead_seal(keys.ratchet, [183; 12], &plain, &aad).unwrap()).unwrap();
        // Header authentication succeeds, while no Olm JSON is decoded here.
        assert_eq!(
            read_ratchet_state(extra, &sealed, &keys, |_, p| Ok(p.len())).unwrap(),
            16_384
        );
        insert(&mut case, extra, sealed);
        case.restart();
        let before = snapshot(&case.model);
        exact_commit(&first, &send(&mut case, &original, 212, 801).unwrap());
        assert_snapshot_unchanged(&case.model, &before);
        let next = draft(&case, "new event must refuse the decode peak");
        assert!(send(&mut case, &next, 213, 802).is_err());
        assert_snapshot_unchanged(&case.model, &before);
        case.owner.assert_cleared(true);
    }
}

#[test]
fn oversized_retry_catalog_preserves_original_commit_and_good_snapshot_still_retries() {
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, contact) = setup(kind);
        retain(&mut case, contact, true);
        let original = draft(&case, "original retry catalog");
        let first = send(&mut case, &original, 214, 800).unwrap();
        let claim = crate::integration_evidence::sent_ack_context::event_claim(
            case.owner.manifest().identity_root(),
            EventId::from_bytes([214; 32]),
        )
        .unwrap();
        let event = case.model.event_commit(claim).unwrap();
        let sealed = case
            .model
            .recovery_catalog_record(event.content_handle())
            .unwrap()
            .sealed_metadata()
            .as_bytes();
        let clean = snapshot(&case.model);
        let positions: Vec<_> = clean
            .windows(sealed.len())
            .enumerate()
            .filter_map(|(i, bytes)| (bytes == sealed).then_some(i))
            .collect();
        assert_eq!(positions.len(), 1);
        let at = positions[0];
        assert_eq!(
            &clean[at - 4..at],
            u32::try_from(sealed.len()).unwrap().to_be_bytes()
        );
        // Snapshot codec uses a canonical u32 length prefix. Keep all anchor,
        // nonce, event and outbox data, changing only this stored sealed value.
        let mut changed = clean[..at - 4].to_vec();
        changed.extend_from_slice(&(800_u32 * 1024).to_be_bytes());
        changed.extend_from_slice(&vec![1; 800 * 1024]);
        changed.extend_from_slice(&clean[at + sealed.len()..]);
        case.model =
            wobbegong_secure_repository::decode_snapshot_v1(&changed, case.model.profile())
                .unwrap();
        case.restart();
        assert!(send(&mut case, &original, 214, 801).is_err());
        assert_snapshot_unchanged(&case.model, &changed);
        case.owner.assert_cleared(true);
        case.model =
            wobbegong_secure_repository::decode_snapshot_v1(&clean, case.model.profile()).unwrap();
        case.restart();
        exact_commit(&first, &send(&mut case, &original, 214, 801).unwrap());
        assert_snapshot_unchanged(&case.model, &clean);
    }
}
