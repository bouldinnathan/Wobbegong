//! Device-bound history recovery must not clone source sender state.
use super::*;
use wobbegong_secure_repository::{
    AuthenticatedStoreTip, RatchetAdvance, RepositoryMutation, RepositoryProfile,
    RepositoryTransaction, SealedState, StateAeadNonce, StoreGeneration, WriterEpoch,
};

#[test]
fn device_bound_recovery_preserves_target_epoch_and_excludes_source_sender_state() {
    let mut source = Source::new();
    let contact = verified(&source.owner);
    let event = source.live(101, "history without sender state", true);
    let ratchet = handle(211);
    let prekey = handle(212);
    let replay = handle(213);
    let nonce = StateAeadNonce::from_opaque_bytes([214; 12]).unwrap();
    let transaction = RepositoryTransaction::new_canonical(
        source.repository.profile(),
        source.repository.anchor(),
        vec![
            RepositoryMutation::AdvanceRatchet(
                RatchetAdvance::new(
                    ratchet,
                    0,
                    1,
                    SealedState::from_sealed_bytes(&[215; 32]).unwrap(),
                )
                .unwrap(),
            ),
            RepositoryMutation::ConsumePrekey(prekey),
            RepositoryMutation::ClaimReplay(replay),
            RepositoryMutation::ClaimStateAeadNonce(nonce),
        ],
    )
    .unwrap();
    source.repository.transact(transaction).unwrap();
    let target_epoch = WriterEpoch::from_opaque_bytes([216; 16]).unwrap();
    assert_ne!(target_epoch, source.repository.anchor().writer_epoch());
    let mut target = RepositoryContractModel::new(
        RepositoryProfile::new(1, 1).unwrap(),
        StoreGeneration::new(1).unwrap(),
        target_epoch,
        AuthenticatedStoreTip::from_opaque_bytes([217; 32]).unwrap(),
    );
    let anchor = target.anchor();
    let offer = register_recovery_offer_v1(&mut target, anchor, 500, 1_000, &target_keys())
        .unwrap()
        .offer()
        .clone();
    let selection = encode_recovery_selection_v1(
        &RecoverySelectionV1::new(recovery_claim_v1(&offer).unwrap(), vec![[41; 32]], 300, 500)
            .unwrap(),
    )
    .unwrap();
    let export = source.export(&offer, &selection);
    let chunks = exact_chunks(&export);
    for (now, expected) in [
        (500, EvidenceEffectDisposition::Applied),
        (2_000, EvidenceEffectDisposition::Duplicate),
    ] {
        let anchor = target.anchor();
        let imported = import_registered_recovery_transfer_v2(
            &mut target,
            anchor,
            now,
            contact,
            &offer,
            &chunks,
            &target_keys(),
        )
        .unwrap();
        assert_eq!(imported.disposition(), expected);
        target = reopened(&target);
        assert_eq!(target.anchor().writer_epoch(), target_epoch);
        assert_eq!(target.ratchet_handles().len(), 0);
        assert!(target.local_olm_account().is_none());
        assert!(!target.has_prekey_claim(prekey));
        assert!(!target.has_state_aead_nonce(nonce));
        assert_content(&target, handle(101), &event, &target_keys(), true);
        // Claiming this source-only token on a throwaway reopened target proves
        // the replay claim was not imported, without altering retry state.
        let mut replay_probe = reopened(&target);
        let probe = RepositoryTransaction::new_canonical(
            replay_probe.profile(),
            replay_probe.anchor(),
            vec![RepositoryMutation::ClaimReplay(replay)],
        )
        .unwrap();
        replay_probe.transact(probe).unwrap();
    }
    assert_eq!(source.repository.ratchet_version(ratchet), Some(1));
    assert!(source.repository.has_prekey_claim(prekey));
    assert!(source.repository.has_state_aead_nonce(nonce));
}
