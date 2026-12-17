use super::*;

fn model() -> RepositoryContractModel {
    RepositoryContractModel::new(
        RepositoryProfile::new(1, 1).unwrap(),
        StoreGeneration::new(1).unwrap(),
        WriterEpoch::from_opaque_bytes([2; 16]).unwrap(),
        AuthenticatedStoreTip::from_opaque_bytes([3; 32]).unwrap(),
    )
}

fn handle(value: u64) -> OpaqueStateHandle {
    let mut bytes = [1; 32];
    bytes[..8].copy_from_slice(&value.to_le_bytes());
    OpaqueStateHandle::from_opaque_bytes(bytes).unwrap()
}

fn transaction(
    model: &RepositoryContractModel,
    mutations: Vec<RepositoryMutation>,
) -> RepositoryTransaction {
    RepositoryTransaction::new_canonical(model.profile(), model.anchor(), mutations).unwrap()
}

fn ratchet_mutations() -> Vec<RepositoryMutation> {
    let nonce = StateAeadNonce::from_opaque_bytes([4; 12]).unwrap();
    vec![
        RepositoryMutation::AdvanceRatchet(
            RatchetAdvance::new_coupled(
                handle(5),
                0,
                1,
                SealedState::from_sealed_bytes(&[6; 32]).unwrap(),
                nonce,
                Some(handle(7)),
            )
            .unwrap(),
        ),
        RepositoryMutation::ConsumePrekey(handle(7)),
        RepositoryMutation::ClaimStateAeadNonce(nonce),
    ]
}

#[test]
fn staged_coupled_state_roundtrips_without_installing_or_changing_original() {
    let mut original = model();
    let before = encode_snapshot_v1(&original).unwrap();
    let (candidate, commit) = original
        .stage_transaction(transaction(&original, ratchet_mutations()))
        .unwrap();
    assert_eq!(original.generation().get(), 1);
    assert_eq!(original.ratchet_version(handle(5)), None);
    assert!(!original.has_prekey_claim(handle(7)));
    assert_eq!(encode_snapshot_v1(&original).unwrap(), before);
    assert_eq!(candidate.generation().get(), 2);
    assert_eq!(candidate.anchor(), commit.anchor());
    assert_eq!(candidate.ratchet_version(handle(5)), Some(1));
    assert!(candidate.has_prekey_claim(handle(7)));
    assert!(candidate.has_state_aead_nonce(StateAeadNonce::from_opaque_bytes([4; 12]).unwrap()));
    let encoded = encode_snapshot_v1(&candidate).unwrap();
    let reopened = decode_snapshot_v1(encoded.as_bytes(), candidate.profile()).unwrap();
    assert_eq!(encode_snapshot_v1(&reopened).unwrap(), encoded);
    assert_eq!(
        reopened.ratchet_state(handle(5)).unwrap().as_bytes(),
        &[6; 32]
    );
    let installed = original
        .transact(transaction(&original, ratchet_mutations()))
        .unwrap();
    assert_eq!(installed, commit);
    assert_eq!(encode_snapshot_v1(&original).unwrap(), encoded);
}

#[test]
fn late_mutation_failure_discards_all_candidate_changes() {
    let mut original = model();
    original
        .transact(transaction(
            &original,
            vec![RepositoryMutation::ConsumePrekey(handle(8))],
        ))
        .unwrap();
    let before = encode_snapshot_v1(&original).unwrap();
    let result = original.stage_transaction(transaction(
        &original,
        vec![
            RepositoryMutation::ConsumePrekey(handle(9)),
            RepositoryMutation::ConsumePrekey(handle(8)),
        ],
    ));
    assert_eq!(result.err(), Some(RepositoryError::PrekeyAlreadyConsumed));
    assert_eq!(encode_snapshot_v1(&original).unwrap(), before);
    assert!(!original.has_prekey_claim(handle(9)));
    let (candidate, _) = original
        .stage_transaction(transaction(
            &original,
            vec![RepositoryMutation::ConsumePrekey(handle(9))],
        ))
        .unwrap();
    assert!(candidate.has_prekey_claim(handle(8)));
    assert!(candidate.has_prekey_claim(handle(9)));
    assert_eq!(encode_snapshot_v1(&original).unwrap(), before);
}

#[test]
fn staging_rejects_each_stale_anchor_component() {
    let original = model();
    let before = encode_snapshot_v1(&original).unwrap();
    for (generation, epoch, tip, expected) in [
        (1, 9, 3, RepositoryError::StaleWriterEpoch),
        (2, 2, 3, RepositoryError::StaleGeneration),
        (1, 2, 9, RepositoryError::ForkOrRollback),
    ] {
        let anchor = StoreAnchor::new(
            StoreGeneration::new(generation).unwrap(),
            WriterEpoch::from_opaque_bytes([epoch; 16]).unwrap(),
            AuthenticatedStoreTip::from_opaque_bytes([tip; 32]).unwrap(),
        );
        let input = RepositoryTransaction::new_canonical(
            original.profile(),
            anchor,
            vec![RepositoryMutation::ConsumePrekey(handle(10))],
        )
        .unwrap();
        assert_eq!(original.stage_transaction(input).err(), Some(expected));
        assert_eq!(encode_snapshot_v1(&original).unwrap(), before);
    }
}

#[test]
fn staging_preserves_required_ratchet_nonce_and_prekey_coupling() {
    let original = model();
    let before = encode_snapshot_v1(&original).unwrap();
    for omitted in [1, 2] {
        let mut mutations = ratchet_mutations();
        mutations.remove(omitted);
        assert_eq!(
            original
                .stage_transaction(transaction(&original, mutations))
                .err(),
            Some(RepositoryError::InvalidStateAdvance)
        );
        assert_eq!(encode_snapshot_v1(&original).unwrap(), before);
    }
}

#[test]
fn capacity_failure_after_an_earlier_mutation_leaves_original_exact() {
    let mut original = model();
    // Exercise the existing boundary without thousands of unrelated commits.
    original.prekey_claims = (0..MAX_PREKEY_CLAIMS)
        .map(|index| handle(u64::try_from(index).unwrap()))
        .collect();
    let before = encode_snapshot_v1(&original).unwrap();
    let nonce = StateAeadNonce::from_opaque_bytes([11; 12]).unwrap();
    assert_eq!(
        original
            .stage_transaction(transaction(
                &original,
                vec![
                    RepositoryMutation::ClaimStateAeadNonce(nonce),
                    RepositoryMutation::ConsumePrekey(handle(u64::MAX)),
                ],
            ))
            .err(),
        Some(RepositoryError::CapacityExceeded)
    );
    assert!(!original.has_state_aead_nonce(nonce));
    assert_eq!(encode_snapshot_v1(&original).unwrap(), before);
}

#[test]
fn exhausted_generation_refuses_without_applying_any_claim() {
    let mut original = model();
    original.generation = StoreGeneration::new(u64::MAX).unwrap();
    let before = encode_snapshot_v1(&original).unwrap();
    assert_eq!(
        original
            .stage_transaction(transaction(
                &original,
                vec![RepositoryMutation::ConsumePrekey(handle(12))],
            ))
            .err(),
        Some(RepositoryError::GenerationExhausted)
    );
    assert!(!original.has_prekey_claim(handle(12)));
    assert_eq!(encode_snapshot_v1(&original).unwrap(), before);
}
