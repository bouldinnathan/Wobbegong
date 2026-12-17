use super::*;
use crate::model_clone_backing::{add, multiply};
use crate::staging_backing::scratch_backing;
use crate::staging_growth::{Growth, possible_rows, tree_growth};
use crate::{RepositoryContractModel, encode_snapshot_v1};

const CLONE_LIMIT: usize = 64 * 1024 * 1024;
const WORK_LIMIT: usize = 256 * 1024 * 1024;

fn model() -> RepositoryContractModel {
    RepositoryContractModel::new(
        profile(),
        anchor().generation(),
        anchor().writer_epoch(),
        anchor().tip(),
    )
}
fn tx(
    model: &RepositoryContractModel,
    mutations: Vec<RepositoryMutation>,
) -> RepositoryTransaction {
    RepositoryTransaction::new_canonical(profile(), model.anchor(), mutations).unwrap()
}
fn numbered(index: u64) -> OpaqueStateHandle {
    let mut bytes = [1; 32];
    bytes[..8].copy_from_slice(&index.to_be_bytes());
    OpaqueStateHandle::from_opaque_bytes(bytes).unwrap()
}
fn retained(model: &RepositoryContractModel, input: &RepositoryTransaction) -> usize {
    add(
        multiply(2, model.clone_backing_bound_v1().unwrap()).unwrap(),
        multiply(2, input.backing_bound_v1().unwrap()).unwrap(),
    )
    .unwrap()
}

#[test]
fn every_mutation_family_has_a_finite_preflight_without_altering_encoding() {
    let original = model();
    let mutations = super::backing_tests::all_input_mutations();
    let tags = mutations
        .iter()
        .map(|m| encode_mutation(m).unwrap().0)
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(tags, (0..=41).collect());
    for mutation in mutations {
        let input = tx(&original, vec![mutation]);
        let before = encode_transaction_v1(profile(), &input).unwrap();
        let bound = original.staging_backing_bound_v1(&input).unwrap();
        assert!(bound > retained(&original, &input));
        assert!(bound < WORK_LIMIT);
        assert_eq!(encode_transaction_v1(profile(), &input).unwrap(), before);
    }
}

#[test]
fn exact_working_ceiling_accepts_and_one_byte_short_refuses_atomically() {
    let original = model();
    let input = || {
        tx(
            &original,
            vec![RepositoryMutation::ConsumePrekey(handle(15))],
        )
    };
    let before = encode_snapshot_v1(&original).unwrap();
    let bound = original.staging_backing_bound_v1(&input()).unwrap();
    assert_eq!(
        original
            .stage_transaction_with_backing_limits(input(), CLONE_LIMIT, bound - 1)
            .err(),
        Some(RepositoryError::CapacityExceeded)
    );
    let (candidate, commit) = original
        .stage_transaction_with_backing_limits(input(), CLONE_LIMIT, bound)
        .unwrap();
    let (legacy, legacy_commit) = original.stage_transaction(input()).unwrap();
    assert_eq!(commit, legacy_commit);
    assert_eq!(
        encode_snapshot_v1(&candidate).unwrap(),
        encode_snapshot_v1(&legacy).unwrap()
    );
    assert!(candidate.has_prekey_claim(handle(15)));
    assert!(!original.has_prekey_claim(handle(15)));
    assert_eq!(encode_snapshot_v1(&original).unwrap(), before);
}

#[test]
fn preflight_precedes_allocating_coupling_validation_but_does_not_replace_it() {
    let original = model();
    let input = || {
        tx(
            &original,
            vec![RepositoryMutation::CommitIncoming(Box::new(
                incoming_batch(false),
            ))],
        )
    };
    let expected = original.stage_transaction(input()).err().unwrap();
    assert_ne!(expected, RepositoryError::CapacityExceeded);
    assert_eq!(
        original
            .stage_transaction_with_backing_limits(input(), CLONE_LIMIT, 0)
            .err(),
        Some(RepositoryError::CapacityExceeded)
    );
    let bound = original.staging_backing_bound_v1(&input()).unwrap();
    assert_eq!(
        original
            .stage_transaction_with_backing_limits(input(), CLONE_LIMIT, bound)
            .err(),
        Some(expected)
    );
    assert_eq!(original.anchor(), anchor());
}

#[test]
fn cas_precedes_working_limit_and_all_three_anchor_checks_remain() {
    let original = model();
    let input = || {
        tx(
            &original,
            vec![RepositoryMutation::ConsumePrekey(handle(16))],
        )
    };
    let mut stale = input();
    stale.expected_writer_epoch = WriterEpoch::from_opaque_bytes([88; 16]).unwrap();
    assert_eq!(
        original
            .stage_transaction_with_backing_limits(stale, 0, 0)
            .err(),
        Some(RepositoryError::StaleWriterEpoch)
    );
    let mut stale = input();
    stale.expected_generation = StoreGeneration::new(999).unwrap();
    assert_eq!(
        original
            .stage_transaction_with_backing_limits(stale, 0, 0)
            .err(),
        Some(RepositoryError::StaleGeneration)
    );
    let mut stale = input();
    stale.expected_store_tip = AuthenticatedStoreTip::from_opaque_bytes([88; 32]).unwrap();
    assert_eq!(
        original
            .stage_transaction_with_backing_limits(stale, 0, 0)
            .err(),
        Some(RepositoryError::ForkOrRollback)
    );
}

#[test]
fn sufficient_working_backing_never_waives_source_or_final_clone_ceiling() {
    let original = model();
    let input = || {
        tx(
            &original,
            vec![RepositoryMutation::PutReassembly {
                handle: handle(20),
                sealed_state: SealedState::from_sealed_bytes(&[21; 4096]).unwrap(),
            }],
        )
    };
    let source = original.clone_backing_bound_v1().unwrap();
    let bound = original.staging_backing_bound_v1(&input()).unwrap();
    for limit in [source - 1, source] {
        assert_eq!(
            original
                .stage_transaction_with_backing_limits(input(), limit, bound)
                .err(),
            Some(RepositoryError::CapacityExceeded)
        );
    }
    let (candidate, _) = original
        .stage_transaction_with_backing_limits(input(), CLONE_LIMIT, bound)
        .unwrap();
    assert!(candidate.clone_backing_bound_v1().unwrap() > source);
    assert!(original.reassembly.is_empty());
}

#[test]
fn long_existing_tree_and_many_insertions_fit_the_projected_growth() {
    let mut original = model();
    let seed = tx(
        &original,
        (0..1000)
            .map(|i| RepositoryMutation::ConsumePrekey(numbered(i)))
            .collect(),
    );
    original.transact(seed).unwrap();
    let input = tx(
        &original,
        (1000..1500)
            .map(|i| RepositoryMutation::ConsumePrekey(numbered(i)))
            .collect(),
    );
    let bound = original.staging_backing_bound_v1(&input).unwrap();
    let input_bytes = input.backing_bound_v1().unwrap();
    let (candidate, _) = original
        .stage_transaction_with_backing_limits(input, CLONE_LIMIT, bound)
        .unwrap();
    assert!(bound < WORK_LIMIT);
    assert!(
        bound
            >= original.clone_backing_bound_v1().unwrap()
                + candidate.clone_backing_bound_v1().unwrap()
                + input_bytes
    );
    assert_eq!(candidate.prekey_claims.len(), 1500);
    assert_eq!(original.prekey_claims.len(), 1000);
    assert!(!original.has_prekey_claim(numbered(1499)));
}

#[test]
fn deletion_gets_no_early_credit_and_late_failure_discards_prior_mutations() {
    let mut original = model();
    original
        .transact(tx(
            &original,
            vec![RepositoryMutation::PutEncryptedContent(
                EncryptedContentRecord::new(
                    handle(25),
                    SealedState::from_sealed_bytes(&[26; 4096]).unwrap(),
                    sealed(27),
                ),
            )],
        ))
        .unwrap();
    let input = tx(
        &original,
        vec![
            RepositoryMutation::CryptoEraseOwned {
                target: handle(25),
                tombstone: TombstoneRecord::new(handle(25), sealed(28)),
            },
            RepositoryMutation::ConsumePrekey(handle(29)),
            RepositoryMutation::ConsumePrekey(handle(29)),
        ],
    );
    let before = encode_snapshot_v1(&original).unwrap();
    let bound = original.staging_backing_bound_v1(&input).unwrap();
    assert!(bound > retained(&original, &input));
    assert_eq!(
        original
            .stage_transaction_with_backing_limits(input, CLONE_LIMIT, bound)
            .err(),
        Some(RepositoryError::PrekeyAlreadyConsumed)
    );
    assert_eq!(encode_snapshot_v1(&original).unwrap(), before);
    assert!(original.has_content_material(handle(25)));
    assert!(!original.has_prekey_claim(handle(29)));
}

#[test]
fn event_fanout_stages_real_indexes_and_covers_operation_vector_copy() {
    let original = model();
    let mut mutations = vec![
        RepositoryMutation::ClaimReplay(handle(30)),
        RepositoryMutation::PutEncryptedContent(EncryptedContentRecord::new(
            handle(31),
            sealed(32),
            sealed(33),
        )),
    ];
    for i in 40..72 {
        let submission = submission(i, i + 1);
        mutations.push(RepositoryMutation::PutOutboxIntent(OutboxIntent::new(
            submission.clone(),
            1,
        )));
        mutations.push(RepositoryMutation::PutDeliveryAttempt(
            DeliveryAttempt::new(
                operation(i),
                1,
                AttemptNonce::from_opaque_bytes([i; 12]).unwrap(),
                submission,
            )
            .unwrap(),
        ));
    }
    mutations.push(RepositoryMutation::RecordEventCommit(
        EventCommitIntent::new(
            handle(30),
            handle(31),
            [34; 32],
            (40..72).map(operation).collect(),
        )
        .unwrap(),
    ));
    let input = tx(&original, mutations);
    let bound = original.staging_backing_bound_v1(&input).unwrap();
    let retained_bytes =
        original.clone_backing_bound_v1().unwrap() + input.backing_bound_v1().unwrap();
    let (candidate, _) = original
        .stage_transaction_with_backing_limits(input, CLONE_LIMIT, WORK_LIMIT)
        .unwrap();
    assert!(bound > retained_bytes + candidate.clone_backing_bound_v1().unwrap());
    assert_eq!(candidate.event_operation_claims.len(), 32);
    assert_eq!(
        candidate.event_commits[&handle(30)]
            .intent
            .operation_ids
            .len(),
        32
    );
    assert!(original.event_commits.is_empty());
}

#[test]
fn nested_recovery_fanout_and_unused_capacity_cannot_hide_in_cached_length() {
    let original = model();
    let mutation = all_mutations()
        .into_iter()
        .find(|m| matches!(m, RepositoryMutation::CommitRecoveryImportHistory(_)))
        .unwrap();
    let mut input = tx(&original, vec![mutation]);
    let old_rows = possible_rows(&input.mutations).unwrap();
    let old_bound = original.staging_backing_bound_v1(&input).unwrap();
    let RepositoryMutation::CommitRecoveryImportHistory(install) = &mut input.mutations[0] else {
        panic!()
    };
    // A malformed internal batch is still bounded before any coupling validator.
    let record = install.batch.live_content[0].clone();
    install
        .batch
        .live_content
        .extend(std::iter::repeat_n(record, 100));
    install.batch.tombstones = Vec::with_capacity(4096);
    install.batch.encoded_len = 0;
    let rows = possible_rows(&input.mutations).unwrap();
    assert_eq!(rows - old_rows, 100);
    assert!(
        original.staging_backing_bound_v1(&input).unwrap()
            > old_bound + 2 * 4096 * std::mem::size_of::<TombstoneRecord>()
    );
    assert_eq!(
        original
            .stage_transaction_with_backing_limits(input, CLONE_LIMIT, old_bound)
            .err(),
        Some(RepositoryError::CapacityExceeded)
    );
    assert!(original.content.is_empty());
}

#[test]
fn nested_ack_sets_and_replacement_growth_use_existing_tree_height() {
    let mut original = model();
    original
        .transact(tx(
            &original,
            vec![RepositoryMutation::PutOutboxIntent(OutboxIntent::new(
                submission(80, 81),
                1,
            ))],
        ))
        .unwrap();
    let fresh = RepositoryMutation::RecordVerifiedDeviceAck {
        operation_id: operation(80),
        claim: OpaqueAckClaim::from_opaque_bytes([82; 32]).unwrap(),
    };
    let small_growth = Growth::new(&original, 5).mutation(&fresh).unwrap();
    for i in 0_u64..1000 {
        original
            .ack_claims
            .entry(operation(80))
            .or_default()
            .insert(OpaqueAckClaim::from_opaque_bytes(numbered(i).as_bytes()).unwrap());
    }
    assert!(Growth::new(&original, 5).mutation(&fresh).unwrap() > small_growth);
    let input = tx(&original, vec![fresh]);
    let (candidate, _) = original
        .stage_transaction_with_backing_limits(input, CLONE_LIMIT, WORK_LIMIT)
        .unwrap();
    assert_eq!(candidate.ack_claims[&operation(80)].len(), 1001);
    assert_eq!(original.ack_claims[&operation(80)].len(), 1000);
    let replacement = RepositoryMutation::PutOutboxIntent(OutboxIntent::new(submission(80, 81), 1));
    assert!(Growth::new(&original, 5).mutation(&replacement).unwrap() > 0);
}

#[test]
fn scratch_and_tree_arithmetic_refuse_overflow_without_allocation() {
    assert_eq!(
        scratch_backing(usize::MAX),
        Err(RepositoryError::CapacityExceeded)
    );
    assert_eq!(
        tree_growth::<OpaqueStateHandle, ()>(usize::MAX, 1, 1),
        Err(RepositoryError::CapacityExceeded)
    );
    assert_eq!(
        tree_growth::<OpaqueStateHandle, ()>(0, 1, usize::MAX),
        Err(RepositoryError::CapacityExceeded)
    );
    assert!(scratch_backing(100).unwrap() > scratch_backing(1).unwrap());
}
