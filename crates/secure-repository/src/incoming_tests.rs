//! Synthetic sealed incoming contracts, not decryption or native durability proof.

#[path = "incoming_ack_tests.rs"]
mod ack_queue_tests;

#[path = "incoming_catalog_tests.rs"]
mod catalog_tests;

use super::*;
use wobbegong_carrier_api::{ExactCiphertext, Expiry, Lane, OpaqueRouteHandle};
use wobbegong_secure_wire::{CarrierEnvelopeV1, WireProfileId, encode_v1};

fn handle(byte: u8) -> OpaqueStateHandle {
    OpaqueStateHandle::from_opaque_bytes([byte; 32]).unwrap()
}

fn nonce(byte: u8) -> StateAeadNonce {
    StateAeadNonce::from_opaque_bytes([byte; 12]).unwrap()
}

fn sealed(byte: u8) -> SealedState {
    SealedState::from_sealed_bytes(&[byte; 32]).unwrap()
}

fn empty() -> RepositoryContractModel {
    RepositoryContractModel::new(
        RepositoryProfile::new(1, 1).unwrap(),
        StoreGeneration::new(1).unwrap(),
        WriterEpoch::from_opaque_bytes([2; 16]).unwrap(),
        AuthenticatedStoreTip::from_opaque_bytes([3; 32]).unwrap(),
    )
}

fn canonical(
    model: &RepositoryContractModel,
    mutations: Vec<RepositoryMutation>,
) -> RepositoryTransaction {
    RepositoryTransaction::new_canonical(model.profile(), model.anchor(), mutations).unwrap()
}

// Rejection fixtures deliberately bypass codec validation to exercise the
// model boundary itself. This synthetic next tip is not cryptographic evidence.
fn direct(
    model: &RepositoryContractModel,
    mutations: Vec<RepositoryMutation>,
) -> RepositoryTransaction {
    let mut next = [0x69; 32];
    next[..8].copy_from_slice(
        &model
            .generation()
            .get()
            .checked_add(1)
            .unwrap()
            .to_be_bytes(),
    );
    RepositoryTransaction::new(
        model.generation,
        model.writer_epoch,
        model.store_tip,
        AuthenticatedStoreTip::from_opaque_bytes(next).unwrap(),
        mutations,
    )
    .unwrap()
}

fn account(revision: u64, nonce_byte: u8) -> LocalOlmAccountRecord {
    LocalOlmAccountRecord::new(
        handle(200),
        handle(201),
        revision,
        sealed(nonce_byte),
        nonce(nonce_byte),
    )
    .unwrap()
}

fn installed(with_account: bool) -> RepositoryContractModel {
    let mut model = empty();
    let identity = IdentityStateRecord::new(
        handle(200),
        handle(201),
        1,
        handle(202),
        None,
        sealed(203),
        sealed(204),
        nonce(10),
        nonce(11),
    )
    .unwrap();
    let history = IdentityHistoryStateRecord::new(
        identity.identity_commitment(),
        1,
        identity.manifest_digest(),
        handle(205),
        sealed(206),
        nonce(12),
    )
    .unwrap();
    model
        .transact(canonical(
            &model,
            vec![
                RepositoryMutation::ClaimStateAeadNonce(nonce(10)),
                RepositoryMutation::ClaimStateAeadNonce(nonce(11)),
                RepositoryMutation::ClaimStateAeadNonce(nonce(12)),
                RepositoryMutation::InitializeIdentityWithHistory { identity, history },
            ],
        ))
        .unwrap();
    if with_account {
        model
            .transact(canonical(
                &model,
                vec![
                    RepositoryMutation::ClaimStateAeadNonce(nonce(13)),
                    RepositoryMutation::AdvanceLocalOlmAccount {
                        expected_revision: 0,
                        record: account(1, 13),
                    },
                ],
            ))
            .unwrap();
    }
    model
}

fn first() -> IncomingCommitBatch {
    IncomingCommitBatch::new(
        handle(100),
        [104; 32],
        EncryptedContentRecord::new(handle(101), sealed(105), sealed(106)),
        nonce(30),
        RatchetAdvance::new_coupled(handle(102), 0, 1, sealed(107), nonce(31), Some(handle(103)))
            .unwrap(),
        PendingIncomingAck::new(nonce(32), sealed(108)).unwrap(),
        Some(IncomingPrekeyAdvance::new(1, account(2, 33)).unwrap()),
    )
    .unwrap()
}

fn subsequent() -> IncomingCommitBatch {
    IncomingCommitBatch::new(
        handle(90),
        [114; 32],
        EncryptedContentRecord::new(handle(111), sealed(115), sealed(116)),
        nonce(40),
        RatchetAdvance::new_coupled(handle(102), 1, 2, sealed(117), nonce(41), None).unwrap(),
        PendingIncomingAck::new(nonce(42), sealed(118)).unwrap(),
        None,
    )
    .unwrap()
}

fn fresh_first() -> IncomingCommitBatch {
    let mut batch = first();
    batch.replay_claim = handle(120);
    batch.request_digest = [124; 32];
    batch.content = EncryptedContentRecord::new(handle(121), sealed(125), sealed(126));
    batch.wrapping_nonce = nonce(50);
    batch.ratchet =
        RatchetAdvance::new_coupled(handle(122), 0, 1, sealed(127), nonce(51), Some(handle(123)))
            .unwrap();
    batch.pending_ack = PendingIncomingAck::new(nonce(52), sealed(128)).unwrap();
    batch.account = Some(IncomingPrekeyAdvance::new(2, account(3, 53)).unwrap());
    batch
}

fn mutations(batch: &IncomingCommitBatch) -> Vec<RepositoryMutation> {
    let mut result: Vec<_> = batch
        .nonces()
        .into_iter()
        .map(RepositoryMutation::ClaimStateAeadNonce)
        .collect();
    result.push(RepositoryMutation::CommitIncoming(Box::new(batch.clone())));
    result
}

fn commit(model: &mut RepositoryContractModel, batch: &IncomingCommitBatch) -> ContractCommit {
    model.transact(canonical(model, mutations(batch))).unwrap()
}

fn snapshot(model: &RepositoryContractModel) -> CanonicalRepositorySnapshot {
    encode_snapshot_v1(model).unwrap()
}

fn unchanged(model: &RepositoryContractModel, before: &CanonicalRepositorySnapshot) {
    let same = snapshot(model).as_bytes() == before.as_bytes();
    assert!(
        same,
        "synthetic incoming rejection changed the complete snapshot"
    );
}

fn refused(
    model: &mut RepositoryContractModel,
    changes: Vec<RepositoryMutation>,
    expected: RepositoryError,
) {
    let before = snapshot(model);
    let anchor = model.anchor();
    assert_eq!(model.transact(direct(model, changes)), Err(expected));
    assert_eq!(model.anchor(), anchor);
    unchanged(model, &before);
}

fn reopened(model: &RepositoryContractModel) -> RepositoryContractModel {
    let bytes = snapshot(model);
    let restored = decode_snapshot_v1(bytes.as_bytes(), model.profile()).unwrap();
    assert_eq!(restored.anchor(), model.anchor());
    unchanged(&restored, &bytes);
    restored
}

fn assert_no_delivery(model: &RepositoryContractModel) {
    assert!(model.outbox.is_empty());
    assert!(model.attempts.is_empty());
    assert!(model.used_nonces.is_empty());
    assert!(model.ack_claims.is_empty());
    assert!(model.event_commits.is_empty());
    assert!(model.event_operation_claims.is_empty());
}

fn outgoing() -> OutboxIntent {
    let route = [181; 32];
    let bytes = encode_v1(
        &CarrierEnvelopeV1::new(
            WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
            Lane::Standard,
            10_000,
            route,
            vec![182; 32],
        )
        .unwrap(),
    )
    .unwrap()
    .into_bytes();
    OutboxIntent::new(
        SealedSubmission::new(
            DurableOperationId::from_opaque_bytes([180; 32]).unwrap(),
            OpaqueRouteHandle::from_opaque_bytes(route).unwrap(),
            Lane::Standard,
            Expiry::from_unix_ms_bucket(10_000).unwrap(),
            ExactCiphertext::from_canonical_bytes(&bytes).unwrap(),
        )
        .unwrap(),
        1,
    )
}

#[test]
fn incoming_constructor_bounds_and_redacted_diagnostics_are_exact() {
    assert_eq!(MAX_PENDING_INCOMING_ACK_BYTES, 4_096);
    let maximum = SealedState::from_sealed_bytes(&vec![0xa7; 4_096]).unwrap();
    let ack = PendingIncomingAck::new(nonce(20), maximum.clone()).unwrap();
    assert_eq!(ack.nonce(), nonce(20));
    assert_eq!(ack.sealed_state(), &maximum);
    assert_eq!(format!("{ack:?}"), "PendingIncomingAck([REDACTED])");
    assert_eq!(
        PendingIncomingAck::new(
            nonce(20),
            SealedState::from_sealed_bytes(&vec![0xa7; 4_097]).unwrap()
        ),
        Err(RepositoryError::InvalidIncomingCommit)
    );
    for (expected, revision) in [(0, 1), (1, 1), (1, 3), (u64::MAX, u64::MAX)] {
        assert_eq!(
            IncomingPrekeyAdvance::new(expected, account(revision, 21)),
            Err(RepositoryError::InvalidIncomingCommit)
        );
    }
    let advance = IncomingPrekeyAdvance::new(1, account(2, 21)).unwrap();
    assert_eq!(format!("{advance:?}"), "IncomingPrekeyAdvance([REDACTED])");
    assert_eq!(format!("{:?}", first()), "IncomingCommitBatch([REDACTED])");
    let mut model = installed(true);
    commit(&mut model, &first());
    assert_eq!(
        format!("{:?}", model.incoming_commit(handle(100)).unwrap()),
        "IncomingCommitRecord([REDACTED])"
    );
}

#[test]
fn incoming_constructor_rejects_uncoupled_roles_and_nonce_aliases() {
    let mut invalid = Vec::new();
    let mut batch = first();
    batch.request_digest = [0; 32];
    invalid.push(batch);
    let mut batch = first();
    batch.account = None;
    invalid.push(batch);
    let mut batch = subsequent();
    batch.account = first().account;
    invalid.push(batch);
    let mut batch = first();
    batch.ratchet = RatchetAdvance::new(handle(102), 0, 1, sealed(1)).unwrap();
    invalid.push(batch);
    for alias in [nonce(30), nonce(31), nonce(33)] {
        let mut batch = first();
        batch.pending_ack.nonce = alias;
        invalid.push(batch);
    }
    let mut batch = first();
    batch.account.as_mut().unwrap().record.nonce = nonce(31);
    invalid.push(batch);
    let mut batch = first();
    batch.ratchet.first_use_prekey_claim = None;
    invalid.push(batch);
    let mut batch = subsequent();
    batch.ratchet.first_use_prekey_claim = Some(handle(103));
    invalid.push(batch);
    for batch in invalid {
        assert_eq!(
            IncomingCommitBatch::new(
                batch.replay_claim,
                batch.request_digest,
                batch.content,
                batch.wrapping_nonce,
                batch.ratchet,
                batch.pending_ack,
                batch.account,
            ),
            Err(RepositoryError::InvalidIncomingCommit)
        );
    }
    assert!(first().validate().is_ok());
    assert!(subsequent().validate().is_ok());
}

#[test]
fn incoming_first_and_subsequent_restart_retain_original_receipts_without_delivery() {
    let mut model = installed(true);
    assert_eq!(model.incoming_commit_handles().len(), 0);
    assert!(model.incoming_commit(handle(100)).is_none());
    let identity = model.identity_state().unwrap().clone();
    let history = model.identity_history_state().unwrap().clone();
    let first_batch = first();
    let applied = commit(&mut model, &first_batch);
    let receipt = model.incoming_commit(handle(100)).unwrap().clone();
    assert_eq!(receipt.contract_commit(), applied);
    assert_eq!(receipt.content_handle(), handle(101));
    assert_eq!(receipt.ratchet_handle(), handle(102));
    assert_eq!(receipt.ratchet_version(), 1);
    assert!(receipt.matches_request_digest([104; 32]));
    assert!(!receipt.matches_request_digest([105; 32]));
    assert_eq!(receipt.pending_ack(), &first_batch.pending_ack);
    assert_eq!(model.local_olm_account().unwrap().revision(), 2);
    assert!(model.has_prekey_claim(handle(103)));
    assert!(model.ratchet_claims_coupled(handle(102), handle(103), nonce(31)));
    assert_eq!(
        model.recovered_object_state_nonce(handle(101)),
        Some(nonce(30))
    );
    assert_no_delivery(&model);
    model = reopened(&model);
    let retained_account = model.local_olm_account().unwrap().clone();
    let second_commit = commit(&mut model, &subsequent());
    assert_eq!(model.local_olm_account(), Some(&retained_account));
    assert_eq!(model.prekey_claims.len(), 1);
    assert_eq!(model.ratchet_version(handle(102)), Some(2));
    assert!(model.ratchet_claims_coupled(handle(102), handle(103), nonce(41)));
    assert_eq!(model.incoming_commit(handle(100)), Some(&receipt));
    assert_eq!(
        model.incoming_commit(handle(90)).unwrap().contract_commit(),
        second_commit
    );
    assert_eq!(
        model.incoming_commit_handles().collect::<Vec<_>>(),
        [handle(90), handle(100)]
    );
    assert_eq!(model.identity_state(), Some(&identity));
    assert_eq!(model.identity_history_state(), Some(&history));
    let after = reopened(&model);
    assert_eq!(after.incoming_commit(handle(100)), Some(&receipt));
    assert_eq!(
        after
            .incoming_commit(handle(100))
            .unwrap()
            .contract_commit(),
        applied
    );
    assert_no_delivery(&after);
}

#[test]
fn incoming_requires_installed_identity_history_and_preexisting_account() {
    let mut no_history = installed(false);
    no_history.identity_history_state = None;
    for mut model in [empty(), no_history] {
        refused(
            &mut model,
            mutations(&first()),
            RepositoryError::InvalidIncomingCommit,
        );
    }
    let mut no_account = installed(false);
    refused(
        &mut no_account,
        mutations(&first()),
        RepositoryError::InvalidStateAdvance,
    );
    let mut valid = installed(true);
    commit(&mut valid, &first());
}

#[test]
fn incoming_exact_and_changed_duplicates_cannot_apply_twice() {
    let mut model = installed(true);
    let batch = first();
    commit(&mut model, &batch);
    let original = model.incoming_commit(handle(100)).unwrap().clone();
    // Exact bytes retain their already claimed nonces; a raw repeated write is refused.
    refused(
        &mut model,
        mutations(&batch),
        RepositoryError::StateAeadNonceReuse,
    );
    for change_digest in [false, true] {
        let mut retry = fresh_first();
        retry.replay_claim = handle(100);
        if !change_digest {
            retry.request_digest = batch.request_digest;
        }
        refused(
            &mut model,
            mutations(&retry),
            RepositoryError::InvalidIncomingCommit,
        );
    }
    assert_eq!(model.incoming_commit(handle(100)), Some(&original));
    assert_eq!(model.incoming_commit_handles().len(), 1);
    assert_eq!(model.local_olm_account().unwrap().revision(), 2);
}

#[test]
fn incoming_existing_replay_prekey_or_content_rejects_the_whole_effect() {
    for (prior, error) in [
        (
            RepositoryMutation::ClaimReplay(handle(100)),
            RepositoryError::ReplayDetected,
        ),
        (
            RepositoryMutation::ConsumePrekey(handle(103)),
            RepositoryError::PrekeyAlreadyConsumed,
        ),
        (
            RepositoryMutation::PutEncryptedContent(first().content),
            RepositoryError::InvalidIncomingCommit,
        ),
    ] {
        let mut model = installed(true);
        model.transact(canonical(&model, vec![prior])).unwrap();
        refused(&mut model, mutations(&first()), error);
        assert_eq!(model.local_olm_account().unwrap().revision(), 1);
        assert!(model.ratchet_state(handle(102)).is_none());
        assert!(model.incoming_commit(handle(100)).is_none());
        assert_no_delivery(&model);
    }
}

#[test]
fn incoming_nonce_claims_are_exact_fresh_unique_and_complete() {
    let mut model = installed(true);
    let mut reversed = mutations(&first());
    reversed.rotate_right(1);
    refused(&mut model, reversed, RepositoryError::InvalidIncomingCommit);
    for omitted in 0..4 {
        let mut changes = mutations(&first());
        changes.remove(omitted);
        refused(&mut model, changes, RepositoryError::InvalidIncomingCommit);
    }
    let mut extra = mutations(&first());
    extra.insert(0, RepositoryMutation::ClaimStateAeadNonce(nonce(99)));
    refused(&mut model, extra, RepositoryError::InvalidIncomingCommit);
    let mut repeated = mutations(&first());
    repeated[1] = repeated[0].clone();
    refused(&mut model, repeated, RepositoryError::InvalidIncomingCommit);
    let mut repeated = mutations(&first());
    repeated.push(repeated[0].clone());
    refused(&mut model, repeated, RepositoryError::InvalidIncomingCommit);
    for field in 0..4 {
        let mut batch = first();
        match field {
            0 => batch.wrapping_nonce = nonce(10),
            1 => batch.ratchet.state_aead_nonce = Some(nonce(10)),
            2 => batch.pending_ack.nonce = nonce(10),
            3 => batch.account.as_mut().unwrap().record.nonce = nonce(10),
            _ => unreachable!(),
        }
        refused(
            &mut model,
            mutations(&batch),
            RepositoryError::StateAeadNonceReuse,
        );
    }
    commit(&mut model, &first());
}

#[test]
fn incoming_cannot_mix_batches_outgoing_recovery_or_unrelated_mutations() {
    let mut model = installed(true);
    for extra in [
        RepositoryMutation::CommitIncoming(Box::new(first())),
        RepositoryMutation::PutOutboxIntent(outgoing()),
        RepositoryMutation::RecordLegacyRecoveryImport(handle(180)),
        RepositoryMutation::ClaimReplay(handle(181)),
        RepositoryMutation::ConsumePrekey(handle(182)),
        RepositoryMutation::PutReassembly {
            handle: handle(183),
            sealed_state: sealed(184),
        },
    ] {
        let mut changes = mutations(&first());
        changes.push(extra);
        refused(&mut model, changes, RepositoryError::InvalidIncomingCommit);
    }
    assert_no_delivery(&model);
    commit(&mut model, &first());
}

#[test]
fn incoming_stale_account_and_wrong_owner_roll_back_internal_claims() {
    let mut model = installed(true);
    let mut stale = first();
    stale.account = Some(IncomingPrekeyAdvance::new(2, account(3, 33)).unwrap());
    refused(
        &mut model,
        mutations(&stale),
        RepositoryError::InvalidStateAdvance,
    );
    for identity in [true, false] {
        let mut wrong = first();
        let record = &mut wrong.account.as_mut().unwrap().record;
        if identity {
            record.identity_commitment = handle(199);
        } else {
            record.local_device_commitment = handle(199);
        }
        refused(
            &mut model,
            mutations(&wrong),
            RepositoryError::InvalidStateAdvance,
        );
    }
    assert!(!model.has_prekey_claim(handle(103)));
    assert!(!model.replay_claims.contains(&handle(100)));
    assert!(model.incoming_commit(handle(100)).is_none());
    commit(&mut model, &first());
}

#[test]
fn incoming_stale_ratchet_rolls_back_account_content_replay_and_ack() {
    let mut model = installed(true);
    commit(&mut model, &first());
    let mut stale = fresh_first();
    stale.ratchet.handle = handle(102);
    refused(
        &mut model,
        mutations(&stale),
        RepositoryError::StaleRatchetState,
    );
    assert_eq!(model.local_olm_account().unwrap().revision(), 2);
    assert!(!model.has_prekey_claim(handle(123)));
    assert!(!model.replay_claims.contains(&handle(120)));
    assert!(model.encrypted_content(handle(121)).is_none());
    assert!(model.incoming_commit(handle(120)).is_none());
    commit(&mut model, &fresh_first());
    assert_eq!(model.local_olm_account().unwrap().revision(), 3);
}

#[test]
fn incoming_subsequent_requires_an_existing_coupled_session() {
    let mut missing = installed(true);
    refused(
        &mut missing,
        mutations(&subsequent()),
        RepositoryError::InvalidIncomingCommit,
    );
    let mut uncoupled = installed(true);
    uncoupled
        .transact(canonical(
            &uncoupled,
            vec![RepositoryMutation::AdvanceRatchet(
                RatchetAdvance::new(handle(102), 0, 1, sealed(150)).unwrap(),
            )],
        ))
        .unwrap();
    refused(
        &mut uncoupled,
        mutations(&subsequent()),
        RepositoryError::InvalidIncomingCommit,
    );
    let mut valid = installed(true);
    commit(&mut valid, &first());
    commit(&mut valid, &subsequent());
}

#[test]
fn incoming_subsequent_on_coupled_outbound_session_needs_no_local_account() {
    let mut model = installed(false);
    let ratchet =
        RatchetAdvance::new_coupled(handle(102), 0, 1, sealed(150), nonce(61), Some(handle(151)))
            .unwrap();
    model
        .transact(canonical(
            &model,
            vec![
                RepositoryMutation::ClaimStateAeadNonce(nonce(61)),
                RepositoryMutation::ConsumePrekey(handle(151)),
                RepositoryMutation::AdvanceRatchet(ratchet),
            ],
        ))
        .unwrap();
    assert!(model.local_olm_account().is_none());
    let applied = commit(&mut model, &subsequent());
    let receipt = model.incoming_commit(handle(90)).unwrap();
    assert_eq!(receipt.contract_commit(), applied);
    assert_eq!(receipt.ratchet_version(), 2);
    assert!(receipt.local_account_revision.is_none());
    assert!(receipt.first_use_prekey_claim.is_none());
    let restarted = reopened(&model);
    assert!(restarted.local_olm_account().is_none());
    assert_eq!(restarted.incoming_commit(handle(90)), Some(receipt));
    assert_eq!(restarted.prekey_claims.len(), 1);
    assert!(restarted.ratchet_claims_coupled(handle(102), handle(151), nonce(41)));
    assert_no_delivery(&restarted);
}

#[test]
fn incoming_receipt_survives_later_coupled_advance_but_not_coupling_erasure() {
    let mut model = installed(true);
    commit(&mut model, &first());
    let receipt = model.incoming_commit(handle(100)).unwrap().clone();
    let uncoupled = RatchetAdvance::new(handle(102), 1, 2, sealed(150)).unwrap();
    refused(
        &mut model,
        vec![RepositoryMutation::AdvanceRatchet(uncoupled)],
        RepositoryError::InvalidStateAdvance,
    );
    let coupled =
        RatchetAdvance::new_coupled(handle(102), 1, 2, sealed(150), nonce(60), None).unwrap();
    model
        .transact(canonical(
            &model,
            vec![
                RepositoryMutation::ClaimStateAeadNonce(nonce(60)),
                RepositoryMutation::AdvanceRatchet(coupled),
            ],
        ))
        .unwrap();
    let restarted = reopened(&model);
    assert_eq!(restarted.incoming_commit(handle(100)), Some(&receipt));
    assert!(restarted.ratchet_claims_coupled(handle(102), handle(103), nonce(60)));
}

#[test]
fn incoming_each_receipt_map_independently_prevents_pristine_recovery_target() {
    let mut source = installed(true);
    commit(&mut source, &first());
    let receipt = source.incoming_commit(handle(100)).unwrap().clone();
    let mut records_only = empty();
    assert!(records_only.target_state_is_empty_except_offer_and_nonces());
    records_only.incoming_commits.insert(handle(100), receipt);
    assert!(!records_only.target_state_is_empty_except_offer_and_nonces());
    assert!(records_only.incoming_content_claims.is_empty());
    let mut claims_only = empty();
    assert!(claims_only.target_state_is_empty_except_offer_and_nonces());
    claims_only
        .incoming_content_claims
        .insert(handle(101), handle(100));
    assert!(!claims_only.target_state_is_empty_except_offer_and_nonces());
    assert!(claims_only.incoming_commits.is_empty());
}

#[test]
fn incoming_store_cas_refuses_stale_generation_writer_and_tip_without_effects() {
    let mut model = installed(true);
    let stale = direct(&model, mutations(&first()));
    model
        .transact(canonical(
            &model,
            vec![RepositoryMutation::ClaimReplay(handle(190))],
        ))
        .unwrap();
    let before = snapshot(&model);
    assert_eq!(model.transact(stale), Err(RepositoryError::StaleGeneration));
    unchanged(&model, &before);
    for writer in [true, false] {
        let mut wrong = direct(&model, mutations(&first()));
        let error = if writer {
            wrong.expected_writer_epoch = WriterEpoch::from_opaque_bytes([191; 16]).unwrap();
            RepositoryError::StaleWriterEpoch
        } else {
            wrong.expected_store_tip = AuthenticatedStoreTip::from_opaque_bytes([192; 32]).unwrap();
            RepositoryError::ForkOrRollback
        };
        assert_eq!(model.transact(wrong), Err(error));
        unchanged(&model, &before);
    }
    commit(&mut model, &first());
}

#[test]
fn incoming_owned_delete_retains_original_receipt_pending_ack_and_replay() {
    let mut model = installed(true);
    let original = commit(&mut model, &first());
    let receipt = model.incoming_commit(handle(100)).unwrap().clone();
    model
        .transact(canonical(
            &model,
            vec![
                RepositoryMutation::ClaimStateAeadNonce(nonce(60)),
                RepositoryMutation::CryptoEraseRecoveredOwned {
                    target: handle(101),
                    expected_wrapping_nonce: nonce(30),
                    tombstone: TombstoneRecord::new(handle(101), sealed(160)),
                    tombstone_nonce: nonce(60),
                },
            ],
        ))
        .unwrap();
    assert!(model.encrypted_content(handle(101)).is_none());
    assert!(model.has_tombstone(handle(101)));
    assert_eq!(
        model.recovered_object_state_nonce(handle(101)),
        Some(nonce(60))
    );
    assert_eq!(model.incoming_commit(handle(100)), Some(&receipt));
    assert_eq!(
        model
            .incoming_commit(handle(100))
            .unwrap()
            .contract_commit(),
        original
    );
    assert_eq!(
        model.incoming_commit(handle(100)).unwrap().pending_ack(),
        &first().pending_ack
    );
    assert!(model.replay_claims.contains(&handle(100)));
    model = reopened(&model);
    assert_eq!(model.incoming_commit(handle(100)), Some(&receipt));
    refused(
        &mut model,
        vec![RepositoryMutation::PutEncryptedContent(first().content)],
        RepositoryError::ResurrectionRejected,
    );
    let mut resurrect = fresh_first();
    resurrect.content = first().content;
    refused(
        &mut model,
        mutations(&resurrect),
        RepositoryError::InvalidIncomingCommit,
    );
    assert_no_delivery(&model);
}

#[test]
#[allow(clippy::too_many_lines)] // One explicit independent-tamper matrix.
fn incoming_snapshot_refuses_independently_tampered_receipt_relationships() {
    let mut source = installed(true);
    commit(&mut source, &first());
    let original = snapshot(&source);
    let tamper: [fn(&mut RepositoryContractModel); 18] = [
        |m| {
            m.incoming_content_claims.clear();
        },
        |m| {
            m.incoming_content_claims.insert(handle(101), handle(199));
        },
        |m| {
            m.replay_claims.remove(&handle(100));
        },
        |m| {
            m.prekey_claims.remove(&handle(103));
        },
        |m| {
            m.incoming_commits
                .get_mut(&handle(100))
                .unwrap()
                .request_digest = [0; 32];
        },
        |m| {
            m.incoming_commits
                .get_mut(&handle(100))
                .unwrap()
                .replay_claim = handle(199);
        },
        |m| {
            m.incoming_commits
                .get_mut(&handle(100))
                .unwrap()
                .ratchet_version = 0;
        },
        |m| {
            m.incoming_commits
                .get_mut(&handle(100))
                .unwrap()
                .ratchet_version = 2;
        },
        |m| {
            m.incoming_commits
                .get_mut(&handle(100))
                .unwrap()
                .ratchet_handle = handle(199);
        },
        |m| {
            m.incoming_commits
                .get_mut(&handle(100))
                .unwrap()
                .local_account_revision = Some(1);
        },
        |m| {
            m.incoming_commits
                .get_mut(&handle(100))
                .unwrap()
                .local_account_revision = Some(3);
        },
        |m| {
            m.local_olm_account = None;
        },
        |m| {
            m.incoming_commits
                .get_mut(&handle(100))
                .unwrap()
                .pending_ack
                .nonce = nonce(199);
        },
        |m| {
            m.incoming_commits
                .get_mut(&handle(100))
                .unwrap()
                .pending_ack
                .nonce = nonce(30);
        },
        |m| {
            m.incoming_commits
                .get_mut(&handle(100))
                .unwrap()
                .pending_ack
                .nonce = nonce(31);
        },
        |m| {
            m.incoming_commits
                .get_mut(&handle(100))
                .unwrap()
                .pending_ack
                .nonce = nonce(33);
        },
        |m| {
            m.prekey_claims.insert(handle(199));
            m.incoming_commits
                .get_mut(&handle(100))
                .unwrap()
                .first_use_prekey_claim = Some(handle(199));
        },
        |m| {
            let receipt = m.incoming_commits.get_mut(&handle(100)).unwrap();
            receipt.commit.anchor = StoreAnchor::new(
                receipt.commit.generation,
                WriterEpoch::from_opaque_bytes([199; 16]).unwrap(),
                receipt.commit.anchor.tip(),
            );
        },
    ];
    for change in tamper {
        let mut altered = source.clone();
        change(&mut altered);
        assert_eq!(
            encode_snapshot_v1(&altered).err(),
            Some(RepositoryError::InvalidSnapshotEncoding)
        );
        unchanged(&source, &original);
    }
    let valid = reopened(&source);
    assert_eq!(
        valid.incoming_commit(handle(100)),
        source.incoming_commit(handle(100))
    );
}

#[test]
fn incoming_receipts_cannot_share_a_single_transaction_generation() {
    let mut source = installed(true);
    commit(&mut source, &first());
    let second = commit(&mut source, &subsequent());
    let bytes = snapshot(&source);
    // A transaction permits exactly one incoming effect. Even an otherwise
    // valid current anchor cannot be transplanted onto a different old receipt.
    let mut altered = source.clone();
    altered
        .incoming_commits
        .get_mut(&handle(100))
        .unwrap()
        .commit = second;
    assert_eq!(
        encode_snapshot_v1(&altered).err(),
        Some(RepositoryError::InvalidSnapshotEncoding)
    );
    unchanged(&source, &bytes);
}

#[test]
fn incoming_first_receipts_cannot_share_consumed_keys_or_account_revisions() {
    let mut source = installed(true);
    commit(&mut source, &first());
    commit(&mut source, &fresh_first());
    let bytes = snapshot(&source);
    for duplicate_prekey in [false, true] {
        let mut altered = source.clone();
        let second = altered.incoming_commits.get_mut(&handle(120)).unwrap();
        if duplicate_prekey {
            // Keep this receipt consistent with its own ratchet to isolate
            // the cross-session one-use guard, not the simple binding check.
            second.first_use_prekey_claim = Some(handle(103));
            altered
                .ratchets
                .get_mut(&handle(122))
                .unwrap()
                .first_use_prekey_claim = Some(handle(103));
        } else {
            second.local_account_revision = Some(2);
        }
        assert_eq!(
            encode_snapshot_v1(&altered).err(),
            Some(RepositoryError::InvalidSnapshotEncoding)
        );
        unchanged(&source, &bytes);
    }
    let restored = reopened(&source);
    assert_eq!(restored.local_olm_account().unwrap().revision(), 3);
    assert_eq!(restored.incoming_commit_handles().len(), 2);
}

#[test]
fn incoming_receipt_bound_refuses_before_any_staged_effect() {
    let mut model = installed(true);
    commit(&mut model, &first());
    let template = model.incoming_commit(handle(100)).unwrap().clone();
    // Populate only the bounded collection to exercise admission without
    // manufacturing thousands of purported authenticated application events.
    for index in 1..MAX_INCOMING_COMMITS {
        let mut bytes = [0xa5; 32];
        bytes[..8].copy_from_slice(&u64::try_from(index).unwrap().to_be_bytes());
        let key = OpaqueStateHandle::from_opaque_bytes(bytes).unwrap();
        model.incoming_commits.insert(key, template.clone());
    }
    assert_eq!(model.incoming_commits.len(), MAX_INCOMING_COMMITS);
    let before = model.clone();
    let transaction = direct(&model, mutations(&fresh_first()));
    assert_eq!(
        model.transact(transaction),
        Err(RepositoryError::CapacityExceeded)
    );
    assert_eq!(model.anchor(), before.anchor());
    assert_eq!(model.incoming_commits, before.incoming_commits);
    assert_eq!(
        model.incoming_content_claims,
        before.incoming_content_claims
    );
    assert_eq!(model.state_aead_nonces, before.state_aead_nonces);
    assert_eq!(model.replay_claims, before.replay_claims);
    assert_eq!(model.prekey_claims, before.prekey_claims);
    assert_eq!(model.content, before.content);
    assert_eq!(model.ratchets, before.ratchets);
    assert_eq!(model.local_olm_account, before.local_olm_account);
    assert_eq!(model.recovery_object_nonces, before.recovery_object_nonces);
    assert_no_delivery(&model);
}
