//! Real endpoint AEAD and canonical model data; ceremony/custody are synthetic.
use super::*;
#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
#[path = "contact_confirmation_recovery_tests.rs"]
mod recovery_tests;
use crate::integration_evidence::{
    ClientContactCandidateV1, client_contact,
    device_bound_history::open_identity_history_record_v2,
    encode_canonical_contact_invite_v1, initialize_first_device_v1,
    tests::{identity_fixture, repository, signing, storage_keys},
};
use ed25519_dalek::Signer;
use wobbegong_secure_identity::{
    DeviceBoundManifestV1, ExpiringContactInviteV1, InviteDirectionV1,
    expiring_contact_invite_statement_v1, verify_expiring_contact_v1,
};
use wobbegong_secure_identity_wire::device_bound::encode_identity_history_v2;
use wobbegong_secure_repository::{decode_snapshot_v1, encode_snapshot_v1};

fn fixture() -> (
    RepositoryContractModel,
    ClientContactComparisonV1,
    VerifiedContact,
) {
    let mut model = repository();
    let anchor = model.anchor();
    initialize_first_device_v1(&mut model, anchor, &storage_keys()).unwrap();
    let (root, history) = contact_history();
    let (comparison, verified) = comparison_for_expiration(&model, 900, root, &history);
    (model, comparison, verified)
}

fn contact_history() -> (wobbegong_secure_identity::IdentityRoot, Vec<u8>) {
    let peer = identity_fixture(61, 62, 63, 71, [81; 32]);
    let root = peer.manifest.identity_root();
    let history = encode_identity_history_v2(
        &DeviceBoundManifestV1::from_genesis(&peer.manifest).unwrap(),
        &[],
    )
    .unwrap();
    (root, history.as_bytes().to_vec())
}

fn comparison_for_expiration(
    model: &RepositoryContractModel,
    expires_at: u64,
    root: wobbegong_secure_identity::IdentityRoot,
    history: &[u8],
) -> (ClientContactComparisonV1, VerifiedContact) {
    let direction = InviteDirectionV1::Offer;
    let statement =
        expiring_contact_invite_statement_v1(root, [71; 32], expires_at, direction).unwrap();
    let invite = ExpiringContactInviteV1::from_signed_parts(
        root,
        [71; 32],
        expires_at,
        direction,
        signing(61).sign(&statement).to_bytes(),
    )
    .unwrap();
    let verified =
        verify_expiring_contact_v1(root, root.safety_code(), &invite, direction, 800).unwrap();
    let invite = encode_canonical_contact_invite_v1(&invite);
    let candidate = ClientContactCandidateV1::from_canonical(invite.as_bytes(), history).unwrap();
    let current = client_contact::inspect(
        model,
        model.anchor(),
        &candidate,
        direction,
        800,
        &storage_keys(),
    )
    .unwrap();
    (
        ClientContactComparisonV1::from_current(candidate, current),
        verified,
    )
}

// Real sealed-intent model data for the fixed reply fixture. No custody or human
// authentication is supplied; the selected native composition is tested separately.
#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
pub(in crate::integration_evidence) fn journal_model(count: usize) -> RepositoryContractModel {
    assert!(count <= 65);
    let (mut model, _, _) = fixture();
    let (root, history) = contact_history();
    for index in 0..count {
        let id = identity(u8::try_from(index + 1).unwrap());
        let (data, verified) =
            comparison_for_expiration(&model, 900 + u64::try_from(index).unwrap(), root, &history);
        let mut plan = start(&model, &data, verified, id);
        let begun = begin(&mut model, &mut plan);
        match index {
            n if n + 1 == count => (),
            0 | 1 => {
                let plan = advance(plan, begun, &model, &data, verified).unwrap();
                finish(&mut model, plan);
            }
            _ => {
                model
                    .transact(
                        RepositoryTransaction::new_canonical(
                            model.profile(),
                            model.anchor(),
                            vec![RepositoryMutation::AbandonContactConfirmation(
                                ContactConfirmationClaimV1::new(id.operation, begun),
                            )],
                        )
                        .unwrap(),
                    )
                    .unwrap();
            }
        }
    }
    model
}
fn identity(n: u8) -> Identity {
    Identity::fresh([n; 32]).unwrap()
}
fn start(
    model: &RepositoryContractModel,
    data: &ClientContactComparisonV1,
    verified: VerifiedContact,
    id: Identity,
) -> Plan {
    let local = open_identity_history_record_v2(model, &storage_keys()).unwrap();
    prepare_start(
        model,
        model.anchor(),
        &local,
        data,
        verified,
        id,
        &storage_keys(),
    )
    .unwrap()
}
fn start_refused(
    model: &RepositoryContractModel,
    data: &ClientContactComparisonV1,
    verified: VerifiedContact,
    id: Identity,
) {
    let local = open_identity_history_record_v2(model, &storage_keys()).unwrap();
    assert!(
        prepare_start(
            model,
            model.anchor(),
            &local,
            data,
            verified,
            id,
            &storage_keys()
        )
        .is_err()
    );
}
fn snapshot(model: &RepositoryContractModel) -> Vec<u8> {
    encode_snapshot_v1(model).unwrap().as_bytes().to_vec()
}
fn reopen(model: &RepositoryContractModel) -> RepositoryContractModel {
    decode_snapshot_v1(&snapshot(model), model.profile()).unwrap()
}
fn begin(model: &mut RepositoryContractModel, plan: &mut Plan) -> ContractCommit {
    model.transact(plan.take_transaction().unwrap()).unwrap()
}
fn advance(
    plan: Plan,
    commit: ContractCommit,
    model: &RepositoryContractModel,
    data: &ClientContactComparisonV1,
    verified: VerifiedContact,
) -> Result<Plan, EndpointError> {
    let local = open_identity_history_record_v2(model, &storage_keys()).unwrap();
    let Plan::Begin { identity, .. } = &plan else {
        panic!("wrong fixture phase");
    };
    let identity = *identity;
    plan.advance(
        commit,
        model,
        &local,
        data,
        (verified, identity),
        &storage_keys(),
    )
}

#[test]
fn a_different_confirmation_cannot_advance_an_identical_contact_plan() {
    let (mut model, data, verified) = fixture();
    let original = identity(17);
    let mut plan = start(&model, &data, verified, original);
    let commit = begin(&mut model, &mut plan);
    let local = open_identity_history_record_v2(&model, &storage_keys()).unwrap();
    let before = snapshot(&model);
    let other = Identity {
        operation: opaque_state_handle().unwrap(),
        context: original.context,
    };
    assert!(
        plan.advance(
            commit,
            &model,
            &local,
            &data,
            (verified, other),
            &storage_keys()
        )
        .is_err()
    );
    assert_eq!(snapshot(&model), before);
    assert!(model.pinned_contact_histories().next().is_none());
}
fn finish(model: &mut RepositoryContractModel, mut plan: Plan) -> (Receipt, ContractCommit) {
    let commit = model.transact(plan.take_transaction().unwrap()).unwrap();
    (plan.finish(Some(commit)).unwrap(), commit)
}
fn changed_snapshot(
    model: &RepositoryContractModel,
    before: &[u8],
    after: &[u8],
) -> RepositoryContractModel {
    assert_eq!(before.len(), after.len());
    let mut bytes = snapshot(model);
    let locations = bytes
        .windows(before.len())
        .enumerate()
        .filter_map(|(i, v)| (v == before).then_some(i))
        .collect::<Vec<_>>();
    assert_ne!(locations.len(), 0);
    for start in locations.into_iter().rev() {
        bytes[start..start + before.len()].copy_from_slice(after);
    }
    decode_snapshot_v1(&bytes, model.profile()).unwrap()
}

#[test]
fn preparation_and_application_authenticate_exact_operation_after_reopen() {
    let (mut model, data, verified) = fixture();
    let id = identity(7);
    let original = snapshot(&model);
    let mut plan = start(&model, &data, verified, id);
    assert_eq!(snapshot(&model), original);
    assert!(plan.needs_application());
    let begun = begin(&mut model, &mut plan);
    model = reopen(&model);
    let record = model.contact_confirmation(id.operation).unwrap();
    assert_eq!(record.phase(), ContactConfirmationPhaseV1::Prepared);
    assert!(model.pinned_contact_histories().next().is_none());
    authenticate_record(&model, record, id, &storage_keys()).unwrap();
    let plan = advance(plan, begun, &model, &data, verified).unwrap();
    assert!(!plan.needs_application());
    let (receipt, applied) = finish(&mut model, plan);
    assert!(receipt.matches(id));
    assert!(!receipt.matches(identity(8)));
    assert_eq!(receipt.claim.begin_commit(), begun);
    assert_eq!(receipt.commit, applied);
    assert_eq!(receipt.phase, ContactConfirmationPhaseV1::Applied);
    model = reopen(&model);
    let after = snapshot(&model);
    let mut existing = start(&model, &data, verified, id);
    assert!(existing.take_transaction().is_none());
    let retained = existing.finish(None).unwrap();
    assert_eq!(retained.commit, applied);
    assert_eq!(retained.claim, receipt.claim);
    assert_eq!(snapshot(&model), after);
    // A different operation cannot consume the same signed invite after the
    // accepted confirmation, including after reopening the repository snapshot.
    let mut replay = start(&model, &data, verified, identity(8));
    let before_replay = snapshot(&model);
    assert!(model.transact(replay.take_transaction().unwrap()).is_err());
    assert_eq!(snapshot(&model), before_replay);
}

#[test]
fn persisted_preparation_cannot_restart_the_ceremony_or_create_an_outcome() {
    let (mut model, data, verified) = fixture();
    let id = identity(9);
    let mut plan = start(&model, &data, verified, id);
    let commit = begin(&mut model, &mut plan);
    assert!(plan.finish(Some(commit)).is_err());
    model = reopen(&model);
    let before = snapshot(&model);
    start_refused(&model, &data, verified, id);
    assert_eq!(snapshot(&model), before);
    assert!(model.pinned_contact_histories().next().is_none());
    let claim = model.contact_confirmation(id.operation).unwrap().claim();
    let tx = RepositoryTransaction::new_canonical(
        model.profile(),
        model.anchor(),
        vec![RepositoryMutation::AbandonContactConfirmation(claim)],
    )
    .unwrap();
    model.transact(tx).unwrap();
    model = reopen(&model);
    start_refused(&model, &data, verified, id);
    let mut replay = start(
        &model,
        &data,
        verified,
        Identity {
            operation: opaque_state_handle().unwrap(),
            context: id.context,
        },
    );
    let before = snapshot(&model);
    assert!(model.transact(replay.take_transaction().unwrap()).is_err());
    assert_eq!(snapshot(&model), before);
}

#[test]
fn one_signed_invite_cannot_start_a_second_confirmation_operation() {
    let (mut model, data, verified) = fixture();
    let first = identity(10);
    let mut plan = start(&model, &data, verified, first);
    let commit = begin(&mut model, &mut plan);
    let plan = advance(plan, commit, &model, &data, verified).unwrap();
    let (_, original) = finish(&mut model, plan);
    let pin = model.pinned_contact_histories().next().unwrap().clone();
    let second = identity(11);
    let before_replay = snapshot(&model);
    let mut plan = start(&model, &data, verified, second);
    assert!(model.transact(plan.take_transaction().unwrap()).is_err());
    assert_eq!(snapshot(&model), before_replay);
    assert_eq!(model.pinned_contact_histories().next(), Some(&pin));
    assert_eq!(
        model
            .contact_confirmation(first.operation)
            .unwrap()
            .result_commit(),
        Some(original)
    );
    assert!(model.contact_confirmation(second.operation).is_none());
}

#[test]
#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
fn confirmed_outcome_is_idempotent_for_the_original_operation() {
    use crate::integration_evidence::owned_contact::{
        ContactOperationResult, PreparedContactOperation,
    };

    let (mut model, _, _) = fixture();
    let (root, history) = contact_history();
    let original = identity(21);
    let second = identity(22);
    for (id, expires_at, applied) in [(original, 900, true), (second, 901, false)] {
        let (data, verified) = comparison_for_expiration(&model, expires_at, root, &history);
        let mut plan = start(&model, &data, verified, id);
        let begun = begin(&mut model, &mut plan);
        let plan = advance(plan, begun, &model, &data, verified).unwrap();
        let mut operation = PreparedContactOperation::Confirmed(Box::new(plan));
        let commit = model
            .transact(operation.take_transaction().unwrap())
            .unwrap();
        let ContactOperationResult::Pinned(outcome) = operation.finish(Some(commit)).unwrap()
        else {
            panic!("expected confirmed pin outcome");
        };
        assert_eq!(outcome.contract_commit(), Some(commit));
        assert!(outcome.matches_confirmation(id));
        assert_eq!(outcome.confirmation_applied(), Some(applied));

        let before = snapshot(&model);
        let plan = start(&model, &data, verified, id);
        let mut replay = PreparedContactOperation::Confirmed(Box::new(plan));
        assert!(replay.take_transaction().is_none());
        let ContactOperationResult::Pinned(outcome) = replay.finish(None).unwrap() else {
            panic!("expected replayed pin outcome");
        };
        assert!(outcome.contract_commit().is_none());
        assert!(outcome.matches_confirmation(id));
        assert_eq!(outcome.confirmation_applied(), Some(false));
        assert_eq!(snapshot(&model), before);
    }
    let first_invite = model.contact_invite_commitment(original.operation).unwrap();
    let second_invite = model.contact_invite_commitment(second.operation).unwrap();
    assert_ne!(first_invite, second_invite);
}

#[test]
fn changed_ciphertext_context_operation_or_candidate_never_authenticates() {
    let (mut model, data, verified) = fixture();
    let id = identity(12);
    let mut plan = start(&model, &data, verified, id);
    begin(&mut model, &mut plan);
    let record = model.contact_confirmation(id.operation).unwrap();
    let intent = record.intent();
    let sealed = intent.sealed_intent().as_bytes();
    for offset in [0, 1, sealed.len() - 1] {
        let mut altered = sealed.to_vec();
        altered[offset] ^= 1;
        let corrupt = changed_snapshot(&model, sealed, &altered);
        assert!(
            authenticate_record(
                &corrupt,
                corrupt.contact_confirmation(id.operation).unwrap(),
                id,
                &storage_keys()
            )
            .is_err()
        );
    }
    for field in [
        id.operation,
        id.context,
        intent.binding().candidate_history(),
    ] {
        let replacement = opaque_state_handle().unwrap();
        let corrupt = changed_snapshot(&model, &field.as_bytes(), &replacement.as_bytes());
        let mut wrong = id;
        if field == id.operation {
            wrong.operation = replacement;
        }
        if field == id.context {
            wrong.context = replacement;
        }
        assert!(
            authenticate_record(
                &corrupt,
                corrupt.contact_confirmation(wrong.operation).unwrap(),
                wrong,
                &storage_keys()
            )
            .is_err()
        );
    }
}

#[test]
fn role_profile_writer_and_aead_purpose_are_bound() {
    let (mut model, data, verified) = fixture();
    let id = identity(13);
    let mut plan = start(&model, &data, verified, id);
    begin(&mut model, &mut plan);
    let record = model.contact_confirmation(id.operation).unwrap();
    let intent = record.intent();
    let original_keys = storage_keys();
    let mut wrong_key = *original_keys.ratchet;
    wrong_key[0] ^= 1;
    let keys =
        EvidenceStorageKeys::new(original_keys.pickle, &wrong_key, original_keys.content_wrap)
            .unwrap();
    assert!(authenticate_record(&model, record, id, &keys).is_err());
    let profile = RepositoryProfile::new(
        model.profile().schema_version() + 1,
        model.profile().wire_profile(),
    )
    .unwrap();
    for binding in [
        aad(profile, model.anchor().writer_epoch(), id, intent.binding()),
        aad(
            model.profile(),
            WriterEpoch::from_opaque_bytes([99; 16]).unwrap(),
            id,
            intent.binding(),
        ),
        b"wobbegong.secure-v1.device-bound-contact-history\0".to_vec(),
    ] {
        assert!(
            aead_open(
                storage_keys().ratchet,
                intent.sealed_intent().as_bytes(),
                &binding
            )
            .is_err()
        );
    }
}

#[test]
fn authentic_seal_with_fabricated_predecessor_cannot_invent_a_begin_receipt() {
    let (mut model, data, verified) = fixture();
    let id = identity(14);
    let mut plan = start(&model, &data, verified, id);
    begin(&mut model, &mut plan);
    let record = model.contact_confirmation(id.operation).unwrap();
    let intent = record.intent();
    let binding = aad(
        model.profile(),
        model.anchor().writer_epoch(),
        id,
        intent.binding(),
    );
    let plaintext = Zeroizing::new(
        aead_open(
            storage_keys().ratchet,
            intent.sealed_intent().as_bytes(),
            &binding,
        )
        .unwrap(),
    );
    for range in [8..16, 16..32, 32..64, 64..96] {
        let mut wrong = Zeroizing::new(plaintext.to_vec());
        wrong[range].fill(77);
        let sealed = aead_seal(
            storage_keys().ratchet,
            intent.intent_nonce().as_bytes(),
            &wrong,
            &binding,
        )
        .unwrap();
        let corrupt = changed_snapshot(&model, intent.sealed_intent().as_bytes(), &sealed);
        assert!(
            authenticate_record(
                &corrupt,
                corrupt.contact_confirmation(id.operation).unwrap(),
                id,
                &storage_keys()
            )
            .is_err()
        );
    }
}

#[test]
fn wrong_begin_commit_or_intervening_store_change_refuses_before_pin_preparation() {
    for changed_store in [false, true] {
        let (mut model, data, verified) = fixture();
        let id = identity(15);
        let mut plan = start(&model, &data, verified, id);
        let original = begin(&mut model, &mut plan);
        let tx = RepositoryTransaction::new_canonical(
            model.profile(),
            model.anchor(),
            vec![RepositoryMutation::ClaimReplay(
                opaque_state_handle().unwrap(),
            )],
        )
        .unwrap();
        let other = model.transact(tx).unwrap();
        let before = snapshot(&model);
        assert!(
            advance(
                plan,
                if changed_store { original } else { other },
                &model,
                &data,
                verified
            )
            .is_err()
        );
        assert_eq!(snapshot(&model), before);
        assert!(model.pinned_contact_histories().next().is_none());
    }
}

#[test]
fn no_receipt_is_returned_before_the_exact_application_commit() {
    for taken in [false, true] {
        let (mut model, data, verified) = fixture();
        let id = identity(16);
        let mut plan = start(&model, &data, verified, id);
        let begun = begin(&mut model, &mut plan);
        let mut apply = advance(plan, begun, &model, &data, verified).unwrap();
        if taken {
            assert!(apply.take_transaction().is_some());
        }
        assert!(apply.finish(Some(begun)).is_err());
        assert!(model.pinned_contact_histories().next().is_none());
        assert_eq!(
            model.contact_confirmation(id.operation).unwrap().phase(),
            ContactConfirmationPhaseV1::Prepared
        );
    }
}
