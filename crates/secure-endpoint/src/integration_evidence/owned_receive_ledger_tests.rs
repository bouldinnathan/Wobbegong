//! Authenticated-corruption controls over genuine, public-fixture receives.
//!
//! Reusing the fixed fixture nonce here deliberately constructs corrupt sealed
//! test inputs. This is not an application transaction or a runtime nonce rule.

use super::*;
use wobbegong_secure_repository::{LocalOlmAccountRecord, SealedState};

const HEADER: usize = 36;
const ROW_BYTES: usize = 152;
const STATUS: usize = HEADER + ROW_BYTES;
const REVISION: usize = STATUS + 1;
const REPLAY: usize = REVISION + 8;
const CONSUMED_END: usize = REPLAY + 32;

fn account_aad(model: &RepositoryContractModel) -> Vec<u8> {
    account_aad_at(model, model.local_olm_account().unwrap().revision())
}

fn account_aad_at(model: &RepositoryContractModel, revision: u64) -> Vec<u8> {
    let record = model.local_olm_account().unwrap();
    let mut aad = b"wobbegong.secure-v1.local-olm-account\0".to_vec();
    aad.extend_from_slice(&model.anchor().writer_epoch().as_bytes());
    aad.extend_from_slice(&record.identity_commitment().as_bytes());
    aad.extend_from_slice(&record.local_device_commitment().as_bytes());
    aad.extend_from_slice(&revision.to_be_bytes());
    aad
}

fn account_plaintext(case: &Case) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(checked(aead_open(
        case.kind.keys().ratchet,
        case.model
            .local_olm_account()
            .unwrap()
            .sealed_state()
            .as_bytes(),
        &account_aad(&case.model),
    )))
}

// Snapshot decoding treats ciphertext as opaque. Replacing only one exact
// length-prefixed blob preserves the account revision, nonce, receipt and CAS
// metadata, so an endpoint failure cannot be explained by a stale transaction.
fn replace_blob(
    model: &RepositoryContractModel,
    original: &[u8],
    replacement: &[u8],
) -> RepositoryContractModel {
    assert_ne!(original.len(), 0);
    let bytes = snapshot(model);
    let positions: Vec<_> = bytes
        .windows(original.len())
        .enumerate()
        .filter_map(|(index, window)| (window == original).then_some(index))
        .collect();
    assert_eq!(
        positions.len(),
        1,
        "fixture ciphertext must occur exactly once"
    );
    let start = positions[0];
    assert!(start >= 4);
    let old_length = u32::from_be_bytes(bytes[start - 4..start].try_into().unwrap());
    assert_eq!(usize::try_from(old_length).unwrap(), original.len());
    let mut changed = Vec::with_capacity(bytes.len() - original.len() + replacement.len());
    changed.extend_from_slice(&bytes[..start - 4]);
    changed.extend_from_slice(&u32::try_from(replacement.len()).unwrap().to_be_bytes());
    changed.extend_from_slice(replacement);
    changed.extend_from_slice(&bytes[start + original.len()..]);
    let restored = checked(decode_snapshot_v1(&changed, model.profile()));
    assert!(
        snapshot(&restored) == changed,
        "opaque replacement must remain canonical"
    );
    assert!(
        restored.anchor() == model.anchor(),
        "fixture anchor changed"
    );
    assert_eq!(
        restored.incoming_commit_handles().len(),
        model.incoming_commit_handles().len()
    );
    for claim in model.incoming_commit_handles() {
        // ACK-corruption callers deliberately replace one receipt's ciphertext.
        assert!(restored.incoming_commit(claim).is_some());
    }
    restored
}

fn replace_account(case: &Case, plaintext: &[u8]) -> RepositoryContractModel {
    let original = case.model.local_olm_account().unwrap();
    let sealed = checked(aead_seal(
        case.kind.keys().ratchet,
        original.nonce().as_bytes(),
        plaintext,
        &account_aad(&case.model),
    ));
    let model = replace_blob(&case.model, original.sealed_state().as_bytes(), &sealed);
    let changed = model.local_olm_account().unwrap();
    assert_eq!(changed.revision(), original.revision());
    assert_eq!(changed.nonce(), original.nonce());
    assert_eq!(
        changed.identity_commitment(),
        original.identity_commitment()
    );
    assert_eq!(
        changed.local_device_commitment(),
        original.local_device_commitment()
    );
    assert_eq!(model.identity_state(), case.model.identity_state());
    assert_eq!(
        model.identity_history_state(),
        case.model.identity_history_state()
    );
    for claim in case.model.incoming_commit_handles() {
        assert_eq!(
            model.incoming_commit(claim),
            case.model.incoming_commit(claim)
        );
    }
    model
}

fn consumed_case(kind: Kind) -> Case {
    let mut case = Case::new(kind);
    let packet = case.send(131, BODY, true);
    let outcome = checked(case.receive(&case.input(&packet)));
    assert!(!outcome.is_duplicate());
    case.verify_stored(&packet, &outcome);
    case.inventory(1, 0);
    assert_eq!(case.model.local_olm_account().unwrap().revision(), 2);
    let plain = account_plaintext(&case);
    assert!(plain.starts_with(b"WBGOTK02"));
    assert_eq!(u16::from_be_bytes(plain[34..36].try_into().unwrap()), 1);
    assert_eq!(plain[STATUS], 1);
    assert_eq!(
        u64::from_be_bytes(plain[REVISION..REPLAY].try_into().unwrap()),
        2
    );
    assert!(plain.len() > CONSUMED_END + 4);
    case
}

fn refuses_unlock(case: &Case, plaintext: &[u8]) {
    let model = replace_account(case, plaintext);
    refuses_model_unlock(case.kind, &model);
}

fn refuses_model_unlock(kind: Kind, model: &RepositoryContractModel) {
    let before = snapshot(model);
    let mut owner = match kind {
        Kind::First => {
            let mut owner = FirstDeviceUnlockV1::locked();
            assert_eq!(
                owner.unlock(model, model.anchor(), Some(&kind.keys())),
                Err(FirstDeviceError::Fenced)
            );
            Owner::First(Box::new(owner))
        }
        Kind::Recovered => {
            let mut owner = RecoveredDeviceUnlockV1::locked();
            assert_eq!(
                owner.unlock(model, model.anchor(), Some(&kind.keys())),
                Err(RecoveredDeviceError::Fenced)
            );
            Owner::Recovered(Box::new(owner))
        }
    };
    owner.assert_cleared(true);
    owner.lock();
    owner.assert_cleared(true);
    same_snapshot(model, &before);
}

#[test]
fn original_authenticated_v2_replacement_is_a_positive_unlock_control() {
    for kind in [Kind::First, Kind::Recovered] {
        let case = consumed_case(kind);
        let plain = account_plaintext(&case);
        let mut model = replace_account(&case, &plain);
        let before = snapshot(&model);
        let mut owner = Owner::restored(kind, &model);
        assert!(
            owner.history().as_bytes() == case.owner.history().as_bytes(),
            "history changed"
        );
        assert_eq!(owner.device(), case.owner.device());
        let inventory = owner.inventory(&mut model, &kind.keys());
        assert_eq!(inventory.last_sequence(), 1);
        assert_eq!(inventory.outstanding(), 0);
        same_snapshot(&model, &before);
    }
}

#[test]
fn authenticated_v2_header_status_and_sequence_corruption_fences() {
    for kind in [Kind::First, Kind::Recovered] {
        let case = consumed_case(kind);
        let original = account_plaintext(&case);
        for mode in 0..10 {
            let mut invalid = Zeroizing::new(original.to_vec());
            match mode {
                0 => invalid[STATUS] = 2,
                1 => invalid[34..36].copy_from_slice(&51u16.to_be_bytes()),
                2 => invalid[34..36].fill(0),
                3 => invalid[24..26].copy_from_slice(&2u16.to_be_bytes()),
                4 => invalid[24..26].fill(0),
                5 => invalid[8..16].fill(0),
                6 => invalid[HEADER..HEADER + 8].fill(0),
                7 => invalid[HEADER..HEADER + 8].copy_from_slice(&2u64.to_be_bytes()),
                8 => invalid[8..16].copy_from_slice(&u64::MAX.to_be_bytes()),
                _ => invalid[0] ^= 1,
            }
            refuses_unlock(&case, &invalid);
        }
    }
}

#[test]
fn authenticated_v2_consumption_metadata_cannot_be_forged_or_made_live() {
    for kind in [Kind::First, Kind::Recovered] {
        let case = consumed_case(kind);
        let original = account_plaintext(&case);
        let absent = checked(OpaqueStateHandle::from_opaque_bytes([239; 32]));
        assert!(case.model.incoming_commit(absent).is_none());
        for mode in 0..6 {
            let mut invalid = Zeroizing::new(original.to_vec());
            match mode {
                0 => invalid[REVISION..REPLAY].fill(0),
                1 => invalid[REVISION..REPLAY].copy_from_slice(&1u64.to_be_bytes()),
                2 => invalid[REVISION..REPLAY].copy_from_slice(&3u64.to_be_bytes()),
                3 => invalid[REPLAY..CONSUMED_END].copy_from_slice(&absent.as_bytes()),
                4 => invalid[REPLAY..CONSUMED_END].fill(0),
                _ => {
                    invalid[STATUS] = 0;
                    // Keep the status-0 frame well formed. The genuine account
                    // still has no private OTK, so this is not a framing failure.
                    invalid.drain(REVISION..CONSUMED_END);
                }
            }
            refuses_unlock(&case, &invalid);
        }
    }
}

#[test]
fn authenticated_v2_duplicate_truncated_and_trailing_frames_refuse() {
    for kind in [Kind::First, Kind::Recovered] {
        let case = consumed_case(kind);
        let original = account_plaintext(&case);
        for length in [7, HEADER - 1, STATUS, REVISION, REPLAY, CONSUMED_END - 1] {
            refuses_unlock(&case, &original[..length]);
        }
        let mut trailing = Zeroizing::new(original.to_vec());
        trailing.push(0);
        refuses_unlock(&case, &trailing);
        let mut duplicate =
            Zeroizing::new(Vec::with_capacity(original.len() + CONSUMED_END - HEADER));
        duplicate.extend_from_slice(&original[..CONSUMED_END]);
        duplicate.extend_from_slice(&original[HEADER..CONSUMED_END]);
        duplicate.extend_from_slice(&original[CONSUMED_END..]);
        duplicate[24..26].copy_from_slice(&2u16.to_be_bytes());
        duplicate[34..36].copy_from_slice(&2u16.to_be_bytes());
        refuses_unlock(&case, &duplicate);
        let mut pickle_length = Zeroizing::new(original.to_vec());
        pickle_length[CONSUMED_END..CONSUMED_END + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        refuses_unlock(&case, &pickle_length);
    }
}

#[test]
fn consumed_private_inventory_cannot_be_relabelled_as_legacy_v1() {
    for kind in [Kind::First, Kind::Recovered] {
        let case = consumed_case(kind);
        let mut legacy = account_plaintext(&case);
        legacy[..8].copy_from_slice(b"WBGOTK01");
        legacy.drain(STATUS..CONSUMED_END);
        // Structurally valid V1 framing retains its original strict live/private
        // equality: this consumed account cannot be silently adopted as V1.
        refuses_unlock(&case, &legacy);
    }
}

#[test]
fn genuine_pruned_history_gap_reopens_but_invented_issuance_gap_refuses() {
    for kind in [Kind::First, Kind::Recovered] {
        let mut case = consumed_case(kind);
        let issued = checked(case.owner.issue(
            &mut case.model,
            &issuance(case.generation, 2),
            &kind.keys(),
        ));
        assert!(issued.contract_commit().is_some());
        case.reopen();
        case.inventory(2, 1);
        let original = account_plaintext(&case);
        assert!(original.starts_with(b"WBGOTK02"));
        assert_eq!(original[STATUS], 0);
        assert_eq!(u16::from_be_bytes(original[34..36].try_into().unwrap()), 1);
        let model = replace_account(&case, &original);
        let owner = Owner::restored(kind, &model);
        assert_eq!(owner.device(), case.owner.device());
        let mut gap = Zeroizing::new(original.to_vec());
        gap[8..16].copy_from_slice(&3u64.to_be_bytes());
        gap[HEADER..HEADER + 8].copy_from_slice(&3u64.to_be_bytes());
        // The bundle signature remains genuine; only the unsigned ledger
        // sequence invents an issuance, contradicting retained revision/receipts.
        refuses_unlock(&case, &gap);
    }
}

#[test]
fn consumed_row_cannot_borrow_a_real_noninitial_receive_receipt() {
    for kind in [Kind::First, Kind::Recovered] {
        let mut case = consumed_case(kind);
        let packet = case.send(132, NEXT_BODY, false);
        checked(case.receive(&case.input(&packet)));
        let receipt = case.receipt(&packet);
        assert!(receipt.local_account_revision().is_none());
        let event = signed_event(&case.sender.owner, 132, NEXT_BODY);
        let wrong_replay = checked(event_replay_claim(&event));
        assert!(case.model.incoming_commit(wrong_replay).is_some());
        let mut invalid = account_plaintext(&case);
        invalid[REPLAY..CONSUMED_END].copy_from_slice(&wrong_replay.as_bytes());
        refuses_unlock(&case, &invalid);
    }
}

#[test]
fn corrupted_retained_ack_passes_opaque_restore_but_not_exact_retry() {
    for kind in [Kind::First, Kind::Recovered] {
        let mut case = Case::new(kind);
        let packet = case.send(133, BODY, true);
        let input = case.input(&packet);
        checked(case.receive(&input));
        let original = case
            .receipt(&packet)
            .pending_ack()
            .sealed_state()
            .as_bytes();
        let mut changed = original.to_vec();
        *changed.last_mut().unwrap() ^= 1;
        case.model = replace_blob(&case.model, original, &changed);
        // Unlock authenticates the ledger, but does not interpret an unrelated
        // pending ACK. Exact retry must actually authenticate the retained ACK.
        case.reopen();
        case.inventory(1, 0);
        case.assert_rejected(&input);
    }
}

// Unlike the ciphertext-only corruption fixtures above, this fixture installs
// a fresh nonce and advances the model through its ordinary public transaction
// API. The complete V1 plaintext/private pickle is unchanged; only its record
// revision and matching authenticated AAD advance without another issuance.
fn advance_legacy_record_without_issuance(case: &mut Case) {
    let plain = account_plaintext(case);
    assert!(plain.starts_with(b"WBGOTK01"));
    let prior = case.model.local_olm_account().unwrap();
    assert_eq!(prior.revision(), 1);
    let nonce = checked(state_aead_nonce());
    assert!(!case.model.has_state_aead_nonce(nonce));
    let encrypted = checked(aead_seal(
        case.kind.keys().ratchet,
        nonce.as_bytes(),
        &plain,
        &account_aad_at(&case.model, 2),
    ));
    let record = checked(LocalOlmAccountRecord::new(
        prior.identity_commitment(),
        prior.local_device_commitment(),
        2,
        checked(SealedState::from_sealed_bytes(&encrypted)),
        nonce,
    ));
    let transaction = checked(RepositoryTransaction::new_canonical(
        case.model.profile(),
        case.model.anchor(),
        vec![
            RepositoryMutation::ClaimStateAeadNonce(nonce),
            RepositoryMutation::AdvanceLocalOlmAccount {
                expected_revision: 1,
                record,
            },
        ],
    ));
    let commit = checked(case.model.transact(transaction));
    assert_eq!(commit.anchor(), case.model.anchor());
    assert_eq!(case.model.local_olm_account().unwrap().revision(), 2);
    assert_eq!(case.model.incoming_commit_handles().len(), 0);
    assert!(
        account_plaintext(case).as_slice() == plain.as_slice(),
        "revision fixture changed private account bytes"
    );
    case.model = reopened(&case.model);
}

#[test]
fn legacy_revision_drift_is_refused_before_incoming_commit() {
    for kind in [Kind::First, Kind::Recovered] {
        let mut case = Case::new(kind);
        // Genuine V1 sequence == revision remains a readable, live positive
        // control for each owner kind before constructing the invalid advance.
        case.reopen();
        case.inventory(1, 1);
        let packet = case.send(134, BODY, true);
        let input = case.input(&packet);
        advance_legacy_record_without_issuance(&mut case);

        // An explicit fresh unlock and an already-unlocked owner's receive
        // must both reject this drift before any incoming commit is applied.
        let before = snapshot(&case.model);
        refuses_model_unlock(kind, &case.model);
        case.assert_rejected(&input);
        same_snapshot(&case.model, &before);
        assert_eq!(case.model.incoming_commit_handles().len(), 0);
        assert_eq!(case.model.local_olm_account().unwrap().revision(), 2);
        assert!(account_plaintext(&case).starts_with(b"WBGOTK01"));
    }
}
