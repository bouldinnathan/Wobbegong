//! Genuine owned prekey issuance and restart tests, not production receiving.

use super::*;
#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
#[path = "native_prekey_admission_tests.rs"]
mod admission;
use crate::ExpiryBucket;
use crate::integration_evidence::{
    OwnedPrekeyInventoryV1, OwnedPrekeyIssueOutcomeV1, OwnedPrekeyIssueRequestV1,
    RecoveredDeviceUnlockStateV1, RecoveredDeviceUnlockV1,
};
use crate::integration_evidence::{owned_dm::OwnedSender, owned_prekeys};
use vodozemac::{
    Curve25519PublicKey,
    olm::{AccountPickle, OlmMessage, SessionConfig},
};
use wobbegong_secure_repository::{LocalOlmAccountRecord, SealedState};

fn request(sequence: u64, generation: u64, count: usize) -> OwnedPrekeyIssueRequestV1 {
    OwnedPrekeyIssueRequestV1::new(
        sequence,
        generation,
        count,
        ExpiryBucket::new(1_000).unwrap(),
        ExpiryBucket::new(500).unwrap(),
    )
    .unwrap()
}

enum Owner {
    First(Box<FirstDeviceUnlockV1>),
    Recovered(Box<RecoveredDeviceUnlockV1>),
}

struct Case {
    model: RepositoryContractModel,
    owner: Owner,
    keys: EvidenceStorageKeys<'static>,
}

impl Case {
    fn new(recovered: bool) -> Self {
        if recovered {
            let (_, model, _, _) = recovered_fixture();
            let mut owner = RecoveredDeviceUnlockV1::locked();
            owner
                .unlock(&model, model.anchor(), Some(&target_keys()))
                .unwrap();
            Self {
                model,
                owner: Owner::Recovered(Box::new(owner)),
                keys: target_keys(),
            }
        } else {
            let source = Source::new();
            Self {
                model: source.repository,
                owner: Owner::First(Box::new(source.owner)),
                keys: storage_keys(),
            }
        }
    }
    fn generation(&self) -> u64 {
        self.model.identity_state().unwrap().manifest_generation()
    }
    fn issue(&mut self, req: &OwnedPrekeyIssueRequestV1) -> Result<OwnedPrekeyIssueOutcomeV1, ()> {
        let anchor = self.model.anchor();
        match &mut self.owner {
            Owner::First(owner) => owner
                .issue_prekeys_v1(&mut self.model, anchor, req, &self.keys)
                .map_err(|_| ()),
            Owner::Recovered(owner) => owner
                .issue_prekeys_v1(&mut self.model, anchor, req, &self.keys)
                .map_err(|_| ()),
        }
    }
    fn inventory(&mut self) -> OwnedPrekeyInventoryV1 {
        let anchor = self.model.anchor();
        match &mut self.owner {
            Owner::First(owner) => owner
                .prekey_inventory_v1(&mut self.model, anchor, &self.keys)
                .unwrap(),
            Owner::Recovered(owner) => owner
                .prekey_inventory_v1(&mut self.model, anchor, &self.keys)
                .unwrap(),
        }
    }
    fn reopen(&mut self) {
        self.model = reopened(&self.model);
        self.owner = match self.owner {
            Owner::First(_) => {
                let mut owner = FirstDeviceUnlockV1::locked();
                owner
                    .unlock(&self.model, self.model.anchor(), Some(&self.keys))
                    .unwrap();
                Owner::First(Box::new(owner))
            }
            Owner::Recovered(_) => {
                let mut owner = RecoveredDeviceUnlockV1::locked();
                owner
                    .unlock(&self.model, self.model.anchor(), Some(&self.keys))
                    .unwrap();
                Owner::Recovered(Box::new(owner))
            }
        };
    }
    fn assert_fenced(&self) {
        match &self.owner {
            Owner::First(owner) => {
                assert_eq!(owner.state(), FirstDeviceUnlockStateV1::Fenced);
                assert!(owner.identity_history().is_none());
            }
            Owner::Recovered(owner) => {
                assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Fenced);
                assert!(owner.identity_history().is_none());
            }
        }
    }

    // Private-key inspection is confined to this genuine caller-custodied
    // fixture; neither production nor the public owner API exposes an account.
    fn account_for_decrypt_control(&self) -> Account {
        match &self.owner {
            Owner::First(owner) => {
                Account::from_pickle(owner.unlocked.as_ref().unwrap().roles.olm.pickle())
            }
            Owner::Recovered(owner) => {
                let state = self.model.identity_state().unwrap();
                let plain = Zeroizing::new(
                    aead_open(
                        self.keys.ratchet,
                        state.sealed_device_secrets().as_bytes(),
                        &device_secrets_aad(
                            state.identity_commitment(),
                            state.local_device_commitment(),
                            state.manifest_generation(),
                            state.manifest_digest(),
                            state.predecessor_digest(),
                        ),
                    )
                    .unwrap(),
                );
                assert_eq!(&plain[..8], b"WBGKEY03");
                let seed = Zeroizing::new(<[u8; 32]>::try_from(&plain[40..72]).unwrap());
                let authorization = SigningKey::from_bytes(&seed);
                let length = u32::from_be_bytes(plain[72..76].try_into().unwrap()) as usize;
                let encrypted = std::str::from_utf8(&plain[76..76 + length]).unwrap();
                let account = Account::from_pickle(
                    AccountPickle::from_encrypted(encrypted, self.keys.pickle).unwrap(),
                );
                let binding = OwnedSender {
                    account: &account,
                    authorization: &authorization,
                    history: owner.identity_history().unwrap(),
                    device: owner.local_device().unwrap(),
                };
                owned_prekeys::restored_account(&self.model, &self.keys, &binding)
                    .unwrap()
                    .unwrap()
            }
        }
    }
}

#[test]
fn first_and_recovered_issuance_survive_restart_and_exact_retry() {
    for recovered in [false, true] {
        let mut case = Case::new(recovered);
        let before = snapshot(&case.model);
        assert_eq!(case.inventory().last_sequence(), 0);
        assert_eq!(case.inventory().outstanding(), 0);
        assert_eq!(snapshot(&case.model), before);
        let private = case.model.identity_state().unwrap().clone();
        let req = request(1, case.generation(), 3);
        let result = case.issue(&req).unwrap();
        assert!(result.contract_commit().is_some());
        assert_eq!(result.bundles().len(), 3);
        assert_eq!(case.model.identity_state().unwrap(), &private);
        assert_eq!(case.model.local_olm_account().unwrap().revision(), 1);
        case.reopen();
        let committed = snapshot(&case.model);
        let retry = case.issue(&req).unwrap();
        assert!(retry.contract_commit().is_none());
        assert_eq!(retry.bundles(), result.bundles());
        assert_eq!(snapshot(&case.model), committed);
        assert_eq!(case.inventory().last_sequence(), 1);
        assert_eq!(case.inventory().outstanding(), 3);
        let second = case.issue(&request(2, case.generation(), 2)).unwrap();
        assert_eq!(second.bundles().len(), 2);
        assert!(
            second
                .bundles()
                .iter()
                .all(|b| !result.bundles().contains(b))
        );
        case.reopen();
        assert_eq!(case.inventory().outstanding(), 5);
        assert_eq!(case.model.local_olm_account().unwrap().revision(), 2);
    }
}

#[test]
fn issuance_refuses_invalid_intent_before_generation() {
    let expiry = ExpiryBucket::new(20).unwrap();
    let now = ExpiryBucket::new(10).unwrap();
    for (sequence, generation, count) in [
        (0, 1, 1),
        (1, 0, 1),
        (1, 1, 0),
        (1, 1, 51),
        (1, 1, usize::MAX),
    ] {
        assert!(OwnedPrekeyIssueRequestV1::new(sequence, generation, count, expiry, now).is_err());
    }
    assert!(OwnedPrekeyIssueRequestV1::new(1, 1, 1, now, now).is_err());
    assert!(OwnedPrekeyIssueRequestV1::new(1, 1, 1, now, expiry).is_err());
}

#[test]
fn full_pool_never_evicts_existing_keys_even_when_expired() {
    for recovered in [false, true] {
        let mut case = Case::new(recovered);
        let req = request(1, case.generation(), 50);
        case.issue(&req).unwrap();
        case.reopen();
        assert_eq!(case.inventory().remaining_capacity(), 0);
        let before = snapshot(&case.model);
        let fresh = OwnedPrekeyIssueRequestV1::new(
            2,
            case.generation(),
            1,
            ExpiryBucket::new(3_000).unwrap(),
            ExpiryBucket::new(2_000).unwrap(),
        )
        .unwrap();
        assert!(case.issue(&fresh).is_err());
        case.assert_fenced();
        assert_eq!(snapshot(&case.model), before);
        case.reopen();
        assert_eq!(case.inventory().outstanding(), 50);
    }
}

#[test]
fn altered_stale_and_future_sequences_refuse_without_effects() {
    for recovered in [false, true] {
        for mode in 0..6 {
            let mut case = Case::new(recovered);
            let generation = case.generation();
            case.issue(&request(1, generation, 2)).unwrap();
            case.issue(&request(2, generation, 2)).unwrap();
            let before = snapshot(&case.model);
            let req = match mode {
                0 => request(1, generation, 2),
                1 => request(4, generation, 2),
                2 => request(2, generation, 1),
                3 => request(2, generation + 1, 2),
                4 => OwnedPrekeyIssueRequestV1::new(
                    2,
                    generation,
                    2,
                    ExpiryBucket::new(1_001).unwrap(),
                    ExpiryBucket::new(500).unwrap(),
                )
                .unwrap(),
                _ => request(u64::MAX, generation, 1),
            };
            assert!(case.issue(&req).is_err());
            assert_eq!(snapshot(&case.model), before);
            case.assert_fenced();
        }
    }
}

#[test]
fn locked_owner_cannot_issue_or_read_by_receiving_keys() {
    for recovered in [false, true] {
        let mut case = Case::new(recovered);
        match &mut case.owner {
            Owner::First(owner) => owner.lock(),
            Owner::Recovered(owner) => owner.lock(),
        }
        let before = snapshot(&case.model);
        assert!(case.issue(&request(1, case.generation(), 1)).is_err());
        let anchor = case.model.anchor();
        match &mut case.owner {
            Owner::First(owner) => assert!(
                owner
                    .prekey_inventory_v1(&mut case.model, anchor, &case.keys)
                    .is_err()
            ),
            Owner::Recovered(owner) => assert!(
                owner
                    .prekey_inventory_v1(&mut case.model, anchor, &case.keys)
                    .is_err()
            ),
        }
        assert_eq!(snapshot(&case.model), before);
    }
}

#[test]
fn issued_private_keys_decrypt_foreign_sender_messages_after_restart() {
    for recovered in [false, true] {
        let mut case = Case::new(recovered);
        let outcome = case.issue(&request(1, case.generation(), 4)).unwrap();
        case.reopen();
        let persisted = snapshot(&case.model);
        let mut receiver = case.account_for_decrypt_control();
        let sender = Account::new();
        for bundle in outcome.bundles() {
            let mut session = sender
                .create_outbound_session(
                    SessionConfig::version_1(),
                    Curve25519PublicKey::from_bytes(bundle.olm_identity_key),
                    Curve25519PublicKey::from_bytes(bundle.one_time_key),
                )
                .unwrap();
            let Ok(OlmMessage::PreKey(message)) =
                session.encrypt(b"genuine synthetic inbound control")
            else {
                panic!("initial prekey")
            };
            let before = receiver.stored_one_time_key_count();
            let opened = receiver
                .create_inbound_session(
                    SessionConfig::version_1(),
                    sender.curve25519_key(),
                    &message,
                )
                .unwrap();
            let plaintext = Zeroizing::new(opened.plaintext);
            assert_eq!(plaintext.as_slice(), b"genuine synthetic inbound control");
            assert_eq!(receiver.stored_one_time_key_count(), before - 1);
            assert!(
                receiver
                    .create_inbound_session(
                        SessionConfig::version_1(),
                        sender.curve25519_key(),
                        &message
                    )
                    .is_err()
            );
        }
        assert_eq!(receiver.stored_one_time_key_count(), 0);
        // Only the disposable control clone consumed keys: this batch does not
        // implement incoming-message persistence or claim application delivery.
        assert_eq!(snapshot(&case.model), persisted);
        assert_eq!(case.inventory().outstanding(), 4);
    }
}

#[test]
fn abandoned_preparation_and_lost_commit_reply_do_not_publish_new_keys_twice() {
    let mut source = Source::new();
    let req = request(1, 1, 2);
    let before = snapshot(&source.repository);
    let held = source.owner.unlocked.as_ref().unwrap();
    let sender = OwnedSender {
        account: &held.roles.olm,
        authorization: &held.roles.authorization,
        history: &held.history,
        device: held.roles.device,
    };
    let staged = owned_prekeys::prepare(
        &source.repository,
        source.repository.anchor(),
        &req,
        &storage_keys(),
        &sender,
    )
    .unwrap();
    // Refuse publication before the prepared transaction has been removed/committed.
    assert!(staged.finish(None).is_err());
    assert_eq!(snapshot(&source.repository), before);
    let mut staged = owned_prekeys::prepare(
        &source.repository,
        source.repository.anchor(),
        &req,
        &storage_keys(),
        &sender,
    )
    .unwrap();
    let transaction = staged.take_transaction().unwrap();
    let commit = source.repository.transact(transaction).unwrap();
    // The local prepared object is deliberately lost after actual commit.
    drop(staged);
    source = Source::restored(&source.repository);
    let committed = snapshot(&source.repository);
    let retry = source
        .owner
        .issue_prekeys_v1(
            &mut source.repository,
            commit.anchor(),
            &req,
            &storage_keys(),
        )
        .unwrap();
    assert_eq!(retry.bundles().len(), 2);
    assert!(retry.contract_commit().is_none());
    assert_eq!(snapshot(&source.repository), committed);
}

#[test]
fn intervening_repository_write_fences_a_staged_issuance_transaction() {
    let mut source = Source::new();
    let req = request(1, 1, 1);
    let held = source.owner.unlocked.as_ref().unwrap();
    let sender = OwnedSender {
        account: &held.roles.olm,
        authorization: &held.roles.authorization,
        history: &held.history,
        device: held.roles.device,
    };
    let mut staged = owned_prekeys::prepare(
        &source.repository,
        source.repository.anchor(),
        &req,
        &storage_keys(),
        &sender,
    )
    .unwrap();
    let competing = RepositoryTransaction::new_canonical(
        source.repository.profile(),
        source.repository.anchor(),
        vec![RepositoryMutation::ClaimReplay(handle(241))],
    )
    .unwrap();
    let unrelated_commit = source.repository.transact(competing).unwrap();
    let before = snapshot(&source.repository);
    assert!(
        source
            .repository
            .transact(staged.take_transaction().unwrap())
            .is_err()
    );
    assert!(staged.finish(Some(unrelated_commit)).is_err());
    assert_eq!(snapshot(&source.repository), before);
    assert!(source.repository.local_olm_account().is_none());
}

#[test]
fn account_revision_and_ciphertext_corruption_cannot_fall_back_to_bootstrap() {
    for recovered in [false, true] {
        for corrupt in [false, true] {
            let mut case = Case::new(recovered);
            case.issue(&request(1, case.generation(), 1)).unwrap();
            let previous = case.model.local_olm_account().unwrap();
            let mut sealed = previous.sealed_state().as_bytes().to_vec();
            if corrupt {
                let last = sealed.len() - 1;
                sealed[last] ^= 1;
            }
            let nonce = state_aead_nonce().unwrap();
            // Even with the embedded nonce changed to match the new claimed
            // metadata, ciphertext remains bound to its original revision/AAD.
            sealed[1..13].copy_from_slice(&nonce.as_bytes());
            let record = LocalOlmAccountRecord::new(
                previous.identity_commitment(),
                previous.local_device_commitment(),
                previous.revision() + 1,
                SealedState::from_sealed_bytes(&sealed).unwrap(),
                nonce,
            )
            .unwrap();
            let transaction = RepositoryTransaction::new_canonical(
                case.model.profile(),
                case.model.anchor(),
                vec![
                    RepositoryMutation::ClaimStateAeadNonce(nonce),
                    RepositoryMutation::AdvanceLocalOlmAccount {
                        expected_revision: previous.revision(),
                        record,
                    },
                ],
            )
            .unwrap();
            case.model.transact(transaction).unwrap();
            let before = snapshot(&case.model);
            assert!(case.issue(&request(2, case.generation(), 1)).is_err());
            case.assert_fenced();
            assert_eq!(snapshot(&case.model), before);
        }
    }
}

#[test]
fn source_recovery_keeps_issued_account_but_never_transfers_it_to_new_device() {
    let mut source = Source::new();
    let anchor = source.repository.anchor();
    let old = source
        .owner
        .issue_prekeys_v1(
            &mut source.repository,
            anchor,
            &request(1, 1, 2),
            &storage_keys(),
        )
        .unwrap();
    let account = source.repository.local_olm_account().unwrap().clone();
    source.live(240, "bounded prekey recovery control", true);
    let proof = verified(&source.owner);
    let (mut destination, offer, selection) = target();
    let export = source.export(&offer, &selection);
    assert_eq!(source.repository.local_olm_account().unwrap(), &account);
    source = Source::restored(&source.repository);
    let anchor = source.repository.anchor();
    let inventory = source
        .owner
        .prekey_inventory_v1(&mut source.repository, anchor, &storage_keys())
        .unwrap();
    assert_eq!(inventory.outstanding(), 2);
    // An old latest batch is not silently rebound or re-signed after history
    // advancement, even though its private keys remain retained.
    let unchanged = snapshot(&source.repository);
    let anchor = source.repository.anchor();
    assert!(
        source
            .owner
            .issue_prekeys_v1(
                &mut source.repository,
                anchor,
                &request(1, 1, 2),
                &storage_keys()
            )
            .is_err()
    );
    assert_eq!(snapshot(&source.repository), unchanged);
    source = Source::restored(&source.repository);
    let anchor = source.repository.anchor();
    let new = source
        .owner
        .issue_prekeys_v1(
            &mut source.repository,
            anchor,
            &request(2, 2, 1),
            &storage_keys(),
        )
        .unwrap();
    assert!(old.bundles().iter().all(|b| b.manifest_generation == 1));
    assert_eq!(new.bundles()[0].manifest_generation, 2);
    let anchor = destination.anchor();
    import_registered_recovery_transfer_v2(
        &mut destination,
        anchor,
        500,
        proof,
        &offer,
        &exact_chunks(&export),
        &target_keys(),
    )
    .unwrap();
    assert!(destination.local_olm_account().is_none());
}

fn account_aad(model: &RepositoryContractModel, revision: u64) -> Vec<u8> {
    let record = model.local_olm_account().unwrap();
    let mut bytes = b"wobbegong.secure-v1.local-olm-account\0".to_vec();
    bytes.extend_from_slice(&model.anchor().writer_epoch().as_bytes());
    bytes.extend_from_slice(&record.identity_commitment().as_bytes());
    bytes.extend_from_slice(&record.local_device_commitment().as_bytes());
    bytes.extend_from_slice(&revision.to_be_bytes());
    bytes
}

#[test]
fn authenticated_malformed_issuance_frames_are_not_normalized_or_adopted() {
    for recovered in [false, true] {
        let mut original = Case::new(recovered);
        original
            .issue(&request(1, original.generation(), 1))
            .unwrap();
        let record = original.model.local_olm_account().unwrap();
        let plaintext = Zeroizing::new(
            aead_open(
                original.keys.ratchet,
                record.sealed_state().as_bytes(),
                &account_aad(&original.model, record.revision()),
            )
            .unwrap(),
        );
        assert_eq!(&plaintext[..8], b"WBGOTK01");
        for mode in 0..18 {
            let mut invalid = Zeroizing::new(plaintext.to_vec());
            match mode {
                0 => invalid[0] ^= 1,
                1 => invalid[8..16].fill(0),  // sequence zero
                2 => invalid[16..24].fill(0), // last manifest generation zero
                3 => invalid[24..26].fill(0), // last batch size zero
                4 => invalid[25] = 2,         // latest count mismatch
                5 => invalid[26..34].fill(0), // expiry zero
                6 => invalid[34..36].fill(0), // no entries
                7 => invalid[34..36].copy_from_slice(&51u16.to_be_bytes()),
                8 => invalid[36..44].fill(0),  // entry sequence zero
                9 => invalid[44..52].fill(0),  // entry manifest generation zero
                10 => invalid[52] ^= 1,        // manifest digest mismatch
                11 => invalid[84..92].fill(0), // entry expiry zero
                12 => invalid[92] ^= 1,        // public key mismatch
                13 => invalid[124] ^= 1,       // signature mismatch
                14 => invalid.push(0),
                15 => {
                    invalid.truncate(100);
                }
                16 => invalid[188..192].copy_from_slice(&u32::MAX.to_be_bytes()),
                _ => {
                    let last = invalid.len() - 1;
                    invalid[last] = 0xff;
                }
            }
            let mut model = reopened(&original.model);
            let nonce = state_aead_nonce().unwrap();
            let ciphertext = aead_seal(
                original.keys.ratchet,
                nonce.as_bytes(),
                &invalid,
                &account_aad(&model, record.revision() + 1),
            )
            .unwrap();
            let successor = LocalOlmAccountRecord::new(
                record.identity_commitment(),
                record.local_device_commitment(),
                record.revision() + 1,
                SealedState::from_sealed_bytes(&ciphertext).unwrap(),
                nonce,
            )
            .unwrap();
            let transaction = RepositoryTransaction::new_canonical(
                model.profile(),
                model.anchor(),
                vec![
                    RepositoryMutation::ClaimStateAeadNonce(nonce),
                    RepositoryMutation::AdvanceLocalOlmAccount {
                        expected_revision: record.revision(),
                        record: successor,
                    },
                ],
            )
            .unwrap();
            model.transact(transaction).unwrap();
            let before = snapshot(&model);
            if recovered {
                let mut owner = RecoveredDeviceUnlockV1::locked();
                assert!(
                    owner
                        .unlock(&model, model.anchor(), Some(&original.keys))
                        .is_err(),
                    "mode {mode}"
                );
                assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Fenced);
            } else {
                let mut owner = FirstDeviceUnlockV1::locked();
                assert!(
                    owner
                        .unlock(&model, model.anchor(), Some(&original.keys))
                        .is_err(),
                    "mode {mode}"
                );
                assert_eq!(owner.state(), FirstDeviceUnlockStateV1::Fenced);
            }
            assert_eq!(snapshot(&model), before);
        }
    }
}
