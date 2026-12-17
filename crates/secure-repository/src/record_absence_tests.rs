use super::*;

fn canonical_empty(model: &RepositoryContractModel) -> bool {
    let anchor = model.anchor();
    let empty = RepositoryContractModel::new(
        model.profile(),
        anchor.generation(),
        anchor.writer_epoch(),
        anchor.tip(),
    );
    encode_snapshot_v1(model).is_ok_and(|value| value == encode_snapshot_v1(&empty).unwrap())
}

#[test]
fn empty_records_do_not_authenticate_or_constrain_header_metadata() {
    for generation in [1, 2, u64::MAX] {
        let model = RepositoryContractModel::new(
            RepositoryProfile::new(1, 1).unwrap(),
            StoreGeneration::new(generation).unwrap(),
            WriterEpoch::from_opaque_bytes([71; 16]).unwrap(),
            AuthenticatedStoreTip::from_opaque_bytes([72; 32]).unwrap(),
        );
        assert!(model.has_no_records());
        assert!(canonical_empty(&model));
        let snapshot = encode_snapshot_v1(&model).unwrap();
        let restored = decode_snapshot_v1(snapshot.as_bytes(), model.profile()).unwrap();
        assert!(restored.has_no_records());
        assert_eq!(restored.anchor(), model.anchor());
    }
}

#[test]
fn committed_sealed_content_and_reopened_state_never_look_empty() {
    let mut model = model();
    let before = model.anchor();
    let transaction = RepositoryTransaction::new_canonical(
        model.profile(),
        before,
        vec![RepositoryMutation::PutEncryptedContent(
            EncryptedContentRecord::new(handle(1), sealed_len(2, 128 * 1024), sealed(3)),
        )],
    )
    .unwrap();
    model.transact(transaction).unwrap();
    let anchor = model.anchor();
    assert!(!model.has_no_records());
    assert!(!canonical_empty(&model));
    let snapshot = encode_snapshot_v1(&model).unwrap();
    let restored = decode_snapshot_v1(snapshot.as_bytes(), model.profile()).unwrap();
    assert!(!restored.has_no_records());
    assert_eq!(model.anchor(), anchor);
    assert_ne!(anchor, before);
}

#[test]
fn nonce_claims_and_orphan_derived_indexes_cannot_authorize_initialization() {
    macro_rules! dirty {
        ($field:ident, $value:expr) => {{
            let mut model = model();
            model.$field = $value;
            let anchor = model.anchor();
            assert!(!model.has_no_records(), stringify!($field));
            assert_eq!(model.anchor(), anchor);
        }};
    }
    dirty!(state_aead_nonces, BTreeSet::from([state_nonce(1)]));
    dirty!(replay_claims, BTreeSet::from([handle(2)]));
    dirty!(prekey_claims, BTreeSet::from([handle(3)]));
    dirty!(
        event_content_claims,
        BTreeMap::from([(handle(4), handle(5))])
    );
    dirty!(
        event_operation_claims,
        BTreeMap::from([(operation(6), handle(7))])
    );
    dirty!(
        incoming_content_claims,
        BTreeMap::from([(handle(8), handle(9))])
    );
    dirty!(
        used_nonces,
        BTreeSet::from([AttemptNonce::from_opaque_bytes([10; 12]).unwrap()])
    );
    dirty!(
        recovery_import_digests,
        BTreeMap::from([(handle(11), handle(12))])
    );
    dirty!(
        recovery_object_nonces,
        BTreeMap::from([(handle(13), state_nonce(14))])
    );
}

#[test]
fn identity_history_and_retired_state_are_records_even_without_content() {
    let mut model = model();
    let identity = identity_state(1, 31, None, 32, 33, 34);
    model.identity_history_state = Some(identity_history(&identity, 35, 36));
    assert!(!model.has_no_records());
    model.identity_history_state = None;
    model.identity_state = Some(identity);
    assert!(!model.has_no_records());
    model.identity_state = None;
    model.retired_recovery_offers.insert(handle(37));
    assert!(!model.has_no_records());
    model.retired_recovery_offers.clear();
    assert!(model.has_no_records());
    assert!(canonical_empty(&model));
}

#[test]
fn pending_recovery_and_owned_account_cannot_be_replaced_by_genesis() {
    let mut model = model();
    model.pending_recovery_offer = Some(pending_offer(&model, 41, 42, 43, 44, 45));
    assert!(!model.has_no_records());
    model.pending_recovery_offer = None;
    model.local_olm_account = Some(Box::new(
        LocalOlmAccountRecord::new(handle(46), handle(47), 1, sealed(48), state_nonce(49)).unwrap(),
    ));
    assert!(!model.has_no_records());
    model.local_olm_account = None;
    assert!(model.has_no_records());
}
