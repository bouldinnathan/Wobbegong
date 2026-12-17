//! Synthetic opaque records exercise persistence contracts, not route authentication.
use super::*;
fn handle(n: u32) -> OpaqueStateHandle {
    let mut b = [81; 32];
    b[..4].copy_from_slice(&n.to_be_bytes());
    OpaqueStateHandle::from_opaque_bytes(b).unwrap()
}
fn nonce(n: u32) -> StateAeadNonce {
    let mut b = [82; 12];
    b[..4].copy_from_slice(&n.to_be_bytes());
    StateAeadNonce::from_opaque_bytes(b).unwrap()
}
fn sealed() -> SealedState {
    SealedState::from_sealed_bytes(&[83; 64]).unwrap()
}
fn tx(m: &RepositoryContractModel, changes: Vec<RepositoryMutation>) -> RepositoryTransaction {
    RepositoryTransaction::new_canonical(m.profile(), m.anchor(), changes).unwrap()
}
fn snapshot(m: &RepositoryContractModel) -> Vec<u8> {
    encode_snapshot_v1(m).unwrap().as_bytes().to_vec()
}
fn reopen(m: &RepositoryContractModel) -> RepositoryContractModel {
    decode_snapshot_v1(&snapshot(m), m.profile()).unwrap()
}
fn installed() -> RepositoryContractModel {
    let mut m = RepositoryContractModel::new(
        RepositoryProfile::new(1, 1).unwrap(),
        StoreGeneration::new(1).unwrap(),
        WriterEpoch::from_opaque_bytes([84; 16]).unwrap(),
        AuthenticatedStoreTip::from_opaque_bytes([85; 32]).unwrap(),
    );
    let identity = IdentityStateRecord::new(
        handle(1),
        handle(2),
        1,
        handle(3),
        None,
        sealed(),
        sealed(),
        nonce(1),
        nonce(2),
    )
    .unwrap();
    let history =
        IdentityHistoryStateRecord::new(handle(1), 1, handle(3), handle(4), sealed(), nonce(3))
            .unwrap();
    let t = tx(
        &m,
        vec![
            RepositoryMutation::ClaimStateAeadNonce(nonce(1)),
            RepositoryMutation::ClaimStateAeadNonce(nonce(2)),
            RepositoryMutation::ClaimStateAeadNonce(nonce(3)),
            RepositoryMutation::InitializeIdentityWithHistory { identity, history },
        ],
    );
    m.transact(t).unwrap();
    let record =
        PinnedContactHistoryRecord::new(handle(5), 1, handle(6), handle(7), sealed(), nonce(4))
            .unwrap();
    let t = tx(
        &m,
        vec![
            RepositoryMutation::ClaimStateAeadNonce(nonce(4)),
            RepositoryMutation::PutPinnedContactHistory {
                expected_history_digest: None,
                record,
            },
        ],
    );
    m.transact(t).unwrap();
    m
}
fn record(scope: u32, epoch: u64, n: u32) -> StoredRouteRecordV1 {
    StoredRouteRecordV1::new(
        handle(scope),
        handle(1),
        handle(2),
        handle(5),
        epoch,
        handle(8),
        sealed(),
        nonce(n),
    )
    .unwrap()
}

fn publication(
    expected_epoch: u64,
    value: StoredRouteRecordV1,
    claim: Option<u32>,
) -> RepositoryMutation {
    RepositoryMutation::PublishStoredRouteV1 {
        expected_epoch,
        record: Box::new(value),
        prekey_claim: claim.map(handle),
    }
}
fn refused(m: &mut RepositoryContractModel, changes: Vec<RepositoryMutation>) {
    let before = snapshot(m);
    assert!(m.transact(tx(m, changes)).is_err());
    assert_eq!(snapshot(m), before);
}
#[test]
fn publication_is_atomic_exact_next_and_retains_reservations_across_replacement_restart() {
    let mut m = installed();
    refused(&mut m, vec![publication(0, record(10, 2, 10), Some(90))]);
    assert!(!m.has_replay_claim(handle(90)));
    let t = tx(&m, vec![publication(0, record(10, 1, 10), Some(90))]);
    let race = tx(&m, vec![publication(0, record(11, 1, 11), Some(90))]);
    m.transact(t).unwrap();
    assert!(m.transact(race).is_err());
    m = reopen(&m);
    assert!(m.has_replay_claim(handle(90)));
    assert!(!m.has_prekey_claim(handle(90)));
    assert_eq!(m.stored_route_v1(handle(10)).unwrap().epoch(), 1);
    for (scope, expected, epoch, n, claim) in [
        (11, 0, 1, 11, 90),
        (10, 1, 3, 11, 91),
        (10, 0, 1, 11, 91),
        (10, 1, 2, 10, 91),
        (10, u64::MAX, u64::MAX, 11, 91),
        (11, 1, 2, 11, 91),
    ] {
        refused(
            &mut m,
            vec![publication(expected, record(scope, epoch, n), Some(claim))],
        );
        assert!(!m.has_replay_claim(handle(91)));
        assert!(!m.has_state_aead_nonce(nonce(11)));
    }
    let t = tx(&m, vec![publication(1, record(10, 2, 12), Some(91))]);
    m.transact(t).unwrap();
    m = reopen(&m);
    for claim in [90, 91] {
        assert!(m.has_replay_claim(handle(claim)));
    }
    for n in [10, 12] {
        assert!(m.has_state_aead_nonce(nonce(n)));
    }
    refused(&mut m, vec![publication(2, record(10, 3, 13), Some(90))]);
    let t = tx(&m, vec![publication(2, record(10, 3, 13), None)]);
    m.transact(t).unwrap();
    m = reopen(&m);
    for claim in [90, 91] {
        assert!(m.has_replay_claim(handle(claim)));
    }
    assert_eq!(m.stored_route_v1(handle(10)).unwrap().epoch(), 3);
}
#[test]
fn publication_codec_is_canonical_bounded_and_singleton() {
    let mut m = installed();
    for claim in [None, Some(90)] {
        let t = tx(&m, vec![publication(0, record(10, 1, 10), claim)]);
        let encoded = encode_transaction_v1(m.profile(), &t).unwrap();
        let b = encoded.as_bytes();
        assert_eq!(decode_transaction_v1(b, m.profile()).unwrap(), t);
        for cut in 0..b.len() {
            assert!(decode_transaction_v1(&b[..cut], m.profile()).is_err());
        }
        let mut trailing = b.to_vec();
        trailing.push(0);
        assert!(decode_transaction_v1(&trailing, m.profile()).is_err());
        let mut invalid = b.to_vec();
        let flag = invalid.len() - if claim.is_some() { 33 } else { 1 };
        invalid[flag] = 2;
        assert!(decode_transaction_v1(&invalid, m.profile()).is_err());
    }
    refused(
        &mut m,
        vec![
            publication(0, record(10, 1, 10), Some(90)),
            RepositoryMutation::ClaimReplay(handle(91)),
        ],
    );
    refused(
        &mut m,
        vec![
            publication(0, record(10, 1, 10), Some(90)),
            publication(0, record(11, 1, 11), Some(91)),
        ],
    );
    assert!(!m.has_replay_claim(handle(90)));
    let mut bad = record(10, 1, 10);
    bad.peer_identity = handle(999);
    refused(&mut m, vec![publication(0, bad, Some(90))]);
    assert!(!m.has_replay_claim(handle(90)));
}
#[test]
fn publication_capacity_never_evicts_or_leaks_a_partial_claim() {
    let mut m = installed();
    m.replay_claims = (1000..1000 + u32::try_from(MAX_REPLAY_CLAIMS).unwrap())
        .map(handle)
        .collect();
    refused(&mut m, vec![publication(0, record(10, 1, 10), Some(90))]);
    assert!(!m.has_state_aead_nonce(nonce(10)));
    assert!(m.stored_route_v1(handle(10)).is_none());
    let t = tx(&m, vec![publication(0, record(10, 1, 10), None)]);
    m.transact(t).unwrap();
    assert_eq!(m.replay_claims.len(), MAX_REPLAY_CLAIMS);
    m = reopen(&m);
    assert_eq!(m.stored_route_v1(handle(10)).unwrap().epoch(), 1);
    m.state_aead_nonces = (1..=u32::try_from(MAX_STATE_AEAD_NONCES).unwrap())
        .map(nonce)
        .collect();
    // Capacity refusal leaves the preexisting full claim set and floor intact.
    refused(&mut m, vec![publication(1, record(10, 2, 999_999), None)]);
}
