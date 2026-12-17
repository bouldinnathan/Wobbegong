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
fn mutation(expected_epoch: u64, record: StoredRouteRecordV1) -> RepositoryMutation {
    RepositoryMutation::AdvanceStoredRouteV1 {
        expected_epoch,
        record: Box::new(record),
    }
}
fn apply(m: &mut RepositoryContractModel, r: StoredRouteRecordV1, expected: u64) {
    let t = tx(m, vec![mutation(expected, r)]);
    m.transact(t).unwrap();
}
fn refused(m: &mut RepositoryContractModel, changes: Vec<RepositoryMutation>) {
    let before = snapshot(m);
    assert!(m.transact(tx(m, changes)).is_err());
    assert_eq!(snapshot(m), before);
}

#[test]
fn route_floor_reopens_advances_once_and_retains_all_nonce_claims() {
    let mut m = installed();
    let r = record(10, 1, 10);
    apply(&mut m, r.clone(), 0);
    m = reopen(&m);
    assert_eq!(m.stored_route_v1(handle(10)), Some(&r));
    for (expected, epoch) in [(0, 2), (2, 3), (1, 1)] {
        refused(&mut m, vec![mutation(expected, record(10, epoch, 11))]);
    }
    let racing = tx(&m, vec![mutation(1, record(10, 3, 13))]);
    apply(&mut m, record(10, 2, 12), 1);
    assert!(m.transact(racing).is_err());
    m = reopen(&m);
    assert_eq!(m.stored_route_v1(handle(10)).unwrap().epoch(), 2);
    for n in [10, 12] {
        assert!(m.has_state_aead_nonce(nonce(n)));
        refused(&mut m, vec![mutation(2, record(10, 3, n))]);
    }
    refused(&mut m, vec![mutation(2, record(10, 1, 14))]);
    refused(
        &mut m,
        vec![
            mutation(2, record(10, 3, 14)),
            RepositoryMutation::ClaimReplay(handle(99)),
        ],
    );
    assert!(!m.has_state_aead_nonce(nonce(14)));
}

#[test]
fn route_canonical_transactions_and_snapshots_reject_truncation_and_bad_tails() {
    let mut m = installed();
    let t = tx(&m, vec![mutation(0, record(10, 1, 10))]);
    let bytes = encode_transaction_v1(m.profile(), &t).unwrap();
    assert_eq!(
        decode_transaction_v1(bytes.as_bytes(), m.profile()).unwrap(),
        t
    );
    for cut in 0..bytes.len() {
        assert!(decode_transaction_v1(&bytes.as_bytes()[..cut], m.profile()).is_err());
    }
    m.transact(t).unwrap();
    let b = snapshot(&m);
    assert_eq!(snapshot(&reopen(&m)), b);
    // Only the appended route tail is new. Removing the entire optional tail
    // is structurally valid but not the same authenticated native store state.
    let tail_len = 1 + 4 + 32 * 5 + 8 + 12 + 4 + 64;
    let tail = b.len() - tail_len;
    assert_eq!(b[tail], 10);
    for cut in tail + 1..b.len() {
        assert!(decode_snapshot_v1(&b[..cut], m.profile()).is_err());
    }
    for extra in [&[10, 0, 0, 0, 0][..], &[11, 0, 0, 0, 1], &b[tail..]] {
        let mut invalid = b.clone();
        invalid.extend_from_slice(extra);
        assert!(decode_snapshot_v1(&invalid, m.profile()).is_err());
    }
    let mut empty_tail = b[..tail].to_vec();
    empty_tail.extend_from_slice(&[10, 0, 0, 0, 0]);
    assert!(decode_snapshot_v1(&empty_tail, m.profile()).is_err());
}

#[test]
fn route_snapshot_and_admission_refuse_context_nonce_aliases_and_corruption() {
    let mut m = installed();
    apply(&mut m, record(10, 1, 10), 0);
    for variant in 0..8 {
        let mut bad = m.clone();
        let r = bad.stored_routes.get_mut(&handle(10)).unwrap();
        match variant {
            0 => r.scope = handle(11),
            1 => r.local_identity = handle(12),
            2 => r.local_device = handle(12),
            3 => r.peer_identity = handle(12),
            4 => r.epoch = 0,
            5 => r.nonce = nonce(1),
            6 => {
                bad.state_aead_nonces.remove(&nonce(10));
            }
            _ => {
                bad.pinned_contact_histories.clear();
            }
        }
        assert!(encode_snapshot_v1(&bad).is_err());
    }
    for variant in 0..4 {
        let mut r = record(11, 1, 11);
        match variant {
            0 => r.local_identity = handle(12),
            1 => r.local_device = handle(12),
            2 => r.peer_identity = handle(12),
            _ => r.nonce = nonce(4),
        }
        refused(&mut m, vec![mutation(0, r)]);
    }
    for len in [1, 29, MAX_STORED_ROUTE_BYTES_V1 + 1] {
        assert!(
            StoredRouteRecordV1::new(
                handle(10),
                handle(1),
                handle(2),
                handle(5),
                1,
                handle(8),
                SealedState::from_sealed_bytes(&vec![1; len]).unwrap(),
                nonce(20)
            )
            .is_err()
        );
    }
    assert!(
        StoredRouteRecordV1::new(
            handle(10),
            handle(1),
            handle(2),
            handle(5),
            0,
            handle(8),
            sealed(),
            nonce(20)
        )
        .is_err()
    );
}

#[test]
fn route_capacity_has_no_expiry_eviction_and_existing_scope_can_advance() {
    let mut m = installed();
    // Populate valid bounded synthetic slots without quadratic transaction setup.
    for n in 100..100 + u32::try_from(MAX_STORED_ROUTES_V1).unwrap() {
        let r = record(n, 1, n);
        m.state_aead_nonces.insert(r.nonce);
        m.stored_routes.insert(r.scope, r);
    }
    m = reopen(&m);
    refused(&mut m, vec![mutation(0, record(9000, 1, 9000))]);
    apply(&mut m, record(100, 2, 9001), 1);
    m = reopen(&m);
    assert_eq!(m.stored_routes.len(), MAX_STORED_ROUTES_V1);
    assert_eq!(m.stored_route_v1(handle(100)).unwrap().epoch(), 2);
}
