//! Real first-device preparation, compact commit and authenticated exact retry.
//! Shared conversion tests cover both roles; this is not native custody acceptance.
use super::*;
use crate::integration_evidence::owned_dm::{DmOutput, OwnedSender, Preparation, PreparedOwnedDm};
use wobbegong_secure_repository::encode_transaction_v1;

fn prepare(case: &Case, original: &ClientMessageDraftV1, event: u8, now: u64) -> PreparedOwnedDm {
    let Owner::First(owner) = &case.owner else {
        panic!("first-device preparation fixture")
    };
    let held = owner.unlocked.as_ref().unwrap();
    let context = ClientStoredDraftSendV1::new(
        EventId::from_bytes([event; 32]),
        ExpiryBucket::new(now).unwrap(),
    )
    .unwrap();
    Preparation::StoredDraft {
        draft: original,
        context: &context,
    }
    .prepare(
        &case.model,
        case.model.anchor(),
        &case.kind.keys(),
        &OwnedSender {
            account: &held.roles.olm,
            authorization: &held.roles.authorization,
            history: &held.history,
            device: held.roles.device,
        },
        &held.roles.route,
    )
    .unwrap()
}

#[test]
fn early_compaction_commits_original_transaction_and_retries_exact_ciphertext() {
    for body in [
        "precommit é\0 literal".to_owned(),
        "x".repeat(crate::MAX_TEXT_BODY_BYTES),
    ] {
        for compact in [false, true] {
            let (mut case, contact) = setup(Kind::First);
            retain(&mut case, contact, true);
            let plan = case.plan(251, &body, true);
            let original = draft(&case, &body);
            let before = snapshot(&case.model);
            let prepared = prepare(&case, &original, 251, 800);
            let mode = if compact {
                DmOutput::Client
            } else {
                DmOutput::Full
            };
            let mut selected = mode.prepare(prepared).unwrap();
            assert_snapshot_unchanged(&case.model, &before);
            let transaction = selected.take_transaction().unwrap();
            assert!(selected.take_transaction().is_none());
            let encoded = encode_transaction_v1(case.model.profile(), &transaction).unwrap();
            let expected_model = {
                let mut copy = reopened(&case.model);
                let commit = copy.transact(transaction.clone()).unwrap();
                (snapshot(&copy), commit)
            };
            let commit = case.model.transact(transaction).unwrap();
            assert_eq!(commit, expected_model.1);
            assert_snapshot_unchanged(&case.model, &expected_model.0);
            let result = selected.finish(Some(commit)).unwrap();
            let receipt = if compact {
                result.into_client().unwrap()
            } else {
                result
                    .into_full()
                    .unwrap()
                    .into_client_commit_evidence_v1()
                    .unwrap()
            };
            assert_eq!(receipt.contract_commit(), commit);
            assert_eq!(receipt.recipient_count(), 1);
            assert!(!receipt.may_report_local_durable());
            assert_ne!(encoded.as_bytes().len(), 0);
            case.restart();
            let stored = snapshot(&case.model);
            let first_retry = send(&mut case, &original, 251, 801).unwrap();
            assert_eq!(first_retry.contract_commit(), receipt.contract_commit());
            assert_eq!(first_retry.content_handle(), receipt.content_handle());
            assert_eq!(
                first_retry.canonical_event_digest(),
                receipt.canonical_event_digest()
            );
            let payload = first_retry.submissions()[0].clone();
            decrypt(&mut case, &first_retry, &original, &plan);
            let mut retained = DmOutput::Client
                .prepare(prepare(&case, &original, 251, 802))
                .unwrap();
            assert!(retained.take_transaction().is_none());
            let retry = retained.finish(None).unwrap().into_client().unwrap();
            assert_eq!(retry.contract_commit(), receipt.contract_commit());
            assert_eq!(retry.content_handle(), receipt.content_handle());
            assert_eq!(
                retry.canonical_event_digest(),
                receipt.canonical_event_digest()
            );
            assert_eq!(retry.recipient_count(), receipt.recipient_count());
            assert!(!retry.may_report_local_durable());
            case.restart();
            assert_eq!(
                send(&mut case, &original, 251, 803).unwrap().submissions(),
                &[payload]
            );
            assert_snapshot_unchanged(&case.model, &stored);
        }
    }
}

#[test]
fn early_compaction_requires_consumed_transaction_and_one_original_commit() {
    let (mut case, contact) = setup(Kind::First);
    retain(&mut case, contact, true);
    let original = draft(&case, "commit-state fixture");
    let before = snapshot(&case.model);
    for compact in [false, true] {
        for take in [false, true] {
            let mode = if compact {
                DmOutput::Client
            } else {
                DmOutput::Full
            };
            let mut selected = mode.prepare(prepare(&case, &original, 252, 800)).unwrap();
            if take {
                drop(selected.take_transaction().unwrap());
            }
            assert!(matches!(
                selected.finish(None),
                Err(EndpointError::RepositoryCommitFailure)
            ));
            assert_snapshot_unchanged(&case.model, &before);
        }
    }
    let actual = send(&mut case, &original, 252, 800).unwrap();
    case.restart();
    let stored = snapshot(&case.model);
    for compact in [false, true] {
        let mode = if compact {
            DmOutput::Client
        } else {
            DmOutput::Full
        };
        let selected = mode.prepare(prepare(&case, &original, 252, 801)).unwrap();
        assert!(matches!(
            selected.finish(Some(actual.contract_commit())),
            Err(EndpointError::RepositoryCommitFailure)
        ));
        let mode = if compact {
            DmOutput::Client
        } else {
            DmOutput::Full
        };
        let selected = mode.prepare(prepare(&case, &original, 253, 801)).unwrap();
        // A supplied commit cannot hide an outstanding, unconsumed transaction.
        assert!(matches!(
            selected.finish(Some(actual.contract_commit())),
            Err(EndpointError::RepositoryCommitFailure)
        ));
        assert_snapshot_unchanged(&case.model, &stored);
    }
}

#[test]
fn fixed_result_selection_never_substitutes_another_output_variant() {
    let (mut case, contact) = setup(Kind::First);
    retain(&mut case, contact, true);
    let original = draft(&case, "fixed result fixture");
    send(&mut case, &original, 254, 800).unwrap();
    case.restart();
    let stored = snapshot(&case.model);
    let full = DmOutput::Full
        .prepare(prepare(&case, &original, 254, 801))
        .unwrap()
        .finish(None)
        .unwrap();
    assert!(matches!(
        full.into_client(),
        Err(EndpointError::RepositoryCommitFailure)
    ));
    let compact = DmOutput::Client
        .prepare(prepare(&case, &original, 254, 801))
        .unwrap()
        .finish(None)
        .unwrap();
    assert!(matches!(
        compact.into_full(),
        Err(EndpointError::RepositoryCommitFailure)
    ));
    assert_snapshot_unchanged(&case.model, &stored);
}
