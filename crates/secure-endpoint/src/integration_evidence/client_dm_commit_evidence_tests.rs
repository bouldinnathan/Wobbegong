//! Real stored-route commits plus private shape checks; no native acceptance.
use super::*;
use crate::integration_evidence::ClientDmCommitEvidenceV1;
use std::mem;

#[path = "client_precommit_receipt_tests.rs"]
mod precommit;

#[test]
fn compact_receipt_resolved_conversation_scan_checks_original_event() {
    use crate::integration_evidence::owned_dm::OwnedSender;
    for kind in [Kind::First] {
        let (mut case, contact) = setup(kind);
        retain(&mut case, contact, true);
        let original = draft(&case, "resolved receipt");
        let receipt = send(&mut case, &original, 249, 800)
            .unwrap()
            .into_client_commit_evidence_v1()
            .unwrap();
        case.restart();
        let before = snapshot(&case.model);
        let Owner::First(held) = &case.owner else {
            panic!("first-device fixture")
        };
        let held = held.unlocked.as_ref().unwrap();
        let (roles, history) = (&held.roles, &held.history);
        let owner = OwnedSender {
            account: &roles.olm,
            authorization: &roles.authorization,
            history,
            device: roles.device,
        };
        for (event, foreign_binding) in [(249, false), (248, false), (249, true)] {
            // Private corruption probes the persisted descriptor check; public
            // callers cannot construct or edit this binding.
            let mut conversation = crate::integration_evidence::ClientConversationV1 {
                binding: original.conversation().binding,
            };
            if foreign_binding {
                conversation.binding.device = DeviceId::from_bytes([0xee; 32]);
                assert_ne!(conversation.binding.device, owner.device);
            }
            let scan = receipt
                .delivery_receipt_scan_for_conversation_v1(
                    EventId::from_bytes([event; 32]),
                    &conversation,
                )
                .unwrap();
            let result = scan.read_page(&case.model, case.model.anchor(), &owner, &kind.keys());
            if event == 249 && !foreign_binding {
                let scan = result.unwrap();
                assert_eq!(scan.authenticated_recipient_counts(), Some((0, 1)));
                assert_eq!(scan.authenticated_receipt(), Some(false));
            } else {
                assert!(result.is_err());
            }
        }
        assert_snapshot_unchanged(&case.model, &before);
    }
}

#[test]
fn compact_receipt_preserves_exact_commit_and_stored_retry_for_both_roles() {
    for kind in [Kind::First, Kind::Recovered] {
        for body in [
            "compact é\0 receipt".to_owned(),
            "x".repeat(crate::MAX_TEXT_BODY_BYTES),
        ] {
            let (mut case, contact) = setup(kind);
            retain(&mut case, contact, true);
            let plan = case.plan(249, &body, true);
            let original = draft(&case, &body);
            let first = send(&mut case, &original, 249, 800).unwrap();
            let commit = first.contract_commit();
            let handle = first.content_handle();
            let digest = first.canonical_event_digest();
            let payloads: Vec<_> = first
                .submissions()
                .iter()
                .map(|s| {
                    (
                        s.durable_operation_id(),
                        s.opaque_route_handle(),
                        Sha256::digest(s.ciphertext().as_bytes()),
                    )
                })
                .collect();
            assert_eq!(payloads.len(), 1);
            let before = snapshot(&case.model);
            {
                let receipt = first.into_client_commit_evidence_v1().unwrap();
                assert_eq!(receipt.contract_commit(), commit);
                assert_eq!(receipt.content_handle(), handle);
                assert_eq!(receipt.canonical_event_digest(), digest);
                assert_eq!(receipt.recipient_count(), 1);
                assert!(receipt.matches_recipient_operations(&[payloads[0].0]));
                assert!(!receipt.matches_recipient_operations(&[]));
                let wrong =
                    wobbegong_carrier_api::DurableOperationId::from_opaque_bytes([0xee; 32])
                        .unwrap();
                assert_ne!(wrong, payloads[0].0);
                assert!(!receipt.matches_recipient_operations(&[wrong]));
                assert!(!receipt.matches_recipient_operations(&[payloads[0].0, payloads[0].0]));
                assert!(!receipt.may_report_local_durable());
                assert_eq!(
                    format!("{receipt:?}"),
                    "ClientDmCommitEvidenceV1([redacted])"
                );
                assert!(mem::size_of_val(&receipt) <= 192);
                assert_snapshot_unchanged(&case.model, &before);
            }
            case.restart();
            let retry = send(&mut case, &original, 249, 801).unwrap();
            assert_eq!(retry.contract_commit(), commit);
            assert_eq!(retry.content_handle(), handle);
            assert_eq!(retry.canonical_event_digest(), digest);
            let retry_payloads: Vec<_> = retry
                .submissions()
                .iter()
                .map(|s| {
                    (
                        s.durable_operation_id(),
                        s.opaque_route_handle(),
                        Sha256::digest(s.ciphertext().as_bytes()),
                    )
                })
                .collect();
            assert_eq!(retry_payloads, payloads);
            assert_snapshot_unchanged(&case.model, &before);
            decrypt(&mut case, &retry, &original, &plan);
            let receipt = retry.into_client_commit_evidence_v1().unwrap();
            assert_eq!(receipt.contract_commit(), commit);
            assert_eq!(receipt.recipient_count(), 1);
            assert!(receipt.matches_recipient_operations(&[payloads[0].0]));
            assert!(!receipt.may_report_local_durable());
        }
    }
}

#[test]
fn compact_receipt_shape_refuses_bad_counts_without_truncation_or_authority() {
    let (mut case, contact) = setup(Kind::First);
    retain(&mut case, contact, true);
    let original = draft(&case, &"x".repeat(crate::MAX_TEXT_BODY_BYTES));
    let actual = send(&mut case, &original, 250, 800).unwrap();
    let before = snapshot(&case.model);
    let commit = actual.contract_commit();
    let handle = actual.content_handle();
    let digest = actual.canonical_event_digest();
    let submission = actual.submissions()[0].clone();
    // Private synthetic cardinalities exercise the result boundary only. Copies
    // of one recipient's ciphertext do not claim a real multi-device commit.
    for count in [
        0,
        1,
        crate::MAX_RECIPIENT_DEVICES,
        crate::MAX_RECIPIENT_DEVICES + 1,
    ] {
        let operations: Vec<_> = (1..=count)
            .map(|i| {
                wobbegong_carrier_api::DurableOperationId::from_opaque_bytes(
                    [u8::try_from(i).unwrap(); 32],
                )
                .unwrap()
            })
            .collect();
        let submissions: Vec<_> = operations
            .iter()
            .map(|operation| {
                wobbegong_carrier_api::SealedSubmission::new(
                    *operation,
                    submission.opaque_route_handle(),
                    submission.lane(),
                    submission.expiry(),
                    submission.ciphertext().clone(),
                )
                .unwrap()
            })
            .collect();
        if count == crate::MAX_RECIPIENT_DEVICES {
            assert!(
                submissions
                    .iter()
                    .map(|s| s.ciphertext().as_bytes().len())
                    .sum::<usize>()
                    > 32 * 1024
            );
        }
        let value = AtomicDmEvidenceCommit {
            commit,
            content_handle: handle,
            canonical_event_digest: digest,
            submissions,
        }
        .into_client_commit_evidence_v1();
        if count == 0 || count > crate::MAX_RECIPIENT_DEVICES {
            assert!(matches!(value, Err(EndpointError::RecipientBounds)));
        } else {
            let receipt = value.unwrap();
            assert_eq!(usize::from(receipt.recipient_count()), count);
            assert_eq!(receipt.contract_commit(), commit);
            assert_eq!(receipt.content_handle(), handle);
            assert_eq!(receipt.canonical_event_digest(), digest);
            assert!(receipt.matches_recipient_operations(&operations));
            assert!(!receipt.matches_recipient_operations(&operations[..count - 1]));
            if count > 1 {
                let mut changed = operations.clone();
                changed.swap(0, 1);
                assert!(!receipt.matches_recipient_operations(&changed));
                changed[0] = changed[1];
                assert!(!receipt.matches_recipient_operations(&changed));
            }
            assert!(!receipt.may_report_local_durable());
            assert_eq!(
                mem::size_of_val(&receipt),
                mem::size_of::<ClientDmCommitEvidenceV1>()
            );
        }
        assert_snapshot_unchanged(&case.model, &before);
    }
}
