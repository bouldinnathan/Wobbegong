//! Actual work admission with genuine ACK credit; no SQL/custody claim.
use super::super::incoming_ack_admission::{
    add_foreign, available, cancellation, install, isolated,
};
use super::*;
use crate::integration_evidence::{
    device_bound_recovery as recovered_device,
    first_device::native_custody,
    native_ack_admission::{ReceivedPrepared, Working},
    native_role_admission,
};

fn prepare(fixture: &AckCase, input: &AckInput) -> Result<ReceivedPrepared, EndpointError> {
    assert!(matches!(fixture.destination, Destination::ReplySender));
    let working = Working::begin()?;
    let keys = fixture.keys();
    let request = input.request()?;
    let model = fixture.model();
    let value = match fixture.case.kind {
        Kind::First => {
            let current = native_custody::restore_ack_roles(model, model.anchor(), &keys, &working)
                .map_err(|_| EndpointError::InvalidSessionState)?;
            owned_received_ack::prepare_native(
                model,
                model.anchor(),
                &request,
                &keys,
                &OwnedSender {
                    account: &current.roles.olm,
                    authorization: &current.roles.authorization,
                    history: &current.history,
                    device: current.roles.device,
                },
                &current.roles.route,
            )?
        }
        Kind::Recovered => {
            recovered_device::prepare_native_received_ack_for_test(model, &request, &keys, &working)
                .map_err(|_| EndpointError::InvalidSessionState)?
        }
    };
    working.bind_received(value)
}

#[test]
fn received_ack_keeps_work_through_once_only_credit_retry_and_cancellation() {
    if isolated(
        "WOBBEGONG_SYNTHETIC_RECEIVED_ACK_WORK_CHILD",
        concat!(
            module_path!(),
            "::received_ack_keeps_work_through_once_only_credit_retry_and_cancellation"
        ),
        "received ACK work passed",
    ) {
        return;
    }
    for kind in [Kind::First, Kind::Recovered] {
        let mut fixture = AckCase::inverted(kind);
        let input = fixture.input.clone();
        let before = snapshot(fixture.model());
        cancellation(|| prepare(&fixture, &input));
        let mut retained = Vec::new();
        for _ in 0..8 {
            retained.push(native_role_admission::opening().unwrap().retained);
        }
        assert!(prepare(&fixture, &input).is_err());
        available();
        drop(retained.pop());
        assert!(prepare(&fixture, &input).unwrap().finish(None).is_err());
        same_snapshot(fixture.model(), &before);
        available();
        let account = fixture.model().local_olm_account().cloned();
        let version = fixture.model().ratchet_version(fixture.ratchet).unwrap();
        let incoming = fixture.model().incoming_commit_handles().len();
        assert_eq!(
            fixture.model().verified_device_ack_count(fixture.operation),
            0
        );
        let mut prepared = prepare(&fixture, &input).unwrap();
        let tx = prepared.take_transaction().unwrap().unwrap();
        let commit = fixture.model_mut().transact(tx).unwrap();
        assert!(native_role_admission::working().is_err());
        install(&mut fixture.case, prepared.working()).unwrap();
        assert!(install(&mut fixture.case, prepared.working()).is_err());
        let committed = prepared.finish(Some(commit)).unwrap();
        assert!(native_role_admission::working().is_err());
        let outcome = committed.publish().unwrap();
        available();
        assert!(!outcome.is_duplicate());
        assert!(!outcome.may_report_local_durable());
        assert_eq!(outcome.operation_id(), fixture.operation);
        assert_eq!(outcome.canonical_ack_digest(), fixture.digest);
        assert_eq!(fixture.model().local_olm_account(), account.as_ref());
        assert_eq!(
            fixture.model().ratchet_version(fixture.ratchet),
            Some(version + 1)
        );
        assert_eq!(
            fixture.model().verified_device_ack_count(fixture.operation),
            1
        );
        assert_eq!(fixture.model().incoming_commit_handles().len(), incoming);
        assert!(fixture.model().outbox_intent(input.operation).is_none());
        assert!(fixture.model().exact_attempt(input.operation, 1).is_none());
        drop(retained);
        fixture.reopen();
        let after = snapshot(fixture.model());
        cancellation(|| {
            let mut retry = prepare(&fixture, &input)?;
            assert!(retry.take_transaction()?.is_none());
            retry.finish(None)
        });
        let mut retry = prepare(&fixture, &input).unwrap();
        assert!(retry.take_transaction().unwrap().is_none());
        let duplicate = retry.finish(None).unwrap().publish().unwrap();
        same_ack(&outcome, &duplicate);
        assert_eq!(
            fixture.model().verified_device_ack_count(fixture.operation),
            1
        );
        same_snapshot(fixture.model(), &after);
        let mut wrong = input.clone();
        *wrong.bytes.last_mut().unwrap() ^= 1;
        assert!(prepare(&fixture, &wrong).is_err());
        same_snapshot(fixture.model(), &after);
        fixture.lock();
        available();
    }
    println!("received ACK work passed");
}

#[test]
fn native_received_ack_preflights_foreign_decoder_but_preserves_authenticated_retry() {
    if isolated(
        "WOBBEGONG_SYNTHETIC_RECEIVED_ACK_PREFLIGHT_CHILD",
        concat!(
            module_path!(),
            "::native_received_ack_preflights_foreign_decoder_but_preserves_authenticated_retry"
        ),
        "received ACK preflight passed",
    ) {
        return;
    }
    let mut fresh = AckCase::inverted(Kind::First);
    add_foreign(fresh.model_mut(), &storage_keys());
    let before = snapshot(fresh.model());
    assert!(matches!(
        prepare(&fresh, &fresh.input),
        Err(EndpointError::EnvelopeBounds)
    ));
    same_snapshot(fresh.model(), &before);
    available();
    let mut retained = AckCase::inverted(Kind::First);
    let input = retained.input.clone();
    let first = retained.apply(&input).unwrap();
    add_foreign(retained.model_mut(), &storage_keys());
    let before = snapshot(retained.model());
    let mut retry = prepare(&retained, &input).unwrap();
    assert!(retry.take_transaction().unwrap().is_none());
    same_ack(&first, &retry.finish(None).unwrap().publish().unwrap());
    same_snapshot(retained.model(), &before);
    available();
    println!("received ACK preflight passed");
}
