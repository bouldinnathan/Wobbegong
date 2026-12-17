//! Actual restored-ACK work reservations; no native SQL/custody execution claim.
use super::incoming_ack_admission::{add_foreign, available, cancellation, install, isolated};
use super::*;
use crate::integration_evidence::{
    device_bound_recovery as recovered_device,
    first_device::native_custody,
    native_ack_admission::{IncomingPrepared, Working},
    native_role_admission,
};

fn prepare_at(
    case: &Case,
    claim: OpaqueStateHandle,
    at: ExpiryBucket,
) -> Result<IncomingPrepared, EndpointError> {
    let working = Working::begin()?;
    let keys = case.kind.keys();
    let value = match case.kind {
        Kind::First => {
            let current = native_custody::restore_ack_roles(
                &case.model,
                case.model.anchor(),
                &keys,
                &working,
            )
            .map_err(|_| EndpointError::InvalidSessionState)?;
            owned_incoming_ack::prepare_restored(
                &case.model,
                case.model.anchor(),
                claim,
                at,
                &keys,
                &OwnedSender {
                    account: &current.roles.olm,
                    authorization: &current.roles.authorization,
                    history: &current.history,
                    device: current.roles.device,
                },
            )?
        }
        Kind::Recovered => recovered_device::prepare_native_restored_ack_for_test(
            &case.model,
            claim,
            at,
            &keys,
            &working,
        )
        .map_err(|_| EndpointError::InvalidSessionState)?,
    };
    working.bind_incoming(value)
}

fn prepare(case: &Case, claim: OpaqueStateHandle) -> Result<IncomingPrepared, EndpointError> {
    prepare_at(case, claim, checked(ExpiryBucket::new(800)))
}

#[test]
fn restored_ack_keeps_work_through_publication_and_cancellation() {
    if isolated(
        "WOBBEGONG_SYNTHETIC_RESTORED_ACK_WORK_CHILD",
        concat!(
            module_path!(),
            "::restored_ack_keeps_work_through_publication_and_cancellation"
        ),
        "restored ACK work passed",
    ) {
        return;
    }
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, packet, input, received, intent) = consumed(kind);
        assert!(prepare(&case, intent.claim).is_err());
        available();
        let original = checked(queue(&mut case, &intent));
        let claim = intent.claim;
        drop((packet, input, received, intent));
        case.reopen();
        let before = snapshot(&case.model);
        cancellation(|| prepare(&case, claim));
        let mut retained = Vec::new();
        for _ in 0..8 {
            retained.push(native_role_admission::opening().unwrap().retained);
        }
        assert!(prepare(&case, claim).is_err());
        available();
        drop(retained.pop());
        assert!(
            prepare(&case, claim)
                .unwrap()
                .finish(Some(original.contract_commit()))
                .is_err()
        );
        available();
        let mut prepared = prepare(&case, claim).unwrap();
        assert!(prepared.take_transaction().unwrap().is_none());
        assert!(native_role_admission::working().is_err());
        install(&mut case, prepared.working()).unwrap();
        assert!(install(&mut case, prepared.working()).is_err());
        let committed = prepared.finish(None).unwrap();
        assert!(native_role_admission::working().is_err());
        let restored = committed.publish().unwrap();
        available();
        same_queue(&original, &restored);
        assert!(!restored.may_report_local_durable());
        same_snapshot(&case.model, &before);
        drop(retained);
        case.owner.lock();
        available();
    }
    println!("restored ACK work passed");
}

#[test]
fn restored_ack_refuses_expiry_legacy_and_corruption_without_foreign_decode() {
    if isolated(
        "WOBBEGONG_SYNTHETIC_RESTORED_ACK_REFUSAL_CHILD",
        concat!(
            module_path!(),
            "::restored_ack_refuses_expiry_legacy_and_corruption_without_foreign_decode"
        ),
        "restored ACK refusal passed",
    ) {
        return;
    }
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, _, _, _, intent) = consumed(kind);
        let original = checked(queue(&mut case, &intent));
        add_foreign(&mut case.model, &kind.keys());
        case.reopen();
        let before = snapshot(&case.model);
        same_queue(
            &original,
            &prepare(&case, intent.claim)
                .unwrap()
                .finish(None)
                .unwrap()
                .publish()
                .unwrap(),
        );
        assert!(prepare_at(&case, intent.claim, intent.route.expiry()).is_err());
        assert!(prepare(&case, handle(247)).is_err());
        available();
        same_snapshot(&case.model, &before);
        let plain = restored_source::result_plain(&case, intent.claim);
        let mut legacy = Zeroizing::new(plain[..104].to_vec());
        legacy[..8].copy_from_slice(b"WBGIAQ01");
        restored_source::replace_result_plain(&mut case, intent.claim, &legacy);
        let legacy_snapshot = snapshot(&case.model);
        assert!(prepare(&case, intent.claim).is_err());
        available();
        same_snapshot(&case.model, &legacy_snapshot);
        case.model = checked(decode_snapshot_v1(&before, case.model.profile()));
        case.reopen();
        let queued = case.model.queued_incoming_ack(intent.claim).unwrap();
        let mut changed = queued.sealed_result().as_bytes().to_vec();
        *changed.last_mut().unwrap() ^= 1;
        case.model = replace_blob(&case.model, queued.sealed_result().as_bytes(), &changed);
        case.reopen();
        let corrupted = snapshot(&case.model);
        assert!(prepare(&case, intent.claim).is_err());
        available();
        same_snapshot(&case.model, &corrupted);
        case.model = checked(decode_snapshot_v1(&before, case.model.profile()));
        case.reopen();
        same_queue(
            &original,
            &prepare(&case, intent.claim)
                .unwrap()
                .finish(None)
                .unwrap()
                .publish()
                .unwrap(),
        );
        same_snapshot(&case.model, &before);
        case.owner.lock();
        available();
    }
    println!("restored ACK refusal passed");
}
