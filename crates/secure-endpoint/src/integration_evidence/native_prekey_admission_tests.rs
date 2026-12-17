//! Genuine encrypted account/issuance and actual pools, not native I/O acceptance.
use super::*;
use crate::integration_evidence::{
    EndpointError, device_bound_recovery as recovered_device,
    first_device::native_custody,
    native_carrier_admission::tests::{available, cancellation, isolated},
    native_prekey_admission::{Prepared, Working},
    native_role_admission,
    owned_prekeys::{PrekeyOperation, PrekeyOutcome, PreparedPrekeyOperation},
    restored_roles,
};

fn raw(
    case: &Case,
    operation: PrekeyOperation<'_>,
    working: &Working,
) -> Result<PreparedPrekeyOperation, EndpointError> {
    match &case.owner {
        Owner::First(_) => {
            let current = native_custody::restore_prekey_roles(
                &case.model,
                case.model.anchor(),
                &case.keys,
                working,
            )
            .map_err(|_| EndpointError::InvalidSessionState)?;
            owned_prekeys::prepare_operation(
                &case.model,
                case.model.anchor(),
                operation,
                &case.keys,
                &OwnedSender {
                    account: &current.roles.olm,
                    authorization: &current.roles.authorization,
                    history: &current.history,
                    device: current.roles.device,
                },
            )
        }
        Owner::Recovered(_) => recovered_device::prepare_native_prekey_for_test(
            &case.model,
            operation,
            &case.keys,
            working,
        )
        .map_err(|_| EndpointError::InvalidSessionState),
    }
}

fn prepare(case: &Case, operation: PrekeyOperation<'_>) -> Result<Prepared, EndpointError> {
    let working = Working::begin()?;
    let value = raw(case, operation, &working)?;
    working.bind(value)
}

fn install(case: &mut Case, working: &Working) -> Result<(), EndpointError> {
    match &mut case.owner {
        Owner::First(owner) => {
            let roles = native_custody::restore_prekey_roles(
                &case.model,
                case.model.anchor(),
                &case.keys,
                working,
            )
            .map_err(|_| EndpointError::InvalidSessionState)?;
            owner.unlocked = Some(roles);
        }
        Owner::Recovered(owner) => recovered_device::install_native_prekey_for_test(
            owner,
            &case.model,
            &case.keys,
            working,
        )
        .map_err(|_| EndpointError::InvalidSessionState)?,
    }
    Ok(())
}

fn unchanged(case: &Case, before: &[u8]) {
    let equal = snapshot(&case.model).as_slice() == before;
    assert!(equal, "prekey preparation changed the repository");
}

#[test]
fn both_prekey_owners_hold_work_through_full_pool_commit_retry_and_inventory() {
    if isolated(
        "WOBBEGONG_SYNTHETIC_PREKEY_LIFETIME_CHILD",
        concat!(
            module_path!(),
            "::both_prekey_owners_hold_work_through_full_pool_commit_retry_and_inventory"
        ),
        "prekey lifetime passed",
    ) {
        return;
    }
    for recovered in [false, true] {
        let mut case = Case::new(recovered);
        let before = snapshot(&case.model);
        let req = request(1, case.generation(), 50);
        let operation = PrekeyOperation::Issue(&req);
        cancellation(|| prepare(&case, operation));
        unchanged(&case, &before);
        let mut prepared = prepare(&case, operation).unwrap();
        let transaction = prepared.take_transaction().unwrap().unwrap();
        assert!(native_role_admission::working().is_err());
        let commit = case.model.transact(transaction).unwrap();
        install(&mut case, prepared.working()).unwrap();
        let committed = prepared.finish(Some(commit)).unwrap();
        assert!(native_role_admission::working().is_err());
        let PrekeyOutcome::Issued(issued) = committed.publish().unwrap() else {
            panic!("issued prekeys required");
        };
        assert!(issued.contract_commit().is_some());
        assert_eq!(issued.bundles().len(), 50);
        available();
        case.reopen();
        let after = snapshot(&case.model);
        cancellation(|| {
            let mut prepared = prepare(&case, operation)?;
            assert!(prepared.take_transaction()?.is_none());
            prepared.finish(None)
        });
        let mut prepared = prepare(&case, operation).unwrap();
        assert!(prepared.take_transaction().unwrap().is_none());
        install(&mut case, prepared.working()).unwrap();
        let committed = prepared.finish(None).unwrap();
        assert!(native_role_admission::working().is_err());
        let PrekeyOutcome::Issued(retry) = committed.publish().unwrap() else {
            panic!("issued retry required");
        };
        let exact = issued.bundles() == retry.bundles();
        assert!(exact, "prekey retry changed its signed bundles");
        assert!(retry.contract_commit().is_none());
        available();
        cancellation(|| prepare(&case, PrekeyOperation::Inventory));
        let mut prepared = prepare(&case, PrekeyOperation::Inventory).unwrap();
        assert!(prepared.take_transaction().unwrap().is_none());
        install(&mut case, prepared.working()).unwrap();
        let committed = prepared.finish(None).unwrap();
        assert!(native_role_admission::working().is_err());
        let PrekeyOutcome::Inventory(inventory) = committed.publish().unwrap() else {
            panic!("inventory required");
        };
        assert_eq!(inventory.last_sequence(), 1);
        assert_eq!(inventory.outstanding(), 50);
        assert_eq!(inventory.remaining_capacity(), 0);
        available();
        let exhausted = request(2, case.generation(), 1);
        assert!(prepare(&case, PrekeyOperation::Issue(&exhausted)).is_err());
        available();
        unchanged(&case, &after);
        let mut receiver = case.account_for_decrypt_control();
        let sender = Account::new();
        let bundle = &issued.bundles()[0];
        let mut session = sender
            .create_outbound_session(
                SessionConfig::version_1(),
                Curve25519PublicKey::from_bytes(bundle.olm_identity_key),
                Curve25519PublicKey::from_bytes(bundle.one_time_key),
            )
            .unwrap();
        let Ok(OlmMessage::PreKey(message)) = session.encrypt(b"prekey admission control") else {
            panic!("initial prekey required");
        };
        let opened = receiver
            .create_inbound_session(
                SessionConfig::version_1(),
                sender.curve25519_key(),
                &message,
            )
            .unwrap();
        let plaintext = Zeroizing::new(opened.plaintext);
        let exact = plaintext.as_slice() == b"prekey admission control";
        assert!(exact, "issued private key did not recover the control");
        assert_eq!(receiver.stored_one_time_key_count(), 49);
        unchanged(&case, &after);
    }
    println!("prekey lifetime passed");
}

#[test]
fn both_prekey_owners_require_retained_capacity_before_decode_and_restore() {
    if isolated(
        "WOBBEGONG_SYNTHETIC_PREKEY_RETAINED_CHILD",
        concat!(
            module_path!(),
            "::both_prekey_owners_require_retained_capacity_before_decode_and_restore"
        ),
        "prekey retention passed",
    ) {
        return;
    }
    for recovered in [false, true] {
        let mut case = Case::new(recovered);
        let before = snapshot(&case.model);
        let req = request(1, case.generation(), 1);
        let mut retained = Vec::new();
        for _ in 0..8 {
            retained.push(native_role_admission::opening().unwrap().retained);
        }
        assert!(prepare(&case, PrekeyOperation::Issue(&req)).is_err());
        assert!(prepare(&case, PrekeyOperation::Inventory).is_err());
        available();
        drop(retained.pop());
        let prepared = prepare(&case, PrekeyOperation::Issue(&req)).unwrap();
        install(&mut case, prepared.working()).unwrap();
        assert!(install(&mut case, prepared.working()).is_err());
        assert!(prepared.finish(None).is_err());
        available();
        drop(retained);
        unchanged(&case, &before);
    }
    println!("prekey retention passed");
}

#[test]
fn both_prekey_owners_reject_actual_unused_public_bundle_capacity() {
    if isolated(
        "WOBBEGONG_SYNTHETIC_PREKEY_CAPACITY_CHILD",
        concat!(
            module_path!(),
            "::both_prekey_owners_reject_actual_unused_public_bundle_capacity"
        ),
        "prekey capacity passed",
    ) {
        return;
    }
    for recovered in [false, true] {
        let case = Case::new(recovered);
        let before = snapshot(&case.model);
        let req = request(1, case.generation(), 2);
        let working = Working::begin().unwrap();
        let mut value = raw(&case, PrekeyOperation::Issue(&req), &working).unwrap();
        let original = value.native_backing_bound().unwrap();
        let limit = restored_roles::prekey_output_limit().unwrap();
        let capacity =
            limit / size_of::<crate::integration_evidence::OlmOneTimePrekeyBundleV1>() + 1;
        value.reserve_output_for_test(capacity);
        assert!(value.native_backing_bound().unwrap() > original);
        assert!(value.native_backing_bound().unwrap() > limit);
        assert!(working.bind(value).is_err());
        available();
        unchanged(&case, &before);
    }
    println!("prekey capacity passed");
}

#[test]
fn both_prekey_owners_preserve_commit_refusal_and_unpublished_work_release() {
    if isolated(
        "WOBBEGONG_SYNTHETIC_PREKEY_REFUSAL_CHILD",
        concat!(
            module_path!(),
            "::both_prekey_owners_preserve_commit_refusal_and_unpublished_work_release"
        ),
        "prekey refusal passed",
    ) {
        return;
    }
    for recovered in [false, true] {
        let mut case = Case::new(recovered);
        let generation = case.generation();
        let receipt = case
            .issue(&request(1, generation, 1))
            .unwrap()
            .contract_commit()
            .unwrap();
        let before = snapshot(&case.model);
        let req = request(2, generation, 1);
        let prepared = prepare(&case, PrekeyOperation::Issue(&req)).unwrap();
        assert!(prepared.finish(None).is_err());
        available();
        let mut prepared = prepare(&case, PrekeyOperation::Issue(&req)).unwrap();
        drop(prepared.take_transaction().unwrap().unwrap());
        assert!(prepared.finish(Some(receipt)).is_err());
        available();
        let prepared = prepare(&case, PrekeyOperation::Inventory).unwrap();
        assert!(prepared.finish(Some(receipt)).is_err());
        available();
        unchanged(&case, &before);
    }
    println!("prekey refusal passed");
}

#[test]
fn both_prekey_owners_release_work_after_authentication_refusal() {
    if isolated(
        "WOBBEGONG_SYNTHETIC_PREKEY_AUTH_CHILD",
        concat!(
            module_path!(),
            "::both_prekey_owners_release_work_after_authentication_refusal"
        ),
        "prekey authentication refusal passed",
    ) {
        return;
    }
    for recovered in [false, true] {
        let mut case = Case::new(recovered);
        let req = request(1, case.generation(), 1);
        let before = snapshot(&case.model);
        let wrong = EvidenceStorageKeys::new(&[251; 32], &[252; 32], &[253; 32]).unwrap();
        let original = std::mem::replace(&mut case.keys, wrong);
        assert!(prepare(&case, PrekeyOperation::Issue(&req)).is_err());
        available();
        assert!(prepare(&case, PrekeyOperation::Inventory).is_err());
        available();
        case.keys = original;
        let prepared = prepare(&case, PrekeyOperation::Inventory).unwrap();
        let committed = prepared.finish(None).unwrap();
        assert!(native_role_admission::working().is_err());
        let PrekeyOutcome::Inventory(inventory) = committed.publish().unwrap() else {
            panic!("inventory required");
        };
        assert_eq!(inventory.outstanding(), 0);
        available();
        unchanged(&case, &before);
    }
    println!("prekey authentication refusal passed");
}
