//! Genuine authenticated model state and actual pools; native I/O remains separate.
use super::*;
use crate::integration_evidence::{
    ClientContactCandidateV1, ClientContactComparisonV1, EndpointError, OwnedContactPinRequestV1,
    RecoveredDeviceUnlockV1, contact_capacity_fixture, decode_canonical_contact_invite_v1,
    device_bound_recovery as recovered_device,
    first_device::native_custody,
    native_carrier_admission::tests::{available, cancellation, isolated},
    native_contact_admission::{Prepared, Working},
    native_role_admission,
    owned_contact::{self, ContactOperation, ContactOperationResult, PreparedContactOperation},
    tests::identity_fixture,
};
use wobbegong_secure_identity::{
    DeviceBoundManifestV1, InviteDirectionV1, verify_expiring_contact_v1,
};
use wobbegong_secure_identity_wire::device_bound::{
    CanonicalIdentityHistoryV2, encode_identity_history_v2,
};

#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
#[path = "native_contact_confirmation_admission_tests.rs"]
mod confirmation_tests;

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

    fn local(&self) -> &CanonicalIdentityHistoryV2 {
        match &self.owner {
            Owner::First(owner) => owner.identity_history().unwrap(),
            Owner::Recovered(owner) => owner.identity_history().unwrap(),
        }
    }

    fn reopen(&mut self) {
        let bytes = snapshot(&self.model);
        self.model = decode_snapshot_v1(&bytes, self.model.profile()).unwrap();
        assert!(
            snapshot(&self.model) == bytes,
            "contact snapshot changed on reopening"
        );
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
}

fn raw(
    case: &Case,
    operation: ContactOperation<'_>,
    working: &Working,
) -> Result<PreparedContactOperation, EndpointError> {
    match &case.owner {
        Owner::First(_) => {
            let current = native_custody::restore_contact_roles(
                &case.model,
                case.model.anchor(),
                &case.keys,
                working,
            )
            .map_err(|_| EndpointError::InvalidSessionState)?;
            let result = owned_contact::prepare_operation(
                &case.model,
                case.model.anchor(),
                operation,
                owned_contact::ContactOwner {
                    history: &current.history,
                    device: current.roles.device,
                    route_key: &current.roles.route,
                    authorization: &current.roles.authorization,
                },
                &case.keys,
            );
            drop(current);
            result
        }
        Owner::Recovered(_) => recovered_device::prepare_native_contact_for_test(
            &case.model,
            operation,
            &case.keys,
            working,
        )
        .map_err(|_| EndpointError::InvalidSessionState),
    }
}

fn prepare(case: &Case, operation: ContactOperation<'_>) -> Result<Prepared, EndpointError> {
    let working = Working::begin()?;
    let value = raw(case, operation, &working)?;
    working.bind(value)
}

fn install(case: &mut Case, working: &Working) -> Result<(), EndpointError> {
    match &mut case.owner {
        Owner::First(owner) => {
            let current = native_custody::restore_contact_roles(
                &case.model,
                case.model.anchor(),
                &case.keys,
                working,
            )
            .map_err(|_| EndpointError::InvalidSessionState)?;
            owner.unlocked = Some(current);
        }
        Owner::Recovered(owner) => recovered_device::install_native_contact_for_test(
            owner,
            &case.model,
            &case.keys,
            working,
        )
        .map_err(|_| EndpointError::InvalidSessionState)?,
    }
    Ok(())
}

fn complete(case: &mut Case, operation: ContactOperation<'_>) -> ContactOperationResult {
    let mut prepared = prepare(case, operation).unwrap();
    let commit = prepared
        .take_transaction()
        .unwrap()
        .map(|tx| case.model.transact(tx).unwrap());
    assert!(native_role_admission::working().is_err());
    install(case, prepared.working()).unwrap();
    let committed = prepared.finish(commit).unwrap();
    assert!(native_role_admission::working().is_err());
    let result = committed.publish().unwrap();
    available();
    result
}

fn peer_history() -> CanonicalIdentityHistoryV2 {
    let peer = identity_fixture(61, 62, 63, 71, [81; 32]);
    encode_identity_history_v2(
        &DeviceBoundManifestV1::from_genesis(&peer.manifest).unwrap(),
        &[],
    )
    .unwrap()
}

fn candidate(history: &CanonicalIdentityHistoryV2) -> ClientContactCandidateV1 {
    ClientContactCandidateV1::from_canonical(
        &contact_capacity_fixture::invite(history, 900),
        history.as_bytes(),
    )
    .unwrap()
}

fn peer_verified(history: &CanonicalIdentityHistoryV2) -> VerifiedContact {
    let bytes = contact_capacity_fixture::invite(history, 900);
    let invite = decode_canonical_contact_invite_v1(
        &bytes,
        crate::integration_evidence::MAX_CONTACT_INVITE_BYTES_V1,
    )
    .unwrap()
    .to_invite();
    let root = history.current_manifest().manifest().identity_root();
    verify_expiring_contact_v1(
        root,
        root.safety_code(),
        &invite,
        InviteDirectionV1::Offer,
        800,
    )
    .unwrap()
}

fn unchanged(case: &Case, before: &[u8]) {
    assert!(
        snapshot(&case.model).as_slice() == before,
        "contact preparation changed the repository"
    );
}

fn comparison(case: &mut Case, history: &CanonicalIdentityHistoryV2) -> ClientContactComparisonV1 {
    let candidate = candidate(history);
    let ContactOperationResult::Comparison(current) = complete(
        case,
        ContactOperation::Compare(&candidate, InviteDirectionV1::Offer, 800),
    ) else {
        panic!("comparison result required");
    };
    ClientContactComparisonV1::from_current(candidate, *current)
}

#[test]
fn both_contact_owners_hold_work_through_full_history_update_retry_and_reads() {
    if isolated(
        "WOBBEGONG_SYNTHETIC_CONTACT_LIFETIME_CHILD",
        concat!(
            module_path!(),
            "::both_contact_owners_hold_work_through_full_history_update_retry_and_reads"
        ),
        "contact lifetime passed",
    ) {
        return;
    }
    let (prior, successor) = contact_capacity_fixture::histories();
    let verified = peer_verified(&successor);
    for recovered in [false, true] {
        let mut case = Case::new(recovered);
        let before = snapshot(&case.model);
        let first = OwnedContactPinRequestV1::new(verified, &prior, None).unwrap();
        cancellation(|| prepare(&case, ContactOperation::Pin(&first)));
        unchanged(&case, &before);
        let ContactOperationResult::Pinned(outcome) =
            complete(&mut case, ContactOperation::Pin(&first))
        else {
            panic!("pin required");
        };
        assert!(outcome.contract_commit().is_some());
        case.reopen();
        let compared = comparison(&mut case, &successor);
        assert!(
            compared.previous_history().unwrap().as_bytes() == prior.as_bytes(),
            "comparison lost full predecessor"
        );
        assert_eq!(
            compared.local_identity(),
            case.local().current_manifest().manifest().identity_root()
        );
        let missing = OwnedContactPinRequestV1::new(verified, &successor, None).unwrap();
        let before = snapshot(&case.model);
        assert!(prepare(&case, ContactOperation::Pin(&missing)).is_err());
        available();
        unchanged(&case, &before);
        let update = OwnedContactPinRequestV1::new(verified, &successor, Some(&prior)).unwrap();
        let ContactOperationResult::Pinned(outcome) =
            complete(&mut case, ContactOperation::Pin(&update))
        else {
            panic!("updated pin required");
        };
        assert!(outcome.contract_commit().is_some());
        case.reopen();
        let before = snapshot(&case.model);
        cancellation(|| prepare(&case, ContactOperation::Pin(&update))?.finish(None));
        let ContactOperationResult::Pinned(retry) =
            complete(&mut case, ContactOperation::Pin(&update))
        else {
            panic!("exact retry required");
        };
        assert!(retry.contract_commit().is_none());
        cancellation(|| prepare(&case, ContactOperation::Read(verified)));
        cancellation(|| prepare(&case, ContactOperation::Read(verified))?.finish(None));
        let ContactOperationResult::History(read) =
            complete(&mut case, ContactOperation::Read(verified))
        else {
            panic!("history required");
        };
        assert!(
            read.as_ref().as_ref().unwrap().as_bytes() == successor.as_bytes(),
            "read truncated full history"
        );
        let candidate = candidate(&successor);
        cancellation(|| {
            prepare(
                &case,
                ContactOperation::Compare(&candidate, InviteDirectionV1::Offer, 800),
            )?
            .finish(None)
        });
        let compared = comparison(&mut case, &successor);
        assert!(
            compared.previous_history().unwrap().as_bytes() == successor.as_bytes(),
            "comparison lost final history"
        );
        unchanged(&case, &before);
    }
    println!("contact lifetime passed");
}

#[test]
fn both_contact_owners_require_retained_capacity_before_decode_and_installation() {
    if isolated(
        "WOBBEGONG_SYNTHETIC_CONTACT_RETAINED_CHILD",
        concat!(
            module_path!(),
            "::both_contact_owners_require_retained_capacity_before_decode_and_installation"
        ),
        "contact retention passed",
    ) {
        return;
    }
    let history = peer_history();
    let verified = peer_verified(&history);
    let request = OwnedContactPinRequestV1::new(verified, &history, None).unwrap();
    let candidate = candidate(&history);
    for recovered in [false, true] {
        let mut case = Case::new(recovered);
        let before = snapshot(&case.model);
        let mut retained = (0..8)
            .map(|_| native_role_admission::opening().unwrap().retained)
            .collect::<Vec<_>>();
        for operation in [
            ContactOperation::Pin(&request),
            ContactOperation::Read(verified),
            ContactOperation::Compare(&candidate, InviteDirectionV1::Offer, 800),
        ] {
            assert!(prepare(&case, operation).is_err());
            available();
        }
        drop(retained.pop());
        let prepared = prepare(&case, ContactOperation::Pin(&request)).unwrap();
        install(&mut case, prepared.working()).unwrap();
        assert!(install(&mut case, prepared.working()).is_err());
        assert!(prepared.finish(None).is_err());
        available();
        drop(retained);
        unchanged(&case, &before);
    }
    println!("contact retention passed");
}

#[test]
fn both_contact_owners_release_work_after_authentication_refusal() {
    if isolated(
        "WOBBEGONG_SYNTHETIC_CONTACT_AUTH_CHILD",
        concat!(
            module_path!(),
            "::both_contact_owners_release_work_after_authentication_refusal"
        ),
        "contact authentication refusal passed",
    ) {
        return;
    }
    let history = peer_history();
    let verified = peer_verified(&history);
    let request = OwnedContactPinRequestV1::new(verified, &history, None).unwrap();
    let candidate = candidate(&history);
    for recovered in [false, true] {
        let mut case = Case::new(recovered);
        let before = snapshot(&case.model);
        let original = std::mem::replace(
            &mut case.keys,
            EvidenceStorageKeys::new(&[251; 32], &[252; 32], &[253; 32]).unwrap(),
        );
        for operation in [
            ContactOperation::Pin(&request),
            ContactOperation::Read(verified),
            ContactOperation::Compare(&candidate, InviteDirectionV1::Offer, 800),
        ] {
            assert!(prepare(&case, operation).is_err());
            available();
        }
        case.keys = original;
        let ContactOperationResult::History(read) =
            complete(&mut case, ContactOperation::Read(verified))
        else {
            panic!("absent history required");
        };
        assert!(read.is_none());
        unchanged(&case, &before);
    }
    println!("contact authentication refusal passed");
}

#[test]
fn both_contact_owners_preserve_context_and_commit_refusals() {
    if isolated(
        "WOBBEGONG_SYNTHETIC_CONTACT_REFUSAL_CHILD",
        concat!(
            module_path!(),
            "::both_contact_owners_preserve_context_and_commit_refusals"
        ),
        "contact refusal passed",
    ) {
        return;
    }
    let history = peer_history();
    let verified = peer_verified(&history);
    let request = OwnedContactPinRequestV1::new(verified, &history, None).unwrap();
    let candidate = candidate(&history);
    for recovered in [false, true] {
        let mut case = Case::new(recovered);
        let before = snapshot(&case.model);
        assert!(
            prepare(&case, ContactOperation::Pin(&request))
                .unwrap()
                .finish(None)
                .is_err()
        );
        available();
        for operation in [
            ContactOperation::Compare(&candidate, InviteDirectionV1::Offer, 900),
            ContactOperation::Compare(&candidate, InviteDirectionV1::Response, 800),
        ] {
            assert!(prepare(&case, operation).is_err());
            available();
        }
        unchanged(&case, &before);
        let ContactOperationResult::Pinned(outcome) =
            complete(&mut case, ContactOperation::Pin(&request))
        else {
            panic!("pin required");
        };
        let receipt = outcome.contract_commit().unwrap();
        let before = snapshot(&case.model);
        for operation in [
            ContactOperation::Read(verified),
            ContactOperation::Compare(&candidate, InviteDirectionV1::Offer, 800),
            ContactOperation::Pin(&request),
        ] {
            assert!(
                prepare(&case, operation)
                    .unwrap()
                    .finish(Some(receipt))
                    .is_err()
            );
            available();
        }
        unchanged(&case, &before);
    }
    println!("contact refusal passed");
}
