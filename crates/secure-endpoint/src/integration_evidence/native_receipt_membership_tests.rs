//! Native original-recipient receipt membership; no carrier or production admission.
use super::*;
use wobbegong_secure_identity::{
    DeviceBoundManifestV1, DeviceTransitionV3, TransitionAction,
    device_transition_author_signing_bytes_v3, device_transition_recovery_signing_bytes_v3,
};
use wobbegong_secure_identity_wire::device_bound::encode_identity_history_v2;

const MEMBERSHIP: &str = "native-recovered-receipt-membership.ready";

struct MembershipCase {
    fixture: Fixture,
    packet: Packet,
    receipt: crate::integration_evidence::ClientDmCommitEvidenceV1,
    input: AckInput,
}

impl MembershipCase {
    async fn new(root: &Path, id: u16) -> Self {
        let fixture = Box::pin(Fixture::new(root, id, Kind::Recovered)).await;
        assert_eq!(fixture.routes.len(), 2);
        let (packet, receipt) = send_with_receipt(
            &fixture.sender,
            &fixture.receiver,
            211,
            BODY,
            &fixture.routes,
            &fixture.bundles,
        )
        .await;
        assert!(!fixture.receiver.receive(&packet).await.is_duplicate());
        let queued = queue(&fixture.receiver, &Intent::new(&fixture, &packet)).await;
        assert!(!queued.is_duplicate());
        let submission = queued.submission();
        let input = AckInput {
            peer: fixture.receiver.contact,
            sender: fixture.receiver.device,
            conversation: ConversationId::from_bytes([41; 32]),
            route: fixture.sender.route(),
            operation: submission.durable_operation_id(),
            bytes: submission.ciphertext().as_bytes().to_vec(),
        };
        Self {
            fixture,
            packet,
            receipt,
            input,
        }
    }

    async fn apply(&self) -> Result<OwnedReceivedAckOutcomeV1, NativeLifecycleErrorV1> {
        let party = &self.fixture.sender;
        let mut owner = Owner::open(party).await;
        let result = owner_apply(&mut owner, &self.input).await;
        owner.lock();
        incoming_released(party.id).await;
        result
    }

    async fn counts(&self) -> Result<(u32, u32), NativeFirstDeviceError> {
        let party = &self.fixture.sender;
        let mut owner = NativeFirstDeviceSessionV1::locked();
        checked(owner.unlock(party.config.clone()).await);
        let mut scan = checked(self.receipt.delivery_receipt_scan_all_v1(
            self.packet.event,
            self.fixture.receiver.contact,
            ConversationId::from_bytes([41; 32]),
        ));
        let result = async {
            for _ in 0..4 {
                scan = owner.read_delivery_receipt_page_v1(scan).await?;
                if let Some(counts) = scan.authenticated_recipient_counts() {
                    return Ok(counts);
                }
            }
            panic!("bounded native receipt scan did not finish");
        }
        .await;
        owner.lock();
        incoming_released(party.id).await;
        result
    }

    async fn stored(&self) -> (Vec<u8>, usize) {
        let party = &self.fixture.sender;
        let mut repository = checked(LinuxEncryptedRepository::open(party.config.clone()).await);
        let expected = repository.anchor();
        let result = checked(
            repository
                .with_endpoint_wrapping_keys(expected, |model, _| {
                    let event = model.event_commit(self.packet.claim()).unwrap();
                    assert_eq!(event.operation_ids().len(), 2);
                    let operation = self.packet.submission.durable_operation_id();
                    let outbox = model.outbox_intent(operation).unwrap();
                    let unchanged = outbox.submission() == &self.packet.submission;
                    assert!(unchanged, "native membership persisted state changed");
                    let unchanged =
                        model.exact_attempt(operation, 1) == Some(&self.packet.submission);
                    assert!(unchanged, "native membership persisted state changed");
                    assert_eq!(outbox.expected_device_acknowledgements(), 1);
                    assert!(model.outbox_intent(self.input.operation).is_none());
                    (
                        checked(encode_snapshot_v1(model)).as_bytes().to_vec(),
                        model.verified_device_ack_count(operation),
                    )
                })
                .await,
        );
        drop(repository);
        incoming_released(party.id).await;
        result
    }

    async fn pin(&self, history: &CanonicalIdentityHistoryV2) {
        let party = &self.fixture.sender;
        let mut owner = NativeFirstDeviceSessionV1::locked();
        checked(owner.unlock(party.config.clone()).await);
        let request = checked(OwnedContactPinRequestV1::new(
            self.fixture.receiver.contact,
            history,
            Some(&self.fixture.receiver.history),
        ));
        assert!(
            checked(owner.pin_contact_history_v2(&request).await)
                .contract_commit()
                .is_some()
        );
        owner.lock();
        incoming_released(party.id).await;
    }
}

// Only public signed history leaves the genuine original source's custody callback.
async fn transition(case: &MembershipCase, action: TransitionAction) -> CanonicalIdentityHistoryV2 {
    let source = case.fixture.extra.as_ref().unwrap();
    assert_ne!(source.device, case.fixture.receiver.device);
    let mut repository = checked(LinuxEncryptedRepository::open(source.config.clone()).await);
    let expected = repository.anchor();
    let before = snapshot(&repository);
    let history = checked(
        repository
            .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                let keys = checked(EvidenceStorageKeys::new(
                    native_keys[0],
                    native_keys[1],
                    native_keys[2],
                ));
                let held = checked(restore_roles(model, expected.as_store_anchor(), &keys));
                let prior = &case.fixture.receiver.history;
                let current = prior.current_manifest().manifest();
                assert_eq!(held.roles.device, source.device);
                let unsigned = DeviceTransitionV3::from_signed_parts(
                    current.identity_root(),
                    current.generation().checked_add(1).unwrap(),
                    current.manifest_hash(),
                    held.roles.device,
                    action,
                    [0; 64],
                    [0; 64],
                );
                let recovery = held
                    .roles
                    .recovery
                    .sign(&device_transition_recovery_signing_bytes_v3(&unsigned))
                    .to_bytes();
                let recovery_signed = DeviceTransitionV3::from_signed_parts(
                    unsigned.identity_root(),
                    unsigned.generation(),
                    unsigned.predecessor(),
                    unsigned.authorizing_device(),
                    unsigned.action().clone(),
                    recovery,
                    [0; 64],
                );
                let authorization = held
                    .roles
                    .authorization
                    .sign(&device_transition_author_signing_bytes_v3(&recovery_signed))
                    .to_bytes();
                let signed = DeviceTransitionV3::from_signed_parts(
                    unsigned.identity_root(),
                    unsigned.generation(),
                    unsigned.predecessor(),
                    unsigned.authorizing_device(),
                    unsigned.action().clone(),
                    recovery,
                    authorization,
                );
                let mut transitions = prior.transitions().to_vec();
                transitions.push(signed);
                checked(encode_identity_history_v2(
                    &checked(DeviceBoundManifestV1::from_genesis(
                        prior.genesis_manifest(),
                    )),
                    &transitions,
                ))
            })
            .await,
    );
    let unchanged = snapshot(&repository) == before;
    assert!(unchanged, "native membership persisted state changed");
    drop(repository);
    incoming_released(source.id).await;
    history
}

async fn membership_case(root: &Path, id: u16, revoke: bool, acknowledged: bool) {
    let case = Box::pin(MembershipCase::new(root, id)).await;
    assert_eq!(checked(case.counts().await), (0, 2));
    assert_eq!(case.stored().await.1, 0);
    if acknowledged {
        assert!(!checked(case.apply().await).is_duplicate());
    }
    assert_eq!(checked(case.counts().await), (u32::from(acknowledged), 2));
    let alternate = if revoke {
        None
    } else {
        Some(Party::first(root, id + 3).await)
    };
    let action = match &alternate {
        Some(party) => TransitionAction::Enroll(Box::new(
            party
                .history
                .current_manifest()
                .manifest()
                .device(party.device)
                .unwrap()
                .credential()
                .clone(),
        )),
        None => TransitionAction::Revoke(case.fixture.receiver.device),
    };
    let history = transition(&case, action).await;
    case.pin(&history).await;
    let before = case.stored().await;
    if revoke {
        assert!(
            history
                .current_manifest()
                .manifest()
                .device(case.fixture.receiver.device)
                .unwrap()
                .is_revoked()
        );
        assert!(case.counts().await.is_err());
        let unchanged = case.stored().await == before;
        assert!(unchanged, "native membership persisted state changed");
        assert!(case.apply().await.is_err());
        let unchanged = case.stored().await == before;
        assert!(unchanged, "native membership persisted state changed");
        assert!(case.counts().await.is_err());
        let unchanged = case.stored().await == before;
        assert!(unchanged, "native membership persisted state changed");
        assert_eq!(before.1, usize::from(acknowledged));
    } else {
        assert_eq!(checked(case.counts().await), (u32::from(acknowledged), 2));
        let unchanged = case.stored().await == before;
        assert!(unchanged, "native membership persisted state changed");
        assert_eq!(checked(case.apply().await).is_duplicate(), acknowledged);
        assert_eq!(checked(case.counts().await), (1, 2));
        let credited = case.stored().await;
        assert_eq!(credited.1, 1);
        assert!(checked(case.apply().await).is_duplicate());
        let unchanged = case.stored().await == credited;
        assert!(unchanged, "native membership persisted state changed");
        assert_eq!(checked(case.counts().await), (1, 2));
    }
    case.fixture.released().await;
    if let Some(party) = alternate {
        incoming_released(party.id).await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn native_recovered_receipt_membership_enrollment_revocation_and_late_ack() {
    let Some(root) = test_root(MEMBERSHIP) else {
        return;
    };
    for (id, revoke, acknowledged) in [
        (1800, false, false),
        (1804, false, true),
        (1808, true, false),
        (1812, true, true),
    ] {
        checked(
            timeout(
                CASE_BOUND,
                Box::pin(membership_case(&root, id, revoke, acknowledged)),
            )
            .await,
        );
    }
    complete(
        &root,
        MEMBERSHIP,
        b"native-recovered-receipt-membership-v1:4\n",
    );
}
