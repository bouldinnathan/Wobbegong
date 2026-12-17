//! Independent native peers through actual file workers and physical packages.
//! Trusted OOB fixture bootstrap, not a public ceremony, SSH or network evidence.
use super::super::super::carrier_dispatch_tests::managed_tests::{reap, runtime};
use super::*;
use crate::integration_evidence::{
    FilePackageIoCleanupStateV1, FilePackageIoCleanupV1, FilePackagePublicationV1,
    FilePackageReconciliationV1, ManagedCarrierCleanupV1, ManagedCarrierProxyV1,
    ManagedFilePackageIoV1, NativeFilePackagePathRequestV1, NativePreparedFileActionV1,
    NativePreparedFileRequestV1, OwnedCarrierStateV1, PreparedFileExportV1,
};
use wobbegong_carrier_api::Reconciliation;
use wobbegong_carrier_host::WorkerDeadlinesV1;
use wobbegong_secure_repository::{CarrierCallKind, MAX_FILE_EXPORT_PACKAGE_BYTES};

const PACKAGE_OUT: &str = "file-peer-send.wbg";
const PACKAGE_IN: &str = "file-peer-incoming.wbg";
const PACKAGE_ACK_OUT: &str = "file-peer-ack.wbg";
const PACKAGE_ACK_IN: &str = "file-peer-ack-incoming.wbg";
const PACKAGE_RETRY_OUT: &str = "file-peer-send-retry.wbg";
const PACKAGE_RETRY_IN: &str = "file-peer-incoming-retry.wbg";
const PACKAGE_ACK_RETRY_OUT: &str = "file-peer-ack-retry.wbg";
const PACKAGE_ACK_RETRY_IN: &str = "file-peer-ack-retry-incoming.wbg";

struct Attached {
    controller: NativeLifecycleControllerV1,
    _observation: NativeLifecycleObserverV1,
    files: FilePackageIoCleanupV1,
    worker: Option<ManagedCarrierCleanupV1>,
    id: u16,
}
impl Attached {
    async fn start(local_set: &LocalSet, root: &Path, party: &Party, worker: bool) -> Self {
        let (controller, observation) = checked(NativeLifecycleControllerV1::start_in(
            local_set,
            Duration::from_secs(60),
        ));
        observation.observe(NativeLifecycleObservationV1::Active);
        tokio::task::yield_now().await;
        checked(controller.unlock(party.config.clone()).await);
        let (files, cleanup) = checked(ManagedFilePackageIoV1::spawn_in(local_set, root));
        checked(controller.attach_file_io_v1(files).await);
        let worker = if worker {
            let deadlines = checked(WorkerDeadlinesV1::new(
                Duration::from_secs(5),
                Duration::from_secs(5),
                Duration::from_secs(5),
            ));
            let (proxy, cleanup) = checked(ManagedCarrierProxyV1::spawn_in(
                local_set,
                runtime(),
                deadlines,
            ));
            checked(controller.attach_supervised_carrier_v1(proxy).await);
            Some(cleanup)
        } else {
            None
        };
        Self {
            controller,
            _observation: observation,
            files: cleanup,
            worker,
            id: party.id,
        }
    }
    async fn stop(mut self) {
        checked(timeout(BOUND, self.controller.shutdown()).await);
        // These observations are separate; custody release does not certify
        // file completion, and a joined file job does not reap a carrier child.
        assert_eq!(
            checked(self.files.wait(BOUND).await),
            FilePackageIoCleanupStateV1::OperationsDrained
        );
        if let Some(worker) = &mut self.worker {
            reap(worker).await;
        }
        incoming_released(self.id).await;
    }
}

fn accepted(value: OwnedCarrierStateV1) {
    assert!(
        matches!(
            value,
            OwnedCarrierStateV1::Definitive(Reconciliation::Accepted(_))
        ),
        "file peer original submit was not accepted"
    );
}
async fn publish(attached: &Attached, root: &Path, name: &str, prepared: &PreparedFileExportV1) {
    let request = checked(NativePreparedFileRequestV1::new(
        prepared.operation(),
        name,
        NativePreparedFileActionV1::Publish,
    ));
    let result = checked(attached.controller.prepared_file_io_v1(&request).await);
    assert_eq!(result.operation(), prepared.operation());
    assert_eq!(result.commit(), prepared.commit());
    assert!(result.file_result().package().is_none());
    assert_eq!(
        result.file_result().publication(),
        Some(FilePackagePublicationV1::PublishedAndSynced)
    );
    let request = checked(NativePreparedFileRequestV1::new(
        prepared.operation(),
        name,
        NativePreparedFileActionV1::Reconcile,
    ));
    let result = checked(attached.controller.prepared_file_io_v1(&request).await);
    assert_eq!(result.commit(), prepared.commit());
    assert_eq!(
        result.file_result().reconciliation(),
        Some(FilePackageReconciliationV1::PublishedExactAndSynced)
    );
    assert!(
        read_record(root, name, MAX_FILE_EXPORT_PACKAGE_BYTES).as_slice()
            == prepared.package().as_bytes(),
        "file peer physical output differed from signed retained intent"
    );
}
async fn open_file(attached: &Attached, name: &str, route: &RecipientRoute) -> Envelope {
    let request = checked(NativeFilePackagePathRequestV1::new(
        name,
        route,
        checked(ExpiryBucket::new(800)),
        MAX_FILE_EXPORT_PACKAGE_BYTES,
    ));
    let package = checked(
        attached
            .controller
            .open_file_package_from_file_v1(&request)
            .await,
    );
    assert_eq!(package.submissions().len(), 1);
    // Opening is not sender authentication. The next native worker-import and
    // receive transaction must validate this candidate using explicit context.
    Envelope::from_submission(&package.submissions()[0])
}
fn exact_file_retry(root: &Path, original: &str, retry: &str) {
    assert!(
        read_record(root, original, MAX_FILE_EXPORT_PACKAGE_BYTES)
            == read_record(root, retry, MAX_FILE_EXPORT_PACKAGE_BYTES),
        "file peer retry changed exact encrypted package bytes"
    );
}
fn exact_intent(model: &RepositoryContractModel, prepared: &PreparedFileExportV1) {
    let record = model
        .file_export_intent(prepared.operation())
        .expect("file peer intent missing");
    assert_eq!(record.commit(), prepared.commit());
    assert!(
        record.intent().package().as_bytes() == prepared.package().as_bytes(),
        "file peer retained package changed"
    );
}

// The ancestor's queue-only projection correctly requires IntentPersisted.
// This separate projection authenticates the settled, carrier-accepted ACK;
// never weaken the earlier helper or reopen the peer's repository.
async fn settled_receiver(party: &Party, packet: &Packet) -> AckStored {
    let mut repository = checked(LinuxEncryptedRepository::open(party.config.clone()).await);
    let anchor = repository.anchor();
    let result = checked(
        repository
            .with_endpoint_wrapping_keys(anchor, |model, native_keys| {
                let keys = checked(EvidenceStorageKeys::new(
                    native_keys[0],
                    native_keys[1],
                    native_keys[2],
                ));
                let receipt = model.incoming_commit(packet.claim()).unwrap().clone();
                verify_content(model, &keys, packet, &receipt);
                let ack_digest = pending_digest(model, &keys, party, packet, &receipt);
                let queued = model.queued_incoming_ack(packet.claim()).unwrap();
                assert_eq!(queued.pending_ack_nonce(), receipt.pending_ack().nonce());
                assert!(queued.ratchet_version() > receipt.ratchet_version());
                assert!(model.has_state_aead_nonce(queued.result_nonce()));
                assert_ne!(queued.sealed_result().as_bytes().len(), 0);
                let operation = queued.operation_id();
                let outbox = model.outbox_intent(operation).unwrap();
                assert_eq!(outbox.expected_device_acknowledgements(), 0);
                assert!(
                    model.exact_attempt(operation, 1) == Some(outbox.submission()),
                    "file peer queued attempt changed"
                );
                assert!(matches!(model.attempt_state(operation, 1),
            Some(AttemptState::CarrierAccepted(value)) if value.operation_id() == operation));
                assert_eq!(
                    model.carrier_call(operation, 1).unwrap().phase(),
                    wobbegong_secure_repository::CarrierCallPhase::Resolved
                );
                assert!(model.exact_attempt(operation, 2).is_none());
                assert_eq!(model.verified_device_ack_count(operation), 0);
                AckStored {
                    base: Stored {
                        bytes: checked(encode_snapshot_v1(model)).as_bytes().to_vec(),
                        anchor: model.anchor(),
                        account: model.local_olm_account().cloned(),
                        identity: model.identity_state().unwrap().clone(),
                        history: model.identity_history_state().unwrap().clone(),
                        incoming_count: model.incoming_commit_handles().len(),
                        receipt: Some(receipt.clone()),
                    },
                    queued: Some(queued.clone()),
                    submission: Some(outbox.submission().clone()),
                    ratchet_version: model.ratchet_version(receipt.ratchet_handle()).unwrap(),
                    ack_digest,
                }
            })
            .await,
    );
    drop(repository);
    incoming_released(party.id).await;
    result
}

async fn send_file(local_set: &LocalSet, root: &Path, retry: bool) {
    let local = local_party(root, Role::Sender).await;
    let peer = peer(root);
    let routes = [peer.route(Role::Receiver.id())];
    let bundles = if retry {
        Vec::new()
    } else {
        vec![peer.bundle.clone()]
    };
    let request = checked(OwnedDmRequestV1::new(
        ConversationId::from_bytes([41; 32]),
        EventId::from_bytes([231; 32]),
        1,
        PEER_BODY,
        peer.contact,
        checked(ExpiryBucket::new(800)),
        &routes,
        &bundles,
        800,
    ));
    // An acknowledged sender retry requires neither a bootstrap prekey nor an
    // outbound worker. It inspects old intent, never resubmits/reprepares it.
    let attached = Attached::start(local_set, root, &local, !retry).await;
    let sent = checked(attached.controller.prepare_and_commit_dm_v1(&request).await);
    assert!(!sent.may_report_local_durable() && sent.submissions().len() == 1);
    let envelope = Envelope::from_submission(&sent.submissions()[0]);
    let prepared = if retry {
        checked(
            attached
                .controller
                .inspect_prepared_file_package_v1(envelope.operation)
                .await,
        )
    } else {
        accepted(checked(
            attached
                .controller
                .dispatch_retained_dm_v1(&request, envelope.operation, CarrierCallKind::Submit, 800)
                .await,
        ));
        checked(
            attached
                .controller
                .prepare_retained_file_package_dm_v1(&request, envelope.operation, 800)
                .await,
        )
    };
    publish(
        &attached,
        root,
        if retry {
            PACKAGE_RETRY_OUT
        } else {
            PACKAGE_OUT
        },
        &prepared,
    )
    .await;
    attached.stop().await;
    let packet = packet(&local, &peer, &envelope, sent.canonical_event_digest());
    let stored = inspect_sender(&local, &packet, usize::from(retry)).await;
    exact_intent(&stored, &prepared);
    assert_eq!(
        stored
            .event_commit(packet.claim())
            .unwrap()
            .contract_commit(),
        sent.contract_commit()
    );
    let bytes = envelope.encode();
    if retry {
        assert!(
            bytes == read_record(root, DM_OUT, MAX_SEALED),
            "file peer repeated send changed inner ciphertext"
        );
        exact_file_retry(root, PACKAGE_OUT, PACKAGE_RETRY_OUT);
        let proof = read_record(root, ACK_PROOF, 64);
        assert!(
            proof.len() == 64 && digest(&stored).as_slice() == &proof[32..],
            "file peer repeated send changed acknowledged state"
        );
    } else {
        // Capture the settled model after carrier Begin/Complete and file intent,
        // not the earlier DM commit. These proof/envelope files remain local.
        let mut proof = packet.digest.to_vec();
        proof.extend_from_slice(&envelope.operation.as_bytes());
        proof.extend_from_slice(&digest(&stored));
        write_record(root, SEND_PROOF, &proof, 96);
        write_record(root, DM_OUT, &bytes, MAX_SEALED);
    }
}

#[allow(clippy::too_many_lines)] // One bounded first/retry sequence with explicit owner shutdown.
async fn receive_file(local_set: &LocalSet, root: &Path, retry: bool) {
    let local = local_party(root, Role::Receiver).await;
    let peer = peer(root);
    if retry {
        exact_file_retry(root, PACKAGE_IN, PACKAGE_RETRY_IN);
    }
    let attached = Attached::start(local_set, root, &local, true).await;
    let route = local.route();
    let envelope = open_file(
        &attached,
        if retry { PACKAGE_RETRY_IN } else { PACKAGE_IN },
        &route,
    )
    .await;
    let request = checked(OwnedIncomingRequestV1::new(
        ConversationId::from_bytes([41; 32]),
        peer.contact,
        peer.device,
        checked(ExpiryBucket::new(800)),
        &route,
        envelope.operation,
        &envelope.bytes,
    ));
    let received = checked(
        attached
            .controller
            .import_file_and_commit_dm_v1(&request)
            .await,
    );
    assert_eq!(received.is_duplicate(), retry);
    let packet = Packet {
        submission: envelope.submission(),
        route,
        event: EventId::from_bytes([231; 32]),
        body: PEER_BODY,
        digest: received.canonical_event_digest(),
        sender: peer.device,
        peer: peer.contact,
        history: peer.history.clone(),
    };
    let intent = Intent {
        claim: packet.claim(),
        peer: peer.contact,
        route: peer.route(Role::Sender.id()),
    };
    let request = intent.request();
    let queued = checked(
        attached
            .controller
            .prepare_and_commit_incoming_ack_v1(&request)
            .await,
    );
    assert_eq!(queued.is_duplicate(), retry);
    let prepared = if retry {
        checked(
            attached
                .controller
                .inspect_prepared_file_package_v1(queued.submission().durable_operation_id())
                .await,
        )
    } else {
        accepted(checked(
            attached
                .controller
                .dispatch_retained_incoming_ack_v1(&request, CarrierCallKind::Submit, 800)
                .await,
        ));
        checked(
            attached
                .controller
                .prepare_retained_file_package_incoming_ack_v1(&request, 800)
                .await,
        )
    };
    publish(
        &attached,
        root,
        if retry {
            PACKAGE_ACK_RETRY_OUT
        } else {
            PACKAGE_ACK_OUT
        },
        &prepared,
    )
    .await;
    attached.stop().await;
    let after = settled_receiver(&local, &packet).await;
    receipt_matches(&received, &after.base, &packet);
    matches_stored(&queued, &after);
    assert_eq!(after.base.incoming_count, 1);
    let mut repository = checked(LinuxEncryptedRepository::open(local.config.clone()).await);
    let anchor = repository.anchor();
    checked(
        repository
            .with_endpoint_wrapping_keys(anchor, |model, _| exact_intent(model, &prepared))
            .await,
    );
    drop(repository);
    incoming_released(local.id).await;
    let ack = Envelope::from_submission(queued.submission()).encode();
    if retry {
        assert!(
            ack == read_record(root, ACK_OUT, MAX_SEALED),
            "file peer repeated ACK queue changed inner ciphertext"
        );
        exact_file_retry(root, PACKAGE_ACK_OUT, PACKAGE_ACK_RETRY_OUT);
        let proof = read_record(root, RECEIVE_PROOF, 64);
        assert!(
            proof.len() == 64
                && proof[..32] == packet.digest
                && Sha256::digest(&after.base.bytes).as_slice() == &proof[32..],
            "file peer duplicate import or ACK queue changed settled state"
        );
    } else {
        let mut proof = packet.digest.to_vec();
        proof.extend_from_slice(&Sha256::digest(&after.base.bytes));
        write_record(root, RECEIVE_PROOF, &proof, 64);
        write_record(root, ACK_OUT, &ack, MAX_SEALED);
    }
}

async fn apply_file_ack(local_set: &LocalSet, root: &Path, retry: bool) {
    let local = local_party(root, Role::Sender).await;
    let peer = peer(root);
    let proof = read_record(root, SEND_PROOF, 96);
    assert_eq!(proof.len(), 96);
    let original = checked(Envelope::decode(&read_record(root, DM_OUT, MAX_SEALED)));
    assert!(
        proof[32..64] == original.operation.as_bytes(),
        "file peer original operation changed"
    );
    let packet = packet(&local, &peer, &original, checked(proof[..32].try_into()));
    let before = inspect_sender(&local, &packet, usize::from(retry)).await;
    let expected = if retry {
        let proof = read_record(root, ACK_PROOF, 64);
        assert_eq!(proof.len(), 64);
        proof[32..].to_vec()
    } else {
        proof[64..].to_vec()
    };
    assert!(
        digest(&before).as_slice() == expected,
        "file peer sender restart changed settled state"
    );
    if retry {
        exact_file_retry(root, PACKAGE_ACK_IN, PACKAGE_ACK_RETRY_IN);
    }
    let attached = Attached::start(local_set, root, &local, true).await;
    let route = local.route();
    let envelope = open_file(
        &attached,
        if retry {
            PACKAGE_ACK_RETRY_IN
        } else {
            PACKAGE_ACK_IN
        },
        &route,
    )
    .await;
    let input = AckInput {
        peer: peer.contact,
        sender: peer.device,
        conversation: ConversationId::from_bytes([41; 32]),
        route,
        operation: envelope.operation,
        bytes: envelope.bytes,
    };
    let applied = checked(
        attached
            .controller
            .import_file_and_commit_ack_v1(&input.request())
            .await,
    );
    assert_eq!(applied.is_duplicate(), retry);
    assert_eq!(applied.operation_id(), original.operation);
    assert!(!applied.may_report_local_durable());
    attached.stop().await;
    let after = inspect_sender(&local, &packet, 1).await;
    let claim = after.received_device_ack_handles().next().unwrap();
    let receipt = after.received_device_ack(claim).unwrap();
    assert_eq!(receipt.contract_commit(), applied.contract_commit());
    assert_eq!(receipt.operation_id(), original.operation);
    let retained = after
        .file_export_intent(original.operation)
        .expect("file peer sender intent lost after ACK");
    assert!(
        retained.intent().package().as_bytes()
            == read_record(root, PACKAGE_OUT, MAX_FILE_EXPORT_PACKAGE_BYTES),
        "file peer ACK changed retained original package"
    );
    if retry {
        assert!(
            digest(&before) == digest(&after),
            "file peer duplicate ACK changed committed state"
        );
        let proof = read_record(root, ACK_PROOF, 64);
        assert!(
            proof.len() == 64 && proof[..32] == applied.canonical_ack_digest(),
            "file peer duplicate ACK changed original digest"
        );
    } else {
        assert_eq!(
            after.anchor().generation().get(),
            before.anchor().generation().get() + 1
        );
        let mut proof = applied.canonical_ack_digest().to_vec();
        proof.extend_from_slice(&digest(&after));
        write_record(root, ACK_PROOF, &proof, 64);
    }
}

// A separate process reopens only Alice's repository. The campaign runs the
// unacknowledged checkpoint before delivering any package to Bob, and the
// acknowledged checkpoint only after importing Bob's genuine ACK.
async fn restarted_receipt(local_set: &LocalSet, root: &Path, acknowledged: bool) {
    let local = local_party(root, Role::Sender).await;
    let peer = peer(root);
    let proof = read_record(root, SEND_PROOF, 96);
    assert_eq!(proof.len(), 96);
    let original = checked(Envelope::decode(&read_record(root, DM_OUT, MAX_SEALED)));
    let packet = packet(&local, &peer, &original, checked(proof[..32].try_into()));
    let before = inspect_sender(&local, &packet, usize::from(acknowledged)).await;
    let expected = if acknowledged {
        let ack = read_record(root, ACK_PROOF, 64);
        assert_eq!(ack.len(), 64);
        ack[32..].to_vec()
    } else {
        assert!(!root.join(ACK_PROOF).exists());
        assert!(!root.join(PACKAGE_ACK_IN).exists());
        proof[64..].to_vec()
    };
    let unchanged = digest(&before).as_slice() == expected;
    assert!(unchanged, "offline restart changed retained sender state");
    let routes = [peer.route(Role::Receiver.id())];
    let request = checked(OwnedDmRequestV1::new(
        ConversationId::from_bytes([41; 32]),
        EventId::from_bytes([231; 32]),
        1,
        PEER_BODY,
        peer.contact,
        checked(ExpiryBucket::new(800)),
        &routes,
        &[],
        800,
    ));
    // No carrier is attached: restoring the committed result and reading its
    // authenticated receipt must not depend on a new submission or peer I/O.
    let attached = Attached::start(local_set, root, &local, false).await;
    let sent = checked(attached.controller.prepare_and_commit_dm_v1(&request).await);
    assert_eq!(sent.submissions().len(), 1);
    let unchanged = Envelope::from_submission(&sent.submissions()[0]).encode() == original.encode();
    assert!(
        unchanged,
        "offline restart changed original ciphertext or operation"
    );
    let receipt = checked(sent.into_client_commit_evidence_v1());
    let query = checked(receipt.delivery_receipt_scan_all_v1(
        packet.event,
        peer.contact,
        ConversationId::from_bytes([41; 32]),
    ));
    let scan = checked(attached.controller.read_delivery_receipt_v1(query).await);
    assert_eq!(scan.authenticated_receipt(), Some(acknowledged));
    assert_eq!(
        scan.authenticated_recipient_counts(),
        Some((u32::from(acknowledged), 1))
    );
    let prepared = checked(
        attached
            .controller
            .inspect_prepared_file_package_v1(original.operation)
            .await,
    );
    let unchanged = prepared.package().as_bytes()
        == read_record(root, PACKAGE_OUT, MAX_FILE_EXPORT_PACKAGE_BYTES);
    assert!(unchanged, "offline restart changed retained file package");
    attached.stop().await;
    let after = inspect_sender(&local, &packet, usize::from(acknowledged)).await;
    let unchanged = digest(&before) == digest(&after);
    assert!(
        unchanged,
        "offline receipt read or idempotent send mutated storage"
    );
    exact_intent(&after, &prepared);
}

fn run_file(stage: u8) {
    if std::env::var_os("WOBBEGONG_RUN_NATIVE_FILE_PEER_TEST").as_deref() != Some(OsStr::new("1")) {
        return;
    }
    let marker = format!("file-peer-stage-{stage:02}.ready");
    let root = test_root(&marker).expect("explicit private file peer campaign required");
    let executor = checked(
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build(),
    );
    let local_set = LocalSet::new();
    local_set.block_on(&executor, async {
        checked(
            timeout(Duration::from_secs(75), async {
                match stage {
                    0 => Box::pin(initialize(&root, Role::Sender)).await,
                    1 => Box::pin(initialize(&root, Role::Receiver)).await,
                    2 => Box::pin(pin_peer(&root, Role::Sender)).await,
                    3 => Box::pin(pin_peer(&root, Role::Receiver)).await,
                    4 => Box::pin(send_file(&local_set, &root, false)).await,
                    5 => Box::pin(receive_file(&local_set, &root, false)).await,
                    6 => Box::pin(apply_file_ack(&local_set, &root, false)).await,
                    7 => Box::pin(send_file(&local_set, &root, true)).await,
                    8 => Box::pin(receive_file(&local_set, &root, true)).await,
                    9 => Box::pin(apply_file_ack(&local_set, &root, true)).await,
                    10 => Box::pin(restarted_receipt(&local_set, &root, false)).await,
                    11 => Box::pin(restarted_receipt(&local_set, &root, true)).await,
                    _ => panic!("file peer stage refused"),
                }
            })
            .await,
        );
    });
    complete(
        &root,
        &marker,
        format!("native-file-peer-stage-{stage:02}-v1\n").as_bytes(),
    );
}
macro_rules! file_stage_test {
    ($name:ident, $stage:literal) => {
        #[test]
        fn $name() {
            run_file($stage);
        }
    };
}
file_stage_test!(native_file_peer_initialize_sender, 0);
file_stage_test!(native_file_peer_initialize_receiver, 1);
file_stage_test!(native_file_peer_pin_sender, 2);
file_stage_test!(native_file_peer_pin_receiver, 3);
file_stage_test!(native_file_peer_send, 4);
file_stage_test!(native_file_peer_receive, 5);
file_stage_test!(native_file_peer_apply_ack, 6);
file_stage_test!(native_file_peer_retry_send, 7);
file_stage_test!(native_file_peer_retry_receive, 8);
file_stage_test!(native_file_peer_retry_ack, 9);
file_stage_test!(native_file_peer_restart_before_receiver_delivery, 10);
file_stage_test!(native_file_peer_restart_after_authenticated_ack, 11);
