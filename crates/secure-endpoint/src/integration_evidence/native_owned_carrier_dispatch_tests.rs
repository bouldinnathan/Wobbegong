//! Evidence-only trusted proxy fixtures. The proxy never receives native state.
//! Native bodies require both existing opt-ins; cancellation is not process death.

#[cfg(feature = "native-linux-supervised-carrier-evidence")]
#[path = "native_managed_dispatch_tests.rs"]
pub(super) mod managed_tests;

use super::*;
use crate::integration_evidence::{
    OwnedCarrierIntentV1, OwnedCarrierStateV1, TrustedCarrierCallV1, TrustedCarrierProxyV1,
};
use wobbegong_carrier_api::{
    CancelOutcome, CarrierError, CarrierEvidence, CarrierReceipt, OpaqueReceiptId, Reconciliation,
};
use wobbegong_secure_repository::{
    CarrierCallBegin, CarrierCallCompletion, CarrierCallKind, CarrierCallOutcome,
    RepositoryMutation,
};

const DISPATCH_ROUNDTRIP: &str = "native-carrier-dispatch-roundtrip.ready";
const DISPATCH_INTERRUPTION: &str = "native-carrier-dispatch-interruption.ready";
const DISPATCH_DM: &str = "native-carrier-dispatch-dm.ready";
const DISPATCH_CONTROLS: &str = "native-carrier-dispatch-controls.ready";

// This trusted test double owns only public/sealed carrier values and bounded
// call observations. It deliberately has no party, repository, path or keys.
struct Proxy {
    expected: Option<SealedSubmission>,
    operation: DurableOperationId,
    calls: Vec<CarrierCallKind>,
    submit_result: Result<CarrierReceipt, CarrierError>,
    cancel_result: Result<CancelOutcome, CarrierError>,
    reconcile_result: Result<Reconciliation, CarrierError>,
    entered: Option<tokio::sync::oneshot::Sender<()>>,
    expected_now_ms: u64,
}

fn receipt(operation: DurableOperationId, evidence: CarrierEvidence) -> CarrierReceipt {
    CarrierReceipt::new(
        operation,
        checked(OpaqueReceiptId::from_opaque_bytes([0x72; 32])),
        evidence,
    )
}

impl Proxy {
    fn new(submission: &SealedSubmission) -> Self {
        let operation = submission.durable_operation_id();
        Self {
            expected: Some(submission.clone()),
            operation,
            calls: Vec::new(),
            submit_result: Ok(receipt(operation, CarrierEvidence::Accepted)),
            cancel_result: Ok(CancelOutcome::Cancelled),
            reconcile_result: Ok(Reconciliation::Accepted(receipt(
                operation,
                CarrierEvidence::Accepted,
            ))),
            entered: None,
            expected_now_ms: 800,
        }
    }

    async fn called(&mut self, kind: CarrierCallKind) {
        assert!(crate::integration_evidence::native_role_admission::working().is_err());
        assert!(
            self.calls.len() < 16,
            "carrier fixture exceeded its call bound"
        );
        self.calls.push(kind);
        if let Some(entered) = self.entered.take() {
            checked(entered.send(()));
            std::future::pending::<()>().await;
        }
        tokio::task::yield_now().await;
    }
}

impl TrustedCarrierProxyV1 for Proxy {
    async fn submit(
        &mut self,
        submission: &SealedSubmission,
        now_ms: u64,
    ) -> TrustedCarrierCallV1<CarrierReceipt> {
        let exact = self.expected.as_ref() == Some(submission);
        assert!(exact, "proxy received different sealed carrier input");
        assert_eq!(now_ms, self.expected_now_ms);
        self.called(CarrierCallKind::Submit).await;
        TrustedCarrierCallV1::Completed(self.submit_result)
    }

    async fn cancel(
        &mut self,
        operation: DurableOperationId,
    ) -> TrustedCarrierCallV1<CancelOutcome> {
        assert_eq!(operation, self.operation);
        self.called(CarrierCallKind::Cancel).await;
        TrustedCarrierCallV1::Completed(self.cancel_result)
    }

    async fn reconcile(
        &mut self,
        operation: DurableOperationId,
        now_ms: u64,
    ) -> TrustedCarrierCallV1<Reconciliation> {
        assert_eq!(operation, self.operation);
        assert_eq!(now_ms, self.expected_now_ms);
        self.called(CarrierCallKind::Reconcile).await;
        TrustedCarrierCallV1::Completed(self.reconcile_result)
    }
}

async fn dispatch(
    owner: &mut Owner,
    intent: &OwnedCarrierIntentV1<'_>,
    kind: CarrierCallKind,
    proxy: &mut Proxy,
) -> Result<OwnedCarrierStateV1, NativeLifecycleErrorV1> {
    match owner {
        Owner::First(owner) => Box::pin(owner.dispatch_retained_v1(intent, kind, proxy, 800))
            .await
            .map_err(NativeLifecycleErrorV1::Session),
        Owner::Recovered(owner) => Box::pin(owner.dispatch_retained_v1(intent, kind, proxy, 800))
            .await
            .map_err(NativeLifecycleErrorV1::RecoveredSession),
    }
}

async fn reopened_dispatch(
    case: &Case,
    intent: &OwnedCarrierIntentV1<'_>,
    kind: CarrierCallKind,
    proxy: &mut Proxy,
) -> OwnedCarrierStateV1 {
    let mut owner = Owner::open(&case.fixture.receiver).await;
    let result = checked(dispatch(&mut owner, intent, kind, proxy).await);
    owner.lock();
    owner.assert_cleared(false);
    incoming_released(case.fixture.receiver.id).await;
    result
}

// The parent's queued_projection intentionally requires IntentPersisted and
// cannot represent dispatched attempts. This independent readback still verifies
// the received content/catalogue within scoped custody and returns sealed state.
pub(super) async fn dispatch_stored(case: &Case) -> RepositoryContractModel {
    let party = &case.fixture.receiver;
    incoming_released(party.id).await;
    let mut repository = checked(LinuxEncryptedRepository::open(party.config.clone()).await);
    let expected = repository.anchor();
    let model = checked(
        repository
            .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                let keys = checked(EvidenceStorageKeys::new(
                    native_keys[0],
                    native_keys[1],
                    native_keys[2],
                ));
                let incoming = model.incoming_commit(case.packet.claim()).unwrap();
                verify_content(model, &keys, &case.packet, incoming);
                model.clone()
            })
            .await,
    );
    drop(repository);
    incoming_released(party.id).await;
    model
}

fn same_model(expected: &RepositoryContractModel, actual: &RepositoryContractModel) {
    let same = checked(encode_snapshot_v1(expected)).as_bytes()
        == checked(encode_snapshot_v1(actual)).as_bytes();
    assert!(
        same,
        "native carrier dispatch changed unexpected sealed state"
    );
}

fn begun(
    before: &RepositoryContractModel,
    operation: DurableOperationId,
    kind: CarrierCallKind,
) -> RepositoryContractModel {
    let mut expected = before.clone();
    let revision = before
        .carrier_call(operation, 1)
        .map_or(0, wobbegong_secure_repository::CarrierCallRecord::revision);
    let transaction = checked(RepositoryTransaction::new_canonical(
        expected.profile(),
        expected.anchor(),
        vec![RepositoryMutation::BeginCarrierCall(checked(
            CarrierCallBegin::new(operation, 1, revision, kind),
        ))],
    ));
    checked(expected.transact(transaction));
    expected
}

fn completed(
    before: &RepositoryContractModel,
    operation: DurableOperationId,
    kind: CarrierCallKind,
    outcome: CarrierCallOutcome,
) -> RepositoryContractModel {
    let mut expected = begun(before, operation, kind);
    let claim = expected
        .carrier_call(operation, 1)
        .unwrap()
        .claim()
        .unwrap();
    let transaction = checked(RepositoryTransaction::new_canonical(
        expected.profile(),
        expected.anchor(),
        vec![RepositoryMutation::CompleteCarrierCall(checked(
            CarrierCallCompletion::new(claim, outcome),
        ))],
    ));
    checked(expected.transact(transaction));
    expected
}

async fn ack_roundtrip(root: &Path, id: u16, kind: Kind) {
    let case = Box::pin(Case::new(root, id, kind)).await;
    let queued = case.queue().await;
    let sealed_ack = case.stored().await;
    verify_ack(&case, &queued, &sealed_ack).await;
    let request = case.intent.request();
    let intent = OwnedCarrierIntentV1::IncomingAck(&request);
    let mut proxy = Proxy::new(queued.submission());
    let before = dispatch_stored(&case).await;
    let result = reopened_dispatch(&case, &intent, CarrierCallKind::Submit, &mut proxy).await;
    let accepted = Reconciliation::Accepted(receipt(proxy.operation, CarrierEvidence::Accepted));
    assert_eq!(result, OwnedCarrierStateV1::Definitive(accepted));
    let after = dispatch_stored(&case).await;
    same_model(
        &completed(
            &before,
            proxy.operation,
            CarrierCallKind::Submit,
            CarrierCallOutcome::Definitive(accepted),
        ),
        &after,
    );
    assert_eq!(after.verified_device_ack_count(proxy.operation), 0);
    assert_eq!(
        after
            .outbox_intent(proxy.operation)
            .unwrap()
            .expected_device_acknowledgements(),
        0
    );
    for action in [CarrierCallKind::Submit, CarrierCallKind::Reconcile] {
        assert_eq!(
            reopened_dispatch(&case, &intent, action, &mut proxy).await,
            result
        );
        same_model(&after, &dispatch_stored(&case).await);
    }
    assert_eq!(proxy.calls, [CarrierCallKind::Submit]);
    same_outcome(
        &case.received,
        &case.fixture.receiver.receive(&case.packet).await,
    );
    same_model(&after, &dispatch_stored(&case).await);
    verify_ack(&case, &queued, &sealed_ack).await;
}

#[tokio::test(flavor = "current_thread")]
async fn native_carrier_dispatch_ack_roundtrip() {
    let Some(root) = test_root(DISPATCH_ROUNDTRIP) else {
        return;
    };
    for (id, kind) in [(3000, Kind::First), (3003, Kind::Recovered)] {
        checked(timeout(CASE_BOUND, Box::pin(ack_roundtrip(&root, id, kind))).await);
    }
    complete(
        &root,
        DISPATCH_ROUNDTRIP,
        b"native-carrier-dispatch-roundtrip-v1:2\n",
    );
}

async fn interruption(root: &Path, id: u16, kind: Kind, point: Point) {
    let case = Box::pin(Case::new(root, id, kind)).await;
    let queued = case.queue().await;
    let request = case.intent.request();
    let intent = OwnedCarrierIntentV1::IncomingAck(&request);
    let before = dispatch_stored(&case).await;
    let mut proxy = Proxy::new(queued.submission());
    let mut owner = Owner::open(&case.fixture.receiver).await;
    cancel_at(
        point,
        dispatch(&mut owner, &intent, CarrierCallKind::Submit, &mut proxy),
    )
    .await;
    owner.assert_cleared(true);
    owner.assert_sticky(&case.fixture.receiver).await;
    let after = dispatch_stored(&case).await;
    let committed = matches!(point, Point::CarrierCommitted | Point::CarrierChecked);
    let accepted = Reconciliation::Accepted(receipt(proxy.operation, CarrierEvidence::Accepted));
    let expected = if committed {
        completed(
            &before,
            proxy.operation,
            CarrierCallKind::Submit,
            CarrierCallOutcome::Definitive(accepted),
        )
    } else {
        begun(&before, proxy.operation, CarrierCallKind::Submit)
    };
    same_model(&expected, &after);
    let expected_calls = usize::from(!matches!(point, Point::CarrierClaimed));
    assert_eq!(proxy.calls.len(), expected_calls);
    let state = if committed {
        OwnedCarrierStateV1::Definitive(accepted)
    } else {
        OwnedCarrierStateV1::InFlight
    };
    for action in [CarrierCallKind::Submit, CarrierCallKind::Reconcile] {
        assert_eq!(
            reopened_dispatch(&case, &intent, action, &mut proxy).await,
            state
        );
    }
    if !committed {
        assert_eq!(
            reopened_dispatch(&case, &intent, CarrierCallKind::Cancel, &mut proxy).await,
            state
        );
    }
    assert_eq!(proxy.calls.len(), expected_calls);
    same_model(&after, &dispatch_stored(&case).await);
}

#[tokio::test(flavor = "current_thread")]
async fn native_carrier_dispatch_fixed_interruption_cuts() {
    let Some(root) = test_root(DISPATCH_INTERRUPTION) else {
        return;
    };
    let mut index = 0_u16;
    for kind in [Kind::First, Kind::Recovered] {
        for point in [
            Point::CarrierClaimed,
            Point::CarrierCalled,
            Point::CarrierCommitted,
            Point::CarrierChecked,
        ] {
            checked(
                timeout(
                    CASE_BOUND,
                    Box::pin(interruption(&root, 3100 + 3 * index, kind, point)),
                )
                .await,
            );
            index += 1;
        }
    }
    assert_eq!(index, 8);
    complete(
        &root,
        DISPATCH_INTERRUPTION,
        b"native-carrier-dispatch-interruption-v1:8\n",
    );
}

fn reply_request<'a>(
    case: &Case,
    routes: &'a [RecipientRoute],
    event: u8,
    body: &'a str,
) -> OwnedDmRequestV1<'a> {
    checked(OwnedDmRequestV1::new(
        ConversationId::from_bytes([41; 32]),
        EventId::from_bytes([event; 32]),
        case.fixture
            .receiver
            .history
            .current_manifest()
            .manifest()
            .generation(),
        body,
        case.fixture.sender.contact,
        checked(ExpiryBucket::new(800)),
        routes,
        &[],
        800,
    ))
}

async fn refuses_without_effects(
    case: &Case,
    intent: &OwnedCarrierIntentV1<'_>,
    proxy: &mut Proxy,
) {
    let before = dispatch_stored(case).await;
    let calls = proxy.calls.len();
    for action in [
        CarrierCallKind::Submit,
        CarrierCallKind::Cancel,
        CarrierCallKind::Reconcile,
    ] {
        let mut owner = Owner::open(&case.fixture.receiver).await;
        assert_refused(
            case.fixture.receiver.kind,
            dispatch(&mut owner, intent, action, proxy).await,
            true,
        );
        owner.assert_cleared(true);
        owner.assert_sticky(&case.fixture.receiver).await;
        same_model(&before, &dispatch_stored(case).await);
        assert_eq!(proxy.calls.len(), calls);
    }
}

async fn dm_roundtrip(root: &Path, id: u16, kind: Kind) {
    let case = Box::pin(Case::new(root, id, kind)).await;
    let routes = [case.fixture.sender.route()];
    // A real reply reuses the authenticated incoming Olm session. Event seeds
    // remain bounded u8 constants and are unrelated to widened custody IDs.
    let packet = send(
        &case.fixture.receiver,
        &case.fixture.sender,
        181,
        NEXT_BODY,
        &routes,
        &[],
    )
    .await;
    let request = reply_request(&case, &routes, 181, NEXT_BODY);
    let mut proxy = Proxy::new(&packet.submission);
    let unknown = checked(DurableOperationId::from_opaque_bytes([0xf1; 32]));
    refuses_without_effects(
        &case,
        &OwnedCarrierIntentV1::Dm {
            request: &request,
            operation: unknown,
        },
        &mut proxy,
    )
    .await;
    let altered = reply_request(&case, &routes, 181, "different public dispatch fixture");
    refuses_without_effects(
        &case,
        &OwnedCarrierIntentV1::Dm {
            request: &altered,
            operation: proxy.operation,
        },
        &mut proxy,
    )
    .await;
    let absent = reply_request(&case, &routes, 182, NEXT_BODY);
    refuses_without_effects(
        &case,
        &OwnedCarrierIntentV1::Dm {
            request: &absent,
            operation: proxy.operation,
        },
        &mut proxy,
    )
    .await;
    let intent = OwnedCarrierIntentV1::Dm {
        request: &request,
        operation: proxy.operation,
    };
    let before = dispatch_stored(&case).await;
    let accepted = Reconciliation::Accepted(receipt(proxy.operation, CarrierEvidence::Accepted));
    assert_eq!(
        reopened_dispatch(&case, &intent, CarrierCallKind::Submit, &mut proxy).await,
        OwnedCarrierStateV1::Definitive(accepted)
    );
    let after = dispatch_stored(&case).await;
    same_model(
        &completed(
            &before,
            proxy.operation,
            CarrierCallKind::Submit,
            CarrierCallOutcome::Definitive(accepted),
        ),
        &after,
    );
    assert_eq!(after.verified_device_ack_count(proxy.operation), 0);
    for action in [CarrierCallKind::Submit, CarrierCallKind::Reconcile] {
        assert_eq!(
            reopened_dispatch(&case, &intent, action, &mut proxy).await,
            OwnedCarrierStateV1::Definitive(accepted)
        );
    }
    assert_eq!(proxy.calls, [CarrierCallKind::Submit]);
    same_model(&after, &dispatch_stored(&case).await);
    case.fixture.released().await;
}

#[tokio::test(flavor = "current_thread")]
async fn native_carrier_dispatch_dm_reply_and_authentication_refusals() {
    let Some(root) = test_root(DISPATCH_DM) else {
        return;
    };
    for (id, kind) in [(3006, Kind::First), (3009, Kind::Recovered)] {
        checked(timeout(CASE_BOUND, Box::pin(dm_roundtrip(&root, id, kind))).await);
    }
    complete(&root, DISPATCH_DM, b"native-carrier-dispatch-dm-v1:2\n");
}

// The only dispatch selector surviving preparation is the durable operation ID.
// Packet holds recipient-side sealed input and expected public fixture content.
async fn restored_dm_roundtrip(root: &Path, id: u16, kind: Kind) {
    let case = Box::pin(Case::new(root, id, kind)).await;
    let packet = {
        let routes = [case.fixture.sender.route()];
        send(
            &case.fixture.receiver,
            &case.fixture.sender,
            183,
            NEXT_BODY,
            &routes,
            &[],
        )
        .await
    };
    case.fixture.released().await;
    let mut proxy = Proxy::new(&packet.submission);
    let unknown = checked(DurableOperationId::from_opaque_bytes([0xf1; 32]));
    refuses_without_effects(
        &case,
        &OwnedCarrierIntentV1::RestoredDm { operation: unknown },
        &mut proxy,
    )
    .await;
    let intent = OwnedCarrierIntentV1::RestoredDm {
        operation: proxy.operation,
    };
    let before = dispatch_stored(&case).await;
    let accepted = Reconciliation::Accepted(receipt(proxy.operation, CarrierEvidence::Accepted));
    assert_eq!(
        reopened_dispatch(&case, &intent, CarrierCallKind::Submit, &mut proxy).await,
        OwnedCarrierStateV1::Definitive(accepted)
    );
    let after = dispatch_stored(&case).await;
    same_model(
        &completed(
            &before,
            proxy.operation,
            CarrierCallKind::Submit,
            CarrierCallOutcome::Definitive(accepted),
        ),
        &after,
    );
    assert_eq!(after.verified_device_ack_count(proxy.operation), 0);
    for action in [CarrierCallKind::Submit, CarrierCallKind::Reconcile] {
        assert_eq!(
            reopened_dispatch(&case, &intent, action, &mut proxy).await,
            OwnedCarrierStateV1::Definitive(accepted)
        );
    }
    assert_eq!(proxy.calls, [CarrierCallKind::Submit]);
    same_model(&after, &dispatch_stored(&case).await);
    restored_recipient_once(&case.fixture.sender, &packet).await;
    // Delivery alone is not a verified device acknowledgement at the sender.
    same_model(&after, &dispatch_stored(&case).await);
    case.fixture.released().await;
}

async fn restored_recipient_once(recipient: &Party, packet: &Packet) {
    let before = recipient.stored(packet).await;
    assert!(before.receipt.is_none());
    let received = recipient.receive(packet).await;
    assert!(!received.is_duplicate());
    let after = recipient.stored(packet).await;
    assert_eq!(
        after.anchor.generation().get(),
        before.anchor.generation().get() + 1
    );
    assert_eq!(after.anchor.writer_epoch(), before.anchor.writer_epoch());
    assert_eq!(after.identity, before.identity);
    assert_eq!(after.history, before.history);
    assert_eq!(after.incoming_count, before.incoming_count + 1);
    receipt_matches(&received, &after, packet);
    let duplicate = recipient.receive(packet).await;
    same_outcome(&received, &duplicate);
    unchanged(&after, &recipient.stored(packet).await);
}

#[tokio::test(flavor = "current_thread")]
async fn native_carrier_dispatch_restored_dm_after_restart_and_recipient_dedup() {
    const COMPLETION: &str = "native-carrier-dispatch-restored-dm.ready";
    let Some(root) = test_root(COMPLETION) else {
        return;
    };
    for (id, kind) in [(3090, Kind::First), (3093, Kind::Recovered)] {
        checked(timeout(CASE_BOUND, Box::pin(restored_dm_roundtrip(&root, id, kind))).await);
    }
    complete(
        &root,
        COMPLETION,
        b"native-carrier-dispatch-restored-dm-v1:2\n",
    );
}

async fn automatic_dispatch(
    owner: &mut Owner,
    proxy: &mut Proxy,
    now_ms: u64,
) -> Result<OwnedCarrierStateV1, NativeLifecycleErrorV1> {
    let operation = proxy.operation;
    match owner {
        Owner::First(owner) => {
            Box::pin(owner.dispatch_due_restored_dm_v1(operation, proxy, now_ms))
                .await
                .map_err(NativeLifecycleErrorV1::Session)
        }
        Owner::Recovered(owner) => {
            Box::pin(owner.dispatch_due_restored_dm_v1(operation, proxy, now_ms))
                .await
                .map_err(NativeLifecycleErrorV1::RecoveredSession)
        }
    }
}

fn reserved(
    before: &RepositoryContractModel,
    operation: DurableOperationId,
    now_ms: u64,
) -> RepositoryContractModel {
    let mut expected = before.clone();
    let count = before
        .carrier_retry_v1(operation, 1)
        .map_or(0, |r| r.reservations());
    let revision = before
        .carrier_call(operation, 1)
        .map_or(0, wobbegong_secure_repository::CarrierCallRecord::revision);
    let reservation = checked(wobbegong_secure_repository::CarrierRetryReservationV1::new(
        operation, 1, count, revision, now_ms,
    ));
    let tx = checked(RepositoryTransaction::new_canonical(
        expected.profile(),
        expected.anchor(),
        vec![RepositoryMutation::ReserveCarrierRetryV1(reservation)],
    ));
    checked(expected.transact(tx));
    expected
}

async fn automatic_packet(case: &Case, route_expiry: u64) -> Packet {
    let original = case.fixture.sender.route();
    let routes = [checked(RecipientRoute::from_parts(
        original.recipient_device(),
        original.recipient_prekey(),
        original.route_epoch(),
        original.direction(),
        original.route_handle(),
        original.lane(),
        checked(ExpiryBucket::new(route_expiry)),
    ))];
    let packet = send(
        &case.fixture.receiver,
        &case.fixture.sender,
        183,
        NEXT_BODY,
        &routes,
        &[],
    )
    .await;
    case.fixture.released().await;
    packet
}

async fn native_outbox_scan(
    owner: &mut Owner,
    query: &crate::integration_evidence::OutboxDmScanV1,
) -> Result<crate::integration_evidence::OutboxDmPageV1, NativeLifecycleErrorV1> {
    match owner {
        Owner::First(owner) => Box::pin(owner.scan_outbox_dm_v1(query))
            .await
            .map_err(NativeLifecycleErrorV1::Session),
        Owner::Recovered(owner) => Box::pin(owner.scan_outbox_dm_v1(query))
            .await
            .map_err(NativeLifecycleErrorV1::RecoveredSession),
    }
}

async fn discover_single_operation(
    owner: &mut Owner,
    operation: DurableOperationId,
) -> crate::integration_evidence::OutboxDmScanV1 {
    let query = checked(crate::integration_evidence::OutboxDmScanV1::new(1));
    let first = checked(native_outbox_scan(owner, &query).await);
    assert_eq!(first.operations().collect::<Vec<_>>(), [operation]);
    assert!(!first.restart_required());
    let stale_after_commit = first.next_page().unwrap();
    let second = checked(native_outbox_scan(owner, &first.next_page().unwrap()).await);
    assert_eq!(second.operations().count(), 0);
    assert!(second.next_page().is_none());
    stale_after_commit
}

async fn automatic_roundtrip(root: &Path, id: u16, kind: Kind) {
    let case = Box::pin(Case::new(root, id, kind)).await;
    let packet = automatic_packet(&case, 900).await;
    let before = dispatch_stored(&case).await;
    let mut proxy = Proxy::new(&packet.submission);
    proxy.submit_result = Err(CarrierError::CapacityExceeded);
    let mut owner = Owner::open(&case.fixture.receiver).await;
    let stale_query = discover_single_operation(&mut owner, proxy.operation).await;
    owner.lock();
    owner.assert_cleared(false);
    same_model(&before, &dispatch_stored(&case).await);
    let mut owner = Owner::open(&case.fixture.receiver).await;
    assert_eq!(
        checked(automatic_dispatch(&mut owner, &mut proxy, 800).await),
        OwnedCarrierStateV1::ReconcileRequired {
            cancellation_pending: false
        }
    );
    // Repeat on the same owner: an expected deferral must not fence custody.
    for now in [800, 1799, 800] {
        assert_eq!(
            checked(automatic_dispatch(&mut owner, &mut proxy, now).await),
            OwnedCarrierStateV1::AutomaticDeferred {
                next_due_ms: Some(1800)
            }
        );
    }
    owner.lock();
    owner.assert_cleared(false);
    let uncertain = completed(
        &reserved(&before, proxy.operation, 800),
        proxy.operation,
        CarrierCallKind::Submit,
        CarrierCallOutcome::Ambiguous,
    );
    same_model(&uncertain, &dispatch_stored(&case).await);
    assert_eq!(proxy.calls, [CarrierCallKind::Submit]);
    let mut stale_owner = Owner::open(&case.fixture.receiver).await;
    let restart = checked(native_outbox_scan(&mut stale_owner, &stale_query).await);
    assert!(restart.restart_required());
    assert_eq!(restart.operations().count(), 0);
    assert!(restart.next_page().is_none());
    let _ = discover_single_operation(&mut stale_owner, proxy.operation).await;
    stale_owner.lock();
    stale_owner.assert_cleared(false);
    same_model(&uncertain, &dispatch_stored(&case).await);
    let mut owner = Owner::open(&case.fixture.receiver).await;
    proxy.expected_now_ms = 1800;
    let accepted = Reconciliation::Accepted(receipt(proxy.operation, CarrierEvidence::Accepted));
    for _ in 0..2 {
        assert_eq!(
            checked(automatic_dispatch(&mut owner, &mut proxy, 1800).await),
            OwnedCarrierStateV1::Definitive(accepted)
        );
    }
    owner.lock();
    owner.assert_cleared(false);
    let expected = completed(
        &reserved(&uncertain, proxy.operation, 1800),
        proxy.operation,
        CarrierCallKind::Reconcile,
        CarrierCallOutcome::Definitive(accepted),
    );
    let after = dispatch_stored(&case).await;
    same_model(&expected, &after);
    assert_eq!(
        after
            .carrier_retry_v1(proxy.operation, 1)
            .unwrap()
            .reservations(),
        2
    );
    assert_eq!(after.verified_device_ack_count(proxy.operation), 0);
    assert_eq!(
        proxy.calls,
        [CarrierCallKind::Submit, CarrierCallKind::Reconcile]
    );
    let mut owner = Owner::open(&case.fixture.receiver).await;
    let _ = discover_single_operation(&mut owner, proxy.operation).await;
    owner.lock();
    owner.assert_cleared(false);
    same_model(&after, &dispatch_stored(&case).await);
    restored_recipient_once(&case.fixture.sender, &packet).await;
    same_model(&after, &dispatch_stored(&case).await);
    case.fixture.released().await;
}

async fn automatic_interruption(root: &Path, id: u16, kind: Kind, point: Point, route_expiry: u64) {
    // A delayed submit needs a route within the authenticated session's prekey
    // lifetime. Keep the original lifetime for the expired-route controls.
    let fixture = Box::pin(Fixture::with_prekey_expiry(
        root,
        id,
        kind,
        route_expiry.max(1_000),
    ))
    .await;
    let case = Box::pin(Case::from_fixture(root, id, fixture)).await;
    let packet = automatic_packet(&case, route_expiry).await;
    let before = dispatch_stored(&case).await;
    let mut proxy = Proxy::new(&packet.submission);
    let mut owner = Owner::open(&case.fixture.receiver).await;
    cancel_at(point, automatic_dispatch(&mut owner, &mut proxy, 800)).await;
    owner.assert_cleared(true);
    owner.assert_sticky(&case.fixture.receiver).await;
    assert_eq!(proxy.calls, [] as [CarrierCallKind; 0]);
    let reservation = reserved(&before, proxy.operation, 800);
    let claimed = matches!(point, Point::CarrierClaimed);
    let expected = if claimed {
        begun(&reservation, proxy.operation, CarrierCallKind::Submit)
    } else {
        reservation
    };
    same_model(&expected, &dispatch_stored(&case).await);
    let mut owner = Owner::open(&case.fixture.receiver).await;
    let state = if claimed {
        OwnedCarrierStateV1::InFlight
    } else {
        OwnedCarrierStateV1::AutomaticDeferred {
            next_due_ms: Some(1800),
        }
    };
    assert_eq!(
        checked(automatic_dispatch(&mut owner, &mut proxy, 800).await),
        state
    );
    proxy.expected_now_ms = 1800;
    let accepted = Reconciliation::Accepted(receipt(proxy.operation, CarrierEvidence::Accepted));
    let expired = packet.submission.expiry().is_expired_at(1800);
    let due = if claimed {
        OwnedCarrierStateV1::InFlight
    } else if expired {
        OwnedCarrierStateV1::Definitive(Reconciliation::Expired)
    } else {
        OwnedCarrierStateV1::Definitive(accepted)
    };
    assert_eq!(
        checked(automatic_dispatch(&mut owner, &mut proxy, 1800).await),
        due
    );
    owner.lock();
    owner.assert_cleared(false);
    let after = dispatch_stored(&case).await;
    if claimed {
        same_model(&expected, &after);
        assert_eq!(proxy.calls, [] as [CarrierCallKind; 0]);
    } else if expired {
        // Expiry is a local terminal completion, not another reservation or I/O.
        same_model(
            &completed(
                &expected,
                proxy.operation,
                CarrierCallKind::Submit,
                CarrierCallOutcome::Definitive(Reconciliation::Expired),
            ),
            &after,
        );
        assert_eq!(proxy.calls, [] as [CarrierCallKind; 0]);
        assert_eq!(
            after
                .carrier_retry_v1(proxy.operation, 1)
                .unwrap()
                .reservations(),
            1
        );
    } else {
        same_model(
            &completed(
                &reserved(&expected, proxy.operation, 1800),
                proxy.operation,
                CarrierCallKind::Submit,
                CarrierCallOutcome::Definitive(accepted),
            ),
            &after,
        );
        assert_eq!(proxy.calls, [CarrierCallKind::Submit]);
        restored_recipient_once(&case.fixture.sender, &packet).await;
    }
    assert_eq!(after.verified_device_ack_count(proxy.operation), 0);
    case.fixture.released().await;
}

#[tokio::test(flavor = "current_thread")]
async fn native_carrier_automatic_retry_reconcile_and_cancellation() {
    const COMPLETION: &str = "native-carrier-automatic-retry.ready";
    let Some(root) = test_root(COMPLETION) else {
        return;
    };
    for (id, kind) in [(3300, Kind::First), (3303, Kind::Recovered)] {
        checked(timeout(CASE_BOUND, Box::pin(automatic_roundtrip(&root, id, kind))).await);
    }
    for (id, kind, point, route_expiry) in [
        (3306, Kind::First, Point::CarrierRetryReserved, 900),
        (3309, Kind::Recovered, Point::CarrierRetryReserved, 900),
        (3312, Kind::First, Point::CarrierClaimed, 900),
        (3315, Kind::Recovered, Point::CarrierClaimed, 900),
        (3318, Kind::First, Point::CarrierRetryReserved, 5000),
        (3321, Kind::Recovered, Point::CarrierRetryReserved, 5000),
    ] {
        checked(
            timeout(
                CASE_BOUND,
                Box::pin(automatic_interruption(&root, id, kind, point, route_expiry)),
            )
            .await,
        );
    }
    complete(&root, COMPLETION, b"native-carrier-automatic-retry-v4:8\n");
}

async fn uncertain_control(case: &Case, proxy: &mut Proxy) {
    let request = case.intent.request();
    let intent = OwnedCarrierIntentV1::IncomingAck(&request);
    let uncertain = OwnedCarrierStateV1::ReconcileRequired {
        cancellation_pending: false,
    };
    let before = dispatch_stored(case).await;
    // A well-shaped receipt for another operation cannot become acceptance.
    proxy.submit_result = Ok(receipt(
        checked(DurableOperationId::from_opaque_bytes([0xf2; 32])),
        CarrierEvidence::Accepted,
    ));
    assert_eq!(
        reopened_dispatch(case, &intent, CarrierCallKind::Submit, proxy).await,
        uncertain
    );
    let first = dispatch_stored(case).await;
    same_model(
        &completed(
            &before,
            proxy.operation,
            CarrierCallKind::Submit,
            CarrierCallOutcome::Ambiguous,
        ),
        &first,
    );
    for action in [CarrierCallKind::Submit, CarrierCallKind::Cancel] {
        assert_eq!(
            reopened_dispatch(case, &intent, action, proxy).await,
            uncertain
        );
    }
    assert_eq!(proxy.calls, [CarrierCallKind::Submit]);
    same_model(&first, &dispatch_stored(case).await);
    // The enum/receipt-evidence mismatch also remains uncertain.
    proxy.reconcile_result = Ok(Reconciliation::Stored(receipt(
        proxy.operation,
        CarrierEvidence::Accepted,
    )));
    assert_eq!(
        reopened_dispatch(case, &intent, CarrierCallKind::Reconcile, proxy).await,
        uncertain
    );
    let second = dispatch_stored(case).await;
    same_model(
        &completed(
            &first,
            proxy.operation,
            CarrierCallKind::Reconcile,
            CarrierCallOutcome::Ambiguous,
        ),
        &second,
    );
    proxy.reconcile_result = Err(CarrierError::Ambiguous);
    assert_eq!(
        reopened_dispatch(case, &intent, CarrierCallKind::Reconcile, proxy).await,
        uncertain
    );
    let third = dispatch_stored(case).await;
    same_model(
        &completed(
            &second,
            proxy.operation,
            CarrierCallKind::Reconcile,
            CarrierCallOutcome::Ambiguous,
        ),
        &third,
    );
    let accepted = Reconciliation::Accepted(receipt(proxy.operation, CarrierEvidence::Accepted));
    proxy.reconcile_result = Ok(accepted);
    assert_eq!(
        reopened_dispatch(case, &intent, CarrierCallKind::Reconcile, proxy).await,
        OwnedCarrierStateV1::Definitive(accepted)
    );
    let final_model = dispatch_stored(case).await;
    same_model(
        &completed(
            &third,
            proxy.operation,
            CarrierCallKind::Reconcile,
            CarrierCallOutcome::Definitive(accepted),
        ),
        &final_model,
    );
    assert_eq!(
        proxy.calls,
        [
            CarrierCallKind::Submit,
            CarrierCallKind::Reconcile,
            CarrierCallKind::Reconcile,
            CarrierCallKind::Reconcile
        ]
    );
}

async fn cancellation_control(case: &Case, proxy: &mut Proxy) {
    let request = case.intent.request();
    let intent = OwnedCarrierIntentV1::IncomingAck(&request);
    let before = dispatch_stored(case).await;
    let accepted = Reconciliation::Accepted(receipt(proxy.operation, CarrierEvidence::Accepted));
    assert_eq!(
        reopened_dispatch(case, &intent, CarrierCallKind::Submit, proxy).await,
        OwnedCarrierStateV1::Definitive(accepted)
    );
    let first = dispatch_stored(case).await;
    same_model(
        &completed(
            &before,
            proxy.operation,
            CarrierCallKind::Submit,
            CarrierCallOutcome::Definitive(accepted),
        ),
        &first,
    );
    proxy.cancel_result = Err(CarrierError::UnsupportedOperation);
    let pending = OwnedCarrierStateV1::ReconcileRequired {
        cancellation_pending: true,
    };
    assert_eq!(
        reopened_dispatch(case, &intent, CarrierCallKind::Cancel, proxy).await,
        pending
    );
    let second = dispatch_stored(case).await;
    same_model(
        &completed(
            &first,
            proxy.operation,
            CarrierCallKind::Cancel,
            CarrierCallOutcome::Ambiguous,
        ),
        &second,
    );
    for action in [CarrierCallKind::Submit, CarrierCallKind::Cancel] {
        assert_eq!(
            reopened_dispatch(case, &intent, action, proxy).await,
            pending
        );
    }
    assert_eq!(proxy.calls.len(), 2);
    same_model(&second, &dispatch_stored(case).await);
    assert_eq!(
        reopened_dispatch(case, &intent, CarrierCallKind::Reconcile, proxy).await,
        pending
    );
    let third = dispatch_stored(case).await;
    same_model(
        &completed(
            &second,
            proxy.operation,
            CarrierCallKind::Reconcile,
            CarrierCallOutcome::Ambiguous,
        ),
        &third,
    );
    proxy.reconcile_result = Ok(Reconciliation::Cancelled);
    assert_eq!(
        reopened_dispatch(case, &intent, CarrierCallKind::Reconcile, proxy).await,
        OwnedCarrierStateV1::Definitive(Reconciliation::Cancelled)
    );
    let final_model = dispatch_stored(case).await;
    same_model(
        &completed(
            &third,
            proxy.operation,
            CarrierCallKind::Reconcile,
            CarrierCallOutcome::Definitive(Reconciliation::Cancelled),
        ),
        &final_model,
    );
    for action in [
        CarrierCallKind::Submit,
        CarrierCallKind::Cancel,
        CarrierCallKind::Reconcile,
    ] {
        assert_eq!(
            reopened_dispatch(case, &intent, action, proxy).await,
            OwnedCarrierStateV1::Definitive(Reconciliation::Cancelled)
        );
    }
    assert_eq!(
        proxy.calls,
        [
            CarrierCallKind::Submit,
            CarrierCallKind::Cancel,
            CarrierCallKind::Reconcile,
            CarrierCallKind::Reconcile
        ]
    );
    same_model(&final_model, &dispatch_stored(case).await);
}

async fn dropped_proxy_control(case: &Case, proxy: &mut Proxy) {
    let request = case.intent.request();
    let intent = OwnedCarrierIntentV1::IncomingAck(&request);
    let before = dispatch_stored(case).await;
    let (entered, reached) = tokio::sync::oneshot::channel();
    proxy.entered = Some(entered);
    let mut owner = Owner::open(&case.fixture.receiver).await;
    let mut operation = Box::pin(dispatch(
        &mut owner,
        &intent,
        CarrierCallKind::Submit,
        proxy,
    ));
    checked(
        timeout(BOUND, async {
            tokio::select! { biased;
                result = reached => checked(result),
                _ = &mut operation => panic!("proxy did not remain pending"),
            }
        })
        .await,
    );
    drop(operation);
    owner.assert_cleared(true);
    owner.assert_sticky(&case.fixture.receiver).await;
    let after = dispatch_stored(case).await;
    same_model(
        &begun(&before, proxy.operation, CarrierCallKind::Submit),
        &after,
    );
    for action in [
        CarrierCallKind::Submit,
        CarrierCallKind::Cancel,
        CarrierCallKind::Reconcile,
    ] {
        assert_eq!(
            reopened_dispatch(case, &intent, action, proxy).await,
            OwnedCarrierStateV1::InFlight
        );
    }
    assert_eq!(proxy.calls, [CarrierCallKind::Submit]);
    same_model(&after, &dispatch_stored(case).await);
}

async fn ack_refusal_control(case: &Case, proxy: &mut Proxy) {
    let mut altered = case.intent.clone();
    altered.claim = checked(OpaqueStateHandle::from_opaque_bytes([0xf3; 32]));
    refuses_without_effects(
        case,
        &OwnedCarrierIntentV1::IncomingAck(&altered.request()),
        proxy,
    )
    .await;
    altered = case.intent.clone();
    altered.peer = case.fixture.receiver.contact;
    refuses_without_effects(
        case,
        &OwnedCarrierIntentV1::IncomingAck(&altered.request()),
        proxy,
    )
    .await;
    // Explicit second attempt is a synthetic persisted fixture, not a new send.
    // Its ciphertext is exactly the genuinely retained original ACK.
    let mut repository =
        checked(LinuxEncryptedRepository::open(case.fixture.receiver.config.clone()).await);
    let expected = repository.anchor();
    let model = checked(repository.contract_model());
    let attempt = checked(wobbegong_secure_repository::DeliveryAttempt::new(
        proxy.operation,
        2,
        checked(wobbegong_secure_repository::AttemptNonce::from_opaque_bytes([0xe1; 12])),
        proxy.expected.as_ref().unwrap().clone(),
    ));
    let transaction = checked(RepositoryTransaction::new_canonical(
        model.profile(),
        model.anchor(),
        vec![RepositoryMutation::PutDeliveryAttempt(attempt)],
    ));
    checked(repository.commit_transaction(expected, transaction).await);
    drop(repository);
    incoming_released(case.fixture.receiver.id).await;
    refuses_without_effects(
        case,
        &OwnedCarrierIntentV1::IncomingAck(&case.intent.request()),
        proxy,
    )
    .await;
    assert_eq!(proxy.calls.len(), 0);
}

async fn control_case(root: &Path, id: u16, kind: Kind, mode: u8) {
    let case = Box::pin(Case::new(root, id, kind)).await;
    let queued = case.queue().await;
    let mut proxy = Proxy::new(queued.submission());
    match mode {
        0 => uncertain_control(&case, &mut proxy).await,
        1 => Box::pin(cancellation_control(&case, &mut proxy)).await,
        2 => dropped_proxy_control(&case, &mut proxy).await,
        3 => ack_refusal_control(&case, &mut proxy).await,
        _ => panic!("invalid fixed carrier control case"),
    }
    assert_eq!(
        dispatch_stored(&case)
            .await
            .verified_device_ack_count(proxy.operation),
        0
    );
    case.fixture.released().await;
}

#[tokio::test(flavor = "current_thread")]
async fn native_carrier_dispatch_uncertainty_refusal_and_proxy_drop_controls() {
    let Some(root) = test_root(DISPATCH_CONTROLS) else {
        return;
    };
    let mut index = 0_u16;
    for kind in [Kind::First, Kind::Recovered] {
        for mode in 0..4 {
            checked(
                timeout(
                    CASE_BOUND,
                    Box::pin(control_case(&root, 3012 + 3 * index, kind, mode)),
                )
                .await,
            );
            index += 1;
        }
    }
    assert_eq!(index, 8);
    complete(
        &root,
        DISPATCH_CONTROLS,
        b"native-carrier-dispatch-controls-v1:8\n",
    );
}

#[tokio::test(flavor = "current_thread")]
async fn portable_native_carrier_dispatch_locked_owners_make_no_proxy_calls() {
    let peer = portable_owner();
    let manifest = peer.manifest().unwrap();
    let device = peer.local_device().unwrap();
    let route = checked(RecipientRoute::from_parts(
        device,
        manifest
            .device(device)
            .unwrap()
            .credential()
            .keys()
            .route_prekey_x25519(),
        1,
        RouteDirection::Outbound,
        OpaqueRouteHandle::from_bytes([11; 32]),
        Lane::Standard,
        checked(ExpiryBucket::new(900)),
    ));
    let intent = Intent {
        claim: checked(OpaqueStateHandle::from_opaque_bytes([12; 32])),
        peer: verified(&peer),
        route,
    };
    let request = intent.request();
    let operation = checked(DurableOperationId::from_opaque_bytes([13; 32]));
    let routes = [intent.route.clone()];
    let dm = checked(OwnedDmRequestV1::new(
        ConversationId::from_bytes([41; 32]),
        EventId::from_bytes([181; 32]),
        manifest.generation(),
        BODY,
        intent.peer,
        checked(ExpiryBucket::new(800)),
        &routes,
        &[],
        800,
    ));
    let mut proxy = Proxy {
        expected: None,
        operation,
        calls: Vec::new(),
        submit_result: Err(CarrierError::Ambiguous),
        cancel_result: Err(CarrierError::Ambiguous),
        reconcile_result: Err(CarrierError::Ambiguous),
        entered: None,
        expected_now_ms: 800,
    };
    for kind in [Kind::First, Kind::Recovered] {
        let mut owner = Owner::locked(kind);
        for retained in [
            OwnedCarrierIntentV1::IncomingAck(&request),
            OwnedCarrierIntentV1::Dm {
                request: &dm,
                operation,
            },
        ] {
            for action in [
                CarrierCallKind::Submit,
                CarrierCallKind::Cancel,
                CarrierCallKind::Reconcile,
            ] {
                assert_refused(
                    kind,
                    dispatch(&mut owner, &retained, action, &mut proxy).await,
                    false,
                );
                owner.assert_cleared(false);
            }
        }
    }
    assert_eq!(proxy.calls.len(), 0);
    assert!(!std::hint::black_box(
        crate::integration_evidence::PRODUCTION_REMOTE_SEND_ENABLED
    ));
}
