//! Real encrypted persistence and trusted-proxy calls; no remote network claim.
use super::*;
use crate::integration_evidence::{
    OwnedCarrierStateV1, OwnedRouteFailoverOutcomeV1, OwnedRouteFailoverRequestV1,
    TrustedCarrierCallV1, TrustedCarrierProxyV1,
};
use wobbegong_carrier_api::{
    CancelOutcome, CarrierError, CarrierEvidence, CarrierReceipt, DurableOperationId,
    OpaqueReceiptId, Reconciliation,
};
use wobbegong_secure_repository::{AttemptState, CarrierCallKind, CarrierCallPhase};
const EVENT: u8 = 252;
impl Owner {
    async fn failover(
        &mut self,
        request: &OwnedRouteFailoverRequestV1,
    ) -> Result<OwnedRouteFailoverOutcomeV1, ()> {
        match self {
            Self::First(o) => o
                .prepare_and_commit_route_failover_v1(request)
                .await
                .map_err(|_| ()),
            Self::Recovered(o) => o
                .prepare_and_commit_route_failover_v1(request)
                .await
                .map_err(|_| ()),
        }
    }
    async fn dispatch_failover(
        &mut self,
        request: &OwnedRouteFailoverRequestV1,
        kind: CarrierCallKind,
        proxy: &mut Proxy,
    ) -> Result<OwnedCarrierStateV1, ()> {
        match self {
            Self::First(o) => o
                .dispatch_route_failover_v1(request, kind, proxy, 800)
                .await
                .map_err(|_| ()),
            Self::Recovered(o) => o
                .dispatch_route_failover_v1(request, kind, proxy, 800)
                .await
                .map_err(|_| ()),
        }
    }
}
struct Proxy {
    expected: SealedSubmission,
    calls: Vec<CarrierCallKind>,
    ambiguous: bool,
}
fn receipt(op: DurableOperationId, evidence: CarrierEvidence) -> CarrierReceipt {
    CarrierReceipt::new(
        op,
        checked(OpaqueReceiptId::from_opaque_bytes([91; 32])),
        evidence,
    )
}
impl Proxy {
    fn new(expected: SealedSubmission) -> Self {
        Self {
            expected,
            calls: Vec::new(),
            ambiguous: false,
        }
    }
    async fn called(&mut self, kind: CarrierCallKind) {
        assert!(crate::integration_evidence::native_role_admission::working().is_err());
        assert!(self.calls.len() < 8);
        self.calls.push(kind);
        tokio::task::yield_now().await;
    }
}
impl TrustedCarrierProxyV1 for Proxy {
    async fn submit(
        &mut self,
        value: &SealedSubmission,
        now: u64,
    ) -> TrustedCarrierCallV1<CarrierReceipt> {
        assert_eq!(value, &self.expected);
        assert_eq!(now, 800);
        self.called(CarrierCallKind::Submit).await;
        TrustedCarrierCallV1::Completed(if self.ambiguous {
            Err(CarrierError::SecureBackendUnavailable)
        } else {
            Ok(receipt(
                value.durable_operation_id(),
                CarrierEvidence::Accepted,
            ))
        })
    }
    async fn cancel(&mut self, op: DurableOperationId) -> TrustedCarrierCallV1<CancelOutcome> {
        assert_eq!(op, self.expected.durable_operation_id());
        self.called(CarrierCallKind::Cancel).await;
        TrustedCarrierCallV1::Completed(Ok(CancelOutcome::Cancelled))
    }
    async fn reconcile(
        &mut self,
        op: DurableOperationId,
        now: u64,
    ) -> TrustedCarrierCallV1<Reconciliation> {
        assert_eq!(op, self.expected.durable_operation_id());
        assert_eq!(now, 800);
        self.called(CarrierCallKind::Reconcile).await;
        TrustedCarrierCallV1::Completed(Ok(Reconciliation::Stored(receipt(
            op,
            CarrierEvidence::Stored,
        ))))
    }
}
fn inner(peer: &Peer, submission: &SealedSubmission) -> Zeroizing<Vec<u8>> {
    let carrier = checked(decode_canonical_v1(
        submission.ciphertext().as_bytes(),
        CarrierDecodeLimits::default(),
    ));
    let path = checked(decode_canonical_path_hpke_frame_v1(
        carrier.envelope().exact_canonical_ciphertext_bytes(),
        MAX_PATH_HPKE_FRAME_BYTES_V1,
    ));
    let encapsulated = checked(<RouteKem as KemTrait>::EncappedKey::from_bytes(
        &path.encapsulated_key(),
    ));
    let held = peer.owner.unlocked.as_ref().unwrap();
    Zeroizing::new(checked(single_shot_open::<RouteAead, RouteKdf, RouteKem>(
        &OpModeR::Base,
        &held.roles.route,
        &encapsulated,
        &route_info(&peer.routes[0]),
        path.ciphertext(),
        &route_aad(submission.durable_operation_id(), &peer.routes[0]),
    )))
}
struct Case {
    peer: Peer,
    fixture: Fixture,
    request: OwnedRouteFailoverRequestV1,
    original: AtomicDmEvidenceCommit,
    inner: Zeroizing<Vec<u8>>,
}
impl Case {
    async fn new(root: &Path, id: u8, kind: Kind) -> Self {
        let mut peer = Box::pin(Peer::new(root, id)).await;
        let fixture = Box::pin(Fixture::new(root, id, kind, &peer)).await;
        let mut owner = Owner::open(kind, &fixture.config).await;
        let original = checked(owner.send(&peer.request(&fixture, EVENT, true)).await);
        let original_inner = inner(&peer, &original.submissions()[0]);
        peer.decrypt(&original, &fixture, EVENT);
        owner.lock();
        released(fixture.id).await;
        peer.routes[0].route_handle = OpaqueRouteHandle::from_bytes([92; 32]);
        peer.routes[0].route_epoch = 2;
        let encoded = issue(root, id, &fixture, &peer).await;
        let q = query(&peer);
        let mut owner = Owner::open(kind, &fixture.config).await;
        checked(
            owner
                .accept_route(&checked(OwnedRouteAcceptRequestV1::new(
                    q,
                    encoded.as_bytes(),
                )))
                .await,
        );
        owner.lock();
        released(fixture.id).await;
        let request = checked(OwnedRouteFailoverRequestV1::new(
            verified(&peer.owner),
            ConversationId::from_bytes([41; 32]),
            EventId::from_bytes([EVENT; 32]),
            original.submissions()[0].durable_operation_id(),
            1,
            checked(ExpiryBucket::new(800)),
        ));
        Self {
            peer,
            fixture,
            request,
            original,
            inner: original_inner,
        }
    }
    async fn observed(&self) -> Observed {
        released(self.fixture.id).await;
        let mut repo = checked(LinuxEncryptedRepository::open(self.fixture.config.clone()).await);
        checked(repo.verify_secure_state(repo.anchor()).await);
        let model = checked(repo.contract_model());
        let op = self.original.submissions()[0].durable_operation_id();
        assert_eq!(
            model.exact_attempt(op, 1),
            Some(&self.original.submissions()[0])
        );
        let capsule = model.retained_inner_v1(op).unwrap();
        assert_eq!(capsule.event(), self.fixture.claim(EVENT));
        let attempt = model.exact_attempt(op, 2).cloned();
        assert_eq!(attempt.is_some(), model.route_failover_v1(op, 2).is_some());
        let phase = model
            .carrier_call(op, 2)
            .map(wobbegong_secure_repository::CarrierCallRecord::phase);
        let state = model.attempt_state(op, 2);
        let value = Observed {
            attempt,
            phase,
            state,
        };
        drop(repo);
        released(self.fixture.id).await;
        value
    }
    async fn assert_original(&self) {
        let stored = self.fixture.stored(EVENT).await;
        stored
            .retained
            .as_ref()
            .unwrap()
            .assert_exact(&self.original);
        assert_eq!(stored.versions, vec![1]);
    }
    async fn prepare(&self, kind: Kind) -> OwnedRouteFailoverOutcomeV1 {
        let mut owner = Owner::open(kind, &self.fixture.config).await;
        let value = checked(owner.failover(&self.request).await);
        owner.lock();
        released(self.fixture.id).await;
        assert_eq!(value.sequence(), 2);
        assert_eq!(
            value.submission().durable_operation_id(),
            self.original.submissions()[0].durable_operation_id()
        );
        assert_ne!(value.submission(), &self.original.submissions()[0]);
        assert_eq!(
            inner(&self.peer, value.submission()).as_slice(),
            self.inner.as_slice()
        );
        value
    }
}
struct Observed {
    attempt: Option<SealedSubmission>,
    phase: Option<CarrierCallPhase>,
    state: Option<AttemptState>,
}
async fn roundtrip_case(root: &Path, id: u8, kind: Kind) {
    let case = Box::pin(Case::new(root, id, kind)).await;
    let prepared = case.prepare(kind).await;
    assert!(prepared.contract_commit().is_some());
    let before = case.fixture.stored(EVENT).await;
    let retry = case.prepare(kind).await;
    assert!(retry.contract_commit().is_none());
    assert_eq!(retry.submission(), prepared.submission());
    unchanged(&before, &case.fixture.stored(EVENT).await);
    let mut proxy = Proxy::new(prepared.submission().clone());
    let mut owner = Owner::open(kind, &case.fixture.config).await;
    assert!(matches!(
        checked(
            owner
                .dispatch_failover(&case.request, CarrierCallKind::Submit, &mut proxy)
                .await
        ),
        OwnedCarrierStateV1::Definitive(Reconciliation::Accepted(_))
    ));
    owner.lock();
    released(case.fixture.id).await;
    assert_eq!(proxy.calls, vec![CarrierCallKind::Submit]);
    let observed = case.observed().await;
    assert_eq!(observed.attempt.as_ref(), Some(prepared.submission()));
    assert_eq!(observed.phase, Some(CarrierCallPhase::Resolved));
    assert!(matches!(
        observed.state,
        Some(AttemptState::CarrierAccepted(_))
    ));
    let before = case.fixture.stored(EVENT).await;
    let mut owner = Owner::open(kind, &case.fixture.config).await;
    assert!(matches!(
        checked(
            owner
                .dispatch_failover(&case.request, CarrierCallKind::Submit, &mut proxy)
                .await
        ),
        OwnedCarrierStateV1::Definitive(Reconciliation::Accepted(_))
    ));
    owner.lock();
    released(case.fixture.id).await;
    unchanged(&before, &case.fixture.stored(EVENT).await);
    assert_eq!(proxy.calls.len(), 1);
    let mut owner = Owner::open(kind, &case.fixture.config).await;
    assert_eq!(
        checked(
            owner
                .dispatch_failover(&case.request, CarrierCallKind::Cancel, &mut proxy)
                .await
        ),
        OwnedCarrierStateV1::Definitive(Reconciliation::Cancelled)
    );
    owner.lock();
    released(case.fixture.id).await;
    assert_eq!(
        proxy.calls,
        vec![CarrierCallKind::Submit, CarrierCallKind::Cancel]
    );
    assert_eq!(case.observed().await.state, Some(AttemptState::Cancelled));
    case.assert_original().await;
}
async fn preparation_cut(root: &Path, id: u8, kind: Kind, point: Point, committed: bool) {
    let case = Box::pin(Case::new(root, id, kind)).await;
    let before = case.fixture.stored(EVENT).await;
    let mut owner = Owner::open(kind, &case.fixture.config).await;
    cancel_at(point, owner.failover(&case.request)).await;
    owner.assert_fenced();
    released(case.fixture.id).await;
    owner.assert_sticky(&case.fixture.config).await;
    let interrupted = case.fixture.stored(EVENT).await;
    if committed {
        assert_eq!(
            interrupted.anchor.generation().get(),
            before.anchor.generation().get() + 1
        );
    } else {
        unchanged(&before, &interrupted);
    }
    let stored = case.observed().await;
    assert_eq!(stored.attempt.is_some(), committed);
    assert!(stored.phase.is_none());
    let restored = case.prepare(kind).await;
    assert_eq!(restored.contract_commit().is_none(), committed);
    if let Some(exact) = stored.attempt {
        assert_eq!(restored.submission(), &exact);
    }
    assert_eq!(
        case.fixture.stored(EVENT).await.anchor.generation().get(),
        before.anchor.generation().get() + 1
    );
    case.assert_original().await;
}
async fn dispatch_cut(root: &Path, id: u8, kind: Kind, point: Point, committed: bool) {
    let case = Box::pin(Case::new(root, id, kind)).await;
    let prepared = case.prepare(kind).await;
    let mut proxy = Proxy::new(prepared.submission().clone());
    let mut owner = Owner::open(kind, &case.fixture.config).await;
    cancel_at(
        point,
        owner.dispatch_failover(&case.request, CarrierCallKind::Submit, &mut proxy),
    )
    .await;
    owner.assert_fenced();
    released(case.fixture.id).await;
    owner.assert_sticky(&case.fixture.config).await;
    let calls = usize::from(!matches!(point, Point::CarrierClaimed));
    assert_eq!(proxy.calls.len(), calls);
    let observed = case.observed().await;
    assert_eq!(observed.attempt.as_ref(), Some(prepared.submission()));
    if committed {
        assert_eq!(observed.phase, Some(CarrierCallPhase::Resolved));
    } else {
        assert!(matches!(
            observed.phase,
            Some(CarrierCallPhase::InFlight { .. })
        ));
    }
    let before = case.fixture.stored(EVENT).await;
    let mut fresh = Owner::open(kind, &case.fixture.config).await;
    let outcome = checked(
        fresh
            .dispatch_failover(&case.request, CarrierCallKind::Submit, &mut proxy)
            .await,
    );
    if committed {
        assert!(matches!(
            outcome,
            OwnedCarrierStateV1::Definitive(Reconciliation::Accepted(_))
        ));
    } else {
        assert_eq!(outcome, OwnedCarrierStateV1::InFlight);
    }
    fresh.lock();
    released(case.fixture.id).await;
    assert_eq!(proxy.calls.len(), calls);
    unchanged(&before, &case.fixture.stored(EVENT).await);
    case.assert_original().await;
}
async fn uncertainty(root: &Path, id: u8, kind: Kind) {
    let case = Box::pin(Case::new(root, id, kind)).await;
    let prepared = case.prepare(kind).await;
    let mut proxy = Proxy::new(prepared.submission().clone());
    proxy.ambiguous = true;
    let mut owner = Owner::open(kind, &case.fixture.config).await;
    assert_eq!(
        checked(
            owner
                .dispatch_failover(&case.request, CarrierCallKind::Submit, &mut proxy)
                .await
        ),
        OwnedCarrierStateV1::ReconcileRequired {
            cancellation_pending: false
        }
    );
    owner.lock();
    released(case.fixture.id).await;
    let before = case.fixture.stored(EVENT).await;
    let mut owner = Owner::open(kind, &case.fixture.config).await;
    assert_eq!(
        checked(
            owner
                .dispatch_failover(&case.request, CarrierCallKind::Submit, &mut proxy)
                .await
        ),
        OwnedCarrierStateV1::ReconcileRequired {
            cancellation_pending: false
        }
    );
    owner.lock();
    released(case.fixture.id).await;
    assert_eq!(proxy.calls.len(), 1);
    unchanged(&before, &case.fixture.stored(EVENT).await);
    let mut owner = Owner::open(kind, &case.fixture.config).await;
    assert!(matches!(
        checked(
            owner
                .dispatch_failover(&case.request, CarrierCallKind::Reconcile, &mut proxy)
                .await
        ),
        OwnedCarrierStateV1::Definitive(Reconciliation::Stored(_))
    ));
    owner.lock();
    released(case.fixture.id).await;
    assert_eq!(
        proxy.calls,
        vec![CarrierCallKind::Submit, CarrierCallKind::Reconcile]
    );
    assert_eq!(
        case.observed().await.phase,
        Some(CarrierCallPhase::Resolved)
    );
    case.assert_original().await;
}
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires private native custody/recovery opt-ins and isolated storage"]
async fn native_failover_roundtrip_restart_and_exact_dispatch() {
    let marker = "native-failover-roundtrip.ready";
    let root = test_root(marker).expect("private native campaign required");
    for (kind, id) in [(Kind::First, 180), (Kind::Recovered, 183)] {
        checked(timeout(CASE_BOUND, Box::pin(roundtrip_case(&root, id, kind))).await);
    }
    complete(&root, marker, b"native-failover-roundtrip-v1:2\n");
}
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires private native custody/recovery opt-ins and isolated storage"]
async fn native_failover_preparation_cancellation_cuts() {
    let marker = "native-failover-preparation.ready";
    let root = test_root(marker).expect("private native campaign required");
    for (kind, id, point, committed) in [
        (Kind::First, 186, Point::RouteBegun, false),
        (Kind::First, 189, Point::RoutePrepared, false),
        (Kind::First, 192, Point::RouteCommitted, true),
        (Kind::First, 195, Point::RouteChecked, true),
        (Kind::Recovered, 198, Point::RouteBegun, false),
        (Kind::Recovered, 201, Point::RoutePrepared, false),
        (Kind::Recovered, 204, Point::RouteCommitted, true),
        (Kind::Recovered, 207, Point::RouteChecked, true),
    ] {
        checked(
            timeout(
                CASE_BOUND,
                Box::pin(preparation_cut(&root, id, kind, point, committed)),
            )
            .await,
        );
    }
    complete(&root, marker, b"native-failover-preparation-v1:8\n");
}
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires private native custody/recovery opt-ins and isolated storage"]
async fn native_failover_dispatch_interruption_cuts() {
    let marker = "native-failover-dispatch.ready";
    let root = test_root(marker).expect("private native campaign required");
    for (kind, id, point, committed) in [
        (Kind::First, 210, Point::CarrierClaimed, false),
        (Kind::First, 213, Point::CarrierCalled, false),
        (Kind::First, 216, Point::CarrierCommitted, true),
        (Kind::First, 219, Point::CarrierChecked, true),
        (Kind::Recovered, 222, Point::CarrierClaimed, false),
        (Kind::Recovered, 225, Point::CarrierCalled, false),
        (Kind::Recovered, 228, Point::CarrierCommitted, true),
        (Kind::Recovered, 231, Point::CarrierChecked, true),
    ] {
        checked(
            timeout(
                CASE_BOUND,
                Box::pin(dispatch_cut(&root, id, kind, point, committed)),
            )
            .await,
        );
    }
    complete(&root, marker, b"native-failover-dispatch-v1:8\n");
}
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires private native custody/recovery opt-ins and isolated storage"]
async fn native_failover_uncertainty_reconciliation_after_restart() {
    let marker = "native-failover-uncertainty.ready";
    let root = test_root(marker).expect("private native campaign required");
    for (kind, id) in [(Kind::First, 234), (Kind::Recovered, 237)] {
        checked(timeout(CASE_BOUND, Box::pin(uncertainty(&root, id, kind))).await);
    }
    complete(&root, marker, b"native-failover-uncertainty-v1:2\n");
}
