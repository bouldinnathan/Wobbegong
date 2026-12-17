//! Independent bounded journal/adapter models: no filesystem, sockets or real crash evidence.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::rc::Rc;

use wobbegong_carrier_api::{
    AckDeleteRequest, CancelOutcome, CancelSemantics, CarrierAcknowledgementLevel,
    CarrierAdapterV1, CarrierCapabilities, CarrierError, CarrierEvidence, CarrierHealth,
    CarrierOperation, CarrierReceipt, Directionality, DurableOperationId, ExactCiphertext, Expiry,
    FragmentSupport, Lane, LatencyClass, OpaqueReceiptId, OpaqueRouteHandle, Ordering,
    Reconciliation, Reliability, SealedSubmission, StoreForwardDurability,
};
use wobbegong_carrier_host::{
    CarrierHostV1, ExternalCallKind, HostError, HostRequestV1, HostResponseV1, JournalError,
    JournalIntentSnapshot, PersistedAttemptState, PersistedIntentState, SubmitDispatch,
    SubmitIntentJournalV1,
};
use wobbegong_secure_wire::{CarrierEnvelopeV1, WireProfileId, encode_v1};

fn operation(byte: u8) -> DurableOperationId {
    DurableOperationId::from_opaque_bytes([byte; 32]).unwrap()
}

fn receipt(byte: u8, evidence: CarrierEvidence) -> CarrierReceipt {
    CarrierReceipt::new(
        operation(byte),
        OpaqueReceiptId::from_opaque_bytes([11; 32]).unwrap(),
        evidence,
    )
}

fn submission(byte: u8) -> SealedSubmission {
    let wire = encode_v1(
        &CarrierEnvelopeV1::new(
            WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
            Lane::Standard,
            10_000,
            [9; 32],
            vec![byte; 16],
        )
        .unwrap(),
    )
    .unwrap();
    SealedSubmission::new(
        operation(1),
        OpaqueRouteHandle::from_opaque_bytes([9; 32]).unwrap(),
        Lane::Standard,
        Expiry::from_unix_ms_bucket(10_000).unwrap(),
        ExactCiphertext::from_canonical_bytes(wire.as_bytes()).unwrap(),
    )
    .unwrap()
}

fn submit() -> HostRequestV1 {
    HostRequestV1::Submit {
        submission: submission(3),
        now_ms: 1,
    }
}

fn query() -> HostRequestV1 {
    HostRequestV1::QueryReconcile {
        operation_id: operation(1),
        now_ms: 1,
    }
}

fn cancel() -> HostRequestV1 {
    HostRequestV1::Cancel(operation(1))
}

#[derive(Clone, Copy, Default)]
enum Fault {
    #[default]
    None,
    Before,
    After,
}

// Deliberately no Debug: the public wrapper must not require or format its payload.
#[derive(Clone)]
struct Snapshot {
    store: u64,
    writer: u64,
    revision: u64,
    operation: DurableOperationId,
}

#[derive(Clone)]
struct Token {
    snapshot: Snapshot,
    cancellation: bool,
}

struct Record {
    submission: SealedSubmission,
    state: PersistedIntentState,
    revision: u64,
    active: bool,
    kind: Option<ExternalCallKind>,
}

struct Store {
    identity: u64,
    writer: u64,
    revision: u64,
    records: BTreeMap<DurableOperationId, Record>,
    begin_fault: Fault,
    finish_fault: Fault,
    intent_error: bool,
    begin_calls: usize,
    events: Vec<&'static str>,
}

impl Store {
    fn event(&mut self, event: &'static str) {
        assert!(self.events.len() < 64, "bounded model event capacity");
        self.events.push(event);
    }

    fn next_revision(&mut self) -> u64 {
        self.revision = self.revision.checked_add(1).unwrap();
        self.revision
    }
}

#[derive(Clone)]
struct Journal {
    store: Rc<RefCell<Store>>,
    writer: u64,
}

impl Journal {
    fn new(identity: u64) -> Self {
        Self {
            store: Rc::new(RefCell::new(Store {
                identity,
                writer: 1,
                revision: 0,
                records: BTreeMap::new(),
                begin_fault: Fault::None,
                finish_fault: Fault::None,
                intent_error: false,
                begin_calls: 0,
                events: Vec::new(),
            })),
            writer: 1,
        }
    }

    fn observed(store: &Store, id: DurableOperationId) -> JournalIntentSnapshot<Snapshot> {
        let record = &store.records[&id];
        JournalIntentSnapshot::new(
            record.state,
            Snapshot {
                store: store.identity,
                writer: store.writer,
                revision: record.revision,
                operation: id,
            },
        )
    }

    fn state(&self) -> PersistedIntentState {
        self.store.borrow().records[&operation(1)].state
    }

    fn seed(&mut self, state: PersistedIntentState) {
        self.persist_submit_intent(&submission(3)).unwrap();
        self.store
            .borrow_mut()
            .records
            .get_mut(&operation(1))
            .unwrap()
            .state = state;
    }

    // Explicit model loss of the old owner, not a concurrent-writer takeover policy.
    fn restart(&self) -> Self {
        let mut store = self.store.borrow_mut();
        store.writer = store.writer.checked_add(1).unwrap();
        for record in store.records.values_mut() {
            record.active = false;
            record.kind = None;
        }
        Self {
            store: Rc::clone(&self.store),
            writer: store.writer,
        }
    }
}

fn checked_receipt(id: DurableOperationId, result: Reconciliation) -> bool {
    match result {
        Reconciliation::Unknown | Reconciliation::Pending => false,
        Reconciliation::Accepted(value) => {
            value.operation_id() == id && value.evidence() == CarrierEvidence::Accepted
        }
        Reconciliation::Stored(value) => {
            value.operation_id() == id && value.evidence() == CarrierEvidence::Stored
        }
        Reconciliation::Irreversible(value) => {
            value.operation_id() == id && value.evidence() == CarrierEvidence::Irreversible
        }
        _ => true,
    }
}

impl SubmitIntentJournalV1 for Journal {
    type Snapshot = Snapshot;
    type CallToken = Token;

    fn persist_submit_intent(
        &mut self,
        value: &SealedSubmission,
    ) -> Result<JournalIntentSnapshot<Snapshot>, JournalError> {
        let mut store = self.store.borrow_mut();
        if self.writer != store.writer {
            return Err(JournalError::StaleWriter);
        }
        if store.intent_error {
            return Err(JournalError::SecureBackendUnavailable);
        }
        let id = value.durable_operation_id();
        if let Some(record) = store.records.get(&id) {
            if &record.submission != value {
                return Err(JournalError::OperationCollision);
            }
            return Ok(Self::observed(&store, id));
        }
        if store.records.len() >= 8 {
            return Err(JournalError::CapacityExceeded);
        }
        let revision = store.next_revision();
        store.records.insert(
            id,
            Record {
                submission: value.clone(),
                state: PersistedIntentState::ExistingReady,
                revision,
                active: false,
                kind: None,
            },
        );
        store.event("intent");
        let (_, snapshot) = Self::observed(&store, id).into_parts();
        Ok(JournalIntentSnapshot::new(
            PersistedIntentState::NewReady,
            snapshot,
        ))
    }

    fn load_intent_state(
        &self,
        id: DurableOperationId,
    ) -> Result<Option<JournalIntentSnapshot<Snapshot>>, JournalError> {
        let store = self.store.borrow();
        if self.writer != store.writer {
            return Err(JournalError::StaleWriter);
        }
        Ok(store
            .records
            .contains_key(&id)
            .then(|| Self::observed(&store, id)))
    }

    fn begin_external_call(
        &mut self,
        id: DurableOperationId,
        snapshot: Snapshot,
        kind: ExternalCallKind,
    ) -> Result<Token, JournalError> {
        let mut store = self.store.borrow_mut();
        store.begin_calls += 1;
        let record = store
            .records
            .get(&id)
            .ok_or(JournalError::InvariantViolation)?;
        if snapshot.store != store.identity
            || snapshot.writer != store.writer
            || self.writer != store.writer
            || snapshot.operation != id
            || snapshot.revision != record.revision
            || record.active
        {
            return Err(JournalError::StaleWriter);
        }
        let ready = matches!(
            record.state,
            PersistedIntentState::NewReady | PersistedIntentState::ExistingReady
        );
        let admissible = match kind {
            ExternalCallKind::Submit => ready,
            ExternalCallKind::Cancel => {
                ready
                    || matches!(
                        record.state,
                        PersistedIntentState::Definitive(
                            Reconciliation::Accepted(_) | Reconciliation::Stored(_)
                        )
                    )
            }
            ExternalCallKind::Reconcile => {
                !matches!(record.state, PersistedIntentState::Definitive(_))
            }
        };
        if !admissible {
            return Err(JournalError::InvariantViolation);
        }
        let cancellation = kind == ExternalCallKind::Cancel
            || record.state == PersistedIntentState::CancellationReconcileRequired;
        let fault = std::mem::take(&mut store.begin_fault);
        if matches!(fault, Fault::Before) {
            return Err(JournalError::SecureBackendUnavailable);
        }
        let revision = store.next_revision();
        let record = store.records.get_mut(&id).unwrap();
        record.state = if cancellation {
            PersistedIntentState::CancellationReconcileRequired
        } else {
            PersistedIntentState::ReconcileRequired
        };
        record.revision = revision;
        record.active = !matches!(fault, Fault::After);
        record.kind = Some(kind);
        store.event("claim");
        if matches!(fault, Fault::After) {
            return Err(JournalError::SecureBackendUnavailable);
        }
        Ok(Token {
            snapshot: Snapshot {
                store: store.identity,
                writer: store.writer,
                revision,
                operation: id,
            },
            cancellation,
        })
    }

    fn persist_attempt_state(
        &mut self,
        token: Token,
        next: PersistedAttemptState,
    ) -> Result<(), JournalError> {
        let mut store = self.store.borrow_mut();
        let id = token.snapshot.operation;
        let record = store
            .records
            .get(&id)
            .ok_or(JournalError::InvariantViolation)?;
        if token.snapshot.store != store.identity
            || token.snapshot.writer != store.writer
            || self.writer != store.writer
            || token.snapshot.revision != record.revision
            || !record.active
        {
            return Err(JournalError::StaleWriter);
        }
        store.records.get_mut(&id).unwrap().active = false;
        let fault = std::mem::take(&mut store.finish_fault);
        if matches!(fault, Fault::Before) {
            return Err(JournalError::SecureBackendUnavailable);
        }
        let state = match next {
            PersistedAttemptState::Ambiguous if token.cancellation => {
                PersistedIntentState::CancellationReconcileRequired
            }
            PersistedAttemptState::Ambiguous => PersistedIntentState::ReconcileRequired,
            PersistedAttemptState::Definitive(result) => {
                if !checked_receipt(id, result)
                    || (token.cancellation
                        && !matches!(
                            result,
                            Reconciliation::Cancelled
                                | Reconciliation::CancellationTooLate
                                | Reconciliation::Irreversible(_)
                        ))
                {
                    return Err(JournalError::InvariantViolation);
                }
                PersistedIntentState::Definitive(result)
            }
        };
        let revision = store.next_revision();
        let record = store.records.get_mut(&id).unwrap();
        record.state = state;
        record.revision = revision;
        store.event("finish");
        if matches!(fault, Fault::After) {
            Err(JournalError::SecureBackendUnavailable)
        } else {
            Ok(())
        }
    }
}

struct Adapter {
    capabilities: CarrierCapabilities,
    journal: Journal,
    calls: Rc<RefCell<Vec<ExternalCallKind>>>,
    submit_result: Result<CarrierReceipt, CarrierError>,
    cancel_result: Result<CancelOutcome, CarrierError>,
    query_result: Result<Reconciliation, CarrierError>,
    stop_at_call: bool,
}

impl Adapter {
    fn new(journal: &Journal) -> Self {
        Self {
            capabilities: CarrierCapabilities::new(
                BTreeSet::from([
                    CarrierOperation::Submit,
                    CarrierOperation::Cancel,
                    CarrierOperation::QueryReconcile,
                ]),
                BTreeSet::from([Lane::Standard]),
                Directionality::OutboundOnly,
                Ordering::Unordered,
                Reliability::IdempotentSubmit,
                StoreForwardDurability::Volatile,
                1024,
                FragmentSupport::None,
                LatencyClass::Interactive,
                CarrierAcknowledgementLevel::Stored,
                CancelSemantics::IdempotentUntilExpiry,
                false,
            )
            .unwrap(),
            journal: journal.clone(),
            calls: Rc::new(RefCell::new(Vec::new())),
            submit_result: Ok(receipt(1, CarrierEvidence::Accepted)),
            cancel_result: Ok(CancelOutcome::Cancelled),
            query_result: Ok(Reconciliation::Unknown),
            stop_at_call: false,
        }
    }

    fn observe(&self, kind: ExternalCallKind) {
        let mut store = self.journal.store.borrow_mut();
        let record = &store.records[&operation(1)];
        assert!(
            record.active,
            "external call must have an active model claim"
        );
        assert_eq!(
            record.kind,
            Some(kind),
            "claim must match the external call"
        );
        assert!(matches!(
            record.state,
            PersistedIntentState::ReconcileRequired
                | PersistedIntentState::CancellationReconcileRequired
        ));
        assert!(
            self.calls.borrow().len() < 16,
            "bounded model adapter calls"
        );
        self.calls.borrow_mut().push(kind);
        store.event("adapter");
        assert!(
            !self.stop_at_call,
            "simulated owner loss after external call"
        );
    }
}

impl CarrierAdapterV1 for Adapter {
    fn capabilities(&self) -> &CarrierCapabilities {
        &self.capabilities
    }
    fn probe(&self, _: OpaqueRouteHandle, _: u64) -> Result<bool, CarrierError> {
        Err(CarrierError::UnsupportedOperation)
    }
    fn open(&mut self) -> Result<(), CarrierError> {
        Err(CarrierError::UnsupportedOperation)
    }
    fn submit(&mut self, value: &SealedSubmission, _: u64) -> Result<CarrierReceipt, CarrierError> {
        assert!(
            value == &submission(3),
            "adapter receives only the exact retained submission"
        );
        self.observe(ExternalCallKind::Submit);
        self.submit_result
    }
    fn receive(&mut self, _: usize, _: u64) -> Result<Vec<SealedSubmission>, CarrierError> {
        Err(CarrierError::UnsupportedOperation)
    }
    fn query_reconcile(
        &mut self,
        id: DurableOperationId,
        _: u64,
    ) -> Result<Reconciliation, CarrierError> {
        assert_eq!(id, operation(1));
        self.observe(ExternalCallKind::Reconcile);
        self.query_result
    }
    fn ack_delete(&mut self, _: AckDeleteRequest) -> Result<bool, CarrierError> {
        Err(CarrierError::UnsupportedOperation)
    }
    fn cancel(&mut self, id: DurableOperationId) -> Result<CancelOutcome, CarrierError> {
        assert_eq!(id, operation(1));
        self.observe(ExternalCallKind::Cancel);
        self.cancel_result
    }
    fn health(&self) -> CarrierHealth {
        CarrierHealth::Ready
    }
    fn close(&mut self) -> Result<(), CarrierError> {
        Ok(())
    }
}

type Host = CarrierHostV1<Adapter, Journal>;

fn host(journal: &Journal) -> Host {
    CarrierHostV1::new(Adapter::new(journal), journal.clone())
}

fn refused_retry(host: &mut Host, cancellation: bool) {
    assert_eq!(
        host.handle(submit()),
        Ok(HostResponseV1::Submit(SubmitDispatch::ReconcileRequired))
    );
    if cancellation {
        assert_eq!(
            host.handle(cancel()),
            Err(HostError::Carrier(CarrierError::Ambiguous))
        );
    }
}

#[test]
fn success_requires_intent_claim_call_and_completion_then_exact_retry_is_cached() {
    let journal = Journal::new(1);
    let mut host = host(&journal);
    assert_eq!(
        host.handle(submit()),
        Ok(HostResponseV1::Submit(SubmitDispatch::Submitted(receipt(
            1,
            CarrierEvidence::Accepted
        ))))
    );
    assert_eq!(
        journal.store.borrow().events,
        ["intent", "claim", "adapter", "finish"]
    );
    assert_eq!(
        host.handle(submit()),
        Ok(HostResponseV1::Submit(SubmitDispatch::AlreadyKnown(
            Reconciliation::Accepted(receipt(1, CarrierEvidence::Accepted))
        )))
    );
    assert_eq!(host.adapter().calls.borrow().len(), 1);
}

#[test]
fn preclaim_failures_never_dispatch_including_commit_then_error() {
    for cancellation in [false, true] {
        for fault in [Fault::Before, Fault::After] {
            let mut journal = Journal::new(1);
            journal.seed(PersistedIntentState::ExistingReady);
            journal.store.borrow_mut().begin_fault = fault;
            let mut host = host(&journal);
            let request = if cancellation { cancel() } else { submit() };
            assert_eq!(
                host.handle(request),
                Err(HostError::Journal(JournalError::SecureBackendUnavailable))
            );
            assert!(host.adapter().calls.borrow().is_empty());
            if matches!(fault, Fault::After) {
                refused_retry(&mut host, cancellation);
                assert!(host.adapter().calls.borrow().is_empty());
            } else {
                assert_eq!(journal.state(), PersistedIntentState::ExistingReady);
            }
        }
    }
}

#[test]
fn failed_intent_persistence_never_claims_or_calls() {
    let journal = Journal::new(1);
    journal.store.borrow_mut().intent_error = true;
    let mut host = host(&journal);
    assert_eq!(
        host.handle(submit()),
        Err(HostError::Journal(JournalError::SecureBackendUnavailable))
    );
    assert_eq!(journal.store.borrow().begin_calls, 0);
    assert!(host.adapter().calls.borrow().is_empty());
}

#[test]
fn failed_submit_completion_blocks_immediate_and_reconstructed_host_retry() {
    for response in [
        Ok(receipt(1, CarrierEvidence::Accepted)),
        Err(CarrierError::Ambiguous),
    ] {
        let journal = Journal::new(1);
        journal.store.borrow_mut().finish_fault = Fault::Before;
        let mut adapter = Adapter::new(&journal);
        adapter.submit_result = response;
        let mut first = CarrierHostV1::new(adapter, journal.clone());
        assert_eq!(
            first.handle(submit()),
            Err(HostError::AmbiguousAfterExternalCall)
        );
        refused_retry(&mut first, false);
        assert_eq!(first.adapter().calls.borrow().len(), 1);
        drop(first);
        let restarted = journal.restart();
        let mut second = host(&restarted);
        refused_retry(&mut second, false);
        assert!(second.adapter().calls.borrow().is_empty());
    }
}

#[test]
fn typed_submit_failure_is_rejected_only_after_its_matching_completion() {
    for fault in [Fault::None, Fault::Before, Fault::After] {
        let journal = Journal::new(1);
        journal.store.borrow_mut().finish_fault = fault;
        let mut adapter = Adapter::new(&journal);
        adapter.submit_result = Err(CarrierError::UnsupportedOperation);
        let mut host = CarrierHostV1::new(adapter, journal.clone());
        assert_eq!(
            host.handle(submit()),
            Err(if matches!(fault, Fault::None) {
                HostError::Carrier(CarrierError::UnsupportedOperation)
            } else {
                HostError::AmbiguousAfterExternalCall
            })
        );
        if matches!(fault, Fault::Before) {
            assert_eq!(journal.state(), PersistedIntentState::ReconcileRequired);
            refused_retry(&mut host, false);
        } else {
            assert_eq!(
                journal.state(),
                PersistedIntentState::Definitive(Reconciliation::Rejected)
            );
            assert_eq!(
                host.handle(submit()),
                Ok(HostResponseV1::Submit(SubmitDispatch::AlreadyKnown(
                    Reconciliation::Rejected
                )))
            );
        }
        assert!(!journal.store.borrow().records[&operation(1)].active);
        assert_eq!(*host.adapter().calls.borrow(), [ExternalCallKind::Submit]);
    }
}

#[test]
fn failed_cancel_completion_does_not_restore_cached_submission_success() {
    for response in [Ok(CancelOutcome::Cancelled), Err(CarrierError::Ambiguous)] {
        let mut journal = Journal::new(1);
        journal.seed(PersistedIntentState::Definitive(Reconciliation::Accepted(
            receipt(1, CarrierEvidence::Accepted),
        )));
        journal.store.borrow_mut().finish_fault = Fault::Before;
        let mut adapter = Adapter::new(&journal);
        adapter.cancel_result = response;
        let mut first = CarrierHostV1::new(adapter, journal.clone());
        assert_eq!(
            first.handle(cancel()),
            Err(HostError::AmbiguousAfterExternalCall)
        );
        refused_retry(&mut first, true);
        assert_eq!(first.adapter().calls.borrow().len(), 1);
        drop(first);
        let restarted = journal.restart();
        let mut second = host(&restarted);
        refused_retry(&mut second, true);
        assert!(second.adapter().calls.borrow().is_empty());
        assert_eq!(
            second.handle(query()),
            Ok(HostResponseV1::Reconciliation(Reconciliation::Unknown))
        );
        assert_eq!(
            *second.adapter().calls.borrow(),
            [ExternalCallKind::Reconcile]
        );
        assert_eq!(
            restarted.state(),
            PersistedIntentState::CancellationReconcileRequired
        );
    }
}

#[test]
fn durable_completion_followed_by_error_is_recovered_without_second_call() {
    for cancellation in [false, true] {
        let mut journal = Journal::new(1);
        journal.seed(PersistedIntentState::ExistingReady);
        journal.store.borrow_mut().finish_fault = Fault::After;
        let mut first = host(&journal);
        assert_eq!(
            first.handle(if cancellation { cancel() } else { submit() }),
            Err(HostError::AmbiguousAfterExternalCall)
        );
        drop(first);
        let restarted = journal.restart();
        let mut second = host(&restarted);
        if cancellation {
            assert_eq!(
                second.handle(cancel()),
                Ok(HostResponseV1::Cancelled(CancelOutcome::AlreadyCancelled))
            );
        } else {
            assert!(matches!(
                second.handle(submit()),
                Ok(HostResponseV1::Submit(SubmitDispatch::AlreadyKnown(
                    Reconciliation::Accepted(_)
                )))
            ));
        }
        assert!(second.adapter().calls.borrow().is_empty());
    }
}

#[test]
fn simulated_owner_loss_before_and_after_adapter_retains_the_claim() {
    for cancellation in [false, true] {
        for after_call in [false, true] {
            let mut journal = Journal::new(1);
            journal.seed(PersistedIntentState::ExistingReady);
            if after_call {
                let mut adapter = Adapter::new(&journal);
                adapter.stop_at_call = true;
                let calls = Rc::clone(&adapter.calls);
                let mut first = CarrierHostV1::new(adapter, journal.clone());
                assert!(
                    catch_unwind(AssertUnwindSafe(|| first.handle(if cancellation {
                        cancel()
                    } else {
                        submit()
                    })))
                    .is_err()
                );
                assert_eq!(calls.borrow().len(), 1);
                drop(first);
            } else {
                let (_, snapshot) = journal
                    .load_intent_state(operation(1))
                    .unwrap()
                    .unwrap()
                    .into_parts();
                let kind = if cancellation {
                    ExternalCallKind::Cancel
                } else {
                    ExternalCallKind::Submit
                };
                let _lost_token = journal
                    .begin_external_call(operation(1), snapshot, kind)
                    .unwrap();
                assert!(!journal.store.borrow().events.contains(&"adapter"));
            }
            let restarted = journal.restart();
            let mut second = host(&restarted);
            refused_retry(&mut second, cancellation);
            assert!(second.adapter().calls.borrow().is_empty());
        }
    }
}

#[test]
fn competing_observations_and_foreign_store_cannot_claim_twice() {
    let mut first = Journal::new(1);
    first.seed(PersistedIntentState::ExistingReady);
    let mut second = first.clone();
    let (_, a) = first
        .load_intent_state(operation(1))
        .unwrap()
        .unwrap()
        .into_parts();
    let (_, b) = second
        .load_intent_state(operation(1))
        .unwrap()
        .unwrap()
        .into_parts();
    let _token = first
        .begin_external_call(operation(1), a, ExternalCallKind::Submit)
        .unwrap();
    assert!(matches!(
        second.begin_external_call(operation(1), b, ExternalCallKind::Submit),
        Err(JournalError::StaleWriter)
    ));
    let (_, active_snapshot) = second
        .load_intent_state(operation(1))
        .unwrap()
        .unwrap()
        .into_parts();
    assert!(matches!(
        second.begin_external_call(operation(1), active_snapshot, ExternalCallKind::Reconcile),
        Err(JournalError::StaleWriter)
    ));
    let mut other = Journal::new(2);
    other.seed(PersistedIntentState::ExistingReady);
    let (_, foreign) = other
        .load_intent_state(operation(1))
        .unwrap()
        .unwrap()
        .into_parts();
    assert!(matches!(
        second.begin_external_call(operation(1), foreign, ExternalCallKind::Submit),
        Err(JournalError::StaleWriter)
    ));
    assert_eq!(first.state(), PersistedIntentState::ReconcileRequired);
}

#[test]
fn stale_writer_completion_and_replayed_token_cannot_overwrite_newer_result() {
    let mut old = Journal::new(1);
    old.seed(PersistedIntentState::ExistingReady);
    let (_, snapshot) = old
        .load_intent_state(operation(1))
        .unwrap()
        .unwrap()
        .into_parts();
    let token = old
        .begin_external_call(operation(1), snapshot, ExternalCallKind::Submit)
        .unwrap();
    let mut current = old.restart();
    let (_, snapshot) = current
        .load_intent_state(operation(1))
        .unwrap()
        .unwrap()
        .into_parts();
    let current_token = current
        .begin_external_call(operation(1), snapshot, ExternalCallKind::Reconcile)
        .unwrap();
    let replay = current_token.clone();
    current
        .persist_attempt_state(
            current_token,
            PersistedAttemptState::Definitive(Reconciliation::Cancelled),
        )
        .unwrap();
    assert_eq!(
        old.persist_attempt_state(
            token,
            PersistedAttemptState::Definitive(Reconciliation::Accepted(receipt(
                1,
                CarrierEvidence::Accepted
            )))
        ),
        Err(JournalError::StaleWriter)
    );
    assert_eq!(
        current.persist_attempt_state(
            replay,
            PersistedAttemptState::Definitive(Reconciliation::Rejected)
        ),
        Err(JournalError::StaleWriter)
    );
    assert_eq!(
        current.state(),
        PersistedIntentState::Definitive(Reconciliation::Cancelled)
    );
}

#[test]
fn unknown_and_pending_submission_reconciliation_do_not_allow_resubmission() {
    for result in [Reconciliation::Unknown, Reconciliation::Pending] {
        let mut journal = Journal::new(1);
        journal.seed(PersistedIntentState::ReconcileRequired);
        let mut adapter = Adapter::new(&journal);
        adapter.query_result = Ok(result);
        let mut host = CarrierHostV1::new(adapter, journal.clone());
        assert_eq!(
            host.handle(query()),
            Ok(HostResponseV1::Reconciliation(result))
        );
        refused_retry(&mut host, false);
        assert_eq!(
            *host.adapter().calls.borrow(),
            [ExternalCallKind::Reconcile]
        );
        assert_eq!(journal.state(), PersistedIntentState::ReconcileRequired);
    }
}

#[test]
fn same_writer_old_revisions_fail_even_when_live_state_would_admit_the_call() {
    let mut journal = Journal::new(1);
    journal.seed(PersistedIntentState::ReconcileRequired);
    let (_, snapshot) = journal
        .load_intent_state(operation(1))
        .unwrap()
        .unwrap()
        .into_parts();
    let stale_snapshot = snapshot.clone();
    let first_token = journal
        .begin_external_call(operation(1), snapshot, ExternalCallKind::Reconcile)
        .unwrap();
    let stale_token = first_token.clone();
    journal
        .persist_attempt_state(first_token, PersistedAttemptState::Ambiguous)
        .unwrap();
    assert!(!journal.store.borrow().records[&operation(1)].active);
    assert_eq!(journal.state(), PersistedIntentState::ReconcileRequired);
    // Same store, operation, writer and admissible state: only revision differs.
    assert!(matches!(
        journal.begin_external_call(operation(1), stale_snapshot, ExternalCallKind::Reconcile),
        Err(JournalError::StaleWriter)
    ));
    let (_, current_snapshot) = journal
        .load_intent_state(operation(1))
        .unwrap()
        .unwrap()
        .into_parts();
    let current_token = journal
        .begin_external_call(operation(1), current_snapshot, ExternalCallKind::Reconcile)
        .unwrap();
    assert!(journal.store.borrow().records[&operation(1)].active);
    assert_eq!(stale_token.snapshot.writer, current_token.snapshot.writer);
    assert_ne!(
        stale_token.snapshot.revision,
        current_token.snapshot.revision
    );
    assert_eq!(
        journal.persist_attempt_state(
            stale_token,
            PersistedAttemptState::Definitive(Reconciliation::Rejected)
        ),
        Err(JournalError::StaleWriter)
    );
    assert!(journal.store.borrow().records[&operation(1)].active);
    journal
        .persist_attempt_state(
            current_token,
            PersistedAttemptState::Definitive(Reconciliation::Cancelled),
        )
        .unwrap();
    assert_eq!(
        journal.state(),
        PersistedIntentState::Definitive(Reconciliation::Cancelled)
    );
}

#[test]
fn weak_cancellation_reconciliation_preserves_uncertainty_and_blocks_retries() {
    for result in [
        Reconciliation::Unknown,
        Reconciliation::Pending,
        Reconciliation::Accepted(receipt(1, CarrierEvidence::Accepted)),
        Reconciliation::Stored(receipt(1, CarrierEvidence::Stored)),
        Reconciliation::Rejected,
        Reconciliation::Expired,
    ] {
        let mut journal = Journal::new(1);
        journal.seed(PersistedIntentState::CancellationReconcileRequired);
        let mut adapter = Adapter::new(&journal);
        adapter.query_result = Ok(result);
        let mut host = CarrierHostV1::new(adapter, journal.clone());
        assert_eq!(
            host.handle(query()),
            Ok(HostResponseV1::Reconciliation(Reconciliation::Unknown))
        );
        refused_retry(&mut host, true);
        assert_eq!(
            *host.adapter().calls.borrow(),
            [ExternalCallKind::Reconcile]
        );
        assert_eq!(
            journal.state(),
            PersistedIntentState::CancellationReconcileRequired
        );
    }
}

#[test]
fn strong_cancellation_reconciliation_resolves_and_terminal_cancel_is_cached() {
    for (result, outcome) in [
        (Reconciliation::Cancelled, CancelOutcome::AlreadyCancelled),
        (
            Reconciliation::CancellationTooLate,
            CancelOutcome::TooLateIrreversible,
        ),
        (
            Reconciliation::Irreversible(receipt(1, CarrierEvidence::Irreversible)),
            CancelOutcome::TooLateIrreversible,
        ),
    ] {
        let mut journal = Journal::new(1);
        journal.seed(PersistedIntentState::CancellationReconcileRequired);
        let mut adapter = Adapter::new(&journal);
        adapter.query_result = Ok(result);
        let mut host = CarrierHostV1::new(adapter, journal.clone());
        assert_eq!(
            host.handle(query()),
            Ok(HostResponseV1::Reconciliation(result))
        );
        assert_eq!(
            host.handle(cancel()),
            Ok(HostResponseV1::Cancelled(outcome))
        );
        assert_eq!(
            host.handle(query()),
            Ok(HostResponseV1::Reconciliation(result))
        );
        assert_eq!(
            *host.adapter().calls.borrow(),
            [ExternalCallKind::Reconcile]
        );
        assert_eq!(journal.state(), PersistedIntentState::Definitive(result));
    }
}

#[test]
fn all_terminal_cancellations_use_local_result_without_external_claim() {
    for (result, outcome) in [
        (Reconciliation::Cancelled, CancelOutcome::AlreadyCancelled),
        (
            Reconciliation::CancellationTooLate,
            CancelOutcome::TooLateIrreversible,
        ),
        (
            Reconciliation::Irreversible(receipt(1, CarrierEvidence::Irreversible)),
            CancelOutcome::TooLateIrreversible,
        ),
        (Reconciliation::Rejected, CancelOutcome::Unknown),
        (Reconciliation::Expired, CancelOutcome::Unknown),
    ] {
        let mut journal = Journal::new(1);
        journal.seed(PersistedIntentState::Definitive(result));
        let mut host = host(&journal);
        assert_eq!(
            host.handle(cancel()),
            Ok(HostResponseV1::Cancelled(outcome))
        );
        assert!(host.adapter().calls.borrow().is_empty());
        assert_eq!(journal.store.borrow().begin_calls, 0);
    }
}

#[test]
fn wrong_submit_receipt_operation_is_not_published_and_leaves_retry_fenced() {
    let journal = Journal::new(1);
    let mut adapter = Adapter::new(&journal);
    adapter.submit_result = Ok(receipt(2, CarrierEvidence::Accepted));
    let mut host = CarrierHostV1::new(adapter, journal.clone());
    assert_eq!(
        host.handle(submit()),
        Err(HostError::Carrier(CarrierError::InvariantViolation))
    );
    // The host rejects the receipt and completes only Ambiguous. Passing the
    // invalid result to the model instead would fail completion and return
    // AmbiguousAfterExternalCall, not the bounded carrier validation error.
    assert!(!journal.store.borrow().records[&operation(1)].active);
    assert_eq!(journal.store.borrow().events.last(), Some(&"finish"));
    refused_retry(&mut host, false);
    assert_eq!(host.adapter().calls.borrow().len(), 1);
    assert_eq!(journal.state(), PersistedIntentState::ReconcileRequired);
}

#[test]
fn mismatched_reconciliation_receipts_cannot_clear_either_fence() {
    for cancellation in [false, true] {
        for result in [
            Reconciliation::Accepted(receipt(2, CarrierEvidence::Accepted)),
            Reconciliation::Stored(receipt(1, CarrierEvidence::Accepted)),
            Reconciliation::Irreversible(receipt(1, CarrierEvidence::Stored)),
        ] {
            let mut journal = Journal::new(1);
            let state = if cancellation {
                PersistedIntentState::CancellationReconcileRequired
            } else {
                PersistedIntentState::ReconcileRequired
            };
            journal.seed(state);
            let mut adapter = Adapter::new(&journal);
            adapter.query_result = Ok(result);
            let mut host = CarrierHostV1::new(adapter, journal.clone());
            assert_eq!(
                host.handle(query()),
                Err(HostError::Carrier(CarrierError::InvariantViolation))
            );
            assert!(!journal.store.borrow().records[&operation(1)].active);
            assert_eq!(journal.store.borrow().events.last(), Some(&"finish"));
            refused_retry(&mut host, cancellation);
            assert_eq!(host.adapter().calls.borrow().len(), 1);
            assert_eq!(journal.state(), state);
        }
    }
}

#[test]
fn invalid_definitive_unknown_or_pending_is_rejected_before_claim_or_adapter() {
    for result in [Reconciliation::Unknown, Reconciliation::Pending] {
        for request in [submit(), cancel(), query()] {
            let mut journal = Journal::new(1);
            journal.seed(PersistedIntentState::Definitive(result));
            let mut host = host(&journal);
            assert!(host.handle(request).is_err());
            assert!(host.adapter().calls.borrow().is_empty());
            assert_eq!(journal.store.borrow().begin_calls, 0);
        }
    }
}

#[test]
fn invalid_cached_receipt_operation_or_evidence_is_never_published_or_dispatched() {
    for result in [
        Reconciliation::Accepted(receipt(2, CarrierEvidence::Accepted)),
        Reconciliation::Stored(receipt(2, CarrierEvidence::Stored)),
        Reconciliation::Irreversible(receipt(2, CarrierEvidence::Irreversible)),
        Reconciliation::Accepted(receipt(1, CarrierEvidence::Stored)),
        Reconciliation::Stored(receipt(1, CarrierEvidence::Irreversible)),
        Reconciliation::Irreversible(receipt(1, CarrierEvidence::Accepted)),
    ] {
        for request in [submit(), cancel(), query()] {
            let mut journal = Journal::new(1);
            journal.seed(PersistedIntentState::Definitive(result));
            let mut host = host(&journal);
            assert_eq!(
                host.handle(request),
                Err(HostError::Journal(JournalError::InvariantViolation))
            );
            assert!(host.adapter().calls.borrow().is_empty());
            assert_eq!(journal.store.borrow().begin_calls, 0);
            assert_eq!(journal.state(), PersistedIntentState::Definitive(result));
        }
    }
}

#[test]
fn changed_submission_fails_before_claim_and_snapshot_debug_is_redacted() {
    let mut journal = Journal::new(1);
    journal.seed(PersistedIntentState::ExistingReady);
    let mut host = host(&journal);
    assert_eq!(
        host.handle(HostRequestV1::Submit {
            submission: submission(4),
            now_ms: 1
        }),
        Err(HostError::Journal(JournalError::OperationCollision))
    );
    assert!(host.adapter().calls.borrow().is_empty());
    assert_eq!(journal.store.borrow().begin_calls, 0);
    let snapshot = JournalIntentSnapshot::new(
        PersistedIntentState::ReconcileRequired,
        "private-snapshot-canary",
    );
    let rendered = format!("{snapshot:?}");
    assert!(rendered.contains("[REDACTED]"));
    assert!(!rendered.contains("private-snapshot-canary"));
    assert!(rendered.len() < 160);
    let wrapped = journal.load_intent_state(operation(1)).unwrap().unwrap();
    assert!(format!("{wrapped:?}").contains("[REDACTED]"));
}

#[test]
fn query_preclaim_failure_never_reaches_adapter_or_clears_cancellation() {
    for cancellation in [false, true] {
        for fault in [Fault::Before, Fault::After] {
            let mut journal = Journal::new(1);
            let state = if cancellation {
                PersistedIntentState::CancellationReconcileRequired
            } else {
                PersistedIntentState::ReconcileRequired
            };
            journal.seed(state);
            journal.store.borrow_mut().begin_fault = fault;
            let mut host = host(&journal);
            assert_eq!(
                host.handle(query()),
                Err(HostError::Journal(JournalError::SecureBackendUnavailable))
            );
            refused_retry(&mut host, cancellation);
            assert!(host.adapter().calls.borrow().is_empty());
            assert_eq!(journal.state(), state);
        }
    }
}

#[test]
fn query_errors_and_failed_completion_preserve_both_uncertainty_kinds() {
    for cancellation in [false, true] {
        for postwrite_failure in [false, true] {
            let mut journal = Journal::new(1);
            let state = if cancellation {
                PersistedIntentState::CancellationReconcileRequired
            } else {
                PersistedIntentState::ReconcileRequired
            };
            journal.seed(state);
            let mut adapter = Adapter::new(&journal);
            let expected = if postwrite_failure {
                journal.store.borrow_mut().finish_fault = Fault::Before;
                adapter.query_result = Ok(Reconciliation::Cancelled);
                HostError::AmbiguousAfterExternalCall
            } else {
                adapter.query_result = Err(CarrierError::UnsupportedOperation);
                HostError::Carrier(CarrierError::UnsupportedOperation)
            };
            let mut first = CarrierHostV1::new(adapter, journal.clone());
            assert_eq!(first.handle(query()), Err(expected));
            refused_retry(&mut first, cancellation);
            assert_eq!(
                *first.adapter().calls.borrow(),
                [ExternalCallKind::Reconcile]
            );
            assert_eq!(journal.state(), state);
            drop(first);
            let restarted = journal.restart();
            let mut second = host(&restarted);
            refused_retry(&mut second, cancellation);
            assert!(second.adapter().calls.borrow().is_empty());
        }
    }
}

#[test]
fn typed_cancel_errors_preserve_the_pre_call_fence() {
    for error in [CarrierError::Ambiguous, CarrierError::UnsupportedOperation] {
        let mut journal = Journal::new(1);
        journal.seed(PersistedIntentState::Definitive(Reconciliation::Stored(
            receipt(1, CarrierEvidence::Stored),
        )));
        let mut adapter = Adapter::new(&journal);
        adapter.cancel_result = Err(error);
        let mut host = CarrierHostV1::new(adapter, journal.clone());
        assert_eq!(host.handle(cancel()), Err(HostError::Carrier(error)));
        refused_retry(&mut host, true);
        assert_eq!(*host.adapter().calls.borrow(), [ExternalCallKind::Cancel]);
        assert_eq!(
            journal.state(),
            PersistedIntentState::CancellationReconcileRequired
        );
        assert!(!journal.store.borrow().records[&operation(1)].active);
        assert_eq!(
            host.handle(query()),
            Ok(HostResponseV1::Reconciliation(Reconciliation::Unknown))
        );
        assert_eq!(
            *host.adapter().calls.borrow(),
            [ExternalCallKind::Cancel, ExternalCallKind::Reconcile]
        );
    }
}

#[test]
fn malformed_results_and_external_errors_still_attempt_ambiguous_completion() {
    for case in 0..4 {
        for fail_completion in [false, true] {
            let mut journal = Journal::new(1);
            let state = if case == 3 {
                PersistedIntentState::CancellationReconcileRequired
            } else {
                PersistedIntentState::ReconcileRequired
            };
            if case != 0 {
                journal.seed(if case == 3 {
                    PersistedIntentState::ExistingReady
                } else {
                    state
                });
            }
            let mut adapter = Adapter::new(&journal);
            adapter.submit_result = Ok(receipt(2, CarrierEvidence::Accepted));
            adapter.query_result = if case == 1 {
                Ok(Reconciliation::Stored(receipt(
                    1,
                    CarrierEvidence::Accepted,
                )))
            } else {
                Err(CarrierError::UnsupportedOperation)
            };
            adapter.cancel_result = Err(CarrierError::UnsupportedOperation);
            if fail_completion {
                journal.store.borrow_mut().finish_fault = Fault::Before;
            }
            let mut host = CarrierHostV1::new(adapter, journal.clone());
            let request = match case {
                0 => submit(),
                3 => cancel(),
                _ => query(),
            };
            let expected = if fail_completion {
                HostError::AmbiguousAfterExternalCall
            } else if case < 2 {
                HostError::Carrier(CarrierError::InvariantViolation)
            } else {
                HostError::Carrier(CarrierError::UnsupportedOperation)
            };
            assert_eq!(host.handle(request), Err(expected));
            assert_eq!(journal.state(), state);
            assert!(!journal.store.borrow().records[&operation(1)].active);
            refused_retry(&mut host, case == 3);
            assert_eq!(host.adapter().calls.borrow().len(), 1);
            // The explicit ambiguous completion releases only the live model
            // reservation, permitting a query without any submit/cancel retry.
            let (mut adapter, backend) = host.into_parts();
            adapter.query_result = Ok(Reconciliation::Unknown);
            let mut resumed = CarrierHostV1::new(adapter, backend);
            assert_eq!(
                resumed.handle(query()),
                Ok(HostResponseV1::Reconciliation(Reconciliation::Unknown))
            );
            assert_eq!(journal.state(), state);
        }
    }
}

#[test]
fn foreign_completion_and_wrong_operation_snapshot_are_refused() {
    let mut local = Journal::new(1);
    let mut foreign = Journal::new(2);
    local.seed(PersistedIntentState::ExistingReady);
    foreign.seed(PersistedIntentState::ExistingReady);
    let (_, mut wrong_operation) = local
        .load_intent_state(operation(1))
        .unwrap()
        .unwrap()
        .into_parts();
    wrong_operation.operation = operation(2);
    assert!(matches!(
        local.begin_external_call(operation(1), wrong_operation, ExternalCallKind::Submit),
        Err(JournalError::StaleWriter)
    ));
    let (_, foreign_snapshot) = foreign
        .load_intent_state(operation(1))
        .unwrap()
        .unwrap()
        .into_parts();
    assert_eq!(foreign_snapshot.writer, local.writer);
    assert_eq!(foreign_snapshot.revision, local.store.borrow().revision);
    assert!(matches!(
        local.begin_external_call(operation(1), foreign_snapshot, ExternalCallKind::Submit),
        Err(JournalError::StaleWriter)
    ));
    assert_eq!(local.state(), PersistedIntentState::ExistingReady);
    let (_, snapshot) = local
        .load_intent_state(operation(1))
        .unwrap()
        .unwrap()
        .into_parts();
    let local_token = local
        .begin_external_call(operation(1), snapshot, ExternalCallKind::Submit)
        .unwrap();
    let (_, snapshot) = foreign
        .load_intent_state(operation(1))
        .unwrap()
        .unwrap()
        .into_parts();
    let foreign_token = foreign
        .begin_external_call(operation(1), snapshot, ExternalCallKind::Submit)
        .unwrap();
    assert_eq!(
        local_token.snapshot.revision,
        foreign_token.snapshot.revision
    );
    assert_eq!(local_token.snapshot.writer, foreign_token.snapshot.writer);
    assert_eq!(
        local.persist_attempt_state(
            foreign_token,
            PersistedAttemptState::Definitive(Reconciliation::Cancelled)
        ),
        Err(JournalError::StaleWriter)
    );
    assert_eq!(local.state(), PersistedIntentState::ReconcileRequired);
    local
        .persist_attempt_state(
            local_token,
            PersistedAttemptState::Definitive(Reconciliation::Accepted(receipt(
                1,
                CarrierEvidence::Accepted,
            ))),
        )
        .unwrap();
}
