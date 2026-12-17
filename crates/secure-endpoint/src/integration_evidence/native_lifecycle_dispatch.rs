//! Fixed retained-source queue seam; no raw carrier bytes or caller proxy.

use super::super::{CatalogueRead, SnapshotQuery};
use super::{
    Binding, Command, NativeLifecycleControllerV1, NativeLifecycleErrorV1,
    NativeRecoveredLifecycleControllerV1, Response, Session,
};
use crate::integration_evidence::owned_dm::QueuedOwnedDm;
use crate::integration_evidence::owned_incoming_ack::QueuedOwnedIncomingAck;
use crate::integration_evidence::{
    ManagedCarrierProxyV1, OwnedCarrierIntentV1, OwnedCarrierStateV1, OwnedDmRequestV1,
    OwnedIncomingAckRequestV1,
};
use wobbegong_carrier_api::DurableOperationId;
use wobbegong_secure_repository::CarrierCallKind;

// The private enum only selects original authenticated sources. It cannot carry
// a later attempt, caller-supplied envelope, journal claim, key or arbitrary call.
enum Source {
    RestoredDm(DurableOperationId),
    Dm {
        request: Box<QueuedOwnedDm>,
        operation: DurableOperationId,
    },
    IncomingAck(Box<QueuedOwnedIncomingAck>),
}

pub(in super::super) struct QueuedDispatch {
    source: Source,
    action: Action,
    now_ms: u64,
}

#[derive(Clone, Copy)]
enum Action {
    AutomaticDispatch,
    Dispatch(CarrierCallKind),
    ExportFile,
    ExportPackage,
    PreparePackage,
}

impl QueuedDispatch {
    pub(in super::super) fn due_restored_dm(operation: DurableOperationId, now_ms: u64) -> Self {
        Self {
            source: Source::RestoredDm(operation),
            action: Action::AutomaticDispatch,
            now_ms,
        }
    }

    pub(in super::super) fn restored_dm(
        operation: DurableOperationId,
        kind: CarrierCallKind,
        now_ms: u64,
    ) -> Self {
        Self {
            source: Source::RestoredDm(operation),
            action: Action::Dispatch(kind),
            now_ms,
        }
    }

    fn dm(
        request: &OwnedDmRequestV1<'_>,
        operation: DurableOperationId,
        action: Action,
        now_ms: u64,
    ) -> Self {
        Self {
            source: Source::Dm {
                request: Box::new(QueuedOwnedDm::copy_request(request)),
                operation,
            },
            action,
            now_ms,
        }
    }

    fn ack(request: &OwnedIncomingAckRequestV1<'_>, action: Action, now_ms: u64) -> Self {
        Self {
            source: Source::IncomingAck(Box::new(QueuedOwnedIncomingAck::copy_request(request))),
            action,
            now_ms,
        }
    }
}

impl Binding {
    pub(in super::super) async fn dispatch(
        &mut self,
        session: &mut Session,
        request: QueuedDispatch,
    ) -> Result<Response, NativeLifecycleErrorV1> {
        let proxy = self
            .proxy
            .as_mut()
            .ok_or(NativeLifecycleErrorV1::NotReady)?;
        if proxy.is_terminal() {
            return Err(NativeLifecycleErrorV1::NotReady);
        }
        let result = match &request.source {
            Source::RestoredDm(operation) => {
                invoke(
                    session,
                    &OwnedCarrierIntentV1::RestoredDm {
                        operation: *operation,
                    },
                    request.action,
                    proxy,
                    request.now_ms,
                )
                .await
            }
            Source::Dm {
                request: source,
                operation,
            } => {
                let source = source.borrow();
                invoke(
                    session,
                    &OwnedCarrierIntentV1::Dm {
                        request: &source,
                        operation: *operation,
                    },
                    request.action,
                    proxy,
                    request.now_ms,
                )
                .await
            }
            Source::IncomingAck(source) => {
                let source = source.borrow();
                invoke(
                    session,
                    &OwnedCarrierIntentV1::IncomingAck(&source),
                    request.action,
                    proxy,
                    request.now_ms,
                )
                .await
            }
        };
        // A final valid reply may close its worker, or return an unresolved
        // InFlight observation. Preserve that native result; do not convert
        // cleanup into completion/retry authority or silently replace a worker.
        if proxy.is_terminal() {
            self.revoke();
        }
        result
    }
}

async fn invoke(
    session: &mut Session,
    intent: &OwnedCarrierIntentV1<'_>,
    action: Action,
    proxy: &mut ManagedCarrierProxyV1,
    now_ms: u64,
) -> Result<Response, NativeLifecycleErrorV1> {
    if matches!(action, Action::PreparePackage) {
        let prepared = match session {
            Session::First(owner) => {
                Box::pin(owner.prepare_retained_file_package_intent_v1(intent, proxy, now_ms))
                    .await
                    .map_err(NativeLifecycleErrorV1::Session)
            }
            Session::Recovered(owner) => {
                Box::pin(owner.prepare_retained_file_package_intent_v1(intent, proxy, now_ms))
                    .await
                    .map_err(NativeLifecycleErrorV1::RecoveredSession)
            }
        }?;
        return Ok(Response::PreparedFileExport(Box::new(prepared)));
    }
    if matches!(action, Action::ExportPackage) {
        let package = match session {
            Session::First(owner) => {
                Box::pin(owner.export_retained_file_package_v1(intent, proxy, now_ms))
                    .await
                    .map_err(NativeLifecycleErrorV1::Session)
            }
            Session::Recovered(owner) => {
                Box::pin(owner.export_retained_file_package_v1(intent, proxy, now_ms))
                    .await
                    .map_err(NativeLifecycleErrorV1::RecoveredSession)
            }
        }?;
        return Ok(Response::FilePackageExported(Box::new(package)));
    }
    if matches!(action, Action::ExportFile) {
        let submission = match session {
            Session::First(owner) => Box::pin(owner.export_retained_file_v1(intent, proxy, now_ms))
                .await
                .map_err(NativeLifecycleErrorV1::Session),
            Session::Recovered(owner) => {
                Box::pin(owner.export_retained_file_v1(intent, proxy, now_ms))
                    .await
                    .map_err(NativeLifecycleErrorV1::RecoveredSession)
            }
        }?;
        return Ok(Response::FileExported(Box::new(submission)));
    }
    if matches!(action, Action::AutomaticDispatch) {
        let OwnedCarrierIntentV1::RestoredDm { operation } = intent else {
            return Err(NativeLifecycleErrorV1::Stopped);
        };
        return match session {
            Session::First(owner) => {
                Box::pin(owner.dispatch_due_restored_dm_v1(*operation, proxy, now_ms))
                    .await
                    .map(Response::CarrierState)
                    .map_err(NativeLifecycleErrorV1::Session)
            }
            Session::Recovered(owner) => {
                Box::pin(owner.dispatch_due_restored_dm_v1(*operation, proxy, now_ms))
                    .await
                    .map(Response::CarrierState)
                    .map_err(NativeLifecycleErrorV1::RecoveredSession)
            }
        };
    }
    let Action::Dispatch(kind) = action else {
        return Err(NativeLifecycleErrorV1::Stopped);
    };
    match session {
        Session::First(owner) => Box::pin(owner.dispatch_retained_v1(intent, kind, proxy, now_ms))
            .await
            .map(Response::CarrierState)
            .map_err(NativeLifecycleErrorV1::Session),
        Session::Recovered(owner) => {
            Box::pin(owner.dispatch_retained_v1(intent, kind, proxy, now_ms))
                .await
                .map(Response::CarrierState)
                .map_err(NativeLifecycleErrorV1::RecoveredSession)
        }
    }
}

impl NativeLifecycleControllerV1 {
    /// Attempt one due automatic action for a retained DM under the original
    /// invocation deadline and source/owner fences. No background loop is started.
    /// Budget and backoff are persisted before a fresh carrier claim and survive
    /// cancellation; uncertainty permits reconciliation only. No idle renewal.
    /// # Errors
    /// Backoff and exhausted budgets return deferred states.
    /// Refuses absent worker/source/custody, stale
    /// lifecycle state, queue exhaustion and original-deadline failure.
    pub fn dispatch_due_restored_dm_v1(
        &self,
        operation: DurableOperationId,
        now_ms: u64,
    ) -> impl std::future::Future<Output = Result<OwnedCarrierStateV1, NativeLifecycleErrorV1>> + use<>
    {
        let captured = CatalogueRead::new(self);
        async move {
            match captured?
                .execute_snapshot(SnapshotQuery::DueRestoredDmDispatch(operation, now_ms))
                .await?
            {
                Response::CarrierState(state) => Ok(state),
                _ => Err(NativeLifecycleErrorV1::Interrupted),
            }
        }
    }

    /// Resume an original DM using its persisted operation ID and trusted time.
    /// Captures the original deadline, epoch and source at invocation; the
    /// returned future neither borrows nor keeps this controller alive. The
    /// attached worker and native custody must authenticate the source anew.
    /// No body reconstruction, implicit unlock, idle renewal or blind retry.
    /// `InFlight` remains fenced; ambiguous results require reconciliation.
    /// # Errors
    /// Missing worker/source, stale or lost owner/profile, queue exhaustion,
    /// failed custody, cancellation or an expired original deadline refuses.
    pub fn dispatch_restored_dm_v1(
        &self,
        operation: DurableOperationId,
        kind: CarrierCallKind,
        now_ms: u64,
    ) -> impl std::future::Future<Output = Result<OwnedCarrierStateV1, NativeLifecycleErrorV1>> + use<>
    {
        let captured = CatalogueRead::new(self);
        async move {
            match captured?
                .execute_snapshot(SnapshotQuery::RestoredDmDispatch(operation, kind, now_ms))
                .await?
            {
                Response::CarrierState(state) => Ok(state),
                _ => Err(NativeLifecycleErrorV1::Interrupted),
            }
        }
    }

    /// Commits one exact package for an eligible authenticated original DM.
    /// Requires original managed-worker comparison and fresh scoped native
    /// source/route authentication. Repeated preparation retains the exact first
    /// package and commit; a conflicting context refuses without replacement.
    /// No file write, dispatch, ratchet advance, idle renewal or implicit unlock.
    /// A cancelled/late reply can follow a committed intent: explicitly reopen
    /// and inspect it instead of generating new encryption or assuming rollback.
    /// # Errors
    /// Refuses missing/substituted source/worker, expiry, exhausted retention,
    /// conflict, custody/entropy/commit failure or stale lifecycle publication.
    pub async fn prepare_retained_file_package_dm_v1(
        &self,
        request: &OwnedDmRequestV1<'_>,
        operation: DurableOperationId,
        now_ms: u64,
    ) -> Result<crate::integration_evidence::PreparedFileExportV1, NativeLifecycleErrorV1> {
        self.prepare_package_queued(QueuedDispatch::dm(
            request,
            operation,
            Action::PreparePackage,
            now_ms,
        ))
        .await
    }
    /// Commits the exact package for an eligible retained incoming ACK.
    /// Same immutable retention and cancellation contract as DM preparation;
    /// no new ACK, acknowledgement credit or file/delivery proof is created.
    /// # Errors
    /// Refuses ineligible/changed input, missing worker, custody or commit failure.
    pub async fn prepare_retained_file_package_incoming_ack_v1(
        &self,
        request: &OwnedIncomingAckRequestV1<'_>,
        now_ms: u64,
    ) -> Result<crate::integration_evidence::PreparedFileExportV1, NativeLifecycleErrorV1> {
        self.prepare_package_queued(QueuedDispatch::ack(request, Action::PreparePackage, now_ms))
            .await
    }
    async fn prepare_package_queued(
        &self,
        request: QueuedDispatch,
    ) -> Result<crate::integration_evidence::PreparedFileExportV1, NativeLifecycleErrorV1> {
        match self.request(Command::DispatchCarrier(request)).await? {
            Response::PreparedFileExport(prepared) => Ok(*prepared),
            _ => Err(NativeLifecycleErrorV1::Stopped),
        }
    }
    /// Wraps one eligible retained original DM in a fresh encrypted file package.
    /// Requires exact authenticated source/worker comparison, then fresh native
    /// source and recipient-route checks. No new message, dispatch, repository
    /// commit, file write, delivery credit, implicit unlock or idle renewal.
    /// Retain the returned exact package for file-publication reconciliation;
    /// repeating this operation creates fresh outer encryption, not an exact
    /// file retry. It does not yet persist package export intent across a crash.
    /// # Errors
    /// Refuses missing/stale sources or worker output, ambiguous route selection,
    /// expiry, custody/entropy failure and cancelled/late lifecycle publication.
    pub async fn export_retained_file_package_dm_v1(
        &self,
        request: &OwnedDmRequestV1<'_>,
        operation: DurableOperationId,
        now_ms: u64,
    ) -> Result<crate::integration_evidence::EncodedEncryptedFilePackageV1, NativeLifecycleErrorV1>
    {
        self.export_package_queued(QueuedDispatch::dm(
            request,
            operation,
            Action::ExportPackage,
            now_ms,
        ))
        .await
    }

    /// Packages an eligible retained ACK with the same source/custody/lifecycle
    /// checks. No new ACK, recipient credit or physical-file retry authority.
    /// # Errors
    /// Refuses missing/substituted inputs, expiry, custody/entropy failure or cancellation.
    pub async fn export_retained_file_package_incoming_ack_v1(
        &self,
        request: &OwnedIncomingAckRequestV1<'_>,
        now_ms: u64,
    ) -> Result<crate::integration_evidence::EncodedEncryptedFilePackageV1, NativeLifecycleErrorV1>
    {
        self.export_package_queued(QueuedDispatch::ack(request, Action::ExportPackage, now_ms))
            .await
    }

    async fn export_package_queued(
        &self,
        request: QueuedDispatch,
    ) -> Result<crate::integration_evidence::EncodedEncryptedFilePackageV1, NativeLifecycleErrorV1>
    {
        match self.request(Command::DispatchCarrier(request)).await? {
            Response::FilePackageExported(package) => Ok(*package),
            _ => Err(NativeLifecycleErrorV1::Stopped),
        }
    }

    /// Dispatches one original operation from an already retained owned DM
    /// through the one attached managed worker and the fixed native journal path.
    /// The bounded queue owns a zeroizing body copy; source data/keys never reach
    /// the worker. Caller-owned copies are not erased. `now_ms` is trusted coarse
    /// time, not a plugin-provided wall-clock value.
    ///
    /// No compose/encrypt/ratchet action, later attempt, implicit unlock, idle
    /// renewal or automatic retry is performed. Carrier results are not recipient
    /// acknowledgements. A lost publication may follow a durable change: use
    /// retained-state inspection, not blind resubmission. `InFlight` grants no
    /// takeover even after process cleanup. Keep the separate cleanup owner driven.
    /// # Errors
    /// Refuses absent/terminal workers, stale/locked/busy/cancelled requests,
    /// custody/continuity failures and unauthenticated or substituted sources.
    pub async fn dispatch_retained_dm_v1(
        &self,
        request: &OwnedDmRequestV1<'_>,
        operation: DurableOperationId,
        kind: CarrierCallKind,
        now_ms: u64,
    ) -> Result<OwnedCarrierStateV1, NativeLifecycleErrorV1> {
        self.dispatch_queued(QueuedDispatch::dm(
            request,
            operation,
            Action::Dispatch(kind),
            now_ms,
        ))
        .await
    }

    /// Dispatches an already queued ACK of an authenticated incoming receipt.
    /// The queue owns fixed-size receipt/peer/route context, never source text,
    /// keys, a caller envelope or a journal capability. Uses trusted coarse time.
    /// No new ACK, ACK loop, implicit unlock, idle renewal or automatic retry.
    /// The same cancellation/uncertainty contract as retained-DM dispatch applies.
    /// # Errors
    /// Refuses absent/terminal workers, stale/locked/busy/cancelled requests,
    /// failed custody/continuity and missing/changed original ACK authorization.
    pub async fn dispatch_retained_incoming_ack_v1(
        &self,
        request: &OwnedIncomingAckRequestV1<'_>,
        kind: CarrierCallKind,
        now_ms: u64,
    ) -> Result<OwnedCarrierStateV1, NativeLifecycleErrorV1> {
        self.dispatch_queued(QueuedDispatch::ack(request, Action::Dispatch(kind), now_ms))
            .await
    }

    async fn dispatch_queued(
        &self,
        request: QueuedDispatch,
    ) -> Result<OwnedCarrierStateV1, NativeLifecycleErrorV1> {
        match self.request(Command::DispatchCarrier(request)).await? {
            Response::CarrierState(state) => Ok(state),
            _ => Err(NativeLifecycleErrorV1::Stopped),
        }
    }

    /// Exports one already accepted/stored original DM from the attached file
    /// worker. Exact source ownership, journal eligibility and custody are
    /// rechecked; returned bytes equal the retained endpoint submission. No
    /// file write, restaging, new send, claim recovery or receipt promotion.
    /// Uses trusted coarse time, not plugin time; never unlocks or renews idle.
    /// Already-returned bytes must be cleared by a future GUI on invalidation.
    /// # Errors
    /// Refuses locked/stale/cancelled work, missing or changed sources, unresolved
    /// attempts, missing/terminal workers, worker substitution and custody loss.
    pub async fn export_retained_file_dm_v1(
        &self,
        request: &OwnedDmRequestV1<'_>,
        operation: DurableOperationId,
        now_ms: u64,
    ) -> Result<wobbegong_carrier_api::SealedSubmission, NativeLifecycleErrorV1> {
        self.export_file_queued(QueuedDispatch::dm(
            request,
            operation,
            Action::ExportFile,
            now_ms,
        ))
        .await
    }

    /// Read-only export of an already queued and accepted/stored original ACK.
    /// Same exact-source/custody/lifecycle contract as DM export; no new ACK,
    /// caller envelope, recipient credit, file-write or handoff authority.
    /// # Errors
    /// Refuses missing/substituted sources, ineligible attempts, changed custody,
    /// stale/locked/cancelled requests or absent/changed worker output.
    pub async fn export_retained_file_incoming_ack_v1(
        &self,
        request: &OwnedIncomingAckRequestV1<'_>,
        now_ms: u64,
    ) -> Result<wobbegong_carrier_api::SealedSubmission, NativeLifecycleErrorV1> {
        self.export_file_queued(QueuedDispatch::ack(request, Action::ExportFile, now_ms))
            .await
    }

    async fn export_file_queued(
        &self,
        request: QueuedDispatch,
    ) -> Result<wobbegong_carrier_api::SealedSubmission, NativeLifecycleErrorV1> {
        match self.request(Command::DispatchCarrier(request)).await? {
            Response::FileExported(submission) => Ok(*submission),
            _ => Err(NativeLifecycleErrorV1::Stopped),
        }
    }
}

impl NativeRecoveredLifecycleControllerV1 {
    /// Attempt one due automatic original-DM action with the same persisted
    /// budget/backoff and invocation-captured fences as the first-device facade.
    /// # Errors
    /// Backoff and exhausted budgets return deferred states.
    /// Refuses missing worker/source/custody, stale owner/profile,
    /// queue exhaustion, cancellation and the unchanged original deadline.
    pub fn dispatch_due_restored_dm_v1(
        &self,
        operation: DurableOperationId,
        now_ms: u64,
    ) -> impl std::future::Future<Output = Result<OwnedCarrierStateV1, NativeLifecycleErrorV1>> + use<>
    {
        self.inner.dispatch_due_restored_dm_v1(operation, now_ms)
    }

    /// Resume an original DM under recovered native roles using only its
    /// persisted operation ID. Same invocation-captured deadline, source,
    /// publication and uncertainty fences as the first-device facade.
    /// # Errors
    /// Missing worker/source, lost or stale owner/profile, custody, queue,
    /// cancellation and original-deadline failures refuse without auto-retry.
    pub fn dispatch_restored_dm_v1(
        &self,
        operation: DurableOperationId,
        kind: CarrierCallKind,
        now_ms: u64,
    ) -> impl std::future::Future<Output = Result<OwnedCarrierStateV1, NativeLifecycleErrorV1>> + use<>
    {
        self.inner.dispatch_restored_dm_v1(operation, kind, now_ms)
    }

    /// Ordinary-device persistent DM preparation with the same source/worker,
    /// immutable commit and lifecycle fences. No account or sending authority.
    /// # Errors
    /// Refuses stale/locked/ineligible work, conflict, exhausted capacity or commit failure.
    pub async fn prepare_retained_file_package_dm_v1(
        &self,
        request: &OwnedDmRequestV1<'_>,
        operation: DurableOperationId,
        now_ms: u64,
    ) -> Result<crate::integration_evidence::PreparedFileExportV1, NativeLifecycleErrorV1> {
        self.inner
            .prepare_retained_file_package_dm_v1(request, operation, now_ms)
            .await
    }
    /// Ordinary-device persistent ACK package preparation without new ACK credit.
    /// # Errors
    /// Refuses stale/locked/ineligible work, conflict, exhausted capacity or commit failure.
    pub async fn prepare_retained_file_package_incoming_ack_v1(
        &self,
        request: &OwnedIncomingAckRequestV1<'_>,
        now_ms: u64,
    ) -> Result<crate::integration_evidence::PreparedFileExportV1, NativeLifecycleErrorV1> {
        self.inner
            .prepare_retained_file_package_incoming_ack_v1(request, now_ms)
            .await
    }
    /// Ordinary-device retained DM packaging with identical source, custody and
    /// lifecycle checks; no account authority or persisted file-publication intent.
    /// # Errors
    /// Refuses stale/locked work, invalid source/worker, custody or entropy failure.
    pub async fn export_retained_file_package_dm_v1(
        &self,
        request: &OwnedDmRequestV1<'_>,
        operation: DurableOperationId,
        now_ms: u64,
    ) -> Result<crate::integration_evidence::EncodedEncryptedFilePackageV1, NativeLifecycleErrorV1>
    {
        self.inner
            .export_retained_file_package_dm_v1(request, operation, now_ms)
            .await
    }

    /// Ordinary-device retained ACK packaging without new credit or delivery authority.
    /// # Errors
    /// Refuses stale/locked work, invalid source/worker, custody or entropy failure.
    pub async fn export_retained_file_package_incoming_ack_v1(
        &self,
        request: &OwnedIncomingAckRequestV1<'_>,
        now_ms: u64,
    ) -> Result<crate::integration_evidence::EncodedEncryptedFilePackageV1, NativeLifecycleErrorV1>
    {
        self.inner
            .export_retained_file_package_incoming_ack_v1(request, now_ms)
            .await
    }

    /// Exports this ordinary device's retained original DM through its attached
    /// file worker with identical ownership, custody and lifecycle checks. No
    /// account/recovery authority, implicit unlock, restaging or receipt credit.
    /// # Errors
    /// Refuses missing/substituted sources or worker output and stale custody.
    pub async fn export_retained_file_dm_v1(
        &self,
        request: &OwnedDmRequestV1<'_>,
        operation: DurableOperationId,
        now_ms: u64,
    ) -> Result<wobbegong_carrier_api::SealedSubmission, NativeLifecycleErrorV1> {
        self.inner
            .export_retained_file_dm_v1(request, operation, now_ms)
            .await
    }

    /// Exports this ordinary device's already queued original ACK, with the
    /// same read-only/cancellation contract as the first-device facade.
    /// # Errors
    /// Refuses missing/substituted sources, ineligible attempts and stale custody.
    pub async fn export_retained_file_incoming_ack_v1(
        &self,
        request: &OwnedIncomingAckRequestV1<'_>,
        now_ms: u64,
    ) -> Result<wobbegong_carrier_api::SealedSubmission, NativeLifecycleErrorV1> {
        self.inner
            .export_retained_file_incoming_ack_v1(request, now_ms)
            .await
    }

    /// Dispatches one retained original DM using only this ordinary device's
    /// native roles and its attached worker. Same bounded-source, trusted-time,
    /// cancellation and uncertainty contract as the first-device facade; no
    /// account authority, implicit unlock, idle renewal or automatic retry.
    /// # Errors
    /// Refuses missing worker/source, failed custody, stale/cancelled/busy work.
    pub async fn dispatch_retained_dm_v1(
        &self,
        request: &OwnedDmRequestV1<'_>,
        operation: DurableOperationId,
        kind: CarrierCallKind,
        now_ms: u64,
    ) -> Result<OwnedCarrierStateV1, NativeLifecycleErrorV1> {
        self.inner
            .dispatch_retained_dm_v1(request, operation, kind, now_ms)
            .await
    }

    /// Dispatches the ordinary device's already queued incoming ACK through its
    /// fixed native custody/journal path. Uses trusted coarse time; no new ACK,
    /// implicit unlock, idle renewal, caller envelope or automatic retry.
    /// # Errors
    /// Refuses missing worker/source, failed custody, stale/cancelled/busy work.
    pub async fn dispatch_retained_incoming_ack_v1(
        &self,
        request: &OwnedIncomingAckRequestV1<'_>,
        kind: CarrierCallKind,
        now_ms: u64,
    ) -> Result<OwnedCarrierStateV1, NativeLifecycleErrorV1> {
        self.inner
            .dispatch_retained_incoming_ack_v1(request, kind, now_ms)
            .await
    }
}

#[cfg(test)]
#[path = "native_lifecycle_dispatch_tests.rs"]
mod tests;
