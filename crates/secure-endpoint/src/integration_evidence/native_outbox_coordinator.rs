//! One bounded rolling outbox traversal per live controller; no retained custody.
use super::{
    CatalogueRead, NativeLifecycleControllerV1, NativeLifecycleErrorV1,
    NativeRecoveredLifecycleControllerV1, OPERATION_TIMEOUT, Response, SnapshotQuery,
};
use crate::integration_evidence::OutboxDmScanV1;
use std::{
    cell::Cell,
    future::poll_fn,
    rc::Rc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::time::{Instant, sleep};
use wobbegong_carrier_api::DurableOperationId;
use wobbegong_secure_repository::MAX_OUTBOX_SCAN_ROWS_V1;

const POLL_INTERVAL: Duration = Duration::from_secs(1);

/// A single driver lease, not an owner, unlock, worker or dispatch capability.
/// Drive `run` on the controller's `LocalSet`. Dropping it stops scheduling and
/// releases its slot; cancellation of a pending native request still follows
/// the original owner fencing rules. Keep separate worker cleanup owners driven.
pub struct NativeOutboxCoordinatorV1 {
    scope: CatalogueRead,
    occupied: Rc<Cell<bool>>,
    queue: Queue,
}

impl std::fmt::Debug for NativeOutboxCoordinatorV1 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NativeOutboxCoordinatorV1([REDACTED])")
    }
}

impl Drop for NativeOutboxCoordinatorV1 {
    fn drop(&mut self) {
        self.occupied.set(false);
    }
}

impl NativeLifecycleControllerV1 {
    /// Reserve the sole automatic original-DM queue driver for this controller.
    /// No work starts until `run` is polled. The admission deadline is captured
    /// now; retaining an unpolled driver cannot postpone its first operation.
    /// No controller, custody, observer sender or profile lease is retained.
    /// # Errors
    /// Refuses an existing driver, inactive/stale owner or lost source/profile.
    pub fn outbox_coordinator_v1(
        &self,
    ) -> Result<NativeOutboxCoordinatorV1, NativeLifecycleErrorV1> {
        let scope = CatalogueRead::new(self)?;
        check_scope(&scope)?;
        if self.outbox_coordinator.replace(true) {
            return Err(NativeLifecycleErrorV1::Busy);
        }
        Ok(NativeOutboxCoordinatorV1 {
            scope,
            occupied: Rc::clone(&self.outbox_coordinator),
            queue: Queue::new(),
        })
    }
}

impl NativeRecoveredLifecycleControllerV1 {
    /// Same bounded automatic driver and lifetime rules as the first-device facade.
    /// # Errors
    /// Refuses a duplicate driver or inactive/stale owner, source or profile.
    pub fn outbox_coordinator_v1(
        &self,
    ) -> Result<NativeOutboxCoordinatorV1, NativeLifecycleErrorV1> {
        self.inner.outbox_coordinator_v1()
    }
}

impl NativeOutboxCoordinatorV1 {
    // Mint a NEW request deadline only between completed turns. The original
    // revision/epoch/profile remain fixed, so unlock/reselection cannot retarget
    // this driver. Neither an in-flight request nor the idle deadline is renewed.
    fn next_turn(&self) -> Result<CatalogueRead, NativeLifecycleErrorV1> {
        let mut read = self.scope.clone();
        read.deadline = Instant::now() + OPERATION_TIMEOUT;
        check_scope(&read)?;
        Ok(read)
    }

    async fn pause(&self) -> Result<(), NativeLifecycleErrorV1> {
        let mut timer = std::pin::pin!(sleep(POLL_INTERVAL));
        poll_fn(|cx| {
            self.next_turn()?;
            std::future::Future::poll(timer.as_mut(), cx).map(Ok)
        })
        .await
    }

    /// Continuously scan and dispatch while this original unlocked scope lives.
    /// At most one bounded scan or automatic action is enqueued per second;
    /// terminal, in-flight, superseded and erased rows do not block traversal.
    /// New rows before the current cursor are visited on the next sweep.
    /// Each dispatch reauthenticates its source and durable retry budget. Busy
    /// queues defer a turn; no carrier result is promoted to a recipient ACK.
    /// This original-attempt driver never creates route failover or takes over
    /// an abandoned invocation. Manual reconciliation remains independent.
    /// # Errors
    /// Source/owner/profile loss, idle expiry, failed native admission or missing
    /// worker terminates the driver. Termination is not proof of native cleanup.
    pub async fn run(mut self) -> Result<(), NativeLifecycleErrorV1> {
        let mut read = self.scope.clone();
        check_scope(&read)?;
        loop {
            let now_ms = u64::try_from(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|_| NativeLifecycleErrorV1::NotReady)?
                    .as_millis(),
            )
            .map_err(|_| NativeLifecycleErrorV1::NotReady)?;
            match self.queue.step(read, now_ms).await {
                Ok(()) | Err(NativeLifecycleErrorV1::Busy) => {}
                Err(error) => return Err(error),
            }
            self.pause().await?;
            read = self.next_turn()?;
        }
    }
}

fn check_scope(read: &CatalogueRead) -> Result<(), NativeLifecycleErrorV1> {
    read.check_response()?;
    if read.status.borrow().state != super::FirstDeviceUnlockStateV1::Unlocked {
        return Err(NativeLifecycleErrorV1::Interrupted);
    }
    Ok(())
}

struct Queue {
    pending: [Option<DurableOperationId>; MAX_OUTBOX_SCAN_ROWS_V1],
    position: usize,
    count: usize,
    next: Option<OutboxDmScanV1>,
}

impl Queue {
    const fn new() -> Self {
        Self {
            pending: [None; MAX_OUTBOX_SCAN_ROWS_V1],
            position: 0,
            count: 0,
            next: None,
        }
    }

    async fn step(
        &mut self,
        read: CatalogueRead,
        now_ms: u64,
    ) -> Result<(), NativeLifecycleErrorV1> {
        if self.position < self.count {
            let operation =
                self.pending[self.position].ok_or(NativeLifecycleErrorV1::Interrupted)?;
            match read
                .execute_snapshot(SnapshotQuery::DueRestoredDmDispatch(operation, now_ms))
                .await?
            {
                Response::CarrierState(_) => {
                    self.pending[self.position] = None;
                    self.position += 1;
                    Ok(())
                }
                _ => Err(NativeLifecycleErrorV1::Interrupted),
            }
        } else {
            let query = match &self.next {
                Some(next) => next.copy_request(),
                None => OutboxDmScanV1::new(MAX_OUTBOX_SCAN_ROWS_V1)
                    .map_err(|_| NativeLifecycleErrorV1::Interrupted)?,
            };
            let Response::OutboxDmPage(page) = read
                .execute_snapshot(SnapshotQuery::OutboxDm(Box::new(query)))
                .await?
            else {
                return Err(NativeLifecycleErrorV1::Interrupted);
            };
            if page.restart_required() {
                return Err(NativeLifecycleErrorV1::Interrupted);
            }
            self.pending.fill(None);
            self.position = 0;
            self.count = 0;
            for operation in page.automatic_operations() {
                self.pending[self.count] = Some(operation);
                self.count += 1;
            }
            self.next = page.rolling_next();
            Ok(())
        }
    }
}

#[cfg(test)]
#[path = "native_outbox_coordinator_tests.rs"]
mod tests;
