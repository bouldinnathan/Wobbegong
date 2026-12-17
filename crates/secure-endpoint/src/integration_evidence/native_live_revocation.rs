//! Explicit private notice delivery through the original unlocked native owner.
use super::{
    CatalogueRead, FirstDeviceUnlockStateV1, NativeLifecycleControllerV1, NativeLifecycleErrorV1,
    OPERATION_TIMEOUT, Response, Session, SnapshotQuery,
};
use crate::integration_evidence::{
    ContactRevocationPathRequestV1 as Request, ContactRevocationPathResultV1 as Outcome,
    ContactRevocationPathV1, MAX_REVOCATION_PATHS_PER_DEVICE, MAX_REVOCATION_RETRY_PATHS,
    NativePrivateRevocationPathV1, native_private_revocation_transport::unix_ms,
};
use std::{cell::Cell, future::Future, rc::Rc, time::Duration};
use tokio::{
    task::{JoinHandle, LocalSet},
    time::{Instant, sleep, sleep_until, timeout},
};
use wobbegong_carrier_api::SealedSubmission;
use wobbegong_carrier_quic::private_path::{PrivateConnection, PrivateListener};
use wobbegong_secure_repository_linux::ProfileSlotV1;

type Result<T> = std::result::Result<T, NativeLifecycleErrorV1>;
const STOPPED: NativeLifecycleErrorV1 = NativeLifecycleErrorV1::Interrupted;
const BUSY_PAUSE: Duration = Duration::from_millis(250);

/// Explicit sender configuration for one authenticated native profile slot.
/// Configured paths grant neither custody nor authority to unlock.
pub struct NativePrivateRevocationDeliveryV1 {
    pub(super) slot: ProfileSlotV1,
    paths: Vec<NativePrivateRevocationPathV1>,
    scopes: Rc<[ContactRevocationPathV1]>,
}

impl NativePrivateRevocationDeliveryV1 {
    /// Bind an ordered set of private paths to one configured slot.
    /// # Errors
    /// Refuses an empty, repeated, or oversized set of paths.
    pub fn new(slot: ProfileSlotV1, paths: Vec<NativePrivateRevocationPathV1>) -> Result<Self> {
        if paths.is_empty() || paths.len() > MAX_REVOCATION_RETRY_PATHS {
            return Err(NativeLifecycleErrorV1::NotReady);
        }
        let scopes: Vec<_> = paths
            .iter()
            .map(NativePrivateRevocationPathV1::scope)
            .collect();
        for (index, scope) in scopes.iter().enumerate() {
            if scopes[..index].contains(scope)
                || scopes[..index]
                    .iter()
                    .filter(|prior| prior.target() == scope.target())
                    .count()
                    >= MAX_REVOCATION_PATHS_PER_DEVICE
            {
                return Err(NativeLifecycleErrorV1::NotReady);
            }
        }
        Ok(Self {
            slot,
            paths,
            scopes: Rc::from(scopes),
        })
    }
}

/// One pinned private listener for an authenticated, selected native slot.
/// The path grants no permission to unlock or to apply a notice outside custody.
pub struct NativePrivateRevocationReceptionV1 {
    pub(super) slot: ProfileSlotV1,
    path: NativePrivateRevocationPathV1,
}

impl NativePrivateRevocationReceptionV1 {
    /// Bind one independently configured peer path to its selected profile slot.
    #[must_use]
    pub fn new(slot: ProfileSlotV1, path: NativePrivateRevocationPathV1) -> Self {
        Self { slot, path }
    }
}

#[derive(Clone)]
pub(super) enum OwnerRequest {
    Reserve(Rc<[ContactRevocationPathV1]>, u64),
    Apply {
        path: ContactRevocationPathV1,
        frames: Rc<[SealedSubmission]>,
        now_ms: u64,
    },
    Confirm {
        path: ContactRevocationPathV1,
        digest: [u8; 32],
        receipt: Rc<SealedSubmission>,
        now_ms: u64,
    },
}

pub(super) async fn execute(session: &mut Session, work: OwnerRequest) -> Result<Response> {
    let request = match &work {
        OwnerRequest::Reserve(paths, now_ms) => Request::ScheduleRetry {
            paths,
            now_ms: *now_ms,
        },
        OwnerRequest::Apply {
            path,
            frames,
            now_ms,
        } => Request::Apply {
            path: *path,
            frames,
            now_ms: *now_ms,
        },
        OwnerRequest::Confirm {
            path,
            digest,
            receipt,
            now_ms,
        } => Request::Confirm {
            path: *path,
            notice_digest: *digest,
            receipt,
            now_ms: *now_ms,
        },
    };
    let result = match session {
        Session::First(owner) => owner
            .private_contact_revocation_path_v1(request)
            .await
            .map_err(NativeLifecycleErrorV1::Session),
        Session::Recovered(owner) => owner
            .private_contact_revocation_path_v1(request)
            .await
            .map_err(NativeLifecycleErrorV1::RecoveredSession),
    }?;
    Ok(Response::LiveRevocation(Box::new(result)))
}

pub(super) struct Driver {
    active: Rc<Cell<bool>>,
    worker: Option<JoinHandle<()>>,
}

impl Drop for Driver {
    fn drop(&mut self) {
        self.active.set(false);
        if let Some(worker) = &self.worker {
            worker.abort();
        }
    }
}

impl Driver {
    pub(super) fn start(
        local: &LocalSet,
        owner: &NativeLifecycleControllerV1,
        delivery: Rc<NativePrivateRevocationDeliveryV1>,
    ) -> Result<Self> {
        let scope = CatalogueRead::new(owner)?;
        let active = Rc::new(Cell::new(true));
        let state = Drive {
            scope,
            active: Rc::clone(&active),
        };
        state.turn()?;
        let worker = local.spawn_local(async move {
            let _ = state.run(&delivery).await;
        });
        Ok(Self {
            active,
            worker: Some(worker),
        })
    }

    pub(super) fn start_receiving(
        local: &LocalSet,
        owner: &NativeLifecycleControllerV1,
        reception: Rc<NativePrivateRevocationReceptionV1>,
    ) -> Result<Self> {
        let scope = CatalogueRead::new(owner)?;
        let active = Rc::new(Cell::new(true));
        let state = Drive {
            scope,
            active: Rc::clone(&active),
        };
        state.turn()?;
        let route = reception.path.scope();
        // Bind only after the selected, authenticated owner is unlocked.
        let listener = reception.path.listen().map_err(|_| STOPPED)?;
        state.turn()?;
        let worker = local.spawn_local(async move {
            let _ = state.run_receiver(listener, route).await;
        });
        Ok(Self {
            active,
            worker: Some(worker),
        })
    }

    /// Stop the listener synchronously and return its task for a joined retire.
    pub(super) fn abort_for_join(mut self) -> JoinHandle<()> {
        self.active.set(false);
        let worker = self.worker.take().expect("live revocation worker retained");
        worker.abort();
        worker
    }
}

struct Drive {
    scope: CatalogueRead,
    active: Rc<Cell<bool>>,
}

impl Drive {
    fn turn(&self) -> Result<CatalogueRead> {
        let mut read = self.scope.clone();
        // Refresh only the next worker operation's cap. The original source
        // revision, epoch, selected profile and actual idle deadline still bind it.
        read.deadline = Instant::now() + OPERATION_TIMEOUT;
        read.check_response()?;
        if !self.active.get() || read.status.borrow().state != FirstDeviceUnlockStateV1::Unlocked {
            return Err(STOPPED);
        }
        Ok(read)
    }

    async fn guarded<T>(&self, work: impl Future<Output = T>) -> Result<T> {
        let mut observations = self.scope.observations.clone();
        let mut status = self.scope.status.clone();
        let mut work = std::pin::pin!(work);
        loop {
            let read = self.turn()?;
            let idle = read.status.borrow().idle_deadline.ok_or(STOPPED)?;
            tokio::select! {
                biased;
                event = observations.changed() => event.map_err(|_| STOPPED)?,
                event = status.changed() => event.map_err(|_| STOPPED)?,
                () = sleep_until(idle) => (),
                value = &mut work => {
                    self.turn()?;
                    return Ok(value);
                }
            }
        }
    }

    async fn operation(&self, work: OwnerRequest) -> Result<Outcome> {
        let read = self.turn()?;
        loop {
            self.turn()?;
            if Instant::now() >= read.deadline {
                return Err(STOPPED);
            }
            match read
                .clone()
                .execute_snapshot(SnapshotQuery::LiveRevocation(Box::new(work.clone())))
                .await
            {
                Ok(Response::LiveRevocation(value)) => return Ok(*value),
                Err(NativeLifecycleErrorV1::Busy) => self.guarded(sleep(BUSY_PAUSE)).await?,
                Err(error) => return Err(error),
                Ok(_) => return Err(STOPPED),
            }
        }
    }

    async fn run(&self, delivery: &NativePrivateRevocationDeliveryV1) -> Result<()> {
        loop {
            let now_ms = unix_ms().map_err(|_| STOPPED)?;
            match self
                .operation(OwnerRequest::Reserve(Rc::clone(&delivery.scopes), now_ms))
                .await?
            {
                Outcome::RetryReserved {
                    frames,
                    notice_digest,
                    path_index,
                } => {
                    let path = delivery.paths.get(path_index).ok_or(STOPPED)?;
                    let receipt = self
                        .guarded(timeout(OPERATION_TIMEOUT, path.exchange(&frames)))
                        .await?;
                    if let Ok(Ok(receipt)) = receipt {
                        let verified = self
                            .operation(OwnerRequest::Confirm {
                                path: path.scope(),
                                digest: notice_digest,
                                receipt: Rc::new(receipt),
                                now_ms: unix_ms().map_err(|_| STOPPED)?,
                            })
                            .await?;
                        if !matches!(verified, Outcome::Confirmed) {
                            return Err(STOPPED);
                        }
                        eprintln!("Verified application receipt for a queued private revocation.");
                    }
                }
                Outcome::RetryWaiting {
                    next_due_ms: Some(due),
                    ..
                } => {
                    let delay = due.saturating_sub(unix_ms().map_err(|_| STOPPED)?);
                    self.guarded(sleep(Duration::from_millis(delay))).await?;
                }
                Outcome::RetryWaiting {
                    next_due_ms: None, ..
                } => return Ok(()),
                _ => return Err(STOPPED),
            }
        }
    }

    async fn run_receiver(
        &self,
        mut listener: PrivateListener,
        route: ContactRevocationPathV1,
    ) -> Result<()> {
        loop {
            let accepted = self.guarded(listener.accept_next()).await?;
            let mut session = match accepted {
                Ok(Some(session)) => session,
                Ok(None) | Err(wobbegong_carrier_api::CarrierError::AuthenticationFailed) => {
                    continue;
                }
                Err(_) => return Err(STOPPED),
            };
            let result = self.receive_notice(session.connection(), route).await;
            let _ = self.guarded(session.close()).await;
            if result.is_err() {
                // A failed or interrupted exchange cannot publish a receipt.
                self.turn()?;
                eprintln!("Authenticated private revocation notice refused.");
            }
        }
    }

    async fn receive_notice(
        &self,
        connection: &mut PrivateConnection,
        route: ContactRevocationPathV1,
    ) -> Result<()> {
        let mut frames =
            Vec::with_capacity(crate::integration_evidence::REVOCATION_PATH_NOTICE_FRAMES);
        for _ in 0..crate::integration_evidence::REVOCATION_PATH_NOTICE_FRAMES {
            let frame = self
                .guarded(connection.receive(unix_ms().map_err(|_| STOPPED)?))
                .await?
                .map_err(|_| STOPPED)?;
            frames.push(frame);
        }
        let result = self
            .operation(OwnerRequest::Apply {
                path: route,
                frames: Rc::from(frames),
                now_ms: unix_ms().map_err(|_| STOPPED)?,
            })
            .await?;
        let Outcome::Applied { receipt, .. } = result else {
            return Err(STOPPED);
        };
        self.turn()?;
        self.guarded(connection.send(&receipt, unix_ms().map_err(|_| STOPPED)?))
            .await?
            .map_err(|_| STOPPED)?;
        let _ = self.guarded(connection.wait_for_peer_close()).await;
        Ok(())
    }
}

#[cfg(test)]
#[path = "native_live_revocation_tests.rs"]
mod tests;
