//! One-use managed-worker attachment and fixed retained-DM/ACK dispatch.

#[path = "native_lifecycle_dispatch.rs"]
mod dispatch;
pub(super) use dispatch::QueuedDispatch;

#[path = "native_lifecycle_import.rs"]
mod import;
pub(super) use import::QueuedFileImport;

use super::{
    Command, FirstDeviceUnlockStateV1, NativeLifecycleControllerV1, NativeLifecycleErrorV1,
    NativeRecoveredLifecycleControllerV1, Response, Session,
};
use crate::integration_evidence::ManagedCarrierProxyV1;

pub(super) struct Binding {
    proxy: Option<ManagedCarrierProxyV1>,
    pub(super) attempted: bool,
}
impl Binding {
    pub(super) const fn new() -> Self {
        Self {
            proxy: None,
            attempted: false,
        }
    }

    pub(super) async fn attach(
        &mut self,
        session: &mut Session,
        proxy: ManagedCarrierProxyV1,
    ) -> Result<Response, NativeLifecycleErrorV1> {
        if self.attempted || session.state() != FirstDeviceUnlockStateV1::Unlocked {
            return Err(NativeLifecycleErrorV1::NotReady);
        }
        // One authenticated attempt per controller lifetime, even if interrupted.
        // A stale/cancelled/revoked worker cannot be silently replaced on resume.
        self.attempted = true;
        #[cfg(test)]
        eprintln!("NATIVE_MANAGED_DISPATCH_ATTACH_FIRST_MANIFEST_START");
        let first_manifest = session.manifest().await?;
        #[cfg(test)]
        eprintln!(
            "{}",
            if matches!(&first_manifest, Response::Manifest(_)) {
                "NATIVE_MANAGED_DISPATCH_ATTACH_FIRST_MANIFEST_ACCEPTED"
            } else {
                "NATIVE_MANAGED_DISPATCH_ATTACH_FIRST_MANIFEST_REFUSED"
            }
        );
        if !matches!(&first_manifest, Response::Manifest(_)) {
            return Err(NativeLifecycleErrorV1::Stopped);
        }
        #[cfg(test)]
        eprintln!("NATIVE_MANAGED_DISPATCH_ATTACH_WORKER_START");
        self.install(proxy).await?;
        #[cfg(test)]
        eprintln!("NATIVE_MANAGED_DISPATCH_ATTACH_WORKER_READY");
        // Readiness can await external work. Reauthenticate afterward as well;
        // an unchanged lifecycle observation is not native custody continuity.
        #[cfg(test)]
        eprintln!("NATIVE_MANAGED_DISPATCH_ATTACH_SECOND_MANIFEST_START");
        let second_manifest = session.manifest().await?;
        #[cfg(test)]
        eprintln!(
            "{}",
            if matches!(&second_manifest, Response::Manifest(_)) {
                "NATIVE_MANAGED_DISPATCH_ATTACH_SECOND_MANIFEST_ACCEPTED"
            } else {
                "NATIVE_MANAGED_DISPATCH_ATTACH_SECOND_MANIFEST_REFUSED"
            }
        );
        if !matches!(&second_manifest, Response::Manifest(_)) {
            return Err(NativeLifecycleErrorV1::Stopped);
        }
        Ok(Response::Done)
    }

    pub(super) async fn install(
        &mut self,
        proxy: ManagedCarrierProxyV1,
    ) -> Result<Response, NativeLifecycleErrorV1> {
        // Retain the handle outside the cancellable readiness future. Revocation
        // or owner Drop releases it, signaling its separately owned cleanup task.
        self.proxy = Some(proxy);
        self.proxy
            .as_mut()
            .ok_or(NativeLifecycleErrorV1::Stopped)?
            .start()
            .await
            .map_err(|_| NativeLifecycleErrorV1::NotReady)?;
        Ok(Response::Done)
    }

    pub(super) fn revoke(&mut self) {
        drop(self.proxy.take());
    }
}

impl NativeLifecycleControllerV1 {
    /// Attaches one independently admitted managed worker after fresh native
    /// custody authentication before and after readiness. No dispatch occurs and this does not renew idle
    /// time, unlock, or replace a revoked worker. Keep the external cleanup
    /// observer and its LocalSet/runtime alive beyond this controller's lifetime.
    ///
    /// Refused or dropped commands release the handle and signal cleanup, even
    /// if it was queued but not executed. Lock, cancellation, deadline or controller
    /// loss revokes an installed handle. The separate task retains process cleanup.
    /// Login1 acknowledgement still covers custody, not worker cessation.
    /// # Errors
    /// Refuses locked/stale/busy/lost work, failed custody/readiness or a second
    /// authenticated attachment attempt. No error authorizes claim recovery.
    pub async fn attach_supervised_carrier_v1(
        &self,
        proxy: ManagedCarrierProxyV1,
    ) -> Result<(), NativeLifecycleErrorV1> {
        match self.request(Command::AttachCarrier(proxy)).await? {
            Response::Done => Ok(()),
            _ => Err(NativeLifecycleErrorV1::Stopped),
        }
    }
}

impl NativeRecoveredLifecycleControllerV1 {
    /// Attaches one managed worker with ordinary-device custody and the same
    /// lifecycle/cleanup contract as the first-device controller. No account
    /// authority, dispatch, implicit unlock or replacement is introduced.
    /// # Errors
    /// Refuses stale/locked/busy/lost work, custody/readiness failure or reuse.
    pub async fn attach_supervised_carrier_v1(
        &self,
        proxy: ManagedCarrierProxyV1,
    ) -> Result<(), NativeLifecycleErrorV1> {
        self.inner.attach_supervised_carrier_v1(proxy).await
    }
}

#[cfg(test)]
mod tests {
    use super::super::{
        NativeLifecycleObservationV1,
        tests::{begin_pending, enqueue, seeded},
    };
    use super::*;
    use crate::integration_evidence::managed_carrier::lifecycle_fixture_in;
    use crate::integration_evidence::{ManagedCarrierCleanupStateV1, ManagedCarrierCleanupV1};
    use std::{cell::Cell, rc::Rc, time::Duration};
    use tokio::task::LocalSet;

    async fn reap(observer: &mut ManagedCarrierCleanupV1, release: &Cell<bool>) {
        assert_eq!(
            observer.wait(Duration::from_millis(1)).await.unwrap(),
            ManagedCarrierCleanupStateV1::CleanupPending
        );
        release.set(true);
        assert_eq!(
            observer.wait(Duration::from_secs(1)).await.unwrap(),
            ManagedCarrierCleanupStateV1::DirectChildReaped
        );
    }

    async fn install_fixture(
        local: &LocalSet,
        controller: &NativeLifecycleControllerV1,
    ) -> (ManagedCarrierCleanupV1, Rc<Cell<bool>>) {
        let (proxy, observer, release) = lifecycle_fixture_in(local, false);
        assert!(matches!(
            controller
                .request(Command::InstallCarrierFixture(proxy))
                .await,
            Ok(Response::Done)
        ));
        (observer, release)
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn fresh_native_attachment_refuses_memory_only_roles() {
        let local = LocalSet::new();
        local
            .run_until(async {
                let (controller, _lifecycle) = seeded(&local, Duration::from_secs(10));
                let (proxy, mut observer, release) = lifecycle_fixture_in(&local, false);
                assert!(matches!(
                    controller.attach_supervised_carrier_v1(proxy).await,
                    Err(NativeLifecycleErrorV1::Session(_))
                ));
                assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
                reap(&mut observer, &release).await;
                // Even the private installation probe cannot reuse this attempt.
                let (proxy, mut observer, release) = lifecycle_fixture_in(&local, false);
                assert!(matches!(
                    controller
                        .request(Command::InstallCarrierFixture(proxy))
                        .await,
                    Err(NativeLifecycleErrorV1::NotReady)
                ));
                reap(&mut observer, &release).await;
                controller.shutdown().await;
            })
            .await;
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn installed_fixture_is_revoked_by_all_owner_exit_paths() {
        let local = LocalSet::new();
        local
            .run_until(async {
                // Mechanical ownership evidence only: no native attachment permit.
                for mode in 0..8 {
                    let (controller, lifecycle) = seeded(&local, Duration::from_secs(10));
                    if mode != 6 {
                        controller.user_activity().await.unwrap();
                    }
                    let (mut observer, release) = install_fixture(&local, &controller).await;
                    let retained = match mode {
                        0 => {
                            lifecycle.lock();
                            tokio::task::yield_now().await;
                            lifecycle.observe(NativeLifecycleObservationV1::Active);
                            tokio::task::yield_now().await;
                            assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
                            Some(controller)
                        }
                        1 => {
                            drop(controller);
                            None
                        }
                        2 => {
                            controller.shutdown().await;
                            None
                        }
                        3 => {
                            let (response, _) = begin_pending(&controller).await;
                            drop(response);
                            tokio::task::yield_now().await;
                            assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
                            Some(controller)
                        }
                        4 => {
                            tokio::time::advance(Duration::from_secs(10)).await;
                            tokio::task::yield_now().await;
                            assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
                            Some(controller)
                        }
                        5 => {
                            drop(lifecycle);
                            tokio::task::yield_now().await;
                            assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Unavailable);
                            Some(controller)
                        }
                        6 => {
                            let (response, _) = begin_pending(&controller).await;
                            tokio::time::advance(super::super::OPERATION_TIMEOUT).await;
                            assert!(matches!(
                                response.await.unwrap(),
                                Err(NativeLifecycleErrorV1::Interrupted)
                            ));
                            Some(controller)
                        }
                        _ => {
                            assert!(matches!(
                                controller
                                    .request(Command::RevokeOnComplete(lifecycle))
                                    .await,
                                Err(NativeLifecycleErrorV1::Interrupted)
                            ));
                            Some(controller)
                        }
                    };
                    // Controller loss/shutdown did not drop the managed worker task.
                    // Other revocation cases must reap BEFORE explicit shutdown:
                    // shutdown must not hide a missing lock/cancellation cleanup.
                    reap(&mut observer, &release).await;
                    if let Some(controller) = retained {
                        controller.shutdown().await;
                    }
                }
            })
            .await;
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn cancelled_readiness_keeps_cleanup_outside_controller_request() {
        let local = LocalSet::new();
        local
            .run_until(async {
                let (controller, _lifecycle) = seeded(&local, Duration::from_secs(10));
                let (proxy, mut observer, release) = lifecycle_fixture_in(&local, true);
                let mut response = enqueue(&controller, Command::InstallCarrierFixture(proxy));
                assert_eq!(
                    observer.wait(Duration::from_millis(1)).await.unwrap(),
                    ManagedCarrierCleanupStateV1::Running
                );
                assert!(matches!(
                    response.try_recv(),
                    Err(tokio::sync::oneshot::error::TryRecvError::Empty)
                ));
                drop(response);
                reap(&mut observer, &release).await;
                assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
                controller.shutdown().await;
            })
            .await;
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn duplicate_fixture_attachment_revokes_both_without_replacement() {
        let local = LocalSet::new();
        local
            .run_until(async {
                let (controller, _lifecycle) = seeded(&local, Duration::from_secs(10));
                let (mut first, release_first) = install_fixture(&local, &controller).await;
                let (proxy, mut second, release_second) = lifecycle_fixture_in(&local, false);
                assert!(matches!(
                    controller
                        .request(Command::InstallCarrierFixture(proxy))
                        .await,
                    Err(NativeLifecycleErrorV1::NotReady)
                ));
                reap(&mut first, &release_first).await;
                reap(&mut second, &release_second).await;
                controller.shutdown().await;
            })
            .await;
    }
}
