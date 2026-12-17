//! Fixed-source locked selection coordinator, never display/human admission.
use super::{FirstDeviceUnlockStateV1, MAX_IDLE_TIMEOUT, profiles::NativeProfileLifecycleV1};
use std::{convert::Infallible, fmt, future::Future, pin::Pin, time::Duration};
use tokio::task::LocalSet;
use wobbegong_secure_client_session::{
    AttachmentStorageV1, CoreProfileDetachWorkV1, CoreProfileSelectionWorkV1, LinuxCoreSessionV1,
    LinuxProtocolOwnerV1,
};
use wobbegong_secure_repository_linux::{NativeProfileAttachmentV1, ProfileRegistryErrorV1};

/// Bounded refusal; contains no profile, path, token, native diagnostic or data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeCoreProfileErrorV1;
impl fmt::Display for NativeCoreProfileErrorV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("native core profile unavailable")
    }
}
impl std::error::Error for NativeCoreProfileErrorV1 {}
type Result<T> = std::result::Result<T, NativeCoreProfileErrorV1>;

#[derive(Clone)]
pub(super) enum Source {
    System,
    #[cfg(test)]
    Fixture {
        connection: zbus::Connection,
        uid: u32,
    },
}
#[allow(clippy::large_enum_variant)] // One bounded owner; preserve direct move/drop ownership without another allocation.
pub(super) enum Selected {
    Owner(NativeProfileLifecycleV1),
    Busy(NativeProfileAttachmentV1),
}
pub(super) type Pending<'a> =
    Pin<Box<dyn Future<Output = Result<(CoreProfileSelectionWorkV1, Selected)>> + 'a>>;
pub(super) type Detaching<'a> = Pin<
    Box<dyn Future<Output = Result<(CoreProfileDetachWorkV1, NativeProfileAttachmentV1)>> + 'a>,
>;

// Declaration order is also cancellation drop order: close the encrypted core
// before requesting native/source cleanup, including a still-pending switch.
struct Running<'a> {
    core: Box<LinuxCoreSessionV1>,
    observations: super::core_observations::Observations,
    native: Option<NativeProfileLifecycleV1>,
    operation: Option<Pending<'a>>,
    detaching: Option<Detaching<'a>>,
    source: Source,
}

/// Own a core-role encrypted channel and real locked native profile lifecycle.
///
/// This evidence-only coordinator resolves only the core's published references
/// and transfers its actual unique registry attachment. Fixed-system login1 is
/// the only public source. Selection/switch waits for real source startup; old
/// native/source cleanup must finish before a new slot is reserved. No store or
/// keyring opens, and no observer, controller, path, provider callback, unlocked
/// lifecycle state or caller cleanup-success flag can be supplied.
///
/// The core enforces its original request/ACK/control deadlines while native work
/// is pending. Native source loss/cancellation closes protocol ownership. Keep
/// driving the same `LocalSet`; destruction requests cleanup but is not erasure or
/// a Quiesced receipt. The caller still owes admitted peer/display/child lifetime
/// and fresh-human authorization before any future private operations. This
/// cannot replace the owned-child supervisor or enable a production launcher.
/// Terminal Detach joins native cleanup, then permits only a bounded encrypted
/// `Unacknowledged` epilogue. Unlock/private commands and `Quiesced` remain absent.
pub struct NativeCoreProfilesV1 {
    // Close protocol/tokens before dropping the native/source ownership.
    core: Box<LinuxCoreSessionV1>,
    native: Option<NativeProfileLifecycleV1>,
    source: Source,
}
impl NativeCoreProfilesV1 {
    /// Consume a pristine actual encrypted core protocol/storage/registry owner.
    /// This is not peer provenance, native readiness or GUI authorization.
    /// # Errors
    /// Wrong role, used channel/storage, invalid registry or resource exhaustion.
    pub fn new(
        protocol: LinuxProtocolOwnerV1,
        storage: AttachmentStorageV1,
        profiles: NativeProfileAttachmentV1,
    ) -> Result<Self> {
        let core = LinuxCoreSessionV1::with_profile_handoff(protocol, storage, profiles)
            .map_err(|_| NativeCoreProfileErrorV1)?;
        Ok(Self {
            core: Box::new(core),
            native: None,
            source: Source::System,
        })
    }

    #[cfg(test)]
    pub(super) fn fixture(
        protocol: LinuxProtocolOwnerV1,
        storage: AttachmentStorageV1,
        profiles: NativeProfileAttachmentV1,
        connection: zbus::Connection,
        uid: u32,
    ) -> Result<Self> {
        let mut owner = Self::new(protocol, storage, profiles)?;
        owner.source = Source::Fixture { connection, uid };
        Ok(owner)
    }

    pub(super) fn check_native(native: Option<&NativeProfileLifecycleV1>) -> Result<()> {
        if let Some(native) = native {
            native.selection().map_err(|_| NativeCoreProfileErrorV1)?;
            if native.state() != FirstDeviceUnlockStateV1::Locked {
                return Err(NativeCoreProfileErrorV1);
            }
        }
        Ok(())
    }

    // Destructor-order probe only: the actual peer must observe protocol closure
    // from inside the pending future's destructor. No native success is injected.
    #[cfg(test)]
    pub(super) fn pending_drop_order_fixture(
        self,
        client: &mut wobbegong_secure_client_session::LinuxRequestClientV1,
        detach: bool,
    ) -> bool {
        use std::{
            cell::Cell,
            marker::PhantomData,
            rc::Rc,
            task::{Context, Poll},
        };
        fn observed_client_loss(
            client: &mut wobbegong_secure_client_session::LinuxRequestClientV1,
        ) -> bool {
            for _ in 0..64 {
                match client.poll_once() {
                    Ok(true) => std::thread::yield_now(),
                    Ok(false) => {}
                    Err(_) => return true,
                }
            }
            false
        }
        struct Witness<'a, T> {
            client: &'a mut wobbegong_secure_client_session::LinuxRequestClientV1,
            closed: Rc<Cell<bool>>,
            _output: PhantomData<fn() -> T>,
        }
        impl<T> Future for Witness<'_, T> {
            type Output = Result<T>;
            fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Self::Output> {
                Poll::Pending
            }
        }
        impl<T> Drop for Witness<'_, T> {
            fn drop(&mut self) {
                self.closed.set(observed_client_loss(self.client));
            }
        }
        if observed_client_loss(client) {
            return false;
        }
        let closed = Rc::new(Cell::new(false));
        let mut running = Running {
            core: self.core,
            observations: super::core_observations::Observations::new(),
            native: self.native,
            source: self.source,
            operation: None,
            detaching: None,
        };
        if detach {
            running.detaching = Some(Box::pin(Witness {
                client,
                closed: Rc::clone(&closed),
                _output: PhantomData,
            }));
        } else {
            running.operation = Some(Box::pin(Witness {
                client,
                closed: Rc::clone(&closed),
                _output: PhantomData,
            }));
        }
        drop(running);
        closed.get()
    }

    /// Continuously drive exact-reference selection and locked native ownership.
    /// No arbitrary caller future/result/provider is run. Accepted publication
    /// precedes ownership transfer; the core's original 30-second work allowance
    /// continues during native cleanup/startup. Native cleanup/startup keep their
    /// own original bounds too. Success is never returned by this driver.
    /// # Errors
    /// Invalid timeout, channel/registry/source loss, failed cleanup or uncertain
    /// work closes ownership. Cancelled work never silently switches back.
    pub async fn run(self, local: &LocalSet, idle_timeout: Duration) -> Result<Infallible> {
        if idle_timeout.is_zero() || idle_timeout > MAX_IDLE_TIMEOUT {
            return Err(NativeCoreProfileErrorV1);
        }
        let mut running = Running {
            core: self.core,
            observations: super::core_observations::Observations::new(),
            native: self.native,
            operation: None,
            detaching: None,
            source: self.source,
        };
        loop {
            Self::check_native(running.native.as_ref())?;
            running
                .observations
                .advance(running.native.as_ref())
                .await?;
            running
                .core
                .poll_once()
                .map_err(|_| NativeCoreProfileErrorV1)?;
            Self::check_native(running.native.as_ref())?;
            while let Some(sink) = running
                .core
                .take_lifecycle_observation()
                .map_err(|_| NativeCoreProfileErrorV1)?
            {
                running.observations.install(
                    sink,
                    running.native.as_ref().ok_or(NativeCoreProfileErrorV1)?,
                )?;
            }
            if let Some(work) = running
                .core
                .take_profile_selection()
                .map_err(|_| NativeCoreProfileErrorV1)?
            {
                if running.operation.is_some() || running.detaching.is_some() {
                    return Err(NativeCoreProfileErrorV1);
                }
                running.observations.require_retired()?;
                let old = running.native.take();
                let source = running.source.clone();
                running.operation = Some(Box::pin(Self::select(
                    work,
                    old,
                    source,
                    local,
                    idle_timeout,
                )));
            }
            if let Some(work) = running
                .core
                .take_profile_detach()
                .map_err(|_| NativeCoreProfileErrorV1)?
            {
                if running.operation.is_some() || running.detaching.is_some() {
                    return Err(NativeCoreProfileErrorV1);
                }
                running.observations.require_retired()?;
                running.detaching = Some(Box::pin(Self::detach(work, running.native.take())));
            }
            tokio::select! {
                biased;
                result = async {
                    match running.detaching.as_mut() {
                        Some(future) => future.await,
                        None => std::future::pending::<Result<(CoreProfileDetachWorkV1, NativeProfileAttachmentV1)>>().await,
                    }
                } => {
                    drop(running.detaching.take().ok_or(NativeCoreProfileErrorV1)?);
                    let (work, owner) = result?;
                    work.complete_detached(owner).map_err(|_| NativeCoreProfileErrorV1)?;
                }
                result = async {
                    match running.operation.as_mut() {
                        Some(future) => future.await,
                        None => std::future::pending::<Result<(CoreProfileSelectionWorkV1, Selected)>>().await,
                    }
                } => {
                    drop(running.operation.take().ok_or(NativeCoreProfileErrorV1)?);
                    let (work, selected) = result?;
                    match selected {
                        Selected::Owner(owner) => {
                            running.native = Some(owner);
                            work.check_current().map_err(|_| NativeCoreProfileErrorV1)?;
                            Self::check_native(running.native.as_ref())?;
                            work.complete_selected().map_err(|_| NativeCoreProfileErrorV1)?;
                        }
                        Selected::Busy(owner) => work.return_busy(owner).map_err(|_| NativeCoreProfileErrorV1)?,
                    }
                }
                () = tokio::time::sleep(Duration::from_millis(5)) => (),
            }
        }
    }

    pub(super) async fn detach(
        mut work: CoreProfileDetachWorkV1,
        old: Option<NativeProfileLifecycleV1>,
    ) -> Result<(CoreProfileDetachWorkV1, NativeProfileAttachmentV1)> {
        let initial = work
            .take_attachment()
            .map_err(|_| NativeCoreProfileErrorV1)?;
        let owner = match (old, initial) {
            (Some(native), None) => {
                #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
                if native.state() == FirstDeviceUnlockStateV1::Unlocked {
                    native
                        .lock_for_retirement()
                        .await
                        .map_err(|_| NativeCoreProfileErrorV1)?;
                    work.check_current().map_err(|_| NativeCoreProfileErrorV1)?;
                }
                native
                    .detach()
                    .await
                    .map_err(|_| NativeCoreProfileErrorV1)?
            }
            (None, Some(owner)) => owner,
            _ => return Err(NativeCoreProfileErrorV1),
        };
        work.check_current().map_err(|_| NativeCoreProfileErrorV1)?;
        if owner
            .selection()
            .map_err(|_| NativeCoreProfileErrorV1)?
            .is_some()
        {
            return Err(NativeCoreProfileErrorV1);
        }
        Ok((work, owner))
    }

    pub(super) async fn select(
        work: CoreProfileSelectionWorkV1,
        old: Option<NativeProfileLifecycleV1>,
        source: Source,
        local: &LocalSet,
        idle_timeout: Duration,
    ) -> Result<(CoreProfileSelectionWorkV1, Selected)> {
        Self::select_retained(
            work,
            old,
            source,
            local,
            idle_timeout,
            None,
            super::profiles::ProfileRoles::default(),
        )
        .await
    }

    pub(super) async fn select_retained(
        mut work: CoreProfileSelectionWorkV1,
        old: Option<NativeProfileLifecycleV1>,
        source: Source,
        local: &LocalSet,
        idle_timeout: Duration,
        retirement: Option<super::profiles::SelectedRetirement>,
        roles: super::profiles::ProfileRoles,
    ) -> Result<(CoreProfileSelectionWorkV1, Selected)> {
        let attachment = work
            .take_attachment()
            .map_err(|_| NativeCoreProfileErrorV1)?;
        let slot = work.slot();
        let role = roles.role(slot).map_err(|_| NativeCoreProfileErrorV1)?;
        let mut attachment = match (old, attachment) {
            (None, Some(owner)) => owner,
            (Some(owner), None) => {
                #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
                if owner.state() == FirstDeviceUnlockStateV1::Unlocked {
                    owner
                        .lock_for_retirement()
                        .await
                        .map_err(|_| NativeCoreProfileErrorV1)?;
                    work.check_current().map_err(|_| NativeCoreProfileErrorV1)?;
                }
                owner.detach().await.map_err(|_| NativeCoreProfileErrorV1)?
            }
            _ => return Err(NativeCoreProfileErrorV1),
        };
        work.check_current().map_err(|_| NativeCoreProfileErrorV1)?;
        let selected = match attachment.select(slot) {
            Ok(selected) => selected,
            Err(ProfileRegistryErrorV1::Busy) => return Ok((work, Selected::Busy(attachment))),
            Err(_) => return Err(NativeCoreProfileErrorV1),
        };
        work.check_current().map_err(|_| NativeCoreProfileErrorV1)?;
        let owner = match source {
            Source::System => {
                NativeProfileLifecycleV1::start_reserved_logind_in(
                    local,
                    idle_timeout,
                    attachment,
                    (selected, role),
                    retirement,
                )
                .await
            }
            #[cfg(test)]
            Source::Fixture { connection, uid } => {
                NativeProfileLifecycleV1::start_reserved_fixture_in(
                    local,
                    idle_timeout,
                    attachment,
                    (selected, role),
                    connection,
                    uid,
                    retirement,
                )
                .await
            }
        }
        .map_err(|_| NativeCoreProfileErrorV1)?;
        work.check_current().map_err(|_| NativeCoreProfileErrorV1)?;
        if owner
            .selection()
            .map_err(|_| NativeCoreProfileErrorV1)?
            .slot()
            != slot
            || owner.state() != FirstDeviceUnlockStateV1::Locked
        {
            return Err(NativeCoreProfileErrorV1);
        }
        Ok((work, Selected::Owner(owner)))
    }
}
impl fmt::Debug for NativeCoreProfilesV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeCoreProfilesV1([redacted])")
    }
}
