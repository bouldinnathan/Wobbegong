//! Private exact native-subscription to encrypted core bookkeeping join.
use super::{
    FirstDeviceUnlockStateV1, NativeProfileLifecycleSubscriptionV1,
    core_profiles::{NativeCoreProfileErrorV1, NativeCoreProfilesV1},
    profiles::NativeProfileLifecycleV1,
};
use std::{
    future::{Future, poll_fn},
    pin::pin,
    task::Poll,
};
use wobbegong_secure_client_session::CoreLifecycleObservationV1;

type Result<T> = std::result::Result<T, NativeCoreProfileErrorV1>;
const LOST: NativeCoreProfileErrorV1 = NativeCoreProfileErrorV1;
#[derive(Clone, Copy)]
enum Projection<'a> {
    Locked(std::marker::PhantomData<&'a ()>),
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    Unlocked(&'a wobbegong_secure_client_session::CoreUnlockIntentV1),
}
impl Projection<'_> {
    fn check(self, owner: Option<&NativeProfileLifecycleV1>) -> Result<()> {
        match self {
            Self::Locked(_) => NativeCoreProfilesV1::check_native(owner),
            #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
            Self::Unlocked(intent) => {
                intent.check_current().map_err(|_| LOST)?;
                let owner = owner.ok_or(LOST)?;
                if owner.selection().map_err(|_| LOST)? != intent.selection().map_err(|_| LOST)?
                    || owner.state() != FirstDeviceUnlockStateV1::Unlocked
                {
                    return Err(LOST);
                }
                Ok(())
            }
        }
    }
}
struct Observation {
    sink: CoreLifecycleObservationV1,
    native: NativeProfileLifecycleSubscriptionV1,
}
pub(super) struct Observations {
    entries: [Option<Observation>; 2],
}
impl Observations {
    pub(super) fn new() -> Self {
        Self {
            entries: [None, None],
        }
    }
    pub(super) fn is_empty(&self) -> bool {
        self.entries.iter().all(Option::is_none)
    }

    // Retire only sinks already closed by the actual core. A live old sink is a
    // failure, never permission to attach it to a new facade (even same ordinal).
    pub(super) fn reap(&mut self) -> Result<()> {
        for entry in &mut self.entries {
            if let Some(value) = entry
                && !value.sink.is_current().map_err(|_| LOST)?
            {
                *entry = None;
            }
        }
        Ok(())
    }
    pub(super) fn require_retired(&mut self) -> Result<()> {
        self.reap()?;
        if self.is_empty() { Ok(()) } else { Err(LOST) }
    }
    pub(super) fn install(
        &mut self,
        sink: CoreLifecycleObservationV1,
        native: &NativeProfileLifecycleV1,
    ) -> Result<()> {
        self.install_mode(sink, native, Projection::Locked(std::marker::PhantomData))
    }
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub(super) fn install_unlocked(
        &mut self,
        sink: CoreLifecycleObservationV1,
        native: &NativeProfileLifecycleV1,
        intent: &wobbegong_secure_client_session::CoreUnlockIntentV1,
    ) -> Result<()> {
        self.install_mode(sink, native, Projection::Unlocked(intent))
    }
    fn install_mode(
        &mut self,
        sink: CoreLifecycleObservationV1,
        native: &NativeProfileLifecycleV1,
        projection: Projection<'_>,
    ) -> Result<()> {
        self.reap()?;
        projection.check(Some(native))?;
        let index = self.entries.iter().position(Option::is_none).ok_or(LOST)?;
        let Ok(subscription) = native.subscribe_state() else {
            projection.check(Some(native))?;
            sink.refuse_unavailable().map_err(|_| LOST)?;
            return Ok(());
        };
        self.entries[index] = Some(Observation {
            sink,
            native: subscription,
        });
        projection.check(Some(native))
    }

    // Exactly one poll per retained observer. This creates no background writer,
    // never extends native idle time, and never waits through a child/source fence.
    pub(super) async fn advance(&mut self, owner: Option<&NativeProfileLifecycleV1>) -> Result<()> {
        self.advance_mode(owner, Projection::Locked(std::marker::PhantomData))
            .await
    }
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub(super) async fn advance_unlocked(
        &mut self,
        owner: Option<&NativeProfileLifecycleV1>,
        intent: &wobbegong_secure_client_session::CoreUnlockIntentV1,
    ) -> Result<()> {
        self.advance_mode(owner, Projection::Unlocked(intent)).await
    }
    async fn advance_mode(
        &mut self,
        owner: Option<&NativeProfileLifecycleV1>,
        projection: Projection<'_>,
    ) -> Result<()> {
        self.reap()?;
        if owner.is_none() && !self.is_empty() {
            return Err(LOST);
        }
        projection.check(owner)?;
        for value in self.entries.iter_mut().flatten() {
            let capture = value.sink.begin_capture().map_err(|_| LOST)?;
            let ready = {
                let mut next = pin!(value.native.next());
                poll_fn(|cx| {
                    Poll::Ready(match next.as_mut().poll(cx) {
                        Poll::Ready(value) => Some(value),
                        Poll::Pending => None,
                    })
                })
                .await
            };
            projection.check(owner)?;
            match (ready, projection) {
                (Some(Some(view)), Projection::Locked(_))
                    if view.state() == FirstDeviceUnlockStateV1::Locked && !view.is_terminal() =>
                {
                    capture.record_locked().map_err(|_| LOST)?;
                }
                #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
                (Some(Some(view)), Projection::Unlocked(intent))
                    if view.state() == FirstDeviceUnlockStateV1::Unlocked
                        && !view.is_terminal() =>
                {
                    capture.record_unlocked(intent).map_err(|_| LOST)?;
                }
                (None, _) => (),
                // Existing locked coordinator rejects source loss/fencing before
                // output. A terminal view cannot bypass that fail-closed policy.
                _ => return Err(LOST),
            }
        }
        projection.check(owner)
    }
}
