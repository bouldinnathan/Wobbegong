//! Evidence-only login1 adapter. Local privileged OS hints are not cryptographic
//! proof of a locked screen or protection against privileged/same-UID software.

use super::{
    FirstDeviceUnlockStateV1, NativeLifecycleControllerV1,
    NativeLifecycleObservationV1 as Observed, NativeLifecycleObserverV1, Session, Status,
};
use futures_util::{Stream, StreamExt};
use std::collections::HashMap;
use std::fmt::{Debug, Display, Formatter};
use std::future::Future;
use std::num::NonZeroU32;
use std::pin::Pin;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::{JoinHandle, LocalSet};
use tokio::time::{Instant, sleep, timeout};
use zbus::message::{Message, Type};
use zbus::names::OwnedUniqueName;
use zbus::wire::{OwnedFd, OwnedObjectPath, OwnedVariant as OwnedValue};
use zbus::{Connection, MatchRule, MessageStream};

const SYSTEM_ADDRESS: &str = "unix:path=/run/dbus/system_bus_socket";
const SERVICE: &str = "org.freedesktop.login1";
const MANAGER_PATH: &str = "/org/freedesktop/login1";
const MANAGER: &str = "org.freedesktop.login1.Manager";
const SESSION: &str = "org.freedesktop.login1.Session";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
const BUS: &str = "org.freedesktop.DBus";
const BUS_PATH: &str = "/org/freedesktop/DBus";
const INHIBITOR_ACCESS_DENIED: &str = "org.freedesktop.DBus.Error.AccessDenied";
const INHIBITOR_INVALID_ARGUMENTS: &str = "org.freedesktop.DBus.Error.InvalidArgs";
const INHIBITOR_NO_SESSION: &str = "org.freedesktop.login1.NoSessionForPID";
const INHIBITOR_OPERATION_IN_PROGRESS: &str = "org.freedesktop.login1.OperationInProgress";
const INHIBITOR_LIMITS_EXCEEDED: &str = "org.freedesktop.DBus.Error.LimitsExceeded";
const CALL_LIMIT: Duration = Duration::from_secs(3);
pub(super) const STARTUP_LIMIT: Duration = Duration::from_secs(20);
const POLL_INTERVAL: Duration = Duration::from_secs(1);
const MAX_CLEANUP: Duration = Duration::from_secs(1);
const MAX_MESSAGE: usize = 16_384;
const QUEUE_CAPACITY: usize = 32;

#[cfg(feature = "native-linux-core-unlock-context-evidence")]
#[path = "native_logind/account.rs"]
pub(super) mod account;
#[path = "native_logind/client.rs"]
mod client;
#[cfg(feature = "native-linux-core-profile-attachment-evidence")]
pub(super) use client::AttachmentMonitor;
#[cfg(feature = "native-linux-core-profile-attachment-evidence")]
pub use client::{NativeProfileCleanupStateV1, NativeProfileSupervisorV1};
#[cfg(feature = "native-linux-client-launcher-evidence")]
#[path = "native_logind/startup.rs"]
mod startup;
#[cfg(feature = "native-linux-client-launcher-evidence")]
pub use startup::{NativeLogindStartupCleanupV1, NativeLogindStartupV1};
#[cfg(feature = "native-linux-client-attachment-evidence")]
#[path = "native_logind/renderer_startup.rs"]
mod renderer_startup;
#[cfg(feature = "native-linux-client-attachment-evidence")]
pub use renderer_startup::{NativeRendererStartupNotificationV1, NativeRendererStartupRequestV1};

// Ordinary HashMap deserialization silently overwrites duplicate property names.
// Reject ambiguous dictionaries before interpreting any readiness hint.
struct PropertyMap(HashMap<String, OwnedValue>);
impl zbus::wire::Type for PropertyMap {
    const SIGNATURE: &'static zbus::wire::Signature =
        <HashMap<String, OwnedValue> as zbus::wire::Type>::SIGNATURE;
}
impl<'de> zbus::export::serde::Deserialize<'de> for PropertyMap {
    fn deserialize<D: zbus::export::serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Self, D::Error> {
        struct PropertiesVisitor;
        impl<'de> zbus::export::serde::de::Visitor<'de> for PropertiesVisitor {
            type Value = PropertyMap;
            fn expecting(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
                f.write_str("bounded unique property dictionary")
            }
            fn visit_map<M: zbus::export::serde::de::MapAccess<'de>>(
                self,
                mut map: M,
            ) -> Result<Self::Value, M::Error> {
                let mut values = HashMap::new();
                while let Some(key) = map.next_key::<String>()? {
                    if values.len() >= 64
                        || key.is_empty()
                        || key.len() > 128
                        || values.contains_key(&key)
                    {
                        return Err(zbus::export::serde::de::Error::custom(
                            "invalid property dictionary",
                        ));
                    }
                    values.insert(key, map.next_value::<OwnedValue>()?);
                }
                Ok(PropertyMap(values))
            }
        }
        deserializer.deserialize_map(PropertiesVisitor)
    }
}

struct RevokeOnDrop(NativeLifecycleObserverV1);
impl Drop for RevokeOnDrop {
    fn drop(&mut self) {
        self.0.observe(Observed::SourceLost);
    }
}

// Abrupt task destruction cannot await cleanup, but must publish revocation
// before surrendering the delay FD. Normal release still requires quiescence.
struct InhibitorLease {
    observer: NativeLifecycleObserverV1,
    fd: Option<OwnedFd>,
}
impl Drop for InhibitorLease {
    fn drop(&mut self) {
        self.observer.observe(Observed::SourceLost);
    }
}
impl InhibitorLease {
    async fn release_after_quiescence(
        &mut self,
        status: &mut watch::Receiver<Status>,
        budget: Duration,
    ) -> Result<(), NativeLogindErrorV1> {
        let result = quiesce(&self.observer, status, budget).await;
        if result.is_err() {
            self.observer.observe(Observed::SourceLost);
        }
        #[cfg(test)]
        if result.is_ok() {
            desktop_tests::record(
                desktop_tests::AuditKind::Quiesced(status.borrow().state),
                status.borrow().revision,
            );
        }
        self.fd = None;
        #[cfg(test)]
        desktop_tests::record(
            desktop_tests::AuditKind::Released(result.is_ok()),
            status.borrow().revision,
        );
        result
    }
}

/// Redacted adapter failure classes; no paths, bus names, UIDs or OS errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeLogindErrorV1 {
    /// Invalid controller configuration.
    Configuration,
    /// The fixed system bus or expected privileged service is unavailable.
    SourceUnavailable,
    /// The calling process is not bound to a supported local desktop session.
    UnsupportedSession,
    /// A changed owner/session, malformed observation, or uncertain source.
    SourceLost,
    /// The inhibitor call failed before a D-Bus method error reply.
    InhibitorUnavailable,
    /// The D-Bus service denied the inhibitor request.
    InhibitorAccessDenied,
    /// The login manager rejected the inhibitor arguments.
    InhibitorInvalidArguments,
    /// The calling process is no longer associated with a login session.
    InhibitorSessionUnavailable,
    /// The login manager is already executing the operation this inhibitor guards.
    InhibitorOperationInProgress,
    InhibitorLimitReached,
    InhibitorQueueFull,
    /// A non-login1 D-Bus reply used `LimitsExceeded` with another bounded shape.
    InhibitorBusLimitsExceeded,
    /// A non-login1 D-Bus `LimitsExceeded` reply had no detail string.
    InhibitorBusLimitsExceededNoDetail,
    /// A non-login1 D-Bus `LimitsExceeded` detail mentioned a queue but did not
    /// match the canonical full-queue suffix.
    InhibitorBusQueueDetail,
    /// A non-login1 D-Bus `LimitsExceeded` detail mentioned a match rule.
    InhibitorBusMatchRuleDetail,
    /// A non-login1 D-Bus `LimitsExceeded` detail mentioned message size.
    InhibitorBusMessageSizeDetail,
    /// A non-login1 D-Bus `LimitsExceeded` detail mentioned a connection.
    InhibitorBusConnectionDetail,
    /// A non-login1 D-Bus `LimitsExceeded` detail mentioned pending replies.
    InhibitorBusPendingReplyDetail,
    /// A non-login1 D-Bus reply refused the inhibitor call with another error.
    InhibitorBusRefused,
    /// The inhibitor error reply came from neither the bound login1 owner nor the bus.
    InhibitorUnexpectedReplySource,
    /// The login manager returned another D-Bus method error for the inhibitor call.
    InhibitorRefused,
    /// The system did not expose a usable bounded sleep-delay allowance.
    InhibitorLimitUnavailable,
    /// The system returned an inhibitor that could not be decoded as a file descriptor.
    InhibitorDescriptorUnavailable,
    /// The owner did not acknowledge dropping custody within the cleanup budget.
    CleanupUnconfirmed,
}

impl Display for NativeLogindErrorV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Configuration => "native login1: invalid configuration",
            Self::SourceUnavailable => "native login1: source unavailable",
            Self::UnsupportedSession => "native login1: unsupported caller session",
            Self::SourceLost => "native login1: source lost",
            Self::InhibitorUnavailable => "native login1: inhibitor unavailable",
            Self::InhibitorAccessDenied => "native login1: inhibitor access denied",
            Self::InhibitorInvalidArguments => "native login1: inhibitor arguments rejected",
            Self::InhibitorSessionUnavailable => "native login1: session unavailable for inhibitor",
            Self::InhibitorOperationInProgress => "native login1: guarded operation in progress",
            Self::InhibitorLimitReached => "native login1: inhibitor limit reached",
            Self::InhibitorQueueFull => "native D-Bus message queue full",
            Self::InhibitorBusLimitsExceeded => "native D-Bus LimitsExceeded reply",
            Self::InhibitorBusLimitsExceededNoDetail => {
                "native D-Bus LimitsExceeded reply without detail"
            }
            Self::InhibitorBusQueueDetail => "native D-Bus queue-limit reply",
            Self::InhibitorBusMatchRuleDetail => "native D-Bus match-rule limit reply",
            Self::InhibitorBusMessageSizeDetail => "native D-Bus message-size limit reply",
            Self::InhibitorBusConnectionDetail => "native D-Bus connection-limit reply",
            Self::InhibitorBusPendingReplyDetail => "native D-Bus pending-reply limit reply",
            Self::InhibitorBusRefused => "native D-Bus inhibitor reply refused",
            Self::InhibitorUnexpectedReplySource => {
                "native login1: inhibitor reply from unexpected source"
            }
            Self::InhibitorRefused => "native login1: inhibitor request refused",
            Self::InhibitorLimitUnavailable => "native login1: inhibitor limit unavailable",
            Self::InhibitorDescriptorUnavailable => {
                "native login1: inhibitor descriptor unavailable"
            }
            Self::CleanupUnconfirmed => "native login1: cleanup unconfirmed",
        })
    }
}
impl std::error::Error for NativeLogindErrorV1 {}

/// Lifetime of the trusted OS adapter. Keep it with its controller and keep
/// driving their `LocalSet`. Drop immediately publishes source loss and requests
/// bounded cooperative cleanup; it cannot synchronously preempt a blocked task.
/// Use `shutdown` to wait for adapter cleanup. It never suspends the machine.
pub struct NativeLogindGuardV1 {
    observer: NativeLifecycleObserverV1,
    stop: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<Result<(), NativeLogindErrorV1>>>,
    #[cfg_attr(
        not(feature = "native-linux-client-session-evidence"),
        allow(dead_code)
    )]
    client: mpsc::Sender<client::Query>,
    #[cfg(feature = "native-linux-client-session-evidence")]
    status: watch::Receiver<Status>,
    // A guard must not keep the controller alive after its owner drops it.
    #[cfg(feature = "native-linux-client-session-evidence")]
    owner: mpsc::WeakSender<super::Request>,
}

impl Debug for NativeLogindGuardV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("NativeLogindGuardV1([redacted])")
    }
}
impl Drop for NativeLogindGuardV1 {
    fn drop(&mut self) {
        self.revoke_and_stop();
    }
}
impl NativeLogindGuardV1 {
    pub(in crate::integration_evidence) fn revoke_and_stop(&mut self) {
        self.observer.observe(Observed::SourceLost);
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }

    #[cfg(feature = "native-linux-profile-lifecycle-evidence")]
    pub(super) fn task_is_live(&self) -> bool {
        self.stop.is_some() && self.task.as_ref().is_some_and(|task| !task.is_finished())
    }

    // Non-owning task liveness witness for the passive selected-profile view.
    // Never exported to callers and never used to abort or acknowledge cleanup.
    #[cfg(feature = "native-linux-profile-lifecycle-evidence")]
    pub(super) fn view_task(&self) -> Option<tokio::task::AbortHandle> {
        self.task_is_live()
            .then(|| self.task.as_ref().map(JoinHandle::abort_handle))
            .flatten()
    }

    // Transfer only to the concrete selected-profile cleanup owner. A missing
    // handle remains missing evidence, never a successful shutdown result.
    #[cfg(feature = "native-linux-profile-lifecycle-evidence")]
    pub(super) fn take_cleanup_task(
        &mut self,
    ) -> Option<JoinHandle<Result<(), NativeLogindErrorV1>>> {
        self.revoke_and_stop();
        self.task.take()
    }

    /// Revoke authority, request adapter cleanup and wait for the adapter to end.
    /// # Errors
    /// Reports source, inhibitor or cleanup failure without raw OS diagnostics.
    pub async fn shutdown(mut self) -> Result<(), NativeLogindErrorV1> {
        self.revoke_and_stop();
        match self.task.take() {
            Some(task) => task.await.map_err(|_| NativeLogindErrorV1::SourceLost)?,
            None => Ok(()),
        }
    }
}

impl NativeLifecycleControllerV1 {
    /// Bind to the caller's current local graphical login1 session on the fixed
    /// system socket. Ignores environment bus addresses and session selectors.
    /// Returns a locked controller, never an identity/unlock permit. No ambient
    /// keyring or data store is opened here. Requires a `sleep:delay` inhibitor
    /// before projecting Active; startup during sleep remains blocked.
    ///
    /// # Errors
    /// Refuses SSH/TTY/remote/greeter sessions, non-root or replaced sources,
    /// missing/ambiguous properties, inhibitor refusal and startup uncertainty.
    pub async fn start_logind_in(
        local: &LocalSet,
        idle_timeout: Duration,
    ) -> Result<(Self, NativeLogindGuardV1), NativeLogindErrorV1> {
        Self::start_logind_with_session(local, idle_timeout, Session::first()).await
    }

    pub(super) async fn start_logind_with_session(
        local: &LocalSet,
        idle_timeout: Duration,
        session: Session,
    ) -> Result<(Self, NativeLogindGuardV1), NativeLogindErrorV1> {
        let deadline = Instant::now() + STARTUP_LIMIT;
        let (controller, observer) = Self::start_with_session(local, idle_timeout, session)
            .map_err(|_| NativeLogindErrorV1::Configuration)?;
        Self::bind_logind(
            local,
            controller,
            observer,
            deadline,
            #[cfg(feature = "native-linux-profile-lifecycle-evidence")]
            None,
        )
        .await
    }

    pub(super) async fn bind_logind(
        local: &LocalSet,
        controller: Self,
        observer: NativeLifecycleObserverV1,
        deadline: Instant,
        #[cfg(feature = "native-linux-profile-lifecycle-evidence")] profile: Option<
            std::rc::Rc<super::profiles::Binding>,
        >,
    ) -> Result<(Self, NativeLogindGuardV1), NativeLogindErrorV1> {
        let (guard, started) = Self::begin_logind_binding(
            local,
            &controller,
            observer,
            deadline,
            #[cfg(feature = "native-linux-profile-lifecycle-evidence")]
            profile,
        )?;
        tokio::time::timeout_at(deadline, started)
            .await
            .map_err(|_| NativeLogindErrorV1::SourceUnavailable)?
            .map_err(|_| NativeLogindErrorV1::SourceLost)??;
        if Instant::now() >= deadline {
            return Err(NativeLogindErrorV1::SourceUnavailable);
        }
        Ok((controller, guard))
    }

    // Separate synchronous ownership construction from readiness waiting so a
    // selected facade can retain BOTH actual handles before the first await.
    #[allow(clippy::type_complexity)]
    pub(super) fn begin_logind_binding(
        local: &LocalSet,
        controller: &Self,
        observer: NativeLifecycleObserverV1,
        deadline: Instant,
        #[cfg(feature = "native-linux-profile-lifecycle-evidence")] profile: Option<
            std::rc::Rc<super::profiles::Binding>,
        >,
    ) -> Result<
        (
            NativeLogindGuardV1,
            oneshot::Receiver<Result<(), NativeLogindErrorV1>>,
        ),
        NativeLogindErrorV1,
    > {
        if Instant::now() >= deadline {
            return Err(NativeLogindErrorV1::SourceUnavailable);
        }
        let (stop, stopped) = oneshot::channel();
        let (ready, started) = oneshot::channel();
        let (client, queries) = mpsc::channel(1);
        let status = controller.status.clone();
        let task_observer = observer.clone();
        let source = async move {
            let _revoke = RevokeOnDrop(task_observer.clone());
            let connection = timeout(CALL_LIMIT, async {
                zbus::connection::Builder::address(SYSTEM_ADDRESS)
                    .max_queued(std::num::NonZeroUsize::new(QUEUE_CAPACITY).unwrap())
                    .method_timeout(CALL_LIMIT)
                    .build()
                    .await
            })
            .await
            .map_err(|_| NativeLogindErrorV1::SourceUnavailable)
            .and_then(|value| value.map_err(|_| NativeLogindErrorV1::SourceUnavailable));
            let result = match connection {
                Ok(connection) => {
                    adapter(
                        connection,
                        0,
                        &task_observer,
                        status,
                        stopped,
                        ready,
                        queries,
                    )
                    .await
                }
                Err(error) => {
                    let _ = ready.send(Err(error));
                    Err(error)
                }
            };
            task_observer.observe(Observed::SourceLost);
            result
        };
        #[cfg(feature = "native-linux-profile-lifecycle-evidence")]
        let source = super::profiles::RetainedSourceTask::new(source, profile);
        let task = local.spawn_local(source);
        // Construct the guard before awaiting so cancelled startup signals stop.
        let guard = NativeLogindGuardV1 {
            observer,
            stop: Some(stop),
            task: Some(task),
            client,
            #[cfg(feature = "native-linux-client-session-evidence")]
            status: controller.status.clone(),
            #[cfg(feature = "native-linux-client-session-evidence")]
            owner: controller.requests.downgrade(),
        };
        Ok((guard, started))
    }
}

struct Binding {
    owner: OwnedUniqueName,
    #[cfg_attr(
        not(feature = "native-linux-client-session-evidence"),
        allow(dead_code)
    )]
    owner_uid: u32,
    path: OwnedObjectPath,
    uid: u32,
    id: String,
    incarnation: Option<Incarnation>,
}

#[derive(Clone, PartialEq, Eq)]
struct Incarnation {
    created: u64,
    leader: u32,
    scope: String,
    seat: (String, OwnedObjectPath),
    vt: u32,
    kind: String,
    #[cfg(feature = "native-linux-core-unlock-context-evidence")]
    account: account::AccountName,
}
impl Incarnation {
    // login1 Scope is a case-sensitive systemd unit name, not a file extension.
    #[allow(clippy::case_sensitive_file_extension_comparisons)]
    fn from_properties(values: &HashMap<String, OwnedValue>) -> Result<Self, NativeLogindErrorV1> {
        let created = u64::try_from(value(values, "TimestampMonotonic")?)
            .map_err(|_| NativeLogindErrorV1::SourceLost)?;
        let leader =
            u32::try_from(value(values, "Leader")?).map_err(|_| NativeLogindErrorV1::SourceLost)?;
        let scope = string(values, "Scope")?;
        let seat_value = value(values, "Seat")?;
        if seat_value.value_signature()
            != <(String, OwnedObjectPath) as zbus::wire::Type>::SIGNATURE
        {
            return Err(NativeLogindErrorV1::SourceLost);
        }
        let seat: (String, OwnedObjectPath) = seat_value
            .try_clone()
            .map_err(|_| NativeLogindErrorV1::SourceLost)?
            .try_into()
            .map_err(|_| NativeLogindErrorV1::SourceLost)?;
        let vt =
            u32::try_from(value(values, "VTNr")?).map_err(|_| NativeLogindErrorV1::SourceLost)?;
        let kind = string(values, "Type")?;
        if !matches!(kind.as_str(), "x11" | "wayland") {
            return Err(NativeLogindErrorV1::UnsupportedSession);
        }
        if created == 0
            || leader == 0
            || scope.is_empty()
            || !scope.ends_with(".scope")
            || seat.0.len() > 128
            || seat.1.as_str().len() > 256
            || (seat.0.is_empty() && seat.1.as_str() != "/")
            || (!seat.0.is_empty() && !seat.1.as_str().starts_with("/org/freedesktop/login1/seat/"))
        {
            return Err(NativeLogindErrorV1::SourceLost);
        }
        Ok(Self {
            created,
            leader,
            scope,
            seat,
            vt,
            kind,
            #[cfg(feature = "native-linux-core-unlock-context-evidence")]
            account: account::AccountName::from_properties(values)?,
        })
    }
}

// Preserve the OS interface's independent hints rather than one authoritative bit.
#[allow(clippy::struct_excessive_bools)]
struct Snapshot {
    id: String,
    uid: u32,
    remote: bool,
    kind: String,
    class: String,
    active: bool,
    state: String,
    locked: bool,
    idle: bool,
    sleeping: bool,
    incarnation: Incarnation,
}

impl Snapshot {
    fn validate(&self, binding: &Binding) -> Result<(), NativeLogindErrorV1> {
        if self.uid != binding.uid
            || self.id != binding.id
            || binding.incarnation.as_ref() != Some(&self.incarnation)
        {
            return Err(NativeLogindErrorV1::SourceLost);
        }
        if self.remote || !matches!(self.kind.as_str(), "x11" | "wayland") || self.class != "user" {
            return Err(NativeLogindErrorV1::UnsupportedSession);
        }
        if !matches!(self.state.as_str(), "active" | "online") {
            return Err(NativeLogindErrorV1::SourceLost);
        }
        Ok(())
    }
}

#[derive(Default)]
struct Policy {
    lock_requested: bool,
    saw_locked: bool,
    sleeping: bool,
}

impl Policy {
    fn apply(&mut self, event: Event, observer: &NativeLifecycleObserverV1) {
        match event {
            Event::Lock => {
                self.lock_requested = true;
                self.saw_locked = false;
                observer.observe(Observed::SessionLocked);
                observer.lock();
            }
            Event::Changed { locked } => {
                self.saw_locked |= locked == Some(true);
                observer.observe(Observed::Unknown);
                observer.lock();
            }
            Event::Sleep(start) => {
                self.sleeping = start;
                observer.observe(if start {
                    Observed::Suspending
                } else {
                    Observed::Resumed
                });
                observer.lock();
            }
        }
        #[cfg(test)]
        desktop_tests::record(
            desktop_tests::AuditKind::Applied(event),
            observer.sender.borrow().revision,
        );
    }

    fn project(&mut self, snapshot: &Snapshot) -> Observed {
        self.saw_locked |= snapshot.locked;
        self.sleeping |= snapshot.sleeping;
        if self.sleeping {
            return Observed::Suspending;
        }
        if self.lock_requested && self.saw_locked && !snapshot.locked {
            self.lock_requested = false;
            self.saw_locked = false;
        }
        if self.lock_requested || snapshot.locked {
            Observed::SessionLocked
        } else if !snapshot.active || snapshot.state != "active" {
            Observed::SessionInactive
        } else if snapshot.idle {
            Observed::Idle
        } else {
            Observed::Active
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Event {
    Lock,
    Changed { locked: Option<bool> },
    Sleep(bool),
}

fn bounded(message: &Message) -> Result<(), NativeLogindErrorV1> {
    if message.data().len() > MAX_MESSAGE {
        Err(NativeLogindErrorV1::SourceLost)
    } else {
        Ok(())
    }
}

fn lifecycle_property_changed(
    path: Option<&str>,
    changed: &HashMap<String, OwnedValue>,
    invalid: &[&str],
) -> bool {
    path != Some(MANAGER_PATH)
        || changed.contains_key("PreparingForSleep")
        || invalid.contains(&"PreparingForSleep")
}

fn reply(message: &Message, source: &str, fds: usize) -> Result<(), NativeLogindErrorV1> {
    bounded(message)?;
    let header = message.header();
    if header.message_type() != Type::MethodReturn
        || header.sender().map(zbus::names::UniqueName::as_str) != Some(source)
        || message.data().fds().len() != fds
    {
        return Err(NativeLogindErrorV1::SourceLost);
    }
    Ok(())
}

async fn bus_owner(connection: &Connection) -> Result<OwnedUniqueName, NativeLogindErrorV1> {
    let message = connection
        .call_method(Some(BUS), BUS_PATH, Some(BUS), "GetNameOwner", &(SERVICE,))
        .await
        .map_err(|_| NativeLogindErrorV1::SourceUnavailable)?;
    reply(&message, BUS, 0)?;
    message
        .body()
        .deserialize()
        .map_err(|_| NativeLogindErrorV1::SourceLost)
}

async fn bus_user(connection: &Connection, name: &str) -> Result<u32, NativeLogindErrorV1> {
    let message = connection
        .call_method(
            Some(BUS),
            BUS_PATH,
            Some(BUS),
            "GetConnectionUnixUser",
            &(name,),
        )
        .await
        .map_err(|_| NativeLogindErrorV1::SourceUnavailable)?;
    reply(&message, BUS, 0)?;
    message
        .body()
        .deserialize()
        .map_err(|_| NativeLogindErrorV1::SourceLost)
}

async fn add_rule(connection: &Connection, rule: MatchRule<'_>) -> Result<(), NativeLogindErrorV1> {
    let message = connection
        .call_method(
            Some(BUS),
            BUS_PATH,
            Some(BUS),
            "AddMatch",
            &(rule.to_string(),),
        )
        .await
        .map_err(|_| NativeLogindErrorV1::SourceUnavailable)?;
    reply(&message, BUS, 0)?;
    message
        .body()
        .deserialize()
        .map_err(|_| NativeLogindErrorV1::SourceLost)
}

fn event(
    message: &Message,
    binding: Option<&Binding>,
) -> Result<Option<Event>, NativeLogindErrorV1> {
    // Only expected signals are decoded; unrelated unicast bodies stay opaque.
    let header = message.header();
    if header.message_type() != Type::Signal {
        return Ok(None);
    }
    let sender = header.sender().map(zbus::names::UniqueName::as_str);
    let interface = header.interface().map(zbus::names::InterfaceName::as_str);
    let path = header.path().map(zbus::wire::ObjectPath::as_str);
    let member = header.member().map(zbus::names::MemberName::as_str);
    let body = message.body();
    if sender == Some(BUS)
        && interface == Some(BUS)
        && path == Some(BUS_PATH)
        && member == Some("NameOwnerChanged")
    {
        bounded(message)?;
        let (name, _, _): (&str, &str, &str) = body
            .deserialize()
            .map_err(|_| NativeLogindErrorV1::SourceLost)?;
        return if name == SERVICE {
            Err(NativeLogindErrorV1::SourceLost)
        } else {
            Ok(None)
        };
    }
    let Some(binding) = binding else {
        // Before the caller session is pinned, do not discard a possible lock
        // request and later infer readiness from a still-stale LockedHint.
        return if path
            .is_some_and(|p| p == MANAGER_PATH || p.starts_with("/org/freedesktop/login1/"))
        {
            Err(NativeLogindErrorV1::SourceLost)
        } else {
            Ok(None)
        };
    };
    if sender != Some(binding.owner.as_str()) {
        // A spoofed login1-shaped unicast signal cannot become OS evidence.
        return Ok(None);
    }
    if path != Some(binding.path.as_str()) && path != Some(MANAGER_PATH) {
        return Ok(None);
    }
    bounded(message)?;
    match (path, interface, member) {
        (Some(p), Some(SESSION), Some("Lock")) if p == binding.path.as_str() => {
            message
                .body()
                .deserialize::<()>()
                .map_err(|_| NativeLogindErrorV1::SourceLost)?;
            Ok(Some(Event::Lock))
        }
        (Some(p), Some(SESSION), Some("Unlock")) if p == binding.path.as_str() => {
            message
                .body()
                .deserialize::<()>()
                .map_err(|_| NativeLogindErrorV1::SourceLost)?;
            Ok(Some(Event::Changed { locked: None }))
        }
        (Some(MANAGER_PATH), Some(MANAGER), Some("PrepareForSleep")) => {
            let start: bool = message
                .body()
                .deserialize()
                .map_err(|_| NativeLogindErrorV1::SourceLost)?;
            Ok(Some(Event::Sleep(start)))
        }
        (Some(MANAGER_PATH), Some(MANAGER), Some("SessionRemoved")) => {
            let (id, path): (&str, zbus::wire::ObjectPath<'_>) = body
                .deserialize()
                .map_err(|_| NativeLogindErrorV1::SourceLost)?;
            if path.as_str() == binding.path.as_str() || id == binding.id {
                Err(NativeLogindErrorV1::SourceLost)
            } else {
                Ok(None)
            }
        }
        (_, Some(PROPERTIES), Some("PropertiesChanged")) => {
            let (interface, PropertyMap(changed), invalid): (&str, PropertyMap, Vec<&str>) = body
                .deserialize()
                .map_err(|_| NativeLogindErrorV1::SourceLost)?;
            if (path == Some(binding.path.as_str()) && interface != SESSION)
                || (path == Some(MANAGER_PATH) && interface != MANAGER)
            {
                return Err(NativeLogindErrorV1::SourceLost);
            }
            if changed.len() > 64 || invalid.len() > 64 {
                return Err(NativeLogindErrorV1::SourceLost);
            }
            let locked = changed
                .get("LockedHint")
                .map(bool::try_from)
                .transpose()
                .map_err(|_| NativeLogindErrorV1::SourceLost)?;
            // logind changes its manager-level `Inhibitors` property when an
            // inhibitor is acquired or released. Treating that bookkeeping
            // notification as a lifecycle change cancels the guarded Inhibit
            // call, whose retry changes the property again. Only the manager's
            // sleep hint is lifecycle-relevant here; session property updates
            // remain fail-closed as before.
            if !lifecycle_property_changed(path, &changed, &invalid) {
                return Ok(None);
            }
            #[cfg(test)]
            desktop_tests::record_properties(interface, &changed, locked);
            Ok(Some(Event::Changed { locked }))
        }
        _ => Ok(None),
    }
}

enum Guarded<T> {
    Complete(T),
    Event(Event),
}

// Poll the stream continuously while a call is pending. Relevant signals win
// over a ready reply; stale snapshots are discarded rather than merged.
async fn guarded<T>(
    stream: &mut MessageStream,
    binding: Option<&Binding>,
    future: impl Future<Output = Result<T, NativeLogindErrorV1>>,
) -> Result<Guarded<T>, NativeLogindErrorV1> {
    let deadline = Instant::now() + CALL_LIMIT;
    let mut drained = 0;
    tokio::pin!(future);
    loop {
        if Instant::now() >= deadline {
            return Err(NativeLogindErrorV1::SourceLost);
        }
        tokio::select! {
            biased;
            message = stream.next() => {
                let message = message.ok_or(NativeLogindErrorV1::SourceLost)?.map_err(|_| NativeLogindErrorV1::SourceLost)?;
                if let Some(event) = event(&message, binding)? { return Ok(Guarded::Event(event)); }
                drained += 1;
                if drained == QUEUE_CAPACITY { tokio::task::yield_now().await; drained = 0; }
            }
            () = tokio::time::sleep_until(deadline) => return Err(NativeLogindErrorV1::SourceLost),
            result = &mut future => {
                if Instant::now() >= deadline { return Err(NativeLogindErrorV1::SourceLost); }
                return result.map(Guarded::Complete);
            }
        }
    }
}

async fn quiesce(
    observer: &NativeLifecycleObserverV1,
    status: &mut watch::Receiver<Status>,
    budget: Duration,
) -> Result<(), NativeLogindErrorV1> {
    observer.lock();
    let revision = observer.sender.borrow().revision;
    let deadline = Instant::now() + budget;
    timeout(budget, async {
        loop {
            let current = *status.borrow_and_update();
            let closed = status.has_changed().is_err();
            if (current.revision >= revision || closed)
                && matches!(
                    current.state,
                    FirstDeviceUnlockStateV1::Locked
                        | FirstDeviceUnlockStateV1::Fenced
                        | FirstDeviceUnlockStateV1::Unavailable
                )
            {
                return Ok(());
            }
            if closed {
                // A terminal unsafe state cannot advance; do not spin on a
                // permanently-ready closed channel or infer quiescence.
                return Err(NativeLogindErrorV1::CleanupUnconfirmed);
            }
            // Closure while suspended is an observation to recheck, just like
            // closure before the loop. It is not itself a cleanup result. The
            // unchanged safe-state and original-deadline checks still apply.
            let _ = status.changed().await;
        }
    })
    .await
    .map_err(|_| NativeLogindErrorV1::CleanupUnconfirmed)??;
    if Instant::now() >= deadline {
        return Err(NativeLogindErrorV1::CleanupUnconfirmed);
    }
    Ok(())
}

async fn properties(
    connection: &Connection,
    binding: &Binding,
) -> Result<HashMap<String, OwnedValue>, NativeLogindErrorV1> {
    let message = connection
        .call_method(
            Some(binding.owner.as_str()),
            binding.path.as_str(),
            Some(PROPERTIES),
            "GetAll",
            &(SESSION,),
        )
        .await
        .map_err(|_| NativeLogindErrorV1::SourceLost)?;
    reply(&message, binding.owner.as_str(), 0)?;
    let PropertyMap(values) = message
        .body()
        .deserialize::<PropertyMap>()
        .map_err(|_| NativeLogindErrorV1::SourceLost)?;
    if values.len() > 64 {
        return Err(NativeLogindErrorV1::SourceLost);
    }
    Ok(values)
}

fn value<'a>(
    values: &'a HashMap<String, OwnedValue>,
    name: &str,
) -> Result<&'a OwnedValue, NativeLogindErrorV1> {
    values.get(name).ok_or(NativeLogindErrorV1::SourceLost)
}
fn string(values: &HashMap<String, OwnedValue>, name: &str) -> Result<String, NativeLogindErrorV1> {
    let value =
        <&str>::try_from(value(values, name)?).map_err(|_| NativeLogindErrorV1::SourceLost)?;
    if value.is_empty() || value.len() > 128 {
        return Err(NativeLogindErrorV1::SourceLost);
    }
    Ok(value.to_owned())
}
fn boolean(values: &HashMap<String, OwnedValue>, name: &str) -> Result<bool, NativeLogindErrorV1> {
    bool::try_from(value(values, name)?).map_err(|_| NativeLogindErrorV1::SourceLost)
}
fn user(values: &HashMap<String, OwnedValue>) -> Result<u32, NativeLogindErrorV1> {
    let (uid, _): (u32, OwnedObjectPath) = value(values, "User")?
        .try_clone()
        .map_err(|_| NativeLogindErrorV1::SourceLost)?
        .try_into()
        .map_err(|_| NativeLogindErrorV1::SourceLost)?;
    Ok(uid)
}
async fn manager_property(
    connection: &Connection,
    binding: &Binding,
    name: &str,
) -> Result<OwnedValue, NativeLogindErrorV1> {
    let message = connection
        .call_method(
            Some(binding.owner.as_str()),
            MANAGER_PATH,
            Some(PROPERTIES),
            "Get",
            &(MANAGER, name),
        )
        .await
        .map_err(|_| NativeLogindErrorV1::SourceLost)?;
    reply(&message, binding.owner.as_str(), 0)?;
    message
        .body()
        .deserialize()
        .map_err(|_| NativeLogindErrorV1::SourceLost)
}
async fn session_path(
    connection: &Connection,
    owner: &str,
) -> Result<OwnedObjectPath, NativeLogindErrorV1> {
    // Zero asks login1 to resolve the authenticated D-Bus caller, avoiding PID
    // namespace translation and arbitrary session selection from environment.
    let message = connection
        .call_method(
            Some(owner),
            MANAGER_PATH,
            Some(MANAGER),
            "GetSessionByPID",
            &(0_u32,),
        )
        .await
        .map_err(|_| NativeLogindErrorV1::UnsupportedSession)?;
    reply(&message, owner, 0)?;
    let path: OwnedObjectPath = message
        .body()
        .deserialize()
        .map_err(|_| NativeLogindErrorV1::SourceLost)?;
    if path.as_str().len() > 256
        || !path
            .as_str()
            .starts_with("/org/freedesktop/login1/session/")
    {
        return Err(NativeLogindErrorV1::UnsupportedSession);
    }
    Ok(path)
}
async fn snapshot(
    connection: &Connection,
    binding: &Binding,
) -> Result<Snapshot, NativeLogindErrorV1> {
    let owner = bus_owner(connection).await?;
    if owner != binding.owner || session_path(connection, owner.as_str()).await? != binding.path {
        return Err(NativeLogindErrorV1::SourceLost);
    }
    let values = properties(connection, binding).await?;
    let snapshot = Snapshot {
        id: string(&values, "Id")?,
        uid: user(&values)?,
        remote: boolean(&values, "Remote")?,
        kind: string(&values, "Type")?,
        class: string(&values, "Class")?,
        active: boolean(&values, "Active")?,
        state: string(&values, "State")?,
        locked: boolean(&values, "LockedHint")?,
        idle: boolean(&values, "IdleHint")?,
        sleeping: bool::try_from(manager_property(connection, binding, "PreparingForSleep").await?)
            .map_err(|_| NativeLogindErrorV1::SourceLost)?,
        incarnation: Incarnation::from_properties(&values)?,
    };
    snapshot.validate(binding)?;
    let final_owner = bus_owner(connection).await?;
    if final_owner != binding.owner
        || session_path(connection, binding.owner.as_str()).await? != binding.path
    {
        return Err(NativeLogindErrorV1::SourceLost);
    }
    Ok(snapshot)
}

async fn inhibitor(
    connection: &Connection,
    stream: &mut MessageStream,
    binding: &Binding,
) -> Result<Guarded<OwnedFd>, NativeLogindErrorV1> {
    let sender = connection
        .unique_name()
        .ok_or(NativeLogindErrorV1::SourceLost)?;
    let request = Message::method_call(MANAGER_PATH, "Inhibit")
        .sender(sender)
        .destination(binding.owner.as_str())
        .interface(MANAGER)
        .build(&(
            "sleep",
            "Wobbegong",
            "Drop endpoint custody before sleep",
            "delay",
        ))
        .map_err(|_| NativeLogindErrorV1::InhibitorUnavailable)?;
    let serial = request.primary_header().serial_num();
    guarded_inhibitor_reply(Pin::new(stream), binding, serial, connection.send(&request)).await
}

async fn guarded_inhibitor_reply<S, F>(
    mut stream: Pin<&mut S>,
    binding: &Binding,
    serial: NonZeroU32,
    outbound: F,
) -> Result<Guarded<OwnedFd>, NativeLogindErrorV1>
where
    S: Stream<Item = zbus::Result<Message>>,
    F: Future<Output = zbus::Result<()>>,
{
    let deadline = Instant::now() + CALL_LIMIT;
    let mut drained = 0;
    let mut write_complete = false;
    tokio::pin!(outbound);
    loop {
        if Instant::now() >= deadline {
            return Err(NativeLogindErrorV1::SourceLost);
        }
        tokio::select! {
            biased;
            message = stream.next() => {
                let message = message
                    .ok_or(NativeLogindErrorV1::SourceLost)?
                    .map_err(|_| NativeLogindErrorV1::SourceLost)?;
                if message.header().reply_serial() == Some(serial) {
                    if Instant::now() >= deadline {
                        return Err(NativeLogindErrorV1::SourceLost);
                    }
                    return inhibitor_response(&message, serial, binding.owner.as_str())
                        .map(Guarded::Complete);
                }
                if let Some(event) = event(&message, Some(binding))? {
                    return Ok(Guarded::Event(event));
                }
                drained += 1;
                if drained == QUEUE_CAPACITY {
                    tokio::task::yield_now().await;
                    drained = 0;
                }
            }
            () = tokio::time::sleep_until(deadline) => {
                return Err(NativeLogindErrorV1::SourceLost);
            }
            result = &mut outbound, if !write_complete => {
                if Instant::now() >= deadline {
                    return Err(NativeLogindErrorV1::SourceLost);
                }
                result.map_err(|_| NativeLogindErrorV1::InhibitorUnavailable)?;
                write_complete = true;
            }
        }
    }
}

fn inhibitor_response(
    message: &Message,
    serial: NonZeroU32,
    owner: &str,
) -> Result<OwnedFd, NativeLogindErrorV1> {
    bounded(message)?;
    let header = message.header();
    if header.reply_serial() != Some(serial) {
        return Err(NativeLogindErrorV1::SourceLost);
    }
    match header.message_type() {
        Type::MethodReturn => {
            reply(message, owner, 1)?;
            message
                .body()
                .deserialize()
                .map_err(|_| NativeLogindErrorV1::InhibitorDescriptorUnavailable)
        }
        Type::Error => Err(inhibitor_error_response(message, owner)),
        Type::MethodCall | Type::Signal => Err(NativeLogindErrorV1::SourceLost),
    }
}

fn inhibitor_error_response(message: &Message, owner: &str) -> NativeLogindErrorV1 {
    if !message.data().fds().is_empty() {
        return NativeLogindErrorV1::SourceLost;
    }
    let header = message.header();
    let Some(name) = header.error_name() else {
        return NativeLogindErrorV1::SourceLost;
    };
    let body = message.body();
    let detail = if body.is_empty() {
        None
    } else {
        match body.deserialize::<&str>() {
            Ok(detail) => Some(detail),
            Err(_) => return NativeLogindErrorV1::SourceLost,
        }
    };
    inhibitor_reply_error(
        name.as_str(),
        detail,
        header.sender().map(zbus::names::UniqueName::as_str),
        owner,
    )
}

fn inhibitor_reply_error(
    name: &str,
    detail: Option<&str>,
    sender: Option<&str>,
    owner: &str,
) -> NativeLogindErrorV1 {
    match sender {
        Some(sender) if sender == owner => inhibitor_method_error(name, true),
        Some(sender) if sender == BUS => inhibitor_bus_error(name, detail),
        _ => NativeLogindErrorV1::InhibitorUnexpectedReplySource,
    }
}

fn inhibitor_bus_error(name: &str, detail: Option<&str>) -> NativeLogindErrorV1 {
    if name == INHIBITOR_LIMITS_EXCEEDED {
        if detail.is_some_and(|detail| detail.ends_with("has a full message queue")) {
            NativeLogindErrorV1::InhibitorQueueFull
        } else if detail.is_some_and(|detail| detail.to_ascii_lowercase().contains("queue")) {
            NativeLogindErrorV1::InhibitorBusQueueDetail
        } else if detail.is_some_and(|detail| detail.to_ascii_lowercase().contains("match")) {
            NativeLogindErrorV1::InhibitorBusMatchRuleDetail
        } else if detail.is_some_and(|detail| {
            let detail = detail.to_ascii_lowercase();
            detail.contains("size") || detail.contains("bytes")
        }) {
            NativeLogindErrorV1::InhibitorBusMessageSizeDetail
        } else if detail.is_some_and(|detail| {
            let detail = detail.to_ascii_lowercase();
            detail.contains("pending") || detail.contains("reply")
        }) {
            NativeLogindErrorV1::InhibitorBusPendingReplyDetail
        } else if detail.is_some_and(|detail| detail.to_ascii_lowercase().contains("connection")) {
            NativeLogindErrorV1::InhibitorBusConnectionDetail
        } else if detail.is_none() {
            NativeLogindErrorV1::InhibitorBusLimitsExceededNoDetail
        } else {
            NativeLogindErrorV1::InhibitorBusLimitsExceeded
        }
    } else {
        NativeLogindErrorV1::InhibitorBusRefused
    }
}

fn inhibitor_method_error(name: &str, from_bound_owner: bool) -> NativeLogindErrorV1 {
    if !from_bound_owner {
        return NativeLogindErrorV1::InhibitorRefused;
    }
    match name {
        INHIBITOR_ACCESS_DENIED => NativeLogindErrorV1::InhibitorAccessDenied,
        INHIBITOR_INVALID_ARGUMENTS => NativeLogindErrorV1::InhibitorInvalidArguments,
        INHIBITOR_NO_SESSION => NativeLogindErrorV1::InhibitorSessionUnavailable,
        INHIBITOR_OPERATION_IN_PROGRESS => NativeLogindErrorV1::InhibitorOperationInProgress,
        INHIBITOR_LIMITS_EXCEEDED => NativeLogindErrorV1::InhibitorLimitReached,
        _ => NativeLogindErrorV1::InhibitorRefused,
    }
}

#[cfg(test)]
mod inhibitor_error_tests {
    use super::{
        Binding, CALL_LIMIT, INHIBITOR_ACCESS_DENIED, INHIBITOR_INVALID_ARGUMENTS,
        INHIBITOR_LIMITS_EXCEEDED, INHIBITOR_NO_SESSION, INHIBITOR_OPERATION_IN_PROGRESS, MANAGER,
        MANAGER_PATH, MAX_MESSAGE, NativeLogindErrorV1, PROPERTIES, guarded_inhibitor_reply,
        inhibitor_bus_error, inhibitor_method_error, inhibitor_reply_error, inhibitor_response,
    };
    use futures_util::stream;
    use std::collections::HashMap;
    use std::future::pending;
    use std::num::NonZeroU32;
    use std::os::unix::net::UnixStream;
    use std::pin::Pin;
    use zbus::Message;
    use zbus::wire::{OwnedFd, OwnedVariant as OwnedValue};

    fn inhibitor_request(serial: u32) -> Message {
        Message::method_call(MANAGER_PATH, "Inhibit")
            .sender(":1.7")
            .destination(":1.42")
            .interface(MANAGER)
            .serial(NonZeroU32::new(serial).unwrap())
            .build(&(
                "sleep",
                "Wobbegong",
                "Drop endpoint custody before sleep",
                "delay",
            ))
            .unwrap()
    }

    fn inhibitor_error_reply(
        request: &Message,
        sender: Option<&str>,
        name: &str,
        detail: Option<&str>,
    ) -> Message {
        let mut builder = Message::error(&request.header(), name);
        if let Some(sender) = sender {
            builder = builder.sender(sender);
        }
        match detail {
            Some(detail) => builder.build(&detail).unwrap(),
            None => builder.build(&()).unwrap(),
        }
    }

    fn inhibitor_binding() -> Binding {
        Binding {
            owner: ":1.42".try_into().unwrap(),
            owner_uid: 0,
            path: "/org/freedesktop/login1/session/fixture"
                .try_into()
                .unwrap(),
            uid: 1000,
            id: "fixture".into(),
            incarnation: None,
        }
    }

    fn owned_fd() -> OwnedFd {
        let (held, peer) = UnixStream::pair().unwrap();
        drop(peer);
        std::os::fd::OwnedFd::from(held).into()
    }

    #[test]
    fn recognized_method_errors_map_to_fixed_categories() {
        let cases = [
            (
                INHIBITOR_ACCESS_DENIED,
                NativeLogindErrorV1::InhibitorAccessDenied,
            ),
            (
                INHIBITOR_INVALID_ARGUMENTS,
                NativeLogindErrorV1::InhibitorInvalidArguments,
            ),
            (
                INHIBITOR_NO_SESSION,
                NativeLogindErrorV1::InhibitorSessionUnavailable,
            ),
            (
                INHIBITOR_OPERATION_IN_PROGRESS,
                NativeLogindErrorV1::InhibitorOperationInProgress,
            ),
            (
                INHIBITOR_LIMITS_EXCEEDED,
                NativeLogindErrorV1::InhibitorLimitReached,
            ),
            (
                "org.freedesktop.login1.Unrecognized",
                NativeLogindErrorV1::InhibitorRefused,
            ),
        ];
        for (name, expected) in cases {
            assert_eq!(inhibitor_method_error(name, true), expected);
            assert_eq!(
                inhibitor_method_error(name, false),
                NativeLogindErrorV1::InhibitorRefused
            );
        }
    }

    #[test]
    fn raw_standard_error_requires_bound_sender_and_exact_reply() {
        let request = inhibitor_request(41);
        let serial = request.primary_header().serial_num();
        let accepted = inhibitor_error_reply(
            &request,
            Some(":1.42"),
            INHIBITOR_ACCESS_DENIED,
            Some("fixture inhibitor refused"),
        );
        assert_eq!(
            inhibitor_response(&accepted, serial, ":1.42").unwrap_err(),
            NativeLogindErrorV1::InhibitorAccessDenied
        );

        for sender in [Some(":1.99"), None] {
            let refused = inhibitor_error_reply(
                &request,
                sender,
                INHIBITOR_ACCESS_DENIED,
                Some("fixture inhibitor refused"),
            );
            assert_eq!(
                inhibitor_response(&refused, serial, ":1.42").unwrap_err(),
                NativeLogindErrorV1::InhibitorUnexpectedReplySource
            );
        }

        let wrong_serial = Message::error(&request.header(), INHIBITOR_ACCESS_DENIED)
            .sender(":1.42")
            .reply_serial(NonZeroU32::new(42))
            .build(&"fixture inhibitor refused")
            .unwrap();
        assert_eq!(
            inhibitor_response(&wrong_serial, serial, ":1.42").unwrap_err(),
            NativeLogindErrorV1::SourceLost
        );

        let wrong_type = Message::method_call(MANAGER_PATH, "Inhibit")
            .sender(":1.42")
            .reply_serial(Some(serial))
            .build(&())
            .unwrap();
        assert_eq!(
            inhibitor_response(&wrong_type, serial, ":1.42").unwrap_err(),
            NativeLogindErrorV1::SourceLost
        );
    }

    #[test]
    fn malformed_raw_error_detail_fails_closed() {
        let request = inhibitor_request(43);
        let serial = request.primary_header().serial_num();
        let malformed = Message::error(&request.header(), INHIBITOR_ACCESS_DENIED)
            .sender(":1.42")
            .build(&7_u32)
            .unwrap();
        assert_eq!(
            inhibitor_response(&malformed, serial, ":1.42").unwrap_err(),
            NativeLogindErrorV1::SourceLost
        );
    }

    #[test]
    fn malformed_raw_returns_and_descriptor_counts_fail_closed() {
        let request = inhibitor_request(44);
        let serial = request.primary_header().serial_num();

        let missing = Message::method_return(&request.header())
            .sender(":1.42")
            .build(&())
            .unwrap();
        assert_eq!(
            inhibitor_response(&missing, serial, ":1.42").unwrap_err(),
            NativeLogindErrorV1::SourceLost
        );

        let excessive = Message::method_return(&request.header())
            .sender(":1.42")
            .build(&(owned_fd(), owned_fd()))
            .unwrap();
        assert_eq!(
            inhibitor_response(&excessive, serial, ":1.42").unwrap_err(),
            NativeLogindErrorV1::SourceLost
        );

        let malformed = Message::method_return(&request.header())
            .sender(":1.42")
            .build(&(owned_fd(), 7_u32))
            .unwrap();
        assert_eq!(
            inhibitor_response(&malformed, serial, ":1.42").unwrap_err(),
            NativeLogindErrorV1::InhibitorDescriptorUnavailable
        );

        let error_with_fd = Message::error(&request.header(), INHIBITOR_ACCESS_DENIED)
            .sender(":1.42")
            .build(&owned_fd())
            .unwrap();
        assert_eq!(
            inhibitor_response(&error_with_fd, serial, ":1.42").unwrap_err(),
            NativeLogindErrorV1::SourceLost
        );

        let oversized = Message::error(&request.header(), INHIBITOR_ACCESS_DENIED)
            .sender(":1.42")
            .build(&"x".repeat(MAX_MESSAGE + 1))
            .unwrap();
        assert_eq!(
            inhibitor_response(&oversized, serial, ":1.42").unwrap_err(),
            NativeLogindErrorV1::SourceLost
        );
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn ready_traffic_cannot_extend_inhibitor_deadline() {
        let binding = inhibitor_binding();
        let unrelated = Message::signal(MANAGER_PATH, PROPERTIES, "PropertiesChanged")
            .sender(binding.owner.as_str())
            .build(&(
                MANAGER,
                HashMap::from([("Inhibitors", OwnedValue::from(true))]),
                Vec::<&str>::new(),
            ))
            .unwrap();
        let mut traffic =
            stream::repeat_with(move || Ok::<Message, zbus::Error>(unrelated.clone()));
        let wait = guarded_inhibitor_reply(
            Pin::new(&mut traffic),
            &binding,
            NonZeroU32::new(45).unwrap(),
            pending::<zbus::Result<()>>(),
        );
        let advance = async {
            tokio::task::yield_now().await;
            tokio::time::advance(CALL_LIMIT).await;
        };
        let (result, ()) = tokio::join!(wait, advance);
        assert!(matches!(result, Err(NativeLogindErrorV1::SourceLost)));
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn reply_at_deadline_is_not_accepted() {
        let binding = inhibitor_binding();
        let request = inhibitor_request(46);
        let serial = request.primary_header().serial_num();
        let reply = Message::method_return(&request.header())
            .sender(binding.owner.as_str())
            .build(&owned_fd())
            .unwrap();
        let late = stream::once(async move {
            tokio::time::sleep(CALL_LIMIT).await;
            Ok::<Message, zbus::Error>(reply)
        });
        tokio::pin!(late);
        let result = guarded_inhibitor_reply(
            late.as_mut(),
            &binding,
            serial,
            pending::<zbus::Result<()>>(),
        )
        .await;
        assert!(matches!(result, Err(NativeLogindErrorV1::SourceLost)));
    }

    #[test]
    fn bus_queue_limit_uses_fixed_category_without_retaining_reply_detail() {
        assert_eq!(
            inhibitor_bus_error(
                INHIBITOR_LIMITS_EXCEEDED,
                Some("The destination service has a full message queue")
            ),
            NativeLogindErrorV1::InhibitorQueueFull
        );
        assert_eq!(
            inhibitor_bus_error(INHIBITOR_LIMITS_EXCEEDED, Some("other details")),
            NativeLogindErrorV1::InhibitorBusLimitsExceeded
        );
        assert_eq!(
            inhibitor_bus_error(INHIBITOR_LIMITS_EXCEEDED, Some("queue limit exceeded")),
            NativeLogindErrorV1::InhibitorBusQueueDetail
        );
        assert_eq!(
            inhibitor_bus_error(INHIBITOR_LIMITS_EXCEEDED, Some("match rule limit exceeded")),
            NativeLogindErrorV1::InhibitorBusMatchRuleDetail
        );
        assert_eq!(
            inhibitor_bus_error(INHIBITOR_LIMITS_EXCEEDED, Some("message size exceeded")),
            NativeLogindErrorV1::InhibitorBusMessageSizeDetail
        );
        assert_eq!(
            inhibitor_bus_error(INHIBITOR_LIMITS_EXCEEDED, Some("connection limit exceeded")),
            NativeLogindErrorV1::InhibitorBusConnectionDetail
        );
        assert_eq!(
            inhibitor_bus_error(INHIBITOR_LIMITS_EXCEEDED, Some("too many pending replies")),
            NativeLogindErrorV1::InhibitorBusPendingReplyDetail
        );
        assert_eq!(
            inhibitor_bus_error(INHIBITOR_LIMITS_EXCEEDED, None),
            NativeLogindErrorV1::InhibitorBusLimitsExceededNoDetail
        );
        assert_eq!(
            inhibitor_bus_error(INHIBITOR_ACCESS_DENIED, Some("has a full message queue")),
            NativeLogindErrorV1::InhibitorBusRefused
        );
    }

    #[test]
    fn inhibitor_reply_sender_is_compared_only_to_bound_login1_or_bus_name() {
        assert_eq!(
            inhibitor_reply_error(
                INHIBITOR_LIMITS_EXCEEDED,
                Some("other"),
                Some(":1.42"),
                ":1.42"
            ),
            NativeLogindErrorV1::InhibitorLimitReached
        );
        assert_eq!(
            inhibitor_reply_error(
                INHIBITOR_LIMITS_EXCEEDED,
                Some("other"),
                Some("org.freedesktop.DBus"),
                ":1.42"
            ),
            NativeLogindErrorV1::InhibitorBusLimitsExceeded
        );
        assert_eq!(
            inhibitor_reply_error(
                INHIBITOR_LIMITS_EXCEEDED,
                Some("other"),
                Some(":1.99"),
                ":1.42"
            ),
            NativeLogindErrorV1::InhibitorUnexpectedReplySource
        );
        assert_eq!(
            inhibitor_reply_error(INHIBITOR_LIMITS_EXCEEDED, Some("other"), None, ":1.42"),
            NativeLogindErrorV1::InhibitorUnexpectedReplySource
        );
    }
}

async fn setup(
    connection: &Connection,
    stream: &mut MessageStream,
    expected_owner_uid: u32,
) -> Result<Binding, NativeLogindErrorV1> {
    let setup = async {
        add_rule(
            connection,
            MatchRule::builder()
                .msg_type(Type::Signal)
                .sender(BUS)
                .interface(BUS)
                .member("NameOwnerChanged")
                .add_arg(SERVICE)
                .build()
                .map_err(|_| NativeLogindErrorV1::SourceLost)?,
        )
        .await?;
        let owner = bus_owner(connection).await?;
        let root = bus_user(connection, owner.as_str()).await?;
        if root != expected_owner_uid {
            return Err(NativeLogindErrorV1::SourceUnavailable);
        }
        let uid = bus_user(
            connection,
            connection
                .unique_name()
                .ok_or(NativeLogindErrorV1::SourceLost)?
                .as_str(),
        )
        .await?;
        add_rule(
            connection,
            MatchRule::builder()
                .msg_type(Type::Signal)
                .sender(owner.as_str())
                .path_namespace(MANAGER_PATH)
                .build()
                .map_err(|_| NativeLogindErrorV1::SourceLost)?,
        )
        .await?;
        let path = session_path(connection, owner.as_str()).await?;
        Ok(Binding {
            owner,
            owner_uid: root,
            path,
            uid,
            id: String::new(),
            incarnation: None,
        })
    };
    match guarded(stream, None, setup).await? {
        Guarded::Complete(binding) => Ok(binding),
        Guarded::Event(_) => Err(NativeLogindErrorV1::SourceLost),
    }
}

// Keep one visibly ordered source/inhibitor/query loop for the same connection.
#[allow(clippy::too_many_lines)]
async fn adapter(
    connection: Connection,
    expected_owner_uid: u32,
    observer: &NativeLifecycleObserverV1,
    mut status: watch::Receiver<Status>,
    mut stop: oneshot::Receiver<()>,
    ready: oneshot::Sender<Result<(), NativeLogindErrorV1>>,
    mut queries: mpsc::Receiver<client::Query>,
) -> Result<(), NativeLogindErrorV1> {
    let _revoke = RevokeOnDrop(observer.clone());
    let mut stream = MessageStream::from(&connection);
    let mut retained_inhibitor = InhibitorLease {
        observer: observer.clone(),
        fd: None,
    };
    let mut budget = MAX_CLEANUP;
    let mut ready = Some(ready);
    let result = async {
        let mut binding = setup(&connection, &mut stream, expected_owner_uid).await?;
        // Bind immutable session identity after subscription, then obtain a new
        // complete snapshot. Events during startup cause refusal, never guessing.
        match guarded(&mut stream, Some(&binding), properties(&connection, &binding)).await? {
            Guarded::Complete(values) => {
                binding.id = string(&values, "Id")?;
                binding.incarnation = Some(Incarnation::from_properties(&values)?);
            },
            Guarded::Event(_) => return Err(NativeLogindErrorV1::SourceLost),
        }
        let initial = match guarded(&mut stream, Some(&binding), snapshot(&connection, &binding)).await? {
            Guarded::Complete(snapshot) => snapshot,
            Guarded::Event(_) => return Err(NativeLogindErrorV1::SourceLost),
        };
        let limit = match guarded(&mut stream, Some(&binding), manager_property(&connection, &binding, "InhibitDelayMaxUSec")).await? {
            Guarded::Complete(value) => u64::try_from(value)
                .map_err(|_| NativeLogindErrorV1::InhibitorLimitUnavailable)?,
            Guarded::Event(_) => return Err(NativeLogindErrorV1::SourceLost),
        };
        if limit < 2_000 {
            return Err(NativeLogindErrorV1::InhibitorLimitUnavailable);
        }
        budget = Duration::from_micros(limit / 2).min(MAX_CLEANUP);
        let mut policy = Policy::default();
        policy.project(&initial);
        loop {
            if stop.try_recv() != Err(oneshot::error::TryRecvError::Empty) { break; }
            if status.has_changed().is_err() { return Err(NativeLogindErrorV1::SourceLost); }
            if policy.sleeping && retained_inhibitor.fd.is_some() {
                retained_inhibitor.release_after_quiescence(&mut status, budget).await?;
            }
            if !policy.sleeping && retained_inhibitor.fd.is_none() {
                match inhibitor(&connection, &mut stream, &binding).await? {
                    Guarded::Complete(fd) => {
                        retained_inhibitor.fd = Some(fd);
                        #[cfg(test)]
                        desktop_tests::record(desktop_tests::AuditKind::Acquired, observer.sender.borrow().revision);
                    }
                    Guarded::Event(event) => { policy.apply(event, observer); continue; }
                }
            }
            match guarded(&mut stream, Some(&binding), snapshot(&connection, &binding)).await? {
                Guarded::Complete(snapshot) => {
                    let projection = policy.project(&snapshot);
                    observer.observe(projection);
                    #[cfg(test)]
                    desktop_tests::record(
                        desktop_tests::AuditKind::Projection {
                            value: projection, locked: snapshot.locked, idle: snapshot.idle,
                        },
                        observer.sender.borrow().revision,
                    );
                    if let Some(ready) = ready.take() { let _ = ready.send(Ok(())); }
                }
                Guarded::Event(event) => { policy.apply(event, observer); }
            }
            if policy.sleeping && retained_inhibitor.fd.is_some() {
                retained_inhibitor.release_after_quiescence(&mut status, budget).await?;
            }
            let poll = sleep(POLL_INTERVAL);
            tokio::pin!(poll);
            let mut drained = 0;
            loop {
                tokio::select! {
                    biased;
                    _ = &mut stop => return Ok(()),
                    () = &mut poll => break,
                    message = stream.next() => {
                        let message = message.ok_or(NativeLogindErrorV1::SourceLost)?.map_err(|_| NativeLogindErrorV1::SourceLost)?;
                        if let Some(event) = event(&message, Some(&binding))? {
                            policy.apply(event, observer);
                            break;
                        }
                        drained += 1;
                        if drained == QUEUE_CAPACITY { tokio::task::yield_now().await; drained = 0; }
                    }
                    request = queries.recv() => {
                        let mut request = request.ok_or(NativeLogindErrorV1::SourceLost)?;
                        // A retired attachment has no receiver for this old
                        // observation. It cannot authorize membership or force
                        // the shared source to fail after its owner epoch moves.
                        if request.answer.is_closed() {
                            break;
                        }
                        #[cfg(feature = "native-linux-client-session-evidence")]
                        let checked = {
                            let (pid, uid, pidfd, answer) = request.check_parts();
                            let check = guarded(&mut stream, Some(&binding), client::check(&connection, &binding, pid, uid, pidfd));
                            tokio::pin!(check);
                            tokio::select! {
                                biased;
                                result = &mut check => Some(result),
                                () = answer.closed() => None,
                            }
                        };
                        #[cfg(not(feature = "native-linux-client-session-evidence"))]
                        let checked = Some(guarded(&mut stream, Some(&binding), client::check(&connection, &binding, &request)).await);
                        let Some(checked) = checked else { break };
                        match checked? {
                            Guarded::Complete(()) => {
                                let observation = *observer.sender.borrow();
                                let current = *status.borrow();
                                let now = Instant::now();
                                if observation.value != Observed::Active || observation.revision != request.revision
                                    || status.has_changed().is_err()
                                {
                                    return Err(NativeLogindErrorV1::SourceLost);
                                }
                                // The caller may retire while the same-source
                                // process check is in flight. Never inspect a
                                // stale reply as authority or make its old
                                // epoch a source-wide failure.
                                if request.answer.is_closed() {
                                    break;
                                }
                                if current.revision != request.revision
                                    || current.epoch != request.epoch || now >= request.deadline
                                    || current.idle_deadline.is_some_and(|deadline| now >= deadline)
                                {
                                    return Err(NativeLogindErrorV1::SourceLost);
                                }
                                request.respond(&binding, observation.revision)?;
                            }
                            Guarded::Event(event) => {
                                policy.apply(event, observer);
                                let _ = request.answer.send(Err(NativeLogindErrorV1::SourceLost));
                            }
                        }
                        break;
                    }
                }
            }
        }
        Ok(())
    }.await;
    observer.observe(Observed::SourceLost);
    let cleanup = retained_inhibitor
        .release_after_quiescence(&mut status, budget)
        .await;
    #[cfg(all(test, feature = "native-linux-core-unlock-context-tests"))]
    fixture_tests::unlock_context_tests::record_source_exit(
        result.as_ref().err().copied(),
        cleanup.as_ref().err().copied(),
    );
    drop(retained_inhibitor);
    if let Some(ready) = ready {
        let _ = ready.send(Err(result
            .as_ref()
            .err()
            .copied()
            .unwrap_or(NativeLogindErrorV1::SourceLost)));
    }
    result.and(cleanup)
}

#[cfg(test)]
#[path = "native_logind/tests.rs"]
mod tests;

#[cfg(test)]
#[path = "native_logind/fixture_tests.rs"]
pub(super) mod fixture_tests;

#[cfg(test)]
#[path = "native_logind/desktop_tests.rs"]
mod desktop_tests;
