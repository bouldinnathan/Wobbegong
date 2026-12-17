//! Bounded profile/lifecycle state and the separately checked content reader.
use contract::{
    command::{CommandKindV1, ReferenceKindV1, UntrustedCommandV1, UntrustedReferenceV1},
    response::{
        CleanupStateV1, CompletionV1, ControlDispositionV1, EffectDispositionV1, LifecycleStateV1,
        RefusalV1, UntrustedViewV1, ViewKindV1,
    },
};
use session::{
    GuiCommandQueuedV1, GuiPeerProgressV1, LinuxGuiPeerV1, PeerObservationEventV1,
    PeerRequestEventV1, PeerViewEventV1, ProtocolQueueResultV1, TerminalRetirementV1,
    ViewControlResultV1,
};

#[path = "profile_observations.rs"]
mod observations;
use observations::{Change, Observation, Snapshot};

#[path = "profile_content.rs"]
mod content;
pub(super) use content::Pick as ContactPick;
pub(super) use content::compose::{MAX_BYTES as COMPOSE_BYTES, fits_insert as compose_fits_insert};
pub(super) use content::{Action as ContentAction, PaintState as ContentPaintState};

// A passive native subscription publishes again after a mutation. Stop it
// before requesting abandonment, just as for Unlock/Lock, without retiring or
// renewing the original preview. The core still owns every admission check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Abandonment {
    Idle,
    Stopping,
    Running,
}
impl Abandonment {
    fn begin(&mut self, observation: &mut Observation) -> Result<(), ()> {
        if *self != Self::Idle {
            return Err(());
        }
        observation.stop()?;
        *self = Self::Stopping;
        Ok(())
    }
    fn ready(self, observation: &Observation) -> bool {
        self == Self::Stopping && observation.empty()
    }
    fn submitted(&mut self, observation: &Observation) -> Result<(), ()> {
        if !self.ready(observation) {
            return Err(());
        }
        *self = Self::Running;
        Ok(())
    }
    fn complete(self, contents: &content::Contents) -> bool {
        self == Self::Running && !contents.active() && !contents.may_have_effect()
    }
    fn allows_clear(self, action: ContentAction, contents: &content::Contents) -> bool {
        self == Self::Running && action == ContentAction::Clear && contents.can_clear_outcome()
    }
    fn allows_contact(self, action: ContentAction, contents: &content::Contents) -> bool {
        self == Self::Running && contents.can_continue_contact(action)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Action {
    List,
    Select(u8),
    Unlock(u8),
    Lock(u8),
    Observe(u8),
    ObserveUnlocked(u8),
    Detach,
}
impl Action {
    fn command(self) -> CommandKindV1 {
        match self {
            Self::List => CommandKindV1::ListProfiles,
            Self::Select(_) => CommandKindV1::SelectProfile,
            Self::Unlock(_) => CommandKindV1::Unlock,
            Self::Lock(_) => CommandKindV1::Lock,
            Self::Observe(_) | Self::ObserveUnlocked(_) => CommandKindV1::ObserveLifecycle,
            Self::Detach => CommandKindV1::Detach,
        }
    }
    fn view(self) -> ViewKindV1 {
        match self {
            Self::List => ViewKindV1::ProfileList,
            Self::Select(_) | Self::Unlock(_) => ViewKindV1::Lifecycle,
            Self::Lock(_) => ViewKindV1::LockStatus,
            Self::Observe(_) | Self::ObserveUnlocked(_) => ViewKindV1::LifecycleSubscription,
            Self::Detach => ViewKindV1::Detached,
        }
    }
    fn observation_state(self) -> Option<LifecycleStateV1> {
        match self {
            Self::Observe(_) => Some(LifecycleStateV1::Locked),
            Self::ObserveUnlocked(_) => Some(LifecycleStateV1::Unlocked),
            _ => None,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Idle,
    Release,
    ReleaseReceipt,
    Relist,
    DetachStart,
    Sent,
    Accepted,
    Terminal,
    Consume,
    Available,
    Read,
    Retire,
    Receipt,
    Detached,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Event {
    None,
    Invalidated,
    Released,
    Finished,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WindowClose {
    Detach,
    Pending,
    Immediate,
}
struct Trace {
    phase: Phase,
    action: Action,
    number: u64,
    refusal: Option<RefusalV1>,
    invalidated: bool,
}
impl Trace {
    // The peer already checked transport correlation. Also bind the diagnostic
    // to this controller's original request and phase. It remains a fatal error.
    fn unsupported(&self, event: PeerRequestEventV1) -> bool {
        match (self.phase, event) {
            (
                Phase::Sent,
                PeerRequestEventV1::Rejected {
                    request_number,
                    command,
                    refusal: RefusalV1::Unsupported,
                },
            )
            | (
                Phase::Accepted,
                PeerRequestEventV1::Terminal {
                    request_number,
                    command,
                    completion: CompletionV1::Refused,
                    effect: EffectDispositionV1::NotApplicable,
                    refusal: Some(RefusalV1::Unsupported),
                },
            ) => request_number == self.number && command == self.action.command(),
            _ => false,
        }
    }
    #[cfg(feature = "linux-gtk-profile-window-tests")]
    fn fixture_phase(&self) -> &'static str {
        if matches!(self.action, Action::Observe(_) | Action::ObserveUnlocked(_)) {
            return "gtk-observation";
        }
        if !matches!(self.action, Action::Unlock(_)) {
            return "gtk-other";
        }
        match self.phase {
            Phase::Sent => "gtk-unlock-sent",
            Phase::Accepted => "gtk-unlock-accepted",
            Phase::Terminal => "gtk-unlock-terminal",
            Phase::Consume => "gtk-unlock-consume",
            Phase::Available => "gtk-unlock-await-view",
            Phase::Read => "gtk-unlock-read",
            Phase::Retire => "gtk-unlock-retire",
            Phase::Receipt => "gtk-unlock-await-ack",
            _ => "gtk-other",
        }
    }
    fn window_close(&self, connected: bool) -> WindowClose {
        if !connected {
            WindowClose::Immediate
        } else if self.action == Action::Detach && self.phase != Phase::Idle {
            WindowClose::Pending
        } else if self.phase == Phase::Idle {
            WindowClose::Detach
        } else {
            WindowClose::Immediate
        }
    }
    fn new() -> Self {
        Self {
            phase: Phase::Idle,
            action: Action::List,
            number: 0,
            refusal: None,
            invalidated: false,
        }
    }
    fn begin(&mut self, action: Action, number: u64) -> Result<(), ()> {
        if !(self.phase == Phase::Idle && action != Action::Detach
            || self.phase == Phase::Relist && action == Action::List
            || self.phase == Phase::DetachStart && action == Action::Detach)
            || number == 0
            || matches!(action, Action::Select(slot) | Action::Unlock(slot) | Action::Lock(slot) | Action::Observe(slot) | Action::ObserveUnlocked(slot) if !(1..=4).contains(&slot))
        {
            return Err(());
        }
        *self = Self {
            phase: Phase::Sent,
            action,
            number,
            refusal: None,
            invalidated: false,
        };
        Ok(())
    }
    fn refresh(&mut self) -> Result<(), ()> {
        if self.phase != Phase::Idle {
            return Err(());
        }
        *self = Self::new();
        self.phase = Phase::Release;
        Ok(())
    }
    /// Local bookkeeping only, immediately after the owner's retirement check.
    /// Every later release/relist queue still performs its own fresh checks.
    fn resume_refresh(&mut self, remaining: &Names) -> Result<(), ()> {
        if self.phase != Phase::Release
            || self.action != Action::List
            || self.number != 0
            || self.refusal.is_some()
            || self.invalidated
        {
            return Err(());
        }
        if remaining.0.iter().all(Option::is_none) {
            self.phase = Phase::Relist;
        }
        Ok(())
    }
    fn detach(&mut self) -> Result<(), ()> {
        if self.phase != Phase::Idle {
            return Err(());
        }
        *self = Self::new();
        self.action = Action::Detach;
        self.phase = Phase::DetachStart;
        Ok(())
    }
    fn fixed_view(&self, view: &UntrustedViewV1<'_>) -> bool {
        if let Some(expected) = self.action.observation_state() {
            return self.phase == Phase::Read
                && matches!(
                    view,
                    UntrustedViewV1::LifecycleSubscription { state, .. } if *state == expected
                );
        }
        self.phase == Phase::Read
            && self.invalidated
            && matches!(
                (self.action, view),
                (
                    Action::Select(_),
                    UntrustedViewV1::Lifecycle {
                        state: LifecycleStateV1::Locked
                    }
                ) | (
                    Action::Lock(_),
                    UntrustedViewV1::LockStatus {
                        state: LifecycleStateV1::Locked,
                        cleanup: CleanupStateV1::Unacknowledged
                    }
                ) | (
                    Action::Unlock(_),
                    UntrustedViewV1::Lifecycle {
                        state: LifecycleStateV1::Unlocked
                    }
                ) | (
                    Action::Detach,
                    UntrustedViewV1::Detached {
                        cleanup: CleanupStateV1::Unacknowledged
                    }
                )
            )
    }
    fn receipt_phase(&self) -> Phase {
        if self.action == Action::Detach {
            Phase::Detached
        } else {
            Phase::Idle
        }
    }
    fn event(&mut self, event: PeerRequestEventV1) -> Result<Event, ()> {
        if let PeerRequestEventV1::Observation(PeerObservationEventV1::Installed {
            installation_request_number,
            state,
        }) = event
        {
            return self.installed(installation_request_number, state);
        }
        if let PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
            state,
            terminal: false,
            ..
        }) = event
        {
            let expected = if matches!(self.action, Action::Unlock(_)) {
                LifecycleStateV1::Unlocked
            } else {
                LifecycleStateV1::Unavailable
            };
            if state != expected {
                return Err(());
            }
            return self.invalidate();
        }
        if let PeerRequestEventV1::ResourceReleaseReceipt {
            control_number,
            resource_kind,
            disposition,
        } = event
        {
            return self.resource_receipt(control_number, resource_kind, disposition);
        }
        self.request_event(event)
    }
    fn request_event(&mut self, event: PeerRequestEventV1) -> Result<Event, ()> {
        let number = self.number;
        let command = self.action.command();
        self.phase = match (self.phase, event) {
            (
                Phase::Sent,
                PeerRequestEventV1::Accepted {
                    request_number,
                    command: kind,
                },
            ) if request_number == number && kind == command => Phase::Accepted,
            (
                Phase::Sent,
                PeerRequestEventV1::Rejected {
                    request_number,
                    command: kind,
                    refusal,
                },
            ) if request_number == number
                && kind == command
                && recoverable(refusal)
                && self.action != Action::Detach
                && self.action.observation_state().is_none() =>
            {
                self.refusal = Some(refusal);
                Phase::Idle
            }
            (
                Phase::Accepted,
                PeerRequestEventV1::Terminal {
                    request_number,
                    command: kind,
                    completion: CompletionV1::Succeeded,
                    effect: EffectDispositionV1::NotApplicable,
                    refusal: None,
                },
            ) if request_number == number && kind == command => Phase::Terminal,
            (
                Phase::Accepted,
                PeerRequestEventV1::Terminal {
                    request_number,
                    command: kind,
                    completion: CompletionV1::Refused,
                    effect: EffectDispositionV1::NotApplicable,
                    refusal: Some(refusal),
                },
            ) if request_number == number
                && kind == command
                && recoverable(refusal)
                && self.action != Action::Detach
                && self.action.observation_state().is_none() =>
            {
                self.refusal = Some(refusal);
                Phase::Retire
            }
            (
                Phase::Terminal,
                PeerRequestEventV1::View(PeerViewEventV1::Ready {
                    request_number,
                    kind,
                }),
            ) if request_number == number && kind == self.action.view() => Phase::Consume,
            (
                Phase::Available,
                PeerRequestEventV1::View(PeerViewEventV1::Available {
                    request_number,
                    kind,
                }),
            ) if request_number == number
                && kind == self.action.view()
                && self.action.observation_state().is_none() =>
            {
                Phase::Read
            }
            (
                Phase::Receipt,
                PeerRequestEventV1::RetirementReceipt {
                    disposition: ControlDispositionV1::Applied,
                    ..
                },
            ) => self.receipt_phase(),
            _ => return Err(()),
        };
        Ok(if matches!(self.phase, Phase::Idle | Phase::Detached) {
            Event::Finished
        } else {
            Event::None
        })
    }
    fn installed(&mut self, number: u64, state: LifecycleStateV1) -> Result<Event, ()> {
        if self.phase != Phase::Available
            || number != self.number
            || self.action.observation_state() != Some(state)
        {
            return Err(());
        }
        self.phase = Phase::Read;
        Ok(Event::None)
    }
    fn invalidate(&mut self) -> Result<Event, ()> {
        // The independent control lane may overtake Accepted. Releases
        // are serial; either transition requires exactly one invalidation.
        let selecting = matches!(
            self.action,
            Action::Select(_) | Action::Unlock(_) | Action::Lock(_) | Action::Detach
        ) && matches!(
            self.phase,
            Phase::Sent | Phase::Accepted | Phase::Terminal | Phase::Consume | Phase::Available
        );
        let releasing = self.action == Action::List && self.phase == Phase::ReleaseReceipt;
        if self.invalidated || !(selecting || releasing) {
            return Err(());
        }
        self.invalidated = true;
        Ok(Event::Invalidated)
    }
    fn resource_receipt(
        &mut self,
        number: u64,
        kind: ReferenceKindV1,
        disposition: ControlDispositionV1,
    ) -> Result<Event, ()> {
        // The client has already checked exact control correlation. With one
        // release in flight, the ordered control lane places invalidation before
        // Applied; a stale name has no invalidation. Neither outcome is authority.
        if self.phase != Phase::ReleaseReceipt
            || self.action != Action::List
            || number == 0
            || kind != ReferenceKindV1::Profile
            || !matches!(
                (disposition, self.invalidated),
                (ControlDispositionV1::Applied, true)
                    | (ControlDispositionV1::NoCurrentTarget, false)
            )
        {
            return Err(());
        }
        self.phase = Phase::Release;
        self.invalidated = false;
        Ok(Event::Released)
    }
}
fn recoverable(refusal: RefusalV1) -> bool {
    matches!(
        refusal,
        RefusalV1::Busy | RefusalV1::Stale | RefusalV1::Unavailable | RefusalV1::Expired
    )
}

// Only four attachment-scoped reference names are retained internally. They are
// never GTK text, logs, paths, selectors, caller permissions or native state.
struct Names([Option<[u8; 16]>; 4]);
impl Names {
    fn empty() -> Self {
        Self([None; 4])
    }
    fn clear(&mut self) {
        self.0.fill(None);
    }
    fn read(view: &UntrustedViewV1<'_>) -> Result<Self, ()> {
        let UntrustedViewV1::ProfileList { entries } = view else {
            return Err(());
        };
        if entries.len() > 4 {
            return Err(());
        }
        let mut value = Self::empty();
        for index in 0..entries.len() {
            let row = entries.get(index).ok_or(())?;
            let slot = usize::from(row.ordinal.checked_sub(1).ok_or(())?);
            let name = *row.profile.opaque();
            if slot >= 4
                || name == [0; 16]
                || value.0[slot].is_some()
                || value.0.contains(&Some(name))
            {
                return Err(());
            }
            value.0[slot] = Some(name);
        }
        Ok(value)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Status {
    Connected,
    Listed,
    Watching(u8),
    WatchingUnlocked(u8),
    Selected(u8),
    Unlocked(u8),
    Busy,
    Stale,
    Expired,
    Unsupported,
    Unavailable,
    ObservationUnavailable,
    AbandonmentUncertain,
    ContactUncertain,
    SendUncertain,
    SendRefused,
    SendQueuedDisconnected,
}
impl Status {
    fn closure_notice(self) -> crate::GtkProfileClosureNoticeV1 {
        let message = match self {
            Self::AbandonmentUncertain
            | Self::ContactUncertain
            | Self::SendUncertain
            | Self::SendRefused
            | Self::SendQueuedDisconnected
            | Self::Unsupported => self.label(),
            _ => "Connection closed. Private actions unavailable.",
        };
        crate::GtkProfileClosureNoticeV1::new(message)
    }
    fn after_content_failure(
        self,
        contents: &content::Contents,
        event: PeerRequestEventV1,
    ) -> Self {
        if contents.send_refused(event) {
            Self::SendRefused
        } else {
            self
        }
    }
    // Presentation only after the correlated trace has finished and retired.
    // This mapping does not admit new recoverable refusals or authorize retry.
    fn from_refusal(refusal: RefusalV1) -> Self {
        match refusal {
            RefusalV1::Busy => Self::Busy,
            RefusalV1::Stale => Self::Stale,
            RefusalV1::Expired => Self::Expired,
            _ => Self::Unavailable,
        }
    }
    fn after_close(self, contents: &content::Contents) -> Self {
        if self == Self::SendRefused {
            // Only an exact checked rejection or NotApplied terminal sets this.
            // Keep the queued flag/resource bookkeeping intact until cleanup.
            Self::SendRefused
        } else if self == Self::SendQueuedDisconnected || contents.send_was_locally_queued() {
            Self::SendQueuedDisconnected
        } else if contents.send_may_have_effect() || self == Self::SendUncertain {
            Self::SendUncertain
        } else if contents.contact_may_have_effect() || self == Self::ContactUncertain {
            Self::ContactUncertain
        } else if contents.may_have_effect() || self == Self::AbandonmentUncertain {
            Self::AbandonmentUncertain
        } else if self == Self::Unsupported {
            Self::Unsupported
        } else {
            Self::Unavailable
        }
    }
    fn label(self) -> &'static str {
        match self {
            Self::Connected => "Encrypted channel connected. Refresh profiles to begin.",
            Self::Listed => "Profiles refreshed. Select a profile to keep it locked.",
            Self::Watching(1) => {
                "Profile 1 selected. Lifecycle observation installed. Private actions unavailable."
            }
            Self::Watching(2) => {
                "Profile 2 selected. Lifecycle observation installed. Private actions unavailable."
            }
            Self::Watching(3) => {
                "Profile 3 selected. Lifecycle observation installed. Private actions unavailable."
            }
            Self::Watching(4) => {
                "Profile 4 selected. Lifecycle observation installed. Private actions unavailable."
            }
            Self::WatchingUnlocked(1) => {
                "Profile 1 unlock completed. Lifecycle observation installed. Browse conversations to read messages."
            }
            Self::WatchingUnlocked(2) => {
                "Profile 2 unlock completed. Lifecycle observation installed. Browse conversations to read messages."
            }
            Self::WatchingUnlocked(3) => {
                "Profile 3 unlock completed. Lifecycle observation installed. Browse conversations to read messages."
            }
            Self::WatchingUnlocked(4) => {
                "Profile 4 unlock completed. Lifecycle observation installed. Browse conversations to read messages."
            }
            Self::Selected(1) => {
                "Profile 1 locked. Lifecycle snapshot received. Private actions unavailable."
            }
            Self::Selected(2) => {
                "Profile 2 locked. Lifecycle snapshot received. Private actions unavailable."
            }
            Self::Selected(3) => {
                "Profile 3 locked. Lifecycle snapshot received. Private actions unavailable."
            }
            Self::Selected(4) => {
                "Profile 4 locked. Lifecycle snapshot received. Private actions unavailable."
            }
            Self::Unlocked(1) => {
                "Profile 1 unlocked. Lifecycle snapshot received. Browse conversations to read messages."
            }
            Self::Unlocked(2) => {
                "Profile 2 unlocked. Lifecycle snapshot received. Browse conversations to read messages."
            }
            Self::Unlocked(3) => {
                "Profile 3 unlocked. Lifecycle snapshot received. Browse conversations to read messages."
            }
            Self::Unlocked(4) => {
                "Profile 4 unlocked. Lifecycle snapshot received. Browse conversations to read messages."
            }
            Self::Busy => "Profile busy. Refresh profiles before retrying.",
            Self::Stale => "Profile request is out of date. Refresh profiles before retrying.",
            Self::Expired => "Profile request expired. Refresh profiles before retrying.",
            Self::Unsupported => {
                "This profile operation is unsupported. Connection closed. Private actions unavailable."
            }
            Self::ObservationUnavailable => {
                "Lifecycle snapshot unavailable. Private actions unavailable."
            }
            Self::AbandonmentUncertain => {
                "Connection closed. The verification may have been abandoned. Reopen and review its history before another action."
            }
            Self::ContactUncertain => {
                "Connection closed. Contact confirmation may have completed. Reopen and review its history before another action."
            }
            Self::SendUncertain => {
                "Connection closed. Message submission may have completed. Review message and contact outcomes before retrying."
            }
            Self::SendRefused => {
                "This message submission was refused before applying. Connection closed. Review earlier outcomes before retrying."
            }
            Self::SendQueuedDisconnected => {
                "Message was queued locally. Connection closed; current delivery status is unknown. Review its status after reconnecting before retrying."
            }
            Self::Unavailable
            | Self::Selected(_)
            | Self::Unlocked(_)
            | Self::Watching(_)
            | Self::WatchingUnlocked(_) => "Profile unavailable. Refresh profiles before retrying.",
        }
    }
}
#[cfg(feature = "linux-gtk-renderer-startup-evidence")]
enum RendererStartup {
    Pending,
    Reported,
}

pub(super) struct Profiles {
    peer: LinuxGuiPeerV1,
    trace: Trace,
    names: Names,
    retiring: Names,
    encrypted: bool,
    status: Status,
    observation: Observation,
    deferred: Option<Action>,
    selected: Option<u8>,
    recovery_requested: bool,
    contents: content::Contents,
    content_lock: bool,
    abandonment: Abandonment,
    pending_send: Option<ContentPaintState>,
    contact_confirmation: bool,
    #[cfg(feature = "linux-gtk-renderer-startup-evidence")]
    renderer_startup: Option<RendererStartup>,
}
impl Profiles {
    pub(super) fn new(peer: LinuxGuiPeerV1) -> Self {
        Self {
            peer,
            trace: Trace::new(),
            names: Names::empty(),
            retiring: Names::empty(),
            encrypted: false,
            status: Status::Connected,
            observation: Observation::new(),
            deferred: None,
            selected: None,
            recovery_requested: false,
            contents: content::Contents::new(),
            content_lock: false,
            abandonment: Abandonment::Idle,
            pending_send: None,
            contact_confirmation: false,
            #[cfg(feature = "linux-gtk-renderer-startup-evidence")]
            renderer_startup: None,
        }
    }
    #[cfg(feature = "linux-gtk-renderer-startup-evidence")]
    pub(super) fn with_renderer_startup(mut peer: LinuxGuiPeerV1) -> Result<Self, ()> {
        // Refuse legacy, already reported and application-ready peers. This
        // surface alone owns the one-use report from this point onward.
        peer.require_renderer_startup_mode().map_err(|_| ())?;
        let mut profiles = Self::new(peer);
        profiles.renderer_startup = Some(RendererStartup::Pending);
        Ok(profiles)
    }
    pub(super) fn mapping_ready(&mut self) -> Result<bool, ()> {
        #[cfg(feature = "linux-gtk-renderer-startup-evidence")]
        if self.renderer_startup.is_some() {
            return self.peer.renderer_transport_ready().map_err(|_| ());
        }
        // Paint callbacks may consume the original deadline without closing
        // GTK. Cached connection state alone cannot authorize a mapped result.
        if !self.encrypted {
            self.peer.poll_once().map_err(|_| ())?;
            return Ok(false);
        }
        self.peer.counts().map_err(|_| ())?;
        Ok(self.connection_live())
    }
    // Only the surface's post-paint exact-window check can reach this method.
    // Queue admission is not Accepted, application readiness or display rights.
    #[cfg(feature = "linux-gtk-renderer-startup-evidence")]
    pub(super) fn mapped(&mut self) -> Result<(), ()> {
        if matches!(self.renderer_startup, Some(RendererStartup::Pending)) {
            match self.peer.report_renderer_setup().map_err(|_| ())? {
                ProtocolQueueResultV1::Queued => {
                    self.renderer_startup = Some(RendererStartup::Reported);
                }
                ProtocolQueueResultV1::NotReady | ProtocolQueueResultV1::Backpressure => (),
            }
        }
        Ok(())
    }
    pub(super) fn close(&mut self) {
        let status = self.status.after_close(&self.contents);
        self.peer.close();
        self.contents.clear();
        self.content_lock = false;
        self.abandonment = Abandonment::Idle;
        self.pending_send = None;
        self.contact_confirmation = false;
        self.names.clear();
        self.retiring.clear();
        self.trace = Trace::new();
        self.encrypted = false;
        self.status = status;
        self.observation = Observation::new();
        self.deferred = None;
        self.selected = None;
        self.recovery_requested = false;
    }
    pub(super) fn closed(&self) -> bool {
        self.peer.is_closed()
    }
    pub(super) fn closure_notice(&self) -> crate::GtkProfileClosureNoticeV1 {
        // Only called after local close; fail to generic feedback if that
        // precondition is lost. This never exports current profile state.
        if self.closed() {
            self.status.closure_notice()
        } else {
            Status::Unavailable.closure_notice()
        }
    }
    #[cfg(feature = "linux-gtk-profile-window-tests")]
    pub(super) fn fixture_phase(&self) -> &'static str {
        if self.closed() {
            "gtk-closed"
        } else if matches!(self.deferred, Some(Action::Unlock(_))) {
            "gtk-unlock-stop"
        } else {
            self.trace.fixture_phase()
        }
    }
    pub(super) fn connection_live(&self) -> bool {
        self.encrypted && !self.closed()
    }
    pub(super) fn can_list(&self) -> bool {
        self.connection_live()
            && !self.contents.active()
            && !self.content_lock
            && self.abandonment == Abandonment::Idle
            && self.trace.phase == Phase::Idle
            && self.deferred.is_none()
            && (self.observation.empty() || self.observation.live())
    }
    pub(super) fn detached(&self) -> bool {
        self.trace.phase == Phase::Detached
    }
    pub(super) fn can_select(&self, ordinal: u8) -> bool {
        self.can_list()
            && self.observation.empty()
            && ordinal
                .checked_sub(1)
                .and_then(|slot| self.names.0.get(usize::from(slot)))
                .is_some_and(Option::is_some)
    }
    pub(super) fn can_unlock(&self) -> bool {
        // Historical installation permits requesting, not asserting fresh Locked
        // state or authenticating. The native core independently admits Unlock.
        self.can_list()
            && self.observation.live()
            && matches!(self.status, Status::Watching(ordinal) | Status::Selected(ordinal) if self.selected == Some(ordinal))
    }
    pub(super) fn can_lock(&self) -> bool {
        // Request eligibility only. Success still needs actual core retirement,
        // an exact Locked view and ACK; cached GUI state grants no authority.
        self.connection_live()
            && self.trace.phase == Phase::Idle
            && self.deferred.is_none()
            && !self.content_lock
            && self.abandonment == Abandonment::Idle
            && (!self.contents.active() || self.contents.visible() || self.contents.input())
            && self.observation.live()
            && matches!(self.status, Status::WatchingUnlocked(ordinal) | Status::Unlocked(ordinal) if self.selected == Some(ordinal))
    }
    pub(super) fn label(&self) -> &'static str {
        if self.closed() {
            if matches!(
                self.status,
                Status::AbandonmentUncertain
                    | Status::ContactUncertain
                    | Status::SendUncertain
                    | Status::SendRefused
                    | Status::SendQueuedDisconnected
                    | Status::Unsupported
            ) {
                self.status.label()
            } else {
                "Connection closed. Private actions unavailable."
            }
        } else if !self.encrypted {
            "Connecting to encrypted core channel…"
        } else if self.detached() {
            "Detached. Full cleanup not acknowledged."
        } else if self.trace.phase != Phase::Idle || self.deferred.is_some() {
            match self.deferred.unwrap_or(self.trace.action) {
                Action::List => "Refreshing profiles…",
                Action::Select(_) => "Selecting locked profile…",
                Action::Unlock(_) => "Requesting authenticated unlock…",
                Action::Lock(_) => "Locking selected profile…",
                Action::Observe(_) | Action::ObserveUnlocked(_) => {
                    "Watching selected profile lifecycle…"
                }
                Action::Detach => "Detaching…",
            }
        } else {
            self.status.label()
        }
    }
    pub(super) fn list(&mut self) -> Result<(), ()> {
        if !self.can_list() {
            return Ok(());
        }
        if self.observation.live() {
            self.require_retired()?;
            self.observation.stop()?;
            self.deferred = Some(Action::List);
            self.status = Status::Unavailable;
            return self.controls();
        }
        self.require_retired()?;
        self.begin_refresh()
    }
    fn begin_refresh(&mut self) -> Result<(), ()> {
        if !self.observation.empty() {
            return Err(());
        }
        if self.retiring.0.iter().any(Option::is_some) {
            return Err(());
        }
        self.trace.refresh()?;
        self.retiring = std::mem::replace(&mut self.names, Names::empty());
        self.trace.resume_refresh(&self.retiring)?;
        self.controls()
    }
    pub(super) fn select(&mut self, ordinal: u8) -> Result<(), ()> {
        if !self.can_select(ordinal) {
            return Ok(());
        }
        let name = self.names.0[usize::from(ordinal - 1)].ok_or(())?;
        let profile = UntrustedReferenceV1::new(ReferenceKindV1::Profile, &name).map_err(|_| ())?;
        if let GuiCommandQueuedV1::Queued { request_number } = self
            .peer
            .queue_command(UntrustedCommandV1::SelectProfile { profile })
            .map_err(|_| ())?
        {
            self.names.clear();
            self.status = Status::Unavailable;
            self.trace.begin(Action::Select(ordinal), request_number)?;
        }
        Ok(())
    }
    pub(super) fn detach(&mut self) -> Result<(), ()> {
        if !self.can_list() {
            return Ok(());
        }
        if self.observation.live() {
            self.require_retired()?;
            self.observation.stop()?;
            self.deferred = Some(Action::Detach);
            self.names.clear();
            self.status = Status::Unavailable;
            return self.controls();
        }
        self.require_retired()?;
        self.begin_detach()
    }
    pub(super) fn can_recover(&self) -> bool {
        self.can_list() && self.can_lock()
    }
    pub(super) fn recover(&mut self) -> Result<(), ()> {
        if !self.can_recover() {
            return Ok(());
        }
        self.recovery_requested = true;
        self.detach()
    }
    pub(super) fn unlock(&mut self) -> Result<(), ()> {
        if !self.can_unlock() {
            return Ok(());
        }
        self.require_retired()?;
        let ordinal = self.selected.ok_or(())?;
        // End the old subscription before requesting a native transition. Its
        // queued controls keep their original ages; Stop admission is not End.
        self.observation.stop()?;
        self.deferred = Some(Action::Unlock(ordinal));
        self.names.clear();
        self.status = Status::Unavailable;
        self.controls()
    }
    pub(super) fn lock(&mut self) -> Result<(), ()> {
        if !self.can_lock() {
            return Ok(());
        }
        if self.contents.active() {
            self.contents.act(&mut self.peer, ContentAction::Clear)?;
            self.content_lock = true;
            return self.controls();
        }
        self.require_retired()?;
        let ordinal = self.selected.ok_or(())?;
        self.observation.stop()?;
        self.deferred = Some(Action::Lock(ordinal));
        self.names.clear();
        self.status = Status::Unavailable;
        self.controls()
    }
    fn begin_detach(&mut self) -> Result<(), ()> {
        if !self.observation.empty() {
            return Err(());
        }
        if self.retiring.0.iter().any(Option::is_some) {
            return Err(());
        }
        // Terminal local intent precedes queue admission/backpressure. No click
        // can resume browsing or selection while this single request waits.
        self.trace.detach()?;
        self.names.clear();
        self.status = Status::Unavailable;
        self.controls()
    }
    /// Defer ordinary window closing only for the existing terminal exchange.
    /// Busy nonterminal work is abandoned, not converted into successful Detach.
    /// Repeated close requests neither queue a second command nor renew a clock.
    pub(super) fn window_close(&mut self) -> Result<bool, ()> {
        if self.contents.active() || self.content_lock {
            self.close();
            return Ok(false);
        }
        if self.deferred == Some(Action::Detach) && self.connection_live() {
            return Ok(true);
        }
        if self.deferred.is_some() {
            self.close();
            return Ok(false);
        }
        match self.trace.window_close(self.connection_live()) {
            WindowClose::Detach => {
                self.detach()?;
                Ok(true)
            }
            WindowClose::Pending => Ok(true),
            WindowClose::Immediate => {
                self.close();
                Ok(false)
            }
        }
    }
    fn content_event(&mut self, event: PeerRequestEventV1) -> Result<bool, ()> {
        self.contents
            .event(event, &mut self.peer)
            .inspect_err(|()| {
                self.status = self.status.after_content_failure(&self.contents, event);
            })
    }
    /// Bootstrap progress or at most four checked events; no GTK pumping or waits.
    pub(super) fn tick(&mut self) -> Result<(), ()> {
        if self.detached() {
            // The surface retires immediately after its fixed receipt projection.
            // Never re-enter protocol work after terminal completion.
            return Ok(());
        }
        if !self.encrypted {
            if self.peer.poll_once().map_err(|_| ())? != GuiPeerProgressV1::Encrypted {
                return Ok(());
            }
            self.encrypted = true;
        }
        // Once ready, with_next_event drives nonblocking transport itself and
        // checks parent, protocol and original ages before AND after delivery.
        // A second full poll here duplicates that work on every GTK timer tick.
        // Controls below retain their own checked calls, including no-event
        // retries; no cached readiness is permission to queue or paint a result.
        for _ in 0..4 {
            self.controls()?;
            let Some(event) = self.peer.with_next_event(|event| event).map_err(|_| ())? else {
                break;
            };
            if self.abandonment_invalidation(event)? {
                continue;
            }
            if self.contents.active()
                && matches!(
                    event,
                    PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
                        state: LifecycleStateV1::Locked | LifecycleStateV1::Unlocked,
                        ..
                    })
                )
            {
                return Err(());
            }
            if self.observation_event(event)? {
                continue;
            }
            if self.content_event(event)? {
                continue;
            }
            let result = self.trace.event(event);
            if result.is_err() && self.trace.unsupported(event) {
                self.status = Status::Unsupported;
            }
            match result? {
                Event::None => (),
                Event::Invalidated => {
                    self.names.clear();
                    self.status = Status::Unavailable;
                }
                Event::Released => {
                    self.require_retired()?;
                    self.trace.resume_refresh(&self.retiring)?;
                }
                Event::Finished => {
                    self.require_retired()?;
                    if self.detached() {
                        self.names.clear();
                        self.retiring.clear();
                        return Ok(());
                    }
                    self.status = match (self.trace.action, self.trace.refusal) {
                        (_, Some(refusal)) => {
                            self.names.clear();
                            Status::from_refusal(refusal)
                        }
                        (Action::List, None) => Status::Listed,
                        (Action::Select(ordinal), None) => {
                            self.selected = Some(ordinal);
                            self.deferred = Some(Action::Observe(ordinal));
                            Status::Unavailable
                        }
                        (Action::Unlock(ordinal), None) => {
                            if !self.observation.empty() || self.selected != Some(ordinal) {
                                return Err(());
                            }
                            self.deferred = Some(Action::ObserveUnlocked(ordinal));
                            Status::Unavailable
                        }
                        (Action::Lock(ordinal), None) => {
                            if !self.observation.empty() || self.selected != Some(ordinal) {
                                return Err(());
                            }
                            self.deferred = Some(Action::Observe(ordinal));
                            Status::Unavailable
                        }
                        (Action::Observe(ordinal), None) => {
                            if !self.observation.live() || self.selected != Some(ordinal) {
                                return Err(());
                            }
                            // Installation completion is a historical fact, not
                            // a perpetually fresh copy of the initial Locked view.
                            // Only separately checked updates use Selected labels.
                            Status::Watching(ordinal)
                        }
                        (Action::ObserveUnlocked(ordinal), None) => {
                            if !self.observation.live() || self.selected != Some(ordinal) {
                                return Err(());
                            }
                            Status::WatchingUnlocked(ordinal)
                        }
                        (Action::Detach, None) => return Err(()),
                    };
                }
            }
        }
        self.controls()
    }
    fn abandonment_invalidation(&mut self, event: PeerRequestEventV1) -> Result<bool, ()> {
        if !self.contents.expects_abandonment_invalidation(event) {
            return Ok(false);
        }
        // The exact observation has already ended before submission. This
        // expected withdrawal of old content is not a native result or snapshot.
        if self.abandonment != Abandonment::Running || !self.observation.empty() {
            return Err(());
        }
        self.status = Status::ObservationUnavailable;
        if !self.contents.event(event, &mut self.peer)? {
            return Err(());
        }
        Ok(true)
    }
    fn require_retired(&mut self) -> Result<(), ()> {
        let counts = self.peer.counts().map_err(|_| ())?;
        if counts.requests != 0 || counts.pending != 0 || counts.retirement_receipts != 0 {
            return Err(());
        }
        Ok(())
    }
    fn controls(&mut self) -> Result<(), ()> {
        self.contents.controls(&mut self.peer)?;
        self.advance_abandonment()?;
        if self.content_lock && !self.contents.active() {
            self.content_lock = false;
            return self.lock();
        }
        if self.trace.phase == Phase::Idle {
            if self.deferred.is_some() && self.observation.empty() {
                return self.resume_action();
            }
            if let Some(snapshot) = self.observation.controls(&mut self.peer)? {
                self.status = match snapshot {
                    Snapshot::Locked => Status::Selected(self.selected.ok_or(())?),
                    Snapshot::Unlocked => Status::Unlocked(self.selected.ok_or(())?),
                    Snapshot::Unavailable => Status::ObservationUnavailable,
                };
            }
            return Ok(());
        }
        let number = self.trace.number;
        // Finish bounded local reading before waiting for another event. Its
        // following ACK keeps fresh checks; this call attempts at most one queue.
        // Release/relist preparation occurs at the already checked list-entry
        // or receipt boundary, never by trusting a queued release as completion.
        if self.trace.phase == Phase::Read {
            match self.trace.action {
                Action::List => {
                    self.names = self
                        .peer
                        .with_peer_view(number, Names::read)
                        .map_err(|_| ())?
                        .ok_or(())??;
                }
                Action::Select(_)
                | Action::Unlock(_)
                | Action::Lock(_)
                | Action::Observe(_)
                | Action::ObserveUnlocked(_)
                | Action::Detach => {
                    if self
                        .peer
                        .with_peer_view(number, |view| self.trace.fixed_view(view))
                        .map_err(|_| ())?
                        != Some(true)
                    {
                        return Err(());
                    }
                }
            }
            self.trace.phase = Phase::Retire;
        }
        match self.trace.phase {
            Phase::DetachStart => {
                let command = if self.recovery_requested {
                    UntrustedCommandV1::DetachForRecovery
                } else {
                    UntrustedCommandV1::Detach
                };
                if let GuiCommandQueuedV1::Queued { request_number } =
                    self.peer.queue_command(command).map_err(|_| ())?
                {
                    self.trace.begin(Action::Detach, request_number)?;
                }
            }
            Phase::Release => {
                let index = self.retiring.0.iter().position(Option::is_some).ok_or(())?;
                let name = self.retiring.0[index].as_ref().ok_or(())?;
                let reference =
                    UntrustedReferenceV1::new(ReferenceKindV1::Profile, name).map_err(|_| ())?;
                match self.peer.release_resource(&reference).map_err(|_| ())? {
                    ProtocolQueueResultV1::Queued => {
                        self.retiring.0[index] = None;
                        self.trace.phase = Phase::ReleaseReceipt;
                    }
                    ProtocolQueueResultV1::Backpressure => (),
                    ProtocolQueueResultV1::NotReady => return Err(()),
                }
            }
            Phase::Relist => {
                if let GuiCommandQueuedV1::Queued { request_number } = self
                    .peer
                    .queue_command(UntrustedCommandV1::ListProfiles)
                    .map_err(|_| ())?
                {
                    self.trace.begin(Action::List, request_number)?;
                }
            }
            Phase::Consume => match self.peer.consume_view(number).map_err(|_| ())? {
                ViewControlResultV1::Queued => self.trace.phase = Phase::Available,
                ViewControlResultV1::Backpressure => (),
                ViewControlResultV1::NoView => return Err(()),
            },
            Phase::Retire => match self.peer.acknowledge_terminal(number).map_err(|_| ())? {
                TerminalRetirementV1::Queued => self.trace.phase = Phase::Receipt,
                TerminalRetirementV1::Backpressure => (),
                TerminalRetirementV1::NoTerminal => return Err(()),
            },
            _ => (),
        }
        Ok(())
    }

    pub(super) fn can_content(&self, action: ContentAction) -> bool {
        (self.can_lock() && self.contents.can(action))
            || (self.connection_live()
                && self.trace.phase == Phase::Idle
                && self.deferred.is_none()
                && !self.content_lock
                && self.observation.empty()
                && (self.abandonment.allows_clear(action, &self.contents)
                    || self.abandonment.allows_contact(action, &self.contents)))
    }
    pub(super) fn content_action(&mut self, action: ContentAction) -> Result<(), ()> {
        if action == ContentAction::Send {
            return Err(());
        }
        if !self.can_content(action) {
            return Ok(());
        }
        if matches!(action, ContentAction::Abandon | ContentAction::Confirm) {
            if !self.contents.current(&mut self.peer)? {
                return Ok(());
            }
            self.abandonment.begin(&mut self.observation)?;
            self.contact_confirmation = action == ContentAction::Confirm;
            self.status = Status::ObservationUnavailable;
            return self.controls();
        }
        self.contents.act(&mut self.peer, action)
    }

    pub(super) fn compose_current(&mut self, painting: ContentPaintState) -> Result<bool, ()> {
        Ok(self.can_content(ContentAction::PrepareDraft)
            && self.contents.compose_current(&mut self.peer, painting)?)
    }
    pub(super) fn prepare_draft(
        &mut self,
        painting: ContentPaintState,
        text: &str,
    ) -> Result<(), ()> {
        if !self.compose_current(painting)? {
            return Ok(());
        }
        self.contents.prepare_draft(&mut self.peer, painting, text)
    }
    fn advance_abandonment(&mut self) -> Result<(), ()> {
        if self.abandonment.ready(&self.observation) {
            // act reborrows the original preview. Expiry may instead leave its
            // normal disposal pending; it never renews or replaces the request.
            if let Some(painting) = self.pending_send.take() {
                self.contents.send_draft(&mut self.peer, painting)?;
            } else {
                self.contents.act(
                    &mut self.peer,
                    if self.contact_confirmation {
                        ContentAction::Confirm
                    } else {
                        ContentAction::Abandon
                    },
                )?;
            }
            self.abandonment.submitted(&self.observation)?;
        }
        if self.abandonment.complete(&self.contents) {
            if !self.observation.empty()
                || self.trace.phase != Phase::Idle
                || self.deferred.is_some()
            {
                return Err(());
            }
            self.require_retired()?;
            self.deferred = Some(Action::ObserveUnlocked(self.selected.ok_or(())?));
            self.abandonment = Abandonment::Idle;
            self.contact_confirmation = false;
            self.status = Status::Unavailable;
        }
        Ok(())
    }
    pub(super) fn send_current(&mut self, painting: ContentPaintState) -> Result<bool, ()> {
        Ok(self.pending_send.is_none()
            && self.can_content(ContentAction::Send)
            && self.contents.send_current(&mut self.peer, painting)?)
    }
    pub(super) fn send_draft(&mut self, painting: ContentPaintState) -> Result<(), ()> {
        if !self.send_current(painting)? {
            return Ok(());
        }
        if self.abandonment == Abandonment::Running {
            // A newly confirmed contact retains its original stopped observation
            // and confirmation ancestry throughout reading, drafting and sending.
            if !self.observation.empty() || !self.contents.can_continue_contact(ContentAction::Send)
            {
                return Err(());
            }
            self.contents.send_draft(&mut self.peer, painting)
        } else {
            self.abandonment.begin(&mut self.observation)?;
            self.pending_send = Some(painting);
            self.status = Status::ObservationUnavailable;
            self.controls()
        }
    }
    pub(super) fn content_label(&self) -> &'static str {
        self.contents.label()
    }
    pub(super) fn contact_picking(&self) -> Option<ContactPick> {
        self.contents.picking()
    }
    pub(super) fn contact_picked(
        &mut self,
        pick: ContactPick,
        path: Option<&std::path::Path>,
    ) -> Result<(), ()> {
        let path = if self.can_lock() { path } else { None };
        self.contents.picked(pick, path)
    }
    pub(super) fn content_row(
        &mut self,
        slot: usize,
        catalogue: bool,
    ) -> Result<Option<(ContentPaintState, zeroize::Zeroizing<String>)>, ()> {
        self.contents.row(&mut self.peer, slot, catalogue)
    }
    pub(super) fn content_paint_state(&self) -> Option<ContentPaintState> {
        self.contents.paint_state()
    }
    pub(super) fn content_painted(&mut self, painting: ContentPaintState) -> Result<bool, ()> {
        self.contents.same_view(&mut self.peer, painting)
    }
    pub(super) fn content_checked(
        &mut self,
        painting: Option<ContentPaintState>,
    ) -> Result<bool, ()> {
        self.contents.after_paint(&mut self.peer, painting)
    }

    fn resume_action(&mut self) -> Result<(), ()> {
        if self.trace.phase != Phase::Idle || !self.observation.empty() {
            return Err(());
        }
        let action = self.deferred.ok_or(())?;
        match action {
            Action::Observe(ordinal) | Action::ObserveUnlocked(ordinal) => {
                self.require_retired()?;
                if self.selected != Some(ordinal) {
                    return Err(());
                }
                if let GuiCommandQueuedV1::Queued { request_number } = self
                    .peer
                    .queue_command(UntrustedCommandV1::ObserveLifecycle)
                    .map_err(|_| ())?
                {
                    self.trace.begin(action, request_number)?;
                    self.observation.arm(request_number)?;
                    self.deferred = None;
                }
                Ok(())
            }
            Action::Unlock(ordinal) | Action::Lock(ordinal) => {
                self.require_retired()?;
                if self.selected != Some(ordinal) {
                    return Err(());
                }
                if let GuiCommandQueuedV1::Queued { request_number } = self
                    .peer
                    .queue_command(if matches!(action, Action::Unlock(_)) {
                        UntrustedCommandV1::Unlock
                    } else {
                        UntrustedCommandV1::Lock
                    })
                    .map_err(|_| ())?
                {
                    self.trace.begin(action, request_number)?;
                    self.deferred = None;
                }
                Ok(())
            }
            Action::List => {
                self.require_retired()?;
                self.deferred = None;
                self.begin_refresh()
            }
            Action::Detach => {
                self.require_retired()?;
                self.deferred = None;
                self.begin_detach()
            }
            Action::Select(_) => Err(()),
        }
    }
    // End retires the subscription, not an independent consume response already
    // in flight. The same peer retains those controls under their original ages,
    // erases their bytes and suppresses late output after End. Request counts
    // are not an observation-control drain witness; no such claim is made here.
    fn observation_event(&mut self, event: PeerRequestEventV1) -> Result<bool, ()> {
        match event {
            PeerRequestEventV1::Observation(PeerObservationEventV1::Installed {
                installation_request_number,
                state,
            }) => {
                self.trace.event(event)?;
                self.observation
                    .installed(installation_request_number, state)?;
                Ok(true)
            }
            PeerRequestEventV1::Observation(event) => {
                match self.observation.event(event)? {
                    Change::None => (),
                    Change::Unavailable => self.status = Status::ObservationUnavailable,
                    Change::Ended => {
                        let abandonment_stop =
                            self.abandonment == Abandonment::Stopping && self.deferred.is_none();
                        if !abandonment_stop
                            && !matches!(
                                self.deferred,
                                Some(
                                    Action::List
                                        | Action::Unlock(_)
                                        | Action::Lock(_)
                                        | Action::Detach
                                )
                            )
                        {
                            return Err(());
                        }
                    }
                }
                Ok(true)
            }
            PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
                state: LifecycleStateV1::Locked | LifecycleStateV1::Unlocked,
                terminal: false,
                ..
            }) if !self.observation.empty() => {
                self.observation.invalidate()?;
                self.status = Status::ObservationUnavailable;
                Ok(true)
            }
            _ => Ok(false),
        }
    }
}
impl Drop for Profiles {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
#[path = "profile_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "profile_failure_tests.rs"]
mod failure_tests;
