//! Opt-in GTK review for a typed recovery preview. It never owns recovery keys.
use crate::GtkControlErrorV1;
use contract::{
    command::{CommandKindV1, ReferenceKindV1, UntrustedCommandV1, UntrustedReferenceV1},
    response::{
        ApplicationDispositionV1, CompletionV1, EffectDispositionV1, PropagationStateV1, RefusalV1,
        UntrustedViewV1, ViewKindV1,
    },
};
use gtk::{gdk, prelude::*};
use session::{
    GuiCommandQueuedV1, GuiPeerSourceBindingV1, LinuxGuiPeerV1, PeerRequestEventV1,
    PeerViewEventV1, ViewControlResultV1,
};
use std::{
    cell::{Cell, RefCell},
    fmt::Write,
    rc::Rc,
};

const LOST_DEVICES_DISCLOSURE: &str = "If every recovery-capable device is lost, this account cannot be recovered. There is no company-held recovery key.";

#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    Ready,
    Approved,
    Cancelled,
    Stale,
    Submitted,
    Indeterminate,
    Outcome,
    Refused,
}
impl Phase {
    fn after_loss(self, confirmation_taken: bool) -> Self {
        if self == Self::Cancelled {
            return Self::Cancelled;
        }
        if confirmation_taken
            || matches!(
                self,
                Self::Submitted | Self::Indeterminate | Self::Outcome | Self::Refused
            )
        {
            Self::Indeterminate
        } else {
            Self::Stale
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum EventPhase {
    Unobserved,
    Sent,
    Accepted,
    Terminal,
    Consume,
    Available,
    Delivered,
    Rejected,
    Closed,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct RecoveryTerminal {
    completion: CompletionV1,
    effect: EffectDispositionV1,
    refusal: Option<RefusalV1>,
}
impl RecoveryTerminal {
    fn valid(self) -> bool {
        match self.completion {
            CompletionV1::Succeeded => {
                self.effect == EffectDispositionV1::Committed && self.refusal.is_none()
            }
            CompletionV1::Refused => {
                self.effect != EffectDispositionV1::NotApplicable && self.refusal.is_some()
            }
        }
    }
}

// Scheduling/correlation only. Only events returned from the checked peer's
// closing fence may drive this; a staged checked view is still needed to paint.
struct RecoveryEvents {
    phase: EventPhase,
    request: Option<u64>,
    terminal: Option<RecoveryTerminal>,
    outcome: Option<RecoveryOutcome>,
    ready_seen: bool,
}
impl RecoveryEvents {
    fn new() -> Self {
        Self {
            phase: EventPhase::Unobserved,
            request: None,
            terminal: None,
            outcome: None,
            ready_seen: false,
        }
    }
    fn close(&mut self) {
        self.phase = EventPhase::Closed;
        self.request = None;
        self.terminal = None;
        self.outcome = None;
        self.ready_seen = false;
    }
    fn queue_result(
        &mut self,
        result: GuiCommandQueuedV1,
        preview: u64,
    ) -> Result<(), GtkControlErrorV1> {
        if self.phase != EventPhase::Unobserved || preview == 0 {
            self.close();
            return Err(GtkControlErrorV1);
        }
        let GuiCommandQueuedV1::Queued {
            request_number: number,
        } = result
        else {
            return Ok(());
        };
        if number <= preview {
            self.close();
            return Err(GtkControlErrorV1);
        }
        self.request = Some(number);
        self.phase = EventPhase::Sent;
        Ok(())
    }
    fn event(&mut self, event: PeerRequestEventV1) -> Result<(), GtkControlErrorV1> {
        let next = match (self.phase, event) {
            (
                EventPhase::Sent,
                PeerRequestEventV1::Accepted {
                    request_number,
                    command: CommandKindV1::ConfirmRecovery,
                },
            ) if self.request == Some(request_number) => EventPhase::Accepted,
            (
                EventPhase::Sent,
                PeerRequestEventV1::Rejected {
                    request_number,
                    command: CommandKindV1::ConfirmRecovery,
                    ..
                },
            ) if self.request == Some(request_number) => EventPhase::Rejected,
            (
                EventPhase::Accepted,
                PeerRequestEventV1::Terminal {
                    request_number,
                    command: CommandKindV1::ConfirmRecovery,
                    completion,
                    effect,
                    refusal,
                },
            ) if self.request == Some(request_number)
                && (RecoveryTerminal {
                    completion,
                    effect,
                    refusal,
                })
                .valid() =>
            {
                self.terminal = Some(RecoveryTerminal {
                    completion,
                    effect,
                    refusal,
                });
                if self.ready_seen {
                    EventPhase::Consume
                } else {
                    EventPhase::Terminal
                }
            }
            (
                EventPhase::Accepted,
                PeerRequestEventV1::View(PeerViewEventV1::Ready {
                    request_number,
                    kind: ViewKindV1::RecoveryOutcome,
                }),
            ) if self.request == Some(request_number) && !self.ready_seen => {
                self.ready_seen = true;
                EventPhase::Accepted
            }
            (
                EventPhase::Terminal,
                PeerRequestEventV1::View(PeerViewEventV1::Ready {
                    request_number,
                    kind: ViewKindV1::RecoveryOutcome,
                }),
            ) if self.request == Some(request_number) && !self.ready_seen => {
                self.ready_seen = true;
                EventPhase::Consume
            }
            (
                EventPhase::Available,
                PeerRequestEventV1::View(PeerViewEventV1::Available {
                    request_number,
                    kind: ViewKindV1::RecoveryOutcome,
                }),
            ) if self.request == Some(request_number) => EventPhase::Delivered,
            _ => {
                self.close();
                return Err(GtkControlErrorV1);
            }
        };
        self.phase = next;
        Ok(())
    }
    fn consume_result(&mut self, result: ViewControlResultV1) -> Result<(), GtkControlErrorV1> {
        if self.phase != EventPhase::Consume {
            self.close();
            return Err(GtkControlErrorV1);
        }
        match result {
            ViewControlResultV1::Queued => self.phase = EventPhase::Available,
            ViewControlResultV1::Backpressure => (),
            ViewControlResultV1::NoView => {
                self.close();
                return Err(GtkControlErrorV1);
            }
        }
        Ok(())
    }
    fn owns(&self, event: PeerRequestEventV1) -> bool {
        let (PeerRequestEventV1::Accepted { request_number, .. }
        | PeerRequestEventV1::Rejected { request_number, .. }
        | PeerRequestEventV1::Terminal { request_number, .. }
        | PeerRequestEventV1::View(
            PeerViewEventV1::Ready { request_number, .. }
            | PeerViewEventV1::Available { request_number, .. }
            | PeerViewEventV1::Unavailable { request_number, .. }
            | PeerViewEventV1::Released { request_number, .. },
        )) = event
        else {
            return false;
        };
        self.request == Some(request_number)
    }
}

#[derive(Eq, PartialEq)]
struct RecoveryOutcome {
    operation: [u8; 16],
    application: ApplicationDispositionV1,
    propagation: PropagationStateV1,
}
impl RecoveryOutcome {
    fn capture(view: &UntrustedViewV1<'_>) -> Result<Self, GtkControlErrorV1> {
        let UntrustedViewV1::RecoveryOutcome {
            operation,
            application,
            propagation,
        } = view
        else {
            return Err(GtkControlErrorV1);
        };
        if operation.kind() != ReferenceKindV1::Operation || operation.opaque() == &[0; 16] {
            return Err(GtkControlErrorV1);
        }
        Ok(Self {
            operation: *operation.opaque(),
            application: *application,
            propagation: *propagation,
        })
    }
    fn text(&self, terminal: RecoveryTerminal) -> Result<String, GtkControlErrorV1> {
        if !terminal.valid() {
            return Err(GtkControlErrorV1);
        }
        let application = match self.application {
            ApplicationDispositionV1::Applied => "applied",
            ApplicationDispositionV1::AlreadyApplied => "already applied",
        };
        let propagation = match self.propagation {
            PropagationStateV1::NotStarted => "not started",
            PropagationStateV1::Pending => "pending",
            PropagationStateV1::Partial => "partial",
            PropagationStateV1::DeclaredTargetsSatisfied => "declared targets satisfied",
            PropagationStateV1::Indeterminate => "indeterminate",
        };
        if terminal.completion == CompletionV1::Succeeded {
            return Ok(format!(
                "Peer reports recovery {application}. Propagation: {propagation}."
            ));
        }
        let effect = match terminal.effect {
            EffectDispositionV1::NotApplied => "no new effect was reported",
            EffectDispositionV1::Indeterminate => "its effect is unknown",
            EffectDispositionV1::Committed => "a commit was reported",
            EffectDispositionV1::NotApplicable => return Err(GtkControlErrorV1),
        };
        Ok(format!(
            "Recovery request refused; {effect}. Operation report: {application}. Propagation: {propagation}. Check operation status before any retry."
        ))
    }
}

struct RecoveryPeer {
    source: GuiPeerSourceBindingV1,
    preview_request: u64,
}

// Forwarding only, never projection authority. Production supplies the result
// of checking the original opaque binding after a recovery-local failure.
fn finish_poll(
    local: Result<Option<PeerRequestEventV1>, GtkControlErrorV1>,
    unhandled: Option<PeerRequestEventV1>,
    original_source: Result<(), GtkControlErrorV1>,
) -> Result<Option<PeerRequestEventV1>, GtkControlErrorV1> {
    original_source?;
    match (local, unhandled) {
        (Err(_), Some(event)) => Ok(Some(event)),
        (result, _) => result,
    }
}

/// Honest public recovery-dialog state, separate from native operation authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GtkRecoveryStatusV1 {
    /// Review is visible and awaits a deliberate choice.
    AwaitingApproval,
    /// User explicitly approved; no native result is implied.
    Approved,
    /// User cancelled before approving.
    Cancelled,
    /// The session invalidated the preview; no approval is available.
    Stale,
    /// Approval was handed back for session submission.
    Submitted,
    /// The session was interrupted after submission, so effect is unknown.
    Indeterminate,
    /// A typed terminal outcome was displayed.
    Outcome,
    /// The checked peer refused the request; this is not a native effect proof.
    Refused,
}

#[derive(Eq, PartialEq)]
struct RecoverySnapshot {
    intent: [u8; 16],
    target_device: [u8; 32],
    source_device: [u8; 32],
    recovery_authority: [u8; 32],
    expiry_bucket: u64,
    conversations: [[u8; 16]; 32],
    conversation_count: usize,
    range_start: u64,
    range_end: u64,
    live_count: u32,
    tombstone_count: u32,
}

impl RecoverySnapshot {
    fn capture(view: &UntrustedViewV1<'_>) -> Result<Self, GtkControlErrorV1> {
        let UntrustedViewV1::RecoveryPreview {
            intent,
            target_device,
            source_device,
            recovery_authority,
            expiry_bucket,
            conversations,
            range_start,
            range_end,
            live_count,
            tombstone_count,
        } = view
        else {
            return Err(GtkControlErrorV1);
        };
        if intent.kind() != ReferenceKindV1::Intent
            || intent.opaque() == &[0; 16]
            || *target_device == &[0; 32]
            || *source_device == &[0; 32]
            || *recovery_authority == &[0; 32]
            || conversations.is_empty()
            || conversations.len() > 32
            || range_start > range_end
        {
            return Err(GtkControlErrorV1);
        }
        let mut selected = [[0; 16]; 32];
        for (index, slot) in selected.iter_mut().enumerate().take(conversations.len()) {
            let reference = conversations.get(index).ok_or(GtkControlErrorV1)?;
            if reference.kind() != ReferenceKindV1::Conversation || reference.opaque() == &[0; 16] {
                return Err(GtkControlErrorV1);
            }
            slot.copy_from_slice(reference.opaque());
        }
        Ok(Self {
            intent: *intent.opaque(),
            target_device: **target_device,
            source_device: **source_device,
            recovery_authority: **recovery_authority,
            expiry_bucket: *expiry_bucket,
            conversations: selected,
            conversation_count: conversations.len(),
            range_start: *range_start,
            range_end: *range_end,
            live_count: *live_count,
            tombstone_count: *tombstone_count,
        })
    }

    fn text(&self) -> String {
        let mut result = String::new();
        let _ = writeln!(result, "Target device: {}", hex(&self.target_device));
        let _ = writeln!(
            result,
            "Approving source device: {}",
            hex(&self.source_device)
        );
        let _ = writeln!(
            result,
            "Recovery authority: {}",
            hex(&self.recovery_authority)
        );
        let _ = writeln!(
            result,
            "Selected history: {} conversation(s), range {}–{}, {} live item(s), {} deletion record(s).",
            self.conversation_count,
            self.range_start,
            self.range_end,
            self.live_count,
            self.tombstone_count
        );
        let _ = writeln!(result, "Selected conversation references:");
        for reference in self.conversations.iter().take(self.conversation_count) {
            let _ = writeln!(result, "• {}", hex(reference));
        }
        let _ = writeln!(
            result,
            "Offer expires at recovery bucket {}.",
            self.expiry_bucket
        );
        let _ = writeln!(result, "{LOST_DEVICES_DISCLOSURE}");
        result
    }

    fn matches_view(&self, view: &UntrustedViewV1<'_>) -> bool {
        Self::capture(view).is_ok_and(|current| &current == self)
    }
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        result.push(char::from(DIGITS[usize::from(byte >> 4)]));
        result.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    result
}

struct Inner {
    phase: Cell<Phase>,
    snapshot: RefCell<Option<RecoverySnapshot>>,
    confirmation_taken: Cell<bool>,
    events: RefCell<RecoveryEvents>,
    // Last among model fields: projections are dropped before their source.
    peer: RefCell<Option<RecoveryPeer>>,
    window: gtk::Window,
    parent: gtk::glib::WeakRef<gtk::Window>,
    display: gdk::Display,
    disclosure: gtk::Label,
    status: gtk::Label,
    approve: gtk::Button,
    cancel: gtk::Button,
}

struct Widgets {
    window: gtk::Window,
    display: gdk::Display,
    disclosure: gtk::Label,
    status: gtk::Label,
    approve: gtk::Button,
    cancel: gtk::Button,
}

impl Widgets {
    fn build(snapshot: &RecoverySnapshot, parent: &gtk::Window) -> Self {
        let display = gtk::prelude::WidgetExt::display(parent);
        let window = gtk::Window::builder()
            .title("Wobbegong — review device recovery")
            .default_width(620)
            .build();
        window.set_display(&display);
        window.set_transient_for(Some(parent));
        window.set_modal(true);
        window.set_destroy_with_parent(true);
        let layout = gtk::Box::new(gtk::Orientation::Vertical, 12);
        layout.set_margin_start(24);
        layout.set_margin_end(24);
        layout.set_margin_top(24);
        layout.set_margin_bottom(24);
        let disclosure = gtk::Label::new(Some(&snapshot.text()));
        disclosure.set_use_markup(false);
        disclosure.set_use_underline(false);
        disclosure.set_selectable(false);
        disclosure.set_wrap(true);
        disclosure.set_xalign(0.0);
        disclosure.set_max_width_chars(88);
        let approve = gtk::Button::with_label("Approve recovery");
        approve.set_sensitive(false);
        let cancel = gtk::Button::with_label("Cancel");
        let status = gtk::Label::new(None);
        status.set_use_markup(false);
        status.set_use_underline(false);
        status.set_wrap(true);
        status.set_xalign(0.0);
        window.set_default_widget(Some(&cancel));
        layout.append(&disclosure);
        layout.append(&approve);
        layout.append(&cancel);
        layout.append(&status);
        window.set_child(Some(&layout));
        Self {
            window,
            display,
            disclosure,
            status,
            approve,
            cancel,
        }
    }
}

impl Inner {
    fn clear(&self) {
        self.approve.set_sensitive(false);
        self.cancel.set_sensitive(false);
        self.disclosure.set_text("");
        self.snapshot.borrow_mut().take();
        self.events.borrow_mut().close();
        self.peer.borrow_mut().take();
        self.window.set_child(gtk::Widget::NONE);
        self.window.destroy();
    }

    fn lost(&self) {
        self.phase
            .set(self.phase.get().after_loss(self.confirmation_taken.get()));
        self.approve.set_sensitive(false);
        self.cancel.set_sensitive(false);
        self.disclosure.set_text("");
        self.snapshot.borrow_mut().take();
        self.events.borrow_mut().close();
        self.peer.borrow_mut().take();
        self.status.set_text(match self.phase.get() {
            Phase::Indeterminate => {
                "Recovery outcome unknown. Check the operation's status before any retry."
            }
            Phase::Cancelled => "Cancelled. No recovery operation was approved.",
            _ => "This preview is stale. Request and review a fresh recovery preview.",
        });
    }

    fn source(
        &self,
        peer: &mut LinuxGuiPeerV1,
        preview: Option<u64>,
    ) -> Result<(), GtkControlErrorV1> {
        self.check()?;
        self.peer_source(peer, preview)
    }

    fn peer_source(
        &self,
        peer: &mut LinuxGuiPeerV1,
        preview: Option<u64>,
    ) -> Result<(), GtkControlErrorV1> {
        let binding = self.peer.borrow();
        let binding = binding.as_ref().ok_or(GtkControlErrorV1)?;
        if preview.is_some_and(|number| number != binding.preview_request)
            || !binding
                .source
                .is_current_for(peer)
                .map_err(|_| GtkControlErrorV1)?
        {
            return Err(GtkControlErrorV1);
        }
        Ok(())
    }

    fn check(&self) -> Result<(), GtkControlErrorV1> {
        if !gtk::is_initialized_main_thread()
            || self.parent.upgrade().is_none_or(|parent| {
                !parent.is_mapped() || gtk::prelude::WidgetExt::display(&parent) != self.display
            })
            || gdk::Display::default().as_ref() != Some(&self.display)
            || gtk::prelude::WidgetExt::display(&self.window) != self.display
            || self
                .window
                .transient_for()
                .as_ref()
                .is_none_or(|parent| Some(parent) != self.parent.upgrade().as_ref())
            || self.disclosure.uses_markup()
            || self.status.uses_markup()
            || self.approve.label().as_deref() != Some("Approve recovery")
            || self.cancel.label().as_deref() != Some("Cancel")
            || (self.phase.get() == Phase::Ready && self.snapshot.borrow().is_none())
        {
            return Err(GtkControlErrorV1);
        }
        Ok(())
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.clear();
    }
}

/// A bounded GTK confirmation surface for a trusted-session recovery preview.
///
/// The preview is read through `LinuxGuiPeerV1::with_peer_view`, which checks
/// its view token, parent, and age. This surface only
/// returns an owned approval that can produce `ConfirmRecovery`; the caller must submit it
/// through the same live trusted session, which independently checks the
/// intent and original deadline. GTK receives no key, plaintext, or transfer.
pub struct GtkRecoveryCeremonyV1 {
    inner: Rc<Inner>,
}

/// The one-use user approval, containing only the typed opaque intent reference.
pub struct GtkRecoveryApprovalV1 {
    intent: [u8; 16],
}

impl GtkRecoveryApprovalV1 {
    /// Build the typed confirmation request for submission through the same session.
    /// # Errors
    /// Refuses if the captured reference is structurally invalid.
    pub fn command(&self) -> Result<UntrustedCommandV1<'_>, GtkControlErrorV1> {
        let intent = UntrustedReferenceV1::new(ReferenceKindV1::Intent, &self.intent)
            .map_err(|_| GtkControlErrorV1)?;
        Ok(UntrustedCommandV1::ConfirmRecovery { intent })
    }
}

impl GtkRecoveryCeremonyV1 {
    /// Create the GTK review from the current view of a trusted peer request.
    /// # Errors
    /// Refuses a wrong view, invalid bounds, or an uninitialized GTK thread.
    pub fn from_peer(
        peer: &mut LinuxGuiPeerV1,
        preview_request_number: u64,
        parent: &gtk::Window,
    ) -> Result<Self, GtkControlErrorV1> {
        if !gtk::is_initialized_main_thread() || !parent.is_mapped() {
            return Err(GtkControlErrorV1);
        }
        if preview_request_number == 0 {
            return Err(GtkControlErrorV1);
        }
        let source = peer.source_binding().map_err(|_| GtkControlErrorV1)?;
        if !source.is_current_for(peer).map_err(|_| GtkControlErrorV1)? {
            return Err(GtkControlErrorV1);
        }
        let snapshot = peer
            .with_peer_view(preview_request_number, RecoverySnapshot::capture)
            .map_err(|_| GtkControlErrorV1)?
            .ok_or(GtkControlErrorV1)??;
        if !source.is_current_for(peer).map_err(|_| GtkControlErrorV1)? {
            return Err(GtkControlErrorV1);
        }
        let ceremony = Self::from_snapshot(
            snapshot,
            parent,
            Some(RecoveryPeer {
                source,
                preview_request: preview_request_number,
            }),
        )?;
        if !ceremony.check_current_preview(peer, preview_request_number)? {
            return Err(GtkControlErrorV1);
        }
        Ok(ceremony)
    }

    fn from_snapshot(
        snapshot: RecoverySnapshot,
        parent: &gtk::Window,
        peer: Option<RecoveryPeer>,
    ) -> Result<Self, GtkControlErrorV1> {
        if !gtk::is_initialized_main_thread() || !parent.is_mapped() {
            return Err(GtkControlErrorV1);
        }
        let widgets = Widgets::build(&snapshot, parent);

        let inner = Rc::new(Inner {
            phase: Cell::new(Phase::Ready),
            snapshot: RefCell::new(Some(snapshot)),
            confirmation_taken: Cell::new(false),
            events: RefCell::new(RecoveryEvents::new()),
            peer: RefCell::new(peer),
            window: widgets.window,
            parent: parent.downgrade(),
            display: widgets.display,
            disclosure: widgets.disclosure,
            status: widgets.status,
            approve: widgets.approve,
            cancel: widgets.cancel,
        });
        let weak = Rc::downgrade(&inner);
        inner.approve.connect_clicked(move |_| {
            if let Some(inner) = weak.upgrade() {
                if inner.check().is_ok()
                    && inner.phase.get() == Phase::Ready
                    && inner.window.is_mapped()
                    && inner.approve.is_sensitive()
                    && inner.peer.borrow().is_some()
                {
                    inner.phase.set(Phase::Approved);
                    inner.approve.set_sensitive(false);
                    inner.cancel.set_sensitive(false);
                } else {
                    inner.lost();
                }
            }
        });
        let weak = Rc::downgrade(&inner);
        inner.cancel.connect_clicked(move |_| {
            if let Some(inner) = weak.upgrade()
                && inner.phase.get() == Phase::Ready
            {
                inner.phase.set(Phase::Cancelled);
                inner.approve.set_sensitive(false);
                inner.cancel.set_sensitive(false);
                inner.disclosure.set_text("");
                inner.snapshot.borrow_mut().take();
                inner.events.borrow_mut().close();
                inner.peer.borrow_mut().take();
                inner
                    .status
                    .set_text("Cancelled. No recovery operation was approved.");
            }
        });
        let weak = Rc::downgrade(&inner);
        inner.window.connect_close_request(move |_| {
            if let Some(inner) = weak.upgrade() {
                match inner.phase.get() {
                    Phase::Ready | Phase::Approved => {
                        inner.phase.set(Phase::Cancelled);
                        inner.approve.set_sensitive(false);
                        inner.cancel.set_sensitive(false);
                        inner.disclosure.set_text("");
                        inner.snapshot.borrow_mut().take();
                        inner.events.borrow_mut().close();
                        inner.peer.borrow_mut().take();
                        inner
                            .status
                            .set_text("Cancelled. No recovery operation was approved.");
                        gtk::glib::Propagation::Stop
                    }
                    Phase::Submitted => {
                        inner.lost();
                        gtk::glib::Propagation::Stop
                    }
                    _ => gtk::glib::Propagation::Proceed,
                }
            } else {
                gtk::glib::Propagation::Proceed
            }
        });
        inner.check()?;
        Ok(Self { inner })
    }

    fn check_current_preview(
        &self,
        peer: &mut LinuxGuiPeerV1,
        preview_request_number: u64,
    ) -> Result<bool, GtkControlErrorV1> {
        let current: Result<Option<bool>, GtkControlErrorV1> = (|| {
            self.inner.source(peer, Some(preview_request_number))?;
            let original = self
                .inner
                .peer
                .borrow()
                .as_ref()
                .ok_or(GtkControlErrorV1)?
                .preview_request;
            let current = peer
                .with_peer_view(original, |view| {
                    self.inner
                        .snapshot
                        .borrow()
                        .as_ref()
                        .is_some_and(|snapshot| snapshot.matches_view(view))
                })
                .map_err(|_| GtkControlErrorV1)?;
            self.inner.source(peer, Some(preview_request_number))?;
            Ok(current)
        })();
        current.map(|value| value == Some(true))
    }

    fn require_preview(
        &self,
        peer: &mut LinuxGuiPeerV1,
        number: u64,
    ) -> Result<(), GtkControlErrorV1> {
        if matches!(self.check_current_preview(peer, number), Ok(true)) {
            return Ok(());
        }
        self.inner.lost();
        Err(GtkControlErrorV1)
    }

    /// Present the review window. Approval remains disabled until mapping.
    /// # Errors
    /// Refuses GTK-thread, window, or phase inconsistencies.
    pub fn present(&self, peer: &mut LinuxGuiPeerV1) -> Result<(), GtkControlErrorV1> {
        let result = (|| {
            self.check_projection(peer)?;
            self.inner.window.present();
            self.check_projection(peer)
        })();
        if result.is_err() {
            self.inner.lost();
        }
        result
    }

    /// Recheck the projection and drain at most one checked peer event.
    /// Unrelated events are returned for the caller's other controllers.
    /// # Errors
    /// Refuses GTK-thread, peer, or widget-state inconsistencies.
    pub fn poll(
        &self,
        peer: &mut LinuxGuiPeerV1,
        preview_request_number: u64,
    ) -> Result<Option<PeerRequestEventV1>, GtkControlErrorV1> {
        if self.inner.peer.borrow().is_none()
            && matches!(
                self.inner.phase.get(),
                Phase::Cancelled | Phase::Stale | Phase::Indeterminate
            )
        {
            return Ok(None);
        }
        let mut unhandled = None;
        let result = (|| {
            self.inner.source(peer, Some(preview_request_number))?;
            self.check_projection(peer)?;
            // Drain even before approval and before retrying own Consume. A
            // pending unrelated receipt may free the client's bounded queues.
            let event = peer
                .with_next_event(|event| event)
                .map_err(|_| GtkControlErrorV1)?;
            self.inner.peer_source(peer, Some(preview_request_number))?;
            if let Some(event) = event {
                if matches!(
                    event,
                    PeerRequestEventV1::View(PeerViewEventV1::Invalidated { .. })
                ) {
                    self.inner.lost();
                    // The global notification also belongs to other controllers.
                    return Ok(Some(event));
                }
                if self.inner.events.borrow().owns(event) {
                    self.inner.source(peer, Some(preview_request_number))?;
                    self.inner.events.borrow_mut().event(event)?;
                    self.inner.source(peer, Some(preview_request_number))?;
                    self.report_terminal();
                } else {
                    unhandled = Some(event);
                }
            }
            if matches!(self.inner.phase.get(), Phase::Ready | Phase::Approved) {
                if !self.check_current_preview(peer, preview_request_number)? {
                    return Err(GtkControlErrorV1);
                }
                if self.inner.phase.get() == Phase::Ready && self.inner.window.is_mapped() {
                    self.inner.approve.set_sensitive(true);
                }
            } else {
                self.consume_outcome(peer)?;
                if self.inner.events.borrow().phase == EventPhase::Delivered
                    && self.inner.events.borrow().outcome.is_none()
                {
                    self.paint_outcome(peer)?;
                }
            }
            self.check_projection(peer)?;
            Ok(unhandled)
        })();
        if result.is_err() {
            let source = self.inner.peer_source(peer, Some(preview_request_number));
            let finished = finish_poll(result, unhandled, source);
            self.inner.lost();
            return finished;
        }
        result
    }

    fn consume_outcome(&self, peer: &mut LinuxGuiPeerV1) -> Result<(), GtkControlErrorV1> {
        if self.inner.events.borrow().phase == EventPhase::Consume {
            let number = self
                .inner
                .events
                .borrow()
                .request
                .ok_or(GtkControlErrorV1)?;
            let result = peer.consume_view(number).map_err(|_| GtkControlErrorV1)?;
            self.inner.events.borrow_mut().consume_result(result)?;
        }
        Ok(())
    }

    fn report_terminal(&self) {
        let (phase, terminal) = {
            let events = self.inner.events.borrow();
            (events.phase, events.terminal)
        };
        if phase == EventPhase::Rejected {
            self.inner.phase.set(Phase::Refused);
            self.inner.status.set_text("Recovery request refused before acceptance. Check operation status before any retry.");
        } else if matches!(phase, EventPhase::Terminal | EventPhase::Consume) {
            let Some(terminal) = terminal else {
                return;
            };
            if terminal.completion == CompletionV1::Refused {
                self.inner
                    .phase
                    .set(if terminal.effect == EffectDispositionV1::Indeterminate {
                        Phase::Indeterminate
                    } else {
                        Phase::Refused
                    });
                self.inner.status.set_text(match terminal.effect {
                    EffectDispositionV1::NotApplied => "Recovery request refused; no new effect was reported. Check operation status before any retry.",
                    EffectDispositionV1::Committed => "Recovery request refused after a reported commit. Check operation status before any retry.",
                    _ => "Recovery request refused; its effect is unknown. Check operation status before any retry.",
                });
            } else {
                self.inner.status.set_text("Recovery request completed according to the peer. Waiting for a checked operation report.");
            }
        }
    }

    /// Clear a stale preview before another request can be painted.
    pub fn invalidate(&self) {
        if self.inner.phase.get() != Phase::Cancelled {
            self.inner.lost();
        }
    }

    /// Whether the user approved or cancelled the review, or it was invalidated.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.inner.phase.get() != Phase::Ready
    }

    /// Read the dialog state without treating it as recovery authority.
    #[must_use]
    pub fn status(&self) -> GtkRecoveryStatusV1 {
        match self.inner.phase.get() {
            Phase::Ready => GtkRecoveryStatusV1::AwaitingApproval,
            Phase::Approved => GtkRecoveryStatusV1::Approved,
            Phase::Cancelled => GtkRecoveryStatusV1::Cancelled,
            Phase::Stale => GtkRecoveryStatusV1::Stale,
            Phase::Submitted => GtkRecoveryStatusV1::Submitted,
            Phase::Indeterminate => GtkRecoveryStatusV1::Indeterminate,
            Phase::Outcome => GtkRecoveryStatusV1::Outcome,
            Phase::Refused => GtkRecoveryStatusV1::Refused,
        }
    }

    /// Consume the approval after rechecking the exact current trusted-session view.
    /// Rechecks the current view through the same trusted peer before returning.
    /// # Errors
    /// Refuses before explicit approval, after cancellation/invalidation, on retry,
    /// or when the current view differs from the rendered preview.
    pub fn take_approval(
        &self,
        peer: &mut LinuxGuiPeerV1,
        preview_request_number: u64,
    ) -> Result<GtkRecoveryApprovalV1, GtkControlErrorV1> {
        if let Err(error) = self.inner.source(peer, Some(preview_request_number)) {
            self.inner.lost();
            return Err(error);
        }
        if self.inner.phase.get() != Phase::Approved || self.inner.confirmation_taken.get() {
            return Err(GtkControlErrorV1);
        }
        self.require_preview(peer, preview_request_number)?;
        self.inner.confirmation_taken.set(true);
        let snapshot = self
            .inner
            .snapshot
            .borrow_mut()
            .take()
            .ok_or(GtkControlErrorV1)?;
        self.inner.phase.set(Phase::Submitted);
        self.inner.disclosure.set_text("");
        self.inner.approve.set_sensitive(false);
        self.inner.cancel.set_sensitive(false);
        self.inner.status.set_text("Approval submitted. If the session is interrupted, its outcome must be checked before retrying.");
        if let Err(error) = self.inner.source(peer, Some(preview_request_number)) {
            self.inner.lost();
            return Err(error);
        }
        Ok(GtkRecoveryApprovalV1 {
            intent: snapshot.intent,
        })
    }

    /// Queue explicit approval through the same peer that issued the preview.
    /// A `Backpressure` result is definite non-admission and may be retried after
    /// the peer drains; any peer error is surfaced as an indeterminate outcome.
    /// # Errors
    /// Refuses if approval is absent, the preview is stale, or the peer fails.
    pub fn queue_approval(
        &self,
        peer: &mut LinuxGuiPeerV1,
        preview_request_number: u64,
    ) -> Result<GuiCommandQueuedV1, GtkControlErrorV1> {
        if let Err(error) = self.inner.source(peer, Some(preview_request_number)) {
            self.inner.lost();
            return Err(error);
        }
        if self.inner.phase.get() != Phase::Approved || self.inner.confirmation_taken.get() {
            return Err(GtkControlErrorV1);
        }
        self.require_preview(peer, preview_request_number)?;
        let queue = {
            let snapshot = self.inner.snapshot.borrow();
            let snapshot = snapshot.as_ref().ok_or(GtkControlErrorV1)?;
            let intent = UntrustedReferenceV1::new(ReferenceKindV1::Intent, &snapshot.intent)
                .map_err(|_| GtkControlErrorV1)?;
            peer.queue_command(UntrustedCommandV1::ConfirmRecovery { intent })
        };
        let Ok(queue) = queue else {
            self.inner.phase.set(Phase::Submitted);
            self.mark_interrupted();
            return Err(GtkControlErrorV1);
        };
        if let GuiCommandQueuedV1::Queued { .. } = queue {
            self.inner.confirmation_taken.set(true);
            self.inner.phase.set(Phase::Submitted);
            // Admission is now known even if the subsequent owner fence fails.
            let observed = (|| {
                self.inner.source(peer, Some(preview_request_number))?;
                let original = self
                    .inner
                    .peer
                    .borrow()
                    .as_ref()
                    .ok_or(GtkControlErrorV1)?
                    .preview_request;
                self.inner.events.borrow_mut().queue_result(queue, original)
            })();
            if observed.is_err() {
                self.inner.lost();
                return Err(GtkControlErrorV1);
            }
            self.inner.snapshot.borrow_mut().take();
            self.inner.disclosure.set_text("");
            self.inner.approve.set_sensitive(false);
            self.inner.cancel.set_sensitive(false);
            self.inner.status.set_text("Approval queued. If the session is interrupted, check the operation status before retrying.");
        } else {
            self.require_preview(peer, preview_request_number)?;
            let original = self
                .inner
                .peer
                .borrow()
                .as_ref()
                .ok_or(GtkControlErrorV1)?
                .preview_request;
            self.inner
                .events
                .borrow_mut()
                .queue_result(queue, original)?;
        }
        Ok(queue)
    }

    /// Preserve an honest unknown result when the trusted session is interrupted.
    pub fn mark_interrupted(&self) {
        if matches!(
            self.inner.phase.get(),
            Phase::Submitted | Phase::Indeterminate | Phase::Outcome | Phase::Refused
        ) {
            self.inner.lost();
        }
    }

    /// Paint only the checked outcome for this surface's observed queued request.
    /// # Errors
    /// Refuses external approval lineage, wrong order, expired view or owner loss.
    pub fn show_outcome(&self, peer: &mut LinuxGuiPeerV1) -> Result<(), GtkControlErrorV1> {
        let result = self.paint_outcome(peer);
        if result.is_err() {
            self.inner.lost();
        }
        result
    }

    fn paint_outcome(&self, peer: &mut LinuxGuiPeerV1) -> Result<(), GtkControlErrorV1> {
        if self.inner.events.borrow().outcome.is_some() {
            return Err(GtkControlErrorV1);
        }
        let (outcome, terminal) = self.checked_outcome(peer)?;
        let text = outcome.text(terminal)?;
        self.inner.source(peer, None)?;
        self.inner.events.borrow_mut().outcome = Some(outcome);
        self.inner.phase.set(Phase::Outcome);
        self.inner.disclosure.set_text("");
        self.inner.approve.set_sensitive(false);
        self.inner.cancel.set_sensitive(false);
        self.inner.status.set_text(&text);
        self.check_projection(peer)
    }

    fn checked_outcome(
        &self,
        peer: &mut LinuxGuiPeerV1,
    ) -> Result<(RecoveryOutcome, RecoveryTerminal), GtkControlErrorV1> {
        self.inner.source(peer, None)?;
        let (number, terminal) = {
            let events = self.inner.events.borrow();
            if events.phase != EventPhase::Delivered {
                return Err(GtkControlErrorV1);
            }
            (
                events.request.ok_or(GtkControlErrorV1)?,
                events.terminal.ok_or(GtkControlErrorV1)?,
            )
        };
        let staged = peer
            .with_peer_view(number, RecoveryOutcome::capture)
            .map_err(|_| GtkControlErrorV1)?
            .ok_or(GtkControlErrorV1)??;
        self.inner.source(peer, None)?;
        Ok((staged, terminal))
    }

    fn check_projection(&self, peer: &mut LinuxGuiPeerV1) -> Result<(), GtkControlErrorV1> {
        self.inner.source(peer, None)?;
        match self.inner.phase.get() {
            Phase::Ready | Phase::Approved => {
                let original = self
                    .inner
                    .peer
                    .borrow()
                    .as_ref()
                    .ok_or(GtkControlErrorV1)?
                    .preview_request;
                if !self.check_current_preview(peer, original)? {
                    return Err(GtkControlErrorV1);
                }
            }
            Phase::Outcome => {
                let (current, _) = self.checked_outcome(peer)?;
                if self.inner.events.borrow().outcome.as_ref() != Some(&current) {
                    return Err(GtkControlErrorV1);
                }
            }
            Phase::Submitted | Phase::Indeterminate | Phase::Refused => {
                if self.inner.snapshot.borrow().is_some()
                    || !self.inner.disclosure.text().is_empty()
                {
                    return Err(GtkControlErrorV1);
                }
            }
            _ => return Err(GtkControlErrorV1),
        }
        self.inner.source(peer, None)
    }
}

#[cfg(test)]
#[path = "recovery_ceremony_tests.rs"]
mod tests;
