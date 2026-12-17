//! Fixed bounded reader. Cached names route requests; only checked views paint.
use contract::{
    command::{CommandKindV1, ReferenceKindV1, UntrustedCommandV1, UntrustedReferenceV1},
    response::{
        CompletionV1, ContactOperationPhaseV1, ControlDispositionV1, EffectDispositionV1,
        LifecycleStateV1, UntrustedViewV1, ViewKindV1,
    },
};
use session::{
    GuiCommandQueuedV1, GuiContentBackingV1, LinuxGuiPeerV1, PeerRequestEventV1, PeerViewEventV1,
    ProtocolQueueResultV1, TerminalRetirementV1, ViewControlResultV1,
};
use std::fmt::Write;
use zeroize::Zeroizing;

#[path = "profile_import.rs"]
mod import;
pub(crate) use import::Pick;
#[path = "profile_compose.rs"]
pub(super) mod compose;
#[path = "profile_contacts.rs"]
mod contacts;
#[path = "profile_conversation.rs"]
mod conversation;
#[path = "profile_send.rs"]
mod send;

pub(super) const ROWS: usize = 4;
const JOURNAL_ROWS: usize = 32;
const TEXT_BYTES: usize = 6 * 8192 + 16;

struct Name {
    kind: ReferenceKindV1,
    bytes: Zeroizing<[u8; 16]>,
}
struct Historical {
    name: Name,
    prepared: bool,
}
impl Name {
    fn read(value: &UntrustedReferenceV1<'_>, kind: ReferenceKindV1) -> Result<Self, ()> {
        if value.kind() != kind || *value.opaque() == [0; 16] {
            return Err(());
        }
        Ok(Self {
            kind,
            bytes: Zeroizing::new(*value.opaque()),
        })
    }
    fn reference(&self) -> Result<UntrustedReferenceV1<'_>, ()> {
        UntrustedReferenceV1::new(self.kind, &self.bytes).map_err(|_| ())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Action {
    List,
    NextList,
    Open(u8),
    NextMessages,
    PrepareDraft,
    Send,
    BackMessages,
    Journal,
    PreviousJournal,
    NextJournal,
    Abandon,
    Import,
    ChooseInvite,
    ChooseHistory,
    Compare,
    Confirm,
    OpenContact,
    Clear,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Idle,
    Input,
    Queue,
    Sent,
    Accepted,
    Terminal,
    Consume,
    Available,
    Visible,
    Retire,
    Receipt,
    Release,
    ReleaseReceipt,
    ContactRetire,
    ContactReceipt,
    PreviewRetire,
    PreviewReceipt,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Catalogue,
    Messages,
    Draft,
    Send,
    Journal,
    Preview,
    Outcome,
    ImportBegin,
    ImportAppend,
    ImportFinish,
    Comparison,
    Contact,
    Conversation,
}
impl Kind {
    fn command(self) -> CommandKindV1 {
        match self {
            Self::Catalogue => CommandKindV1::ListConversations,
            Self::Messages => CommandKindV1::ReadPage,
            Self::Draft => CommandKindV1::PrepareDraft,
            Self::Send => CommandKindV1::SendDm,
            Self::Journal => CommandKindV1::ListContactOperations,
            Self::Preview => CommandKindV1::PrepareContactAbandonment,
            Self::Outcome => CommandKindV1::AbandonContactOperation,
            Self::ImportBegin => CommandKindV1::BeginHistoryImport,
            Self::ImportAppend => CommandKindV1::AppendHistoryImport,
            Self::ImportFinish => CommandKindV1::FinishHistoryImport,
            Self::Comparison => CommandKindV1::VerifyContact,
            Self::Contact => CommandKindV1::ConfirmContact,
            Self::Conversation => CommandKindV1::SelectConversation,
        }
    }
    fn view(self) -> ViewKindV1 {
        match self {
            Self::Catalogue => ViewKindV1::ConversationList,
            Self::Messages => ViewKindV1::MessagePage,
            Self::Draft => ViewKindV1::DraftPreview,
            Self::Send => ViewKindV1::Operation,
            Self::Journal => ViewKindV1::ContactOperationList,
            Self::Preview => ViewKindV1::ContactAbandonmentPreview,
            Self::Outcome => ViewKindV1::ContactAbandonmentOutcome,
            Self::ImportBegin | Self::ImportAppend | Self::ImportFinish => {
                ViewKindV1::HistoryImport
            }
            Self::Comparison => ViewKindV1::ContactComparison,
            Self::Contact => ViewKindV1::Contact,
            Self::Conversation => ViewKindV1::Conversation,
        }
    }
    fn effect(self) -> EffectDispositionV1 {
        if self.mutation() {
            EffectDispositionV1::Committed
        } else {
            EffectDispositionV1::NotApplicable
        }
    }
    fn mutation(self) -> bool {
        matches!(self, Self::Outcome | Self::Contact | Self::Send)
    }
    fn upload(self) -> bool {
        matches!(
            self,
            Self::ImportBegin | Self::ImportAppend | Self::ImportFinish
        )
    }
}
struct Query {
    kind: Kind,
    cursor: Option<Name>,
}

// Local paint identity only, never a checked-view lifetime or authorization.
// Paging within one journal changes the offset without issuing a new request.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct PaintState {
    number: u64,
    journal_offset: usize,
}

pub(super) struct Contents {
    phase: Phase,
    kind: Kind,
    number: u64,
    names: [Option<Name>; ROWS],
    cursor: Option<Name>,
    selected: Option<Name>,
    operations: [Option<Historical>; JOURNAL_ROWS],
    journal_offset: usize,
    intent: Option<Name>,
    preview_number: Option<u64>,
    mutation_queued: bool,
    releasing: [Option<Name>; ROWS + JOURNAL_ROWS + 4],
    release_kind: Option<ReferenceKindV1>,
    invalidated: bool,
    after: Option<Query>,
    notice: &'static str,
    contact: contacts::Contact,
    compose: compose::Compose,
    send: send::Send,
    // Last: live references and renderer buffers must precede this charge.
    backing: Option<GuiContentBackingV1>,
}
impl Contents {
    pub(super) fn new() -> Self {
        Self {
            phase: Phase::Idle,
            kind: Kind::Catalogue,
            number: 0,
            names: std::array::from_fn(|_| None),
            cursor: None,
            selected: None,
            operations: std::array::from_fn(|_| None),
            journal_offset: 0,
            intent: None,
            preview_number: None,
            mutation_queued: false,
            releasing: std::array::from_fn(|_| None),
            release_kind: None,
            invalidated: false,
            after: None,
            notice: "",
            contact: contacts::Contact::new(),
            compose: compose::Compose::default(),
            send: send::Send::default(),
            backing: None,
        }
    }
    pub(super) fn active(&self) -> bool {
        self.phase != Phase::Idle
    }
    pub(super) fn visible(&self) -> bool {
        self.phase == Phase::Visible
    }
    pub(super) fn may_have_effect(&self) -> bool {
        self.mutation_queued || self.send.queued
    }
    pub(super) fn can_clear_outcome(&self) -> bool {
        self.visible()
            && self.kind.mutation()
            && ((self.mutation_queued && self.preview_number.is_some())
                || (self.kind == Kind::Send && self.send.queued))
    }
    pub(super) fn paint_number(&self) -> Option<u64> {
        self.visible().then_some(self.number)
    }
    pub(super) fn paint_state(&self) -> Option<PaintState> {
        self.paint_number().map(|number| PaintState {
            number,
            journal_offset: self.journal_offset,
        })
    }
    pub(super) fn clear(&mut self) {
        // Keep accounting until actual model/widgets drop, even after closure.
        let backing = self.backing.take();
        *self = Self::new();
        self.backing = backing;
    }
    pub(super) fn label(&self) -> &'static str {
        match self.phase {
            Phase::Idle => self.notice,
            Phase::Input => self.contact.input_label(self.notice),
            Phase::Visible if self.kind == Kind::Comparison => {
                "Comparison preview. Continue to the separate prompt to compare with your contact."
            }
            Phase::Visible if self.kind == Kind::Contact => {
                "Contact confirmation recorded. Open the conversation or clear this result."
            }
            Phase::Visible if self.kind == Kind::Catalogue => "Conversations",
            Phase::Visible if self.kind == Kind::Draft => {
                "Draft preview. This message has not been sent."
            }
            Phase::Visible if self.kind == Kind::Send => {
                "Message queued locally. Peer delivery is not confirmed. Clear this result to continue."
            }
            Phase::Visible if self.kind == Kind::Journal => {
                "Contact verification history. These phases do not verify a contact."
            }
            Phase::Visible if self.kind == Kind::Preview => {
                "Review unfinished verification. Continuing requests fresh authentication and separate confirmation."
            }
            Phase::Visible if self.kind == Kind::Outcome => {
                "Verification recorded as abandoned. No contact was added or removed."
            }
            Phase::Visible => "Messages",
            _ if self.kind == Kind::Send
                || self
                    .after
                    .as_ref()
                    .is_some_and(|query| query.kind == Kind::Send) =>
            {
                "Message submission pending. Closing may leave its outcome unknown."
            }
            Phase::Release
            | Phase::ReleaseReceipt
            | Phase::Retire
            | Phase::Receipt
            | Phase::ContactRetire
            | Phase::ContactReceipt
            | Phase::PreviewRetire
            | Phase::PreviewReceipt => "Clearing content…",
            _ if self.kind.mutation()
                || self
                    .after
                    .as_ref()
                    .is_some_and(|query| query.kind.mutation()) =>
            {
                "Confirmation pending. Closing may leave the outcome unknown."
            }
            _ => "Loading content…",
        }
    }
    pub(super) fn can(&self, action: Action) -> bool {
        if self.send.queued {
            return action == Action::Clear && self.can_clear_outcome();
        }
        if self.contact.number.is_some()
            && !matches!(
                action,
                Action::NextMessages
                    | Action::PrepareDraft
                    | Action::Send
                    | Action::BackMessages
                    | Action::Clear
            )
        {
            return false;
        }
        match action {
            Action::PrepareDraft => self.can_prepare_draft(),
            Action::Send => self.can_send(),
            Action::BackMessages => self.can_return_to_messages(),
            Action::OpenContact => self.can_open_contact(),
            Action::Import => self.phase == Phase::Idle && self.compose.text.is_none(),
            Action::ChooseInvite | Action::ChooseHistory => {
                self.input()
                    && self.contact.picking.is_none()
                    && self.contact.input.as_ref().is_some_and(|input| {
                        input.missing(if action == Action::ChooseInvite {
                            Pick::Invite
                        } else {
                            Pick::History
                        })
                    })
            }
            Action::Compare => {
                self.input()
                    && self.contact.picking.is_none()
                    && self
                        .contact
                        .input
                        .as_ref()
                        .is_some_and(import::Input::ready)
            }
            Action::Confirm => {
                self.visible()
                    && self.kind == Kind::Comparison
                    && self.intent.is_some()
                    && self.contact.history.is_some()
                    && self.preview_number.is_none()
            }
            Action::List | Action::Journal => matches!(self.phase, Phase::Idle | Phase::Visible),
            Action::Clear => self.visible() || self.input(),
            Action::NextList => {
                self.visible() && self.kind == Kind::Catalogue && self.cursor.is_some()
            }
            Action::Open(slot) => {
                self.visible()
                    && usize::from(slot) < ROWS
                    && match self.kind {
                        Kind::Catalogue => self
                            .names
                            .get(usize::from(slot))
                            .is_some_and(Option::is_some),
                        Kind::Journal => self
                            .operations
                            .get(self.journal_offset + usize::from(slot))
                            .and_then(Option::as_ref)
                            .is_some_and(|entry| entry.prepared),
                        _ => false,
                    }
            }
            Action::NextMessages => {
                self.visible() && self.kind == Kind::Messages && self.cursor.is_some()
            }
            Action::PreviousJournal => {
                self.visible() && self.kind == Kind::Journal && self.journal_offset >= ROWS
            }
            Action::NextJournal => {
                self.visible()
                    && self.kind == Kind::Journal
                    && (self
                        .operations
                        .get(self.journal_offset + ROWS)
                        .is_some_and(Option::is_some)
                        || self.cursor.is_some())
            }
            Action::Abandon => {
                self.visible()
                    && self.kind == Kind::Preview
                    && self.intent.is_some()
                    && self.selected.is_some()
                    && self.preview_number.is_none()
            }
        }
    }
    pub(super) fn act(&mut self, peer: &mut LinuxGuiPeerV1, action: Action) -> Result<(), ()> {
        // Sending must carry the exact paint identity through observation stop.
        if action == Action::Send {
            return Err(());
        }
        if !self.can(action) {
            return Ok(());
        }
        if self.backing.is_none() {
            let backing = peer.reserve_content_backing().map_err(|_| ())?;
            // Four live labels, the escaped temporary, the GLib string bridge
            // and a replacement label, plus references/controller overhead.
            // No caller-selected or growing allowance.
            if Self::backing_bytes() > backing.limit() {
                return Err(());
            }
            self.backing = Some(backing);
        }
        if self.input() || action == Action::Import {
            return self.input_action(action);
        }
        if self.visible() && !self.current(peer)? {
            return Ok(());
        }
        if action == Action::OpenContact {
            self.begin_conversation()?;
            return self.controls(peer);
        }
        if action == Action::PreviousJournal {
            self.journal_offset = self.journal_offset.checked_sub(ROWS).ok_or(())?;
            return Ok(());
        }
        if action == Action::NextJournal
            && self
                .operations
                .get(self.journal_offset + ROWS)
                .is_some_and(Option::is_some)
        {
            self.journal_offset += ROWS;
            return Ok(());
        }
        if matches!(action, Action::Abandon | Action::Confirm) {
            // Keep the original preview terminal until the exact outcome and
            // resource disposal finish. This click is a request, never consent.
            self.preview_number = Some(self.number);
            self.after = Some(Query {
                kind: if action == Action::Confirm {
                    Kind::Contact
                } else {
                    Kind::Outcome
                },
                cursor: None,
            });
            self.phase = Phase::Queue;
            return self.controls(peer);
        }
        self.after = self.next_query(action)?;
        self.prepare_release(action)?;
        self.notice = "";
        self.phase = if self.visible() {
            Phase::Retire
        } else {
            Phase::Release
        };
        self.controls(peer)
    }
    fn next_query(&mut self, action: Action) -> Result<Option<Query>, ()> {
        Ok(match action {
            Action::List => Some(Query {
                kind: Kind::Catalogue,
                cursor: None,
            }),
            Action::NextList => Some(Query {
                kind: Kind::Catalogue,
                cursor: self.cursor.take(),
            }),
            Action::Open(slot) => {
                let kind = if self.kind == Kind::Journal {
                    self.selected = Some(
                        self.operations
                            .get_mut(self.journal_offset + usize::from(slot))
                            .ok_or(())?
                            .take()
                            .ok_or(())?
                            .name,
                    );
                    Kind::Preview
                } else {
                    self.selected = self.names.get_mut(usize::from(slot)).ok_or(())?.take();
                    Kind::Messages
                };
                Some(Query { kind, cursor: None })
            }
            Action::NextMessages => Some(Query {
                kind: Kind::Messages,
                cursor: self.cursor.take(),
            }),
            Action::BackMessages => Some(Query {
                kind: Kind::Messages,
                cursor: None,
            }),
            Action::Journal => Some(Query {
                kind: Kind::Journal,
                cursor: None,
            }),
            Action::NextJournal => Some(Query {
                kind: Kind::Journal,
                cursor: self.cursor.take(),
            }),
            Action::Clear => None,
            Action::PreviousJournal
            | Action::PrepareDraft
            | Action::Send
            | Action::Abandon
            | Action::Import
            | Action::ChooseInvite
            | Action::ChooseHistory
            | Action::Compare
            | Action::OpenContact
            | Action::Confirm => return Err(()),
        })
    }
    fn release_later(&mut self, name: Option<Name>) -> Result<(), ()> {
        if let Some(name) = name {
            let slot = self
                .releasing
                .iter_mut()
                .find(|slot| slot.is_none())
                .ok_or(())?;
            *slot = Some(name);
        }
        Ok(())
    }
    fn prepare_release(&mut self, action: Action) -> Result<(), ()> {
        if action != Action::PrepareDraft {
            self.compose.text = None;
        }
        for slot in 0..ROWS {
            let name = self.names[slot].take();
            self.release_later(name)?;
        }
        for slot in 0..JOURNAL_ROWS {
            let name = self.operations[slot].take().map(|entry| entry.name);
            self.release_later(name)?;
        }
        self.journal_offset = 0;
        let cursor = self.cursor.take();
        self.release_later(cursor)?;
        if self.contact.number.is_none() {
            self.release_contact_inputs()?;
        }
        self.contact.input = None;
        self.contact.picking = None;
        if matches!(
            action,
            Action::List | Action::NextList | Action::Journal | Action::NextJournal | Action::Clear
        ) {
            let selected = self.selected.take();
            self.release_later(selected)?;
        }
        Ok(())
    }
    pub(super) fn current(&mut self, peer: &mut LinuxGuiPeerV1) -> Result<bool, ()> {
        if !self.visible() {
            return Ok(false);
        }
        if peer
            .with_peer_view(self.number, |view| self.validate(view))
            .map_err(|_| ())?
            .transpose()?
            .is_some()
        {
            return Ok(true);
        }
        self.expire()?;
        Ok(false)
    }
    fn expire(&mut self) -> Result<(), ()> {
        self.after = None;
        self.prepare_release(Action::Clear)?;
        self.notice = "Content expired. Browse again.";
        self.phase = Phase::Retire;
        Ok(())
    }
    fn validate(&self, view: &UntrustedViewV1<'_>) -> Result<(), ()> {
        match self.kind {
            Kind::Send => return self.validate_send(view),
            Kind::Draft => return self.validate_draft(view),
            Kind::Conversation => return self.validate_conversation(view),
            kind if kind.upload() || matches!(kind, Kind::Comparison | Kind::Contact) => {
                return self.validate_contact(view);
            }
            _ => (),
        }
        match (self.kind, view) {
            (Kind::Catalogue, UntrustedViewV1::ConversationList { entries, .. }) => {
                if entries.len() > ROWS {
                    return Err(());
                }
                for i in 0..entries.len() {
                    let entry = entries.get(i).ok_or(())?;
                    if usize::from(entry.ordinal) != i + 1 {
                        return Err(());
                    }
                }
            }
            (
                Kind::Messages,
                UntrustedViewV1::MessagePage {
                    conversation,
                    items,
                    ..
                },
            ) => {
                if conversation.opaque() != &*self.selected.as_ref().ok_or(())?.bytes
                    || items.len() > ROWS
                {
                    return Err(());
                }
                for i in 0..items.len() {
                    let item = items.get(i).ok_or(())?;
                    if usize::from(item.ordinal) != i + 1
                        || item.body.len() > 8192
                        || item.owned_event.is_some()
                    {
                        return Err(());
                    }
                }
            }
            (Kind::Journal, UntrustedViewV1::ContactOperationList { entries, cursor }) => {
                if entries.len() > JOURNAL_ROWS
                    || (cursor.is_some() && entries.len() != JOURNAL_ROWS)
                {
                    return Err(());
                }
                for index in 0..entries.len() {
                    let entry = entries.get(index).ok_or(())?;
                    if usize::from(entry.ordinal) != index + 1
                        || entry.operation.kind() != ReferenceKindV1::ContactOperation
                    {
                        return Err(());
                    }
                    for earlier in 0..index {
                        if entries.get(earlier).ok_or(())?.operation.opaque()
                            == entry.operation.opaque()
                        {
                            return Err(());
                        }
                    }
                }
            }
            (
                Kind::Preview,
                UntrustedViewV1::ContactAbandonmentPreview {
                    intent, operation, ..
                },
            ) => {
                if operation.kind() != ReferenceKindV1::ContactOperation
                    || operation.opaque() != &*self.selected.as_ref().ok_or(())?.bytes
                    || intent.kind() != ReferenceKindV1::Intent
                    || intent.opaque() == operation.opaque()
                    || self
                        .intent
                        .as_ref()
                        .is_some_and(|name| &*name.bytes != intent.opaque())
                {
                    return Err(());
                }
            }
            (Kind::Outcome, UntrustedViewV1::ContactAbandonmentOutcome { operation }) => {
                if operation.kind() != ReferenceKindV1::ContactOperation
                    || operation.opaque() == &*self.selected.as_ref().ok_or(())?.bytes
                    || operation.opaque() == &*self.intent.as_ref().ok_or(())?.bytes
                    || self.names[0]
                        .as_ref()
                        .is_some_and(|name| &*name.bytes != operation.opaque())
                    || self.preview_number.is_none()
                {
                    return Err(());
                }
            }
            _ => return Err(()),
        }
        Ok(())
    }
    fn capture(&mut self, view: &UntrustedViewV1<'_>) -> Result<(), ()> {
        self.validate(view)?;
        if self.kind == Kind::Send {
            return self.capture_send(view);
        }
        if self.kind == Kind::Draft {
            return self.capture_draft(view);
        }
        if self.kind == Kind::Conversation {
            return self.capture_conversation(view);
        }
        if self.kind.upload() || matches!(self.kind, Kind::Comparison | Kind::Contact) {
            return self.capture_contact(view);
        }
        let cursor = match view {
            UntrustedViewV1::ConversationList { entries, cursor } => {
                if self.names.iter().any(Option::is_some) || self.selected.is_some() {
                    return Err(());
                }
                for i in 0..entries.len() {
                    let entry = entries.get(i).ok_or(())?;
                    let name = Name::read(&entry.conversation, ReferenceKindV1::Conversation)?;
                    if self
                        .names
                        .iter()
                        .flatten()
                        .any(|old| old.bytes == name.bytes)
                    {
                        return Err(());
                    }
                    self.names[i] = Some(name);
                }
                cursor
            }
            UntrustedViewV1::MessagePage { cursor, .. } => cursor,
            UntrustedViewV1::ContactOperationList { entries, cursor } => {
                if self.operations.iter().any(Option::is_some) || self.selected.is_some() {
                    return Err(());
                }
                for index in 0..entries.len() {
                    let entry = entries.get(index).ok_or(())?;
                    self.operations[index] = Some(Historical {
                        name: Name::read(&entry.operation, ReferenceKindV1::ContactOperation)?,
                        prepared: entry.phase == ContactOperationPhaseV1::Prepared,
                    });
                }
                self.journal_offset = 0;
                cursor
            }
            UntrustedViewV1::ContactAbandonmentPreview { intent, .. } => {
                if self.intent.is_some() {
                    return Err(());
                }
                self.intent = Some(Name::read(intent, ReferenceKindV1::Intent)?);
                return Ok(());
            }
            UntrustedViewV1::ContactAbandonmentOutcome { operation } => {
                if self.names.iter().any(Option::is_some) {
                    return Err(());
                }
                self.names[0] = Some(Name::read(operation, ReferenceKindV1::ContactOperation)?);
                return Ok(());
            }
            _ => return Err(()),
        };
        self.cursor = cursor
            .as_ref()
            .map(|value| Name::read(value, ReferenceKindV1::Cursor))
            .transpose()?;
        Ok(())
    }
    pub(super) fn controls(&mut self, peer: &mut LinuxGuiPeerV1) -> Result<(), ()> {
        if self.visible() {
            self.current(peer)?;
        }
        match self.phase {
            Phase::Queue => {
                self.prepare_contact_command(self.after.as_ref().ok_or(())?.kind)?;
                let query = self.after.as_ref().ok_or(())?;
                let cursor = query.cursor.as_ref().map(Name::reference).transpose()?;
                let command = match query.kind {
                    Kind::Catalogue => UntrustedCommandV1::ListConversations { count: 4, cursor },
                    Kind::Messages => UntrustedCommandV1::ReadPage {
                        count: 4,
                        conversation: self.selected.as_ref().ok_or(())?.reference()?,
                        cursor,
                    },
                    Kind::Draft => UntrustedCommandV1::PrepareDraft {
                        conversation: self.selected.as_ref().ok_or(())?.reference()?,
                        body: self.compose.text.as_deref().ok_or(())?,
                    },
                    Kind::Send => self.send_command()?,
                    Kind::Conversation => UntrustedCommandV1::SelectConversation {
                        contact: self.contact.source.as_ref().ok_or(())?.reference()?,
                    },
                    Kind::Journal => UntrustedCommandV1::ListContactOperations { cursor },
                    Kind::Preview => UntrustedCommandV1::PrepareContactAbandonment {
                        operation: self.selected.as_ref().ok_or(())?.reference()?,
                    },
                    Kind::Outcome => UntrustedCommandV1::AbandonContactOperation {
                        intent: self.intent.as_ref().ok_or(())?.reference()?,
                    },
                    kind => self.contact_command(kind)?,
                };
                if let GuiCommandQueuedV1::Queued { request_number } =
                    peer.queue_command(command).map_err(|_| ())?
                {
                    self.number = request_number;
                    self.kind = query.kind;
                    if self.kind.mutation() {
                        if self.kind == Kind::Send {
                            self.send.queued = true;
                        } else {
                            self.mutation_queued = true;
                        }
                        self.invalidated = false;
                    }
                    if self.kind == Kind::Comparison {
                        self.contact.input = None;
                    }
                    self.after = None;
                    self.phase = Phase::Sent;
                }
            }
            Phase::Consume => match peer.consume_view(self.number).map_err(|_| ())? {
                ViewControlResultV1::Queued => self.phase = Phase::Available,
                ViewControlResultV1::Backpressure => (),
                ViewControlResultV1::NoView => return Err(()),
            },
            Phase::Retire => match peer.acknowledge_terminal(self.number).map_err(|_| ())? {
                TerminalRetirementV1::Queued => self.phase = Phase::Receipt,
                TerminalRetirementV1::Backpressure => (),
                TerminalRetirementV1::NoTerminal => return Err(()),
            },
            Phase::Release => {
                if let Some(slot) = self.releasing.iter_mut().find(|value| value.is_some()) {
                    let name = slot.as_ref().ok_or(())?;
                    match peer.release_resource(&name.reference()?).map_err(|_| ())? {
                        ProtocolQueueResultV1::Queued => {
                            self.release_kind = Some(name.kind);
                            *slot = None;
                            self.invalidated = false;
                            self.phase = Phase::ReleaseReceipt;
                        }
                        ProtocolQueueResultV1::Backpressure => (),
                        ProtocolQueueResultV1::NotReady => return Err(()),
                    }
                } else {
                    self.release_drained()?;
                }
            }
            Phase::ContactRetire => match peer
                .acknowledge_terminal(self.contact.number.ok_or(())?)
                .map_err(|_| ())?
            {
                TerminalRetirementV1::Queued => self.phase = Phase::ContactReceipt,
                TerminalRetirementV1::Backpressure => (),
                TerminalRetirementV1::NoTerminal => return Err(()),
            },
            Phase::PreviewRetire => match peer
                .acknowledge_terminal(self.preview_number.ok_or(())?)
                .map_err(|_| ())?
            {
                TerminalRetirementV1::Queued => self.phase = Phase::PreviewReceipt,
                TerminalRetirementV1::Backpressure => (),
                TerminalRetirementV1::NoTerminal => return Err(()),
            },
            _ => (),
        }
        Ok(())
    }
    pub(super) fn event(
        &mut self,
        event: PeerRequestEventV1,
        peer: &mut LinuxGuiPeerV1,
    ) -> Result<bool, ()> {
        if self.phase == Phase::Available
            && matches!(event,
            PeerRequestEventV1::View(PeerViewEventV1::Available { request_number, kind })
            if request_number == self.number && kind == self.kind.view())
        {
            peer.with_peer_view(self.number, |view| self.capture(view))
                .map_err(|_| ())?
                .ok_or(())??;
        }
        let handled = self.advance(event)?;
        if self.visible() && self.kind.upload() {
            self.upload_next()?;
        }
        if self.visible() && self.kind == Kind::Conversation {
            self.open_messages()?;
        }
        Ok(handled)
    }
    fn advance(&mut self, event: PeerRequestEventV1) -> Result<bool, ()> {
        if !self.active() {
            return Ok(false);
        }
        if self.invalidation(event)? {
            return Ok(true);
        }
        self.advance_reply(event)
    }
    fn invalidation(&mut self, event: PeerRequestEventV1) -> Result<bool, ()> {
        if self.expects_abandonment_invalidation(event) {
            self.invalidated = true;
            return Ok(true);
        }
        if let PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
            state, terminal, ..
        }) = event
        {
            if self.phase != Phase::ReleaseReceipt
                || self.invalidated
                || terminal
                || state != LifecycleStateV1::Unavailable
            {
                return Err(());
            }
            self.invalidated = true;
            return Ok(true);
        }
        Ok(false)
    }
    fn advance_reply(&mut self, event: PeerRequestEventV1) -> Result<bool, ()> {
        let next = match (self.phase, event) {
            (
                Phase::Sent,
                PeerRequestEventV1::Accepted {
                    request_number,
                    command,
                },
            ) if request_number == self.number && command == self.kind.command() => Phase::Accepted,
            (
                Phase::Accepted,
                PeerRequestEventV1::Terminal {
                    request_number,
                    command,
                    completion: CompletionV1::Succeeded,
                    effect,
                    refusal: None,
                },
            ) if request_number == self.number
                && command == self.kind.command()
                && effect == self.kind.effect()
                && (!self.kind.mutation() || self.invalidated) =>
            {
                Phase::Terminal
            }
            (
                Phase::Terminal,
                PeerRequestEventV1::View(PeerViewEventV1::Ready {
                    request_number,
                    kind,
                }),
            ) if request_number == self.number && kind == self.kind.view() => Phase::Consume,
            (
                Phase::Available,
                PeerRequestEventV1::View(PeerViewEventV1::Available {
                    request_number,
                    kind,
                }),
            ) if request_number == self.number && kind == self.kind.view() => Phase::Visible,
            (
                Phase::Receipt,
                PeerRequestEventV1::RetirementReceipt {
                    disposition: ControlDispositionV1::Applied,
                    ..
                },
            ) => Phase::Release,
            (
                Phase::ContactReceipt,
                PeerRequestEventV1::RetirementReceipt {
                    disposition: ControlDispositionV1::Applied,
                    ..
                },
            ) => {
                self.contact_retired()?;
                Phase::Release
            }
            (
                Phase::PreviewReceipt,
                PeerRequestEventV1::RetirementReceipt {
                    disposition: ControlDispositionV1::Applied,
                    ..
                },
            ) if self.preview_number.is_some() => {
                self.preview_number = None;
                self.mutation_queued = false;
                Phase::Release
            }
            (
                Phase::ReleaseReceipt,
                PeerRequestEventV1::ResourceReleaseReceipt {
                    resource_kind,
                    disposition,
                    ..
                },
            ) if Some(resource_kind) == self.release_kind
                && matches!(
                    (self.invalidated, disposition),
                    (true, ControlDispositionV1::Applied)
                        | (false, ControlDispositionV1::NoCurrentTarget)
                ) =>
            {
                self.release_kind = None;
                self.invalidated = false;
                Phase::Release
            }
            // No refusal may be mistaken for content. The surface retires this
            // attachment on uncertainty; no automatic retry or replacement query.
            _ => return Err(()),
        };
        self.phase = next;
        Ok(true)
    }
    // Scheduling only. The peer has authenticated/correlated the event; no
    // native permission follows from this expected withdrawal of old output.
    pub(super) fn expects_abandonment_invalidation(&self, event: PeerRequestEventV1) -> bool {
        self.kind.mutation()
            && self.phase == Phase::Accepted
            && !self.invalidated
            && ((self.mutation_queued && self.preview_number.is_some())
                || (self.kind == Kind::Send && self.send.queued))
            && matches!(
                event,
                PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
                    state: LifecycleStateV1::Unlocked,
                    terminal: false,
                    ..
                })
            )
    }
    /// Copy one literal row only inside the original checked view borrow.
    /// Its request and local row offset must be checked again after the GTK setter.
    pub(super) fn row(
        &mut self,
        peer: &mut LinuxGuiPeerV1,
        slot: usize,
        catalogue: bool,
    ) -> Result<Option<(PaintState, Zeroizing<String>)>, ()> {
        if slot >= ROWS
            || !self.current(peer)?
            || matches!(self.kind, Kind::Catalogue | Kind::Journal) != catalogue
        {
            return Ok(None);
        }
        let painting = self.paint_state().ok_or(())?;
        let result = peer
            .with_peer_view(self.number, |view| self.project_row(view, slot))
            .map_err(|_| ())?;
        if let Some(result) = result {
            Ok(result?.map(|text| (painting, text)))
        } else {
            self.expire()?;
            Ok(None)
        }
    }
    // Called by row only inside the checked peer borrow; direct tests here
    // verify formatting, never view authorization or permission to publish.
    fn project_row(
        &self,
        view: &UntrustedViewV1<'_>,
        slot: usize,
    ) -> Result<Option<Zeroizing<String>>, ()> {
        if slot >= ROWS {
            return Ok(None);
        }
        self.validate(view)?;
        if matches!(self.kind, Kind::Comparison | Kind::Contact) {
            return Self::contact_row(view, slot);
        }
        match view {
            UntrustedViewV1::Operation { .. } => Ok((slot == 0).then(||
                Zeroizing::new("Encrypted message queued locally. Peer delivery is not confirmed.".to_owned()))),
            UntrustedViewV1::DraftPreview { body, .. } => {
                if slot == 0 { Ok(Some(literal(body)?)) } else { Ok(None) }
            }
            UntrustedViewV1::ConversationList { entries, .. } => entries
                .get(slot)
                .map(|entry| {
                    let mut text = Zeroizing::new(String::with_capacity(64));
                    for byte in entry.peer_identity {
                        write!(&mut *text, "{byte:02x}").map_err(|_| ())?;
                    }
                    Ok(text)
                })
                .transpose(),
            UntrustedViewV1::MessagePage { items, .. } => items
                .get(slot)
                .map(|item| {
                    let mut text = literal(item.body)?;
                    text.insert_str(
                        0,
                        match item.author {
                            contract::response::AuthorV1::SelfAuthored => "You: ",
                            contract::response::AuthorV1::Peer => "Peer: ",
                        },
                    );
                    Ok(text)
                })
                .transpose(),
            UntrustedViewV1::ContactOperationList { entries, .. } => entries
                .get(self.journal_offset + slot)
                .map(|entry| {
                    let mut text = Zeroizing::new(String::with_capacity(128));
                    write!(&mut *text, "{}. ", entry.ordinal).map_err(|_| ())?;
                    for byte in entry.peer_identity {
                        write!(&mut *text, "{byte:02x}").map_err(|_| ())?;
                    }
                    text.push_str(match entry.phase {
                        ContactOperationPhaseV1::Prepared => " — unfinished; review",
                        ContactOperationPhaseV1::Applied => " — recorded as applied",
                        ContactOperationPhaseV1::AlreadyApplied => " — recorded as already applied",
                        ContactOperationPhaseV1::Abandoned => " — recorded as abandoned",
                    });
                    Ok(text)
                }).transpose(),
            UntrustedViewV1::ContactAbandonmentPreview { peer_identity, .. } => {
                let text = match slot {
                    0 => {
                        let mut text = Zeroizing::new(String::with_capacity(80));
                        text.push_str("Peer identity: ");
                        for byte in *peer_identity {
                            write!(&mut *text, "{byte:02x}").map_err(|_| ())?;
                        }
                        Some(text)
                    }
                    1 => Some(Zeroizing::new("Abandon this unfinished verification? No contact will be added, removed or verified.".to_owned())),
                    2 => Some(Zeroizing::new("Continue to the separate password check and confirmation, or clear this review to cancel.".to_owned())),
                    _ => None,
                };
                Ok(text)
            }
            UntrustedViewV1::ContactAbandonmentOutcome { .. } => Ok((slot == 0).then(||
                Zeroizing::new("The verification was recorded as abandoned. Clear this result before browsing again.".to_owned()))),
            _ => Err(()),
        }
    }
    pub(super) fn same_view(
        &mut self,
        peer: &mut LinuxGuiPeerV1,
        painting: PaintState,
    ) -> Result<bool, ()> {
        Ok(self.paint_state() == Some(painting) && self.current(peer)?)
    }
    pub(super) fn after_paint(
        &mut self,
        peer: &mut LinuxGuiPeerV1,
        painting: Option<PaintState>,
    ) -> Result<bool, ()> {
        if self.backing.is_some() {
            peer.counts().map_err(|_| ())?;
        }
        match painting {
            Some(painting) => self.same_view(peer, painting),
            None if self.visible() => self.current(peer),
            None => Ok(true),
        }
    }
}

// Escape NUL/control/bidi formatting as visible syntax; never markup or links.
// Backslashes are escaped too, keeping literal escape text distinguishable.
fn literal(body: &str) -> Result<Zeroizing<String>, ()> {
    if body.len() > 8192 {
        return Err(());
    }
    let mut text = Zeroizing::new(String::new());
    text.try_reserve_exact(TEXT_BYTES).map_err(|_| ())?;
    if text.capacity() > TEXT_BYTES {
        return Err(());
    }
    for ch in body.chars() {
        match ch {
            '\\' => text.push_str("\\\\"),
            '\n' | '\t' => text.push(ch),
            ch if ch.is_control()
                || matches!(ch, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') =>
            {
                write!(&mut *text, "\\u{{{:x}}}", u32::from(ch)).map_err(|_| ())?;
            }
            ch => text.push(ch),
        }
        if text.len() > TEXT_BYTES {
            return Err(());
        }
    }
    Ok(text)
}

#[cfg(test)]
#[path = "profile_content_tests.rs"]
mod tests;
