//! Ordinary contact requests; only the separate native prompt can confirm.
use super::{Action, Contents, Kind, Name, Phase, Pick, Query, ROWS, TEXT_BYTES, import};
use contract::response::ApplicationDispositionV1;
use contract::{
    command::{ReferenceKindV1, UntrustedCommandV1},
    response::UntrustedViewV1,
};
use std::fmt::Write;
use std::path::Path;
use zeroize::Zeroizing;

pub(super) struct Contact {
    pub(super) input: Option<import::Input>,
    pub(super) history: Option<Name>,
    pub(super) picking: Option<Pick>,
    // Retain the original contact terminal/source while its conversation is used.
    pub(super) number: Option<u64>,
    pub(super) source: Option<Name>,
}
impl Contact {
    pub(super) fn new() -> Self {
        Self {
            input: None,
            history: None,
            picking: None,
            number: None,
            source: None,
        }
    }
    pub(super) fn input_label(&self, notice: &'static str) -> &'static str {
        if !notice.is_empty() {
            return notice;
        }
        if self.picking.is_some() {
            return "Choose a contact file, or cancel the file selection.";
        }
        if self.input.as_ref().is_some_and(import::Input::ready) {
            "Invite and signed history selected. Request a comparison to continue."
        } else {
            "Choose an invitation file, or separate invite and signed history files. A comparison is still required."
        }
    }
}
impl Contents {
    pub(super) fn backing_bytes() -> usize {
        // Compose admission excludes import input/pickers; the file picker
        // clears composer widgets before any file is selected. No overlap.
        (ROWS + 3) * TEXT_BYTES
            + import::Input::MAX_BYTES.max(super::compose::BACKING_BYTES)
            + std::mem::size_of::<Self>()
            + 8192
    }
    pub(in crate::profiles) fn input(&self) -> bool {
        self.phase == Phase::Input
    }
    pub(in crate::profiles) fn contact_may_have_effect(&self) -> bool {
        self.mutation_queued
            && matches!(
                self.kind,
                Kind::Contact | Kind::Conversation | Kind::Messages | Kind::Draft | Kind::Send
            )
    }
    pub(in crate::profiles) fn picking(&self) -> Option<Pick> {
        self.contact.picking
    }
    pub(in crate::profiles) fn picked(
        &mut self,
        pick: Pick,
        path: Option<&Path>,
    ) -> Result<(), ()> {
        // A late picker response cannot read another file after close/lock/clear.
        if !self.input() || self.contact.picking != Some(pick) {
            return Ok(());
        }
        if self.compose.text.is_some() {
            return Err(());
        }
        self.contact.picking = None;
        self.notice = "";
        if let Some(path) = path
            && self
                .contact
                .input
                .as_mut()
                .ok_or(())?
                .select(pick, path)
                .is_err()
        {
            self.notice =
                "File unavailable or outside the supported size. Choose a regular local file.";
        }
        Ok(())
    }
    pub(super) fn input_action(&mut self, action: Action) -> Result<(), ()> {
        self.notice = "";
        match action {
            Action::Import if self.phase == Phase::Idle && self.compose.text.is_none() => {
                self.contact = Contact::new();
                self.contact.input = Some(import::Input::new());
                self.phase = Phase::Input;
            }
            Action::Clear if self.input() => {
                self.contact = Contact::new();
                self.phase = Phase::Idle;
            }
            Action::ChooseInvite | Action::ChooseHistory if self.input() => {
                self.contact.picking = Some(if action == Action::ChooseInvite {
                    Pick::Invite
                } else {
                    Pick::History
                });
            }
            Action::Compare
                if self.input()
                    && self
                        .contact
                        .input
                        .as_ref()
                        .is_some_and(import::Input::ready) =>
            {
                self.after = Some(Query {
                    kind: Kind::ImportBegin,
                    cursor: None,
                });
                self.phase = Phase::Queue;
            }
            _ => return Err(()),
        }
        Ok(())
    }
    pub(super) fn prepare_contact_command(&mut self, kind: Kind) -> Result<(), ()> {
        if kind == Kind::ImportAppend {
            self.contact.input.as_mut().ok_or(())?.prepare_chunk()?;
        }
        Ok(())
    }
    pub(super) fn contact_command(&self, kind: Kind) -> Result<UntrustedCommandV1<'_>, ()> {
        let input = || self.contact.input.as_ref().ok_or(());
        let history = || self.contact.history.as_ref().ok_or(())?.reference();
        Ok(match kind {
            Kind::ImportBegin => UntrustedCommandV1::BeginHistoryImport {
                total_bytes: input()?.total()?.try_into().map_err(|_| ())?,
            },
            Kind::ImportAppend => UntrustedCommandV1::AppendHistoryImport {
                candidate: history()?,
                offset: input()?.offset()?.try_into().map_err(|_| ())?,
                bytes: input()?.chunk()?,
            },
            Kind::ImportFinish => UntrustedCommandV1::FinishHistoryImport {
                candidate: history()?,
            },
            Kind::Comparison => UntrustedCommandV1::VerifyContact {
                invite: input()?.invite()?,
                history: history()?,
            },
            Kind::Contact => UntrustedCommandV1::ConfirmContact {
                intent: self.intent.as_ref().ok_or(())?.reference()?,
            },
            _ => return Err(()),
        })
    }
    pub(super) fn validate_contact(&self, view: &UntrustedViewV1<'_>) -> Result<(), ()> {
        match (self.kind, view) {
            (
                kind,
                UntrustedViewV1::HistoryImport {
                    candidate,
                    received_bytes,
                    total_bytes,
                    complete,
                },
            ) if kind.upload() => {
                let input = self.contact.input.as_ref().ok_or(())?;
                let received = match kind {
                    Kind::ImportBegin => 0,
                    Kind::ImportAppend => input
                        .offset()?
                        .checked_add(input.chunk()?.len())
                        .ok_or(())?,
                    Kind::ImportFinish => input.total()?,
                    _ => return Err(()),
                };
                if candidate.kind() != ReferenceKindV1::HistoryCandidate
                    || candidate.opaque() == &[0; 16]
                    || usize::try_from(*total_bytes).map_err(|_| ())? != input.total()?
                    || usize::try_from(*received_bytes).map_err(|_| ())? != received
                    || *complete != (kind == Kind::ImportFinish)
                    || (kind == Kind::ImportFinish && input.offset()? != input.total()?)
                    || (kind != Kind::ImportBegin && self.contact.history.is_none())
                    || self
                        .contact
                        .history
                        .as_ref()
                        .is_some_and(|name| &*name.bytes != candidate.opaque())
                {
                    return Err(());
                }
            }
            (Kind::Comparison, UntrustedViewV1::ContactComparison { intent, .. }) => {
                let history = self.contact.history.as_ref().ok_or(())?;
                if intent.kind() != ReferenceKindV1::Intent
                    || intent.opaque() == &[0; 16]
                    || intent.opaque() == &*history.bytes
                    || self
                        .intent
                        .as_ref()
                        .is_some_and(|name| &*name.bytes != intent.opaque())
                {
                    return Err(());
                }
            }
            (
                Kind::Contact,
                UntrustedViewV1::Contact {
                    contact,
                    application,
                },
            ) => {
                if contact.kind() != ReferenceKindV1::Contact
                    || contact.opaque() == &[0; 16]
                    || contact.opaque() == &*self.intent.as_ref().ok_or(())?.bytes
                    || contact.opaque() == &*self.contact.history.as_ref().ok_or(())?.bytes
                    || self.names[0]
                        .as_ref()
                        .is_some_and(|name| &*name.bytes != contact.opaque())
                    || self.preview_number.is_none()
                    || !matches!(
                        application,
                        ApplicationDispositionV1::Applied
                            | ApplicationDispositionV1::AlreadyApplied
                    )
                {
                    return Err(());
                }
            }
            _ => return Err(()),
        }
        Ok(())
    }
    pub(super) fn capture_contact(&mut self, view: &UntrustedViewV1<'_>) -> Result<(), ()> {
        match view {
            UntrustedViewV1::HistoryImport { candidate, .. } => {
                if self.kind == Kind::ImportBegin {
                    if self.contact.history.is_some() {
                        return Err(());
                    }
                    self.contact.history =
                        Some(Name::read(candidate, ReferenceKindV1::HistoryCandidate)?);
                }
            }
            UntrustedViewV1::ContactComparison { intent, .. } => {
                if self.intent.is_some() {
                    return Err(());
                }
                self.intent = Some(Name::read(intent, ReferenceKindV1::Intent)?);
            }
            UntrustedViewV1::Contact { contact, .. } => {
                if self.names.iter().any(Option::is_some) {
                    return Err(());
                }
                self.names[0] = Some(Name::read(contact, ReferenceKindV1::Contact)?);
            }
            _ => return Err(()),
        }
        Ok(())
    }
    pub(super) fn upload_next(&mut self) -> Result<(), ()> {
        let input = self.contact.input.as_mut().ok_or(())?;
        let kind = match self.kind {
            Kind::ImportBegin => Kind::ImportAppend,
            Kind::ImportAppend => {
                input.advance()?;
                if input.offset()? == input.total()? {
                    Kind::ImportFinish
                } else {
                    Kind::ImportAppend
                }
            }
            Kind::ImportFinish => Kind::Comparison,
            _ => return Err(()),
        };
        self.after = Some(Query { kind, cursor: None });
        self.phase = Phase::Retire;
        Ok(())
    }
    pub(super) fn contact_row(
        view: &UntrustedViewV1<'_>,
        slot: usize,
    ) -> Result<Option<Zeroizing<String>>, ()> {
        if slot != 0 {
            return Ok(None);
        }
        let mut text = Zeroizing::new(String::with_capacity(128));
        match view {
            UntrustedViewV1::ContactComparison { safety_code, .. } => {
                for (index, byte) in safety_code.iter().enumerate() {
                    if index != 0 && index % 4 == 0 {
                        text.push(' ');
                    }
                    write!(&mut *text, "{byte:02X}").map_err(|_| ())?;
                }
            }
            UntrustedViewV1::Contact { application, .. } => text.push_str(match application {
                ApplicationDispositionV1::Applied => "Contact pinned after confirmation.",
                ApplicationDispositionV1::AlreadyApplied => {
                    "The confirmed contact was already pinned."
                }
            }),
            _ => return Err(()),
        }
        Ok(Some(text))
    }
}

#[cfg(test)]
#[path = "profile_contact_tests.rs"]
mod tests;
