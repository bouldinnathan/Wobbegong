//! Fixed draft submission and checked local-queue outcome, without delivery claims.
use super::{Action, Contents, Kind, Name, PaintState, Phase, Query};
use contract::{
    command::{ReferenceKindV1, UntrustedCommandV1},
    response::{DeliveryStateV1, UntrustedViewV1},
};
use session::LinuxGuiPeerV1;

#[derive(Default)]
pub(super) struct Send {
    // The core withdraws this public name during send output retirement. Keep
    // the original value for outcome alias checks; never release it before send.
    draft: Option<Name>,
    pub(super) queued: bool,
}
impl Contents {
    // A presentation fact only. The ordinary event handler still fails closed;
    // neither this predicate nor its label retires resources or authorizes retry.
    pub(in crate::profiles) fn send_refused(&self, event: session::PeerRequestEventV1) -> bool {
        use contract::response::{CompletionV1, EffectDispositionV1, RefusalV1};
        use session::PeerRequestEventV1;
        if self.kind != Kind::Send || !self.send.queued || self.number == 0 {
            return false;
        }
        match (self.phase, event) {
            (
                Phase::Sent,
                PeerRequestEventV1::Rejected {
                    request_number,
                    command,
                    refusal,
                },
            )
            | (
                Phase::Accepted,
                PeerRequestEventV1::Terminal {
                    request_number,
                    command,
                    completion: CompletionV1::Refused,
                    effect: EffectDispositionV1::NotApplied,
                    refusal: Some(refusal),
                },
            ) => {
                request_number == self.number
                    && command == self.kind.command()
                    && refusal != RefusalV1::Indeterminate
            }
            _ => false,
        }
    }
    pub(super) fn can_send(&self) -> bool {
        self.can_return_to_messages()
            && self.compose.text.is_some()
            && self.send.draft.is_none()
            && !self.send.queued
            && self.names[1..].iter().all(Option::is_none)
            && self.cursor.is_none()
            && self.after.is_none()
            && self.releasing.iter().all(Option::is_none)
            && self.release_kind.is_none()
    }
    pub(in crate::profiles) fn send_may_have_effect(&self) -> bool {
        self.send.queued
    }
    // Historical presentation only, never a current operation/view permit.
    // Visible follows the checked peer-view capture and its closing fence.
    pub(in crate::profiles) fn send_was_locally_queued(&self) -> bool {
        self.kind == Kind::Send
            && self.phase == Phase::Visible
            && self.send.queued
            && self.number != 0
            && self.invalidated
            && self.names[0].as_ref().is_some_and(|name| {
                name.kind == ReferenceKindV1::Operation && *name.bytes != [0; 16]
            })
    }
    fn send_identity(&self, painting: PaintState) -> bool {
        self.paint_state() == Some(painting) && self.can(Action::Send)
    }
    pub(in crate::profiles) fn send_current(
        &mut self,
        peer: &mut LinuxGuiPeerV1,
        painting: PaintState,
    ) -> Result<bool, ()> {
        Ok(self.backing.is_some()
            && self.send_identity(painting)
            && self.same_view(peer, painting)?)
    }
    pub(in crate::profiles) fn send_draft(
        &mut self,
        peer: &mut LinuxGuiPeerV1,
        painting: PaintState,
    ) -> Result<(), ()> {
        if !self.send_current(peer, painting)? {
            // A delayed action cannot silently replace its original draft.
            return Err(());
        }
        self.stage_send(painting)?;
        self.controls(peer)
    }
    fn stage_send(&mut self, painting: PaintState) -> Result<(), ()> {
        if !self.send_identity(painting) {
            return Err(());
        }
        self.send.draft = self.names[0].take();
        self.compose.text = None;
        self.after = Some(Query {
            kind: Kind::Send,
            cursor: None,
        });
        self.notice = "";
        // ACK the preview, preserving the draft reference and all original
        // parents. The core itself withdraws the draft after SendDm admission.
        self.phase = Phase::Retire;
        Ok(())
    }
    pub(super) fn send_command(&self) -> Result<UntrustedCommandV1<'_>, ()> {
        let draft = self.send.draft.as_ref().ok_or(())?;
        if self.send.queued
            || draft.kind != ReferenceKindV1::Draft
            || self.selected.is_none()
            || self.names.iter().any(Option::is_some)
            || self.cursor.is_some()
            || self.compose.text.is_some()
        {
            return Err(());
        }
        Ok(UntrustedCommandV1::SendDm {
            draft: draft.reference()?,
        })
    }
    pub(super) fn validate_send(&self, view: &UntrustedViewV1<'_>) -> Result<(), ()> {
        let UntrustedViewV1::Operation {
            operation,
            delivery: DeliveryStateV1::LocalQueued,
            ..
        } = view
        else {
            return Err(());
        };
        if self.kind != Kind::Send
            || !self.send.queued
            || self.send.draft.is_none()
            || self.selected.is_none()
            || !self.invalidated
            || operation.kind() != ReferenceKindV1::Operation
            || *operation.opaque() == [0; 16]
            || [
                self.send.draft.as_ref(),
                self.selected.as_ref(),
                self.contact.source.as_ref(),
                self.intent.as_ref(),
                self.contact.history.as_ref(),
            ]
            .into_iter()
            .flatten()
            .any(|name| operation.opaque() == &*name.bytes)
            || self.names[0].as_ref().is_some_and(|name| {
                name.kind != ReferenceKindV1::Operation || operation.opaque() != &*name.bytes
            })
        {
            return Err(());
        }
        Ok(())
    }
    pub(super) fn capture_send(&mut self, view: &UntrustedViewV1<'_>) -> Result<(), ()> {
        self.validate_send(view)?;
        if self.names.iter().any(Option::is_some) || self.cursor.is_some() {
            return Err(());
        }
        let UntrustedViewV1::Operation { operation, .. } = view else {
            return Err(());
        };
        self.names[0] = Some(Name::read(operation, ReferenceKindV1::Operation)?);
        Ok(())
    }
}

#[cfg(test)]
#[path = "profile_send_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "profile_send_failure_tests.rs"]
mod failure_tests;
