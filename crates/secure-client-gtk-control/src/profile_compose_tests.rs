//! Display-free input/state regressions; no peer/native/GTK acceptance claim.
use super::*;
use crate::profiles::content::*;
use contract::{
    command::{CommandKindV1, UntrustedReferenceV1},
    response::{CompletionV1, ControlDispositionV1, EffectDispositionV1, RefusalV1, ViewKindV1},
};
use session::{PeerRequestEventV1, PeerViewEventV1};

fn name(kind: ReferenceKindV1, byte: u8) -> Name {
    Name::read(&UntrustedReferenceV1::new(kind, &[byte; 16]).unwrap(), kind).unwrap()
}
fn messages(selected: bool) -> Contents {
    let mut value = Contents::new();
    value.phase = Phase::Visible;
    value.kind = Kind::Messages;
    value.number = 20;
    value.selected = Some(name(ReferenceKindV1::Conversation, 1));
    value.cursor = Some(name(ReferenceKindV1::Cursor, 2));
    if selected {
        value.contact.number = Some(18);
        value.contact.source = Some(name(ReferenceKindV1::Contact, 3));
        value.preview_number = Some(17);
        value.mutation_queued = true;
        value.intent = Some(name(ReferenceKindV1::Intent, 4));
        value.contact.history = Some(name(ReferenceKindV1::HistoryCandidate, 5));
    }
    value
}
fn preview<'a>(
    draft: &'a [u8; 16],
    conversation: &'a [u8; 16],
    body: &'a str,
) -> UntrustedViewV1<'a> {
    UntrustedViewV1::DraftPreview {
        draft: UntrustedReferenceV1::new(ReferenceKindV1::Draft, draft).unwrap(),
        conversation: UntrustedReferenceV1::new(ReferenceKindV1::Conversation, conversation)
            .unwrap(),
        body,
    }
}
fn prepared(selected: bool) -> Contents {
    let mut value = messages(selected);
    value.stage_draft("literal é\0\n\\u{202e}").unwrap();
    // Stand in for ACK, exact cursor release and queued PrepareDraft. These
    // state fixtures are not authenticated transport receipts.
    value.releasing.iter_mut().for_each(|slot| *slot = None);
    value.after = None;
    value.kind = Kind::Draft;
    value.number = 21;
    value.phase = Phase::Available;
    value
        .capture(&preview(&[6; 16], &[1; 16], "literal é\0\n\\u{202e}"))
        .unwrap();
    value.phase = Phase::Visible;
    value
}
#[test]
fn utf8_byte_bound_rejects_overflow_empty_and_replacement_without_truncation() {
    let exact = "é".repeat(MAX_BYTES / 2);
    assert!(fits_insert(0, &exact));
    assert!(!fits_insert(1, &exact));
    assert!(!fits_insert(usize::MAX, "x"));
    let mut input = Compose::default();
    assert!(input.accept("").is_err());
    assert!(input.accept(&(exact.clone() + "x")).is_err());
    assert!(input.text.is_none());
    input.accept(&exact).unwrap();
    assert_eq!(input.text.as_deref().unwrap().as_str(), exact);
    assert!(input.accept("replacement").is_err());
    assert_eq!(input.text.as_ref().unwrap().len(), MAX_BYTES);
    assert!(Contents::backing_bytes() < 6 * 65_536 + 16 * 1024);
}
#[test]
fn editor_identity_requires_original_visible_message_view_and_one_request() {
    let mut value = messages(false);
    let identity = value.paint_state().unwrap();
    assert!(value.compose_identity(identity));
    value.number += 1;
    assert!(!value.compose_identity(identity));
    value.number -= 1;
    for kind in [
        Kind::Catalogue,
        Kind::Journal,
        Kind::Preview,
        Kind::Outcome,
        Kind::Comparison,
        Kind::Contact,
        Kind::Conversation,
        Kind::Draft,
    ] {
        value.kind = kind;
        assert!(!value.compose_identity(identity));
        assert!(value.stage_draft("text").is_err());
    }
    value.kind = Kind::Messages;
    value.stage_draft("text").unwrap();
    assert!(!value.compose_identity(identity));
    assert!(value.stage_draft("again").is_err());
}

#[test]
fn compose_and_import_buffers_cannot_enter_each_others_live_input_mode() {
    let mut value = messages(false);
    value.contact.input = Some(import::Input::new());
    assert!(!value.can(Action::PrepareDraft));
    assert!(value.stage_draft("text").is_err());
    value.contact.input = None;
    value.contact.picking = Some(Pick::Invite);
    assert!(!value.can(Action::PrepareDraft));
    value.contact.picking = None;
    value.stage_draft("text").unwrap();
    value.phase = Phase::Idle;
    assert!(!value.can(Action::Import));
    assert!(value.input_action(Action::Import).is_err());
    value.phase = Phase::Input;
    value.contact.picking = Some(Pick::Invite);
    assert!(value.picked(Pick::Invite, None).is_err());
    assert!(value.compose.text.is_some());
}
#[test]
fn staging_retires_message_cursor_and_retains_exact_conversation_and_contact() {
    for selected in [false, true] {
        let mut value = messages(selected);
        value.stage_draft("text").unwrap();
        assert!(value.phase == Phase::Retire);
        assert_eq!(value.number, 20);
        assert_eq!(&*value.selected.as_ref().unwrap().bytes, &[1; 16]);
        assert!(value.cursor.is_none());
        assert_eq!(value.releasing.iter().flatten().count(), 1);
        assert_eq!(
            value.releasing[0].as_ref().unwrap().kind,
            ReferenceKindV1::Cursor
        );
        assert!(value.after.as_ref().unwrap().kind == Kind::Draft);
        assert_eq!(value.contact.number, selected.then_some(18));
        value.phase = Phase::Receipt;
        value
            .advance(PeerRequestEventV1::RetirementReceipt {
                control_number: 1,
                disposition: ControlDispositionV1::Applied,
            })
            .unwrap();
        assert!(value.release_drained().is_err());
        value.releasing[0] = None;
        value.release_drained().unwrap();
        assert!(value.phase == Phase::Queue);
        if selected {
            assert!(
                value.intent.is_some()
                    && value.contact.history.is_some()
                    && value.contact.source.is_some()
            );
        }
    }
}
#[test]
fn preview_requires_exact_literal_text_conversation_and_nonaliased_original_name() {
    for selected in [false, true] {
        let mut value = prepared(selected);
        let good = preview(&[6; 16], &[1; 16], "literal é\0\n\\u{202e}");
        value.validate(&good).unwrap();
        assert!(value.capture(&good).is_err());
        for draft in [1, 3, 4, 5, 7] {
            assert!(
                value
                    .validate(&preview(&[draft; 16], &[1; 16], "literal é\0\n\\u{202e}"))
                    .is_err()
            );
        }
        assert!(
            value
                .validate(&preview(&[6; 16], &[2; 16], "literal é\0\n\\u{202e}"))
                .is_err()
        );
        assert!(
            value
                .validate(&preview(&[6; 16], &[1; 16], "changed"))
                .is_err()
        );
        let text = value.project_row(&good, 0).unwrap().unwrap();
        assert_eq!(text.as_str(), "literal é\\u{0}\n\\\\u{202e}");
        for slot in 1..ROWS {
            assert!(value.project_row(&good, slot).unwrap().is_none());
        }
        assert_eq!(
            value.label(),
            "Draft preview. This message has not been sent."
        );
    }
}
#[test]
fn returning_from_preview_releases_draft_before_reusing_original_conversation() {
    for selected in [false, true] {
        let mut value = prepared(selected);
        assert!(value.can(Action::BackMessages));
        value.after = value.next_query(Action::BackMessages).unwrap();
        value.prepare_release(Action::BackMessages).unwrap();
        assert!(value.compose.text.is_none());
        assert!(value.selected.is_some());
        assert_eq!(
            value.releasing[0].as_ref().unwrap().kind,
            ReferenceKindV1::Draft
        );
        assert_eq!(value.releasing.iter().flatten().count(), 1);
        assert_eq!(value.contact.number, selected.then_some(18));
        value.phase = Phase::Release;
        assert!(value.release_drained().is_err());
        value.releasing[0] = None;
        value.release_drained().unwrap();
        assert!(value.phase == Phase::Queue);
        assert!(value.after.as_ref().unwrap().kind == Kind::Messages);
        assert!(!value.can(Action::PrepareDraft));
    }
}
#[test]
fn expiry_and_close_erase_input_and_retire_draft_before_parent_and_contact() {
    for selected in [false, true] {
        let mut value = prepared(selected);
        value.expire().unwrap();
        assert!(value.compose.text.is_none() && value.selected.is_none() && value.after.is_none());
        assert_eq!(
            value.releasing[0].as_ref().unwrap().kind,
            ReferenceKindV1::Draft
        );
        assert_eq!(
            value.releasing[1].as_ref().unwrap().kind,
            ReferenceKindV1::Conversation
        );
        value.phase = Phase::Release;
        value.releasing.iter_mut().for_each(|slot| *slot = None);
        value.release_drained().unwrap();
        assert!(
            value.phase
                == if selected {
                    Phase::ContactRetire
                } else {
                    Phase::Idle
                }
        );
        value.clear();
        assert!(value.compose.text.is_none() && value.contact.number.is_none());
    }
}
#[test]
fn refused_wrong_command_and_committed_terminal_cannot_become_draft_preview() {
    let mut value = messages(false);
    value.stage_draft("x").unwrap();
    value.kind = Kind::Draft;
    value.number = 21;
    value.phase = Phase::Sent;
    value.after = None;
    assert!(
        value
            .advance(PeerRequestEventV1::Accepted {
                request_number: 21,
                command: CommandKindV1::ReadPage
            })
            .is_err()
    );
    value
        .advance(PeerRequestEventV1::Accepted {
            request_number: 21,
            command: CommandKindV1::PrepareDraft,
        })
        .unwrap();
    for (completion, effect, refusal) in [
        (
            CompletionV1::Refused,
            EffectDispositionV1::NotApplicable,
            Some(RefusalV1::Stale),
        ),
        (
            CompletionV1::Succeeded,
            EffectDispositionV1::Committed,
            None,
        ),
    ] {
        assert!(
            value
                .advance(PeerRequestEventV1::Terminal {
                    request_number: 21,
                    command: CommandKindV1::PrepareDraft,
                    completion,
                    effect,
                    refusal
                })
                .is_err()
        );
    }
    assert!(
        value
            .advance(PeerRequestEventV1::View(PeerViewEventV1::Ready {
                request_number: 21,
                kind: ViewKindV1::DraftPreview
            }))
            .is_err()
    );
    assert!(!value.visible());
}
