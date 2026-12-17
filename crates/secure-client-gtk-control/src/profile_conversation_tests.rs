//! Display-free controller regressions; no native custody or GTK acceptance.
use super::*;
use crate::profiles::{Abandonment, content::*};
use contract::response::{ApplicationDispositionV1, RefusalV1};

fn name(kind: ReferenceKindV1, byte: u8) -> Name {
    Name::read(&UntrustedReferenceV1::new(kind, &[byte; 16]).unwrap(), kind).unwrap()
}
fn confirmed() -> Contents {
    let mut value = Contents::new();
    value.phase = Phase::Visible;
    value.kind = Kind::Contact;
    value.number = 42;
    value.preview_number = Some(41);
    value.mutation_queued = true;
    value.intent = Some(name(ReferenceKindV1::Intent, 2));
    value.contact.history = Some(name(ReferenceKindV1::HistoryCandidate, 1));
    value
        .capture(&UntrustedViewV1::Contact {
            contact: UntrustedReferenceV1::new(ReferenceKindV1::Contact, &[3; 16]).unwrap(),
            application: ApplicationDispositionV1::Applied,
        })
        .unwrap();
    value
}
fn selecting() -> Contents {
    let mut value = confirmed();
    value.begin_conversation().unwrap();
    // Stand in only for the correlated command-queued notification.
    value.kind = Kind::Conversation;
    value.number = 43;
    value.phase = Phase::Sent;
    value.after = None;
    value
}
fn view() -> UntrustedViewV1<'static> {
    UntrustedViewV1::Conversation {
        conversation: UntrustedReferenceV1::new(ReferenceKindV1::Conversation, &[4; 16]).unwrap(),
        contact: UntrustedReferenceV1::new(ReferenceKindV1::Contact, &[3; 16]).unwrap(),
    }
}
fn receipt() -> PeerRequestEventV1 {
    PeerRequestEventV1::RetirementReceipt {
        control_number: 1,
        disposition: ControlDispositionV1::Applied,
    }
}
fn selected() -> Contents {
    let mut value = selecting();
    value
        .advance(PeerRequestEventV1::Accepted {
            request_number: 43,
            command: CommandKindV1::SelectConversation,
        })
        .unwrap();
    value
        .advance(PeerRequestEventV1::Terminal {
            request_number: 43,
            command: CommandKindV1::SelectConversation,
            completion: CompletionV1::Succeeded,
            effect: EffectDispositionV1::NotApplicable,
            refusal: None,
        })
        .unwrap();
    value
        .advance(PeerRequestEventV1::View(PeerViewEventV1::Ready {
            request_number: 43,
            kind: ViewKindV1::Conversation,
        }))
        .unwrap();
    value.phase = Phase::Available; // consume control was queued
    value.capture(&view()).unwrap();
    value
        .advance(PeerRequestEventV1::View(PeerViewEventV1::Available {
            request_number: 43,
            kind: ViewKindV1::Conversation,
        }))
        .unwrap();
    value.open_messages().unwrap();
    value
}
fn messages() -> Contents {
    let mut value = selected();
    value.phase = Phase::Receipt; // selection ACK queued
    value.advance(receipt()).unwrap();
    value.release_drained().unwrap();
    assert!(value.phase == Phase::Queue && value.after.as_ref().unwrap().kind == Kind::Messages);
    value.after = None;
    value.kind = Kind::Messages;
    value.number = 44;
    value.phase = Phase::Visible;
    value.cursor = Some(name(ReferenceKindV1::Cursor, 5));
    value
}
fn release(value: &mut Contents, kind: ReferenceKindV1) {
    assert!(value.phase == Phase::Release);
    let slot = value
        .releasing
        .iter_mut()
        .find(|slot| slot.is_some())
        .unwrap();
    assert_eq!(slot.as_ref().unwrap().kind, kind);
    *slot = None; // release queued, never sufficient without its receipt
    value.release_kind = Some(kind);
    value.invalidated = false;
    value.phase = Phase::ReleaseReceipt;
    assert!(value.release_drained().is_err());
    value
        .advance(PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
            state: LifecycleStateV1::Unavailable,
            terminal: false,
            generation: 3,
        }))
        .unwrap();
    value
        .advance(PeerRequestEventV1::ResourceReleaseReceipt {
            control_number: 2,
            resource_kind: kind,
            disposition: ControlDispositionV1::Applied,
        })
        .unwrap();
}

#[test]
fn only_the_actual_visible_contact_result_can_start_selection() {
    let mut value = confirmed();
    assert!(value.can(Action::OpenContact));
    value.kind = Kind::Comparison;
    assert!(!value.can(Action::OpenContact));
    value.kind = Kind::Contact;
    value.mutation_queued = false;
    assert!(value.begin_conversation().is_err());
    value.mutation_queued = true;
    value.begin_conversation().unwrap();
    assert!(value.phase == Phase::Queue && value.contact.number == Some(42));
    assert_eq!(&*value.contact.source.as_ref().unwrap().bytes, &[3; 16]);
    assert!(value.names.iter().all(Option::is_none));
    assert!(value.contact.history.is_some() && value.intent.is_some());
    assert_eq!(value.preview_number, Some(41));
    assert!(!value.can(Action::OpenContact));
    assert!(value.begin_conversation().is_err());
    assert!(!Abandonment::Running.complete(&value));
}

#[test]
fn conversation_requires_exact_contact_fresh_name_and_same_retained_selection() {
    let mut value = selecting();
    for byte in [1, 2, 3] {
        let bytes = [byte; 16];
        let bad = UntrustedViewV1::Conversation {
            conversation: UntrustedReferenceV1::new(ReferenceKindV1::Conversation, &bytes).unwrap(),
            contact: UntrustedReferenceV1::new(ReferenceKindV1::Contact, &[3; 16]).unwrap(),
        };
        assert!(value.capture(&bad).is_err());
        assert!(value.selected.is_none());
    }
    for kind in [ReferenceKindV1::Contact, ReferenceKindV1::Cursor] {
        assert!(
            value
                .validate(&UntrustedViewV1::Conversation {
                    conversation: UntrustedReferenceV1::new(kind, &[4; 16]).unwrap(),
                    contact: UntrustedReferenceV1::new(ReferenceKindV1::Contact, &[3; 16]).unwrap(),
                })
                .is_err()
        );
    }
    assert!(
        value
            .validate(&UntrustedViewV1::Conversation {
                conversation: UntrustedReferenceV1::new(ReferenceKindV1::Conversation, &[4; 16])
                    .unwrap(),
                contact: UntrustedReferenceV1::new(ReferenceKindV1::Contact, &[8; 16]).unwrap(),
            })
            .is_err()
    );
    value.capture(&view()).unwrap();
    assert!(value.capture(&view()).is_err());
    assert!(
        value
            .validate(&UntrustedViewV1::Conversation {
                conversation: UntrustedReferenceV1::new(ReferenceKindV1::Conversation, &[9; 16])
                    .unwrap(),
                contact: UntrustedReferenceV1::new(ReferenceKindV1::Contact, &[3; 16]).unwrap(),
            })
            .is_err()
    );
    value.contact.number = None;
    assert!(value.validate(&view()).is_err());
}

#[test]
fn selection_refusal_wrong_request_or_mutation_effect_cannot_start_reading() {
    let mut value = selecting();
    for (number, command) in [
        (42, CommandKindV1::SelectConversation),
        (43, CommandKindV1::ConfirmContact),
    ] {
        assert!(
            value
                .advance(PeerRequestEventV1::Accepted {
                    request_number: number,
                    command
                })
                .is_err()
        );
    }
    value
        .advance(PeerRequestEventV1::Accepted {
            request_number: 43,
            command: CommandKindV1::SelectConversation,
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
                    request_number: 43,
                    command: CommandKindV1::SelectConversation,
                    completion,
                    effect,
                    refusal
                })
                .is_err()
        );
        assert!(value.phase == Phase::Accepted && value.after.is_none());
        assert!(value.open_messages().is_err());
        assert!(value.contact_may_have_effect());
    }
}

#[test]
fn first_read_and_continuation_keep_contact_preview_and_original_conversation() {
    let mut value = selected();
    assert!(value.phase == Phase::Retire && value.preview_number == Some(41));
    assert!(value.contact.number == Some(42) && value.contact.source.is_some());
    value.phase = Phase::Receipt;
    value.advance(receipt()).unwrap();
    value.release_drained().unwrap();
    assert!(value.phase == Phase::Queue);
    let mut value = messages();
    value.after = value.next_query(Action::NextMessages).unwrap();
    value.prepare_release(Action::NextMessages).unwrap();
    assert!(value.releasing.iter().all(Option::is_none));
    assert!(value.contact.number == Some(42) && value.preview_number == Some(41));
    assert!(value.contact.history.is_some() && value.intent.is_some());
    assert_eq!(&*value.selected.as_ref().unwrap().bytes, &[4; 16]);
    assert_eq!(
        &*value.after.as_ref().unwrap().cursor.as_ref().unwrap().bytes,
        &[5; 16]
    );
    value.release_drained().unwrap();
    assert!(value.phase == Phase::Queue);
    assert!(!Abandonment::Running.complete(&value));
}

#[test]
fn stopped_observation_allows_contact_reading_but_no_unrelated_action() {
    let value = confirmed();
    assert!(Abandonment::Running.allows_contact(Action::OpenContact, &value));
    assert!(!Abandonment::Stopping.allows_contact(Action::OpenContact, &value));
    let value = messages();
    for action in [
        Action::OpenContact,
        Action::NextMessages,
        Action::Clear,
        Action::List,
        Action::Journal,
        Action::Confirm,
        Action::Abandon,
        Action::Import,
    ] {
        assert_eq!(
            Abandonment::Running.allows_contact(action, &value),
            matches!(action, Action::NextMessages | Action::Clear)
        );
        assert!(!Abandonment::Idle.allows_contact(action, &value));
    }
    assert!(value.contact_may_have_effect());
    assert!(!Abandonment::Running.complete(&value));
}

#[test]
fn dependent_release_precedes_contact_ack_source_release_and_original_preview_ack() {
    let mut value = messages();
    value.after = value.next_query(Action::Clear).unwrap();
    value.prepare_release(Action::Clear).unwrap();
    assert!(value.contact.source.is_some() && value.contact.number == Some(42));
    assert!(value.intent.is_some() && value.contact.history.is_some());
    assert!(value.contact_retired().is_err());
    value.phase = Phase::Receipt; // current message ACK queued
    value.advance(receipt()).unwrap();
    release(&mut value, ReferenceKindV1::Cursor);
    assert!(value.contact_retired().is_err());
    release(&mut value, ReferenceKindV1::Conversation);
    value.release_drained().unwrap();
    assert!(value.phase == Phase::ContactRetire);
    assert!(!Abandonment::Running.complete(&value));
    value.phase = Phase::ContactReceipt;
    assert!(
        value
            .advance(PeerRequestEventV1::RetirementReceipt {
                control_number: 3,
                disposition: ControlDispositionV1::NoCurrentTarget
            })
            .is_err()
    );
    assert!(value.contact.source.is_some());
    value.advance(receipt()).unwrap();
    assert!(value.contact.number.is_none() && value.contact.source.is_none());
    release(&mut value, ReferenceKindV1::Contact);
    release(&mut value, ReferenceKindV1::Intent);
    release(&mut value, ReferenceKindV1::HistoryCandidate);
    value.release_drained().unwrap();
    assert!(value.phase == Phase::PreviewRetire && value.preview_number == Some(41));
    assert!(value.contact_may_have_effect() && !Abandonment::Running.complete(&value));
    value.phase = Phase::PreviewReceipt;
    value.advance(receipt()).unwrap();
    assert!(!value.may_have_effect() && value.preview_number.is_none());
    value.release_drained().unwrap();
    assert!(Abandonment::Running.complete(&value));
    assert!(value.can(Action::Import));
}

#[test]
fn expiry_clears_dependent_data_without_replacement_or_premature_parent_disposal() {
    let mut value = messages();
    value.expire().unwrap();
    assert!(value.phase == Phase::Retire && value.after.is_none());
    assert!(value.selected.is_none() && value.cursor.is_none());
    assert_eq!(value.releasing.iter().flatten().count(), 2);
    assert!(value.contact.source.is_some() && value.contact.number == Some(42));
    assert!(
        value.preview_number == Some(41)
            && value.intent.is_some()
            && value.contact.history.is_some()
    );
    assert!(!value.can_continue_contact(Action::NextMessages));
    assert!(value.paint_state().is_none());
    assert!(value.contact_may_have_effect());
}
