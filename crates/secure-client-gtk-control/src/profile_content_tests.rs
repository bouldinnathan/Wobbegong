//! Synthetic state/encoding tests, not native custody or GTK acceptance.
use super::*;
use contract::response::{ConversationEntriesV1, ConversationEntryV1, RefusalV1};

fn accepted(number: u64) -> PeerRequestEventV1 {
    PeerRequestEventV1::Accepted {
        request_number: number,
        command: CommandKindV1::ListConversations,
    }
}
fn succeeded(number: u64) -> PeerRequestEventV1 {
    PeerRequestEventV1::Terminal {
        request_number: number,
        command: CommandKindV1::ListConversations,
        completion: CompletionV1::Succeeded,
        effect: EffectDispositionV1::NotApplicable,
        refusal: None,
    }
}
fn name(kind: ReferenceKindV1, byte: u8) -> Name {
    Name::read(&UntrustedReferenceV1::new(kind, &[byte; 16]).unwrap(), kind).unwrap()
}

#[test]
fn expiry_retires_the_entire_paint_and_all_names_without_queuing_a_replacement() {
    let mut contents = Contents::new();
    contents.phase = Phase::Visible;
    contents.number = 9;
    contents.names[0] = Some(name(ReferenceKindV1::Conversation, 1));
    contents.selected = Some(name(ReferenceKindV1::Conversation, 2));
    contents.cursor = Some(name(ReferenceKindV1::Cursor, 3));
    let painted = contents.paint_number();
    assert_eq!(painted, Some(9));
    contents.expire().unwrap();
    assert_eq!(contents.paint_number(), None);
    assert_eq!(contents.number, 9);
    assert!(contents.phase == Phase::Retire && contents.after.is_none());
    assert!(contents.names.iter().all(Option::is_none));
    assert!(contents.selected.is_none() && contents.cursor.is_none());
    assert_eq!(contents.releasing.iter().flatten().count(), 3);
    assert!(!contents.can(Action::List) && !contents.can(Action::NextMessages));
    contents.releasing.iter_mut().for_each(|slot| *slot = None);
    contents.phase = Phase::Idle;
    assert!(contents.can(Action::List));
    assert_eq!(contents.label(), "Content expired. Browse again.");
}

#[test]
fn exact_content_order_and_request_binding_are_required() {
    let mut contents = Contents::new();
    contents.phase = Phase::Sent;
    contents.number = 9;
    assert!(contents.advance(accepted(8)).is_err());
    assert!(contents.advance(succeeded(9)).is_err());
    assert!(contents.advance(accepted(9)).unwrap());
    assert!(contents.advance(accepted(9)).is_err());
    assert!(contents.advance(succeeded(9)).unwrap());
    assert!(contents.phase == Phase::Terminal);
    assert!(!contents.can(Action::NextList));
    assert!(
        contents
            .advance(PeerRequestEventV1::View(PeerViewEventV1::Available {
                request_number: 9,
                kind: ViewKindV1::ConversationList
            }))
            .is_err()
    );
    assert!(
        contents
            .advance(PeerRequestEventV1::View(PeerViewEventV1::Ready {
                request_number: 9,
                kind: ViewKindV1::MessagePage
            }))
            .is_err()
    );
    assert!(
        contents
            .advance(PeerRequestEventV1::View(PeerViewEventV1::Ready {
                request_number: 9,
                kind: ViewKindV1::ConversationList
            }))
            .unwrap()
    );
    assert!(contents.phase == Phase::Consume);
}

#[test]
fn refusals_and_effect_claims_never_become_a_view() {
    for refusal in [
        RefusalV1::Stale,
        RefusalV1::Busy,
        RefusalV1::Expired,
        RefusalV1::Unavailable,
    ] {
        let mut contents = Contents::new();
        contents.phase = Phase::Accepted;
        contents.number = 4;
        assert!(
            contents
                .advance(PeerRequestEventV1::Terminal {
                    request_number: 4,
                    command: CommandKindV1::ListConversations,
                    completion: CompletionV1::Refused,
                    effect: EffectDispositionV1::NotApplicable,
                    refusal: Some(refusal)
                })
                .is_err()
        );
        assert!(contents.phase == Phase::Accepted && !contents.visible());
    }
}

#[test]
fn release_requires_its_exact_kind_and_invalidation_before_applied() {
    let mut contents = Contents::new();
    contents.phase = Phase::ReleaseReceipt;
    contents.release_kind = Some(ReferenceKindV1::Cursor);
    let receipt = |kind| PeerRequestEventV1::ResourceReleaseReceipt {
        control_number: 11,
        resource_kind: kind,
        disposition: ControlDispositionV1::Applied,
    };
    assert!(contents.advance(receipt(ReferenceKindV1::Cursor)).is_err());
    let invalidated = |state, terminal| {
        PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
            generation: 3,
            state,
            terminal,
        })
    };
    assert!(
        contents
            .advance(invalidated(LifecycleStateV1::Unlocked, false))
            .is_err()
    );
    assert!(
        contents
            .advance(invalidated(LifecycleStateV1::Unavailable, true))
            .is_err()
    );
    assert!(
        contents
            .advance(invalidated(LifecycleStateV1::Unavailable, false))
            .unwrap()
    );
    assert!(
        contents
            .advance(invalidated(LifecycleStateV1::Unavailable, false))
            .is_err()
    );
    assert!(
        contents
            .advance(receipt(ReferenceKindV1::Conversation))
            .is_err()
    );
    assert!(contents.advance(receipt(ReferenceKindV1::Cursor)).unwrap());
    assert!(contents.phase == Phase::Release && contents.release_kind.is_none());
}

#[test]
fn lifecycle_loss_cannot_be_treated_as_resource_release() {
    for phase in [
        Phase::Sent,
        Phase::Accepted,
        Phase::Terminal,
        Phase::Consume,
        Phase::Available,
        Phase::Visible,
        Phase::Receipt,
    ] {
        let mut contents = Contents::new();
        contents.phase = phase;
        assert!(
            contents
                .advance(PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
                    generation: 3,
                    state: LifecycleStateV1::Unlocked,
                    terminal: false
                }))
                .is_err()
        );
    }
}

#[test]
fn catalogue_capture_is_bounded_and_keeps_exact_slots_and_cursor() {
    let mut contents = Contents::new();
    let names = [[1; 16], [2; 16]];
    let peers = [[3; 32], [4; 32]];
    let cursor = [5; 16];
    let entries = [
        ConversationEntryV1 {
            conversation: UntrustedReferenceV1::new(ReferenceKindV1::Conversation, &names[0])
                .unwrap(),
            ordinal: 1,
            peer_identity: &peers[0],
        },
        ConversationEntryV1 {
            conversation: UntrustedReferenceV1::new(ReferenceKindV1::Conversation, &names[1])
                .unwrap(),
            ordinal: 2,
            peer_identity: &peers[1],
        },
    ];
    let view = UntrustedViewV1::ConversationList {
        entries: ConversationEntriesV1::new(&entries).unwrap(),
        cursor: Some(UntrustedReferenceV1::new(ReferenceKindV1::Cursor, &cursor).unwrap()),
    };
    contents.capture(&view).unwrap();
    contents.phase = Phase::Visible;
    assert!(contents.can(Action::Open(0)) && contents.can(Action::Open(1)));
    assert!(!contents.can(Action::Open(2)) && !contents.can(Action::Open(255)));
    assert!(contents.can(Action::NextList));
    assert!(contents.capture(&view).is_err());
    contents.selected = contents.names[0].take();
    contents.prepare_release(Action::Open(0)).unwrap();
    let selected_matches = contents.selected.as_ref().unwrap().bytes.as_ref() == names[0];
    assert!(selected_matches);
    assert_eq!(contents.releasing.iter().flatten().count(), 2);
    assert!(contents.names.iter().all(Option::is_none) && contents.cursor.is_none());
}

#[test]
fn continuing_messages_preserves_only_selected_name_and_moved_cursor() {
    let mut contents = Contents::new();
    contents.kind = Kind::Messages;
    contents.phase = Phase::Visible;
    contents.selected = Some(name(ReferenceKindV1::Conversation, 1));
    contents.cursor = Some(name(ReferenceKindV1::Cursor, 2));
    contents.after = Some(Query {
        kind: Kind::Messages,
        cursor: contents.cursor.take(),
    });
    contents.prepare_release(Action::NextMessages).unwrap();
    assert!(contents.selected.is_some() && contents.after.as_ref().unwrap().cursor.is_some());
    assert!(contents.cursor.is_none() && contents.releasing.iter().all(Option::is_none));
    contents.after = None;
    contents.prepare_release(Action::Clear).unwrap();
    assert!(contents.selected.is_none() && contents.releasing.iter().flatten().count() == 1);
}

#[test]
fn literal_text_keeps_markup_as_data_and_escapes_hidden_direction_controls() {
    let result = literal("<b>text</b> & _x \\u{0}\0\u{202e}\n\t").unwrap();
    assert_eq!(&**result, "<b>text</b> & _x \\\\u{0}\\u{0}\\u{202e}\n\t");
    assert!(!result.contains('\0') && !result.contains('\u{202e}'));
    let max = literal(&"\x1f".repeat(8192)).unwrap();
    assert_eq!(max.len(), 6 * 8192);
    assert!(max.capacity() <= TEXT_BYTES);
    assert!(literal(&"x".repeat(8193)).is_err());
}

// These exercise only the GUI's already-correlated event model. They do not
// authenticate a peer, issue consent, mutate native storage or display widgets.
mod journal_checkpoint {
    use super::*;
    use contract::response::{ContactOperationEntriesV1, ContactOperationEntryV1};

    fn pending() -> Contents {
        let mut contents = Contents::new();
        contents.kind = Kind::Outcome;
        contents.phase = Phase::Accepted;
        contents.number = 19;
        contents.preview_number = Some(17);
        contents.selected = Some(name(ReferenceKindV1::ContactOperation, 1));
        contents.intent = Some(name(ReferenceKindV1::Intent, 2));
        contents.mutation_queued = true;
        contents
    }

    fn invalidated(state: LifecycleStateV1, terminal: bool) -> PeerRequestEventV1 {
        PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
            generation: 23,
            state,
            terminal,
        })
    }

    fn outcome(effect: EffectDispositionV1) -> PeerRequestEventV1 {
        PeerRequestEventV1::Terminal {
            request_number: 19,
            command: CommandKindV1::AbandonContactOperation,
            completion: CompletionV1::Succeeded,
            effect,
            refusal: None,
        }
    }

    #[test]
    fn bounded_journal_only_opens_prepared_rows_and_retires_unused_names() {
        let names: [[u8; 16]; 32] = std::array::from_fn(|i| [u8::try_from(i + 1).unwrap(); 16]);
        let entries: Vec<_> = names
            .iter()
            .enumerate()
            .map(|(i, value)| ContactOperationEntryV1 {
                operation: UntrustedReferenceV1::new(ReferenceKindV1::ContactOperation, value)
                    .unwrap(),
                ordinal: u8::try_from(i + 1).unwrap(),
                peer_identity: &[3; 32],
                phase: if i % 4 == 0 {
                    ContactOperationPhaseV1::Prepared
                } else {
                    ContactOperationPhaseV1::Abandoned
                },
            })
            .collect();
        let view = UntrustedViewV1::ContactOperationList {
            entries: ContactOperationEntriesV1::new(&entries).unwrap(),
            cursor: Some(UntrustedReferenceV1::new(ReferenceKindV1::Cursor, &[90; 16]).unwrap()),
        };
        let mut contents = Contents::new();
        contents.kind = Kind::Journal;
        contents.number = 11;
        contents.capture(&view).unwrap();
        contents.phase = Phase::Visible;
        assert!(contents.capture(&view).is_err());
        assert!(!contents.can(Action::PreviousJournal));
        for offset in (0..32).step_by(4) {
            contents.journal_offset = offset;
            assert!(contents.can(Action::Open(0)));
            for slot in [1, 2, 3, 4, 255] {
                assert!(!contents.can(Action::Open(slot)));
            }
            assert!(contents.can(Action::NextJournal));
            assert_eq!(contents.paint_number(), Some(11));
        }
        contents.selected = Some(contents.operations[28].take().unwrap().name);
        contents.prepare_release(Action::Open(0)).unwrap();
        assert_eq!(&*contents.selected.as_ref().unwrap().bytes, &names[28]);
        assert_eq!(contents.releasing.iter().flatten().count(), 32);
        assert!(contents.operations.iter().all(Option::is_none));
        assert!(contents.cursor.is_none());
        assert!(!contents.may_have_effect());
    }

    #[test]
    fn journal_requires_canonical_ordinals_and_full_page_for_continuation() {
        let make = |ordinal| ContactOperationEntryV1 {
            operation: UntrustedReferenceV1::new(ReferenceKindV1::ContactOperation, &[1; 16])
                .unwrap(),
            ordinal,
            peer_identity: &[3; 32],
            phase: ContactOperationPhaseV1::Prepared,
        };
        let mut contents = Contents::new();
        contents.kind = Kind::Journal;
        for (ordinal, continuation) in [(2, false), (1, true)] {
            let entries = [make(ordinal)];
            let view = UntrustedViewV1::ContactOperationList {
                entries: ContactOperationEntriesV1::new(&entries).unwrap(),
                cursor: continuation
                    .then(|| UntrustedReferenceV1::new(ReferenceKindV1::Cursor, &[4; 16]).unwrap()),
            };
            assert!(contents.capture(&view).is_err());
            assert!(contents.operations.iter().all(Option::is_none));
        }
        let entries = [make(1)];
        contents
            .capture(&UntrustedViewV1::ContactOperationList {
                entries: ContactOperationEntriesV1::new(&entries).unwrap(),
                cursor: None,
            })
            .unwrap();
        contents.phase = Phase::Visible;
        assert!(!contents.can(Action::NextJournal));
        contents.expire().unwrap();
        assert!(contents.after.is_none() && contents.phase == Phase::Retire);
        assert_eq!(contents.releasing.iter().flatten().count(), 1);
    }

    #[test]
    fn preview_requires_original_operation_and_distinct_single_intent() {
        let mut contents = Contents::new();
        contents.kind = Kind::Preview;
        contents.phase = Phase::Visible;
        contents.selected = Some(name(ReferenceKindV1::ContactOperation, 1));
        assert!(!contents.can(Action::Abandon));
        let preview = |operation, intent, kind| UntrustedViewV1::ContactAbandonmentPreview {
            operation: UntrustedReferenceV1::new(ReferenceKindV1::ContactOperation, operation)
                .unwrap(),
            intent: UntrustedReferenceV1::new(kind, intent).unwrap(),
            peer_identity: &[3; 32],
        };
        for view in [
            preview(&[9; 16], &[2; 16], ReferenceKindV1::Intent),
            preview(&[1; 16], &[1; 16], ReferenceKindV1::Intent),
            preview(&[1; 16], &[2; 16], ReferenceKindV1::Cursor),
        ] {
            assert!(contents.capture(&view).is_err());
        }
        let view = preview(&[1; 16], &[2; 16], ReferenceKindV1::Intent);
        contents.capture(&view).unwrap();
        assert!(contents.can(Action::Abandon));
        assert!(!contents.may_have_effect());
        assert!(contents.capture(&view).is_err());
        assert!(
            contents
                .validate(&preview(&[1; 16], &[8; 16], ReferenceKindV1::Intent))
                .is_err()
        );
        contents.preview_number = Some(17);
        assert!(!contents.can(Action::Abandon));
    }

    #[test]
    fn only_exact_pending_phase_accepts_one_nonterminal_unlock_invalidation() {
        let event = invalidated(LifecycleStateV1::Unlocked, false);
        for phase in [
            Phase::Idle,
            Phase::Queue,
            Phase::Sent,
            Phase::Terminal,
            Phase::Consume,
            Phase::Available,
            Phase::Visible,
            Phase::Retire,
            Phase::Receipt,
            Phase::Release,
            Phase::ReleaseReceipt,
            Phase::PreviewRetire,
            Phase::PreviewReceipt,
        ] {
            let mut contents = pending();
            contents.phase = phase;
            assert!(!contents.expects_abandonment_invalidation(event));
        }
        for kind in [
            Kind::Catalogue,
            Kind::Messages,
            Kind::Journal,
            Kind::Preview,
        ] {
            let mut contents = pending();
            contents.kind = kind;
            assert!(!contents.expects_abandonment_invalidation(event));
        }
        let mut contents = pending();
        contents.mutation_queued = false;
        assert!(!contents.expects_abandonment_invalidation(event));
        contents.mutation_queued = true;
        contents.preview_number = None;
        assert!(!contents.expects_abandonment_invalidation(event));
        let mut contents = pending();
        for event in [
            invalidated(LifecycleStateV1::Locked, false),
            invalidated(LifecycleStateV1::Unavailable, false),
            invalidated(LifecycleStateV1::Unlocked, true),
        ] {
            assert!(contents.advance(event).is_err());
        }
        assert!(contents.advance(event).unwrap());
        assert!(!contents.expects_abandonment_invalidation(event));
        assert!(contents.advance(event).is_err());
        assert!(contents.phase == Phase::Accepted && !contents.visible());
    }

    #[test]
    fn outcome_requires_invalidation_then_exact_committed_terminal_and_view() {
        let mut contents = pending();
        assert!(
            contents
                .advance(outcome(EffectDispositionV1::Committed))
                .is_err()
        );
        contents
            .advance(invalidated(LifecycleStateV1::Unlocked, false))
            .unwrap();
        for effect in [
            EffectDispositionV1::NotApplicable,
            EffectDispositionV1::NotApplied,
            EffectDispositionV1::Indeterminate,
        ] {
            assert!(contents.advance(outcome(effect)).is_err());
        }
        for (number, command, completion, refusal) in [
            (
                18,
                CommandKindV1::AbandonContactOperation,
                CompletionV1::Succeeded,
                None,
            ),
            (
                19,
                CommandKindV1::PrepareContactAbandonment,
                CompletionV1::Succeeded,
                None,
            ),
            (
                19,
                CommandKindV1::AbandonContactOperation,
                CompletionV1::Refused,
                Some(RefusalV1::Indeterminate),
            ),
        ] {
            assert!(
                contents
                    .advance(PeerRequestEventV1::Terminal {
                        request_number: number,
                        command,
                        completion,
                        effect: EffectDispositionV1::Committed,
                        refusal
                    })
                    .is_err()
            );
        }
        contents
            .advance(outcome(EffectDispositionV1::Committed))
            .unwrap();
        assert!(contents.phase == Phase::Terminal && contents.may_have_effect());
        assert!(
            contents
                .advance(PeerRequestEventV1::View(PeerViewEventV1::Ready {
                    request_number: 17,
                    kind: ViewKindV1::ContactAbandonmentOutcome
                }))
                .is_err()
        );
        assert!(
            contents
                .advance(PeerRequestEventV1::View(PeerViewEventV1::Ready {
                    request_number: 19,
                    kind: ViewKindV1::ContactAbandonmentPreview
                }))
                .is_err()
        );
        contents
            .advance(PeerRequestEventV1::View(PeerViewEventV1::Ready {
                request_number: 19,
                kind: ViewKindV1::ContactAbandonmentOutcome,
            }))
            .unwrap();
        assert!(contents.phase == Phase::Consume && !contents.visible());
    }

    #[test]
    fn outcome_reference_is_fresh_and_cleanup_retains_preview_and_uncertainty() {
        let mut contents = pending();
        let view = |value, kind| UntrustedViewV1::ContactAbandonmentOutcome {
            operation: UntrustedReferenceV1::new(kind, value).unwrap(),
        };
        for candidate in [
            view(&[1; 16], ReferenceKindV1::ContactOperation),
            view(&[2; 16], ReferenceKindV1::ContactOperation),
            view(&[3; 16], ReferenceKindV1::Intent),
        ] {
            assert!(contents.capture(&candidate).is_err());
        }
        contents
            .capture(&view(&[3; 16], ReferenceKindV1::ContactOperation))
            .unwrap();
        assert!(
            contents
                .capture(&view(&[3; 16], ReferenceKindV1::ContactOperation))
                .is_err()
        );
        assert!(
            contents
                .validate(&view(&[4; 16], ReferenceKindV1::ContactOperation))
                .is_err()
        );
        contents.prepare_release(Action::Clear).unwrap();
        assert_eq!(contents.releasing.iter().flatten().count(), 3);
        assert_eq!(contents.preview_number, Some(17));
        assert!(contents.may_have_effect());
        contents.phase = Phase::PreviewReceipt;
        let receipt = |disposition| PeerRequestEventV1::RetirementReceipt {
            control_number: 29,
            disposition,
        };
        assert!(
            contents
                .advance(receipt(ControlDispositionV1::NoCurrentTarget))
                .is_err()
        );
        assert!(contents.may_have_effect() && contents.preview_number == Some(17));
        contents
            .advance(receipt(ControlDispositionV1::Applied))
            .unwrap();
        assert!(!contents.may_have_effect() && contents.preview_number.is_none());
        assert!(contents.phase == Phase::Release);
        assert!(
            contents
                .advance(receipt(ControlDispositionV1::Applied))
                .is_err()
        );
    }
}

mod history_paint {
    use super::*;
    use contract::response::{
        AuthorV1, ContactOperationEntriesV1, ContactOperationEntryV1, MessageItemV1, MessageItemsV1,
    };

    fn entries<'a>(
        names: &'a [[u8; 16]],
        peers: &'a [[u8; 32]],
    ) -> Vec<ContactOperationEntryV1<'a>> {
        names
            .iter()
            .zip(peers)
            .enumerate()
            .map(|(i, (value, peer))| ContactOperationEntryV1 {
                operation: UntrustedReferenceV1::new(ReferenceKindV1::ContactOperation, value)
                    .unwrap(),
                ordinal: u8::try_from(i + 1).unwrap(),
                peer_identity: peer,
                phase: [
                    ContactOperationPhaseV1::Prepared,
                    ContactOperationPhaseV1::Applied,
                    ContactOperationPhaseV1::AlreadyApplied,
                    ContactOperationPhaseV1::Abandoned,
                ][i % 4],
            })
            .collect()
    }

    #[test]
    fn local_page_replacement_changes_paint_identity_with_the_same_request() {
        let mut contents = Contents::new();
        contents.kind = Kind::Journal;
        contents.phase = Phase::Visible;
        contents.number = 41;
        for initial in (0..32).step_by(4) {
            contents.journal_offset = initial;
            let original = contents.paint_state().unwrap();
            // Model navigation during a setter: request-only equality would
            // accept every replacement, mixing the old row with a new page.
            for replacement in (0..32).step_by(4) {
                contents.journal_offset = replacement;
                assert_eq!(contents.paint_number(), Some(41));
                assert_eq!(
                    contents.paint_state() == Some(original),
                    replacement == initial
                );
            }
        }
        let old = contents.paint_state().unwrap();
        contents.number = 42;
        assert!(contents.paint_state() != Some(old));
        for phase in [
            Phase::Idle,
            Phase::Queue,
            Phase::Sent,
            Phase::Accepted,
            Phase::Terminal,
            Phase::Consume,
            Phase::Available,
            Phase::Retire,
            Phase::Receipt,
            Phase::Release,
            Phase::ReleaseReceipt,
            Phase::PreviewRetire,
            Phase::PreviewReceipt,
        ] {
            contents.phase = phase;
            assert!(contents.paint_state().is_none());
        }
    }

    #[test]
    fn every_history_window_projects_exact_identity_ordinal_and_historical_phase() {
        let names: [[u8; 16]; 32] = std::array::from_fn(|i| [u8::try_from(i + 1).unwrap(); 16]);
        let peers: [[u8; 32]; 32] = std::array::from_fn(|i| [u8::try_from(i + 64).unwrap(); 32]);
        let entries = entries(&names, &peers);
        let view = UntrustedViewV1::ContactOperationList {
            entries: ContactOperationEntriesV1::new(&entries).unwrap(),
            cursor: None,
        };
        let mut contents = Contents::new();
        contents.kind = Kind::Journal;
        contents.capture(&view).unwrap();
        contents.phase = Phase::Visible;
        contents.number = 41;
        let phases = [
            "unfinished; review",
            "recorded as applied",
            "recorded as already applied",
            "recorded as abandoned",
        ];
        for offset in (0..32).step_by(4) {
            contents.journal_offset = offset;
            for (slot, phase) in phases.iter().enumerate() {
                let row = contents.project_row(&view, slot).unwrap().unwrap();
                let peer_hex = format!("{:02x}", peers[offset + slot][0]).repeat(32);
                assert_eq!(
                    &**row,
                    format!("{}. {peer_hex} — {phase}", offset + slot + 1)
                );
                assert!(row.capacity() <= 128);
                assert_eq!(
                    contents.can(Action::Open(u8::try_from(slot).unwrap())),
                    slot == 0
                );
            }
            for invalid in [4, 32, usize::MAX] {
                assert!(contents.project_row(&view, invalid).unwrap().is_none());
            }
            assert_eq!(contents.paint_number(), Some(41));
        }
        let painted = contents.paint_state().unwrap();
        contents.expire().unwrap();
        assert!(contents.paint_state() != Some(painted));
        assert_eq!(contents.releasing.iter().flatten().count(), 32);
        assert!(contents.after.is_none());
    }

    #[test]
    fn partial_and_empty_history_never_fill_missing_rows_with_old_content() {
        let names = [[1; 16], [2; 16], [3; 16], [4; 16], [5; 16]];
        let peers = [[0x3c; 32]; 5];
        let entries = entries(&names, &peers);
        let view = UntrustedViewV1::ContactOperationList {
            entries: ContactOperationEntriesV1::new(&entries).unwrap(),
            cursor: None,
        };
        let mut contents = Contents::new();
        contents.kind = Kind::Journal;
        contents.capture(&view).unwrap();
        contents.phase = Phase::Visible;
        contents.journal_offset = 4;
        assert_eq!(
            &**contents.project_row(&view, 0).unwrap().unwrap(),
            format!("5. {} — unfinished; review", "3c".repeat(32))
        );
        assert!(!contents.can(Action::NextJournal));
        for slot in 1..4 {
            assert!(contents.project_row(&view, slot).unwrap().is_none());
        }
        let empty = UntrustedViewV1::ContactOperationList {
            entries: ContactOperationEntriesV1::new(&[]).unwrap(),
            cursor: None,
        };
        contents.clear();
        contents.kind = Kind::Journal;
        for slot in 0..4 {
            assert!(contents.project_row(&empty, slot).unwrap().is_none());
        }
    }

    #[test]
    fn preview_projects_full_peer_and_literal_instructions_without_reference_names() {
        let operation = *b"OPERATION_SECRET";
        let intent = *b"INTENT_NAME_ONLY";
        let peer: [u8; 32] = std::array::from_fn(|i| u8::try_from(i).unwrap());
        let view = UntrustedViewV1::ContactAbandonmentPreview {
            operation: UntrustedReferenceV1::new(ReferenceKindV1::ContactOperation, &operation)
                .unwrap(),
            intent: UntrustedReferenceV1::new(ReferenceKindV1::Intent, &intent).unwrap(),
            peer_identity: &peer,
        };
        let mut contents = Contents::new();
        contents.kind = Kind::Preview;
        contents.selected = Some(
            Name::read(
                &UntrustedReferenceV1::new(ReferenceKindV1::ContactOperation, &operation).unwrap(),
                ReferenceKindV1::ContactOperation,
            )
            .unwrap(),
        );
        contents.capture(&view).unwrap();
        let expected = [
            "Peer identity: 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "Abandon this unfinished verification? No contact will be added, removed or verified.",
            "Continue to the separate password check and confirmation, or clear this review to cancel.",
        ];
        for (slot, expected) in expected.iter().enumerate() {
            let row = contents.project_row(&view, slot).unwrap().unwrap();
            assert_eq!(&**row, *expected);
            assert!(!row.contains("OPERATION_SECRET") && !row.contains("INTENT_NAME_ONLY"));
            assert!(row.capacity() <= 128);
        }
        assert!(contents.project_row(&view, 3).unwrap().is_none());
        contents.selected = Some(name(ReferenceKindV1::ContactOperation, 99));
        assert!(contents.project_row(&view, 0).is_err());
    }

    #[test]
    fn outcome_projects_only_exact_fresh_result_and_one_fixed_row() {
        let mut contents = Contents::new();
        contents.kind = Kind::Outcome;
        contents.selected = Some(name(ReferenceKindV1::ContactOperation, 1));
        contents.intent = Some(name(ReferenceKindV1::Intent, 2));
        contents.preview_number = Some(17);
        let view = UntrustedViewV1::ContactAbandonmentOutcome {
            operation: UntrustedReferenceV1::new(
                ReferenceKindV1::ContactOperation,
                b"OUTCOME_NAMEONLY",
            )
            .unwrap(),
        };
        contents.capture(&view).unwrap();
        let row = contents.project_row(&view, 0).unwrap().unwrap();
        assert_eq!(
            &**row,
            "The verification was recorded as abandoned. Clear this result before browsing again."
        );
        assert!(!row.contains("OUTCOME_NAMEONLY") && row.capacity() <= 128);
        for slot in 1..4 {
            assert!(contents.project_row(&view, slot).unwrap().is_none());
        }
        contents.preview_number = None;
        assert!(contents.project_row(&view, 0).is_err());
    }

    #[test]
    fn extracted_reader_keeps_literal_author_prefix_and_bounded_escaping() {
        let mut contents = Contents::new();
        contents.kind = Kind::Messages;
        contents.selected = Some(name(ReferenceKindV1::Conversation, 1));
        let body = "<b>quoted</b> & \\u{0}\0\u{202e}";
        for (author, prefix) in [
            (AuthorV1::SelfAuthored, "You: "),
            (AuthorV1::Peer, "Peer: "),
        ] {
            let items = [MessageItemV1 {
                ordinal: 1,
                author,
                body,
                owned_event: None,
            }];
            let view = UntrustedViewV1::MessagePage {
                conversation: UntrustedReferenceV1::new(ReferenceKindV1::Conversation, &[1; 16])
                    .unwrap(),
                items: MessageItemsV1::new(&items).unwrap(),
                cursor: None,
            };
            let row = contents.project_row(&view, 0).unwrap().unwrap();
            assert_eq!(
                &**row,
                format!("{prefix}<b>quoted</b> & \\\\u{{0}}\\u{{0}}\\u{{202e}}")
            );
            assert!(row.capacity() <= TEXT_BYTES);
            for slot in 1..4 {
                assert!(contents.project_row(&view, slot).unwrap().is_none());
            }
        }
        contents.kind = Kind::Catalogue;
        let entries = [ConversationEntryV1 {
            conversation: UntrustedReferenceV1::new(ReferenceKindV1::Conversation, &[1; 16])
                .unwrap(),
            ordinal: 1,
            peer_identity: &[0xff; 32],
        }];
        let view = UntrustedViewV1::ConversationList {
            entries: ConversationEntriesV1::new(&entries).unwrap(),
            cursor: None,
        };
        assert_eq!(
            &**contents.project_row(&view, 0).unwrap().unwrap(),
            "ff".repeat(32)
        );
        contents.kind = Kind::Preview;
        assert!(contents.project_row(&view, 0).is_err());
    }
}

// Compose the real private GUI scheduling models. These events are synthetic;
// protocol correlation, GTK callbacks and native mutation still need acceptance.
mod abandonment_observation {
    use super::*;
    use crate::profiles::{
        Abandonment,
        observations::{Change, Observation},
    };
    use contract::response::ObservationEndReasonV1;
    use session::PeerObservationEventV1;

    fn observation() -> Observation {
        let mut value = Observation::new();
        value.arm(13).unwrap();
        value.installed(13, LifecycleStateV1::Unlocked).unwrap();
        value
    }
    fn ended(number: u64, sequence: u64, reason: ObservationEndReasonV1) -> PeerObservationEventV1 {
        PeerObservationEventV1::Ended {
            installation_request_number: number,
            sequence,
            reason,
        }
    }
    fn preview() -> Contents {
        let mut contents = Contents::new();
        contents.kind = Kind::Preview;
        contents.phase = Phase::Visible;
        contents.number = 17;
        contents.selected = Some(name(ReferenceKindV1::ContactOperation, 1));
        contents.intent = Some(name(ReferenceKindV1::Intent, 2));
        contents
    }

    #[test]
    fn submission_waits_for_exact_stopped_end_despite_late_updates() {
        let mut observation = observation();
        let mut flow = Abandonment::Idle;
        let contents = preview();
        flow.begin(&mut observation).unwrap();
        assert!(flow == Abandonment::Stopping && !observation.live());
        assert!(flow.begin(&mut observation).is_err());
        assert!(flow.submitted(&observation).is_err());
        assert!(!flow.complete(&contents));
        for event in [
            PeerObservationEventV1::Ready {
                installation_request_number: 13,
                sequence: 2,
            },
            PeerObservationEventV1::Available {
                installation_request_number: 13,
                sequence: 2,
            },
            PeerObservationEventV1::Unavailable {
                installation_request_number: 13,
                sequence: 2,
                refusal: RefusalV1::Stale,
            },
        ] {
            assert_eq!(observation.event(event), Ok(Change::None));
            assert!(!flow.ready(&observation));
            assert!(flow.submitted(&observation).is_err());
            assert_eq!(flow, Abandonment::Stopping);
        }
        for event in [
            ended(14, 3, ObservationEndReasonV1::Stopped),
            ended(13, 2, ObservationEndReasonV1::Stopped),
            ended(13, 3, ObservationEndReasonV1::Expired),
            ended(13, 3, ObservationEndReasonV1::Unavailable),
            PeerObservationEventV1::StopReceipt {
                installation_request_number: 13,
                disposition: ControlDispositionV1::NoCurrentTarget,
            },
        ] {
            let before = observation;
            assert!(observation.event(event).is_err());
            assert_eq!(observation, before);
            assert!(!flow.ready(&observation));
        }
        assert_eq!(
            observation.event(ended(13, 3, ObservationEndReasonV1::Stopped)),
            Ok(Change::Ended)
        );
        assert!(flow.ready(&observation));
        flow.submitted(&observation).unwrap();
        assert_eq!(flow, Abandonment::Running);
        assert!(flow.submitted(&observation).is_err());
        assert_eq!(contents.paint_number(), Some(17));
        assert!(contents.can(Action::Abandon) && !contents.may_have_effect());
    }

    #[test]
    fn absent_or_uninstalled_observation_cannot_start_mutation_choreography() {
        for installing in [false, true] {
            let mut observation = Observation::new();
            if installing {
                observation.arm(13).unwrap();
            }
            let before = observation;
            let mut flow = Abandonment::Idle;
            assert!(flow.begin(&mut observation).is_err());
            assert_eq!(observation, before);
            assert_eq!(flow, Abandonment::Idle);
            assert!(!flow.ready(&observation));
            assert!(flow.submitted(&observation).is_err());
        }
        let mut observation = observation();
        assert!(
            observation
                .event(ended(13, 2, ObservationEndReasonV1::Stopped))
                .is_err()
        );
    }

    #[test]
    fn stopped_observation_allows_only_clearing_the_exact_visible_outcome() {
        let mut contents = preview();
        contents.preview_number = Some(17);
        contents.mutation_queued = true;
        let actions = [
            Action::List,
            Action::NextList,
            Action::Open(0),
            Action::NextMessages,
            Action::Journal,
            Action::PreviousJournal,
            Action::NextJournal,
            Action::Abandon,
            Action::Clear,
        ];
        for kind in [
            Kind::Catalogue,
            Kind::Messages,
            Kind::Journal,
            Kind::Preview,
            Kind::Outcome,
        ] {
            contents.kind = kind;
            for flow in [
                Abandonment::Idle,
                Abandonment::Stopping,
                Abandonment::Running,
            ] {
                for action in actions {
                    assert_eq!(
                        flow.allows_clear(action, &contents),
                        flow == Abandonment::Running
                            && kind == Kind::Outcome
                            && action == Action::Clear
                    );
                }
            }
        }
        contents.mutation_queued = false;
        assert!(!Abandonment::Running.allows_clear(Action::Clear, &contents));
        contents.mutation_queued = true;
        contents.preview_number = None;
        assert!(!Abandonment::Running.allows_clear(Action::Clear, &contents));
    }

    #[test]
    fn restoring_observation_waits_for_all_disposal_and_original_preview_receipt() {
        let mut contents = preview();
        contents.kind = Kind::Outcome;
        contents.preview_number = Some(17);
        contents.mutation_queued = true;
        for phase in [
            Phase::Idle,
            Phase::Queue,
            Phase::Sent,
            Phase::Accepted,
            Phase::Terminal,
            Phase::Consume,
            Phase::Available,
            Phase::Visible,
            Phase::Retire,
            Phase::Receipt,
            Phase::Release,
            Phase::ReleaseReceipt,
            Phase::PreviewRetire,
            Phase::PreviewReceipt,
        ] {
            contents.phase = phase;
            assert!(!Abandonment::Running.complete(&contents));
            assert_eq!(contents.can_clear_outcome(), phase == Phase::Visible);
        }
        let receipt = |disposition| PeerRequestEventV1::RetirementReceipt {
            control_number: 29,
            disposition,
        };
        assert!(
            contents
                .advance(receipt(ControlDispositionV1::NoCurrentTarget))
                .is_err()
        );
        assert!(!Abandonment::Running.complete(&contents));
        contents
            .advance(receipt(ControlDispositionV1::Applied))
            .unwrap();
        assert!(contents.phase == Phase::Release && !contents.may_have_effect());
        assert!(!Abandonment::Running.complete(&contents));
        // The controls owner still has to finish its Release phase and check
        // actual peer request/control retirement before installing observation.
        contents.phase = Phase::Idle;
        assert!(Abandonment::Running.complete(&contents));
        assert!(!Abandonment::Stopping.complete(&contents));
        assert!(!Abandonment::Idle.complete(&contents));
    }

    #[test]
    fn preview_expiry_during_stop_keeps_original_retirement_without_submission() {
        let mut contents = preview();
        let mut observation = observation();
        let mut flow = Abandonment::Idle;
        flow.begin(&mut observation).unwrap();
        contents.expire().unwrap();
        assert_eq!(contents.number, 17);
        assert!(contents.phase == Phase::Retire && contents.after.is_none());
        assert!(contents.preview_number.is_none() && !contents.may_have_effect());
        assert_eq!(contents.releasing.iter().flatten().count(), 2);
        assert!(!contents.can(Action::Abandon));
        observation
            .event(ended(13, 2, ObservationEndReasonV1::Stopped))
            .unwrap();
        flow.submitted(&observation).unwrap();
        assert!(!flow.complete(&contents));
        assert!(!flow.allows_clear(Action::Clear, &contents));
        assert!(!contents.can(Action::Abandon) && contents.after.is_none());
    }
}
