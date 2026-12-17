//! Encrypted selected-parent requests and output with synthetic native data/guards.
use super::*;
use crate::{
    CoreConversationListReservationV1, CoreMessagePageHandoffV1, CoreMessagePageReservationV1,
    CoreMessagePageWorkV1,
};
use contract::response::{
    AuthorV1, ConversationEntriesV1, ConversationEntryV1, MessageItemV1, MessageItemsV1,
};

fn setup(f: &mut Fixture, publish: bool) -> (Selected, CoreMessagePageHandoffV1) {
    let s = Selected::new(f);
    // Match the fixed endpoint after its prompt/mutation future is destroyed.
    // This fixture has no such worker. Keep the original request and retained
    // prompt allowance; only completed operation scratch may be released.
    let prepared = &s.source.prepared;
    let charged = f.pool.test_usage().0;
    let released = prepared.backing.backing_limit() - prepared.backing.retained_backing_limit();
    prepared
        .backing
        .retire_operation_backing(&prepared.work)
        .unwrap();
    assert_eq!(charged - f.pool.test_usage().0, released);
    prepared.backing.check_request(&prepared.work).unwrap();
    let messages = f.core.install_message_page_handoff(&f.catalogue).unwrap();
    s.stage(f, &flags());
    ready(f, s.number);
    if publish {
        delivered(f, &s);
    }
    (s, messages)
}
fn queue_read(f: &mut Fixture, n: u64, name: &[u8; 16], cursor: Option<&[u8; 16]>) {
    queue(
        &mut f.core,
        &mut f.client,
        &request(
            n,
            UntrustedCommandV1::ReadPage {
                conversation: UntrustedReferenceV1::new(ReferenceKindV1::Conversation, name)
                    .unwrap(),
                count: 2,
                cursor: cursor
                    .map(|c| UntrustedReferenceV1::new(ReferenceKindV1::Cursor, c).unwrap()),
            },
        ),
    );
}
fn accept_read(f: &mut Fixture, n: u64, name: &[u8; 16], cursor: Option<&[u8; 16]>) {
    queue_read(f, n, name, cursor);
    bounded(|| {
        f.core.poll_once().unwrap();
        f.core
            .state
            .as_ref()
            .unwrap()
            .requests
            .iter()
            .flatten()
            .any(|r| r.number == n && r.phase == Phase::Capture)
    });
    bounded(|| {
        f.core.state.as_mut().unwrap().protocol.poll_once().unwrap();
        let Some(event) = f.client.with_next_event(|e| e).unwrap() else {
            return false;
        };
        assert!(
            matches!(event,PeerRequestEventV1::Accepted { request_number,command:CommandKindV1::ReadPage } if request_number==n)
        );
        true
    });
}
fn take_read(f: &mut Fixture, messages: &mut CoreMessagePageHandoffV1) -> CoreMessagePageWorkV1 {
    let mut work = None;
    bounded(|| {
        f.core.poll_once().unwrap();
        work = messages.take_request().unwrap();
        work.is_some()
    });
    work.unwrap()
}
fn read_refused(f: &mut Fixture, n: u64, expected: RefusalV1) {
    assert!(
        matches!(next_event(&mut f.core,&mut f.client),PeerRequestEventV1::Terminal {
        request_number,command:CommandKindV1::ReadPage,completion:CompletionV1::Refused,
        effect:EffectDispositionV1::NotApplicable,refusal:Some(found),
    } if request_number==n && found==expected)
    );
    acknowledge(&mut f.core, &mut f.client, n);
}
fn read_stage(
    f: &mut Fixture,
    page: &CoreMessagePageReservationV1,
    more: bool,
) -> Option<[u8; 16]> {
    let guards = std::array::from_fn(|_| {
        let fence = page.reserve_output_fence().unwrap();
        channel::TlsOutputConstraintV1::new(move || {
            fence
                .check_current()
                .map_err(|_| channel::TlsChannelErrorV1)
        })
    });
    page.with_reserved_names(more, |conversation, cursor| {
        let name = cursor.as_ref().map(|c| *c.opaque());
        let items = [MessageItemV1 {
            ordinal: 1,
            author: AuthorV1::SelfAuthored,
            body: "literal selected message",
            owned_event: None,
        }];
        f.core
            .record_owned_message_completion(
                page,
                &UntrustedViewV1::MessagePage {
                    conversation,
                    items: MessageItemsV1::new(&items).unwrap(),
                    cursor,
                },
                guards,
            )
            .unwrap();
        name
    })
    .unwrap()
}
fn read_delivered(f: &mut Fixture, n: u64, name: &[u8; 16], cursor: Option<&[u8; 16]>) {
    assert!(
        matches!(next_event(&mut f.core,&mut f.client),PeerRequestEventV1::Terminal {
        request_number,command:CommandKindV1::ReadPage,completion:CompletionV1::Succeeded,.. } if request_number==n)
    );
    assert!(
        matches!(next_event(&mut f.core,&mut f.client),PeerRequestEventV1::View(PeerViewEventV1::Ready {
        request_number,kind:ViewKindV1::MessagePage }) if request_number==n)
    );
    assert_eq!(f.client.consume_view(n), Ok(ViewControlResultV1::Queued));
    assert!(
        matches!(next_event(&mut f.core,&mut f.client),PeerRequestEventV1::View(PeerViewEventV1::Available {
        request_number,kind:ViewKindV1::MessagePage }) if request_number==n)
    );
    f.client
        .with_peer_view(n, |view| {
            let UntrustedViewV1::MessagePage {
                conversation,
                items,
                cursor: actual,
            } = view
            else {
                panic!("wrong message view");
            };
            assert_eq!(conversation.opaque(), name);
            assert_eq!(actual.as_ref().map(UntrustedReferenceV1::opaque), cursor);
            assert_eq!(items.get(0).unwrap().body, "literal selected message");
        })
        .unwrap()
        .unwrap();
}
fn finish(f: &mut Fixture, s: Selected, messages: CoreMessagePageHandoffV1) {
    let name = s.names().0;
    acknowledge(&mut f.core, &mut f.client, s.number);
    release(f, &name, ControlDispositionV1::Applied);
    bounded(|| {
        f.core.poll_once().unwrap();
        !s.resources.is_core_current().unwrap()
    });
    s.finish(f);
    f.core.close();
    drop(messages);
}
fn revoke(f: &mut Fixture, s: &Selected, contact: bool) {
    let (conversation, name) = s.names();
    let state = f.core.state.as_mut().unwrap();
    if contact {
        state
            .release_contact_outcome_reference(ReferenceKindV1::Contact, &name)
            .unwrap();
    } else {
        state
            .release_conversation_reference(ReferenceKindV1::Conversation, &conversation)
            .unwrap();
    }
}

#[test]
fn selected_message_requires_publication_and_exact_owner_without_catalogue_entries() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let mut a = Fixture::new(&registry, 0);
    let mut b = Fixture::new(&registry, 1);
    let (s, mut messages) = setup(&mut a, false);
    let (other, other_messages) = setup(&mut b, true);
    let name = s.names().0;
    let n = s.number + 1;
    queue_read(&mut a, n, &name, None);
    assert!(matches!(
        next_event(&mut a.core, &mut a.client),
        PeerRequestEventV1::Rejected {
            refusal: RefusalV1::Stale,
            ..
        }
    ));
    delivered(&mut a, &s);
    accept_read(&mut a, n + 1, &name, None);
    assert!(messages.take_request().unwrap().is_none());
    let before = a.pool.test_usage().0;
    let work = take_read(&mut a, &mut messages);
    assert!(a.pool.test_usage().0 >= before + work.backing_limit());
    assert!(
        a.core
            .state
            .as_ref()
            .unwrap()
            .catalogue_completions
            .iter()
            .all(Option::is_none)
    );
    work.check_selected_conversation(&s.resources).unwrap();
    assert!(work.belongs_to_selected_conversation(&s.resources).unwrap());
    assert!(
        !work
            .belongs_to_selected_conversation(&other.resources)
            .unwrap()
    );
    assert!(work.check_selected_conversation(&other.resources).is_err());
    work.check_completed_unlock(&a.intent).unwrap();
    assert!(work.check_completed_unlock(&b.intent).is_err());
    let state = a.core.state.as_ref().unwrap();
    assert!(
        state.requests[state.index(n + 1).unwrap()]
            .as_ref()
            .unwrap()
            .work_deadline
            <= state.requests[state.index(s.number).unwrap()]
                .as_ref()
                .unwrap()
                .work_deadline
    );
    work.refuse_unavailable().unwrap();
    read_refused(&mut a, n + 1, RefusalV1::Unavailable);
    finish(&mut a, s, messages);
    finish(&mut b, other, other_messages);
    a.finish();
    b.finish();
}

#[test]
fn selected_message_revokes_at_capture_and_held_work_for_conversation_or_contact_release() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for contact in [false, true] {
        for held in [false, true] {
            let (_files, registry) = registry(&[0]);
            let mut f = Fixture::new(&registry, 0);
            let (s, mut messages) = setup(&mut f, true);
            let n = s.number + 1;
            let name = s.names().0;
            accept_read(&mut f, n, &name, None);
            let work = held.then(|| take_read(&mut f, &mut messages));
            revoke(&mut f, &s, contact);
            if let Some(work) = &work {
                assert!(work.check_current().is_err());
                assert!(work.check_selected_conversation(&s.resources).is_err());
                assert!(
                    work.with_conversation_reference(|_, _| panic!("revoked reference borrowed"))
                        .is_err()
                );
            }
            read_refused(
                &mut f,
                n,
                if held {
                    RefusalV1::Unavailable
                } else {
                    RefusalV1::Stale
                },
            );
            assert!(messages.take_request().unwrap().is_none());
            f.core.close();
            drop((work, s, messages));
            f.finish();
        }
    }
}

#[test]
fn selected_message_cursor_keeps_exact_parent_and_inherited_deadline_through_collection() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, 0);
    let (s, mut messages) = setup(&mut f, true);
    let n = s.number + 1;
    let name = s.names().0;
    accept_read(&mut f, n, &name, None);
    let page = take_read(&mut f, &mut messages)
        .reserve_message_resources()
        .unwrap();
    page.check_selected_conversation(&s.resources).unwrap();
    let cursor = read_stage(&mut f, &page, true).unwrap();
    read_delivered(&mut f, n, &name, Some(&cursor));
    let state = f.core.state.as_ref().unwrap();
    let original_deadline = state.requests[state.index(n).unwrap()]
        .as_ref()
        .unwrap()
        .work_deadline;
    acknowledge(&mut f.core, &mut f.client, n);
    accept_read(&mut f, n + 1, &name, Some(&cursor));
    let work = take_read(&mut f, &mut messages);
    assert!(work.is_continuation_of(&page).unwrap());
    assert!(work.is_continuation().unwrap());
    let next = work.reserve_message_resources().unwrap();
    next.check_selected_conversation(&s.resources).unwrap();
    assert!(page.is_core_current().unwrap());
    let state = f.core.state.as_ref().unwrap();
    let next_deadline = state.requests[state.index(n + 1).unwrap()]
        .as_ref()
        .unwrap()
        .work_deadline;
    let earlier = f
        .core
        .state
        .as_ref()
        .unwrap()
        .message_predecessor(&name, &cursor)
        .unwrap();
    assert!(earlier.is_none());
    assert!(next_deadline <= original_deadline);
    assert!(
        next_deadline
            <= f.core.state.as_ref().unwrap().requests
                [f.core.state.as_ref().unwrap().index(s.number).unwrap()]
            .as_ref()
            .unwrap()
            .work_deadline
    );
    next.claim_continuation_from(&page).unwrap();
    assert!(next.claim_continuation_from(&page).is_err());
    bounded(|| {
        f.core.poll_once().unwrap();
        !page.is_core_current().unwrap()
    });
    drop(page);
    f.core.poll_once().unwrap();
    assert!(read_stage(&mut f, &next, false).is_none());
    read_delivered(&mut f, n + 1, &name, None);
    acknowledge(&mut f.core, &mut f.client, n + 1);
    bounded(|| {
        f.core.poll_once().unwrap();
        !next.is_core_current().unwrap()
    });
    drop(next);
    f.core.poll_once().unwrap();
    finish(&mut f, s, messages);
    f.finish();
}

#[test]
fn selected_message_output_and_cursor_revoke_with_original_parent_without_native_progress() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for contact in [false, true] {
        for published in [false, true] {
            let (_files, registry) = registry(&[0]);
            let mut f = Fixture::new(&registry, 0);
            let (s, mut messages) = setup(&mut f, true);
            let n = s.number + 1;
            let name = s.names().0;
            accept_read(&mut f, n, &name, None);
            let page = take_read(&mut f, &mut messages)
                .reserve_message_resources()
                .unwrap();
            let guard = page.reserve_output_fence().unwrap();
            let cursor = read_stage(&mut f, &page, true).unwrap();
            if published {
                read_delivered(&mut f, n, &name, Some(&cursor));
            }
            revoke(&mut f, &s, contact);
            assert!(guard.check_current().is_err());
            assert!(guard.check_current().is_err());
            assert!(
                page.with_reserved_names(true, |_, _| panic!("revoked message names borrowed"))
                    .is_err()
            );
            assert!(f.core.poll_once().is_err() && f.core.is_closed());
            drop((page, guard, s, messages));
            f.finish();
        }
    }
}

fn catalogue(f: &mut Fixture, n: u64) -> (CoreConversationListReservationV1, [u8; 16]) {
    accepted(&mut f.core, &mut f.client, n, 1);
    let page = take(&mut f.core, &mut f.catalogue)
        .reserve_catalogue_resources()
        .unwrap();
    let guards = std::array::from_fn(|_| {
        let fence = page.reserve_output_fence().unwrap();
        channel::TlsOutputConstraintV1::new(move || {
            fence
                .check_current()
                .map_err(|_| channel::TlsChannelErrorV1)
        })
    });
    let name = page
        .with_reserved_names(1, false, |names, cursor| {
            let name = *names[0].opaque();
            let entries = [ConversationEntryV1 {
                conversation: UntrustedReferenceV1::new(ReferenceKindV1::Conversation, &name)
                    .unwrap(),
                ordinal: 1,
                peer_identity: &[61; 32],
            }];
            f.core
                .record_owned_catalogue_completion(
                    &page,
                    &UntrustedViewV1::ConversationList {
                        entries: ConversationEntriesV1::new(&entries).unwrap(),
                        cursor,
                    },
                    guards,
                )
                .unwrap();
            name
        })
        .unwrap();
    assert!(
        matches!(next_event(&mut f.core,&mut f.client),PeerRequestEventV1::Terminal {request_number,completion:CompletionV1::Succeeded,..} if request_number==n)
    );
    assert!(
        matches!(next_event(&mut f.core,&mut f.client),PeerRequestEventV1::View(PeerViewEventV1::Ready {request_number,kind:ViewKindV1::ConversationList}) if request_number==n)
    );
    f.client.consume_view(n).unwrap();
    assert!(
        matches!(next_event(&mut f.core,&mut f.client),PeerRequestEventV1::View(PeerViewEventV1::Available {request_number,kind:ViewKindV1::ConversationList}) if request_number==n)
    );
    acknowledge(&mut f.core, &mut f.client, n);
    (page, name)
}

#[test]
fn selected_and_catalogue_message_ancestry_cannot_be_substituted_or_share_a_cursor() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, 0);
    let (s, mut messages) = setup(&mut f, true);
    let name = s.names().0;
    let n = s.number + 1;
    let (catalogue, catalogue_name) = catalogue(&mut f, n);
    accept_read(&mut f, n + 1, &name, None);
    let work = take_read(&mut f, &mut messages);
    assert!(!work.belongs_to_catalogue(&catalogue).unwrap());
    assert!(work.check_catalogue(&catalogue).is_err());
    let page = work.reserve_message_resources().unwrap();
    let cursor = read_stage(&mut f, &page, true).unwrap();
    read_delivered(&mut f, n + 1, &name, Some(&cursor));
    queue_read(&mut f, n + 2, &catalogue_name, Some(&cursor));
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Rejected {
            refusal: RefusalV1::Stale,
            ..
        }
    ));
    // Retire this selected page normally before admitting a fresh catalogue read.
    acknowledge(&mut f.core, &mut f.client, n + 1);
    f.core
        .state
        .as_mut()
        .unwrap()
        .release_message_reference(ReferenceKindV1::Cursor, &cursor)
        .unwrap();
    bounded(|| {
        f.core.poll_once().unwrap();
        !page.is_core_current().unwrap()
    });
    drop(page);
    f.core.poll_once().unwrap();
    accept_read(&mut f, n + 3, &catalogue_name, None);
    let work = take_read(&mut f, &mut messages);
    work.check_catalogue(&catalogue).unwrap();
    assert!(!work.belongs_to_selected_conversation(&s.resources).unwrap());
    assert!(work.check_selected_conversation(&s.resources).is_err());
    let page = work.reserve_message_resources().unwrap();
    assert!(page.check_selected_conversation(&s.resources).is_err());
    page.refuse_unavailable().unwrap();
    read_refused(&mut f, n + 3, RefusalV1::Unavailable);
    f.core.close();
    drop((catalogue, s, messages));
    f.finish();
}
