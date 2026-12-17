//! Real core requests/selected registry plus controlled native reply I/O.
//! Synthetic trusted completion is NOT authentication, native custody, child/
//! desktop admission or acceptance of the public `poll_checked` composition.
use super::super::super::reply_tests::catalogue_reads::Manual;
use super::super::catalogue::NativeProfileCatalogueReadV1;
use super::*;
use crate::integration_evidence::NativeProfileCatalogueV1;
use rustix::pipe::{PipeFlags, pipe_with};
use wobbegong_secure_client_channel::{
    IssuedTlsMaterialV1, LinuxPipeDescriptorsV1, LinuxPipeOwnerV1, TlsLaneV1, TlsQueueResultV1,
};
use wobbegong_secure_client_contract::{
    command::{
        CommandKindV1, ReferenceKindV1, UntrustedCommandV1, UntrustedReferenceV1,
        UntrustedRequestV1,
    },
    response::{CompletionV1, ControlDispositionV1, UntrustedViewV1, ViewKindV1},
};
use wobbegong_secure_client_session::{
    CoreConversationListHandoffV1, CoreConversationListWorkV1, CoreUnlockIntentV1,
    LinuxCoreSessionV1, LinuxProtocolOwnerV1, LinuxRequestClientV1, PeerRequestEventV1,
    PeerViewEventV1, ProtocolQueueResultV1, StoragePoolV1, TerminalRetirementV1,
    ViewControlResultV1,
};

const ATTACHMENT: [u8; 16] = [0xc8; 16];

#[path = "native_profile_draft_tests.rs"]
mod draft_requests;

#[path = "native_profile_contact_tests.rs"]
mod contact_requests;

#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
#[path = "native_profile_journal_tests.rs"]
mod journal_requests;

#[path = "native_profile_message_tests.rs"]
mod message_requests;

#[path = "native_client_content_tests.rs"]
mod content_dispatch;

#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
#[path = "native_profile_invitation_tests.rs"]
mod invitation_requests;

fn continuation_work(fixture: &mut Fixture, cursor: &LookupName) -> CoreConversationListWorkV1 {
    queue(
        &mut fixture.core,
        &mut fixture.client,
        5,
        UntrustedCommandV1::ListConversations {
            count: 1,
            cursor: Some(cursor.reference()),
        },
    );
    accepted(
        &mut fixture.core,
        &mut fixture.client,
        5,
        CommandKindV1::ListConversations,
    );
    let mut work = None;
    bounded(|| {
        fixture.core.poll_once().unwrap();
        work = fixture.handoff.take_request().unwrap();
        work.is_some()
    });
    let work = work.unwrap();
    assert_eq!(work.is_continuation(), Ok(true));
    work
}

fn populated_read(
    fixture: &mut Fixture,
    mut read: NativeProfileCatalogueReadV1,
    ceiling: Instant,
) -> (NativeProfileCatalogueV1, Instant) {
    assert!(poll(&mut read, fixture).is_pending());
    let deadline = fixture.replies.respond_populated_before(ceiling);
    let Poll::Ready(Ok(page)) = poll(&mut read, fixture) else {
        panic!("expected actual portable continuation reply");
    };
    (read.finish(page).unwrap(), deadline)
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn continuation_transfers_snapshot_cursor_preserves_old_refs_and_original_native_deadline() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut fixture = Fixture::new(&local, &registry);
    let work = fixture.work(1);
    let ceiling = Instant::now() + work.remaining().unwrap();
    let read =
        NativeProfileCatalogueReadV1::prepare(&fixture.native, &fixture.intent, work).unwrap();
    let (mut first, deadline) = populated_read(&mut fixture, read, ceiling);
    let old = lookup_names(&mut first, &fixture);
    assert_eq!(old.len(), 2);
    publish_catalogue(&mut first, &mut fixture);
    ack(&mut fixture.core, &mut fixture.client, 4);
    tokio::time::advance(Duration::from_secs(5)).await;
    let work = continuation_work(&mut fixture, &old[1]);
    let read = first
        .prepare_continuation(&fixture.native, &fixture.intent, work)
        .unwrap();
    assert_lookup(&mut first, &fixture, &old[0], true);
    assert_lookup(&mut first, &fixture, &old[1], false);
    let (mut second, next_deadline) = populated_read(&mut fixture, read, deadline);
    assert!(next_deadline <= deadline);
    let new = lookup_names(&mut second, &fixture);
    assert_eq!(
        new.len(),
        1,
        "second page reaches EOF, not a restarted scan"
    );
    assert_ne!(old[0].peer, new[0].peer);
    assert_ne!(old[0].name, new[0].name);
    second
        .record_core_completion(&mut fixture.core, &fixture.native, &fixture.intent)
        .unwrap();
    completed(
        &mut fixture.core,
        &mut fixture.client,
        5,
        CommandKindV1::ListConversations,
        ViewKindV1::ConversationList,
    );
    assert_eq!(
        fixture.client.consume_view(5),
        Ok(ViewControlResultV1::Queued)
    );
    assert!(matches!(
        event(&mut fixture.core, &mut fixture.client),
        PeerRequestEventV1::View(PeerViewEventV1::Available {
            request_number: 5,
            ..
        })
    ));
    ack(&mut fixture.core, &mut fixture.client, 5);
    assert_lookup(&mut second, &fixture, &new[0], true);
    release_lookup_name(&mut fixture.core, &mut fixture.client, &old[0]);
    bounded(|| {
        fixture.core.poll_once().unwrap();
        first.is_core_current() == Ok(false)
    });
    drop(first);
    fixture.core.poll_once().unwrap();
    assert_lookup(&mut second, &fixture, &new[0], true);
    fixture.replies.assert_empty();
    fixture.core.close();
    drop(second);
    fixture.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn continuation_cannot_be_reinterpreted_as_a_first_page() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut fixture = Fixture::new(&local, &registry);
    let mut first = populated(&mut fixture, 1);
    let old = lookup_names(&mut first, &fixture);
    publish_catalogue(&mut first, &mut fixture);
    let work = continuation_work(&mut fixture, &old[1]);
    assert!(NativeProfileCatalogueReadV1::prepare(&fixture.native, &fixture.intent, work).is_err());
    fixture.replies.assert_empty();
    assert!(fixture.core.poll_once().is_err());
    drop(first);
    fixture.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn continuation_cursor_only_parent_survives_intake_until_native_transfer() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut fixture = Fixture::new(&local, &registry);
    let mut first = populated(&mut fixture, 1);
    let names = lookup_names(&mut first, &fixture);
    publish_catalogue(&mut first, &mut fixture);
    let mut old_guard = first
        .native_output_constraint(&fixture.native, &fixture.intent)
        .unwrap();
    ack(&mut fixture.core, &mut fixture.client, 4);
    release_lookup_name(&mut fixture.core, &mut fixture.client, &names[0]);
    let work = continuation_work(&mut fixture, &names[1]);
    let ceiling = Instant::now() + work.remaining().unwrap();
    for _ in 0..3 {
        fixture.core.poll_once().unwrap();
        assert_eq!(first.is_core_current(), Ok(true));
    }
    let read = first
        .prepare_continuation(&fixture.native, &fixture.intent, work)
        .unwrap();
    bounded(|| {
        fixture.core.poll_once().unwrap();
        first.is_core_current() == Ok(false)
    });
    drop(first);
    // Orderly old-page retirement is not a native-loss observation for its child.
    assert!(old_guard.check_current().is_err());
    let (mut second, _) = populated_read(&mut fixture, read, ceiling);
    let next = lookup_names(&mut second, &fixture);
    assert_eq!(next.len(), 1);
    assert_ne!(names[0].peer, next[0].peer);
    second
        .record_core_completion(&mut fixture.core, &fixture.native, &fixture.intent)
        .unwrap();
    completed(
        &mut fixture.core,
        &mut fixture.client,
        5,
        CommandKindV1::ListConversations,
        ViewKindV1::ConversationList,
    );
    fixture.core.close();
    drop((second, old_guard));
    fixture.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn continuation_pending_and_buffered_replies_obey_original_revocation_without_worker_progress()
 {
    let _serial = PROFILE_TEST.lock().unwrap();
    for buffered in [false, true] {
        for loss in 0..4 {
            let files = Files::new();
            let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
            let local = LocalSet::new();
            let mut fixture = Fixture::new(&local, &registry);
            let mut first = populated(&mut fixture, 1);
            let names = lookup_names(&mut first, &fixture);
            publish_catalogue(&mut first, &mut fixture);
            let work = continuation_work(&mut fixture, &names[1]);
            let ceiling = Instant::now() + work.remaining().unwrap();
            let mut read = first
                .prepare_continuation(&fixture.native, &fixture.intent, work)
                .unwrap();
            assert!(poll(&mut read, &fixture).is_pending());
            if buffered {
                fixture.replies.respond_populated_before(ceiling);
            }
            match loss {
                0 => fixture.core.close(),
                1 => fixture.intent.cancel(),
                2 => fixture.replies.advance_epoch(),
                3 => tokio::time::advance(Duration::from_secs(21)).await,
                _ => unreachable!(),
            }
            assert!(matches!(poll(&mut read, &fixture), Poll::Ready(Err(_))));
            drop(read);
            if !buffered {
                fixture.replies.assert_cancelled();
            }
            drop(first);
            fixture.finish(&local).await;
        }
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn continuation_expired_original_owner_cannot_transfer_cursor_or_enqueue() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut fixture = Fixture::new(&local, &registry);
    let mut first = populated(&mut fixture, 1);
    let names = lookup_names(&mut first, &fixture);
    publish_catalogue(&mut first, &mut fixture);
    let work = continuation_work(&mut fixture, &names[1]);
    tokio::time::advance(Duration::from_secs(21)).await;
    assert!(
        work.check_current().is_ok(),
        "only the native clock has expired"
    );
    assert!(
        first
            .prepare_continuation(&fixture.native, &fixture.intent, work)
            .is_err()
    );
    assert!(first.is_core_current().is_err());
    fixture.replies.assert_empty();
    assert!(fixture.core.poll_once().is_err());
    drop(first);
    fixture.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn continuation_cannot_restore_native_authority_after_parent_observed_same_epoch_loss() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut fixture = Fixture::new(&local, &registry);
    let original = *fixture.native.controller.as_ref().unwrap().status.borrow();
    let (status, receive) = tokio::sync::watch::channel(original);
    fixture.native.controller.as_mut().unwrap().status = receive;
    let mut first = populated(&mut fixture, 1);
    let names = lookup_names(&mut first, &fixture);
    publish_catalogue(&mut first, &mut fixture);
    let mut original_guard = first
        .native_output_constraint(&fixture.native, &fixture.intent)
        .unwrap();
    let work = continuation_work(&mut fixture, &names[1]);
    let ceiling = Instant::now() + work.remaining().unwrap();
    let read = first
        .prepare_continuation(&fixture.native, &fixture.intent, work)
        .unwrap();
    let (mut second, _) = populated_read(&mut fixture, read, ceiling);
    status.send_modify(|value| value.state = FirstDeviceUnlockStateV1::Locked);
    assert!(original_guard.check_current().is_err());
    status.send_replace(original);
    assert_eq!(fixture.native.state(), FirstDeviceUnlockStateV1::Unlocked);
    assert!(fixture.intent.check_current().is_ok());
    assert!(
        second
            .with_native_view(&fixture.native, &fixture.intent, |_| ())
            .is_err()
    );
    assert!(fixture.core.poll_once().is_err());
    drop((second, first, original_guard, status));
    fixture.finish(&local).await;
}

fn bounded(mut action: impl FnMut() -> bool) {
    let start = std::time::Instant::now();
    for _ in 0..32_768 {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "core pipe fixture deadline"
        );
        if action() {
            return;
        }
        std::thread::yield_now();
    }
    panic!("core pipe fixture iteration limit");
}

fn protocols() -> (LinuxProtocolOwnerV1, LinuxProtocolOwnerV1) {
    let (core, gui, _) = IssuedTlsMaterialV1::new().unwrap().into_parts();
    let pipe = || pipe_with(PipeFlags::NONBLOCK | PipeFlags::CLOEXEC).unwrap();
    let (ci, go) = pipe();
    let (gi, co) = pipe();
    let (di, gdo) = pipe();
    let (gdi, d_o) = pipe();
    let mut core = LinuxProtocolOwnerV1::core(
        core,
        ATTACHMENT,
        LinuxPipeDescriptorsV1::new(ci, co, di, d_o).unwrap(),
    )
    .unwrap();
    let mut gui = LinuxProtocolOwnerV1::gui(
        gui,
        ATTACHMENT,
        LinuxPipeDescriptorsV1::new(gi, go, gdi, gdo).unwrap(),
    )
    .unwrap();
    bounded(|| {
        core.poll_once().unwrap();
        gui.poll_once().unwrap();
        core.is_ready().unwrap() && gui.is_ready().unwrap()
    });
    (core, gui)
}

fn queue(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    number: u64,
    command: UntrustedCommandV1<'_>,
) {
    let request = UntrustedRequestV1::new(&ATTACHMENT, number, command).unwrap();
    bounded(|| {
        core.poll_once().unwrap();
        client.poll_once().unwrap();
        client.queue_command(&request).unwrap() == ProtocolQueueResultV1::Queued
    });
}

fn event(core: &mut LinuxCoreSessionV1, client: &mut LinuxRequestClientV1) -> PeerRequestEventV1 {
    let mut event = None;
    bounded(|| {
        core.poll_once().unwrap();
        event = client.with_next_event(|event| event).unwrap();
        event.is_some()
    });
    event.unwrap()
}

fn accepted(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    number: u64,
    kind: CommandKindV1,
) {
    assert!(matches!(event(core, client), PeerRequestEventV1::Accepted {
        request_number, command
    } if request_number == number && command == kind));
}

fn completed(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    number: u64,
    kind: CommandKindV1,
    view: ViewKindV1,
) {
    let mut terminal = false;
    let mut ready = false;
    bounded(|| {
        match event(core, client) {
            PeerRequestEventV1::Terminal {
                request_number,
                command,
                completion: CompletionV1::Succeeded,
                refusal: None,
                ..
            } if request_number == number && command == kind => {
                assert!(!terminal);
                terminal = true;
            }
            PeerRequestEventV1::View(PeerViewEventV1::Ready {
                request_number,
                kind,
            }) if request_number == number && kind == view => {
                assert!(!ready);
                ready = true;
            }
            PeerRequestEventV1::View(PeerViewEventV1::Invalidated { .. }) => (),
            _ => panic!("unexpected fixed setup event"),
        }
        terminal && ready
    });
}

fn ack(core: &mut LinuxCoreSessionV1, client: &mut LinuxRequestClientV1, number: u64) {
    assert_eq!(
        client.acknowledge_terminal(number),
        Ok(TerminalRetirementV1::Queued)
    );
    assert!(matches!(
        event(core, client),
        PeerRequestEventV1::RetirementReceipt {
            disposition: ControlDispositionV1::Applied,
            ..
        }
    ));
}

fn first_profile(core: &mut LinuxCoreSessionV1, client: &mut LinuxRequestClientV1) -> [u8; 16] {
    profile_at(core, client, 0)
}

fn profile_at(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    index: usize,
) -> [u8; 16] {
    queue(core, client, 1, UntrustedCommandV1::ListProfiles);
    accepted(core, client, 1, CommandKindV1::ListProfiles);
    completed(
        core,
        client,
        1,
        CommandKindV1::ListProfiles,
        ViewKindV1::ProfileList,
    );
    assert_eq!(client.consume_view(1), Ok(ViewControlResultV1::Queued));
    assert!(matches!(
        event(core, client),
        PeerRequestEventV1::View(PeerViewEventV1::Available {
            request_number: 1,
            kind: ViewKindV1::ProfileList
        })
    ));
    let profile = client
        .with_peer_view(1, |view| {
            let UntrustedViewV1::ProfileList { entries } = view else {
                panic!("wrong profile list");
            };
            *entries.get(index).unwrap().profile.opaque()
        })
        .unwrap()
        .unwrap();
    ack(core, client, 1);
    profile
}

#[derive(Clone)]
struct FixturePool(Rc<std::cell::RefCell<StoragePoolV1>>);
impl FixturePool {
    fn storage(&self) -> wobbegong_secure_client_session::AttachmentStorageV1 {
        self.0.borrow_mut().attach().unwrap()
    }
    fn close(&self) {
        self.0.borrow_mut().close();
    }
}

struct Fixture {
    core: Box<LinuxCoreSessionV1>,
    client: Box<LinuxRequestClientV1>,
    intent: CoreUnlockIntentV1,
    handoff: CoreConversationListHandoffV1,
    native: NativeProfileLifecycleV1,
    replies: Manual,
    _source: NativeLifecycleObserverV1,
    pool: FixturePool,
}

impl Fixture {
    fn new(local: &LocalSet, registry: &NativeProfileRegistryV1) -> Self {
        Self::for_slot(local, registry, ProfileSlotV1::One)
    }

    fn for_slot(local: &LocalSet, registry: &NativeProfileRegistryV1, slot: ProfileSlotV1) -> Self {
        let pool = FixturePool(Rc::new(std::cell::RefCell::new(
            StoragePoolV1::new().unwrap(),
        )));
        Self::in_pool(local, registry, slot, pool)
    }

    fn in_pool(
        local: &LocalSet,
        registry: &NativeProfileRegistryV1,
        slot: ProfileSlotV1,
        pool: FixturePool,
    ) -> Self {
        let (core, gui) = protocols();
        let mut core = LinuxCoreSessionV1::with_unlock_intent_handoff(
            core,
            pool.storage(),
            registry.attach().unwrap(),
        )
        .unwrap();
        let mut client = LinuxRequestClientV1::new(gui, pool.storage()).unwrap();
        let profile = match slot {
            ProfileSlotV1::One => first_profile(&mut core, &mut client),
            ProfileSlotV1::Two => profile_at(&mut core, &mut client, 1),
            _ => panic!("fixture supports its two configured slots only"),
        };
        queue(
            &mut core,
            &mut client,
            2,
            UntrustedCommandV1::SelectProfile {
                profile: UntrustedReferenceV1::new(ReferenceKindV1::Profile, &profile).unwrap(),
            },
        );
        accepted(&mut core, &mut client, 2, CommandKindV1::SelectProfile);
        let mut selection = None;
        bounded(|| {
            core.poll_once().unwrap();
            selection = core.take_profile_selection().unwrap();
            selection.is_some()
        });
        let mut selection = selection.unwrap();
        let attachment = selection.take_attachment().unwrap().unwrap();
        let (mut native, source) =
            NativeProfileLifecycleV1::prepare(local, Duration::from_secs(60), attachment, slot)
                .unwrap();
        selection.complete_selected().unwrap();
        completed(
            &mut core,
            &mut client,
            2,
            CommandKindV1::SelectProfile,
            ViewKindV1::Lifecycle,
        );
        ack(&mut core, &mut client, 2);
        let mut replies = Manual::new(local);
        replies.replace_io(native.controller.as_mut().unwrap());
        queue(&mut core, &mut client, 3, UntrustedCommandV1::Unlock);
        accepted(&mut core, &mut client, 3, CommandKindV1::Unlock);
        let mut intent = None;
        bounded(|| {
            core.poll_once().unwrap();
            intent = core.take_unlock_intent().unwrap();
            intent.is_some()
        });
        let intent = intent.unwrap();
        // Explicit test-only trusted completion; not a human/native proof.
        core.record_owned_unlock_completion(&intent, &native.binding.as_ref().unwrap().attachment)
            .unwrap();
        completed(
            &mut core,
            &mut client,
            3,
            CommandKindV1::Unlock,
            ViewKindV1::Lifecycle,
        );
        let scope = core
            .take_completed_unlock_scope(&intent, &native.binding.as_ref().unwrap().attachment)
            .unwrap()
            .unwrap();
        ack(&mut core, &mut client, 3);
        let handoff = core.install_conversation_list_handoff(scope).unwrap();
        Self {
            core: Box::new(core),
            client: Box::new(client),
            intent,
            handoff,
            native,
            replies,
            _source: source,
            pool,
        }
    }

    fn work(&mut self, count: u8) -> CoreConversationListWorkV1 {
        queue(
            &mut self.core,
            &mut self.client,
            4,
            UntrustedCommandV1::ListConversations {
                count,
                cursor: None,
            },
        );
        accepted(
            &mut self.core,
            &mut self.client,
            4,
            CommandKindV1::ListConversations,
        );
        let mut work = None;
        bounded(|| {
            self.core.poll_once().unwrap();
            work = self.handoff.take_request().unwrap();
            work.is_some()
        });
        let work = work.unwrap();
        assert_eq!(work.limit(), Ok(usize::from(count)));
        work
    }

    async fn finish(mut self, local: &LocalSet) {
        self.core.close();
        self.client.close();
        self.native.begin_cleanup();
        self.replies.finish(local).await;
        local
            .run_until(self.native.wait_for_cleanup(Duration::from_secs(1)))
            .await
            .unwrap();
        let detached = local.run_until(self.native.detach()).await.unwrap();
        assert_eq!(detached.selection().unwrap(), None);
        local.run_until(drive_cleanup()).await;
    }
}

fn poll(
    read: &mut NativeProfileCatalogueReadV1,
    fixture: &Fixture,
) -> Poll<Result<crate::integration_evidence::ClientConversationListV1>> {
    read.poll_native(
        &mut Context::from_waker(Waker::noop()),
        &fixture.native,
        &fixture.intent,
    )
}

fn populated(fixture: &mut Fixture, count: u8) -> NativeProfileCatalogueV1 {
    let work = fixture.work(count);
    let ceiling = Instant::now() + work.remaining().unwrap();
    let mut read =
        NativeProfileCatalogueReadV1::prepare(&fixture.native, &fixture.intent, work).unwrap();
    assert!(poll(&mut read, fixture).is_pending());
    fixture.replies.respond_populated_before(ceiling);
    let Poll::Ready(Ok(page)) = poll(&mut read, fixture) else {
        panic!("expected populated portable reply");
    };
    read.finish(page).unwrap()
}

struct LookupName {
    kind: ReferenceKindV1,
    name: [u8; 16],
    peer: Option<[u8; 32]>,
}
impl LookupName {
    fn reference(&self) -> UntrustedReferenceV1<'_> {
        UntrustedReferenceV1::new(self.kind, &self.name).unwrap()
    }
}

fn lookup_names(catalogue: &mut NativeProfileCatalogueV1, fixture: &Fixture) -> Vec<LookupName> {
    catalogue
        .with_native_view(&fixture.native, &fixture.intent, |view| {
            let UntrustedViewV1::ConversationList { entries, cursor } = view else {
                panic!("wrong portable catalogue view");
            };
            let mut names = Vec::new();
            for index in 0..entries.len() {
                let entry = entries.get(index).unwrap();
                names.push(LookupName {
                    kind: ReferenceKindV1::Conversation,
                    name: *entry.conversation.opaque(),
                    peer: Some(*entry.peer_identity),
                });
            }
            if let Some(cursor) = cursor {
                names.push(LookupName {
                    kind: ReferenceKindV1::Cursor,
                    name: *cursor.opaque(),
                    peer: None,
                });
            }
            names
        })
        .unwrap()
}

fn assert_lookup(
    catalogue: &mut NativeProfileCatalogueV1,
    fixture: &Fixture,
    name: &LookupName,
    published: bool,
) {
    let reference = name.reference();
    assert_eq!(
        catalogue.contains_native_reference(&fixture.native, &fixture.intent, &reference),
        Ok(published)
    );
    let value = catalogue
        .with_native_conversation(
            &fixture.native,
            &fixture.intent,
            &reference,
            |conversation| {
                let expected = crate::integration_evidence::client_conversation::derive(
                    conversation.local_identity(),
                    conversation.peer_identity(),
                )
                .unwrap();
                assert_eq!(conversation.conversation_id(), expected);
                conversation.peer_identity().to_bytes()
            },
        )
        .unwrap();
    assert_eq!(value, if published { name.peer } else { None });
}

fn publish_catalogue(catalogue: &mut NativeProfileCatalogueV1, fixture: &mut Fixture) {
    catalogue
        .record_core_completion(&mut fixture.core, &fixture.native, &fixture.intent)
        .unwrap();
    completed(
        &mut fixture.core,
        &mut fixture.client,
        4,
        CommandKindV1::ListConversations,
        ViewKindV1::ConversationList,
    );
    consume_catalogue(fixture);
}

fn consume_catalogue(fixture: &mut Fixture) {
    assert_eq!(
        fixture.client.consume_view(4),
        Ok(ViewControlResultV1::Queued)
    );
    assert!(matches!(
        event(&mut fixture.core, &mut fixture.client),
        PeerRequestEventV1::View(PeerViewEventV1::Available {
            request_number: 4,
            kind: ViewKindV1::ConversationList,
        })
    ));
}

fn release_lookup_name(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    name: &LookupName,
) {
    assert_eq!(
        client.release_resource(&name.reference()),
        Ok(ProtocolQueueResultV1::Queued)
    );
    let mut receipt = false;
    let mut invalidation = false;
    while !receipt || !invalidation {
        match event(core, client) {
            PeerRequestEventV1::ResourceReleaseReceipt {
                disposition: ControlDispositionV1::Applied,
                resource_kind,
                ..
            } => {
                assert!(!receipt);
                assert_eq!(resource_kind, name.kind);
                receipt = true;
            }
            PeerRequestEventV1::View(PeerViewEventV1::Invalidated { .. }) => {
                assert!(!invalidation);
                invalidation = true;
            }
            _ => panic!("unexpected resource release event"),
        }
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn published_native_lookup_keeps_exact_descriptors_and_cursor_across_ack_and_partial_release()
{
    let _serial = PROFILE_TEST.lock().unwrap();
    for count in [1, 2] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut fixture = Fixture::new(&local, &registry);
        let mut catalogue = populated(&mut fixture, count);
        let names = lookup_names(&mut catalogue, &fixture);
        assert_eq!(names.len(), 2);
        assert_eq!(
            names.last().unwrap().kind == ReferenceKindV1::Cursor,
            count == 1
        );
        let unknown = LookupName {
            kind: ReferenceKindV1::Conversation,
            name: [0xe9; 16],
            peer: None,
        };
        let wrong_kind = LookupName {
            kind: ReferenceKindV1::Profile,
            name: names[0].name,
            peer: None,
        };
        for name in names.iter().chain([&unknown, &wrong_kind]) {
            assert_lookup(&mut catalogue, &fixture, name, false);
        }
        catalogue
            .record_core_completion(&mut fixture.core, &fixture.native, &fixture.intent)
            .unwrap();
        completed(
            &mut fixture.core,
            &mut fixture.client,
            4,
            CommandKindV1::ListConversations,
            ViewKindV1::ConversationList,
        );
        for name in &names {
            assert_lookup(&mut catalogue, &fixture, name, false);
        }
        consume_catalogue(&mut fixture);
        ack(&mut fixture.core, &mut fixture.client, 4);
        for name in &names {
            assert_lookup(&mut catalogue, &fixture, name, true);
        }
        for name in [&unknown, &wrong_kind] {
            assert_lookup(&mut catalogue, &fixture, name, false);
        }
        if count == 1 {
            // Capacity refusal must leave the recognized cursor inert and live:
            // one published conversation plus 32 reserved names exceeds the cap.
            queue(
                &mut fixture.core,
                &mut fixture.client,
                5,
                UntrustedCommandV1::ListConversations {
                    count: 32,
                    cursor: Some(names[1].reference()),
                },
            );
            assert!(matches!(
                event(&mut fixture.core, &mut fixture.client),
                PeerRequestEventV1::Rejected {
                    request_number: 5,
                    refusal: wobbegong_secure_client_contract::response::RefusalV1::Limit,
                    ..
                }
            ));
            assert_lookup(&mut catalogue, &fixture, &names[1], true);
        }
        release_lookup_name(&mut fixture.core, &mut fixture.client, &names[0]);
        assert_lookup(&mut catalogue, &fixture, &names[0], false);
        assert_lookup(&mut catalogue, &fixture, &names[1], true);
        release_lookup_name(&mut fixture.core, &mut fixture.client, &names[1]);
        bounded(|| {
            fixture.core.poll_once().unwrap();
            !catalogue.is_core_current().unwrap()
        });
        fixture.replies.assert_empty();
        drop(catalogue);
        fixture.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn published_native_lookup_rechecks_exact_release_and_scope_after_preparation() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for loss in 0..5 {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut fixture = Fixture::new(&local, &registry);
        let mut catalogue = populated(&mut fixture, 2);
        let names = lookup_names(&mut catalogue, &fixture);
        publish_catalogue(&mut catalogue, &mut fixture);
        let calls = std::cell::Cell::new(0);
        let drops = Rc::new(std::cell::Cell::new(0));
        let result = catalogue.with_native_conversation(
            &fixture.native,
            &fixture.intent,
            &names[0].reference(),
            |_| {
                calls.set(calls.get() + 1);
                match loss {
                    0 => release_lookup_name(&mut fixture.core, &mut fixture.client, &names[0]),
                    1 => fixture.core.close(),
                    2 => {
                        fixture
                            .native
                            .controller
                            .as_ref()
                            .unwrap()
                            .lock_source
                            .upgrade()
                            .unwrap()
                            .send_modify(|value| {
                                value.revision += 1;
                                value.value = NativeLifecycleObservationV1::SessionLocked;
                            });
                    }
                    3 => fixture.pool.close(),
                    4 => fixture.replies.advance_epoch(),
                    _ => unreachable!(),
                }
                PreparedDrop(Rc::clone(&drops))
            },
        );
        assert!(result.is_err());
        assert_eq!(calls.get(), 1);
        assert_eq!(drops.get(), 1);
        assert!(
            catalogue
                .with_native_conversation(
                    &fixture.native,
                    &fixture.intent,
                    &names[1].reference(),
                    |_| {
                        panic!("retired descriptor lookup restarted");
                    }
                )
                .is_err()
        );
        assert!(fixture.core.poll_once().is_err());
        fixture.replies.assert_empty();
        drop(catalogue);
        fixture.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn published_native_lookup_original_native_expiry_prevents_callback_without_core_polling() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for cursor in [false, true] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut fixture = Fixture::new(&local, &registry);
        let mut catalogue = populated(&mut fixture, 1);
        let names = lookup_names(&mut catalogue, &fixture);
        publish_catalogue(&mut catalogue, &mut fixture);
        assert_lookup(&mut catalogue, &fixture, &names[usize::from(cursor)], true);
        tokio::time::advance(Duration::from_secs(21)).await;
        assert!(fixture.intent.check_current().is_ok());
        assert!(
            catalogue
                .contains_native_reference(
                    &fixture.native,
                    &fixture.intent,
                    &names[usize::from(cursor)].reference()
                )
                .is_err()
        );
        assert!(
            catalogue
                .with_native_conversation(
                    &fixture.native,
                    &fixture.intent,
                    &names[0].reference(),
                    |_| {
                        panic!("expired native descriptor entered callback");
                    }
                )
                .is_err()
        );
        assert!(fixture.core.poll_once().is_err());
        drop(catalogue);
        fixture.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn published_native_lookup_unwind_does_not_restore_retained_resources() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut fixture = Fixture::new(&local, &registry);
    let mut catalogue = populated(&mut fixture, 2);
    let names = lookup_names(&mut catalogue, &fixture);
    publish_catalogue(&mut catalogue, &mut fixture);
    let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = catalogue.with_native_conversation(
            &fixture.native,
            &fixture.intent,
            &names[0].reference(),
            |_| -> () {
                panic!("fixed lookup preparation unwind");
            },
        );
    }));
    assert!(unwind.is_err());
    assert!(
        catalogue
            .contains_native_reference(&fixture.native, &fixture.intent, &names[1].reference())
            .is_err()
    );
    assert!(fixture.core.poll_once().is_err());
    drop(catalogue);
    fixture.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn published_native_lookup_foreign_owner_cannot_reuse_matching_unlocked_status() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(
        &files,
        &[
            (0, "one.db", ProfileSlotIntentV1::OpenExisting),
            (1, "two.db", ProfileSlotIntentV1::OpenExisting),
        ],
    );
    let local = LocalSet::new();
    let mut fixture = Fixture::new(&local, &registry);
    let mut catalogue = populated(&mut fixture, 2);
    let names = lookup_names(&mut catalogue, &fixture);
    publish_catalogue(&mut catalogue, &mut fixture);
    assert_lookup(&mut catalogue, &fixture, &names[0], true);
    let (mut other, _source) = NativeProfileLifecycleV1::prepare(
        &local,
        Duration::from_secs(60),
        registry.attach().unwrap(),
        ProfileSlotV1::Two,
    )
    .unwrap();
    let mut replies = Manual::new(&local);
    replies.replace_io(other.controller.as_mut().unwrap());
    assert_eq!(other.state(), FirstDeviceUnlockStateV1::Unlocked);
    assert!(
        catalogue
            .contains_native_reference(&other, &fixture.intent, &names[0].reference())
            .is_err()
    );
    assert!(
        catalogue
            .with_native_conversation(
                &fixture.native,
                &fixture.intent,
                &names[0].reference(),
                |_| {
                    panic!("owner substitution restored a descriptor");
                }
            )
            .is_err()
    );
    assert!(fixture.core.poll_once().is_err());
    replies.assert_empty();
    fixture.replies.assert_empty();
    other.begin_cleanup();
    replies.finish(&local).await;
    local
        .run_until(other.wait_for_cleanup(Duration::from_secs(1)))
        .await
        .unwrap();
    local.run_until(other.detach()).await.unwrap();
    drop(catalogue);
    fixture.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn actual_core_read_keeps_original_deadline_and_only_returns_unpublished_data() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for count in [1, 32] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut fixture = Fixture::new(&local, &registry);
        let work = fixture.work(count);
        let ceiling = Instant::now() + work.remaining().unwrap();
        let mut read =
            NativeProfileCatalogueReadV1::prepare(&fixture.native, &fixture.intent, work).unwrap();
        assert_eq!(
            format!("{read:?}"),
            "NativeProfileCatalogueReadV1([redacted])"
        );
        fixture.replies.assert_empty();
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(poll(&mut read, &fixture).is_pending());
        let deadline = fixture.replies.respond_before(ceiling);
        assert!(deadline < Instant::now() + Duration::from_secs(30));
        let Poll::Ready(Ok(page)) = poll(&mut read, &fixture) else {
            panic!("expected fixed page");
        };
        let mut resources = read.finish(page).unwrap();
        assert_eq!(
            resources.with_native_view(&fixture.native, &fixture.intent, |view| matches!(view,
            UntrustedViewV1::ConversationList { entries, cursor: None } if entries.is_empty())),
            Ok(true)
        );
        assert!(matches!(poll(&mut read, &fixture), Poll::Ready(Err(_))));
        fixture.replies.assert_empty();
        // No successful terminal or view was sent for request 4.
        for _ in 0..8 {
            fixture.core.poll_once().unwrap();
            assert!(
                fixture
                    .client
                    .with_next_event(|event| event)
                    .unwrap()
                    .is_none()
            );
        }
        resources.refuse_unavailable().unwrap();
        assert!(matches!(
            event(&mut fixture.core, &mut fixture.client),
            PeerRequestEventV1::Terminal {
                request_number: 4,
                completion: CompletionV1::Refused,
                ..
            }
        ));
        assert_eq!(
            fixture.client.consume_view(4),
            Ok(ViewControlResultV1::NoView)
        );
        drop(read);
        fixture.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn cancelled_core_or_unlock_withholds_pending_and_buffered_native_page_without_worker_progress()
 {
    let _serial = PROFILE_TEST.lock().unwrap();
    for buffered in [false, true] {
        for close_core in [false, true] {
            let files = Files::new();
            let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
            let local = LocalSet::new();
            let mut fixture = Fixture::new(&local, &registry);
            let work = fixture.work(1);
            let ceiling = Instant::now() + work.remaining().unwrap();
            let mut read =
                NativeProfileCatalogueReadV1::prepare(&fixture.native, &fixture.intent, work)
                    .unwrap();
            assert!(poll(&mut read, &fixture).is_pending());
            if buffered {
                fixture.replies.respond_before(ceiling);
            }
            if close_core {
                fixture.core.close();
            } else {
                fixture.intent.cancel();
            }
            assert!(matches!(poll(&mut read, &fixture), Poll::Ready(Err(_))));
            drop(read);
            if !buffered {
                fixture.replies.assert_cancelled();
            }
            fixture.finish(&local).await;
        }
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn dropping_native_read_never_enqueues_or_retains_a_live_reply_receiver() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for queued in [false, true] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut fixture = Fixture::new(&local, &registry);
        let work = fixture.work(1);
        let mut read =
            NativeProfileCatalogueReadV1::prepare(&fixture.native, &fixture.intent, work).unwrap();
        if queued {
            assert!(poll(&mut read, &fixture).is_pending());
        }
        drop(read);
        if queued {
            fixture.replies.assert_cancelled();
        } else {
            fixture.replies.assert_empty();
        }
        assert!(
            fixture.core.poll_once().is_err(),
            "unfinished work must be abandoned"
        );
        fixture.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_owner_substitution_is_rejected_before_enqueue_and_after_buffering() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for buffered in [false, true] {
        let files = Files::new();
        let registry = registry(
            &files,
            &[
                (0, "one.db", ProfileSlotIntentV1::OpenExisting),
                (1, "two.db", ProfileSlotIntentV1::OpenExisting),
            ],
        );
        let local = LocalSet::new();
        let mut fixture = Fixture::new(&local, &registry);
        let (mut other, _source) = NativeProfileLifecycleV1::prepare(
            &local,
            Duration::from_secs(60),
            registry.attach().unwrap(),
            ProfileSlotV1::Two,
        )
        .unwrap();
        let mut other_replies = Manual::new(&local);
        other_replies.replace_io(other.controller.as_mut().unwrap());
        let work = fixture.work(1);
        let ceiling = Instant::now() + work.remaining().unwrap();
        if buffered {
            let mut read =
                NativeProfileCatalogueReadV1::prepare(&fixture.native, &fixture.intent, work)
                    .unwrap();
            assert!(poll(&mut read, &fixture).is_pending());
            fixture.replies.respond_before(ceiling);
            assert!(matches!(
                read.poll_native(
                    &mut Context::from_waker(Waker::noop()),
                    &other,
                    &fixture.intent
                ),
                Poll::Ready(Err(_))
            ));
            drop(read);
        } else {
            assert!(NativeProfileCatalogueReadV1::prepare(&other, &fixture.intent, work).is_err());
            fixture.replies.assert_empty();
        }
        other_replies.assert_empty();
        other.begin_cleanup();
        other_replies.finish(&local).await;
        local
            .run_until(other.wait_for_cleanup(Duration::from_secs(1)))
            .await
            .unwrap();
        local.run_until(other.detach()).await.unwrap();
        fixture.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn retained_read_does_not_prevent_selected_cleanup_or_hold_its_native_lease() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut fixture = Fixture::new(&local, &registry);
    let binding = Rc::downgrade(fixture.native.binding.as_ref().unwrap());
    let strong = binding.strong_count();
    let work = fixture.work(1);
    let mut read =
        NativeProfileCatalogueReadV1::prepare(&fixture.native, &fixture.intent, work).unwrap();
    assert_eq!(binding.strong_count(), strong);
    assert!(poll(&mut read, &fixture).is_pending());
    assert_eq!(binding.strong_count(), strong);
    fixture.native.begin_cleanup();
    assert!(matches!(poll(&mut read, &fixture), Poll::Ready(Err(_))));
    fixture.finish(&local).await;
    assert!(binding.upgrade().is_none());
    let mut competitor = registry.attach().unwrap();
    competitor.select(ProfileSlotV1::One).unwrap();
    // The failed operation still exists here, but cannot hold/reopen the lease.
    drop(read);
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn unpolled_expired_native_operation_cannot_start_a_new_timeout() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut fixture = Fixture::new(&local, &registry);
    let work = fixture.work(1);
    let mut read =
        NativeProfileCatalogueReadV1::prepare(&fixture.native, &fixture.intent, work).unwrap();
    tokio::time::advance(Duration::from_secs(31)).await;
    assert!(matches!(poll(&mut read, &fixture), Poll::Ready(Err(_))));
    fixture.replies.assert_empty();
    drop(read);
    fixture.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn consumed_native_reply_keeps_its_original_fences_through_page_binding() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for epoch_loss in [false, true] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut fixture = Fixture::new(&local, &registry);
        let work = fixture.work(1);
        let ceiling = Instant::now() + work.remaining().unwrap();
        let mut read =
            NativeProfileCatalogueReadV1::prepare(&fixture.native, &fixture.intent, work).unwrap();
        assert!(poll(&mut read, &fixture).is_pending());
        fixture.replies.respond_before(ceiling);
        let Poll::Ready(Ok(page)) = poll(&mut read, &fixture) else {
            panic!("expected fixed page");
        };
        if epoch_loss {
            fixture.replies.advance_epoch();
        } else {
            // The original idle bound is 20 seconds; the read cap is almost 30.
            // Neither the core's BOOTTIME nor a native worker is progressed.
            tokio::time::advance(Duration::from_secs(21)).await;
        }
        assert!(fixture.intent.check_current().is_ok());
        assert!(read.finish(page).is_err());
        assert!(matches!(poll(&mut read, &fixture), Poll::Ready(Err(_))));
        drop(read);
        fixture.finish(&local).await;
    }
}

fn retained(fixture: &mut Fixture) -> NativeProfileCatalogueV1 {
    let work = fixture.work(1);
    let ceiling = Instant::now() + work.remaining().unwrap();
    let mut read =
        NativeProfileCatalogueReadV1::prepare(&fixture.native, &fixture.intent, work).unwrap();
    assert!(poll(&mut read, fixture).is_pending());
    fixture.replies.respond_before(ceiling);
    let Poll::Ready(Ok(page)) = poll(&mut read, fixture) else {
        panic!("expected fixed page");
    };
    let mut catalogue = read.finish(page).unwrap();
    assert!(catalogue.with_native_view(&fixture.native, &fixture.intent, |view| matches!(
        view, UntrustedViewV1::ConversationList { entries, cursor: None } if entries.is_empty()
    )).unwrap());
    assert!(matches!(poll(&mut read, fixture), Poll::Ready(Err(_))));
    fixture.replies.assert_empty();
    catalogue
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_catalogue_completion_delivers_guarded_empty_page_and_retires_after_ack() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut fixture = Fixture::new(&local, &registry);
    let mut catalogue = retained(&mut fixture);
    catalogue
        .record_core_completion(&mut fixture.core, &fixture.native, &fixture.intent)
        .unwrap();
    assert!(catalogue.is_core_current().unwrap());
    completed(
        &mut fixture.core,
        &mut fixture.client,
        4,
        CommandKindV1::ListConversations,
        ViewKindV1::ConversationList,
    );
    assert_eq!(
        fixture.client.consume_view(4),
        Ok(ViewControlResultV1::Queued)
    );
    assert!(matches!(
        event(&mut fixture.core, &mut fixture.client),
        PeerRequestEventV1::View(PeerViewEventV1::Available {
            request_number: 4,
            kind: ViewKindV1::ConversationList,
        })
    ));
    assert_eq!(
        fixture
            .client
            .with_peer_view(4, |view| matches!(view,
                UntrustedViewV1::ConversationList { entries, cursor: None } if entries.is_empty()
            ))
            .unwrap(),
        Some(true)
    );
    ack(&mut fixture.core, &mut fixture.client, 4);
    bounded(|| {
        fixture.core.poll_once().unwrap();
        !catalogue.is_core_current().unwrap()
    });
    drop(catalogue);
    fixture.core.poll_once().unwrap();
    assert!(fixture.handoff.is_current().unwrap());
    fixture.replies.assert_empty();
    fixture.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_catalogue_completion_owner_drop_and_epoch_loss_close_core_before_further_output() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for fault in 0..4 {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut fixture = Fixture::new(&local, &registry);
        let mut catalogue = retained(&mut fixture);
        catalogue
            .record_core_completion(&mut fixture.core, &fixture.native, &fixture.intent)
            .unwrap();
        if fault >= 2 {
            completed(
                &mut fixture.core,
                &mut fixture.client,
                4,
                CommandKindV1::ListConversations,
                ViewKindV1::ConversationList,
            );
        }
        if fault % 2 == 0 {
            drop(catalogue);
        } else {
            fixture.replies.advance_epoch();
        }
        // No native worker or replacement read is polled to discover revocation.
        assert!(fixture.core.poll_once().is_err());
        assert!(fixture.core.is_closed());
        fixture.replies.assert_empty();
        fixture.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_catalogue_completion_rejects_repeated_stage_and_original_native_expiry() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for repeated in [false, true] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut fixture = Fixture::new(&local, &registry);
        let mut catalogue = retained(&mut fixture);
        if repeated {
            catalogue
                .record_core_completion(&mut fixture.core, &fixture.native, &fixture.intent)
                .unwrap();
        } else {
            // Paused native clock only; BOOTTIME/core work is not renewed.
            tokio::time::advance(Duration::from_secs(31)).await;
        }
        assert!(
            catalogue
                .record_core_completion(&mut fixture.core, &fixture.native, &fixture.intent)
                .is_err()
        );
        assert!(catalogue.is_core_current().is_err());
        assert!(fixture.core.poll_once().is_err());
        fixture.replies.assert_empty();
        drop(catalogue);
        fixture.finish(&local).await;
    }
}

// Separate raw transport probes. These bytes are synthetic and never claimed
// to be an authorized catalogue view, successful core terminal or publication.
struct OutputPair {
    core: Box<LinuxPipeOwnerV1>,
    gui: Box<LinuxPipeOwnerV1>,
    witness: rustix::fd::OwnedFd,
}

impl OutputPair {
    fn new() -> Self {
        let (core, gui, _) = IssuedTlsMaterialV1::new().unwrap().into_parts();
        let pipe = || pipe_with(PipeFlags::NONBLOCK | PipeFlags::CLOEXEC).unwrap();
        let (ci, go) = pipe();
        let (gi, co) = pipe();
        let (di, gdo) = pipe();
        let (gdi, d_o) = pipe();
        assert_eq!(rustix::pipe::fcntl_setpipe_size(&d_o, 4096), Ok(4096));
        // Test-only read alias witnesses actual wire bytes without driving peer
        // TLS or the native worker after revocation. Never a production API.
        let witness = rustix::io::fcntl_dupfd_cloexec(&gdi, 3).unwrap();
        let mut pair = Self {
            core: Box::new(
                LinuxPipeOwnerV1::core(
                    core,
                    ATTACHMENT,
                    LinuxPipeDescriptorsV1::new(ci, co, di, d_o).unwrap(),
                )
                .unwrap(),
            ),
            gui: Box::new(
                LinuxPipeOwnerV1::gui(
                    gui,
                    ATTACHMENT,
                    LinuxPipeDescriptorsV1::new(gi, go, gdi, gdo).unwrap(),
                )
                .unwrap(),
            ),
            witness,
        };
        bounded(|| {
            pair.core.poll_once().unwrap();
            pair.gui.poll_once().unwrap();
            pair.core.is_paired().unwrap()
                && pair.gui.is_paired().unwrap()
                && [TlsLaneV1::Control, TlsLaneV1::Data]
                    .into_iter()
                    .all(|lane| {
                        pair.core.is_output_idle(lane).unwrap()
                            && pair.gui.is_output_idle(lane).unwrap()
                    })
        });
        pair
    }

    fn read(&self) -> std::result::Result<usize, rustix::io::Errno> {
        rustix::io::read(&self.witness, &mut [0; 4096])
    }

    fn drive(&mut self, sealed: bool) -> bool {
        if sealed {
            self.core.poll_output_retirement().is_ok()
        } else {
            self.core.poll_once().is_ok()
        }
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_output_constraints_revoke_queued_and_partial_writes_without_worker_progress() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for sealed in [false, true] {
        for loss in 0..8 {
            let files = Files::new();
            let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
            let local = LocalSet::new();
            let mut fixture = Fixture::new(&local, &registry);
            let mut catalogue = Some(retained(&mut fixture));
            let constraint = catalogue
                .as_mut()
                .unwrap()
                .native_output_constraint(&fixture.native, &fixture.intent)
                .unwrap();
            let mut pair = OutputPair::new();
            assert_eq!(
                pair.core
                    .queue_constrained_data(&vec![0xc9; 65_536], constraint),
                Ok(TlsQueueResultV1::Queued)
            );
            if sealed {
                pair.core.begin_output_retirement().unwrap();
            }
            // Even cases revoke before the first write. Odd cases first fill a
            // real 4096-byte pipe, retaining the same constraint across blockage.
            if loss % 2 == 1 {
                assert!(pair.drive(sealed));
                assert!(pair.drive(sealed));
                assert_eq!(pair.read(), Ok(4096));
            }
            assert_eq!(pair.read(), Err(rustix::io::Errno::AGAIN));
            match loss {
                0 => tokio::time::advance(Duration::from_secs(21)).await,
                1 => fixture.replies.advance_epoch(),
                2 => fixture.intent.cancel(),
                3 => fixture.core.close(),
                4 => fixture.native.begin_cleanup(),
                5 => fixture.pool.close(),
                6 => drop(catalogue.take()),
                7 => {
                    let controller = fixture.native.controller.as_ref().unwrap();
                    controller
                        .lock_source
                        .upgrade()
                        .unwrap()
                        .send_modify(|value| {
                            value.revision += 1;
                            value.value = NativeLifecycleObservationV1::SessionLocked;
                        });
                }
                _ => unreachable!(),
            }
            assert!(!pair.drive(sealed));
            assert!(pair.core.is_closed());
            assert_eq!(
                pair.read(),
                Ok(0),
                "output continued after native/core revocation"
            );
            assert!(pair.core.queue_data(&[0xda; 32]).is_err());
            if let Some(mut value) = catalogue.take() {
                // A failed queued constraint retires preparation, not merely
                // that pipe. Another constraint cannot restart this result.
                assert!(
                    value
                        .native_output_constraint(&fixture.native, &fixture.intent)
                        .is_err()
                );
                assert!(
                    value
                        .with_native_view(&fixture.native, &fixture.intent, |_| ())
                        .is_err()
                );
            }
            if loss != 4 {
                fixture.replies.assert_empty();
            }
            drop(pair);
            fixture.finish(&local).await;
        }
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_output_constraint_positive_control_drains_only_synthetic_bytes() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut fixture = Fixture::new(&local, &registry);
    let mut catalogue = retained(&mut fixture);
    let constraint = catalogue
        .native_output_constraint(&fixture.native, &fixture.intent)
        .unwrap();
    let mut pair = OutputPair::new();
    let body = vec![0xeb; 65_536];
    assert_eq!(
        pair.core.queue_constrained_data(&body, constraint),
        Ok(TlsQueueResultV1::Queued)
    );
    let mut received = false;
    bounded(|| {
        pair.core.poll_once().unwrap();
        pair.gui.poll_once().unwrap();
        if let Some(record) = pair.gui.take_application(TlsLaneV1::Data).unwrap() {
            assert!(!received);
            assert_eq!(record.as_bytes(), body);
            received = true;
        }
        received && pair.core.is_output_idle(TlsLaneV1::Data).unwrap()
    });
    fixture.replies.assert_empty();
    for _ in 0..3 {
        fixture.core.poll_once().unwrap();
        assert!(
            fixture
                .client
                .with_next_event(|event| event)
                .unwrap()
                .is_none()
        );
    }
    catalogue.refuse_unavailable().unwrap();
    assert!(matches!(
        event(&mut fixture.core, &mut fixture.client),
        PeerRequestEventV1::Terminal {
            request_number: 4,
            completion: CompletionV1::Refused,
            ..
        }
    ));
    drop(pair);
    fixture.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_output_constraint_charge_outlives_result_but_not_native_lease() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut fixture = Fixture::new(&local, &registry);
    let binding = Rc::downgrade(fixture.native.binding.as_ref().unwrap());
    let count = binding.strong_count();
    let mut catalogue = retained(&mut fixture);
    let constraint = catalogue
        .native_output_constraint(&fixture.native, &fixture.intent)
        .unwrap();
    assert_eq!(binding.strong_count(), count);
    let mut pair = OutputPair::new();
    pair.core
        .queue_constrained_data(&[0xfc; 32], constraint)
        .unwrap();
    drop(catalogue);
    fixture.finish(&local).await;
    assert!(binding.upgrade().is_none());
    let mut competitor = registry.attach().unwrap();
    competitor.select(ProfileSlotV1::One).unwrap();
    assert!(
        StoragePoolV1::new().is_err(),
        "queued restriction lost its memory charge"
    );
    assert!(pair.core.poll_once().is_err());
    assert!(pair.core.is_closed());
    assert_eq!(pair.read(), Ok(0));
    assert!(StoragePoolV1::new().is_ok());
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_output_constraint_foreign_owner_retires_existing_queued_guard() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(
        &files,
        &[
            (0, "one.db", ProfileSlotIntentV1::OpenExisting),
            (1, "two.db", ProfileSlotIntentV1::OpenExisting),
        ],
    );
    let local = LocalSet::new();
    let mut fixture = Fixture::new(&local, &registry);
    let mut catalogue = retained(&mut fixture);
    let constraint = catalogue
        .native_output_constraint(&fixture.native, &fixture.intent)
        .unwrap();
    let mut pair = OutputPair::new();
    pair.core
        .queue_constrained_data(&[0xbd; 32], constraint)
        .unwrap();
    let (mut other, _source) = NativeProfileLifecycleV1::prepare(
        &local,
        Duration::from_secs(60),
        registry.attach().unwrap(),
        ProfileSlotV1::Two,
    )
    .unwrap();
    let mut other_replies = Manual::new(&local);
    other_replies.replace_io(other.controller.as_mut().unwrap());
    assert!(
        catalogue
            .native_output_constraint(&other, &fixture.intent)
            .is_err()
    );
    assert!(
        catalogue
            .native_output_constraint(&fixture.native, &fixture.intent)
            .is_err()
    );
    assert!(pair.core.poll_once().is_err());
    assert!(pair.core.is_closed());
    assert_eq!(pair.read(), Ok(0));
    other_replies.assert_empty();
    other.begin_cleanup();
    other_replies.finish(&local).await;
    local
        .run_until(other.wait_for_cleanup(Duration::from_secs(1)))
        .await
        .unwrap();
    local.run_until(other.detach()).await.unwrap();
    drop((catalogue, pair));
    fixture.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_output_constraint_state_loss_is_sticky_even_if_same_epoch_is_restored() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut fixture = Fixture::new(&local, &registry);
    let original = *fixture.native.controller.as_ref().unwrap().status.borrow();
    let (status, receive) = tokio::sync::watch::channel(original);
    fixture.native.controller.as_mut().unwrap().status = receive;
    let mut catalogue = retained(&mut fixture);
    let constraint = catalogue
        .native_output_constraint(&fixture.native, &fixture.intent)
        .unwrap();
    let sibling = catalogue
        .native_output_constraint(&fixture.native, &fixture.intent)
        .unwrap();
    let mut pair = OutputPair::new();
    let mut sibling_pair = OutputPair::new();
    pair.core
        .queue_constrained_data(&[0xac; 32], constraint)
        .unwrap();
    sibling_pair
        .core
        .queue_constrained_data(&[0xac; 32], sibling)
        .unwrap();
    // Adversarial fixture deliberately violates normal transition ordering:
    // unchanged revision/epoch must not substitute for actual unlocked state.
    status.send_modify(|value| value.state = FirstDeviceUnlockStateV1::Locked);
    assert!(pair.core.poll_once().is_err());
    assert!(pair.core.is_closed());
    assert_eq!(pair.read(), Ok(0));
    status.send_replace(original);
    assert_eq!(fixture.native.state(), FirstDeviceUnlockStateV1::Unlocked);
    assert!(fixture.intent.check_current().is_ok());
    // The already queued sibling must fail before any attempt to prepare a new
    // constraint retires the result/work. Only the shared revocation changed.
    assert!(sibling_pair.core.poll_once().is_err());
    assert!(sibling_pair.core.is_closed());
    assert_eq!(sibling_pair.read(), Ok(0));
    // Restoring the positive facts cannot reset the shared result revocation.
    assert!(
        catalogue
            .native_output_constraint(&fixture.native, &fixture.intent)
            .is_err()
    );
    assert!(
        catalogue
            .with_native_view(&fixture.native, &fixture.intent, |_| ())
            .is_err()
    );
    drop((catalogue, pair, sibling_pair, status));
    fixture.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn returned_result_rechecks_idle_epoch_request_and_facade_without_worker_progress() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for loss in 0..5 {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut fixture = Fixture::new(&local, &registry);
        let mut catalogue = retained(&mut fixture);
        assert_eq!(
            format!("{catalogue:?}"),
            "NativeProfileCatalogueV1([redacted])"
        );
        match loss {
            0 => tokio::time::advance(Duration::from_secs(21)).await,
            1 => fixture.replies.advance_epoch(),
            2 => fixture.intent.cancel(),
            3 => fixture.core.close(),
            4 => fixture.native.begin_cleanup(),
            _ => unreachable!(),
        }
        if loss < 2 {
            // These are native failures while the original core scope survives.
            assert!(fixture.intent.check_current().is_ok());
        }
        for _ in 0..2 {
            assert!(
                catalogue
                    .with_native_view(&fixture.native, &fixture.intent, |_| {
                        panic!("stale result entered preparation");
                    })
                    .is_err()
            );
        }
        assert!(catalogue.refuse_unavailable().is_err());
        if loss == 4 {
            // Cleanup closes the native sender; that is disconnected, not the
            // still-open empty queue required for the other revocation cases.
            assert!(fixture.native.controller.is_none());
        } else {
            fixture.replies.assert_empty();
        }
        fixture.finish(&local).await;
    }
}

struct PreparedDrop(Rc<std::cell::Cell<usize>>);
impl Drop for PreparedDrop {
    fn drop(&mut self) {
        self.0.set(self.0.get() + 1);
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn late_native_or_core_loss_drops_prepared_value_and_irreversibly_retires_result() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for loss in 0..3 {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut fixture = Fixture::new(&local, &registry);
        let mut catalogue = retained(&mut fixture);
        let drops = Rc::new(std::cell::Cell::new(0));
        let calls = std::cell::Cell::new(0);
        let result = catalogue.with_native_view(&fixture.native, &fixture.intent, |_| {
            calls.set(calls.get() + 1);
            match loss {
                0 => fixture.replies.advance_epoch(),
                1 => fixture.core.close(),
                2 => fixture.pool.close(),
                _ => unreachable!(),
            }
            PreparedDrop(Rc::clone(&drops))
        });
        assert!(result.is_err());
        assert_eq!(calls.get(), 1);
        assert_eq!(drops.get(), 1);
        assert!(
            catalogue
                .with_native_view(&fixture.native, &fixture.intent, |_| {
                    panic!("late failure was retried");
                })
                .is_err()
        );
        drop(catalogue);
        fixture.replies.assert_empty();
        fixture.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn preparation_unwind_abandons_result_instead_of_restoring_its_data() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut fixture = Fixture::new(&local, &registry);
    let mut catalogue = retained(&mut fixture);
    let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = catalogue.with_native_view(&fixture.native, &fixture.intent, |_| -> () {
            panic!("fixed preparation unwind");
        });
    }));
    assert!(unwind.is_err());
    assert!(
        catalogue
            .with_native_view(&fixture.native, &fixture.intent, |_| {
                panic!("unwound preparation was restored");
            })
            .is_err()
    );
    assert!(fixture.core.poll_once().is_err());
    drop(catalogue);
    fixture.replies.assert_empty();
    fixture.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn returned_result_rejects_foreign_native_owner_and_cannot_restore_correct_owner() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(
        &files,
        &[
            (0, "one.db", ProfileSlotIntentV1::OpenExisting),
            (1, "two.db", ProfileSlotIntentV1::OpenExisting),
        ],
    );
    let local = LocalSet::new();
    let mut fixture = Fixture::new(&local, &registry);
    let mut catalogue = retained(&mut fixture);
    let (mut other, _source) = NativeProfileLifecycleV1::prepare(
        &local,
        Duration::from_secs(60),
        registry.attach().unwrap(),
        ProfileSlotV1::Two,
    )
    .unwrap();
    let mut other_replies = Manual::new(&local);
    other_replies.replace_io(other.controller.as_mut().unwrap());
    assert!(
        catalogue
            .with_native_view(&other, &fixture.intent, |_| {
                panic!("foreign native owner was accepted");
            })
            .is_err()
    );
    assert!(
        catalogue
            .with_native_view(&fixture.native, &fixture.intent, |_| {
                panic!("owner-substitution failure was retried");
            })
            .is_err()
    );
    other_replies.assert_empty();
    other.begin_cleanup();
    other_replies.finish(&local).await;
    local
        .run_until(other.wait_for_cleanup(Duration::from_secs(1)))
        .await
        .unwrap();
    local.run_until(other.detach()).await.unwrap();
    drop(catalogue);
    fixture.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn returned_result_retains_charge_not_native_lease_until_actual_drop() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut fixture = Fixture::new(&local, &registry);
    let binding = Rc::downgrade(fixture.native.binding.as_ref().unwrap());
    let strong = binding.strong_count();
    let catalogue = retained(&mut fixture);
    assert_eq!(binding.strong_count(), strong);
    fixture.finish(&local).await;
    assert!(binding.upgrade().is_none());
    let mut competitor = registry.attach().unwrap();
    competitor.select(ProfileSlotV1::One).unwrap();
    // Cleanup/reselection succeeds, but cancelled backing remains charged while
    // its actual result owner is held. No new pool can bypass that retained owner.
    assert!(StoragePoolV1::new().is_err());
    drop(catalogue);
    assert!(StoragePoolV1::new().is_ok());
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn returned_result_may_only_refuse_after_native_expiry_while_request_lives() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut fixture = Fixture::new(&local, &registry);
    let catalogue = retained(&mut fixture);
    tokio::time::advance(Duration::from_secs(21)).await;
    assert!(fixture.intent.check_current().is_ok());
    catalogue.refuse_unavailable().unwrap();
    assert!(matches!(
        event(&mut fixture.core, &mut fixture.client),
        PeerRequestEventV1::Terminal {
            request_number: 4,
            completion: CompletionV1::Refused,
            ..
        }
    ));
    assert_eq!(
        fixture.client.consume_view(4),
        Ok(ViewControlResultV1::NoView)
    );
    fixture.replies.assert_empty();
    fixture.finish(&local).await;
}
