//! Exact encrypted selection, actual prompt, controlled native replies and portable pin.
//! No actual custody, human verification or checked public child/desktop acceptance.
#[path = "native_profile_conversation_delivery_tests.rs"]
mod delivery;
use super::*;
use crate::integration_evidence::{
    NativeProfileConversationReadV1, NativeProfileConversationV1, client_conversation,
};
use wobbegong_secure_client_session::{
    CoreConversationSelectionHandoffV1, CoreConversationSelectionWorkV1,
};

struct Pinned {
    _comparison_intake: CoreContactComparisonHandoffV1,
    _read: NativeProfileContactReadV1,
    _comparison: NativeProfileContactComparisonV1,
    _confirmation: CoreContactConfirmationHandoffV1,
    owner: NativeProfileContactPromptV1,
    model: RepositoryContractModel,
}

#[test]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/model/renderer only"]
fn selected_conversation_owner_brackets_reject_foreign_unlock_and_original_loss() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for loss in 0..5 {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap()
            .block_on(async {
                let files = Files::new();
                let registry = registry(
                    &files,
                    &[
                        (0, "one.db", ProfileSlotIntentV1::OpenExisting),
                        (1, "two.db", ProfileSlotIntentV1::OpenExisting),
                    ],
                );
                let local = LocalSet::new();
                let mut f = Fixture::for_slot(&local, &registry, ProfileSlotV1::One);
                let mut foreign =
                    Fixture::in_pool(&local, &registry, ProfileSlotV1::Two, f.pool.clone());
                let mut p = pin(&mut f);
                let (intake, work, name) = select(&mut f, &mut p);
                let read = NativeProfileConversationReadV1::prepare(
                    &mut p.owner,
                    &f.native,
                    &f.intent,
                    work,
                )
                .unwrap();
                read.check_resource_owner_for_test(&f.intent).unwrap();
                match loss {
                    0 => (),
                    1 => p.owner.cancel(),
                    2 => f.replies.advance_epoch(),
                    3 => release_source(&mut f, &name),
                    4 => tokio::time::advance(Duration::from_secs(31)).await,
                    _ => unreachable!(),
                }
                let intent = if loss == 0 {
                    &foreign.intent
                } else {
                    &f.intent
                };
                assert!(read.check_resource_owner_for_test(intent).is_err());
                assert!(read.check_resource_owner_for_test(&f.intent).is_err());
                f.core.close();
                foreign.core.close();
                drop((read, intake, p));
                f.finish(&local).await;
                foreign.finish(&local).await;
                assert!(StoragePoolV1::new().is_ok());
            });
    }
}
fn pin(f: &mut Fixture) -> Pinned {
    let (intake, mut read, ceiling, _) = read(f);
    assert!(poll(&mut read, f).is_pending());
    let mut model = f.replies.respond_contact_commit_before(ceiling);
    let Poll::Ready(Ok(data)) = poll(&mut read, f) else {
        panic!("missing comparison");
    };
    let mut result = read.finish(data).unwrap();
    let (confirmation, mut owner) = prepared(f, &intake, &mut result);
    owner
        .start_component(&f.native, &f.intent, &desktop(), peer())
        .unwrap();
    finish(f, &mut owner);
    ack(&mut f.core, &mut f.client, 7);
    owner
        .begin_output_retirement_component(&mut f.core, &f.native, &f.intent)
        .unwrap();
    drain(f, &mut owner);
    owner
        .begin_retired_commit_component(&f.native, &f.intent, renderer())
        .unwrap();
    assert!(poll_commit(&mut owner, f).is_pending());
    let request = f.replies.take_confirmed_contact();
    assert!(request.deadline <= ceiling);
    let Command::ConfirmContact(confirmed) = request.command else {
        unreachable!();
    };
    let outcome = model_pin(&confirmed, &mut model);
    assert!(outcome.contract_commit().is_some());
    assert!(
        request
            .reply
            .send(Ok(Response::PinnedContact(outcome)))
            .is_ok()
    );
    assert!(matches!(poll_commit(&mut owner, f), Poll::Ready(Ok(()))));
    drop(confirmed);
    Pinned {
        _comparison_intake: intake,
        _read: read,
        _comparison: result,
        _confirmation: confirmation,
        owner,
        model,
    }
}
fn select(
    f: &mut Fixture,
    p: &mut Pinned,
) -> (
    CoreConversationSelectionHandoffV1,
    CoreConversationSelectionWorkV1,
    [u8; 16],
) {
    p.owner
        .record_core_completion(&mut f.core, &f.native, &f.intent)
        .unwrap();
    let mut intake = p
        .owner
        .install_selection_component(&mut f.core, &f.native, &f.intent)
        .unwrap();
    ready(f);
    let name = delivered(f, ApplicationDispositionV1::Applied);
    queue(
        &mut f.core,
        &mut f.client,
        9,
        UntrustedCommandV1::SelectConversation {
            contact: UntrustedReferenceV1::new(ReferenceKindV1::Contact, &name).unwrap(),
        },
    );
    accepted(
        &mut f.core,
        &mut f.client,
        9,
        CommandKindV1::SelectConversation,
    );
    let mut work = None;
    bounded(|| {
        f.core.poll_once().unwrap();
        work = intake.take_request().unwrap();
        work.is_some()
    });
    (intake, work.unwrap(), name)
}
fn poll_selected(
    read: &mut NativeProfileConversationReadV1,
    f: &Fixture,
) -> Poll<Result<NativeProfileConversationV1>> {
    read.poll_component(
        &mut Context::from_waker(Waker::noop()),
        &f.native,
        &f.intent,
    )
}
fn respond(f: &mut Fixture, p: &Pinned, ceiling: Instant) {
    respond_changed(f, p, ceiling, 0);
}
fn respond_changed(f: &mut Fixture, p: &Pinned, ceiling: Instant, changed: u8) {
    let request = f.replies.take_selected_conversation();
    assert!(request.deadline <= ceiling && request.deadline > Instant::now());
    let Command::ResolveClientConversation(peer) = request.command else {
        unreachable!();
    };
    assert_eq!(
        peer.identity_root(),
        identity_fixture(61, 62, 63, 71, [81; 32])
            .manifest
            .identity_root()
    );
    let keys = storage_keys();
    let mut session = crate::integration_evidence::NativeFirstDeviceSessionV1::locked();
    session
        .roles
        .unlock(&p.model, p.model.anchor(), Some(&keys))
        .unwrap();
    let mut result = client_conversation::resolve(
        &p.model,
        p.model.anchor(),
        session.roles.identity_history().unwrap(),
        session.roles.local_device().unwrap(),
        peer,
        &keys,
    )
    .unwrap();
    // Corrupt only controlled reply provenance after an actual authenticated
    // portable resolution. No caller can reach this test-only substitution.
    let other = identity_fixture(21, 22, 23, 31, [41; 32])
        .manifest
        .identity_root();
    match changed {
        0 => (),
        1 => result.binding.local = other,
        2 => result.binding.peer = other,
        3 => result.binding.conversation = crate::ConversationId::from_bytes([0x97; 32]),
        _ => panic!("invalid corruption case"),
    }
    if matches!(changed, 1 | 2) {
        result.binding.conversation =
            client_conversation::derive(result.binding.local, result.binding.peer).unwrap();
    }
    assert!(
        request
            .reply
            .send(Ok(Response::ClientConversation(Box::new(result))))
            .is_ok()
    );
}
fn release_source(f: &mut Fixture, name: &[u8; 16]) {
    f.client
        .release_resource(&UntrustedReferenceV1::new(ReferenceKindV1::Contact, name).unwrap())
        .unwrap();
    let mut receipt = false;
    let mut invalidated = false;
    bounded(|| {
        match event(&mut f.core, &mut f.client) {
            PeerRequestEventV1::ResourceReleaseReceipt {
                disposition: ControlDispositionV1::Applied,
                ..
            } => receipt = true,
            PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
                terminal: false, ..
            }) => invalidated = true,
            PeerRequestEventV1::Terminal {
                request_number: 9,
                command: CommandKindV1::SelectConversation,
                completion: CompletionV1::Refused,
                ..
            } => (),
            other => panic!("unexpected release event: {other:?}"),
        }
        receipt && invalidated
    });
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/model/renderer only"]
async fn selected_resolution_retains_actual_pin_and_refuses_repoll_or_late_native_use() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let mut p = pin(&mut f);
    let (intake, work, _) = select(&mut f, &mut p);
    let ceiling = Instant::now() + work.remaining().unwrap();
    let mut read =
        NativeProfileConversationReadV1::prepare(&mut p.owner, &f.native, &f.intent, work).unwrap();
    f.replies.assert_empty();
    assert!(poll_selected(&mut read, &f).is_pending());
    respond(&mut f, &p, ceiling);
    let Poll::Ready(Ok(result)) = poll_selected(&mut read, &f) else {
        panic!("missing actual resolved descriptor");
    };
    result.check_component(&f.native, &f.intent).unwrap();
    assert!(matches!(poll_selected(&mut read, &f), Poll::Ready(Err(_))));
    result.check_component(&f.native, &f.intent).unwrap();
    f.replies.advance_epoch();
    assert!(result.check_component(&f.native, &f.intent).is_err());
    assert!(result.check_component(&f.native, &f.intent).is_err());
    f.replies.assert_empty();
    f.core.close();
    drop((result, read, intake, p));
    f.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/model/renderer only"]
async fn selected_resolution_source_release_revokes_unpolled_pending_buffered_and_retained_data() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for stage in 0..4 {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let mut p = pin(&mut f);
        let (intake, work, name) = select(&mut f, &mut p);
        let ceiling = Instant::now() + work.remaining().unwrap();
        let mut read =
            NativeProfileConversationReadV1::prepare(&mut p.owner, &f.native, &f.intent, work)
                .unwrap();
        if stage > 0 {
            assert!(poll_selected(&mut read, &f).is_pending());
        }
        if stage > 1 {
            respond(&mut f, &p, ceiling);
        }
        let retained = if stage == 3 {
            let Poll::Ready(Ok(result)) = poll_selected(&mut read, &f) else {
                panic!("missing descriptor");
            };
            Some(result)
        } else {
            None
        };
        release_source(&mut f, &name);
        assert!(!intake.is_current().unwrap());
        if let Some(result) = &retained {
            assert!(result.check_component(&f.native, &f.intent).is_err());
        } else {
            assert!(matches!(poll_selected(&mut read, &f), Poll::Ready(Err(_))));
        }
        if stage == 1 {
            assert!(f.replies.take_selected_conversation().reply.is_closed());
        }
        f.replies.assert_empty();
        f.core.close();
        drop((retained, read, intake, p));
        f.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/model/renderer only"]
async fn selected_resolution_rejects_foreign_native_owner_before_enqueue() {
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
    let mut a = Fixture::new(&local, &registry);
    let mut b = Fixture::in_pool(&local, &registry, ProfileSlotV1::Two, a.pool.clone());
    let mut p = pin(&mut a);
    let (intake, work, _) = select(&mut a, &mut p);
    assert!(
        NativeProfileConversationReadV1::prepare(&mut p.owner, &b.native, &a.intent, work).is_err()
    );
    a.replies.assert_empty();
    b.replies.assert_empty();
    assert!(a.core.poll_once().is_err());
    a.core.close();
    b.core.close();
    drop((intake, p));
    a.finish(&local).await;
    b.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/model/renderer only"]
async fn selected_resolution_rejects_other_local_peer_or_conversation_binding() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for changed in 1..=3 {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let mut p = pin(&mut f);
        let (intake, work, _) = select(&mut f, &mut p);
        let ceiling = Instant::now() + work.remaining().unwrap();
        let mut read =
            NativeProfileConversationReadV1::prepare(&mut p.owner, &f.native, &f.intent, work)
                .unwrap();
        assert!(poll_selected(&mut read, &f).is_pending());
        respond_changed(&mut f, &p, ceiling, changed);
        assert!(matches!(poll_selected(&mut read, &f), Poll::Ready(Err(_))));
        assert!(f.core.poll_once().is_err());
        f.replies.assert_empty();
        f.core.close();
        drop((read, intake, p));
        f.finish(&local).await;
    }
}
