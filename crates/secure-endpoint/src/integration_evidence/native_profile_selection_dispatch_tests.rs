//! Actual shared job/selection ownership with controlled native/model replies.
//! Does not execute the public child/desktop dispatcher or establish acceptance.
use super::*;
#[path = "native_profile_selected_draft_dispatch_tests.rs"]
mod draft_dispatch;
use crate::integration_evidence::first_device::native_custody::lifecycle::contact_supervision::ContactOwner;

struct Inputs {
    model: RepositoryContractModel,
    _held: (
        CoreContactComparisonHandoffV1,
        NativeProfileContactReadV1,
        NativeProfileContactComparisonV1,
        CoreContactConfirmationHandoffV1,
    ),
}
fn staged(f: &mut Fixture) -> (ContactOwner, Inputs, [u8; 16]) {
    let mut p = pin(f);
    seed(&mut p);
    p.owner
        .record_core_completion(&mut f.core, &f.native, &f.intent)
        .unwrap();
    let Pinned {
        owner,
        model,
        _comparison_intake: comparison_intake,
        _read: read,
        _comparison: comparison,
        _confirmation: confirmation,
    } = p;
    let supervisor = ContactOwner::default();
    supervisor
        .retain_recorded_component(owner, &mut f.core, &f.native, &f.intent)
        .unwrap();
    ready(f);
    let contact = delivered(f, ApplicationDispositionV1::Applied);
    (
        supervisor,
        Inputs {
            model,
            _held: (comparison_intake, read, comparison, confirmation),
        },
        contact,
    )
}
fn begin_selection(f: &mut Fixture, owner: &ContactOwner, contact: &[u8; 16]) {
    queue(
        &mut f.core,
        &mut f.client,
        9,
        UntrustedCommandV1::SelectConversation {
            contact: UntrustedReferenceV1::new(ReferenceKindV1::Contact, contact).unwrap(),
        },
    );
    accepted(
        &mut f.core,
        &mut f.client,
        9,
        CommandKindV1::SelectConversation,
    );
    bounded(|| {
        f.core.poll_once().unwrap();
        owner
            .advance_selection_component(
                &mut Context::from_waker(Waker::noop()),
                &mut f.core,
                &f.native,
                &f.intent,
            )
            .unwrap()
    });
    assert!(!owner.has_selection().unwrap());
}
fn reply_selection(f: &mut Fixture, inputs: &Inputs) {
    let request = f.replies.take_selected_conversation();
    assert!(
        request.deadline > Instant::now()
            && request.deadline <= Instant::now() + Duration::from_secs(30)
    );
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
        .unlock(&inputs.model, inputs.model.anchor(), Some(&keys))
        .unwrap();
    let result = client_conversation::resolve(
        &inputs.model,
        inputs.model.anchor(),
        session.roles.identity_history().unwrap(),
        session.roles.local_device().unwrap(),
        peer,
        &keys,
    )
    .unwrap();
    assert!(
        request
            .reply
            .send(Ok(Response::ClientConversation(Box::new(result))))
            .is_ok()
    );
}
fn finish_selection(
    f: &mut Fixture,
    owner: &ContactOwner,
    inputs: &Inputs,
    contact: &[u8; 16],
) -> [u8; 16] {
    begin_selection(f, owner, contact);
    reply_selection(f, inputs);
    assert!(
        !owner
            .advance_selection_component(
                &mut Context::from_waker(Waker::noop()),
                &mut f.core,
                &f.native,
                &f.intent
            )
            .unwrap()
    );
    assert!(owner.has_selection().unwrap());
    selected_ready(f);
    let name = selected_delivery(f, contact);
    ack(&mut f.core, &mut f.client, 9);
    name
}
fn reply_page(f: &mut Fixture, inputs: &Inputs) {
    let request = f.replies.take_selected_messages();
    assert!(
        request.deadline > Instant::now()
            && request.deadline <= Instant::now() + Duration::from_secs(30)
    );
    let Command::ReadMessagePage(query) = request.command else {
        unreachable!();
    };
    let keys = storage_keys();
    let mut session = crate::integration_evidence::NativeFirstDeviceSessionV1::locked();
    session
        .roles
        .unlock(&inputs.model, inputs.model.anchor(), Some(&keys))
        .unwrap();
    let page = crate::integration_evidence::message_page::read(
        &inputs.model,
        inputs.model.anchor(),
        session.roles.identity_history().unwrap(),
        session.roles.local_device().unwrap(),
        &query,
        &keys,
    )
    .unwrap();
    assert!(
        request
            .reply
            .send(Ok(Response::MessagePage(Box::new(page))))
            .is_ok()
    );
}
fn cleanup(owner: &ContactOwner) {
    owner.begin_cleanup();
    let deadline = RealInstant::now() + RealDuration::from_secs(5);
    while !owner.poll_cleanup() {
        assert!(RealInstant::now() < deadline);
        std::thread::sleep(RealDuration::from_millis(1));
    }
    assert!(!owner.has_job());
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/model/renderer only"]
async fn selected_dispatch_retains_exact_original_job_through_message_and_ordered_disposal() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let (supervisor, inputs, contact) = staged(&mut f);
    let driver = supervisor.clone();
    let name = finish_selection(&mut f, &driver, &inputs, &contact);
    assert!(supervisor.take_collected_component().unwrap().is_none());
    let mut intake = f.core.install_message_page_handoff(&f.handoff).unwrap();
    let accepted = work(&mut f, &mut intake, &name, None, 64, 10);
    assert!(driver.matches_message(&accepted).unwrap());
    let mut read = driver
        .begin_selected_message_component(&f.native, &f.intent, accepted)
        .unwrap();
    drop(driver);
    assert!(poll_messages(&mut read, &f).is_pending());
    reply_page(&mut f, &inputs);
    let Poll::Ready(Ok(mut page)) = poll_messages(&mut read, &f) else {
        panic!("missing selected page");
    };
    page.record_core_completion(&mut f.core, &f.native, &f.intent)
        .unwrap();
    assert!(consume(&mut f, &name, 10, 2, false).is_none());
    ack(&mut f.core, &mut f.client, 10);
    bounded(|| {
        f.core.poll_once().unwrap();
        !page.is_core_current().unwrap()
    });
    drop((page, read));
    release_selected(&mut f, &name);
    bounded(|| {
        f.core.poll_once().unwrap();
        supervisor.collect_selection().unwrap();
        !supervisor.has_selection().unwrap()
    });
    assert!(supervisor.has_job());
    ack(&mut f.core, &mut f.client, 8);
    release_source(&mut f, &contact);
    let mut finished = None;
    bounded(|| {
        f.core.poll_once().unwrap();
        finished = supervisor.take_collected_component().unwrap();
        finished.is_some()
    });
    finished
        .unwrap()
        .retire_completed_component(&mut f.core, &f.native, &f.intent)
        .unwrap();
    assert!(!supervisor.has_job());
    assert!(!supervisor.failed());
    f.replies.assert_empty();
    f.core.close();
    drop((inputs, intake, supervisor));
    f.finish(&local).await;
    assert!(StoragePoolV1::new().is_ok());
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/model/renderer only"]
async fn selected_dispatch_cleanup_revokes_buffered_read_and_queued_output_before_job_reaping() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for output in [false, true] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let (supervisor, inputs, contact) = staged(&mut f);
        let driver = supervisor.clone();
        let name = finish_selection(&mut f, &driver, &inputs, &contact);
        let mut intake = f.core.install_message_page_handoff(&f.handoff).unwrap();
        let accepted = work(&mut f, &mut intake, &name, None, 64, 10);
        let mut read = driver
            .begin_selected_message_component(&f.native, &f.intent, accepted)
            .unwrap();
        assert!(poll_messages(&mut read, &f).is_pending());
        reply_page(&mut f, &inputs);
        let mut page = None;
        if output {
            let Poll::Ready(Ok(mut result)) = poll_messages(&mut read, &f) else {
                panic!("missing selected page");
            };
            result
                .record_core_completion(&mut f.core, &f.native, &f.intent)
                .unwrap();
            page = Some(result);
        }
        driver.begin_cleanup();
        drop(driver);
        assert!(supervisor.has_job());
        assert!(supervisor.has_selection().is_err());
        if let Some(page) = &mut page {
            assert!(page.check_component(&f.native, &f.intent).is_err());
        } else {
            assert!(matches!(poll_messages(&mut read, &f), Poll::Ready(Err(_))));
        }
        assert!(f.core.poll_once().is_err());
        f.core.close();
        drop((page, read, intake, inputs));
        f.finish(&local).await;
        assert!(StoragePoolV1::new().is_err());
        cleanup(&supervisor);
        assert!(StoragePoolV1::new().is_ok());
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/model/renderer only"]
async fn selected_dispatch_buffered_resolution_loss_stops_every_shared_driver() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let (supervisor, inputs, contact) = staged(&mut f);
    let driver = supervisor.clone();
    begin_selection(&mut f, &driver, &contact);
    reply_selection(&mut f, &inputs);
    f.replies.advance_epoch();
    assert!(
        driver
            .advance_selection_component(
                &mut Context::from_waker(Waker::noop()),
                &mut f.core,
                &f.native,
                &f.intent
            )
            .is_err()
    );
    assert!(supervisor.failed());
    assert!(supervisor.has_selection().is_err());
    assert!(supervisor.has_job());
    f.core.close();
    drop((driver, inputs));
    f.finish(&local).await;
    cleanup(&supervisor);
    assert!(StoragePoolV1::new().is_ok());
}
