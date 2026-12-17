//! Controlled selected-contact owner; requires its existing explicit peer fixture.
use super::*;
#[path = "native_profile_selected_draft_delivery_tests.rs"]
mod delivery;
#[path = "native_profile_selected_draft_send_tests.rs"]
mod send;
use crate::integration_evidence::NativeProfileSelectedDraftReadV1;
use wobbegong_secure_client_session::{CoreMessageDraftHandoffV1, CoreMessageDraftWorkV1};

fn draft_work(
    f: &mut Fixture,
    intake: &mut CoreMessageDraftHandoffV1,
    name: &[u8; 16],
) -> CoreMessageDraftWorkV1 {
    queue(
        &mut f.core,
        &mut f.client,
        10,
        UntrustedCommandV1::PrepareDraft {
            conversation: UntrustedReferenceV1::new(ReferenceKindV1::Conversation, name).unwrap(),
            body: "selected literal é\0 draft",
        },
    );
    accepted(&mut f.core, &mut f.client, 10, CommandKindV1::PrepareDraft);
    let mut work = None;
    bounded(|| {
        f.core.poll_once().unwrap();
        work = intake.take_request().unwrap();
        work.is_some()
    });
    work.unwrap()
}
fn poll_draft(
    r: &mut NativeProfileSelectedDraftReadV1,
    f: &Fixture,
) -> Poll<Result<crate::integration_evidence::NativeProfileSelectedDraftV1>> {
    r.poll_component(
        &mut Context::from_waker(Waker::noop()),
        &f.native,
        &f.intent,
    )
}
fn reply_draft(f: &mut Fixture, p: &Pinned, ceiling: Instant) -> Instant {
    let request = f.replies.take_charged_draft();
    assert!(request.deadline <= ceiling && request.deadline > Instant::now());
    let Command::PrepareChargedClientDraft(query) = request.command else {
        unreachable!()
    };
    let keys = storage_keys();
    let mut session = crate::integration_evidence::NativeFirstDeviceSessionV1::locked();
    session
        .roles
        .unlock(&p.model, p.model.anchor(), Some(&keys))
        .unwrap();
    let draft = crate::integration_evidence::client_message_draft::prepare(
        &p.model,
        p.model.anchor(),
        session.roles.identity_history().unwrap(),
        session.roles.local_device().unwrap(),
        query.request,
        &keys,
    )
    .unwrap();
    assert!(request.reply.send(Ok(Response::ChargedClientDraft(Box::new(
        crate::integration_evidence::first_device::native_custody::lifecycle::draft_queue::DraftResult {
            draft,charge:query.charge,
        }
    )))).is_ok());
    request.deadline
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/model/renderer only"]
async fn selected_draft_retains_exact_result_and_charge_without_publication() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let mut p = pin(&mut f);
    let (selection, selected, name) = publish(&mut f, &mut p);
    let mut intake = f.core.install_message_draft_handoff(&f.handoff).unwrap();
    let work = draft_work(&mut f, &mut intake, &name);
    let ceiling = Instant::now() + work.remaining().unwrap();
    assert!(selected.matches_draft_request(&work).unwrap());
    let mut read = selected
        .prepare_draft_component(&f.native, &f.intent, work)
        .unwrap();
    f.replies.assert_empty();
    assert!(poll_draft(&mut read, &f).is_pending());
    reply_draft(&mut f, &p, ceiling);
    let Poll::Ready(Ok(mut draft)) = poll_draft(&mut read, &f) else {
        panic!("missing draft")
    };
    draft.check_component(&f.native, &f.intent).unwrap();
    draft.refuse_unavailable().unwrap();
    assert!(matches!(
        event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Terminal {
            command: CommandKindV1::PrepareDraft,
            completion: CompletionV1::Refused,
            ..
        }
    ));
    ack(&mut f.core, &mut f.client, 10);
    f.core.close();
    drop((read, intake, selection, selected, p));
    f.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/model/renderer only"]
async fn selected_draft_parent_drop_cannot_be_repaired_by_buffered_native_reply() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let mut p = pin(&mut f);
    let (selection, selected, name) = publish(&mut f, &mut p);
    let mut intake = f.core.install_message_draft_handoff(&f.handoff).unwrap();
    let work = draft_work(&mut f, &mut intake, &name);
    let ceiling = Instant::now() + work.remaining().unwrap();
    let mut read = selected
        .prepare_draft_component(&f.native, &f.intent, work)
        .unwrap();
    assert!(poll_draft(&mut read, &f).is_pending());
    reply_draft(&mut f, &p, ceiling);
    drop(selected);
    assert!(matches!(poll_draft(&mut read, &f), Poll::Ready(Err(_))));
    assert!(matches!(poll_draft(&mut read, &f), Poll::Ready(Err(_))));
    f.core.close();
    drop((read, intake, selection, p));
    f.finish(&local).await;
}
