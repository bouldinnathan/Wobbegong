//! Exact shared contact owner through draft recording and consuming disposal.
use super::*;
use crate::integration_evidence::first_device::native_custody::lifecycle::client_content::drafts::{self,Draft,Job};
use wobbegong_secure_client_session::{CoreMessageDraftHandoffV1,CoreMessageDraftWorkV1};

fn draft_work(
    fixture: &mut Fixture,
    intake: &mut CoreMessageDraftHandoffV1,
    name: &[u8; 16],
) -> CoreMessageDraftWorkV1 {
    queue(
        &mut fixture.core,
        &mut fixture.client,
        10,
        UntrustedCommandV1::PrepareDraft {
            conversation: UntrustedReferenceV1::new(ReferenceKindV1::Conversation, name).unwrap(),
            body: "selected ordinary draft",
        },
    );
    accepted(
        &mut fixture.core,
        &mut fixture.client,
        10,
        CommandKindV1::PrepareDraft,
    );
    let mut work = None;
    bounded(|| {
        fixture.core.poll_once().unwrap();
        work = intake.take_request().unwrap();
        work.is_some()
    });
    work.unwrap()
}
fn reply_draft(fixture: &mut Fixture, inputs: &Inputs, ceiling: Instant) {
    let request = fixture.replies.take_charged_draft();
    assert!(request.deadline > Instant::now() && request.deadline <= ceiling);
    let Command::PrepareChargedClientDraft(query) = request.command else {
        unreachable!()
    };
    let keys = storage_keys();
    let mut session = crate::integration_evidence::NativeFirstDeviceSessionV1::locked();
    session
        .roles
        .unlock(&inputs.model, inputs.model.anchor(), Some(&keys))
        .unwrap();
    let draft = crate::integration_evidence::client_message_draft::prepare(
        &inputs.model,
        inputs.model.anchor(),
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
}
fn consume_draft(fixture: &mut Fixture, expected: &[u8; 16]) -> [u8; 16] {
    fixture.client.consume_view(10).unwrap();
    let observed = event(&mut fixture.core, &mut fixture.client);
    let category = match observed {
        PeerRequestEventV1::View(PeerViewEventV1::Unavailable {
            refusal: RefusalV1::Expired,
            ..
        }) => "expired",
        PeerRequestEventV1::View(PeerViewEventV1::Unavailable {
            refusal: RefusalV1::Stale,
            ..
        }) => "stale",
        PeerRequestEventV1::View(PeerViewEventV1::Unavailable { .. }) => "other-unavailable",
        PeerRequestEventV1::View(PeerViewEventV1::Invalidated { .. }) => "invalidated",
        PeerRequestEventV1::View(PeerViewEventV1::Available { .. }) => "other-available",
        PeerRequestEventV1::View(_) => "other-view",
        _ => "other-event",
    };
    assert!(
        matches!(
            observed,
            PeerRequestEventV1::View(PeerViewEventV1::Available {
                request_number: 10,
                kind: ViewKindV1::DraftPreview
            })
        ),
        "draft consumption event category: {category}"
    );
    fixture
        .client
        .with_peer_view(10, |view| {
            let UntrustedViewV1::DraftPreview {
                draft,
                conversation,
                body,
            } = view
            else {
                panic!("wrong preview")
            };
            assert_eq!(conversation.opaque(), expected);
            assert_eq!(*body, "selected ordinary draft");
            *draft.opaque()
        })
        .unwrap()
        .unwrap()
}
fn release_draft(fixture: &mut Fixture, name: &[u8; 16]) {
    fixture
        .client
        .release_resource(&UntrustedReferenceV1::new(ReferenceKindV1::Draft, name).unwrap())
        .unwrap();
    let mut receipt = false;
    let mut invalidation = false;
    bounded(|| {
        match event(&mut fixture.core, &mut fixture.client) {
            PeerRequestEventV1::ResourceReleaseReceipt {
                disposition: ControlDispositionV1::Applied,
                ..
            } => {
                assert!(!receipt);
                receipt = true;
            }
            PeerRequestEventV1::View(PeerViewEventV1::Invalidated { .. }) => {
                assert!(!invalidation);
                invalidation = true;
            }
            _ => panic!("unexpected draft release"),
        }
        receipt && invalidation
    });
}
#[tokio::test(flavor = "current_thread", start_paused = true)]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/model/renderer only"]
async fn ordinary_selected_draft_keeps_original_contact_job_until_ordered_disposal_or_refusal() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for loss in [false, true] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut fixture = Fixture::new(&local, &registry);
        let (supervisor, inputs, contact) = staged(&mut fixture);
        let driver = supervisor.clone();
        let name = finish_selection(&mut fixture, &driver, &inputs, &contact);
        let mut intake = fixture
            .core
            .install_message_draft_handoff(&fixture.handoff)
            .unwrap();
        let work = draft_work(&mut fixture, &mut intake, &name);
        let ceiling = Instant::now() + work.remaining().unwrap();
        assert!(!ContactOwner::default().matches_draft(&work).unwrap());
        assert!(driver.matches_draft(&work).unwrap());
        let mut read = driver
            .begin_selected_draft_component(&fixture.native, &fixture.intent, work)
            .unwrap();
        drop(driver);
        assert!(
            read.poll_component(
                &mut Context::from_waker(Waker::noop()),
                &fixture.native,
                &fixture.intent
            )
            .is_pending()
        );
        reply_draft(&mut fixture, &inputs, ceiling);
        let Poll::Ready(Ok(mut draft)) = read.poll_component(
            &mut Context::from_waker(Waker::noop()),
            &fixture.native,
            &fixture.intent,
        ) else {
            panic!("missing draft")
        };
        draft
            .record_core_completion(&mut fixture.core, &fixture.native, &fixture.intent)
            .unwrap();
        let mut job = Some(Job::Recorded(Box::new(Draft::Selected(draft))));
        completed(
            &mut fixture.core,
            &mut fixture.client,
            10,
            CommandKindV1::PrepareDraft,
            ViewKindV1::DraftPreview,
        );
        if loss {
            supervisor.begin_cleanup();
            assert!(fixture.core.poll_once().is_err());
            drop(job);
            cleanup(&supervisor);
        } else {
            let draft_name = consume_draft(&mut fixture, &name);
            ack(&mut fixture.core, &mut fixture.client, 10);
            drafts::collect(&mut job).unwrap();
            assert!(job.is_some());
            assert!(supervisor.take_collected_component().unwrap().is_none());
            release_draft(&mut fixture, &draft_name);
            bounded(|| {
                fixture.core.poll_once().unwrap();
                drafts::collect(&mut job).unwrap();
                job.is_none()
            });
            release_selected(&mut fixture, &name);
            bounded(|| {
                fixture.core.poll_once().unwrap();
                supervisor.collect_selection().unwrap();
                !supervisor.has_selection().unwrap()
            });
            assert!(supervisor.has_job());
            ack(&mut fixture.core, &mut fixture.client, 8);
            release_source(&mut fixture, &contact);
            let mut finished = None;
            bounded(|| {
                fixture.core.poll_once().unwrap();
                finished = supervisor.take_collected_component().unwrap();
                finished.is_some()
            });
            finished
                .unwrap()
                .retire_completed_component(&mut fixture.core, &fixture.native, &fixture.intent)
                .unwrap();
            assert!(!supervisor.has_job());
            assert!(!supervisor.failed());
        }
        fixture.core.close();
        drop((read, intake, inputs, supervisor));
        fixture.finish(&local).await;
    }
}
