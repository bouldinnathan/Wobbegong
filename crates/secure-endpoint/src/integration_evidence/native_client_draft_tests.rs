//! Exact ordinary routing/collection with controlled replies, not public-child acceptance.
use super::*;
use crate::integration_evidence::first_device::native_custody::lifecycle::client_content::drafts::{self, Draft, Job, Read};

fn consume_draft(fixture: &mut Fixture, expected: &[u8; 16]) -> [u8; 16] {
    fixture.client.consume_view(5).unwrap();
    assert!(matches!(
        event(&mut fixture.core, &mut fixture.client),
        PeerRequestEventV1::View(PeerViewEventV1::Available {
            request_number: 5,
            kind: ViewKindV1::DraftPreview
        })
    ));
    fixture
        .client
        .with_peer_view(5, |view| {
            let UntrustedViewV1::DraftPreview {
                draft,
                conversation,
                body,
            } = view
            else {
                panic!("wrong view")
            };
            assert_eq!(conversation.opaque(), expected);
            assert_eq!(*body, "literal é\0 draft");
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
    let mut invalidated = false;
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
                assert!(!invalidated);
                invalidated = true;
            }
            _ => panic!("unexpected draft release"),
        }
        receipt && invalidated
    });
}
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn ordinary_draft_routing_requires_exact_original_catalogue_and_refuses_release() {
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
    let mut first = Fixture::new(&local, &registry);
    let mut second = Fixture::in_pool(&local, &registry, ProfileSlotV1::Two, first.pool.clone());
    first.replies.seed_message_snapshot();
    second.replies.seed_message_snapshot();
    let mut parent = populated(&mut first, 2);
    let names = lookup_names(&mut parent, &first);
    publish_catalogue(&mut parent, &mut first);
    let mut foreign = populated(&mut second, 2);
    publish_catalogue(&mut foreign, &mut second);
    let mut intake = first
        .core
        .install_message_draft_handoff(&first.handoff)
        .unwrap();
    let request_work = work(&mut first, &mut intake, &names[0]);
    let mut pages = std::array::from_fn(|_| None);
    pages[6] = Some(Box::new(foreign));
    assert_eq!(drafts::catalogue_parent(&pages, &request_work), Ok(None));
    pages[3] = Some(Box::new(parent));
    for _ in 0..2 {
        assert_eq!(drafts::catalogue_parent(&pages, &request_work), Ok(Some(3)));
    }
    release_lookup_name(&mut first.core, &mut first.client, &names[0]);
    assert!(drafts::catalogue_parent(&pages, &request_work).is_err());
    first.core.close();
    second.core.close();
    drop((pages, request_work, intake));
    first.finish(&local).await;
    second.finish(&local).await;
}
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn ordinary_draft_job_waits_for_ack_release_drain_and_consumes_actual_result() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for ack_first in [false, true] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut fixture = Fixture::new(&local, &registry);
        fixture.replies.seed_message_snapshot();
        let mut parent = populated(&mut fixture, 2);
        let names = lookup_names(&mut parent, &fixture);
        publish_catalogue(&mut parent, &mut fixture);
        let mut intake = fixture
            .core
            .install_message_draft_handoff(&fixture.handoff)
            .unwrap();
        let request_work = work(&mut fixture, &mut intake, &names[0]);
        let ceiling = Instant::now() + request_work.remaining().unwrap();
        let mut read = parent
            .prepare_draft_component(&fixture.native, &fixture.intent, request_work)
            .unwrap();
        assert!(poll(&mut read, &parent, &fixture).is_pending());
        fixture.replies.respond_charged_draft(ceiling);
        let Poll::Ready(Ok(mut draft)) = poll(&mut read, &parent, &fixture) else {
            panic!("missing draft")
        };
        draft
            .record_core_completion(&parent, &mut fixture.core, &fixture.native, &fixture.intent)
            .unwrap();
        let mut job = Some(Job::Recorded(Box::new(Draft::Catalogue {
            parent: 3,
            draft,
        })));
        drafts::collect(&mut job).unwrap();
        assert!(job.is_some());
        completed(
            &mut fixture.core,
            &mut fixture.client,
            5,
            CommandKindV1::PrepareDraft,
            ViewKindV1::DraftPreview,
        );
        let name = consume_draft(&mut fixture, names[0].reference().opaque());
        if ack_first {
            ack(&mut fixture.core, &mut fixture.client, 5);
        }
        drafts::collect(&mut job).unwrap();
        assert!(job.is_some());
        release_draft(&mut fixture, &name);
        if !ack_first {
            drafts::collect(&mut job).unwrap();
            assert!(job.is_some());
            ack(&mut fixture.core, &mut fixture.client, 5);
        }
        bounded(|| {
            fixture.core.poll_once().unwrap();
            drafts::collect(&mut job).unwrap();
            job.is_none()
        });
        fixture.core.poll_once().unwrap();
        queue(
            &mut fixture.core,
            &mut fixture.client,
            6,
            UntrustedCommandV1::PrepareDraft {
                conversation: names[0].reference(),
                body: "new separate draft",
            },
        );
        accepted(
            &mut fixture.core,
            &mut fixture.client,
            6,
            CommandKindV1::PrepareDraft,
        );
        let mut next = None;
        bounded(|| {
            fixture.core.poll_once().unwrap();
            next = intake.take_request().unwrap();
            next.is_some()
        });
        next.unwrap().refuse_unavailable().unwrap();
        fixture.core.close();
        drop((job, read, intake, parent));
        fixture.finish(&local).await;
    }
}
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn ordinary_draft_job_never_treats_unrecorded_data_or_core_only_observation_as_native_permission()
 {
    let _serial = PROFILE_TEST.lock().unwrap();
    for recorded in [false, true] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut fixture = Fixture::new(&local, &registry);
        fixture.replies.seed_message_snapshot();
        let mut parent = populated(&mut fixture, 2);
        let names = lookup_names(&mut parent, &fixture);
        publish_catalogue(&mut parent, &mut fixture);
        let mut intake = fixture
            .core
            .install_message_draft_handoff(&fixture.handoff)
            .unwrap();
        let request_work = work(&mut fixture, &mut intake, &names[0]);
        let ceiling = Instant::now() + request_work.remaining().unwrap();
        let mut read = parent
            .prepare_draft_component(&fixture.native, &fixture.intent, request_work)
            .unwrap();
        assert!(poll(&mut read, &parent, &fixture).is_pending());
        fixture.replies.respond_charged_draft(ceiling);
        let Poll::Ready(Ok(mut draft)) = poll(&mut read, &parent, &fixture) else {
            panic!("missing draft")
        };
        if recorded {
            draft
                .record_core_completion(
                    &parent,
                    &mut fixture.core,
                    &fixture.native,
                    &fixture.intent,
                )
                .unwrap();
        }
        let mut job = Some(Job::Recorded(Box::new(Draft::Catalogue {
            parent: 0,
            draft,
        })));
        if recorded {
            drafts::collect(&mut job).unwrap();
            assert!(job.is_some());
            let owner = &fixture.native.binding.as_ref().unwrap().attachment;
            fixture
                .core
                .check_owned_unlock_intent(&fixture.intent, owner)
                .unwrap();
            fixture.replies.advance_epoch();
            // Disposal bookkeeping is deliberately not a native observation.
            drafts::collect(&mut job).unwrap();
            assert!(job.is_some());
            assert!(
                fixture
                    .core
                    .check_owned_unlock_intent(&fixture.intent, owner)
                    .is_err()
            );
        } else {
            assert!(drafts::collect(&mut job).is_err());
        }
        fixture.core.close();
        drop((job, parent, read, intake));
        fixture.finish(&local).await;
    }
}
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn ordinary_pending_draft_drop_keeps_queue_data_charged_until_actual_disposal() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut fixture = Fixture::new(&local, &registry);
    fixture.replies.seed_message_snapshot();
    let mut parent = populated(&mut fixture, 2);
    let names = lookup_names(&mut parent, &fixture);
    publish_catalogue(&mut parent, &mut fixture);
    let mut intake = fixture
        .core
        .install_message_draft_handoff(&fixture.handoff)
        .unwrap();
    let request_work = work(&mut fixture, &mut intake, &names[0]);
    let mut read = parent
        .prepare_draft_component(&fixture.native, &fixture.intent, request_work)
        .unwrap();
    assert!(poll(&mut read, &parent, &fixture).is_pending());
    let queued = fixture.replies.take_charged_draft();
    let mut job = Some(Job::Reading(Read::Catalogue { parent: 0, read }));
    drafts::collect(&mut job).unwrap();
    assert!(job.is_some());
    drop(job);
    assert!(queued.reply.is_closed());
    fixture.core.close();
    drop((parent, intake));
    fixture.finish(&local).await;
    assert!(StoragePoolV1::new().is_err());
    drop(queued);
    drop(StoragePoolV1::new().unwrap());
}
