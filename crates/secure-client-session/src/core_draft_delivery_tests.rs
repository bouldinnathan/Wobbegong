// Encrypted lifecycle with controlled native restrictions; no native provenance.
#[path = "core_message_send_tests.rs"]
mod send;
use super::*;
use crate::CoreMessageDraftResourcesV1;
const BODY: &str = "literal é e\u{301}\0 <b>draft</b>";
fn guards(
    resources: &CoreMessageDraftResourcesV1,
    failed: &[Rc<Cell<bool>>; 4],
) -> [channel::TlsOutputConstraintV1; 4] {
    std::array::from_fn(|i| {
        let core = resources.reserve_output_fence().unwrap();
        let failed = Rc::clone(&failed[i]);
        channel::TlsOutputConstraintV1::new(move || {
            core.check_current()
                .map_err(|_| channel::TlsChannelErrorV1)?;
            if failed.get() {
                return Err(channel::TlsChannelErrorV1);
            }
            Ok(())
        })
    })
}
fn flags() -> [Rc<Cell<bool>>; 4] {
    std::array::from_fn(|_| Rc::new(Cell::new(false)))
}
fn stage(
    fixture: &mut Fixture,
    resources: &CoreMessageDraftResourcesV1,
    failed: &[Rc<Cell<bool>>; 4],
) -> Result<[u8; 16]> {
    let constraints = guards(resources, failed);
    resources.with_references(|draft, conversation| {
        let name = *draft.opaque();
        fixture.core.record_owned_draft_completion(
            resources,
            &UntrustedViewV1::DraftPreview {
                draft,
                conversation,
                body: BODY,
            },
            constraints,
        )?;
        Ok(name)
    })?
}
fn terminal(fixture: &mut Fixture) {
    assert!(matches!(
        next_event(&mut fixture.core, &mut fixture.client),
        PeerRequestEventV1::Terminal {
            request_number: 5,
            command: CommandKindV1::PrepareDraft,
            completion: CompletionV1::Succeeded,
            refusal: None,
            ..
        }
    ));
}
fn ready(fixture: &mut Fixture) {
    terminal(fixture);
    assert!(matches!(
        next_event(&mut fixture.core, &mut fixture.client),
        PeerRequestEventV1::View(PeerViewEventV1::Ready {
            request_number: 5,
            kind: ViewKindV1::DraftPreview
        })
    ));
}
fn consume(fixture: &mut Fixture) {
    assert_eq!(
        fixture.client.consume_view(5),
        Ok(ViewControlResultV1::Queued)
    );
    assert!(matches!(
        next_event(&mut fixture.core, &mut fixture.client),
        PeerRequestEventV1::View(PeerViewEventV1::Available {
            request_number: 5,
            kind: ViewKindV1::DraftPreview
        })
    ));
}
#[test]
fn draft_publication_waits_for_queue_then_ack_release_drain_and_actual_disposal() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for ack_first in [false, true] {
        let (_files, registry) = registry(&[0]);
        let mut fixture = Fixture::new(&registry, true, 0);
        let mut intake = fixture
            .core
            .install_message_draft_handoff(&fixture.catalogue)
            .unwrap();
        accepted_draft(&mut fixture, 5);
        let work = take_draft(&mut fixture, &mut intake);
        let resources = work.reserve_draft_resources().unwrap();
        assert!(work.reserve_draft_resources().is_err());
        let before = fixture.pool.test_usage().0;
        let name = stage(&mut fixture, &resources, &flags()).unwrap();
        assert!(fixture.pool.test_usage().0 >= before + 8192 + 4 * 4096);
        assert!(resources.reserve_output_fence().is_err());
        let reference = UntrustedReferenceV1::new(ReferenceKindV1::Draft, &name).unwrap();
        assert!(!resources.is_published_draft(&reference).unwrap());
        ready(&mut fixture);
        assert!(!resources.is_published_draft(&reference).unwrap());
        consume(&mut fixture);
        assert!(resources.is_published_draft(&reference).unwrap());
        fixture
            .client
            .with_peer_view(5, |v| {
                let UntrustedViewV1::DraftPreview {
                    draft,
                    conversation,
                    body,
                } = v
                else {
                    panic!("wrong preview")
                };
                assert_eq!(draft.opaque(), &name);
                assert_eq!(conversation.opaque(), &fixture.names[0]);
                assert_eq!(*body, BODY);
            })
            .unwrap()
            .unwrap();
        if ack_first {
            acknowledge(&mut fixture.core, &mut fixture.client, 5);
        }
        assert!(resources.is_core_current().unwrap());
        release_delivery_reference(
            &mut fixture.core,
            &mut fixture.client,
            ReferenceKindV1::Draft,
            &name,
        );
        if !ack_first {
            assert!(resources.is_core_current().unwrap());
            acknowledge(&mut fixture.core, &mut fixture.client, 5);
        }
        bounded(|| {
            fixture.core.poll_once().unwrap();
            !resources.is_core_current().unwrap()
        });
        assert!(resources.with_references(|_, _| ()).is_err());
        let parent = fixture.names[0];
        queue_draft(&mut fixture, 6, &parent);
        assert!(matches!(
            next_event(&mut fixture.core, &mut fixture.client),
            PeerRequestEventV1::Rejected {
                refusal: RefusalV1::Busy,
                ..
            }
        ));
        drop(resources);
        fixture.core.poll_once().unwrap();
        queue_draft(&mut fixture, 7, &parent);
        assert!(matches!(
            next_event(&mut fixture.core, &mut fixture.client),
            PeerRequestEventV1::Rejected {
                refusal: RefusalV1::Busy,
                ..
            }
        ));
        drop(work);
        fixture.core.poll_once().unwrap();
        accepted_draft(&mut fixture, 8);
        take_draft(&mut fixture, &mut intake)
            .refuse_unavailable()
            .unwrap();
        refused_draft(&mut fixture, 8);
        fixture.core.close();
        drop(intake);
        fixture.finish();
    }
}
#[test]
fn every_draft_output_phase_refuses_its_own_original_restriction() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for cut in 0..4 {
        let (_files, registry) = registry(&[0]);
        let mut fixture = Fixture::new(&registry, true, 0);
        let mut intake = fixture
            .core
            .install_message_draft_handoff(&fixture.catalogue)
            .unwrap();
        accepted_draft(&mut fixture, 5);
        let work = take_draft(&mut fixture, &mut intake);
        let resources = work.reserve_draft_resources().unwrap();
        let failed = flags();
        stage(&mut fixture, &resources, &failed).unwrap();
        if cut >= 2 {
            ready(&mut fixture);
        }
        if cut == 2 {
            fixture.client.consume_view(5).unwrap();
        }
        if cut == 3 {
            consume(&mut fixture);
        }
        failed[cut].set(true);
        bounded(|| {
            if fixture.core.poll_once().is_err() {
                return true;
            }
            let _ = fixture.client.with_next_event(|_| ());
            false
        });
        assert!(fixture.core.is_closed());
        drop((resources, work, intake));
        fixture.finish();
    }
}
#[test]
fn draft_resources_and_work_remain_distinct_required_owners_and_weak_guards_hold_no_text() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for drop_resources in [false, true] {
        let (_files, registry) = registry(&[0]);
        let mut fixture = Fixture::new(&registry, true, 0);
        let mut intake = fixture
            .core
            .install_message_draft_handoff(&fixture.catalogue)
            .unwrap();
        accepted_draft(&mut fixture, 5);
        let work = take_draft(&mut fixture, &mut intake);
        let resources = work.reserve_draft_resources().unwrap();
        let fence = resources.reserve_output_fence().unwrap();
        let held = fixture.pool.test_usage().0;
        let mut work = Some(work);
        let mut resources = Some(resources);
        if drop_resources {
            drop(resources.take());
        } else {
            drop(work.take());
        }
        assert!(fence.check_current().is_err());
        assert!(fixture.core.poll_once().is_err());
        fixture.core.close();
        drop((resources, work, intake));
        assert!(
            fixture.pool.test_usage().0 + 8192 < held,
            "weak restriction must not retain input/native backing"
        );
        assert!(fence.check_current().is_err());
        drop(fence);
        fixture.finish();
    }
}
#[test]
fn draft_recording_cannot_cross_equal_numbered_cores_or_repeat() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let mut a = Fixture::new(&registry, true, 0);
    let mut b = Fixture::new(&registry, true, 1);
    let mut ah = a.core.install_message_draft_handoff(&a.catalogue).unwrap();
    let mut bh = b.core.install_message_draft_handoff(&b.catalogue).unwrap();
    accepted_draft(&mut a, 5);
    accepted_draft(&mut b, 5);
    let aw = take_draft(&mut a, &mut ah);
    let bw = take_draft(&mut b, &mut bh);
    let ar = aw.reserve_draft_resources().unwrap();
    let br = bw.reserve_draft_resources().unwrap();
    assert!(ar.check_work(&bw).is_err());
    assert!(br.check_work(&aw).is_err());
    assert!(stage(&mut b, &ar, &flags()).is_err());
    assert!(b.core.is_closed());
    a.core.close();
    drop((ar, br, aw, bw, ah, bh));
    a.finish();
    b.finish();
    let mut fixture = Fixture::new(&registry, true, 0);
    let mut intake = fixture
        .core
        .install_message_draft_handoff(&fixture.catalogue)
        .unwrap();
    accepted_draft(&mut fixture, 5);
    let work = take_draft(&mut fixture, &mut intake);
    let resources = work.reserve_draft_resources().unwrap();
    stage(&mut fixture, &resources, &flags()).unwrap();
    let repeated = resources.with_references(|draft, conversation| {
        fixture.core.record_owned_draft_completion(
            &resources,
            &UntrustedViewV1::DraftPreview {
                draft,
                conversation,
                body: BODY,
            },
            std::array::from_fn(|_| channel::TlsOutputConstraintV1::new(|| Ok(()))),
        )
    });
    assert!(repeated.is_err() || repeated.unwrap().is_err());
    assert!(fixture.core.is_closed());
    drop((resources, work, intake));
    fixture.finish();
}
#[test]
fn original_parent_release_or_request_expiry_revokes_recorded_draft() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for expiry in [false, true] {
        let (_files, registry) = registry(&[0]);
        let mut fixture = Fixture::new(&registry, true, 0);
        let mut intake = fixture
            .core
            .install_message_draft_handoff(&fixture.catalogue)
            .unwrap();
        accepted_draft(&mut fixture, 5);
        if expiry {
            let state = fixture.core.state.as_mut().unwrap();
            let index = state.index(5).unwrap();
            state.requests[index].as_mut().unwrap().work_deadline =
                state.check().unwrap() + 300_000_000;
        }
        let work = take_draft(&mut fixture, &mut intake);
        let resources = work.reserve_draft_resources().unwrap();
        stage(&mut fixture, &resources, &flags()).unwrap();
        if expiry {
            std::thread::sleep(Duration::from_millis(350));
        } else {
            fixture
                .core
                .state
                .as_mut()
                .unwrap()
                .release_catalogue_reference(ReferenceKindV1::Conversation, &fixture.names[0])
                .unwrap();
        }
        assert!(resources.check_current().is_err());
        assert!(fixture.core.poll_once().is_err());
        drop((resources, work, intake));
        fixture.finish();
    }
}

#[test]
fn discarded_unpublished_draft_drains_without_publishing_a_resource() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut fixture = Fixture::new(&registry, true, 0);
    let mut intake = fixture
        .core
        .install_message_draft_handoff(&fixture.catalogue)
        .unwrap();
    accepted_draft(&mut fixture, 5);
    let work = take_draft(&mut fixture, &mut intake);
    let resources = work.reserve_draft_resources().unwrap();
    let name = stage(&mut fixture, &resources, &flags()).unwrap();
    ready(&mut fixture);
    assert_eq!(
        fixture.client.release_view(5),
        Ok(ViewControlResultV1::Queued)
    );
    assert!(matches!(
        next_event(&mut fixture.core, &mut fixture.client),
        PeerRequestEventV1::View(PeerViewEventV1::Released {
            request_number: 5,
            ..
        })
    ));
    bounded(|| {
        fixture.core.poll_once().unwrap();
        !resources.is_core_current().unwrap()
    });
    assert!(
        !fixture
            .core
            .state
            .as_ref()
            .unwrap()
            .draft_reference(ReferenceKindV1::Draft, &name)
    );
    assert!(resources.with_references(|_, _| ()).is_err());
    acknowledge(&mut fixture.core, &mut fixture.client, 5);
    drop((resources, work));
    fixture.core.poll_once().unwrap();
    accepted_draft(&mut fixture, 6);
    take_draft(&mut fixture, &mut intake)
        .refuse_unavailable()
        .unwrap();
    refused_draft(&mut fixture, 6);
    fixture.core.close();
    drop(intake);
    fixture.finish();
}
