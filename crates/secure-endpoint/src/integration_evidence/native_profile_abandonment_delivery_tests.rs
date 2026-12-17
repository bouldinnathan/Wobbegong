//! Checked native/model replies and real core pipes; no actual child/desktop proof.
#[path = "native_profile_abandonment_confirmation_tests.rs"]
mod confirmation_tests;
use super::*;

fn checked(f: &mut Fixture) -> (Setup, NativeProfileAbandonmentCheckV1) {
    let mut setup = Setup::new(f);
    let mut read = setup.begin(f);
    let value = completed_check(&setup, &mut read, f);
    (setup, value)
}
fn stage_preview(f: &mut Fixture, value: &mut NativeProfileAbandonmentCheckV1) {
    value
        .record_core_completion(&mut f.core, &f.native, &f.intent)
        .unwrap();
    completed(
        &mut f.core,
        &mut f.client,
        5,
        CommandKindV1::PrepareContactAbandonment,
        ViewKindV1::ContactAbandonmentPreview,
    );
}

fn checked_preview_binding(
    f: &Fixture,
    setup: &Setup,
    value: &mut NativeProfileAbandonmentCheckV1,
) -> ([u8; 16], [u8; 32]) {
    let (name, peer) = value
        .with_native_resources(&f.native, &f.intent, |resources, view| {
            let UntrustedViewV1::ContactAbandonmentPreview {
                intent,
                operation,
                peer_identity,
            } = view
            else {
                panic!("wrong native preview family");
            };
            assert!(operation.opaque().eq(&setup.name));
            assert!(!resources.is_published_intent(intent).unwrap());
            (*intent.opaque(), **peer_identity)
        })
        .unwrap();
    let expected = recovery::read(
        &setup.model,
        setup.model.anchor(),
        &crate::integration_evidence::ContactJournalRequestV1::first(),
        &storage_keys(),
    )
    .unwrap()
    .into_parts()
    .0
    .into_iter()
    .find(|v| v.phase() == wobbegong_secure_repository::ContactConfirmationPhaseV1::Prepared)
    .unwrap()
    .binding()
    .peer_identity()
    .as_bytes();
    assert!(peer.eq(&expected));
    (name, peer)
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn abandonment_native_preview_delivers_exact_binding_and_release_without_mutation() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let (setup, mut value) = checked(&mut f);
    let (name, peer) = checked_preview_binding(&f, &setup, &mut value);
    stage_preview(&mut f, &mut value);
    value
        .with_native_resources(&f.native, &f.intent, |resources, view| {
            let UntrustedViewV1::ContactAbandonmentPreview { intent, .. } = view else {
                unreachable!()
            };
            assert!(!resources.is_published_intent(intent).unwrap());
        })
        .unwrap();
    f.client.consume_view(5).unwrap();
    assert!(matches!(
        event(&mut f.core, &mut f.client),
        PeerRequestEventV1::View(PeerViewEventV1::Available {
            request_number: 5,
            kind: ViewKindV1::ContactAbandonmentPreview
        })
    ));
    f.client
        .with_peer_view(5, |view| {
            let UntrustedViewV1::ContactAbandonmentPreview {
                intent,
                operation,
                peer_identity,
            } = view
            else {
                panic!("wrong delivered preview");
            };
            assert!(intent.opaque().eq(&name));
            assert!(operation.opaque().eq(&setup.name));
            assert!((*peer_identity).eq(&peer));
        })
        .unwrap()
        .unwrap();
    ack(&mut f.core, &mut f.client, 5);
    value
        .with_native_resources(&f.native, &f.intent, |resources, view| {
            let UntrustedViewV1::ContactAbandonmentPreview { intent, .. } = view else {
                unreachable!()
            };
            assert!(resources.is_published_intent(intent).unwrap());
        })
        .unwrap();
    queue(
        &mut f.core,
        &mut f.client,
        6,
        UntrustedCommandV1::AbandonContactOperation {
            intent: UntrustedReferenceV1::new(ReferenceKindV1::Intent, &name).unwrap(),
        },
    );
    assert!(matches!(
        event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Rejected {
            request_number: 6,
            command: CommandKindV1::AbandonContactOperation,
            refusal: RefusalV1::Unavailable,
        }
    ));
    f.replies.assert_empty();
    f.client
        .release_resource(&UntrustedReferenceV1::new(ReferenceKindV1::Intent, &name).unwrap())
        .unwrap();
    bounded(|| {
        f.core.poll_once().unwrap();
        let _ = f.client.with_next_event(|v| v).unwrap();
        !value.is_core_current().unwrap()
    });
    assert!(
        value
            .with_native_resources(&f.native, &f.intent, |_, _| ())
            .is_err()
    );
    f.core.close();
    drop((value, setup));
    f.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn abandonment_native_preview_restrictions_revoke_queued_and_partial_output() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for sealed in [false, true] {
        for cut in 0..10 {
            let files = Files::new();
            let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
            let local = LocalSet::new();
            let mut f = Fixture::new(&local, &registry);
            let (mut setup, value) = checked(&mut f);
            let mut value = Some(value);
            let guard = value
                .as_mut()
                .unwrap()
                .native_output_constraint(&f.native, &f.intent)
                .unwrap();
            let mut pair = OutputPair::new();
            assert_eq!(
                pair.core.queue_constrained_data(&vec![0xc9; 65_536], guard),
                Ok(TlsQueueResultV1::Queued)
            );
            if sealed {
                pair.core.begin_output_retirement().unwrap();
            }
            if cut % 2 == 1 {
                assert!(pair.drive(sealed));
                assert!(pair.drive(sealed));
                assert_eq!(pair.read(), Ok(4096));
            }
            assert_eq!(pair.read(), Err(rustix::io::Errno::AGAIN));
            match cut {
                0..=5 => lose(&mut f, cut).await,
                6 => invalidate_snapshot(&f),
                7 => drop(setup.page.take()),
                8 => drop(value.take()),
                9 => release(&mut f, ReferenceKindV1::ContactOperation, &setup.name),
                _ => unreachable!(),
            }
            assert!(!pair.drive(sealed));
            assert!(pair.core.is_closed());
            assert_eq!(pair.read(), Ok(0));
            if let Some(mut value) = value.take() {
                assert!(
                    value
                        .with_native_resources(&f.native, &f.intent, |_, _| ())
                        .is_err()
                );
            }
            f.core.close();
            drop((pair, setup));
            f.finish(&local).await;
        }
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn abandonment_native_preview_failed_borrow_revokes_existing_guards() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for unwind in [false, true] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let (setup, mut value) = checked(&mut f);
        let mut guard = value
            .native_output_constraint(&f.native, &f.intent)
            .unwrap();
        guard.check_current().unwrap();
        if unwind {
            assert!(
                catch_unwind(AssertUnwindSafe(|| {
                    let _ = value.with_native_resources(&f.native, &f.intent, |_, _| {
                        panic!("controlled preview unwind")
                    });
                }))
                .is_err()
            );
        } else {
            assert!(
                value
                    .with_native_resources(&f.native, &f.intent, |_, _| invalidate_snapshot(&f))
                    .is_err()
            );
        }
        assert!(guard.check_current().is_err());
        assert!(
            value
                .with_native_resources(&f.native, &f.intent, |_, _| ())
                .is_err()
        );
        f.core.close();
        drop((guard, value, setup));
        f.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn abandonment_native_preview_foreign_core_or_repeated_completion_is_refused() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for foreign in [false, true] {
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
        let (setup, mut value) = checked(&mut a);
        if !foreign {
            value
                .record_core_completion(&mut a.core, &a.native, &a.intent)
                .unwrap();
        }
        let core = if foreign { &mut b.core } else { &mut a.core };
        assert!(
            value
                .record_core_completion(core, &a.native, &a.intent)
                .is_err()
        );
        a.core.close();
        b.core.close();
        drop((value, setup));
        a.finish(&local).await;
        b.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn abandonment_native_preview_ack_before_consumption_allows_only_disposal() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let (setup, mut value) = checked(&mut f);
    stage_preview(&mut f, &mut value);
    ack(&mut f.core, &mut f.client, 5);
    bounded(|| {
        f.core.poll_once().unwrap();
        !value.is_core_current().unwrap()
    });
    assert!(
        value
            .with_native_resources(&f.native, &f.intent, |_, _| ())
            .is_err()
    );
    f.replies.assert_empty();
    f.core.close();
    drop((value, setup));
    f.finish(&local).await;
}
