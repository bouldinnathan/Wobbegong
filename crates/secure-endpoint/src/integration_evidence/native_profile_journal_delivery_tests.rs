//! Fixed native/core composition with controlled replies; not actual child/desktop admission.
#[path = "native_profile_journal_abandonment_tests.rs"]
mod abandonment_tests;
#[path = "native_profile_journal_continuation_tests.rs"]
mod continuation_tests;
use super::*;
use wobbegong_secure_client_channel::{TlsLaneV1, TlsQueueResultV1};

fn journal(f: &mut Fixture, count: usize) -> (CoreContactJournalHandoffV1, NativeProfileJournalV1) {
    let (intake, mut read, ceiling) = read(f);
    let result = retained(&mut read, f, ceiling, count);
    (intake, result)
}
fn deliver(
    f: &mut Fixture,
    value: &mut NativeProfileJournalV1,
) -> Vec<(ReferenceKindV1, [u8; 16])> {
    value
        .record_core_completion(&mut f.core, &f.native, &f.intent)
        .unwrap();
    completed(
        &mut f.core,
        &mut f.client,
        4,
        CommandKindV1::ListContactOperations,
        ViewKindV1::ContactOperationList,
    );
    f.client.consume_view(4).unwrap();
    assert!(matches!(
        event(&mut f.core, &mut f.client),
        PeerRequestEventV1::View(PeerViewEventV1::Available {
            request_number: 4,
            kind: ViewKindV1::ContactOperationList,
        })
    ));
    f.client
        .with_peer_view(4, |view| {
            let UntrustedViewV1::ContactOperationList { entries, cursor } = view else {
                panic!("wrong journal delivery");
            };
            let mut names: Vec<_> = (0..entries.len())
                .map(|index| {
                    let entry = entries.get(index).unwrap();
                    (entry.operation.kind(), *entry.operation.opaque())
                })
                .collect();
            if let Some(cursor) = cursor {
                names.push((cursor.kind(), *cursor.opaque()));
            }
            names
        })
        .unwrap()
        .unwrap()
}
fn release(f: &mut Fixture, kind: ReferenceKindV1, name: &[u8; 16]) {
    f.client
        .release_resource(&UntrustedReferenceV1::new(kind, name).unwrap())
        .unwrap();
    let (mut receipt, mut invalidated) = (false, false);
    while !receipt || !invalidated {
        match event(&mut f.core, &mut f.client) {
            PeerRequestEventV1::ResourceReleaseReceipt {
                disposition: ControlDispositionV1::Applied,
                resource_kind,
                ..
            } => {
                assert_eq!(resource_kind, kind);
                assert!(!receipt);
                receipt = true;
            }
            PeerRequestEventV1::View(PeerViewEventV1::Invalidated { .. }) => {
                assert!(!invalidated);
                invalidated = true;
            }
            _ => panic!("unexpected journal release"),
        }
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn journal_native_delivery_binds_actual_entries_and_release_without_requery() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for count in [0, 4, 33] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let (intake, mut value) = journal(&mut f, count);
        let unpublished_name = value
            .with_native_view(&f.native, &f.intent, |view| {
                let UntrustedViewV1::ContactOperationList { entries, .. } = view else {
                    unreachable!()
                };
                entries.get(0).map(|entry| *entry.operation.opaque())
            })
            .unwrap();
        if let Some(name) = unpublished_name {
            assert!(
                value
                    .with_native_operation(
                        &f.native,
                        &f.intent,
                        &UntrustedReferenceV1::new(ReferenceKindV1::ContactOperation, &name)
                            .unwrap(),
                        |_| panic!("unpublished operation exposed")
                    )
                    .unwrap()
                    .is_none()
            );
        }
        let names = deliver(&mut f, &mut value);
        assert_eq!(names.len(), count.min(32) + usize::from(count > 32));
        let guessed =
            UntrustedReferenceV1::new(ReferenceKindV1::ContactOperation, &[1; 16]).unwrap();
        assert!(
            value
                .with_native_operation(&f.native, &f.intent, &guessed, |_| ())
                .unwrap()
                .is_none()
        );
        for (kind, name) in &names {
            let reference = UntrustedReferenceV1::new(*kind, name).unwrap();
            let found = value
                .with_native_operation(
                    &f.native,
                    &f.intent,
                    &reference,
                    crate::integration_evidence::ContactJournalEntryV1::phase,
                )
                .unwrap();
            assert_eq!(found.is_some(), *kind == ReferenceKindV1::ContactOperation);
        }
        // Keep the request until release checks finish so even the last missing name
        // is an ordinary miss rather than a collected-result error.
        for (kind, name) in &names {
            release(&mut f, *kind, name);
            assert!(
                value
                    .with_native_operation(
                        &f.native,
                        &f.intent,
                        &UntrustedReferenceV1::new(*kind, name).unwrap(),
                        |_| panic!("released operation exposed")
                    )
                    .unwrap()
                    .is_none()
            );
        }
        f.replies.assert_empty();
        ack(&mut f.core, &mut f.client, 4);
        for _ in 0..3 {
            f.core.poll_once().unwrap();
        }
        assert!(
            value
                .with_native_view(&f.native, &f.intent, |_| ())
                .is_err()
        );
        f.core.close();
        drop((value, intake));
        f.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn journal_native_lookup_loss_or_unwind_irreversibly_retires_published_data() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for cut in 0..3 {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let (intake, mut value) = journal(&mut f, 4);
        let names = deliver(&mut f, &mut value);
        let reference = UntrustedReferenceV1::new(names[0].0, &names[0].1).unwrap();
        if cut == 0 {
            assert!(
                catch_unwind(AssertUnwindSafe(|| {
                    let _ = value.with_native_operation(&f.native, &f.intent, &reference, |_| {
                        panic!("controlled journal lookup unwind")
                    });
                }))
                .is_err()
            );
        } else if cut == 1 {
            assert!(
                value
                    .with_native_operation(&f.native, &f.intent, &reference, |_| f
                        .replies
                        .advance_epoch())
                    .is_err()
            );
        } else {
            // Release during callback must be observed before returning its result.
            let native = &f.native;
            let intent = &f.intent;
            let core = &mut f.core;
            let client = &mut f.client;
            assert!(
                value
                    .with_native_operation(native, intent, &reference, |_| {
                        client.release_resource(&reference).unwrap();
                        let mut applied = false;
                        bounded(|| {
                            if let PeerRequestEventV1::ResourceReleaseReceipt {
                                disposition: ControlDispositionV1::Applied,
                                ..
                            } = event(core, client)
                            {
                                applied = true;
                            }
                            applied
                        });
                    })
                    .is_err()
            );
        }
        assert!(
            value
                .with_native_view(&f.native, &f.intent, |_| ())
                .is_err()
        );
        assert!(f.core.poll_once().is_err());
        drop((value, intake));
        f.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn journal_native_guards_revoke_actual_queued_and_partial_pipe_output() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for sealed in [false, true] {
        for cut in 0..8 {
            let files = Files::new();
            let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
            let local = LocalSet::new();
            let mut f = Fixture::new(&local, &registry);
            let (intake, value) = journal(&mut f, 4);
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
                6 => drop(value.take()),
                _ => f.pool.close(),
            }
            assert!(!pair.drive(sealed));
            assert!(pair.core.is_closed());
            assert_eq!(pair.read(), Ok(0));
            if let Some(mut value) = value.take() {
                assert!(
                    value
                        .native_output_constraint(&f.native, &f.intent)
                        .is_err()
                );
                assert!(
                    value
                        .with_native_view(&f.native, &f.intent, |_| ())
                        .is_err()
                );
            }
            f.core.close();
            drop((pair, intake));
            f.finish(&local).await;
        }
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn journal_native_guard_failure_is_sticky_for_already_queued_siblings() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let original = *f.native.controller.as_ref().unwrap().status.borrow();
    let (status, receive) = tokio::sync::watch::channel(original);
    f.native.controller.as_mut().unwrap().status = receive;
    let (intake, mut value) = journal(&mut f, 4);
    let mut pairs = [OutputPair::new(), OutputPair::new()];
    for pair in &mut pairs {
        let guard = value
            .native_output_constraint(&f.native, &f.intent)
            .unwrap();
        pair.core
            .queue_constrained_data(&[0xac; 32], guard)
            .unwrap();
    }
    status.send_modify(|s| s.state = FirstDeviceUnlockStateV1::Locked);
    assert!(pairs[0].core.poll_once().is_err());
    assert_eq!(pairs[0].read(), Ok(0));
    status.send_replace(original);
    assert_eq!(f.native.state(), FirstDeviceUnlockStateV1::Unlocked);
    assert!(pairs[1].core.poll_once().is_err());
    assert_eq!(pairs[1].read(), Ok(0));
    assert!(
        value
            .with_native_view(&f.native, &f.intent, |_| ())
            .is_err()
    );
    f.core.close();
    drop((value, pairs, intake));
    f.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn journal_native_guard_positive_control_and_foreign_completion() {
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
    let (intake, mut value) = journal(&mut a, 4);
    let guard = value
        .native_output_constraint(&a.native, &a.intent)
        .unwrap();
    let mut pair = OutputPair::new();
    let body = vec![0xeb; 65_536];
    pair.core.queue_constrained_data(&body, guard).unwrap();
    let mut received = false;
    bounded(|| {
        pair.core.poll_once().unwrap();
        pair.gui.poll_once().unwrap();
        if let Some(record) = pair.gui.take_application(TlsLaneV1::Data).unwrap() {
            assert!(!received);
            assert!(record.as_bytes().eq(&body));
            received = true;
        }
        received && pair.core.is_output_idle(TlsLaneV1::Data).unwrap()
    });
    assert!(
        value
            .record_core_completion(&mut b.core, &a.native, &a.intent)
            .is_err()
    );
    assert!(
        value
            .with_native_view(&a.native, &a.intent, |_| ())
            .is_err()
    );
    assert!(b.core.is_closed());
    a.core.close();
    drop((value, pair, intake));
    a.finish(&local).await;
    b.finish(&local).await;
}
