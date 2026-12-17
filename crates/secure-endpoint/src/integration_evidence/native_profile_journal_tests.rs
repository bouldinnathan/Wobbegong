//! Real core pipes/registry plus fixed controlled native replies, not custody/GUI proof.
#[path = "native_profile_journal_delivery_tests.rs"]
mod delivery_tests;
use super::super::super::journal::NativeProfileJournalReadV1;
use super::*;
use crate::integration_evidence::NativeProfileJournalV1;
use std::panic::{AssertUnwindSafe, catch_unwind};
use wobbegong_secure_client_contract::response::ContactOperationPhaseV1;
use wobbegong_secure_client_session::{CoreContactJournalHandoffV1, CoreContactJournalWorkV1};

fn work(f: &mut Fixture) -> (CoreContactJournalHandoffV1, CoreContactJournalWorkV1) {
    let mut intake = f.core.install_contact_journal_handoff(&f.handoff).unwrap();
    queue(
        &mut f.core,
        &mut f.client,
        4,
        UntrustedCommandV1::ListContactOperations { cursor: None },
    );
    accepted(
        &mut f.core,
        &mut f.client,
        4,
        CommandKindV1::ListContactOperations,
    );
    let mut work = None;
    bounded(|| {
        f.core.poll_once().unwrap();
        work = intake.take_request().unwrap();
        work.is_some()
    });
    (intake, work.unwrap())
}
fn read(
    f: &mut Fixture,
) -> (
    CoreContactJournalHandoffV1,
    NativeProfileJournalReadV1,
    Instant,
) {
    let (intake, work) = work(f);
    let ceiling = Instant::now() + work.remaining().unwrap();
    let read = NativeProfileJournalReadV1::prepare(&f.native, &f.intent, work).unwrap();
    (intake, read, ceiling)
}
fn poll(
    read: &mut NativeProfileJournalReadV1,
    f: &Fixture,
) -> Poll<Result<super::super::super::super::contact_recovery::JournalPage>> {
    let mut cx = Context::from_waker(std::task::Waker::noop());
    read.poll_native(&mut cx, &f.native, &f.intent)
}
fn retained(
    read: &mut NativeProfileJournalReadV1,
    f: &mut Fixture,
    ceiling: Instant,
    count: usize,
) -> NativeProfileJournalV1 {
    assert!(poll(read, f).is_pending());
    f.replies.respond_journal_before(ceiling, count, false);
    let Poll::Ready(Ok(data)) = poll(read, f) else {
        panic!("fixed journal reply unavailable");
    };
    read.finish(data).unwrap()
}
async fn lose(f: &mut Fixture, cut: usize) {
    match cut {
        0 => f.intent.cancel(),
        1 => f.core.close(),
        2 => f.native.begin_cleanup(),
        3 => f.replies.advance_epoch(),
        4 => tokio::time::advance(Duration::from_secs(21)).await,
        5 => {
            f.native
                .controller
                .as_ref()
                .unwrap()
                .lock_source
                .upgrade()
                .unwrap()
                .send_modify(|v| {
                    v.revision += 1;
                    v.value = NativeLifecycleObservationV1::SessionLocked;
                });
        }
        _ => unreachable!(),
    }
}

fn unpublished(f: &mut Fixture, name: &[u8; 16]) {
    let name = UntrustedReferenceV1::new(ReferenceKindV1::ContactOperation, name).unwrap();
    assert_eq!(
        f.client.release_resource(&name),
        Ok(ProtocolQueueResultV1::Queued)
    );
    assert!(matches!(
        event(&mut f.core, &mut f.client),
        PeerRequestEventV1::ResourceReleaseReceipt {
            resource_kind: ReferenceKindV1::ContactOperation,
            disposition: ControlDispositionV1::NoCurrentTarget,
            ..
        }
    ));
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn journal_native_projection_preserves_actual_page_shape_and_unpublished_names() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for count in [0, 4, 32, 33] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let (intake, mut read, ceiling) = read(&mut f);
        let mut value = retained(&mut read, &mut f, ceiling, count);
        let mut names = Vec::new();
        let mut phases = Vec::new();
        value
            .with_native_view(&f.native, &f.intent, |view| {
                let UntrustedViewV1::ContactOperationList { entries, cursor } = view else {
                    panic!("wrong journal view");
                };
                assert_eq!(entries.len(), count.min(32));
                assert_eq!(cursor.is_some(), count > 32);
                let mut peer = None;
                for index in 0..entries.len() {
                    let entry = entries.get(index).unwrap();
                    assert_eq!(usize::from(entry.ordinal), index + 1);
                    assert_eq!(entry.operation.kind(), ReferenceKindV1::ContactOperation);
                    assert!(!names.contains(entry.operation.opaque()));
                    names.push(*entry.operation.opaque());
                    phases.push(entry.phase);
                    if let Some(peer) = &peer {
                        assert!(entry.peer_identity.eq(peer));
                    } else {
                        peer = Some(*entry.peer_identity);
                    }
                }
                if let Some(cursor) = cursor {
                    assert!(!names.contains(cursor.opaque()));
                }
            })
            .unwrap();
        if count == 4 {
            for phase in [
                ContactOperationPhaseV1::Prepared,
                ContactOperationPhaseV1::Applied,
                ContactOperationPhaseV1::AlreadyApplied,
                ContactOperationPhaseV1::Abandoned,
            ] {
                assert!(phases.contains(&phase));
            }
        }
        value
            .with_native_view(&f.native, &f.intent, |view| {
                let UntrustedViewV1::ContactOperationList { entries, .. } = view else {
                    unreachable!()
                };
                for (index, name) in names.iter().enumerate() {
                    assert!(entries.get(index).unwrap().operation.opaque().eq(name));
                }
            })
            .unwrap();
        assert_eq!(format!("{value:?}"), "NativeProfileJournalV1([redacted])");
        assert_eq!(
            format!("{read:?}"),
            "NativeProfileJournalReadV1([redacted])"
        );
        f.replies.assert_empty();
        f.core.poll_once().unwrap();
        assert!(f.client.with_next_event(|event| event).unwrap().is_none());
        if let Some(name) = names.first() {
            unpublished(&mut f, name);
        }
        value
            .with_native_view(&f.native, &f.intent, |_| ())
            .unwrap();
        value.refuse_unavailable().unwrap();
        assert!(matches!(
            event(&mut f.core, &mut f.client),
            PeerRequestEventV1::Terminal {
                request_number: 4,
                command: CommandKindV1::ListContactOperations,
                completion: CompletionV1::Refused,
                ..
            }
        ));
        assert_eq!(f.client.consume_view(4), Ok(ViewControlResultV1::NoView));
        ack(&mut f.core, &mut f.client, 4);
        f.core.close();
        drop((read, intake));
        f.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn journal_native_pending_and_buffered_reads_recheck_original_owners() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for phase in 0..3 {
        for cut in 0..6 {
            let files = Files::new();
            let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
            let local = LocalSet::new();
            let mut f = Fixture::new(&local, &registry);
            let (intake, mut read, ceiling) = read(&mut f);
            if phase > 0 {
                assert!(poll(&mut read, &f).is_pending());
            }
            if phase == 2 {
                f.replies.respond_journal_before(ceiling, 4, false);
            }
            lose(&mut f, cut).await;
            assert!(matches!(poll(&mut read, &f), Poll::Ready(Err(_))));
            assert!(matches!(poll(&mut read, &f), Poll::Ready(Err(_))));
            if phase == 1 {
                // The old native queue still owns its actual charge despite caller loss.
                // The ceiling may have expired; inspect the already accepted record only.
                let queued = f.replies.take_cancelled_journal();
                assert!(queued.reply.is_closed());
                drop(queued);
            } else if cut != 2 {
                f.replies.assert_empty();
            }
            f.core.close();
            drop((read, intake));
            f.finish(&local).await;
        }
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn journal_native_retained_results_cannot_survive_original_owner_loss() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for cut in 0..6 {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let (intake, mut read, ceiling) = read(&mut f);
        let mut result = retained(&mut read, &mut f, ceiling, 4);
        lose(&mut f, cut).await;
        for _ in 0..2 {
            assert!(
                result
                    .with_native_view(&f.native, &f.intent, |_| panic!("stale journal exposed"))
                    .is_err()
            );
        }
        assert!(result.refuse_unavailable().is_err());
        f.core.close();
        drop((read, intake));
        f.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn journal_native_mid_projection_loss_and_unwind_permanently_retire_data() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for unwind in [false, true] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let (intake, mut read, ceiling) = read(&mut f);
        let mut result = retained(&mut read, &mut f, ceiling, 4);
        if unwind {
            assert!(
                catch_unwind(AssertUnwindSafe(|| {
                    let _ = result.with_native_view(&f.native, &f.intent, |_| {
                        panic!("controlled journal unwind")
                    });
                }))
                .is_err()
            );
        } else {
            assert!(
                result
                    .with_native_view(&f.native, &f.intent, |_| f.replies.advance_epoch())
                    .is_err()
            );
        }
        assert!(
            result
                .with_native_view(&f.native, &f.intent, |_| ())
                .is_err()
        );
        f.core.close();
        drop((result, read, intake));
        f.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn journal_native_cancellation_keeps_queued_memory_without_extending_custody() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let weak = Rc::downgrade(f.native.binding.as_ref().unwrap());
    let (intake, mut read, ceiling) = read(&mut f);
    assert!(poll(&mut read, &f).is_pending());
    let queued = f.replies.take_journal_before(ceiling);
    drop(read);
    assert!(queued.reply.is_closed());
    assert!(f.core.poll_once().is_err());
    drop(intake);
    f.finish(&local).await;
    assert!(weak.upgrade().is_none());
    let mut competitor = registry.attach().unwrap();
    competitor.select(ProfileSlotV1::One).unwrap();
    assert!(StoragePoolV1::new().is_err());
    drop(queued);
    assert!(StoragePoolV1::new().is_ok());
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn journal_native_retained_data_stays_charged_until_actual_drop() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let weak = Rc::downgrade(f.native.binding.as_ref().unwrap());
    let (intake, mut read, ceiling) = read(&mut f);
    let result = retained(&mut read, &mut f, ceiling, 4);
    f.core.close();
    drop((read, intake));
    f.finish(&local).await;
    assert!(weak.upgrade().is_none());
    assert!(StoragePoolV1::new().is_err());
    drop(result);
    assert!(StoragePoolV1::new().is_ok());
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn journal_native_reply_without_exact_data_charge_cannot_become_a_result() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let (intake, mut read, ceiling) = read(&mut f);
    assert!(poll(&mut read, &f).is_pending());
    f.replies.respond_journal_before(ceiling, 4, true);
    let Poll::Ready(Ok(data)) = poll(&mut read, &f) else {
        panic!("controlled reply missing");
    };
    assert!(read.finish(data).is_err());
    assert!(f.core.poll_once().is_err());
    drop((read, intake));
    f.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn journal_native_foreign_core_or_owner_never_substitutes_original_request() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for before in [false, true] {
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
        let (intake, work) = work(&mut a);
        if before {
            assert!(NativeProfileJournalReadV1::prepare(&b.native, &b.intent, work).is_err());
        } else {
            let ceiling = Instant::now() + work.remaining().unwrap();
            let mut read = NativeProfileJournalReadV1::prepare(&a.native, &a.intent, work).unwrap();
            let mut result = retained(&mut read, &mut a, ceiling, 4);
            assert!(
                result
                    .with_native_view(&b.native, &b.intent, |_| panic!("foreign journal exposed"))
                    .is_err()
            );
            assert!(
                result
                    .with_native_view(&a.native, &a.intent, |_| ())
                    .is_err()
            );
            drop((read, result));
        }
        a.replies.assert_empty();
        b.replies.assert_empty();
        a.core.close();
        b.core.close();
        drop(intake);
        a.finish(&local).await;
        b.finish(&local).await;
    }
}
