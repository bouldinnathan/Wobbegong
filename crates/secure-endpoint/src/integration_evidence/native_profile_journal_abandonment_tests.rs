//! Real core pipes and fixed sealed-model replies; not actual child/custody/desktop proof.
#[path = "native_profile_abandonment_delivery_tests.rs"]
mod delivery_tests;
#[cfg(feature = "native-linux-authentication-host-evidence")]
#[path = "native_client_abandonment_tests.rs"]
mod dispatch_tests;
use super::*;
use crate::integration_evidence::contact_confirmation_intent::{recovery, tests::journal_model};
use crate::integration_evidence::first_device::native_custody::lifecycle::{
    Command, Response, contact_recovery::AbandonmentCheck,
};
use crate::integration_evidence::{NativeLifecycleErrorV1, tests::storage_keys};
use crate::integration_evidence::{
    NativeProfileAbandonmentCheckV1, NativeProfileAbandonmentReadV1,
};
use wobbegong_secure_client_contract::response::RefusalV1;
use wobbegong_secure_client_session::{
    CoreContactAbandonmentPreviewHandoffV1, CoreContactAbandonmentPreviewWorkV1,
};
use wobbegong_secure_repository::{
    RepositoryContractModel, RepositoryMutation, RepositoryTransaction,
};

struct Setup {
    _journal: CoreContactJournalHandoffV1,
    intake: CoreContactAbandonmentPreviewHandoffV1,
    page: Option<NativeProfileJournalV1>,
    model: RepositoryContractModel,
    name: [u8; 16],
    ceiling: Instant,
}
impl Setup {
    fn new(f: &mut Fixture) -> Self {
        let model = journal_model(4);
        let (journal, mut read, ceiling) = read(f);
        assert!(poll(&mut read, f).is_pending());
        let (ceiling, accepted) = f.replies.respond_journal_model_before(ceiling, &model);
        assert!(accepted);
        let Poll::Ready(Ok(data)) = poll(&mut read, f) else {
            panic!("missing original journal")
        };
        let mut page = read.finish(data).unwrap();
        let names = deliver(f, &mut page);
        let ordinal = model
            .contact_confirmations()
            .position(|entry| {
                entry.phase() == wobbegong_secure_repository::ContactConfirmationPhaseV1::Prepared
            })
            .unwrap();
        let name = names[ordinal].1;
        let intake = f
            .core
            .install_contact_abandonment_preview_handoff(&journal)
            .unwrap();
        Self {
            _journal: journal,
            intake,
            page: Some(page),
            model,
            name,
            ceiling,
        }
    }
    fn work(&mut self, f: &mut Fixture) -> CoreContactAbandonmentPreviewWorkV1 {
        queue(
            &mut f.core,
            &mut f.client,
            5,
            UntrustedCommandV1::PrepareContactAbandonment {
                operation: UntrustedReferenceV1::new(ReferenceKindV1::ContactOperation, &self.name)
                    .unwrap(),
            },
        );
        accepted(
            &mut f.core,
            &mut f.client,
            5,
            CommandKindV1::PrepareContactAbandonment,
        );
        let mut work = None;
        bounded(|| {
            f.core.poll_once().unwrap();
            work = self.intake.take_request().unwrap();
            work.is_some()
        });
        work.unwrap()
    }
    fn begin(&mut self, f: &mut Fixture) -> NativeProfileAbandonmentReadV1 {
        let work = self.work(f);
        self.page
            .as_mut()
            .unwrap()
            .prepare_abandonment(&f.native, &f.intent, work)
            .unwrap()
    }
    fn respond(&self, f: &mut Fixture, variant: u8) -> bool {
        let request = f.replies.take_abandonment_before(self.ceiling);
        let Command::CheckContactAbandonment(mut job) = request.command else {
            unreachable!()
        };
        assert!(job.data.is_some());
        // Measure the actual fixed backend futures without polling or granting
        // these locked test owners custody. Both roles must fit the same charge.
        let mut first = crate::integration_evidence::NativeFirstDeviceSessionV1::locked();
        let mut recovered = crate::integration_evidence::NativeRecoveredDeviceSessionV1::locked();
        for bytes in [
            std::mem::size_of_val(&first.check_contact_abandonment_v1(&job.entry)),
            std::mem::size_of_val(&recovered.check_contact_abandonment_v1(&job.entry)),
        ] {
            job.check_operation_backing(bytes).unwrap();
        }
        assert!(job.check_operation_backing(usize::MAX).is_err());
        let foreign = (variant == 2).then(|| journal_model(1));
        let foreign_entry = foreign.as_ref().map(|model| {
            recovery::read(
                model,
                model.anchor(),
                &crate::integration_evidence::ContactJournalRequestV1::first(),
                &storage_keys(),
            )
            .unwrap()
            .into_parts()
            .0
            .pop()
            .unwrap()
        });
        let model = foreign.as_ref().unwrap_or(&self.model);
        let checked = recovery::check_abandonment(
            model,
            model.anchor(),
            foreign_entry.as_ref().unwrap_or(&job.entry),
            &storage_keys(),
        );
        let accepted = checked.is_ok();
        if variant == 1 {
            job.data = None;
        }
        let response = checked
            .map(|value| Response::ContactAbandonmentChecked(Box::new(job.finish(value))))
            .map_err(|_| NativeLifecycleErrorV1::Interrupted);
        assert!(request.reply.send(response).is_ok());
        accepted
    }
}
fn poll_check(
    read: &mut NativeProfileAbandonmentReadV1,
    f: &Fixture,
) -> Poll<Result<AbandonmentCheck>> {
    read.poll_native(
        &mut Context::from_waker(std::task::Waker::noop()),
        &f.native,
        &f.intent,
    )
}
fn completed_check(
    s: &Setup,
    read: &mut NativeProfileAbandonmentReadV1,
    f: &mut Fixture,
) -> NativeProfileAbandonmentCheckV1 {
    assert!(poll_check(read, f).is_pending());
    assert!(s.respond(f, 0));
    let Poll::Ready(Ok(data)) = poll_check(read, f) else {
        panic!("missing preflight result")
    };
    read.finish(data).unwrap()
}
fn invalidate_snapshot(f: &Fixture) {
    let counter = f
        .native
        .controller
        .as_ref()
        .unwrap()
        .snapshot
        .upgrade()
        .unwrap();
    counter.set(counter.get().unwrap().checked_add(1));
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn retained_abandonment_preserves_exact_entry_original_deadline_and_no_success() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let mut s = Setup::new(&mut f);
    tokio::time::advance(Duration::from_secs(5)).await;
    let mut read = s.begin(&mut f);
    let mut result = completed_check(&s, &mut read, &mut f);
    let expected = s
        .model
        .contact_confirmations()
        .find(|entry| {
            entry.phase() == wobbegong_secure_repository::ContactConfirmationPhaseV1::Prepared
        })
        .unwrap();
    assert!(
        result
            .with_native_entry(&f.native, &f.intent, |e| e.claim() == expected.claim()
                && e.binding() == expected.intent().binding()
                && e.result_commit().is_none())
            .unwrap()
    );
    ack(&mut f.core, &mut f.client, 4);
    result
        .with_native_entry(&f.native, &f.intent, |_| ())
        .unwrap();
    assert_eq!(
        format!("{read:?}"),
        "NativeProfileAbandonmentReadV1([redacted])"
    );
    assert_eq!(
        format!("{result:?}"),
        "NativeProfileAbandonmentCheckV1([redacted])"
    );
    f.replies.assert_empty();
    result.refuse_unavailable().unwrap();
    assert!(matches!(
        event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Terminal {
            request_number: 5,
            completion: CompletionV1::Refused,
            refusal: Some(RefusalV1::Unavailable),
            ..
        }
    ));
    assert_eq!(f.client.consume_view(5), Ok(ViewControlResultV1::NoView));
    f.core.close();
    drop((s, read));
    f.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn retained_abandonment_pending_and_buffered_reads_revoke_on_original_losses() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for phase in 0..3 {
        for cut in 0..9 {
            let files = Files::new();
            let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
            let local = LocalSet::new();
            let mut f = Fixture::new(&local, &registry);
            let mut s = Setup::new(&mut f);
            let mut read = s.begin(&mut f);
            if phase > 0 {
                assert!(poll_check(&mut read, &f).is_pending());
            }
            if phase == 2 {
                assert!(s.respond(&mut f, 0));
            }
            match cut {
                0..=5 => lose(&mut f, cut).await,
                6 => invalidate_snapshot(&f),
                7 => drop(s.page.take()),
                8 => release(&mut f, ReferenceKindV1::ContactOperation, &s.name),
                _ => unreachable!(),
            }
            assert!(matches!(poll_check(&mut read, &f), Poll::Ready(Err(_))));
            assert!(matches!(poll_check(&mut read, &f), Poll::Ready(Err(_))));
            if phase == 1 {
                drop(f.replies.take_cancelled_abandonment());
            } else if cut != 2 {
                f.replies.assert_empty();
            }
            f.core.close();
            drop((s, read));
            f.finish(&local).await;
        }
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn retained_abandonment_retained_borrow_rechecks_release_write_start_and_unwind() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for cut in 0..5 {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let mut s = Setup::new(&mut f);
        let mut read = s.begin(&mut f);
        let mut value = completed_check(&s, &mut read, &mut f);
        if cut == 0 {
            assert!(
                catch_unwind(AssertUnwindSafe(|| value.with_native_entry(
                    &f.native,
                    &f.intent,
                    |_| panic!("controlled preflight borrow unwind")
                )))
                .is_err()
            );
        } else if cut == 1 {
            assert!(
                value
                    .with_native_entry(&f.native, &f.intent, |_| invalidate_snapshot(&f))
                    .is_err()
            );
        } else {
            match cut {
                2 => drop(s.page.take()),
                3 => release(&mut f, ReferenceKindV1::ContactOperation, &s.name),
                4 => lose(&mut f, 4).await,
                _ => unreachable!(),
            }
        }
        assert!(
            value
                .with_native_entry(&f.native, &f.intent, |_| ())
                .is_err()
        );
        assert!(
            value
                .with_native_entry(&f.native, &f.intent, |_| ())
                .is_err()
        );
        f.core.close();
        drop((value, read, s));
        f.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn retained_abandonment_cancelled_caller_keeps_actual_native_backing_charged() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let mut s = Setup::new(&mut f);
    let mut read = s.begin(&mut f);
    assert!(poll_check(&mut read, &f).is_pending());
    drop(read);
    let queued = f.replies.take_cancelled_abandonment();
    f.core.close();
    drop(s);
    f.finish(&local).await;
    assert!(StoragePoolV1::new().is_err());
    drop(queued);
    assert!(StoragePoolV1::new().is_ok());
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn retained_abandonment_rejects_uncharged_substituted_or_changed_snapshot_result() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for variant in 1..=3 {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let mut s = Setup::new(&mut f);
        let mut read = s.begin(&mut f);
        assert!(poll_check(&mut read, &f).is_pending());
        if variant == 3 {
            s.model
                .transact(
                    RepositoryTransaction::new_canonical(
                        s.model.profile(),
                        s.model.anchor(),
                        vec![RepositoryMutation::ClaimReplay(
                            crate::integration_evidence::opaque_state_handle().unwrap(),
                        )],
                    )
                    .unwrap(),
                )
                .unwrap();
        }
        assert_eq!(s.respond(&mut f, variant), variant != 3);
        match poll_check(&mut read, &f) {
            Poll::Ready(Ok(data)) => assert!(read.finish(data).is_err()),
            Poll::Ready(Err(_)) => assert_eq!(variant, 3),
            Poll::Pending => panic!("missing bounded preflight refusal"),
        }
        f.core.close();
        drop((s, read));
        f.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn retained_abandonment_refuses_foreign_original_native_or_unlock_before_queue() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for foreign_unlock in [false, true] {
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
        let mut s = Setup::new(&mut a);
        let work = s.work(&mut a);
        let result = if foreign_unlock {
            s.page
                .as_mut()
                .unwrap()
                .prepare_abandonment(&a.native, &b.intent, work)
        } else {
            s.page
                .as_mut()
                .unwrap()
                .prepare_abandonment(&b.native, &a.intent, work)
        };
        assert!(result.is_err());
        a.replies.assert_empty();
        b.replies.assert_empty();
        a.core.close();
        b.core.close();
        drop(s);
        a.finish(&local).await;
        b.finish(&local).await;
    }
}
