//! Controlled fixed native replies through real core pipes; no child/desktop/auth acceptance.
#[path = "native_client_journal_tests.rs"]
mod dispatch_tests;
use super::*;
use crate::integration_evidence::contact_confirmation_intent::tests::journal_model;
use wobbegong_secure_repository::{
    ContactConfirmationPhaseV1, RepositoryContractModel, RepositoryMutation, RepositoryTransaction,
};

fn model_reply(
    read: &mut NativeProfileJournalReadV1,
    f: &mut Fixture,
    ceiling: Instant,
    model: &RepositoryContractModel,
) -> (NativeProfileJournalV1, Instant) {
    assert!(poll(read, f).is_pending());
    let (deadline, accepted) = f.replies.respond_journal_model_before(ceiling, model);
    assert!(accepted);
    let Poll::Ready(Ok(data)) = poll(read, f) else {
        panic!("missing model journal reply")
    };
    (read.finish(data).unwrap(), deadline)
}
fn first_model(
    f: &mut Fixture,
    model: &RepositoryContractModel,
) -> (
    CoreContactJournalHandoffV1,
    NativeProfileJournalV1,
    Vec<(ReferenceKindV1, [u8; 16])>,
    Instant,
) {
    let (intake, mut read, ceiling) = read(f);
    let (mut page, deadline) = model_reply(&mut read, f, ceiling, model);
    let names = deliver(f, &mut page);
    (intake, page, names, deadline)
}
fn release_operations(f: &mut Fixture, names: &[(ReferenceKindV1, [u8; 16])]) {
    for (kind, name) in names {
        if *kind == ReferenceKindV1::ContactOperation {
            release(f, *kind, name);
        }
    }
}
fn next_work(
    f: &mut Fixture,
    intake: &mut CoreContactJournalHandoffV1,
    number: u64,
    cursor: &[u8; 16],
) -> CoreContactJournalWorkV1 {
    queue(
        &mut f.core,
        &mut f.client,
        number,
        UntrustedCommandV1::ListContactOperations {
            cursor: Some(UntrustedReferenceV1::new(ReferenceKindV1::Cursor, cursor).unwrap()),
        },
    );
    accepted(
        &mut f.core,
        &mut f.client,
        number,
        CommandKindV1::ListContactOperations,
    );
    let mut work = None;
    bounded(|| {
        f.core.poll_once().unwrap();
        work = intake.take_request().unwrap();
        work.is_some()
    });
    let work = work.unwrap();
    assert_eq!(work.is_continuation(), Ok(true));
    work
}
fn deliver_next(
    f: &mut Fixture,
    page: &mut NativeProfileJournalV1,
    number: u64,
    count: usize,
    more: bool,
) -> Vec<(ReferenceKindV1, [u8; 16])> {
    page.record_core_completion(&mut f.core, &f.native, &f.intent)
        .unwrap();
    completed(
        &mut f.core,
        &mut f.client,
        number,
        CommandKindV1::ListContactOperations,
        ViewKindV1::ContactOperationList,
    );
    assert_eq!(
        f.client.consume_view(number),
        Ok(ViewControlResultV1::Queued)
    );
    assert!(matches!(event(&mut f.core, &mut f.client),
        PeerRequestEventV1::View(PeerViewEventV1::Available { request_number,
            kind: ViewKindV1::ContactOperationList }) if request_number == number));
    f.client
        .with_peer_view(number, |view| {
            let UntrustedViewV1::ContactOperationList { entries, cursor } = view else {
                unreachable!()
            };
            assert_eq!(entries.len(), count);
            assert_eq!(cursor.is_some(), more);
            let mut names: Vec<_> = (0..entries.len())
                .map(|i| {
                    let entry = entries.get(i).unwrap();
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
fn claims(
    f: &Fixture,
    page: &mut NativeProfileJournalV1,
    names: &[(ReferenceKindV1, [u8; 16])],
) -> Vec<wobbegong_secure_repository::ContactConfirmationClaimV1> {
    names
        .iter()
        .filter(|(kind, _)| *kind == ReferenceKindV1::ContactOperation)
        .map(|(kind, name)| {
            page.with_native_operation(
                &f.native,
                &f.intent,
                &UntrustedReferenceV1::new(*kind, name).unwrap(),
                crate::integration_evidence::ContactJournalEntryV1::claim,
            )
            .unwrap()
            .unwrap()
        })
        .collect()
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn journal_native_three_pages_move_original_snapshot_after_normal_parent_retirement() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let model = journal_model(65);
    let (mut intake, mut page, mut names, deadline) = first_model(&mut f, &model);
    let mut actual = claims(&f, &mut page, &names);
    let mut all_names = names.clone();
    for (number, count, more) in [(5, 32, true), (6, 1, false)] {
        let mut old_guard = page.native_output_constraint(&f.native, &f.intent).unwrap();
        release_operations(&mut f, &names);
        ack(&mut f.core, &mut f.client, number - 1);
        tokio::time::advance(Duration::from_secs(3)).await;
        let work = next_work(&mut f, &mut intake, number, &names.last().unwrap().1);
        let mut read = page
            .prepare_continuation(&f.native, &f.intent, work)
            .unwrap();
        bounded(|| {
            f.core.poll_once().unwrap();
            !page.is_core_current().unwrap()
        });
        assert!(old_guard.check_current().is_err());
        // This is normal core retirement, not sticky native failure.
        drop((old_guard, page));
        let (mut next, continued_deadline) = model_reply(&mut read, &mut f, deadline, &model);
        assert!(continued_deadline <= deadline);
        names = deliver_next(&mut f, &mut next, number, count, more);
        assert!(
            names
                .iter()
                .all(|(_, n)| all_names.iter().all(|(_, old)| n != old))
        );
        all_names.extend_from_slice(&names);
        actual.extend(claims(&f, &mut next, &names));
        next.native_output_constraint(&f.native, &f.intent)
            .unwrap()
            .check_current()
            .unwrap();
        page = next;
    }
    let expected: Vec<_> = model
        .contact_confirmations()
        .map(wobbegong_secure_repository::ContactConfirmationRecordV1::claim)
        .collect();
    assert!(actual.eq(&expected));
    release_operations(&mut f, &names);
    ack(&mut f.core, &mut f.client, 6);
    bounded(|| {
        f.core.poll_once().unwrap();
        !page.is_core_current().unwrap()
    });
    f.replies.assert_empty();
    f.core.close();
    drop((page, intake));
    f.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn journal_native_continuation_refuses_changed_snapshot_without_restarting_scan() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let mut model = journal_model(33);
    let (mut intake, mut first, names, deadline) = first_model(&mut f, &model);
    release_operations(&mut f, &names);
    let work = next_work(&mut f, &mut intake, 5, &names.last().unwrap().1);
    let mut read = first
        .prepare_continuation(&f.native, &f.intent, work)
        .unwrap();
    let claim = model
        .contact_confirmations()
        .find(|record| record.phase() == ContactConfirmationPhaseV1::Prepared)
        .unwrap()
        .claim();
    model
        .transact(
            RepositoryTransaction::new_canonical(
                model.profile(),
                model.anchor(),
                vec![RepositoryMutation::AbandonContactConfirmation(claim)],
            )
            .unwrap(),
        )
        .unwrap();
    assert!(poll(&mut read, &f).is_pending());
    assert!(!f.replies.respond_journal_model_before(deadline, &model).1);
    assert!(matches!(poll(&mut read, &f), Poll::Ready(Err(_))));
    f.replies.assert_empty();
    assert!(f.core.poll_once().is_err());
    drop((read, first, intake));
    f.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn journal_native_first_reader_cannot_accept_continuation_work() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let model = journal_model(33);
    let (mut intake, first, names, _) = first_model(&mut f, &model);
    release_operations(&mut f, &names);
    let work = next_work(&mut f, &mut intake, 5, &names.last().unwrap().1);
    assert!(NativeProfileJournalReadV1::prepare(&f.native, &f.intent, work).is_err());
    f.replies.assert_empty();
    assert!(f.core.poll_once().is_err());
    drop((first, intake));
    f.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn journal_native_continuation_rechecks_original_owners_at_each_read_stage() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for phase in 0..3 {
        for cut in 0..6 {
            let files = Files::new();
            let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
            let local = LocalSet::new();
            let mut f = Fixture::new(&local, &registry);
            let model = journal_model(33);
            let (mut intake, mut first, names, deadline) = first_model(&mut f, &model);
            release_operations(&mut f, &names);
            let work = next_work(&mut f, &mut intake, 5, &names.last().unwrap().1);
            let mut read = first
                .prepare_continuation(&f.native, &f.intent, work)
                .unwrap();
            if phase > 0 {
                assert!(poll(&mut read, &f).is_pending());
            }
            if phase == 2 {
                assert!(f.replies.respond_journal_model_before(deadline, &model).1);
            }
            lose(&mut f, cut).await;
            assert!(matches!(poll(&mut read, &f), Poll::Ready(Err(_))));
            if phase == 1 {
                drop(f.replies.take_cancelled_journal());
            }
            // Native cleanup disconnects its queue; other losses leave it empty.
            if cut != 2 {
                f.replies.assert_empty();
            }
            f.core.close();
            drop((read, first, intake));
            f.finish(&local).await;
        }
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn journal_native_observed_loss_revokes_queued_successor_after_same_epoch_restoration() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for partial in [false, true] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let original = *f.native.controller.as_ref().unwrap().status.borrow();
        let (status, receive) = tokio::sync::watch::channel(original);
        f.native.controller.as_mut().unwrap().status = receive;
        let model = journal_model(33);
        let (mut intake, mut first, names, deadline) = first_model(&mut f, &model);
        release_operations(&mut f, &names);
        let work = next_work(&mut f, &mut intake, 5, &names.last().unwrap().1);
        let mut read = first
            .prepare_continuation(&f.native, &f.intent, work)
            .unwrap();
        let (mut second, _) = model_reply(&mut read, &mut f, deadline, &model);
        let mut old_pair = OutputPair::new();
        let mut next_pair = OutputPair::new();
        old_pair
            .core
            .queue_constrained_data(
                &[0xb4; 32],
                first
                    .native_output_constraint(&f.native, &f.intent)
                    .unwrap(),
            )
            .unwrap();
        next_pair
            .core
            .queue_constrained_data(
                &vec![0xb5; 65_536],
                second
                    .native_output_constraint(&f.native, &f.intent)
                    .unwrap(),
            )
            .unwrap();
        if partial {
            next_pair.core.begin_output_retirement().unwrap();
            assert!(next_pair.drive(true));
            assert!(next_pair.drive(true));
            assert_eq!(next_pair.read(), Ok(4096));
        }
        status.send_modify(|s| s.state = FirstDeviceUnlockStateV1::Locked);
        assert!(old_pair.core.poll_once().is_err());
        assert_eq!(old_pair.read(), Ok(0));
        status.send_replace(original);
        assert_eq!(f.native.state(), FirstDeviceUnlockStateV1::Unlocked);
        assert!(!next_pair.drive(partial));
        assert!(next_pair.core.is_closed());
        assert_eq!(next_pair.read(), Ok(0));
        assert!(
            second
                .with_native_view(&f.native, &f.intent, |_| ())
                .is_err()
        );
        f.core.close();
        drop((first, second, read, old_pair, next_pair, intake));
        f.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn journal_native_continuation_cannot_substitute_foreign_equal_numbered_parent() {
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
    let model = journal_model(33);
    let (intake_a, mut first_a, _, _) = first_model(&mut a, &model);
    let (mut intake_b, first_b, names, _) = first_model(&mut b, &model);
    release_operations(&mut b, &names);
    let work = next_work(&mut b, &mut intake_b, 5, &names.last().unwrap().1);
    assert!(
        first_a
            .prepare_continuation(&a.native, &a.intent, work)
            .is_err()
    );
    a.replies.assert_empty();
    b.replies.assert_empty();
    assert!(a.core.poll_once().is_err());
    assert!(b.core.poll_once().is_err());
    drop((first_a, first_b, intake_a, intake_b));
    a.finish(&local).await;
    b.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn journal_native_cancelled_continuation_retains_actual_queued_backing_only() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let weak = Rc::downgrade(f.native.binding.as_ref().unwrap());
    let model = journal_model(33);
    let (mut intake, mut first, names, deadline) = first_model(&mut f, &model);
    release_operations(&mut f, &names);
    let work = next_work(&mut f, &mut intake, 5, &names.last().unwrap().1);
    let mut read = first
        .prepare_continuation(&f.native, &f.intent, work)
        .unwrap();
    assert!(poll(&mut read, &f).is_pending());
    let queued = f.replies.take_journal_before(deadline);
    drop(read);
    assert!(queued.reply.is_closed());
    assert!(f.core.poll_once().is_err());
    drop((first, intake));
    f.finish(&local).await;
    assert!(weak.upgrade().is_none());
    let mut competitor = registry.attach().unwrap();
    competitor.select(ProfileSlotV1::One).unwrap();
    assert!(StoragePoolV1::new().is_err());
    drop(queued);
    assert!(StoragePoolV1::new().is_ok());
}
