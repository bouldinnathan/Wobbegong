//! Routing and whole-core guard evidence; actual-child acceptance is separate.
use super::*;

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn journal_dispatch_matches_exact_predecessor_without_consuming_native_cursor() {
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
    let (mut intake_a, mut first, names, deadline) = first_model(&mut a, &model);
    let (intake_b, foreign, _, _) = first_model(&mut b, &model);
    release_operations(&mut a, &names);
    let work = next_work(&mut a, &mut intake_a, 5, &names.last().unwrap().1);
    for _ in 0..2 {
        assert_eq!(first.matches_continuation(&work), Ok(true));
        assert_eq!(foreign.matches_continuation(&work), Ok(false));
    }
    let mut read = first
        .prepare_continuation(&a.native, &a.intent, work)
        .unwrap();
    let (mut next, _) = model_reply(&mut read, &mut a, deadline, &model);
    let names = deliver_next(&mut a, &mut next, 5, 1, false);
    assert_eq!(claims(&a, &mut next, &names).len(), 1);
    a.replies.assert_empty();
    b.replies.assert_empty();
    a.core.close();
    b.core.close();
    drop((first, foreign, next, read, intake_a, intake_b));
    a.finish(&local).await;
    b.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn journal_core_owner_check_enforces_native_guards_without_read_or_protocol_progress() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for cut in 0..3 {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let (intake, mut value) = journal(&mut f, 4);
        deliver(&mut f, &mut value);
        let mut value = Some(value);
        assert_eq!(value.as_ref().unwrap().is_core_current(), Ok(true));
        f.core
            .check_owned_unlock_intent(&f.intent, &f.native.binding.as_ref().unwrap().attachment)
            .unwrap();
        match cut {
            0 => f.replies.advance_epoch(),
            1 => tokio::time::advance(Duration::from_secs(21)).await,
            _ => drop(value.take()),
        }
        if let Some(value) = &value {
            // Bookkeeping alone still appears current, and grants no output/read.
            assert_eq!(value.is_core_current(), Ok(true));
        }
        assert!(
            f.core
                .check_owned_unlock_intent(
                    &f.intent,
                    &f.native.binding.as_ref().unwrap().attachment
                )
                .is_err()
        );
        assert!(f.core.poll_once().is_err());
        f.core.close();
        drop((value, intake));
        f.finish(&local).await;
    }
}
