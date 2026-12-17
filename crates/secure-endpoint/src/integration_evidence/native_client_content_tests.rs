//! Component dispatch checks; no actual-child, human or desktop acceptance.
use super::*;
use crate::integration_evidence::{NativeProfileMessagePageV1, NativeProfileMessageReadV1};
use wobbegong_secure_client_session::{CoreMessagePageHandoffV1, CoreMessagePageWorkV1};

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn actual_core_owner_check_enforces_all_retained_native_guards() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for loss in 0..3 {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        f.replies.seed_message_snapshot();
        let mut catalogue = populated(&mut f, 2);
        let names = lookup_names(&mut catalogue, &f);
        publish_catalogue(&mut catalogue, &mut f);
        let mut handoff = f.core.install_message_page_handoff(&f.handoff).unwrap();
        let work = message_work(&mut f, &mut handoff, &names[0]);
        let mut read = catalogue
            .prepare_message(&f.native, &f.intent, work)
            .unwrap();
        assert!(poll_message(&mut read, &catalogue, &f).is_pending());
        f.replies
            .respond_message_before(Instant::now() + Duration::from_secs(30), false);
        let Poll::Ready(Ok(mut page)) = poll_message(&mut read, &catalogue, &f) else {
            panic!("missing retained message page");
        };
        page.record_core_completion(&catalogue, &mut f.core, &f.native, &f.intent)
            .unwrap();
        let mut page = Some(page);
        let owner = &f.native.binding.as_ref().unwrap().attachment;
        // This is the same core method used by the actual-child adapter. It
        // checks retained guards even without driving protocol input or output.
        f.core.check_owned_unlock_intent(&f.intent, owner).unwrap();
        assert!(catalogue.is_core_current().unwrap());
        assert!(page.as_ref().unwrap().is_core_current().unwrap());
        match loss {
            0 => f.replies.advance_epoch(),
            1 => tokio::time::advance(Duration::from_secs(30)).await,
            2 => drop(page.take().unwrap()),
            _ => unreachable!(),
        }
        // Local catalogue bookkeeping alone still looks current. It is never
        // substituted for the actual core's retained native/output constraints.
        assert!(catalogue.is_core_current().unwrap());
        assert!(f.core.check_owned_unlock_intent(&f.intent, owner).is_err());
        assert!(f.core.poll_once().is_err());
        f.core.close();
        drop((page, read, handoff, catalogue));
        f.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn concrete_dispatch_storage_fits_its_fixed_precharge() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let f = Fixture::new(&local, &registry);
    let bytes = std::mem::size_of::<super::super::super::super::client_content::Contents>() + 512;
    assert!(
        bytes <= f.handoff.driver_backing_limit(),
        "driver bytes {bytes}"
    );
    f.finish(&local).await;
}

fn message_work(
    f: &mut Fixture,
    handoff: &mut CoreMessagePageHandoffV1,
    name: &LookupName,
) -> CoreMessagePageWorkV1 {
    queue(
        &mut f.core,
        &mut f.client,
        5,
        UntrustedCommandV1::ReadPage {
            conversation: name.reference(),
            count: 64,
            cursor: None,
        },
    );
    accepted(&mut f.core, &mut f.client, 5, CommandKindV1::ReadPage);
    let mut work = None;
    bounded(|| {
        f.core.poll_once().unwrap();
        work = handoff.take_request().unwrap();
        work.is_some()
    });
    work.unwrap()
}

fn poll_message(
    read: &mut NativeProfileMessageReadV1,
    catalogue: &NativeProfileCatalogueV1,
    f: &Fixture,
) -> Poll<std::result::Result<NativeProfileMessagePageV1, NativeProfileLifecycleErrorV1>> {
    read.poll_native(
        &mut Context::from_waker(Waker::noop()),
        catalogue,
        &f.native,
        &f.intent,
    )
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_catalogue_dispatch_matches_exact_predecessor_without_consuming_it() {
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
    let mut a = Fixture::for_slot(&local, &registry, ProfileSlotV1::One);
    let mut b = Fixture::in_pool(&local, &registry, ProfileSlotV1::Two, a.pool.clone());
    let mut original = populated(&mut a, 1);
    let names = lookup_names(&mut original, &a);
    publish_catalogue(&mut original, &mut a);
    let mut foreign = populated(&mut b, 1);
    publish_catalogue(&mut foreign, &mut b);
    let work = continuation_work(&mut a, names.last().unwrap());
    for _ in 0..2 {
        assert_eq!(original.matches_continuation(&work), Ok(true));
        assert_eq!(foreign.matches_continuation(&work), Ok(false));
    }
    let read = original
        .prepare_continuation(&a.native, &a.intent, work)
        .unwrap();
    let (next, _) = populated_read(&mut a, read, Instant::now() + Duration::from_secs(30));
    a.core.close();
    b.core.close();
    drop((next, original, foreign));
    a.finish(&local).await;
    b.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_message_dispatch_matches_exact_catalogue_and_rechecks_released_target() {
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
    let mut a = Fixture::for_slot(&local, &registry, ProfileSlotV1::One);
    let mut b = Fixture::in_pool(&local, &registry, ProfileSlotV1::Two, a.pool.clone());
    let mut original = populated(&mut a, 1);
    let names = lookup_names(&mut original, &a);
    publish_catalogue(&mut original, &mut a);
    let mut foreign = populated(&mut b, 1);
    publish_catalogue(&mut foreign, &mut b);
    let mut handoff = a.core.install_message_page_handoff(&a.handoff).unwrap();
    let work = message_work(&mut a, &mut handoff, &names[0]);
    for _ in 0..2 {
        assert_eq!(original.matches_message(&work), Ok(true));
        assert_eq!(foreign.matches_message(&work), Ok(false));
    }
    release_lookup_name(&mut a.core, &mut a.client, &names[0]);
    assert!(original.matches_message(&work).is_err());
    assert!(foreign.matches_message(&work).is_err());
    a.core.close();
    b.core.close();
    drop((work, handoff, original, foreign));
    a.finish(&local).await;
    b.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_message_retirement_observation_is_only_for_drop_not_native_authority() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for lose_native in [false, true] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        f.replies.seed_message_snapshot();
        let mut catalogue = populated(&mut f, 2);
        let names = lookup_names(&mut catalogue, &f);
        publish_catalogue(&mut catalogue, &mut f);
        let mut handoff = f.core.install_message_page_handoff(&f.handoff).unwrap();
        let work = message_work(&mut f, &mut handoff, &names[0]);
        let mut read = catalogue
            .prepare_message(&f.native, &f.intent, work)
            .unwrap();
        assert!(poll_message(&mut read, &catalogue, &f).is_pending());
        f.replies
            .respond_message_before(Instant::now() + Duration::from_secs(30), false);
        let Poll::Ready(Ok(mut page)) = poll_message(&mut read, &catalogue, &f) else {
            panic!("missing message page");
        };
        assert!(page.is_core_current().is_err());
        page.record_core_completion(&catalogue, &mut f.core, &f.native, &f.intent)
            .unwrap();
        assert_eq!(page.is_core_current(), Ok(true));
        completed(
            &mut f.core,
            &mut f.client,
            5,
            CommandKindV1::ReadPage,
            ViewKindV1::MessagePage,
        );
        assert_eq!(f.client.consume_view(5), Ok(ViewControlResultV1::Queued));
        assert!(matches!(
            event(&mut f.core, &mut f.client),
            PeerRequestEventV1::View(PeerViewEventV1::Available {
                request_number: 5,
                kind: ViewKindV1::MessagePage
            })
        ));
        if lose_native {
            f.replies.advance_epoch();
            assert_eq!(page.is_core_current(), Ok(true)); // Deliberately core bookkeeping only.
            assert!(
                page.native_output_constraint(&catalogue, &f.native, &f.intent)
                    .is_err()
            );
            assert!(page.is_core_current().is_err());
            assert!(f.core.poll_once().is_err());
        } else {
            ack(&mut f.core, &mut f.client, 5);
            bounded(|| {
                f.core.poll_once().unwrap();
                !page.is_core_current().unwrap()
            });
            assert!(catalogue.is_core_current().unwrap());
            assert!(page.check_native(&catalogue, &f.native, &f.intent).is_err());
        }
        f.core.close();
        drop((page, read, handoff, catalogue));
        f.finish(&local).await;
    }
}
