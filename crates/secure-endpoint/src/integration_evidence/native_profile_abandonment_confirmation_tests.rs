//! Controlled native replies and synthetic unlock; no actual authentication/GUI proof.
#[path = "native_profile_abandonment_authentication_backing_tests.rs"]
mod authentication_backing_tests;
#[cfg(all(
    feature = "native-linux-core-attempt-composition-tests",
    feature = "native-linux-authentication-host-tests"
))]
#[path = "native_profile_abandonment_composition_tests.rs"]
mod composition_tests;
#[cfg(feature = "native-linux-authentication-host-evidence")]
#[path = "native_profile_abandonment_authentication_tests.rs"]
mod fresh_authentication_tests;
use super::*;
use crate::integration_evidence::NativeProfileAbandonmentConfirmationV1;
use wobbegong_secure_client_session::{
    CoreContactAbandonmentConfirmationHandoffV1, CoreContactAbandonmentConfirmationWorkV1,
};

fn start(
    f: &mut Fixture,
    setup: &Setup,
    value: &mut NativeProfileAbandonmentCheckV1,
) -> (
    CoreContactAbandonmentConfirmationHandoffV1,
    CoreContactAbandonmentConfirmationWorkV1,
) {
    let mut intake = f
        .core
        .install_contact_abandonment_confirmation_handoff(&setup.intake)
        .unwrap();
    stage_preview(f, value);
    f.client.consume_view(5).unwrap();
    assert!(matches!(
        event(&mut f.core, &mut f.client),
        PeerRequestEventV1::View(PeerViewEventV1::Available {
            request_number: 5,
            kind: ViewKindV1::ContactAbandonmentPreview,
        })
    ));
    let name = f
        .client
        .with_peer_view(5, |view| {
            let UntrustedViewV1::ContactAbandonmentPreview { intent, .. } = view else {
                unreachable!()
            };
            *intent.opaque()
        })
        .unwrap()
        .unwrap();
    queue(
        &mut f.core,
        &mut f.client,
        6,
        UntrustedCommandV1::AbandonContactOperation {
            intent: UntrustedReferenceV1::new(ReferenceKindV1::Intent, &name).unwrap(),
        },
    );
    accepted(
        &mut f.core,
        &mut f.client,
        6,
        CommandKindV1::AbandonContactOperation,
    );
    let mut work = None;
    bounded(|| {
        f.core.poll_once().unwrap();
        work = intake.take_request().unwrap();
        work.is_some()
    });
    (intake, work.unwrap())
}
fn retained(
    f: &mut Fixture,
) -> (
    Setup,
    NativeProfileAbandonmentCheckV1,
    CoreContactAbandonmentConfirmationHandoffV1,
    NativeProfileAbandonmentConfirmationV1,
) {
    let (setup, mut value) = checked(f);
    let (intake, work) = start(f, &setup, &mut value);
    let owner = value
        .prepare_confirmation(&f.native, &f.intent, work)
        .unwrap();
    (setup, value, intake, owner)
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn abandonment_confirmation_native_moves_exact_check_once_without_requery_or_lease() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let (setup, mut value) = checked(&mut f);
    let expected = value
        .with_native_entry(&f.native, &f.intent, |entry| {
            entry.copy_for_preflight().unwrap()
        })
        .unwrap();
    let (intake, work) = start(&mut f, &setup, &mut value);
    let weak = Rc::downgrade(f.native.binding.as_ref().unwrap());
    let strong = weak.strong_count();
    let mut owner = value
        .prepare_confirmation(&f.native, &f.intent, work)
        .unwrap();
    assert_eq!(weak.strong_count(), strong);
    assert!(
        value
            .with_native_entry(&f.native, &f.intent, |_| ())
            .is_err()
    );
    owner
        .with_native_entry(&f.native, &f.intent, |entry| {
            assert!(entry.same_snapshot(&expected));
        })
        .unwrap();
    assert_eq!(
        format!("{owner:?}"),
        "NativeProfileAbandonmentConfirmationV1([redacted])"
    );
    ack(&mut f.core, &mut f.client, 5);
    assert!(owner.is_core_current().unwrap());
    owner
        .with_native_entry(&f.native, &f.intent, |_| ())
        .unwrap();
    f.replies.assert_empty();
    owner.refuse_unavailable().unwrap();
    assert!(matches!(
        event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Terminal {
            request_number: 6,
            command: CommandKindV1::AbandonContactOperation,
            completion: CompletionV1::Refused,
            effect: wobbegong_secure_client_contract::response::EffectDispositionV1::NotApplied,
            refusal: Some(RefusalV1::Unavailable),
        }
    ));
    assert_eq!(f.client.consume_view(6), Ok(ViewControlResultV1::NoView));
    ack(&mut f.core, &mut f.client, 6);
    bounded(|| {
        f.core.poll_once().unwrap();
        !owner.is_core_current().unwrap()
    });
    f.replies.assert_empty();
    f.core.close();
    drop((owner, value, intake, setup));
    f.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn abandonment_confirmation_native_retains_data_and_backing_through_refusal() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let (setup, value, intake, mut owner) = retained(&mut f);
    owner.refuse_unavailable().unwrap();
    assert!(matches!(
        event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Terminal {
            request_number: 6,
            command: CommandKindV1::AbandonContactOperation,
            completion: CompletionV1::Refused,
            ..
        }
    ));
    assert!(owner.is_core_current().unwrap());
    f.core.poll_once().unwrap();
    assert!(owner.refuse_unavailable().is_err());
    f.core.close();
    drop((value, intake, setup));
    f.finish(&local).await;
    assert!(StoragePoolV1::new().is_err());
    drop(owner);
    assert!(StoragePoolV1::new().is_ok());
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn abandonment_confirmation_native_original_losses_revoke_without_replacement_work() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for transferred in [false, true] {
        for cut in 0..9 {
            let files = Files::new();
            let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
            let local = LocalSet::new();
            let mut f = Fixture::new(&local, &registry);
            let (mut setup, mut value) = checked(&mut f);
            let (intake, work) = start(&mut f, &setup, &mut value);
            let mut work = Some(work);
            let mut owner = transferred.then(|| {
                value
                    .prepare_confirmation(&f.native, &f.intent, work.take().unwrap())
                    .unwrap()
            });
            match cut {
                0..=5 => lose(&mut f, cut).await,
                6 => invalidate_snapshot(&f),
                7 => drop(setup.page.take()),
                8 => {
                    f.client
                        .release_resource(
                            &UntrustedReferenceV1::new(
                                ReferenceKindV1::ContactOperation,
                                &setup.name,
                            )
                            .unwrap(),
                        )
                        .unwrap();
                    bounded(|| {
                        f.client.poll_once().unwrap();
                        f.core.poll_once().is_err()
                    });
                    assert!(f.core.is_closed());
                }
                _ => unreachable!(),
            }
            if let Some(owner) = &mut owner {
                assert!(
                    owner
                        .with_native_entry(&f.native, &f.intent, |_| ())
                        .is_err()
                );
                assert!(
                    owner
                        .with_native_entry(&f.native, &f.intent, |_| ())
                        .is_err()
                );
            } else {
                assert!(
                    value
                        .prepare_confirmation(&f.native, &f.intent, work.take().unwrap())
                        .is_err()
                );
            }
            f.replies.assert_contact_queue_drained();
            f.core.close();
            drop((owner, value, intake, setup, work));
            f.finish(&local).await;
        }
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn abandonment_confirmation_native_failed_borrow_or_active_drop_revokes_preview() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for cut in 0..3 {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let (setup, value, intake, owner) = retained(&mut f);
        let mut owner = Some(owner);
        match cut {
            0 => assert!(
                catch_unwind(AssertUnwindSafe(|| {
                    let _ = owner
                        .as_mut()
                        .unwrap()
                        .with_native_entry(&f.native, &f.intent, |_| {
                            panic!("controlled confirmation unwind")
                        });
                }))
                .is_err()
            ),
            1 => assert!(
                owner
                    .as_mut()
                    .unwrap()
                    .with_native_entry(&f.native, &f.intent, |_| invalidate_snapshot(&f))
                    .is_err()
            ),
            _ => drop(owner.take()),
        }
        assert!(f.core.poll_once().is_err());
        f.replies.assert_empty();
        f.core.close();
        drop((owner, value, intake, setup));
        f.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn abandonment_confirmation_native_foreign_equal_numbered_source_or_owners_refuse() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for cut in 0..3 {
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
        let (other_setup, mut other_value) = checked(&mut b);
        let (intake, work) = start(&mut a, &setup, &mut value);
        let (other_intake, other_work) = start(&mut b, &other_setup, &mut other_value);
        let (chosen, unused) = if cut == 0 {
            (other_work, work)
        } else {
            (work, other_work)
        };
        assert!(
            value
                .prepare_confirmation(
                    if cut == 1 { &b.native } else { &a.native },
                    if cut == 2 { &b.intent } else { &a.intent },
                    chosen,
                )
                .is_err()
        );
        a.core.close();
        b.core.close();
        drop((
            unused,
            value,
            other_value,
            intake,
            other_intake,
            setup,
            other_setup,
        ));
        a.finish(&local).await;
        b.finish(&local).await;
    }
}
