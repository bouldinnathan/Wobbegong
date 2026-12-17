//! Controlled native replies and synthetic unlock; no human/desktop acceptance.
#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
#[path = "native_profile_contact_prompt_tests.rs"]
mod prompt_tests;
use super::*;
use crate::integration_evidence::NativeProfileContactCeremonyV1;
use wobbegong_secure_client_session::{
    CoreContactConfirmationHandoffV1, CoreContactConfirmationWorkV1,
};

fn start(
    f: &mut Fixture,
    intake: &CoreContactComparisonHandoffV1,
    result: &mut NativeProfileContactComparisonV1,
) -> (
    CoreContactConfirmationHandoffV1,
    CoreContactConfirmationWorkV1,
    [u8; 16],
) {
    let mut confirmation = f.core.install_contact_confirmation_handoff(intake).unwrap();
    let safety = result
        .with_native_comparison(&f.native, &f.intent, |data| {
            data.candidate().safety_code().to_bytes()
        })
        .unwrap();
    result
        .record_core_completion(&mut f.core, &f.native, &f.intent)
        .unwrap();
    completed(
        &mut f.core,
        &mut f.client,
        7,
        CommandKindV1::VerifyContact,
        ViewKindV1::ContactComparison,
    );
    let name = preview(f, &safety);
    queue(
        &mut f.core,
        &mut f.client,
        8,
        UntrustedCommandV1::ConfirmContact {
            intent: UntrustedReferenceV1::new(ReferenceKindV1::Intent, &name).unwrap(),
        },
    );
    accepted(&mut f.core, &mut f.client, 8, CommandKindV1::ConfirmContact);
    let mut work = None;
    bounded(|| {
        f.core.poll_once().unwrap();
        work = confirmation.take_request().unwrap();
        work.is_some()
    });
    (confirmation, work.unwrap(), name)
}

fn finish_refusal(f: &mut Fixture, ceremony: &mut NativeProfileContactCeremonyV1) {
    ceremony.refuse_unavailable().unwrap();
    assert!(matches!(
        event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Terminal {
            request_number: 8,
            command: CommandKindV1::ConfirmContact,
            completion: CompletionV1::Refused,
            refusal: Some(wobbegong_secure_client_contract::response::RefusalV1::Unavailable),
            ..
        }
    ));
    assert_eq!(f.client.consume_view(8), Ok(ViewControlResultV1::NoView));
    assert!(ceremony.is_core_current().unwrap());
    ack(&mut f.core, &mut f.client, 7);
    ack(&mut f.core, &mut f.client, 8);
    bounded(|| {
        f.core.poll_once().unwrap();
        !ceremony.is_core_current().unwrap()
    });
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn contact_confirmation_moves_exact_snapshot_once_and_preserves_preview_guards() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let (intake, mut read, ceiling, _) = read(&mut f);
    let mut result = retained(&mut read, &mut f, ceiling);
    let (invite, history, safety) = result
        .with_native_comparison(&f.native, &f.intent, |data| {
            (
                data.candidate().invite_bytes().to_vec(),
                data.candidate().history().as_bytes().to_vec(),
                data.candidate().safety_code().to_bytes(),
            )
        })
        .unwrap();
    let (confirmation, work, _) = start(&mut f, &intake, &mut result);
    let weak = Rc::downgrade(f.native.binding.as_ref().unwrap());
    let strong = weak.strong_count();
    let mut ceremony = result
        .prepare_confirmation(&f.native, &f.intent, work)
        .unwrap();
    assert_eq!(weak.strong_count(), strong);
    assert!(
        result
            .with_native_comparison(&f.native, &f.intent, |_| panic!(
                "moved comparison remained usable"
            ))
            .is_err()
    );
    ceremony
        .with_native_comparison(&f.native, &f.intent, |data| {
            assert!(data.candidate().invite_bytes().eq(&invite));
            assert!(data.candidate().history().as_bytes().eq(&history));
            assert!(data.candidate().safety_code().to_bytes().eq(&safety));
            assert!(data.previous_history().is_none());
        })
        .unwrap();
    f.replies.assert_empty();
    // Before the original request ACK, refusal must not drop the original data
    // or revoke the core's retained output restriction.
    finish_refusal(&mut f, &mut ceremony);
    assert!(
        ceremony
            .with_native_comparison(&f.native, &f.intent, |_| panic!(
                "refused ceremony borrowed"
            ))
            .is_err()
    );
    f.replies.assert_empty();
    f.core.close();
    drop((ceremony, result, confirmation, read, intake));
    f.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn contact_confirmation_retains_real_backing_through_refusal_and_native_cleanup() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let (intake, mut read, ceiling, _) = read(&mut f);
    let mut result = retained(&mut read, &mut f, ceiling);
    let (confirmation, work, _) = start(&mut f, &intake, &mut result);
    let mut ceremony = result
        .prepare_confirmation(&f.native, &f.intent, work)
        .unwrap();
    finish_refusal(&mut f, &mut ceremony);
    f.core.close();
    drop((result, confirmation, read, intake));
    f.finish(&local).await;
    assert!(
        StoragePoolV1::new().is_err(),
        "retained ceremony lost its backing"
    );
    drop(ceremony);
    assert!(StoragePoolV1::new().is_ok());
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn contact_confirmation_rejects_foreign_request_native_and_completed_unlock() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for wrong in 0..3 {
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
        let (intake_a, mut read_a, ceiling_a, _) = read(&mut a);
        let (intake_b, mut read_b, ceiling_b, _) = read(&mut b);
        let mut result_a = retained(&mut read_a, &mut a, ceiling_a);
        let mut result_b = retained(&mut read_b, &mut b, ceiling_b);
        let (confirmation_a, work_a, _) = start(&mut a, &intake_a, &mut result_a);
        let (confirmation_b, work_b, _) = start(&mut b, &intake_b, &mut result_b);
        if wrong == 0 {
            assert!(
                result_a
                    .prepare_confirmation(&a.native, &a.intent, work_b)
                    .is_err()
            );
            drop(work_a);
        } else {
            assert!(
                result_a
                    .prepare_confirmation(
                        if wrong == 1 { &b.native } else { &a.native },
                        if wrong == 2 { &b.intent } else { &a.intent },
                        work_a
                    )
                    .is_err()
            );
            drop(work_b);
        }
        assert!(a.core.poll_once().is_err());
        assert!(b.core.poll_once().is_err());
        a.replies.assert_empty();
        b.replies.assert_empty();
        drop((
            result_a,
            result_b,
            confirmation_a,
            confirmation_b,
            read_a,
            read_b,
            intake_a,
            intake_b,
        ));
        a.finish(&local).await;
        b.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn contact_confirmation_original_losses_revoke_before_transfer_and_borrow() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for transferred in [false, true] {
        for loss in 0..7 {
            let files = Files::new();
            let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
            let local = LocalSet::new();
            let mut f = Fixture::new(&local, &registry);
            let (intake, mut read, ceiling, _) = read(&mut f);
            let mut result = retained(&mut read, &mut f, ceiling);
            let (confirmation, work, _) = start(&mut f, &intake, &mut result);
            if transferred {
                let mut ceremony = result
                    .prepare_confirmation(&f.native, &f.intent, work)
                    .unwrap();
                lose(&mut f, loss).await;
                assert!(
                    ceremony
                        .with_native_comparison(&f.native, &f.intent, |_| panic!(
                            "lost ceremony borrowed"
                        ))
                        .is_err()
                );
            } else {
                lose(&mut f, loss).await;
                assert!(
                    result
                        .prepare_confirmation(&f.native, &f.intent, work)
                        .is_err()
                );
            }
            assert!(f.core.poll_once().is_err());
            f.replies.assert_contact_queue_drained();
            f.core.close();
            drop((result, confirmation, read, intake));
            f.finish(&local).await;
        }
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn contact_confirmation_borrow_return_loss_and_unwind_irreversibly_revoke() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for unwind in [false, true] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let original = *f.native.controller.as_ref().unwrap().status.borrow();
        let (status, receive) = tokio::sync::watch::channel(original);
        f.native.controller.as_mut().unwrap().status = receive;
        let (intake, mut read, ceiling, _) = read(&mut f);
        let mut result = retained(&mut read, &mut f, ceiling);
        let (confirmation, work, _) = start(&mut f, &intake, &mut result);
        let mut ceremony = result
            .prepare_confirmation(&f.native, &f.intent, work)
            .unwrap();
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ceremony.with_native_comparison(&f.native, &f.intent, |_| {
                assert!(!unwind, "controlled ceremony unwind");
                status.send_modify(|s| s.state = FirstDeviceUnlockStateV1::Locked);
            })
        }));
        if unwind {
            assert!(outcome.is_err());
        } else {
            assert!(outcome.unwrap().is_err());
        }
        status.send_replace(original);
        assert!(
            ceremony
                .with_native_comparison(&f.native, &f.intent, |_| panic!(
                    "retired ceremony revived"
                ))
                .is_err()
        );
        assert!(f.core.poll_once().is_err());
        f.replies.assert_empty();
        drop((ceremony, result, confirmation, read, intake));
        f.finish(&local).await;
    }
}

// Keep active core expiry observable before a native-use refusal can retire the
// retained result. The neighboring native-expiry case keeps the core live.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn contact_core_active_expiry_is_observed_before_native_access() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let (intake, mut read, ceiling, _) = read(&mut f);
    let core_remaining = ceiling.saturating_duration_since(Instant::now());
    let mut result = retained(&mut read, &mut f, ceiling);
    assert!(result.is_core_current().unwrap());
    tokio::time::advance(Duration::from_secs(21)).await;
    // Tokio advancement does not expire the original kernel BOOTTIME clock.
    std::thread::sleep(core_remaining + Duration::from_millis(5));
    assert!(result.is_core_current().is_err());
    assert!(result.is_core_current().is_err());
    assert!(
        result
            .with_native_comparison(&f.native, &f.intent, |_| panic!("expired comparison used"))
            .is_err()
    );
    f.replies.assert_empty();
    f.core.close();
    drop((result, read, intake));
    f.finish(&local).await;
}
