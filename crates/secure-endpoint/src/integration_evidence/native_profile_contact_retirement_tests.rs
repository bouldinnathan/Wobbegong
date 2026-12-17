//! Actual prompt receipt and encrypted drain; controlled renderer/native storage.
//! No human, installed-keyring or ordinary-supervisor acceptance is claimed.
#[path = "native_profile_contact_outcome_tests.rs"]
mod outcome_tests;
use super::*;

fn drain(f: &mut Fixture, owner: &mut NativeProfileContactPromptV1) {
    let mut invalidated = false;
    let mut drained = false;
    bounded(|| {
        drained |= owner
            .poll_output_retirement_component(&mut f.core, &f.native, &f.intent)
            .unwrap();
        if let Some(event) = f.client.with_next_event(|e| e).unwrap() {
            assert!(matches!(
                event,
                PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
                    terminal: false,
                    ..
                })
            ));
            assert!(!invalidated);
            invalidated = true;
        }
        invalidated && drained
    });
    assert!(!owner.is_core_current().unwrap());
    assert!(f.client.with_peer_view(7, |_| ()).unwrap().is_none());
    f.replies.assert_empty();
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn contact_native_retirement_requires_actual_receipt_before_begin_poll_and_commit() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for action in 0..3 {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let (intake, mut read, ceiling, _) = read(&mut f);
        let mut result = retained(&mut read, &mut f, ceiling);
        let (confirmation, mut owner) = prepared(&mut f, &intake, &mut result);
        match action {
            0 => assert!(
                owner
                    .begin_output_retirement_component(&mut f.core, &f.native, &f.intent)
                    .is_err()
            ),
            1 => assert!(
                owner
                    .poll_output_retirement_component(&mut f.core, &f.native, &f.intent)
                    .is_err()
            ),
            2 => assert!(
                owner
                    .begin_retired_commit_component(&f.native, &f.intent, renderer())
                    .is_err()
            ),
            _ => unreachable!(),
        }
        f.replies.assert_empty();
        refuse(&mut f, &mut owner);
        f.core.close();
        drop((result, confirmation, read, intake));
        f.finish(&local).await;
        assert!(StoragePoolV1::new().is_err());
        drop(owner);
        assert!(StoragePoolV1::new().is_ok());
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/renderer only"]
async fn contact_native_retirement_receipt_without_drain_never_attempts_dispatch() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let (intake, mut read, ceiling, _) = read(&mut f);
    let mut result = retained(&mut read, &mut f, ceiling);
    let (confirmation, mut owner) = prepared(&mut f, &intake, &mut result);
    owner
        .start_component(&f.native, &f.intent, &desktop(), peer())
        .unwrap();
    finish(&mut f, &mut owner);
    assert!(
        owner
            .begin_retired_commit_component(&f.native, &f.intent, renderer())
            .is_err()
    );
    f.replies.assert_empty();
    // A real receipt without a drain must still refuse as NotApplied.
    refuse(&mut f, &mut owner);
    f.core.close();
    drop((result, confirmation, read, intake, owner));
    f.finish(&local).await;
    assert!(StoragePoolV1::new().is_ok());
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/model/renderer only"]
async fn contact_native_retirement_keeps_exact_receipt_through_drain_and_durable_pin() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let (intake, mut read, ceiling, _) = read(&mut f);
    assert!(poll(&mut read, &f).is_pending());
    let mut model = f.replies.respond_contact_commit_before(ceiling);
    let Poll::Ready(Ok(data)) = poll(&mut read, &f) else {
        panic!("missing comparison");
    };
    let mut result = read.finish(data).unwrap();
    let (confirmation, mut owner) = prepared(&mut f, &intake, &mut result);
    owner
        .start_component(&f.native, &f.intent, &desktop(), peer())
        .unwrap();
    finish(&mut f, &mut owner);
    ack(&mut f.core, &mut f.client, 7);
    owner
        .begin_output_retirement_component(&mut f.core, &f.native, &f.intent)
        .unwrap();
    drain(&mut f, &mut owner);
    owner
        .begin_retired_commit_component(&f.native, &f.intent, renderer())
        .unwrap();
    assert!(poll_commit(&mut owner, &f).is_pending());
    let request = f.replies.take_confirmed_contact();
    assert!(request.deadline <= ceiling);
    let Command::ConfirmContact(confirmed) = request.command else {
        unreachable!();
    };
    assert!(confirmed.check_operation_backing(0).is_ok());
    assert!(confirmed.check_operation_backing(usize::MAX).is_err());
    let outcome = model_pin(&confirmed, &mut model);
    assert!(outcome.contract_commit().is_some());
    assert!(
        model_pin(&confirmed, &mut model)
            .contract_commit()
            .is_none()
    );
    assert!(
        request
            .reply
            .send(Ok(Response::PinnedContact(outcome)))
            .is_ok()
    );
    assert!(matches!(poll_commit(&mut owner, &f), Poll::Ready(Ok(()))));
    assert!(matches!(poll_commit(&mut owner, &f), Poll::Ready(Ok(()))));
    f.replies.assert_empty();
    assert!(f.client.with_next_event(|_| ()).unwrap().is_none());
    // Native/model completion does not publish a verified contact. This fixture
    // deliberately refuses the unjoined result, preserving dispatch uncertainty.
    owner.cancel();
    assert!(matches!(
        event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Terminal {
            request_number: 8,
            command: CommandKindV1::ConfirmContact,
            completion: CompletionV1::Refused,
            effect: EffectDispositionV1::Indeterminate,
            refusal: Some(RefusalV1::Indeterminate),
            ..
        }
    ));
    assert_eq!(f.client.consume_view(8), Ok(ViewControlResultV1::NoView));
    ack(&mut f.core, &mut f.client, 8);
    assert!(confirmed.check().is_err());
    assert_eq!(owner.shutdown(), None);
    f.core.close();
    drop((result, confirmation, read, intake, owner));
    f.finish(&local).await;
    assert!(StoragePoolV1::new().is_err());
    drop(confirmed);
    assert!(StoragePoolV1::new().is_ok());
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/renderer only"]
async fn contact_native_retirement_keeps_original_native_unlock_epoch_and_deadline_fences() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for drained in [false, true] {
        for loss in 0..7 {
            let files = Files::new();
            let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
            let local = LocalSet::new();
            let mut f = Fixture::new(&local, &registry);
            let (intake, mut read, ceiling, _) = read(&mut f);
            let mut result = retained(&mut read, &mut f, ceiling);
            let (confirmation, mut owner) = prepared(&mut f, &intake, &mut result);
            owner
                .start_component(&f.native, &f.intent, &desktop(), peer())
                .unwrap();
            finish(&mut f, &mut owner);
            ack(&mut f.core, &mut f.client, 7);
            owner
                .begin_output_retirement_component(&mut f.core, &f.native, &f.intent)
                .unwrap();
            if drained {
                drain(&mut f, &mut owner);
            }
            lose(&mut f, loss).await;
            assert!(
                owner
                    .poll_output_retirement_component(&mut f.core, &f.native, &f.intent)
                    .is_err()
            );
            assert!(
                owner
                    .begin_retired_commit_component(&f.native, &f.intent, renderer())
                    .is_err()
            );
            if loss == 3 {
                // Native cleanup closes the controller, but must leave no queued work.
                f.replies.assert_contact_queue_drained();
            } else {
                f.replies.assert_empty();
            }
            f.core.close();
            drop((result, confirmation, read, intake, owner));
            f.finish(&local).await;
            assert!(StoragePoolV1::new().is_ok());
        }
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/renderer only"]
async fn contact_native_retirement_repeated_begin_refuses_without_a_native_attempt() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for drained in [false, true] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let (intake, mut read, ceiling, _) = read(&mut f);
        let mut result = retained(&mut read, &mut f, ceiling);
        let (confirmation, mut owner) = prepared(&mut f, &intake, &mut result);
        owner
            .start_component(&f.native, &f.intent, &desktop(), peer())
            .unwrap();
        finish(&mut f, &mut owner);
        ack(&mut f.core, &mut f.client, 7);
        owner
            .begin_output_retirement_component(&mut f.core, &f.native, &f.intent)
            .unwrap();
        if drained {
            drain(&mut f, &mut owner);
        }
        assert!(
            owner
                .begin_output_retirement_component(&mut f.core, &f.native, &f.intent)
                .is_err()
        );
        assert!(
            owner
                .begin_retired_commit_component(&f.native, &f.intent, renderer())
                .is_err()
        );
        assert!(f.core.is_closed());
        f.replies.assert_empty();
        drop((result, confirmation, read, intake, owner));
        f.finish(&local).await;
        assert!(StoragePoolV1::new().is_ok());
    }
}
