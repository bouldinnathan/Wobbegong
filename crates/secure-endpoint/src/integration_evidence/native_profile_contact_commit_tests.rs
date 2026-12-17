//! Actual dedicated prompt child with controlled renderer/native/model storage.
//! These checks do not establish human confirmation or installed native custody.
#[path = "native_profile_contact_capacity_tests.rs"]
mod capacity_tests;
#[path = "native_profile_contact_journal_tests.rs"]
mod journal_tests;
#[path = "native_profile_contact_native_tests.rs"]
mod native_tests;
#[path = "native_profile_contact_retirement_tests.rs"]
mod retirement_tests;
use super::*;
use crate::integration_evidence::{
    ConfirmedContact, NativeLifecycleErrorV1, RepositoryContractModel,
    device_bound_history::open_identity_history_record_v2,
    first_device::native_custody::lifecycle::{Command, Response},
    owned_contact::{ContactOperation, ContactOperationResult, prepare_operation},
    tests::storage_keys,
};
use rustix::{
    fd::OwnedFd,
    process::{PidfdFlags, getpid, pidfd_open},
};
use wobbegong_secure_client_contract::response::{EffectDispositionV1, RefusalV1};

fn renderer() -> OwnedFd {
    // Synthetic renderer ownership only; the public method obtains this from
    // the actual supervised attachment, never from its caller.
    pidfd_open(getpid(), PidfdFlags::empty()).unwrap()
}

fn poll_commit(owner: &mut NativeProfileContactPromptV1, f: &Fixture) -> Poll<Result<()>> {
    owner.poll_commit_component(
        &mut Context::from_waker(Waker::noop()),
        &f.native,
        &f.intent,
    )
}

fn refuse_attempt(f: &mut Fixture, owner: &mut NativeProfileContactPromptV1) {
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
    ack(&mut f.core, &mut f.client, 7);
    ack(&mut f.core, &mut f.client, 8);
    bounded(|| {
        f.core.poll_once().unwrap();
        !owner.is_core_current().unwrap()
    });
}

fn model_pin(
    confirmed: &ConfirmedContact,
    model: &mut RepositoryContractModel,
) -> crate::integration_evidence::OwnedContactPinOutcomeV1 {
    let keys = storage_keys();
    let local = open_identity_history_record_v2(model, &keys).unwrap();
    let mut prepared = prepare_operation(
        model,
        model.anchor(),
        ContactOperation::Confirmed(confirmed),
        &local,
        &keys,
    )
    .unwrap();
    let mut commit = prepared
        .take_transaction()
        .map(|tx| model.transact(tx).unwrap());
    if prepared.needs_contact_application() {
        prepared = prepared
            .advance_contact_application(
                commit.unwrap(),
                model,
                &local,
                ContactOperation::Confirmed(confirmed),
                &keys,
            )
            .unwrap();
        commit = prepared
            .take_transaction()
            .map(|tx| model.transact(tx).unwrap());
    }
    let ContactOperationResult::Pinned(outcome) = prepared.finish(commit).unwrap() else {
        panic!("wrong fixed operation result");
    };
    outcome
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_contact_commit_requires_the_original_completed_prompt_observation() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let (intake, mut read, ceiling, _) = read(&mut f);
    let mut result = retained(&mut read, &mut f, ceiling);
    let (confirmation, mut owner) = prepared(&mut f, &intake, &mut result);
    assert!(
        owner
            .begin_commit_component(&f.native, &f.intent, renderer())
            .is_err()
    );
    assert!(matches!(poll_commit(&mut owner, &f), Poll::Ready(Err(_))));
    f.replies.assert_empty();
    refuse(&mut f, &mut owner);
    f.core.close();
    drop((result, confirmation, read, intake));
    f.finish(&local).await;
    assert!(StoragePoolV1::new().is_err());
    drop(owner);
    assert!(StoragePoolV1::new().is_ok());
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/model/renderer only"]
async fn actual_prompt_commit_uses_exact_model_cas_and_retains_outcome_without_core_success() {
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
    owner
        .begin_commit_component(&f.native, &f.intent, renderer())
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
    // Reconciliation reads the actual committed bytes and supplies no old receipt.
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
    for _ in 0..4 {
        f.core.poll_once().unwrap();
    }
    assert!(f.client.with_next_event(|_| ()).unwrap().is_none());
    refuse_attempt(&mut f, &mut owner);
    assert!(confirmed.check().is_err());
    assert_eq!(owner.shutdown(), None); // actual prompt was already reaped
    f.core.close();
    drop((result, confirmation, read, intake, owner));
    f.finish(&local).await;
    assert!(
        StoragePoolV1::new().is_err(),
        "queued data must remain charged"
    );
    drop(confirmed);
    assert!(StoragePoolV1::new().is_ok());
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/renderer only"]
async fn actual_prompt_commit_is_one_attempt_and_cancellation_never_becomes_not_applied() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for repeated in [false, true] {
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
        owner
            .begin_commit_component(&f.native, &f.intent, renderer())
            .unwrap();
        if repeated {
            assert!(
                owner
                    .begin_commit_component(&f.native, &f.intent, renderer())
                    .is_err()
            );
            f.replies.assert_empty();
        } else {
            assert!(poll_commit(&mut owner, &f).is_pending());
        }
        refuse_attempt(&mut f, &mut owner);
        if !repeated {
            let request = f.replies.take_confirmed_contact();
            let Command::ConfirmContact(confirmed) = request.command else {
                unreachable!();
            };
            assert!(request.reply.is_closed());
            assert!(confirmed.check().is_err());
        }
        assert!(matches!(poll_commit(&mut owner, &f), Poll::Ready(Err(_))));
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
async fn actual_prompt_commit_original_loss_refuses_unpolled_pending_and_buffered_work() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for phase in 0..3 {
        for loss in 0..7 {
            let files = Files::new();
            let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
            let local = LocalSet::new();
            let mut f = Fixture::new(&local, &registry);
            let (intake, mut read, ceiling, _) = read(&mut f);
            assert!(poll(&mut read, &f).is_pending());
            let mut model = f.replies.respond_contact_commit_before(ceiling);
            let Poll::Ready(Ok(data)) = poll(&mut read, &f) else {
                panic!("missing controlled comparison");
            };
            let mut result = read.finish(data).unwrap();
            let (confirmation, mut owner) = prepared(&mut f, &intake, &mut result);
            owner
                .start_component(&f.native, &f.intent, &desktop(), peer())
                .unwrap();
            finish(&mut f, &mut owner);
            owner
                .begin_commit_component(&f.native, &f.intent, renderer())
                .unwrap();
            let (confirmed, reply) = if phase > 0 {
                assert!(poll_commit(&mut owner, &f).is_pending());
                let request = f.replies.take_confirmed_contact();
                let Command::ConfirmContact(confirmed) = request.command else {
                    unreachable!();
                };
                if phase == 2 {
                    let outcome = model_pin(&confirmed, &mut model);
                    assert!(
                        request
                            .reply
                            .send(Ok(Response::PinnedContact(outcome)))
                            .is_ok()
                    );
                    (Some(confirmed), None)
                } else {
                    (Some(confirmed), Some(request.reply))
                }
            } else {
                (None, None)
            };
            lose(&mut f, loss).await;
            assert!(
                matches!(poll_commit(&mut owner, &f), Poll::Ready(Err(_))),
                "phase {phase}, loss {loss}"
            );
            if let Some(value) = &confirmed {
                assert!(value.check().is_err());
            }
            if let Some(reply) = &reply {
                assert!(reply.is_closed());
            }
            f.replies.assert_contact_queue_drained();
            f.core.close();
            drop((result, confirmation, read, intake, confirmed, reply));
            f.finish(&local).await;
            assert!(StoragePoolV1::new().is_err());
            drop(owner);
            assert!(StoragePoolV1::new().is_ok());
        }
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/renderer only"]
async fn actual_prompt_commit_checks_original_guard_before_and_after_each_native_poll() {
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
    owner
        .begin_commit_component(&f.native, &f.intent, renderer())
        .unwrap();
    assert!(poll_commit(&mut owner, &f).is_pending());
    let request = f.replies.take_confirmed_contact();
    let Command::ConfirmContact(confirmed) = request.command else {
        unreachable!();
    };
    let operation = ContactOperation::Confirmed(&confirmed);
    let polls = std::cell::Cell::new(0);
    let driven: std::result::Result<(), NativeLifecycleErrorV1> = {
        let mut action = std::pin::pin!(async {
            polls.set(polls.get() + 1);
            f.intent.cancel();
            Ok(())
        });
        operation
            .drive(action.as_mut(), || NativeLifecycleErrorV1::Interrupted)
            .await
    };
    assert!(driven.is_err());
    assert_eq!(polls.get(), 1);
    let driven: std::result::Result<(), NativeLifecycleErrorV1> = {
        let mut action = std::pin::pin!(async {
            polls.set(polls.get() + 1);
            Ok(())
        });
        operation
            .drive(action.as_mut(), || NativeLifecycleErrorV1::Interrupted)
            .await
    };
    assert!(driven.is_err());
    assert_eq!(polls.get(), 1);
    assert!(matches!(poll_commit(&mut owner, &f), Poll::Ready(Err(_))));
    assert!(request.reply.is_closed());
    f.core.close();
    drop((request.reply, confirmed, result, confirmation, read, intake));
    f.finish(&local).await;
    drop(owner);
    assert!(StoragePoolV1::new().is_ok());
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/renderer only"]
async fn actual_prompt_commit_refuses_a_dead_renderer_before_marking_an_attempt() {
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
    // A directly spawned, already-exited child supplies a genuine readable pidfd.
    let mut child = std::process::Command::new("/usr/bin/true").spawn().unwrap();
    let dead = pidfd_open(
        rustix::process::Pid::from_raw(child.id().try_into().unwrap()).unwrap(),
        PidfdFlags::empty(),
    )
    .unwrap();
    assert!(child.wait().unwrap().success());
    assert!(
        owner
            .begin_commit_component(&f.native, &f.intent, dead)
            .is_err()
    );
    f.replies.assert_empty();
    refuse(&mut f, &mut owner);
    assert_eq!(owner.shutdown(), None);
    f.core.close();
    drop((result, confirmation, read, intake));
    f.finish(&local).await;
    assert!(StoragePoolV1::new().is_err());
    drop(owner);
    assert!(StoragePoolV1::new().is_ok());
}
