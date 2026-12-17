//! Actual prompt/encrypted output, controlled native replies and model storage.
//! No installed custody, fresh human or ordinary-supervisor acceptance.
#[path = "native_profile_conversation_tests.rs"]
mod selection;
use super::*;
use wobbegong_secure_client_contract::response::{ApplicationDispositionV1, ControlDispositionV1};

fn completed_pin(
    f: &mut Fixture,
    already: bool,
) -> (
    CoreContactComparisonHandoffV1,
    NativeProfileContactReadV1,
    NativeProfileContactComparisonV1,
    CoreContactConfirmationHandoffV1,
    NativeProfileContactPromptV1,
    Rc<ConfirmedContact>,
) {
    let (intake, mut read, ceiling, _) = read(f);
    assert!(poll(&mut read, f).is_pending());
    let mut model = f.replies.respond_contact_commit_before(ceiling);
    let Poll::Ready(Ok(data)) = poll(&mut read, f) else {
        panic!("missing comparison");
    };
    let mut result = read.finish(data).unwrap();
    let (confirmation, mut owner) = prepared(f, &intake, &mut result);
    owner
        .start_component(&f.native, &f.intent, &desktop(), peer())
        .unwrap();
    finish(f, &mut owner);
    ack(&mut f.core, &mut f.client, 7);
    owner
        .begin_output_retirement_component(&mut f.core, &f.native, &f.intent)
        .unwrap();
    drain(f, &mut owner);
    owner
        .begin_retired_commit_component(&f.native, &f.intent, renderer())
        .unwrap();
    assert!(poll_commit(&mut owner, f).is_pending());
    let request = f.replies.take_confirmed_contact();
    assert!(request.deadline <= ceiling);
    let Command::ConfirmContact(confirmed) = request.command else {
        unreachable!();
    };
    let first = model_pin(&confirmed, &mut model);
    assert!(first.contract_commit().is_some());
    let outcome = if already {
        let outcome = model_pin(&confirmed, &mut model);
        assert!(outcome.contract_commit().is_none());
        outcome
    } else {
        first
    };
    assert!(
        request
            .reply
            .send(Ok(Response::PinnedContact(outcome)))
            .is_ok()
    );
    assert!(matches!(poll_commit(&mut owner, f), Poll::Ready(Ok(()))));
    (intake, read, result, confirmation, owner, confirmed)
}
fn ready(f: &mut Fixture) {
    assert!(matches!(
        event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Terminal {
            request_number: 8,
            command: CommandKindV1::ConfirmContact,
            completion: CompletionV1::Succeeded,
            effect: EffectDispositionV1::Committed,
            refusal: None,
        }
    ));
    assert!(matches!(
        event(&mut f.core, &mut f.client),
        PeerRequestEventV1::View(PeerViewEventV1::Ready {
            request_number: 8,
            kind: ViewKindV1::Contact
        })
    ));
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/model/renderer only"]
async fn completed_contact_poll_rejects_original_loss_after_output_retention() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for loss in 0..7 {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let (intake, read, comparison, confirmation, mut owner, confirmed) =
            completed_pin(&mut f, false);
        owner
            .record_core_completion(&mut f.core, &f.native, &f.intent)
            .unwrap();
        assert!(matches!(poll_commit(&mut owner, &f), Poll::Ready(Ok(()))));
        lose(&mut f, loss).await;
        assert!(matches!(poll_commit(&mut owner, &f), Poll::Ready(Err(_))));
        assert!(matches!(poll_commit(&mut owner, &f), Poll::Ready(Err(_))));
        assert!(confirmed.check().is_err());
        drop((intake, read, comparison, confirmation, owner, confirmed));
        f.finish(&local).await;
        assert!(StoragePoolV1::new().is_ok());
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/model/renderer only"]
async fn completed_contact_retires_operation_backing_but_keeps_original_checks() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let (intake, read, comparison, confirmation, owner, confirmed) = completed_pin(&mut f, false);
    confirmed.assert_retired_operation_backing();
    f.core.close();
    assert!(confirmed.check().is_err());
    drop((intake, read, comparison, confirmation, owner, confirmed));
    f.finish(&local).await;
}
#[tokio::test(flavor = "current_thread", start_paused = true)]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/model/renderer only"]
async fn completed_contact_shares_retained_backing_until_the_last_native_alias_drops() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let (intake, read, comparison, confirmation, owner, confirmed) = completed_pin(&mut f, false);
    let (comparison_bytes, prompt_bytes, total, output) =
        confirmed.retained_backing_totals_for_test();
    let charged = comparison_bytes.checked_add(prompt_bytes).unwrap();
    assert!(comparison_bytes >= output);
    assert!(charged >= total.checked_add(512).unwrap());
    // Cover actual retained objects plus the independent output floor, without
    // charging the complete aggregate again while the prompt charge is held.
    let required = total
        .max(prompt_bytes.checked_add(output).unwrap())
        .checked_add(512)
        .unwrap();
    assert_eq!(charged, required);
    confirmed.assert_retired_operation_backing();
    let alias = Rc::clone(&confirmed);
    f.core.close();
    assert!(confirmed.check().is_err());
    drop((intake, read, comparison, confirmation, owner, confirmed));
    f.finish(&local).await;
    assert!(StoragePoolV1::new().is_err());
    drop(alias);
    assert!(StoragePoolV1::new().is_ok());
}

fn delivered(f: &mut Fixture, application: ApplicationDispositionV1) -> [u8; 16] {
    assert_eq!(f.client.consume_view(8), Ok(ViewControlResultV1::Queued));
    assert!(matches!(
        event(&mut f.core, &mut f.client),
        PeerRequestEventV1::View(PeerViewEventV1::Available {
            request_number: 8,
            kind: ViewKindV1::Contact
        })
    ));
    f.client
        .with_peer_view(8, |view| {
            let UntrustedViewV1::Contact {
                contact,
                application: actual,
            } = view
            else {
                panic!("wrong outcome");
            };
            assert_eq!(contact.kind(), ReferenceKindV1::Contact);
            assert_eq!(*actual, application);
            *contact.opaque()
        })
        .unwrap()
        .unwrap()
}
fn release(f: &mut Fixture, name: &[u8; 16]) {
    f.client
        .release_resource(&UntrustedReferenceV1::new(ReferenceKindV1::Contact, name).unwrap())
        .unwrap();
    let mut receipt = false;
    let mut invalidated = false;
    bounded(|| {
        match event(&mut f.core, &mut f.client) {
            PeerRequestEventV1::ResourceReleaseReceipt {
                disposition: ControlDispositionV1::Applied,
                ..
            } => {
                assert!(!receipt);
                receipt = true;
            }
            PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
                terminal: false, ..
            }) => {
                assert!(!invalidated);
                invalidated = true;
            }
            _ => panic!("wrong release event"),
        }
        receipt && invalidated
    });
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/model/renderer only"]
async fn native_contact_outcome_delivers_actual_application_and_consumes_collected_owner() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for already in [false, true] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let (intake, read, result, confirmation, mut owner, confirmed) =
            completed_pin(&mut f, already);
        assert!(owner.is_outcome_current().is_err());
        owner
            .record_core_completion(&mut f.core, &f.native, &f.intent)
            .unwrap();
        assert!(owner.is_outcome_current().unwrap());
        ready(&mut f);
        let name = delivered(
            &mut f,
            if already {
                ApplicationDispositionV1::AlreadyApplied
            } else {
                ApplicationDispositionV1::Applied
            },
        );
        ack(&mut f.core, &mut f.client, 8);
        assert!(owner.is_outcome_current().unwrap());
        release(&mut f, &name);
        bounded(|| {
            f.core.poll_once().unwrap();
            !owner.is_outcome_current().unwrap()
        });
        assert!(confirmed.check().is_err());
        // Native command data must actually be gone, not merely have replied.
        drop(confirmed);
        owner
            .retire_completed_component(&mut f.core, &f.native, &f.intent)
            .unwrap();
        f.replies.assert_empty();
        f.core.close();
        drop((intake, read, result, confirmation));
        f.finish(&local).await;
        assert!(StoragePoolV1::new().is_ok());
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/model/renderer only"]
async fn native_contact_outcome_refuses_premature_disposal_and_surviving_native_aliases() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for case in 0..4 {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let (intake, read, result, confirmation, mut owner, confirmed) =
            completed_pin(&mut f, false);
        owner
            .record_core_completion(&mut f.core, &f.native, &f.intent)
            .unwrap();
        ready(&mut f);
        let name = delivered(&mut f, ApplicationDispositionV1::Applied);
        if case > 0 {
            ack(&mut f.core, &mut f.client, 8);
            release(&mut f, &name);
            bounded(|| {
                f.core.poll_once().unwrap();
                !owner.is_outcome_current().unwrap()
            });
            if case == 1 {
                assert!(
                    owner
                        .retire_completed_component(&mut f.core, &f.native, &f.intent)
                        .is_err()
                );
                drop(confirmed);
            } else if case == 2 {
                let weak = Rc::downgrade(&confirmed);
                drop(confirmed);
                assert!(
                    owner
                        .retire_completed_component(&mut f.core, &f.native, &f.intent)
                        .is_err()
                );
                assert!(weak.upgrade().is_none());
            } else {
                drop(confirmed);
                owner.cancel();
                assert!(
                    owner
                        .retire_completed_component(&mut f.core, &f.native, &f.intent)
                        .is_err()
                );
            }
        } else {
            drop(confirmed);
            assert!(
                owner
                    .retire_completed_component(&mut f.core, &f.native, &f.intent)
                    .is_err()
            );
        }
        f.core.close();
        drop((intake, read, result, confirmation));
        f.finish(&local).await;
        assert!(StoragePoolV1::new().is_ok());
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/model/renderer only"]
async fn native_contact_outcome_guards_refuse_original_loss_and_repeated_recording() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for loss in 0..8 {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let (intake, read, result, confirmation, mut owner, confirmed) =
            completed_pin(&mut f, false);
        owner
            .record_core_completion(&mut f.core, &f.native, &f.intent)
            .unwrap();
        if loss == 7 {
            assert!(
                owner
                    .record_core_completion(&mut f.core, &f.native, &f.intent)
                    .is_err()
            );
        } else {
            ready(&mut f);
            let _ = delivered(&mut f, ApplicationDispositionV1::Applied);
            lose(&mut f, loss).await;
        }
        assert!(f.core.poll_once().is_err() && f.core.is_closed());
        assert!(confirmed.check().is_err());
        if loss == 3 {
            // Native cleanup closes the controller, but must leave no queued work.
            f.replies.assert_contact_queue_drained();
        } else {
            f.replies.assert_empty();
        }
        drop((intake, read, result, confirmation, owner, confirmed));
        f.finish(&local).await;
        assert!(StoragePoolV1::new().is_ok());
    }
}
