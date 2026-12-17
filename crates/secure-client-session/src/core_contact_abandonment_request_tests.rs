//! Exact preparation intake through encrypted pipes; no native/human/preview acceptance.
#[path = "core_contact_abandonment_delivery_tests.rs"]
mod delivery_tests;
#[path = "core_contact_abandonment_resources_tests.rs"]
mod resource_tests;
use super::*;
use crate::{CoreContactAbandonmentPreviewHandoffV1, CoreContactAbandonmentPreviewWorkV1};

fn install_preparation(f: &mut Fixture) -> CoreContactAbandonmentPreviewHandoffV1 {
    f.core
        .install_contact_abandonment_preview_handoff(&f.intake)
        .unwrap()
}
fn queue_preparation(f: &mut Fixture, number: u64, name: &[u8; 16]) {
    queue(
        &mut f.core,
        &mut f.client,
        &request(
            number,
            UntrustedCommandV1::PrepareContactAbandonment {
                operation: UntrustedReferenceV1::new(ReferenceKindV1::ContactOperation, name)
                    .unwrap(),
            },
        ),
    );
}
fn reject_preparation(f: &mut Fixture, number: u64, name: &[u8; 16], refusal: RefusalV1) {
    queue_preparation(f, number, name);
    assert!(
        matches!(next_event(&mut f.core, &mut f.client), PeerRequestEventV1::Rejected {
        request_number, command: CommandKindV1::PrepareContactAbandonment, refusal: actual,
    } if request_number == number && actual == refusal)
    );
}
fn accept_preparation(f: &mut Fixture, number: u64, name: &[u8; 16]) {
    queue_preparation(f, number, name);
    bounded(|| {
        f.core.poll_once().unwrap();
        let state = f.core.state.as_ref().unwrap();
        state
            .requests
            .iter()
            .flatten()
            .any(|r| r.number == number && r.phase == Phase::Capture)
    });
    bounded(|| {
        f.core.state.as_mut().unwrap().protocol.poll_once().unwrap();
        let Some(event) = f.client.with_next_event(|v| v).unwrap() else {
            return false;
        };
        assert!(matches!(event, PeerRequestEventV1::Accepted {
            request_number, command: CommandKindV1::PrepareContactAbandonment,
        } if request_number == number));
        true
    });
}
fn take_preparation(
    f: &mut Fixture,
    intake: &mut CoreContactAbandonmentPreviewHandoffV1,
) -> CoreContactAbandonmentPreviewWorkV1 {
    f.core.poll_once().unwrap();
    intake.take_request().unwrap().unwrap()
}
fn prepared_source(f: &mut Fixture) -> (Page, [u8; 16]) {
    let first = f.first();
    f.stage(&first, 1, false).unwrap();
    let names = f.deliver(4);
    (first, names[0].1)
}
fn terminal(f: &mut Fixture, number: u64, refusal: RefusalV1) {
    assert!(
        matches!(next_event(&mut f.core, &mut f.client), PeerRequestEventV1::Terminal {
        request_number, command: CommandKindV1::PrepareContactAbandonment,
        completion: CompletionV1::Refused, effect: EffectDispositionV1::NotApplicable,
        refusal: Some(actual),
    } if request_number == number && actual == refusal)
    );
    assert_eq!(
        f.client.consume_view(number),
        Ok(ViewControlResultV1::NoView)
    );
    f.ack(number);
}

#[test]
fn abandonment_intake_retains_exact_source_deadline_and_ack_without_preview_authority() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, 0);
    let mut intake = install_preparation(&mut f);
    let (page, name) = prepared_source(&mut f);
    assert!(intake.take_request().unwrap().is_none());
    let source_remaining = page.reservation.remaining().unwrap();
    accept_preparation(&mut f, 5, &name);
    assert!(intake.take_request().unwrap().is_none());
    let work = take_preparation(&mut f, &mut intake);
    assert!(intake.take_request().unwrap().is_none());
    assert_eq!(work.matches_journal(&page.reservation), Ok(true));
    work.check_completed_unlock(&f.intent).unwrap();
    assert!(work.remaining().unwrap() <= source_remaining);
    f.ack(4);
    assert!(
        work.with_operation_reference(|v| {
            v.kind() == ReferenceKindV1::ContactOperation && v.opaque() == &name
        })
        .unwrap()
    );
    assert_eq!(f.core.state.as_ref().unwrap().journal_reference_count(), 1);
    let state = f.core.state.as_ref().unwrap();
    let pending = state.requests[state.index(5).unwrap()].as_ref().unwrap();
    assert!(pending.snapshot.is_none() && pending.phase == Phase::NativePending);
    assert_eq!(
        format!("{work:?}"),
        "CoreContactAbandonmentPreviewWorkV1([redacted])"
    );
    assert_eq!(
        format!("{intake:?}"),
        "CoreContactAbandonmentPreviewHandoffV1([redacted])"
    );
    work.refuse_unavailable().unwrap();
    terminal(&mut f, 5, RefusalV1::Unavailable);
    assert!(intake.take_request().unwrap().is_none());
    f.core.close();
    drop((page, intake));
    f.finish();
}

#[test]
fn abandonment_intake_refuses_unpublished_unknown_released_and_terminal_operations() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, 0);
    let mut intake = install_preparation(&mut f);
    let page = f.first();
    let name = page
        .reservation
        .with_reserved_references(|names, _| *names[0].opaque())
        .unwrap();
    reject_preparation(&mut f, 5, &name, RefusalV1::Stale);
    view(&page.reservation, 4, false, false, |view| {
        f.core
            .record_owned_journal_completion(
                &page.reservation,
                view,
                guards(&page.reservation, &Rc::new(Cell::new(false))),
            )
            .unwrap();
    });
    let names = f.deliver(4);
    for (index, (_, name)) in names.iter().enumerate().skip(1) {
        reject_preparation(
            &mut f,
            5 + u64::try_from(index).unwrap(),
            name,
            RefusalV1::Stale,
        );
    }
    reject_preparation(&mut f, 9, &[0xed; 16], RefusalV1::Stale);
    release(
        &mut f.core,
        &mut f.client,
        ReferenceKindV1::ContactOperation,
        &names[0].1,
    );
    reject_preparation(&mut f, 10, &names[0].1, RefusalV1::Stale);
    assert!(intake.take_request().unwrap().is_none());
    f.core.close();
    drop((page, intake));
    f.finish();
}

#[test]
fn abandonment_intake_refuses_duplicate_or_foreign_installation() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for foreign in [false, true] {
        let (_files, registry) = registry(&[0, 1]);
        let mut a = Fixture::new(&registry, 0);
        let mut b = Fixture::new(&registry, 1);
        let intake = (!foreign).then(|| install_preparation(&mut a));
        assert!(
            a.core
                .install_contact_abandonment_preview_handoff(if foreign {
                    &b.intake
                } else {
                    &a.intake
                })
                .is_err()
        );
        assert!(a.core.is_closed());
        b.core.close();
        drop(intake);
        a.finish();
        b.finish();
    }
}

#[test]
fn abandonment_intake_foreign_equal_numbered_journal_or_unlock_cannot_substitute() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let mut a = Fixture::new(&registry, 0);
    let mut b = Fixture::new(&registry, 1);
    let mut intake = install_preparation(&mut a);
    let (page, name) = prepared_source(&mut a);
    let (foreign, _) = prepared_source(&mut b);
    accept_preparation(&mut a, 5, &name);
    let work = take_preparation(&mut a, &mut intake);
    assert_eq!(work.matches_journal(&foreign.reservation), Ok(false));
    assert!(work.check_completed_unlock(&b.intent).is_err());
    assert_eq!(work.matches_journal(&page.reservation), Ok(true));
    b.core.close();
    assert!(work.matches_journal(&foreign.reservation).is_err());
    work.refuse_unavailable().unwrap();
    terminal(&mut a, 5, RefusalV1::Unavailable);
    a.core.close();
    drop((page, foreign, intake));
    a.finish();
    b.finish();
}

#[test]
fn abandonment_intake_busy_and_persistent_command_remain_separate() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, 0);
    let mut intake = install_preparation(&mut f);
    let (page, name) = prepared_source(&mut f);
    accept_preparation(&mut f, 5, &name);
    let work = take_preparation(&mut f, &mut intake);
    reject_preparation(&mut f, 6, &name, RefusalV1::Busy);
    queue(
        &mut f.core,
        &mut f.client,
        &request(
            7,
            UntrustedCommandV1::AbandonContactOperation {
                intent: UntrustedReferenceV1::new(ReferenceKindV1::Intent, &[0xdd; 16]).unwrap(),
            },
        ),
    );
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Rejected {
            request_number: 7,
            command: CommandKindV1::AbandonContactOperation,
            refusal: RefusalV1::Unavailable,
        }
    ));
    work.refuse_unavailable().unwrap();
    terminal(&mut f, 5, RefusalV1::Unavailable);
    accept_preparation(&mut f, 8, &name);
    take_preparation(&mut f, &mut intake)
        .refuse_unavailable()
        .unwrap();
    terminal(&mut f, 8, RefusalV1::Unavailable);
    f.core.close();
    drop((page, intake));
    f.finish();
}

#[test]
fn abandonment_intake_rechecks_release_between_acceptance_and_capture() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, 0);
    let mut intake = install_preparation(&mut f);
    let (page, name) = prepared_source(&mut f);
    accept_preparation(&mut f, 5, &name);
    // Exercise the actual synchronous core release at this exact capture edge.
    f.core
        .state
        .as_mut()
        .unwrap()
        .release_journal_reference(ReferenceKindV1::ContactOperation, &name)
        .unwrap();
    terminal(&mut f, 5, RefusalV1::Stale);
    assert!(intake.take_request().unwrap().is_none());
    f.core.close();
    drop((page, intake));
    f.finish();
}

#[test]
fn abandonment_intake_revokes_on_release_unlock_or_storage_loss_without_native_progress() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for cut in 0..3 {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, 0);
        let mut intake = install_preparation(&mut f);
        let (page, name) = prepared_source(&mut f);
        accept_preparation(&mut f, 5, &name);
        let work = take_preparation(&mut f, &mut intake);
        match cut {
            0 => release(
                &mut f.core,
                &mut f.client,
                ReferenceKindV1::ContactOperation,
                &name,
            ),
            1 => f.core.state.as_mut().unwrap().cancel_catalogue_handoff(),
            _ => f.core.state.as_mut().unwrap().storage.close(),
        }
        assert!(work.check_current().is_err());
        assert!(work.remaining().is_err());
        if cut == 1 {
            assert_eq!(intake.is_current(), Ok(false));
        }
        f.core.close();
        drop((work, page, intake));
        f.finish();
    }
}

#[test]
fn abandonment_intake_original_deadline_expires_without_core_polling() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for taken in [false, true] {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, 0);
        let mut intake = install_preparation(&mut f);
        let (page, name) = prepared_source(&mut f);
        accept_preparation(&mut f, 5, &name);
        let state = f.core.state.as_mut().unwrap();
        let index = state.index(5).unwrap();
        state.requests[index].as_mut().unwrap().work_deadline =
            state.check().unwrap() + 300_000_000;
        f.core.poll_once().unwrap();
        let work = taken.then(|| intake.take_request().unwrap().unwrap());
        std::thread::sleep(Duration::from_millis(305));
        if let Some(work) = &work {
            assert!(work.remaining().is_err());
        } else {
            assert!(intake.take_request().is_err());
        }
        f.core.close();
        drop((work, page, intake));
        f.finish();
    }
}

#[test]
fn abandonment_intake_drop_or_callback_unwind_fails_closed_and_keeps_live_charges() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for cut in 0..4 {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, 0);
        let mut intake = Some(install_preparation(&mut f));
        let (page, name) = prepared_source(&mut f);
        accept_preparation(&mut f, 5, &name);
        let mut work = Some(take_preparation(&mut f, intake.as_mut().unwrap()));
        match cut {
            0 => drop(work.take()),
            1 => drop(intake.take()),
            2 => {
                assert!(
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| work
                        .as_ref()
                        .unwrap()
                        .with_operation_reference(|_| panic!("synthetic preparation unwind"))))
                    .is_err()
                );
                assert!(work.as_ref().unwrap().check_current().is_err());
            }
            _ => {
                let mut entered = false;
                assert!(
                    work.as_ref()
                        .unwrap()
                        .with_operation_reference(|_| {
                            entered = true;
                            f.core
                                .state
                                .as_mut()
                                .unwrap()
                                .release_journal_reference(ReferenceKindV1::ContactOperation, &name)
                                .unwrap();
                        })
                        .is_err()
                );
                assert!(entered);
            }
        }
        assert!(f.core.poll_once().is_err());
        f.client.close();
        assert!(f.pool.test_usage().0 > 0);
        drop((page, intake));
        let held = work.is_some();
        let before = f.pool.test_usage().0;
        drop(work);
        if held {
            assert!(f.pool.test_usage().0 < before);
        }
        f.finish();
    }
}

#[test]
fn abandonment_intake_exhausted_backing_installs_no_partial_owner_or_work() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for capture in [false, true] {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, 0);
        let mut intake = capture.then(|| install_preparation(&mut f));
        let page = if capture {
            let (page, name) = prepared_source(&mut f);
            accept_preparation(&mut f, 5, &name);
            Some(page)
        } else {
            None
        };
        let mut charges = Vec::new();
        for size in [16 * 1024, 256] {
            while let Ok(charge) = f
                .core
                .state
                .as_mut()
                .unwrap()
                .storage
                .charge_core_work_metadata(size)
            {
                charges.push(charge);
            }
        }
        assert!(!charges.is_empty());
        if capture {
            assert!(f.core.poll_once().is_err());
            assert!(intake.as_mut().unwrap().take_request().is_err());
        } else {
            assert!(
                f.core
                    .install_contact_abandonment_preview_handoff(&f.intake)
                    .is_err()
            );
        }
        assert!(f.core.is_closed());
        drop((charges, page, intake));
        f.finish();
    }
}
