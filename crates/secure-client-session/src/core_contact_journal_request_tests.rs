//! Actual encrypted request pipes with synthetic completed unlocks; no native auth.
#[path = "core_contact_journal_delivery_tests.rs"]
mod delivery_tests;
#[path = "core_contact_journal_reservation_tests.rs"]
mod reservation_tests;
use super::*;
use crate::{CoreContactJournalHandoffV1, CoreContactJournalWorkV1};

fn accept(core: &mut LinuxCoreSessionV1, client: &mut LinuxRequestClientV1, number: u64) -> u64 {
    queue(
        core,
        client,
        &request(
            number,
            UntrustedCommandV1::ListContactOperations { cursor: None },
        ),
    );
    bounded(|| {
        core.poll_once().unwrap();
        core.state
            .as_ref()
            .unwrap()
            .requests
            .iter()
            .flatten()
            .any(|r| r.number == number && r.phase == Phase::Capture)
    });
    let state = core.state.as_ref().unwrap();
    let deadline = state.requests[state.index(number).unwrap()]
        .as_ref()
        .unwrap()
        .work_deadline;
    bounded(|| {
        core.state.as_mut().unwrap().protocol.poll_once().unwrap();
        let Some(event) = client.with_next_event(|event| event).unwrap() else {
            return false;
        };
        assert!(matches!(event, PeerRequestEventV1::Accepted {
            request_number, command: CommandKindV1::ListContactOperations,
        } if request_number == number));
        true
    });
    deadline
}
fn take(
    core: &mut LinuxCoreSessionV1,
    handoff: &mut CoreContactJournalHandoffV1,
) -> CoreContactJournalWorkV1 {
    core.poll_once().unwrap();
    handoff.take_request().unwrap().unwrap()
}
fn refused(core: &mut LinuxCoreSessionV1, client: &mut LinuxRequestClientV1, number: u64) {
    assert!(
        matches!(next_event(core, client), PeerRequestEventV1::Terminal {
        request_number, command: CommandKindV1::ListContactOperations,
        completion: CompletionV1::Refused, effect: EffectDispositionV1::NotApplicable,
        refusal: Some(RefusalV1::Unavailable),
    } if request_number == number)
    );
    assert_eq!(client.consume_view(number), Ok(ViewControlResultV1::NoView));
    acknowledge(core, client, number);
}

#[test]
fn journal_intake_preserves_request_deadline_and_only_refuses_once() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, catalogue) = install(&mut core, &mut client, &selected);
    let mut handoff = core.install_contact_journal_handoff(&catalogue).unwrap();
    assert!(handoff.take_request().unwrap().is_none());
    let deadline = accept(&mut core, &mut client, 4);
    assert!(handoff.take_request().unwrap().is_none());
    let before = pool.test_usage().0;
    let work = take(&mut core, &mut handoff);
    assert!(pool.test_usage().0 > before);
    assert!(handoff.take_request().unwrap().is_none());
    work.check_completed_unlock(&intent).unwrap();
    let remaining = work.remaining().unwrap();
    assert!(remaining <= Duration::from_secs(30));
    assert!(work.remaining().unwrap() <= remaining);
    assert_eq!(
        format!("{handoff:?}"),
        "CoreContactJournalHandoffV1([redacted])"
    );
    assert_eq!(format!("{work:?}"), "CoreContactJournalWorkV1([redacted])");
    let state = core.state.as_ref().unwrap();
    let pending = state.requests[state.index(4).unwrap()].as_ref().unwrap();
    assert_eq!(pending.work_deadline, deadline);
    assert!(pending.phase == Phase::NativePending && pending.snapshot.is_none());
    work.refuse_unavailable().unwrap();
    refused(&mut core, &mut client, 4);
    accept(&mut core, &mut client, 5);
    take(&mut core, &mut handoff).refuse_unavailable().unwrap();
    refused(&mut core, &mut client, 5);
    core.close();
    drop((handoff, catalogue, intent, selected));
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn journal_intake_refuses_unknown_cursor_busy_sibling_and_abandonment() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, catalogue) = install(&mut core, &mut client, &selected);
    let mut handoff = core.install_contact_journal_handoff(&catalogue).unwrap();
    let unknown = [0x63; 16];
    for number in 4..7 {
        let command = match number {
            4 => UntrustedCommandV1::ListContactOperations {
                cursor: Some(UntrustedReferenceV1::new(ReferenceKindV1::Cursor, &unknown).unwrap()),
            },
            5 => UntrustedCommandV1::PrepareContactAbandonment {
                operation: UntrustedReferenceV1::new(ReferenceKindV1::ContactOperation, &unknown)
                    .unwrap(),
            },
            _ => UntrustedCommandV1::AbandonContactOperation {
                intent: UntrustedReferenceV1::new(ReferenceKindV1::Intent, &unknown).unwrap(),
            },
        };
        queue(&mut core, &mut client, &request(number, command));
        let expected = if number == 4 {
            RefusalV1::Stale
        } else {
            RefusalV1::Unavailable
        };
        assert!(
            matches!(next_event(&mut core, &mut client), PeerRequestEventV1::Rejected { request_number, refusal, .. } if request_number == number && refusal == expected)
        );
        assert!(handoff.take_request().unwrap().is_none());
    }
    accept(&mut core, &mut client, 7);
    let work = take(&mut core, &mut handoff);
    queue(
        &mut core,
        &mut client,
        &request(
            8,
            UntrustedCommandV1::ListContactOperations { cursor: None },
        ),
    );
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::Rejected {
            request_number: 8,
            refusal: RefusalV1::Busy,
            ..
        }
    ));
    work.refuse_unavailable().unwrap();
    refused(&mut core, &mut client, 7);
    core.close();
    drop((handoff, catalogue, intent, selected));
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn journal_intake_control_cancellation_retires_captured_and_taken_requests() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for taken in [false, true] {
        for cut in 0..3 {
            let (_files, registry) = registry(&[0]);
            let (pool, mut core, mut client) = intent_fixture(&registry, true);
            let selected = select_first(&mut core, &mut client);
            let (intent, catalogue) = install(&mut core, &mut client, &selected);
            let mut handoff = core.install_contact_journal_handoff(&catalogue).unwrap();
            accept(&mut core, &mut client, 4);
            core.poll_once().unwrap();
            let work = taken.then(|| handoff.take_request().unwrap().unwrap());
            let unknown = [0x59; 16];
            let command = match cut {
                0 => UntrustedCommandV1::Lock,
                1 => UntrustedCommandV1::Detach,
                _ => UntrustedCommandV1::SelectProfile {
                    profile: UntrustedReferenceV1::new(ReferenceKindV1::Profile, &unknown).unwrap(),
                },
            };
            queue(&mut core, &mut client, &request(5, command));
            bounded(|| {
                core.poll_once().unwrap();
                !intent.is_current().unwrap()
            });
            assert_eq!(handoff.is_current(), Ok(false));
            assert!(handoff.take_request().is_err());
            if let Some(work) = &work {
                assert!(work.check_current().is_err());
            }
            assert!(
                core.state
                    .as_ref()
                    .unwrap()
                    .contact_journal_handoff
                    .is_none()
            );
            core.close();
            drop((work, handoff, catalogue, intent, selected));
            close_and_check(&pool, &mut core, &mut client);
        }
    }
}

#[test]
fn journal_intake_deadline_cannot_restart_when_core_is_unpolled() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for taken in [false, true] {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let (intent, catalogue) = install(&mut core, &mut client, &selected);
        let mut handoff = core.install_contact_journal_handoff(&catalogue).unwrap();
        accept(&mut core, &mut client, 4);
        let state = core.state.as_mut().unwrap();
        let index = state.index(4).unwrap();
        state.requests[index].as_mut().unwrap().work_deadline =
            state.check().unwrap() + 300_000_000;
        core.poll_once().unwrap();
        let work = taken.then(|| handoff.take_request().unwrap().unwrap());
        thread::sleep(Duration::from_millis(305));
        if let Some(work) = &work {
            assert!(work.remaining().is_err());
        } else {
            assert!(handoff.take_request().is_err());
        }
        core.close();
        drop((work, handoff, catalogue, intent, selected));
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn journal_intake_retained_work_stays_charged_after_core_destruction() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, catalogue) = install(&mut core, &mut client, &selected);
    let mut handoff = core.install_contact_journal_handoff(&catalogue).unwrap();
    accept(&mut core, &mut client, 4);
    let work = take(&mut core, &mut handoff);
    core.close();
    client.close();
    assert!(work.check_current().is_err());
    drop((handoff, catalogue, intent, selected));
    assert!(pool.test_usage().0 > 0);
    drop(work);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn journal_intake_abandoned_work_or_handoff_closes_its_core() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for drop_work in [false, true] {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let (intent, catalogue) = install(&mut core, &mut client, &selected);
        let mut handoff = core.install_contact_journal_handoff(&catalogue).unwrap();
        accept(&mut core, &mut client, 4);
        if drop_work {
            drop(take(&mut core, &mut handoff));
        } else {
            drop(handoff);
            assert!(core.poll_once().is_err());
            drop((catalogue, intent, selected));
            close_and_check(&pool, &mut core, &mut client);
            continue;
        }
        assert!(core.poll_once().is_err());
        drop((handoff, catalogue, intent, selected));
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn journal_intake_metadata_exhaustion_cannot_install_partial_intake() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, catalogue) = install(&mut core, &mut client, &selected);
    let mut charges = Vec::new();
    for size in [16 * 1024, 256] {
        while let Ok(charge) = core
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
    assert!(catalogue.is_current().unwrap());
    assert!(core.install_contact_journal_handoff(&catalogue).is_err());
    assert!(core.is_closed());
    drop((charges, catalogue, intent, selected));
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn journal_intake_rejects_foreign_unlock_and_foreign_installation() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let (pool_a, mut core_a, mut client_a) = intent_fixture(&registry, true);
    let (pool_b, mut core_b, mut client_b) = intent_fixture(&registry, true);
    let selected_a = select_index(&mut core_a, &mut client_a, 0);
    let selected_b = select_index(&mut core_b, &mut client_b, 1);
    let (intent_a, catalogue_a) = install(&mut core_a, &mut client_a, &selected_a);
    let (intent_b, catalogue_b) = install(&mut core_b, &mut client_b, &selected_b);
    let mut handoff = core_a
        .install_contact_journal_handoff(&catalogue_a)
        .unwrap();
    accept(&mut core_a, &mut client_a, 4);
    let work = take(&mut core_a, &mut handoff);
    assert!(work.check_completed_unlock(&intent_b).is_err());
    work.check_completed_unlock(&intent_a).unwrap();
    assert!(
        core_b
            .install_contact_journal_handoff(&catalogue_a)
            .is_err()
    );
    assert!(core_b.is_closed());
    work.check_completed_unlock(&intent_a).unwrap();
    work.refuse_unavailable().unwrap();
    refused(&mut core_a, &mut client_a, 4);
    core_a.close();
    drop((
        handoff,
        catalogue_a,
        catalogue_b,
        intent_a,
        intent_b,
        selected_a,
        selected_b,
    ));
    close_and_check(&pool_a, &mut core_a, &mut client_a);
    close_and_check(&pool_b, &mut core_b, &mut client_b);
}

#[test]
fn journal_intake_cancelled_unlock_and_duplicate_installation_fail_closed() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for cancelled in [false, true] {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let (mut intent, catalogue) = install(&mut core, &mut client, &selected);
        let handoff =
            (!cancelled).then(|| core.install_contact_journal_handoff(&catalogue).unwrap());
        if cancelled {
            intent.cancel();
        }
        assert!(core.install_contact_journal_handoff(&catalogue).is_err());
        assert!(core.is_closed());
        drop((handoff, catalogue, intent, selected));
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn journal_intake_exhaustion_after_acceptance_never_hands_off_uncharged_work() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, catalogue) = install(&mut core, &mut client, &selected);
    let mut handoff = core.install_contact_journal_handoff(&catalogue).unwrap();
    accept(&mut core, &mut client, 4);
    let mut charges = Vec::new();
    for size in [16 * 1024, 256] {
        while let Ok(charge) = core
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
    assert!(handoff.take_request().unwrap().is_none());
    assert!(core.poll_once().is_err());
    assert!(handoff.take_request().is_err());
    drop((charges, handoff, catalogue, intent, selected));
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn journal_intake_owner_loss_retires_work_without_native_or_core_polling() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for cut in 0..3 {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let (mut intent, catalogue) = install(&mut core, &mut client, &selected);
        let mut handoff = core.install_contact_journal_handoff(&catalogue).unwrap();
        accept(&mut core, &mut client, 4);
        let work = take(&mut core, &mut handoff);
        match cut {
            0 => intent.cancel(),
            1 => core.close(),
            _ => {
                let state = core.state.as_mut().unwrap();
                let original = state.generation;
                state.invalidate_observation_views().unwrap();
                // Even a same-generation restoration cannot revive retired work.
                state.generation = original;
            }
        }
        assert!(work.check_current().is_err());
        assert!(work.remaining().is_err());
        core.close();
        drop((work, handoff, catalogue, intent, selected));
        close_and_check(&pool, &mut core, &mut client);
    }
}
