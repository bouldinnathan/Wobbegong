//! Encrypted request bookkeeping with synthetic unlock/comparison, never approval.
#[path = "core_contact_retirement_tests.rs"]
mod retirement_tests;
use super::*;
use crate::{CoreContactConfirmationHandoffV1, CoreContactConfirmationWorkV1};

fn confirm(name: &[u8; 16]) -> UntrustedCommandV1<'_> {
    UntrustedCommandV1::ConfirmContact {
        intent: UntrustedReferenceV1::new(ReferenceKindV1::Intent, name).unwrap(),
    }
}

fn accept_confirmation(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    number: u64,
    name: &[u8; 16],
) {
    queue(core, client, &request(number, confirm(name)));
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
    bounded(|| {
        core.state.as_mut().unwrap().protocol.poll_once().unwrap();
        let Some(event) = client.with_next_event(|e| e).unwrap() else {
            return false;
        };
        assert!(
            matches!(event, PeerRequestEventV1::Accepted { request_number, command: CommandKindV1::ConfirmContact } if request_number == number)
        );
        true
    });
}

fn confirmation_work(
    core: &mut LinuxCoreSessionV1,
    intake: &mut CoreContactConfirmationHandoffV1,
) -> CoreContactConfirmationWorkV1 {
    core.poll_once().unwrap();
    intake.take_request().unwrap().unwrap()
}

#[test]
fn contact_confirmation_consumes_once_keeps_original_after_ack_and_refuses_with_maximum_input() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for size in [7, 144 * 1024] {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let (intent, catalogue) = install(&mut core, &mut client, &selected);
        core.install_history_candidate_ingress(&catalogue).unwrap();
        let mut intake = core.install_contact_comparison_handoff(&catalogue).unwrap();
        let mut confirming = core.install_contact_confirmation_handoff(&intake).unwrap();
        let (reserved, data, number, history) = prepared(&mut core, &mut client, &mut intake, size);
        let name = stage(&mut core, &reserved, &Rc::new(Cell::new(false)));
        let before = reserved.remaining().unwrap();
        ready(&mut core, &mut client, number);
        delivered(&mut core, &mut client, number);
        accept_confirmation(&mut core, &mut client, number + 1, &name);
        assert!(confirming.take_request().unwrap().is_none());
        let mut work = confirmation_work(&mut core, &mut confirming);
        assert!(confirming.take_request().unwrap().is_none());
        work.matches_comparison(&reserved).unwrap();
        work.check_completed_unlock(&intent).unwrap();
        assert!(work.remaining().unwrap() <= before);
        assert!(
            !reserved
                .is_published_intent(
                    &UntrustedReferenceV1::new(ReferenceKindV1::Intent, &name).unwrap()
                )
                .unwrap()
        );
        acknowledge(&mut core, &mut client, number);
        assert!(reserved.is_current().unwrap());
        work.check_current().unwrap();
        queue(&mut core, &mut client, &request(number + 2, confirm(&name)));
        assert!(
            matches!(next_event(&mut core, &mut client), PeerRequestEventV1::Rejected {
            request_number, command: CommandKindV1::ConfirmContact, refusal: RefusalV1::Stale
        } if request_number == number + 2)
        );
        work.refuse_unavailable().unwrap();
        assert!(work.refuse_unavailable().is_err());
        assert!(
            matches!(next_event(&mut core, &mut client), PeerRequestEventV1::Terminal {
            request_number, command: CommandKindV1::ConfirmContact, completion: CompletionV1::Refused,
            effect: EffectDispositionV1::NotApplied, refusal: Some(RefusalV1::Unavailable),
        } if request_number == number + 1)
        );
        assert_eq!(
            client.consume_view(number + 1),
            Ok(ViewControlResultV1::NoView)
        );
        acknowledge(&mut core, &mut client, number + 1);
        bounded(|| {
            core.poll_once().unwrap();
            !reserved.is_current().unwrap()
        });
        let before_drop = pool.test_usage().0;
        let backing = work.backing_limit();
        drop(work);
        assert!(before_drop - pool.test_usage().0 >= backing);
        drop((reserved, data));
        // A fresh request may reuse the still-published input, never the consumed name.
        accept_contact(&mut core, &mut client, number + 3, &history, b"invite");
        let next = contact_work(&mut core, &mut intake)
            .reserve_comparison()
            .unwrap();
        next.with_reserved_intent(|r| assert!(r.opaque().ne(&name)))
            .unwrap();
        next.refuse_unavailable().unwrap();
        refuse_contact(&mut core, &mut client, number + 3);
        core.close();
        drop((confirming, intake, catalogue, intent, selected));
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn contact_confirmation_rejects_unknown_unpublished_released_and_release_before_capture() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for case in 0..4 {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let (intent, catalogue) = install(&mut core, &mut client, &selected);
        core.install_history_candidate_ingress(&catalogue).unwrap();
        let mut intake = core.install_contact_comparison_handoff(&catalogue).unwrap();
        let mut confirming = core.install_contact_confirmation_handoff(&intake).unwrap();
        let (reserved, data, number, _) = prepared(&mut core, &mut client, &mut intake, 7);
        let name = stage(&mut core, &reserved, &Rc::new(Cell::new(false)));
        ready(&mut core, &mut client, number);
        if case >= 2 {
            delivered(&mut core, &mut client, number);
        }
        if case == 3 {
            accept_confirmation(&mut core, &mut client, number + 1, &name);
        }
        if case >= 2 {
            core.state
                .as_mut()
                .unwrap()
                .release_contact_reference(ReferenceKindV1::Intent, &name)
                .unwrap();
        }
        if case == 3 {
            assert!(matches!(
                next_event(&mut core, &mut client),
                PeerRequestEventV1::Terminal {
                    command: CommandKindV1::ConfirmContact,
                    completion: CompletionV1::Refused,
                    refusal: Some(RefusalV1::Stale),
                    ..
                }
            ));
        } else {
            queue(
                &mut core,
                &mut client,
                &request(
                    number + 1,
                    confirm(if case == 0 { &[0x7a; 16] } else { &name }),
                ),
            );
            assert!(matches!(
                next_event(&mut core, &mut client),
                PeerRequestEventV1::Rejected {
                    command: CommandKindV1::ConfirmContact,
                    refusal: RefusalV1::Stale,
                    ..
                }
            ));
        }
        assert!(confirming.take_request().unwrap().is_none());
        core.close();
        drop((
            reserved, data, confirming, intake, catalogue, intent, selected,
        ));
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn contact_confirmation_revokes_on_original_input_scope_storage_and_navigation_loss() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for loss in 0..6 {
        let (_files, registry) = registry(&[0]);
        let (mut pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let (mut intent, catalogue) = install(&mut core, &mut client, &selected);
        core.install_history_candidate_ingress(&catalogue).unwrap();
        let mut intake = core.install_contact_comparison_handoff(&catalogue).unwrap();
        let mut confirming = core.install_contact_confirmation_handoff(&intake).unwrap();
        let (reserved, data, number, history) = prepared(&mut core, &mut client, &mut intake, 7);
        let name = stage(&mut core, &reserved, &Rc::new(Cell::new(false)));
        ready(&mut core, &mut client, number);
        delivered(&mut core, &mut client, number);
        accept_confirmation(&mut core, &mut client, number + 1, &name);
        let work = confirmation_work(&mut core, &mut confirming);
        match loss {
            0 => core
                .state
                .as_ref()
                .unwrap()
                .release_history_reference(ReferenceKindV1::HistoryCandidate, &history)
                .unwrap(),
            1 => core
                .state
                .as_ref()
                .unwrap()
                .history_ingress
                .as_ref()
                .unwrap()
                .test_expire(),
            2 => intent.cancel(),
            3 => pool.close(),
            4 => core.close(),
            5 => core
                .state
                .as_mut()
                .unwrap()
                .invalidate_observation_views()
                .unwrap(),
            _ => unreachable!(),
        }
        assert!(work.check_current().is_err());
        if loss == 1 {
            core.state
                .as_ref()
                .unwrap()
                .history_ingress
                .as_ref()
                .unwrap()
                .test_restore_deadline(u64::MAX);
            assert!(work.check_current().is_err());
            assert!(
                reserved.is_current().is_err(),
                "failed work looked orderly retired"
            );
        }
        core.close();
        client.close();
        drop((
            reserved, data, confirming, intake, catalogue, intent, selected,
        ));
        assert!(pool.test_usage().0 >= work.backing_limit());
        drop(work);
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn contact_confirmation_abandoned_work_or_intake_closes_core() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for abandon_work in [false, true] {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let (intent, catalogue) = install(&mut core, &mut client, &selected);
        core.install_history_candidate_ingress(&catalogue).unwrap();
        let mut intake = core.install_contact_comparison_handoff(&catalogue).unwrap();
        let mut confirming = core.install_contact_confirmation_handoff(&intake).unwrap();
        let (reserved, data, number, _) = prepared(&mut core, &mut client, &mut intake, 7);
        let name = stage(&mut core, &reserved, &Rc::new(Cell::new(false)));
        ready(&mut core, &mut client, number);
        delivered(&mut core, &mut client, number);
        accept_confirmation(&mut core, &mut client, number + 1, &name);
        let mut work = Some(confirmation_work(&mut core, &mut confirming));
        if abandon_work {
            drop(work.take());
            assert!(core.poll_once().is_err());
        }
        drop(confirming);
        assert!(core.poll_once().is_err());
        drop((work, reserved, data, intake, catalogue, intent, selected));
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn contact_confirmation_rejects_foreign_installation_and_duplicate_installation() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for foreign in [false, true] {
        let (_files, registry) = registry(&[0, 1]);
        let (pool_a, mut a, mut client_a) = intent_fixture(&registry, true);
        let (pool_b, mut b, mut client_b) = intent_fixture(&registry, true);
        let selected_a = select_index(&mut a, &mut client_a, 0);
        let selected_b = select_index(&mut b, &mut client_b, 1);
        let (intent_a, catalogue_a) = install(&mut a, &mut client_a, &selected_a);
        let (intent_b, catalogue_b) = install(&mut b, &mut client_b, &selected_b);
        a.install_history_candidate_ingress(&catalogue_a).unwrap();
        b.install_history_candidate_ingress(&catalogue_b).unwrap();
        let intake_a = a.install_contact_comparison_handoff(&catalogue_a).unwrap();
        let intake_b = b.install_contact_comparison_handoff(&catalogue_b).unwrap();
        let confirmation = if foreign {
            None
        } else {
            Some(a.install_contact_confirmation_handoff(&intake_a).unwrap())
        };
        assert!(
            a.install_contact_confirmation_handoff(if foreign { &intake_b } else { &intake_a })
                .is_err()
        );
        assert!(a.is_closed());
        b.close();
        drop((
            confirmation,
            intake_a,
            intake_b,
            catalogue_a,
            catalogue_b,
            intent_a,
            intent_b,
            selected_a,
            selected_b,
        ));
        close_and_check(&pool_a, &mut a, &mut client_a);
        close_and_check(&pool_b, &mut b, &mut client_b);
    }
}

#[test]
fn contact_confirmation_backing_exhaustion_closes_without_unaccounted_ceremony() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, catalogue) = install(&mut core, &mut client, &selected);
    core.install_history_candidate_ingress(&catalogue).unwrap();
    let mut intake = core.install_contact_comparison_handoff(&catalogue).unwrap();
    let mut confirming = core.install_contact_confirmation_handoff(&intake).unwrap();
    let (reserved, data, number, _) = prepared(&mut core, &mut client, &mut intake, 7);
    let name = stage(&mut core, &reserved, &Rc::new(Cell::new(false)));
    ready(&mut core, &mut client, number);
    delivered(&mut core, &mut client, number);
    accept_confirmation(&mut core, &mut client, number + 1, &name);
    let mut held = Vec::new();
    while let Ok(charge) = core
        .state
        .as_mut()
        .unwrap()
        .storage
        .charge_core_work_metadata(512)
    {
        held.push(charge);
    }
    assert!(core.poll_once().is_err());
    assert!(confirming.take_request().is_err());
    drop((
        held, reserved, data, confirming, intake, catalogue, intent, selected,
    ));
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn contact_prompt_precharge_fits_maximum_input_is_once_only_and_survives_closed_owners() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, catalogue) = install(&mut core, &mut client, &selected);
    core.install_history_candidate_ingress(&catalogue).unwrap();
    let mut intake = core.install_contact_comparison_handoff(&catalogue).unwrap();
    let mut confirming = core.install_contact_confirmation_handoff(&intake).unwrap();
    let (reserved, data, number, _) = prepared(&mut core, &mut client, &mut intake, 144 * 1024);
    let name = stage(&mut core, &reserved, &Rc::new(Cell::new(false)));
    ready(&mut core, &mut client, number);
    delivered(&mut core, &mut client, number);
    accept_confirmation(&mut core, &mut client, number + 1, &name);
    let mut work = confirmation_work(&mut core, &mut confirming);
    let before = pool.test_usage().0;
    let remaining = work.remaining().unwrap();
    let backing = work.reserve_prompt_backing().unwrap();
    assert!(pool.test_usage().0 - before >= backing.backing_limit());
    assert!(work.remaining().unwrap() <= remaining);
    assert!(work.reserve_prompt_backing().is_err());
    backing.check_request(&work).unwrap();
    work.refuse_unavailable().unwrap();
    assert!(backing.check_request(&work).is_err());
    core.close();
    client.close();
    drop((
        work, reserved, data, confirming, intake, catalogue, intent, selected,
    ));
    assert!(pool.test_usage().0 >= backing.backing_limit());
    drop(backing);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn contact_prompt_operation_scratch_retires_once_without_releasing_retained_owner() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, catalogue) = install(&mut core, &mut client, &selected);
    core.install_history_candidate_ingress(&catalogue).unwrap();
    let mut intake = core.install_contact_comparison_handoff(&catalogue).unwrap();
    let mut confirming = core.install_contact_confirmation_handoff(&intake).unwrap();
    let (reserved, data, number, _) = prepared(&mut core, &mut client, &mut intake, 7);
    let name = stage(&mut core, &reserved, &Rc::new(Cell::new(false)));
    ready(&mut core, &mut client, number);
    delivered(&mut core, &mut client, number);
    accept_confirmation(&mut core, &mut client, number + 1, &name);
    let mut work = confirmation_work(&mut core, &mut confirming);
    let backing = work.reserve_prompt_backing().unwrap();
    let before = pool.test_usage().0;
    assert!(backing.retire_operation_backing(&work).is_err());
    assert_eq!(pool.test_usage().0, before);
    let peak = backing.backing_limit();
    work.begin_dispatch_attempt(&backing).unwrap();
    let remaining = work.remaining().unwrap();
    backing.retire_operation_backing(&work).unwrap();
    assert_eq!(
        pool.test_usage().0,
        before - (peak - backing.retained_backing_limit())
    );
    assert_eq!(backing.backing_limit(), backing.retained_backing_limit());
    assert!(work.remaining().unwrap() <= remaining);
    assert!(backing.retire_operation_backing(&work).is_err());
    backing.check_request(&work).unwrap();
    core.close();
    assert!(backing.check_request(&work).is_err());
    client.close();
    drop((
        work, reserved, data, confirming, intake, catalogue, intent, selected,
    ));
    assert!(pool.test_usage().0 >= backing.retained_backing_limit());
    drop(backing);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn contact_prompt_failed_precharge_cannot_retry_after_capacity_is_restored() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, catalogue) = install(&mut core, &mut client, &selected);
    core.install_history_candidate_ingress(&catalogue).unwrap();
    let mut intake = core.install_contact_comparison_handoff(&catalogue).unwrap();
    let mut confirming = core.install_contact_confirmation_handoff(&intake).unwrap();
    let (reserved, data, number, _) = prepared(&mut core, &mut client, &mut intake, 7);
    let name = stage(&mut core, &reserved, &Rc::new(Cell::new(false)));
    ready(&mut core, &mut client, number);
    delivered(&mut core, &mut client, number);
    accept_confirmation(&mut core, &mut client, number + 1, &name);
    let mut work = confirmation_work(&mut core, &mut confirming);
    let mut held = Vec::new();
    while let Ok(charge) = core
        .state
        .as_mut()
        .unwrap()
        .storage
        .charge_core_work_metadata(512)
    {
        held.push(charge);
    }
    let before = pool.test_usage().0;
    assert!(work.reserve_prompt_backing().is_err());
    assert_eq!(pool.test_usage().0, before);
    drop(held);
    assert!(pool.test_usage().0 < before);
    assert!(work.reserve_prompt_backing().is_err());
    work.refuse_unavailable().unwrap();
    core.close();
    drop((
        work, reserved, data, confirming, intake, catalogue, intent, selected,
    ));
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn contact_prompt_backing_refuses_an_equal_number_on_a_foreign_core_irreversibly() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let (pool_a, mut a, mut client_a) = intent_fixture(&registry, true);
    let (pool_b, mut b, mut client_b) = intent_fixture(&registry, true);
    let selected_a = select_index(&mut a, &mut client_a, 0);
    let selected_b = select_index(&mut b, &mut client_b, 1);
    let (intent_a, catalogue_a) = install(&mut a, &mut client_a, &selected_a);
    let (intent_b, catalogue_b) = install(&mut b, &mut client_b, &selected_b);
    a.install_history_candidate_ingress(&catalogue_a).unwrap();
    b.install_history_candidate_ingress(&catalogue_b).unwrap();
    let mut intake_a = a.install_contact_comparison_handoff(&catalogue_a).unwrap();
    let mut intake_b = b.install_contact_comparison_handoff(&catalogue_b).unwrap();
    let mut confirming_a = a.install_contact_confirmation_handoff(&intake_a).unwrap();
    let mut confirming_b = b.install_contact_confirmation_handoff(&intake_b).unwrap();
    let (reserved_a, data_a, number_a, _) = prepared(&mut a, &mut client_a, &mut intake_a, 7);
    let (reserved_b, data_b, number_b, _) = prepared(&mut b, &mut client_b, &mut intake_b, 7);
    assert_eq!(number_a, number_b);
    let name_a = stage(&mut a, &reserved_a, &Rc::new(Cell::new(false)));
    let name_b = stage(&mut b, &reserved_b, &Rc::new(Cell::new(false)));
    ready(&mut a, &mut client_a, number_a);
    delivered(&mut a, &mut client_a, number_a);
    ready(&mut b, &mut client_b, number_b);
    delivered(&mut b, &mut client_b, number_b);
    accept_confirmation(&mut a, &mut client_a, number_a + 1, &name_a);
    accept_confirmation(&mut b, &mut client_b, number_b + 1, &name_b);
    let mut work_a = confirmation_work(&mut a, &mut confirming_a);
    let mut work_b = confirmation_work(&mut b, &mut confirming_b);
    let backing = work_a.reserve_prompt_backing().unwrap();
    assert!(backing.check_request(&work_b).is_err());
    assert!(backing.check_request(&work_a).is_err());
    work_a.refuse_unavailable().unwrap();
    work_b.refuse_unavailable().unwrap();
    a.close();
    b.close();
    drop((
        backing,
        work_a,
        work_b,
        reserved_a,
        data_a,
        reserved_b,
        data_b,
        confirming_a,
        confirming_b,
        intake_a,
        intake_b,
        catalogue_a,
        catalogue_b,
        intent_a,
        intent_b,
        selected_a,
        selected_b,
    ));
    close_and_check(&pool_a, &mut a, &mut client_a);
    close_and_check(&pool_b, &mut b, &mut client_b);
}

// Controlled bookkeeping, not native dispatch, prompt approval or storage evidence.
mod dispatch_effect_tests {
    use super::*;

    #[test]
    fn contact_dispatch_effect_is_once_only_and_survives_native_owner_drop() {
        let _serial = PROFILE_TEST.lock().unwrap();
        for repeat in [false, true] {
            let (_files, registry) = registry(&[0]);
            let (pool, mut core, mut client) = intent_fixture(&registry, true);
            let selected = select_first(&mut core, &mut client);
            let (intent, catalogue) = install(&mut core, &mut client, &selected);
            core.install_history_candidate_ingress(&catalogue).unwrap();
            let mut intake = core.install_contact_comparison_handoff(&catalogue).unwrap();
            let mut confirming = core.install_contact_confirmation_handoff(&intake).unwrap();
            let (reserved, data, number, _) =
                prepared(&mut core, &mut client, &mut intake, 144 * 1024);
            let name = stage(&mut core, &reserved, &Rc::new(Cell::new(false)));
            ready(&mut core, &mut client, number);
            delivered(&mut core, &mut client, number);
            accept_confirmation(&mut core, &mut client, number + 1, &name);
            let mut work = confirmation_work(&mut core, &mut confirming);
            let backing = work.reserve_prompt_backing().unwrap();
            let remaining = work.remaining().unwrap();
            let before = pool.test_usage();
            work.begin_dispatch_attempt(&backing).unwrap();
            assert_eq!(pool.test_usage(), before);
            assert!(work.remaining().unwrap() <= remaining);
            work.check_completed_unlock(&intent).unwrap();
            work.matches_comparison(&reserved).unwrap();
            if repeat {
                assert!(work.begin_dispatch_attempt(&backing).is_err());
                assert!(work.check_current().is_err());
            } else {
                work.refuse_unavailable().unwrap();
            }
            drop((backing, work));
            assert!(
                matches!(next_event(&mut core, &mut client), PeerRequestEventV1::Terminal {
                request_number, command: CommandKindV1::ConfirmContact, completion: CompletionV1::Refused,
                effect: EffectDispositionV1::Indeterminate, refusal: Some(RefusalV1::Indeterminate),
            } if request_number == number + 1)
            );
            assert_eq!(
                client.consume_view(number + 1),
                Ok(ViewControlResultV1::NoView)
            );
            let state = core.state.as_ref().unwrap();
            let request = state.requests[state.index(number + 1).unwrap()]
                .as_ref()
                .unwrap();
            let effect = Rc::downgrade(request.contact_dispatch_effect.as_ref().unwrap());
            assert!(effect.upgrade().unwrap().attempted());
            // The request keeps uncertainty after the native handoff is collected.
            assert!(confirming.take_request().unwrap().is_none());
            acknowledge(&mut core, &mut client, number + 1);
            assert!(effect.upgrade().is_none());
            core.close();
            drop((
                reserved, data, confirming, intake, catalogue, intent, selected,
            ));
            close_and_check(&pool, &mut core, &mut client);
        }
    }

    #[test]
    fn contact_dispatch_effect_survives_cancellation_navigation_and_unlock_loss() {
        let _serial = PROFILE_TEST.lock().unwrap();
        for loss in 0..4 {
            let (_files, registry) = registry(&[0]);
            let (pool, mut core, mut client) = intent_fixture(&registry, true);
            let selected = select_first(&mut core, &mut client);
            let (mut intent, catalogue) = install(&mut core, &mut client, &selected);
            core.install_history_candidate_ingress(&catalogue).unwrap();
            let mut intake = core.install_contact_comparison_handoff(&catalogue).unwrap();
            let mut confirming = core.install_contact_confirmation_handoff(&intake).unwrap();
            let (reserved, data, number, _) = prepared(&mut core, &mut client, &mut intake, 7);
            let name = stage(&mut core, &reserved, &Rc::new(Cell::new(false)));
            ready(&mut core, &mut client, number);
            delivered(&mut core, &mut client, number);
            accept_confirmation(&mut core, &mut client, number + 1, &name);
            let mut work = confirmation_work(&mut core, &mut confirming);
            if loss == 3 {
                acknowledge(&mut core, &mut client, number);
            }
            let backing = work.reserve_prompt_backing().unwrap();
            work.begin_dispatch_attempt(&backing).unwrap();
            let state = core.state.as_ref().unwrap();
            let effect = Rc::clone(
                state.requests[state.index(number + 1).unwrap()]
                    .as_ref()
                    .unwrap()
                    .contact_dispatch_effect
                    .as_ref()
                    .unwrap(),
            );
            match loss {
                0 => core
                    .state
                    .as_mut()
                    .unwrap()
                    .cancel_contact_confirmation_handoff(),
                1 => core
                    .state
                    .as_mut()
                    .unwrap()
                    .invalidate_observation_views()
                    .unwrap(),
                2 => intent.cancel(),
                3 => {
                    let state = core.state.as_mut().unwrap();
                    state.cancel_contact_confirmation_handoff();
                    assert!(state.collect_contact_request().unwrap());
                    state.invalidate_observation_views().unwrap();
                }
                _ => unreachable!(),
            }
            assert!(work.check_current().is_err());
            if matches!(loss, 1 | 2) {
                // Existing retained-preview fences close on navigation/unlock loss. Keep
                // that boundary; a lost transport is not a NotApplied result.
                assert!(core.poll_once().is_err());
                assert!(core.is_closed());
                assert!(effect.attempted());
                drop((
                    effect, backing, work, reserved, data, confirming, intake, catalogue, intent,
                    selected,
                ));
                close_and_check(&pool, &mut core, &mut client);
                continue;
            }
            // A generation or unlock change may queue an invalidation before the
            // terminal. Neither may downgrade an attempted write to NotApplied.
            let mut terminal = None;
            bounded(|| {
                core.poll_once()
                    .unwrap_or_else(|_| panic!("core closed during loss case {loss}"));
                let event = client.with_next_event(|event| event).unwrap();
                if event.is_some_and(|event| matches!(event, PeerRequestEventV1::Terminal { .. })) {
                    terminal = event;
                }
                terminal.is_some()
            });
            let event = terminal.unwrap();
            assert!(matches!(event, PeerRequestEventV1::Terminal {
                request_number, command: CommandKindV1::ConfirmContact, completion: CompletionV1::Refused,
                effect: EffectDispositionV1::Indeterminate, refusal: Some(RefusalV1::Indeterminate),
            } if request_number == number + 1));
            assert!(work.begin_dispatch_attempt(&backing).is_err());
            assert!(effect.attempted());
            core.close();
            drop((
                effect, backing, work, reserved, data, confirming, intake, catalogue, intent,
                selected,
            ));
            close_and_check(&pool, &mut core, &mut client);
        }
    }

    #[test]
    fn contact_dispatch_effect_refuses_original_loss_before_marking() {
        let _serial = PROFILE_TEST.lock().unwrap();
        for loss in 0..4 {
            let (_files, registry) = registry(&[0]);
            let (pool, mut core, mut client) = intent_fixture(&registry, true);
            let selected = select_first(&mut core, &mut client);
            let (intent, catalogue) = install(&mut core, &mut client, &selected);
            core.install_history_candidate_ingress(&catalogue).unwrap();
            let mut intake = core.install_contact_comparison_handoff(&catalogue).unwrap();
            let mut confirming = core.install_contact_confirmation_handoff(&intake).unwrap();
            let (reserved, data, number, history) =
                prepared(&mut core, &mut client, &mut intake, 7);
            let name = stage(&mut core, &reserved, &Rc::new(Cell::new(false)));
            ready(&mut core, &mut client, number);
            delivered(&mut core, &mut client, number);
            accept_confirmation(&mut core, &mut client, number + 1, &name);
            let mut work = confirmation_work(&mut core, &mut confirming);
            let backing = work.reserve_prompt_backing().unwrap();
            let state = core.state.as_ref().unwrap();
            let effect = Rc::clone(
                state.requests[state.index(number + 1).unwrap()]
                    .as_ref()
                    .unwrap()
                    .contact_dispatch_effect
                    .as_ref()
                    .unwrap(),
            );
            match loss {
                0 => work.refuse_unavailable().unwrap(),
                1 => core
                    .state
                    .as_mut()
                    .unwrap()
                    .cancel_contact_confirmation_handoff(),
                2 => core.close(),
                3 => core
                    .state
                    .as_ref()
                    .unwrap()
                    .release_history_reference(ReferenceKindV1::HistoryCandidate, &history)
                    .unwrap(),
                _ => unreachable!(),
            }
            assert!(work.begin_dispatch_attempt(&backing).is_err());
            assert!(!effect.attempted());
            core.close();
            drop((
                backing, work, reserved, data, confirming, intake, catalogue, intent, selected,
            ));
            client.close();
            assert!(pool.test_usage().0 > 0);
            drop(effect);
            close_and_check(&pool, &mut core, &mut client);
        }
    }

    #[test]
    fn contact_dispatch_effect_keeps_charge_after_request_ack_until_actual_work_drop() {
        let _serial = PROFILE_TEST.lock().unwrap();
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let (intent, catalogue) = install(&mut core, &mut client, &selected);
        core.install_history_candidate_ingress(&catalogue).unwrap();
        let mut intake = core.install_contact_comparison_handoff(&catalogue).unwrap();
        let mut confirming = core.install_contact_confirmation_handoff(&intake).unwrap();
        let (reserved, data, number, _) = prepared(&mut core, &mut client, &mut intake, 7);
        let name = stage(&mut core, &reserved, &Rc::new(Cell::new(false)));
        ready(&mut core, &mut client, number);
        delivered(&mut core, &mut client, number);
        accept_confirmation(&mut core, &mut client, number + 1, &name);
        let mut work = confirmation_work(&mut core, &mut confirming);
        let backing = work.reserve_prompt_backing().unwrap();
        work.begin_dispatch_attempt(&backing).unwrap();
        work.refuse_unavailable().unwrap();
        assert!(matches!(
            next_event(&mut core, &mut client),
            PeerRequestEventV1::Terminal {
                effect: EffectDispositionV1::Indeterminate,
                ..
            }
        ));
        let state = core.state.as_ref().unwrap();
        let effect = Rc::downgrade(
            state.requests[state.index(number + 1).unwrap()]
                .as_ref()
                .unwrap()
                .contact_dispatch_effect
                .as_ref()
                .unwrap(),
        );
        acknowledge(&mut core, &mut client, number + 1);
        core.close();
        client.close();
        drop((
            backing, reserved, data, confirming, intake, catalogue, intent, selected,
        ));
        assert!(effect.upgrade().unwrap().attempted());
        assert!(pool.test_usage().0 >= work.backing_limit());
        drop(work);
        assert!(effect.upgrade().is_none());
        close_and_check(&pool, &mut core, &mut client);
    }
}
