//! Preview data only: actual encrypted pipes, synthetic unlock and native guards.
#[path = "core_contact_confirmation_tests.rs"]
mod confirmation_tests;
use super::*;
use crate::{CoreContactComparisonDataChargeV1, CoreContactComparisonReservationV1};
use std::{cell::Cell, rc::Rc};

#[test]
fn contact_preview_scratch_retirement_requires_the_exact_data_lease() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let (pool_a, mut core_a, mut client_a) = intent_fixture(&registry, true);
    let (pool_b, mut core_b, mut client_b) = intent_fixture(&registry, true);
    let selected_a = select_index(&mut core_a, &mut client_a, 0);
    let selected_b = select_index(&mut core_b, &mut client_b, 1);
    let (intent_a, catalogue_a) = install(&mut core_a, &mut client_a, &selected_a);
    let (intent_b, catalogue_b) = install(&mut core_b, &mut client_b, &selected_b);
    core_a
        .install_history_candidate_ingress(&catalogue_a)
        .unwrap();
    core_b
        .install_history_candidate_ingress(&catalogue_b)
        .unwrap();
    let mut handoff_a = core_a
        .install_contact_comparison_handoff(&catalogue_a)
        .unwrap();
    let mut handoff_b = core_b
        .install_contact_comparison_handoff(&catalogue_b)
        .unwrap();
    let (name_a, number_a) = upload(&mut core_a, &mut client_a, b"history", true);
    let (name_b, number_b) = upload(&mut core_b, &mut client_b, b"history", true);
    accept_contact(&mut core_a, &mut client_a, number_a, &name_a, b"invite");
    accept_contact(&mut core_b, &mut client_b, number_b, &name_b, b"invite");
    let mut a = contact_work(&mut core_a, &mut handoff_a)
        .reserve_comparison()
        .unwrap();
    let mut b = contact_work(&mut core_b, &mut handoff_b)
        .reserve_comparison()
        .unwrap();
    let mut data_a = a.take_data_charge().unwrap();
    let mut data_b = b.take_data_charge().unwrap();
    let before = (pool_a.test_usage(), pool_b.test_usage());
    assert!(a.finish_preparation(&mut data_b).is_err());
    assert!(b.finish_preparation(&mut data_a).is_err());
    assert_eq!(before, (pool_a.test_usage(), pool_b.test_usage()));
    assert!(a.reserve_output_fence().is_err());
    let scratch = a.backing_limit() - a.retained_backing_limit();
    a.finish_preparation(&mut data_a).unwrap();
    assert_eq!(before.0.0 - pool_a.test_usage().0, scratch);
    assert_eq!(before.1, pool_b.test_usage());
    assert!(a.finish_preparation(&mut data_a).is_err());
    b.finish_preparation(&mut data_b).unwrap();
    core_a.close();
    core_b.close();
    drop((
        a,
        b,
        data_a,
        data_b,
        handoff_a,
        handoff_b,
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

fn prepared(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    handoff: &mut CoreContactComparisonHandoffV1,
    size: usize,
) -> (
    CoreContactComparisonReservationV1,
    CoreContactComparisonDataChargeV1,
    u64,
    [u8; 16],
) {
    let (history, number) = upload(core, client, &vec![1; size], true);
    accept_contact(core, client, number, &history, b"invite");
    let mut reservation = contact_work(core, handoff).reserve_comparison().unwrap();
    let mut charge = reservation.take_data_charge().unwrap();
    assert!(reservation.reserve_output_fence().is_err());
    reservation.finish_preparation(&mut charge).unwrap();
    assert!(reservation.finish_preparation(&mut charge).is_err());
    (reservation, charge, number, history)
}

fn guards(
    r: &CoreContactComparisonReservationV1,
    failed: &Rc<Cell<bool>>,
) -> [channel::TlsOutputConstraintV1; 4] {
    std::array::from_fn(|_| {
        let fence = r.reserve_output_fence().unwrap();
        let failed = Rc::clone(failed);
        channel::TlsOutputConstraintV1::new(move || {
            fence
                .check_current()
                .map_err(|_| channel::TlsChannelErrorV1)?;
            if failed.get() {
                return Err(channel::TlsChannelErrorV1);
            }
            Ok(())
        })
    })
}

fn stage(
    core: &mut LinuxCoreSessionV1,
    r: &CoreContactComparisonReservationV1,
    failed: &Rc<Cell<bool>>,
) -> [u8; 16] {
    let constraints = guards(r, failed);
    r.with_reserved_intent(|intent| {
        let name = *intent.opaque();
        core.record_owned_contact_comparison(
            r,
            &UntrustedViewV1::ContactComparison {
                intent,
                safety_code: &[0x6a; 32],
            },
            constraints,
        )
        .unwrap();
        name
    })
    .unwrap()
}

fn ready(core: &mut LinuxCoreSessionV1, client: &mut LinuxRequestClientV1, number: u64) {
    assert!(
        matches!(next_event(core, client), PeerRequestEventV1::Terminal {
        request_number, command: CommandKindV1::VerifyContact, completion: CompletionV1::Succeeded,
        refusal: None, ..
    } if request_number == number)
    );
    assert!(
        matches!(next_event(core, client), PeerRequestEventV1::View(PeerViewEventV1::Ready {
        request_number, kind: ViewKindV1::ContactComparison
    }) if request_number == number)
    );
}

fn delivered(core: &mut LinuxCoreSessionV1, client: &mut LinuxRequestClientV1, number: u64) {
    assert_eq!(client.consume_view(number), Ok(ViewControlResultV1::Queued));
    assert!(
        matches!(next_event(core, client), PeerRequestEventV1::View(PeerViewEventV1::Available {
        request_number, kind: ViewKindV1::ContactComparison
    }) if request_number == number)
    );
}

#[test]
fn contact_preview_publishes_exact_name_and_ack_preserves_it_with_maximum_input() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for size in [7, 144 * 1024] {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let (intent, catalogue) = install(&mut core, &mut client, &selected);
        core.install_history_candidate_ingress(&catalogue).unwrap();
        let mut handoff = core.install_contact_comparison_handoff(&catalogue).unwrap();
        let (reserved, charge, number, _) = prepared(&mut core, &mut client, &mut handoff, size);
        let name = stage(&mut core, &reserved, &Rc::new(Cell::new(false)));
        let reference = UntrustedReferenceV1::new(ReferenceKindV1::Intent, &name).unwrap();
        assert!(!reserved.is_published_intent(&reference).unwrap());
        ready(&mut core, &mut client, number);
        assert!(!reserved.is_published_intent(&reference).unwrap());
        delivered(&mut core, &mut client, number);
        client
            .with_peer_view(number, |view| {
                let UntrustedViewV1::ContactComparison {
                    intent,
                    safety_code,
                } = view
                else {
                    panic!("wrong preview")
                };
                assert!(intent.opaque().eq(&name));
                assert!((*safety_code).eq(&[0x6a; 32]));
            })
            .unwrap()
            .unwrap();
        assert!(reserved.is_published_intent(&reference).unwrap());
        assert!(
            !reserved
                .is_published_intent(
                    &UntrustedReferenceV1::new(ReferenceKindV1::Contact, &name).unwrap()
                )
                .unwrap()
        );
        acknowledge(&mut core, &mut client, number);
        assert!(reserved.is_published_intent(&reference).unwrap());
        assert_eq!(
            client.release_resource(&reference),
            Ok(ProtocolQueueResultV1::Queued)
        );
        bounded(|| {
            core.poll_once().unwrap();
            let _ = client.with_next_event(|event| event).unwrap();
            !core
                .state
                .as_ref()
                .unwrap()
                .contact_reference(ReferenceKindV1::Intent, &name)
        });
        bounded(|| {
            core.poll_once().unwrap();
            reserved.check_current().is_err()
        });
        assert!(handoff.take_request().unwrap().is_none());
        drop((reserved, charge));
        core.close();
        drop((handoff, catalogue, intent, selected));
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn contact_preview_fences_are_bounded_and_remain_charged_after_owner_drop() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, catalogue) = install(&mut core, &mut client, &selected);
    core.install_history_candidate_ingress(&catalogue).unwrap();
    let mut handoff = core.install_contact_comparison_handoff(&catalogue).unwrap();
    let (reserved, charge, _, _) = prepared(&mut core, &mut client, &mut handoff, 7);
    let before = pool.test_usage().0;
    let fences: [_; 4] = std::array::from_fn(|_| reserved.reserve_output_fence().unwrap());
    assert_eq!(before, pool.test_usage().0);
    assert!(reserved.reserve_output_fence().is_err());
    let [first, second, third, last] = fences;
    drop((first, second, third));
    assert!(reserved.reserve_output_fence().is_err());
    last.check_current().unwrap();
    let backing = reserved.backing_limit();
    drop((reserved, charge));
    assert!(last.check_current().is_err());
    core.close();
    client.close();
    drop((handoff, catalogue, intent, selected));
    assert!(pool.test_usage().0 >= backing);
    drop(last);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn contact_preview_rejects_foreign_names_wrong_views_failed_guards_and_repeated_completion() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for case in 0..4 {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let (intent, catalogue) = install(&mut core, &mut client, &selected);
        core.install_history_candidate_ingress(&catalogue).unwrap();
        let mut handoff = core.install_contact_comparison_handoff(&catalogue).unwrap();
        let (reserved, charge, _, _) = prepared(&mut core, &mut client, &mut handoff, 7);
        let failed = Rc::new(Cell::new(case == 2));
        let name = reserved.with_reserved_intent(|r| *r.opaque()).unwrap();
        let constraints = guards(&reserved, &failed);
        let reference = UntrustedReferenceV1::new(
            ReferenceKindV1::Intent,
            if case == 0 { &[0x74; 16] } else { &name },
        )
        .unwrap();
        let view = if case == 1 {
            UntrustedViewV1::Contact {
                contact: UntrustedReferenceV1::new(ReferenceKindV1::Contact, &name).unwrap(),
                application: contract::response::ApplicationDispositionV1::Applied,
            }
        } else {
            UntrustedViewV1::ContactComparison {
                intent: reference,
                safety_code: &[0x6a; 32],
            }
        };
        let result = core.record_owned_contact_comparison(&reserved, &view, constraints);
        if case == 3 {
            result.unwrap();
            // Even arbitrary trusted-local restrictions cannot overwrite a recorded preview.
            let repeated = std::array::from_fn(|_| channel::TlsOutputConstraintV1::new(|| Ok(())));
            assert!(
                core.record_owned_contact_comparison(&reserved, &view, repeated)
                    .is_err()
            );
        } else {
            assert!(result.is_err());
        }
        assert!(core.is_closed());
        drop((reserved, charge, handoff, catalogue, intent, selected));
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn contact_preview_guard_failure_rejects_every_output_phase() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for phase in 0..4 {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let (intent, catalogue) = install(&mut core, &mut client, &selected);
        core.install_history_candidate_ingress(&catalogue).unwrap();
        let mut handoff = core.install_contact_comparison_handoff(&catalogue).unwrap();
        let (reserved, charge, number, _) = prepared(&mut core, &mut client, &mut handoff, 7);
        let failed = Rc::new(Cell::new(false));
        stage(&mut core, &reserved, &failed);
        if phase == 1 {
            let _ = next_event(&mut core, &mut client);
        }
        if phase >= 2 {
            ready(&mut core, &mut client, number);
        }
        if phase == 3 {
            delivered(&mut core, &mut client, number);
        }
        failed.set(true);
        assert!(core.poll_once().is_err());
        assert!(reserved.check_current().is_err());
        drop((reserved, charge, handoff, catalogue, intent, selected));
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn contact_preview_discard_before_delivery_never_publishes_and_releases_intake() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for release in [false, true] {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let (intent, catalogue) = install(&mut core, &mut client, &selected);
        core.install_history_candidate_ingress(&catalogue).unwrap();
        let mut handoff = core.install_contact_comparison_handoff(&catalogue).unwrap();
        let (reserved, charge, number, history) = prepared(&mut core, &mut client, &mut handoff, 7);
        let name = stage(&mut core, &reserved, &Rc::new(Cell::new(false)));
        ready(&mut core, &mut client, number);
        if release {
            assert_eq!(client.release_view(number), Ok(ViewControlResultV1::Queued));
            assert!(matches!(
                next_event(&mut core, &mut client),
                PeerRequestEventV1::View(PeerViewEventV1::Released { .. })
            ));
        } else {
            acknowledge(&mut core, &mut client, number);
        }
        bounded(|| {
            core.poll_once().unwrap();
            let _ = client.with_next_event(|event| event).unwrap();
            reserved.check_current().is_err()
        });
        assert!(
            !core
                .state
                .as_ref()
                .unwrap()
                .contact_reference(ReferenceKindV1::Intent, &name)
        );
        if release {
            acknowledge(&mut core, &mut client, number);
        }
        drop((reserved, charge));
        accept_contact(&mut core, &mut client, number + 1, &history, b"next");
        let next = contact_work(&mut core, &mut handoff)
            .reserve_comparison()
            .unwrap();
        assert!(
            next.with_reserved_intent(|r| *r.opaque())
                .unwrap()
                .ne(&name)
        );
        next.refuse_unavailable().unwrap();
        refuse_contact(&mut core, &mut client, number + 1);
        core.close();
        drop((handoff, catalogue, intent, selected));
        close_and_check(&pool, &mut core, &mut client);
    }
}
