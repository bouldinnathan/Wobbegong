//! Request/resource accounting only, never native page or successful output evidence.
use super::*;
use crate::CoreContactJournalReservationV1;
use std::panic::{AssertUnwindSafe, catch_unwind};

fn names(value: &CoreContactJournalReservationV1) -> Vec<[u8; 16]> {
    value
        .with_reserved_references(|operations, cursor| {
            assert_eq!(operations.len(), 32);
            assert_eq!(cursor.kind(), ReferenceKindV1::Cursor);
            let mut names = Vec::new();
            for name in operations {
                assert_eq!(name.kind(), ReferenceKindV1::ContactOperation);
                assert!(!names.contains(name.opaque()));
                names.push(*name.opaque());
            }
            assert!(!names.contains(cursor.opaque()));
            names.push(*cursor.opaque());
            names
        })
        .unwrap()
}

#[test]
fn journal_reservation_names_and_data_charge_are_exact_once_and_never_reused() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, catalogue) = install(&mut core, &mut client, &selected);
    let mut handoff = core.install_contact_journal_handoff(&catalogue).unwrap();
    accept(&mut core, &mut client, 4);
    let work = take(&mut core, &mut handoff);
    let before = pool.test_usage().0;
    let mut first = work.reserve_journal_resources().unwrap();
    assert!(pool.test_usage().0 >= before + first.backing_limit());
    first.check_completed_unlock(&intent).unwrap();
    let issued = names(&first);
    assert!(issued.eq(&names(&first)));
    let charge = first.take_data_charge().unwrap();
    assert!(first.take_data_charge().is_err());
    first.check_data_charge(&charge).unwrap();
    assert_eq!(
        format!("{first:?}"),
        "CoreContactJournalReservationV1([redacted])"
    );
    assert_eq!(
        format!("{charge:?}"),
        "CoreContactJournalDataChargeV1([redacted])"
    );
    let request = core.state.as_ref().unwrap().requests
        [core.state.as_ref().unwrap().index(4).unwrap()]
    .as_ref()
    .unwrap();
    assert!(request.phase == Phase::NativePending && request.snapshot.is_none());
    first.refuse_unavailable().unwrap();
    refused(&mut core, &mut client, 4);
    accept(&mut core, &mut client, 5);
    let mut second = take(&mut core, &mut handoff)
        .reserve_journal_resources()
        .unwrap();
    assert!(names(&second).iter().all(|name| !issued.contains(name)));
    let own = second.take_data_charge().unwrap();
    assert!(second.check_data_charge(&charge).is_err());
    second.check_data_charge(&own).unwrap();
    second.refuse_unavailable().unwrap();
    refused(&mut core, &mut client, 5);
    core.close();
    client.close();
    drop((handoff, catalogue, intent, selected));
    assert!(pool.test_usage().0 >= charge.backing_limit() + own.backing_limit());
    drop((charge, own));
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn journal_reservation_cancellation_does_not_release_surviving_data() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, catalogue) = install(&mut core, &mut client, &selected);
    let mut handoff = core.install_contact_journal_handoff(&catalogue).unwrap();
    accept(&mut core, &mut client, 4);
    let mut reserved = take(&mut core, &mut handoff)
        .reserve_journal_resources()
        .unwrap();
    let charge = reserved.take_data_charge().unwrap();
    core.close();
    client.close();
    assert!(reserved.check_current().is_err());
    assert!(reserved.check_data_charge(&charge).is_err());
    drop((reserved, handoff, catalogue, intent, selected));
    assert!(pool.test_usage().0 >= charge.backing_limit());
    drop(charge);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn journal_reservation_reentrancy_unwind_and_mid_borrow_loss_are_irreversible() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for cut in 0..3 {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let (intent, catalogue) = install(&mut core, &mut client, &selected);
        let mut handoff = core.install_contact_journal_handoff(&catalogue).unwrap();
        accept(&mut core, &mut client, 4);
        let reserved = take(&mut core, &mut handoff)
            .reserve_journal_resources()
            .unwrap();
        match cut {
            0 => assert!(
                reserved
                    .with_reserved_references(|_, _| {
                        assert!(reserved.with_reserved_references(|_, _| ()).is_err());
                    })
                    .is_err()
            ),
            1 => assert!(
                catch_unwind(AssertUnwindSafe(|| {
                    let _ = reserved
                        .with_reserved_references(|_, _| panic!("controlled projection unwind"));
                }))
                .is_err()
            ),
            _ => assert!(
                reserved
                    .with_reserved_references(|_, _| core.close())
                    .is_err()
            ),
        }
        assert!(reserved.check_current().is_err());
        assert!(reserved.with_reserved_references(|_, _| ()).is_err());
        core.close();
        drop((reserved, handoff, catalogue, intent, selected));
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn journal_reservation_exhaustion_abandons_work_without_a_partial_charge() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, catalogue) = install(&mut core, &mut client, &selected);
    let mut handoff = core.install_contact_journal_handoff(&catalogue).unwrap();
    accept(&mut core, &mut client, 4);
    let work = take(&mut core, &mut handoff);
    let mut charges = Vec::new();
    while let Ok(charge) = core
        .state
        .as_mut()
        .unwrap()
        .storage
        .charge_core_work_metadata(16 * 1024)
    {
        charges.push(charge);
    }
    assert!(!charges.is_empty());
    work.check_current().unwrap();
    assert!(work.reserve_journal_resources().is_err());
    assert!(core.poll_once().is_err());
    drop((charges, handoff, catalogue, intent, selected));
    close_and_check(&pool, &mut core, &mut client);
}
