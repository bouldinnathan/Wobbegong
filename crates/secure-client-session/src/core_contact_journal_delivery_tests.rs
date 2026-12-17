//! Real encrypted core/client pipes, synthetic unlock and native restrictions.
#[path = "core_contact_journal_continuation_tests.rs"]
mod continuation_tests;
use super::*;
use crate::CoreContactJournalReservationV1;
use contract::response::{
    ContactOperationEntriesV1, ContactOperationEntryV1, ContactOperationPhaseV1,
};
use std::{cell::Cell, rc::Rc, vec::Vec};

fn guards(
    r: &CoreContactJournalReservationV1,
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
fn view<R>(
    r: &CoreContactJournalReservationV1,
    count: usize,
    cursor: bool,
    wrong: bool,
    use_view: impl FnOnce(&UntrustedViewV1<'_>) -> R,
) -> R {
    r.with_reserved_references(|names, next| {
        let entries: Vec<_> = (0..count)
            .map(|index| ContactOperationEntryV1 {
                operation: UntrustedReferenceV1::new(
                    ReferenceKindV1::ContactOperation,
                    names[if wrong { (index + 1) % 32 } else { index }].opaque(),
                )
                .unwrap(),
                ordinal: u8::try_from(index + 1).unwrap(),
                peer_identity: &[17; 32],
                phase: match index % 4 {
                    0 => ContactOperationPhaseV1::Prepared,
                    1 => ContactOperationPhaseV1::Applied,
                    2 => ContactOperationPhaseV1::AlreadyApplied,
                    _ => ContactOperationPhaseV1::Abandoned,
                },
            })
            .collect();
        use_view(&UntrustedViewV1::ContactOperationList {
            entries: ContactOperationEntriesV1::new(&entries).unwrap(),
            cursor: cursor.then_some(next),
        })
    })
    .unwrap()
}
fn ready(core: &mut LinuxCoreSessionV1, client: &mut LinuxRequestClientV1) {
    assert!(matches!(
        next_event(core, client),
        PeerRequestEventV1::Terminal {
            request_number: 4,
            command: CommandKindV1::ListContactOperations,
            completion: CompletionV1::Succeeded,
            refusal: None,
            ..
        }
    ));
    assert!(matches!(
        next_event(core, client),
        PeerRequestEventV1::View(PeerViewEventV1::Ready {
            request_number: 4,
            kind: ViewKindV1::ContactOperationList,
        })
    ));
}
fn release(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    kind: ReferenceKindV1,
    name: &[u8; 16],
) {
    client
        .release_resource(&UntrustedReferenceV1::new(kind, name).unwrap())
        .unwrap();
    let (mut receipt, mut invalidated) = (false, false);
    while !receipt || !invalidated {
        match next_event(core, client) {
            PeerRequestEventV1::ResourceReleaseReceipt {
                disposition: ControlDispositionV1::Applied,
                resource_kind,
                ..
            } => {
                assert_eq!(resource_kind, kind);
                assert!(!receipt);
                receipt = true;
            }
            PeerRequestEventV1::View(PeerViewEventV1::Invalidated { .. }) => {
                assert!(!invalidated);
                invalidated = true;
            }
            _ => panic!("unexpected journal release event"),
        }
    }
}

fn check_view(
    client: &mut LinuxRequestClientV1,
    count: usize,
    cursor: bool,
    names: &[(ReferenceKindV1, [u8; 16])],
) {
    client
        .with_peer_view(4, |view| {
            let UntrustedViewV1::ContactOperationList {
                entries,
                cursor: next,
            } = view
            else {
                panic!("wrong journal view");
            };
            assert_eq!(entries.len(), count);
            assert_eq!(next.is_some(), cursor);
            for (index, (_, name)) in names.iter().take(count).enumerate() {
                let entry = entries.get(index).unwrap();
                assert!(entry.operation.opaque().eq(name));
                assert!(entry.peer_identity.eq(&[17; 32]));
            }
        })
        .unwrap()
        .unwrap();
}

#[test]
fn journal_delivery_publishes_only_after_queue_acceptance_and_ack_preserves_resources() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for (count, cursor) in [(0, false), (4, false), (32, false), (32, true)] {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let (intent, catalogue) = install(&mut core, &mut client, &selected);
        let mut intake = core.install_contact_journal_handoff(&catalogue).unwrap();
        let deadline = accept(&mut core, &mut client, 4);
        let mut r = take(&mut core, &mut intake)
            .reserve_journal_resources()
            .unwrap();
        let charge = r.take_data_charge().unwrap();
        let names = r
            .with_reserved_references(|names, next| {
                let mut found: Vec<_> = names
                    .iter()
                    .take(count)
                    .map(|n| (n.kind(), *n.opaque()))
                    .collect();
                if cursor {
                    found.push((next.kind(), *next.opaque()));
                }
                found
            })
            .unwrap();
        let constraints = guards(&r, &Rc::new(Cell::new(false)));
        let before = pool.test_usage().0;
        view(&r, count, cursor, false, |view| {
            core.record_owned_journal_completion(&r, view, constraints)
        })
        .unwrap();
        assert!(pool.test_usage().0 > before);
        let state = core.state.as_ref().unwrap();
        assert_eq!(
            state.requests[state.index(4).unwrap()]
                .as_ref()
                .unwrap()
                .work_deadline,
            deadline
        );
        for (kind, name) in &names {
            assert!(
                !r.is_published_reference(&UntrustedReferenceV1::new(*kind, name).unwrap())
                    .unwrap()
            );
        }
        ready(&mut core, &mut client);
        if let Some((kind, name)) = names.first() {
            client
                .release_resource(&UntrustedReferenceV1::new(*kind, name).unwrap())
                .unwrap();
            assert!(matches!(
                next_event(&mut core, &mut client),
                PeerRequestEventV1::ResourceReleaseReceipt {
                    disposition: ControlDispositionV1::NoCurrentTarget,
                    ..
                }
            ));
        }
        assert_eq!(client.consume_view(4), Ok(ViewControlResultV1::Queued));
        assert!(matches!(
            next_event(&mut core, &mut client),
            PeerRequestEventV1::View(PeerViewEventV1::Available {
                request_number: 4,
                kind: ViewKindV1::ContactOperationList,
            })
        ));
        check_view(&mut client, count, cursor, &names);
        acknowledge(&mut core, &mut client, 4);
        for (kind, name) in &names {
            assert!(
                r.is_published_reference(&UntrustedReferenceV1::new(*kind, name).unwrap())
                    .unwrap()
            );
            release(&mut core, &mut client, *kind, name);
            assert!(!core.state.as_ref().unwrap().journal_reference(*kind, name));
        }
        bounded(|| {
            core.poll_once().unwrap();
            r.check_current().is_err()
        });
        drop((r, charge));
        accept(&mut core, &mut client, 5);
        take(&mut core, &mut intake).refuse_unavailable().unwrap();
        refused(&mut core, &mut client, 5);
        core.close();
        drop((intake, catalogue, intent, selected));
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn journal_delivery_rejects_wrong_names_missing_data_and_repeated_completion() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for cut in 0..3 {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let (intent, catalogue) = install(&mut core, &mut client, &selected);
        let mut intake = core.install_contact_journal_handoff(&catalogue).unwrap();
        accept(&mut core, &mut client, 4);
        let mut r = take(&mut core, &mut intake)
            .reserve_journal_resources()
            .unwrap();
        let charge = if cut == 1 {
            None
        } else {
            Some(r.take_data_charge().unwrap())
        };
        if cut == 2 {
            let constraints = guards(&r, &Rc::new(Cell::new(false)));
            view(&r, 4, false, false, |view| {
                core.record_owned_journal_completion(&r, view, constraints)
            })
            .unwrap();
        }
        let constraints = guards(&r, &Rc::new(Cell::new(false)));
        // Core failure invalidates the outer borrowed-name preparation too.
        let result = r.with_reserved_references(|names, _| {
            let entries = [ContactOperationEntryV1 {
                operation: UntrustedReferenceV1::new(
                    ReferenceKindV1::ContactOperation,
                    names[usize::from(cut == 0)].opaque(),
                )
                .unwrap(),
                ordinal: 1,
                peer_identity: &[17; 32],
                phase: ContactOperationPhaseV1::Prepared,
            }];
            core.record_owned_journal_completion(
                &r,
                &UntrustedViewV1::ContactOperationList {
                    entries: ContactOperationEntriesV1::new(&entries).unwrap(),
                    cursor: None,
                },
                constraints,
            )
        });
        assert!(result.is_err());
        assert!(core.is_closed());
        drop((r, charge, intake, catalogue, intent, selected));
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn journal_delivery_guards_revoke_each_output_stage_and_survive_actual_work_drop() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for cut in 0..4 {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let (intent, catalogue) = install(&mut core, &mut client, &selected);
        let mut intake = core.install_contact_journal_handoff(&catalogue).unwrap();
        accept(&mut core, &mut client, 4);
        let mut r = take(&mut core, &mut intake)
            .reserve_journal_resources()
            .unwrap();
        let charge = r.take_data_charge().unwrap();
        let fence = r.reserve_output_fence().unwrap();
        let failed = Rc::new(Cell::new(false));
        let constraints = guards(&r, &failed);
        view(&r, 4, false, false, |view| {
            core.record_owned_journal_completion(&r, view, constraints)
        })
        .unwrap();
        if cut > 0 {
            ready(&mut core, &mut client);
        }
        if cut > 1 {
            client.consume_view(4).unwrap();
        }
        let mut retained = Some(r);
        if cut == 2 {
            drop(retained.take());
        } else {
            failed.set(true);
        }
        assert!(core.poll_once().is_err());
        assert!(fence.check_current().is_err());
        client.close();
        drop((retained, charge, intake, catalogue, intent, selected));
        assert!(pool.test_usage().0 >= fence.backing_limit());
        drop(fence);
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn journal_delivery_ack_without_consuming_retires_names_and_reuses_intake_with_old_data_alive() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, catalogue) = install(&mut core, &mut client, &selected);
    let mut intake = core.install_contact_journal_handoff(&catalogue).unwrap();
    accept(&mut core, &mut client, 4);
    let mut r = take(&mut core, &mut intake)
        .reserve_journal_resources()
        .unwrap();
    let charge = r.take_data_charge().unwrap();
    let fence = r.reserve_output_fence().unwrap();
    let name = r
        .with_reserved_references(|names, _| *names[0].opaque())
        .unwrap();
    let constraints = guards(&r, &Rc::new(Cell::new(false)));
    view(&r, 4, false, false, |view| {
        core.record_owned_journal_completion(&r, view, constraints)
    })
    .unwrap();
    ready(&mut core, &mut client);
    acknowledge(&mut core, &mut client, 4);
    bounded(|| {
        core.poll_once().unwrap();
        r.check_current().is_err()
    });
    assert!(
        !core
            .state
            .as_ref()
            .unwrap()
            .journal_reference(ReferenceKindV1::ContactOperation, &name)
    );
    assert!(fence.check_current().is_err());
    assert!(intake.take_request().unwrap().is_none());
    assert!(pool.test_usage().0 >= charge.backing_limit());
    // The old collected owners cannot interfere with a later request or recycle names.
    accept(&mut core, &mut client, 5);
    let next = take(&mut core, &mut intake)
        .reserve_journal_resources()
        .unwrap();
    next.with_reserved_references(|names, _| {
        assert!(names.iter().all(|next| next.opaque() != &name));
    })
    .unwrap();
    assert!(fence.check_current().is_err());
    next.check_current().unwrap();
    next.refuse_unavailable().unwrap();
    refused(&mut core, &mut client, 5);
    core.close();
    client.close();
    drop((r, intake, catalogue, intent, selected));
    assert!(pool.test_usage().0 >= charge.backing_limit());
    drop((charge, fence));
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn journal_delivery_capture_budget_exhaustion_has_no_partial_success() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, catalogue) = install(&mut core, &mut client, &selected);
    let mut intake = core.install_contact_journal_handoff(&catalogue).unwrap();
    accept(&mut core, &mut client, 4);
    let mut r = take(&mut core, &mut intake)
        .reserve_journal_resources()
        .unwrap();
    let charge = r.take_data_charge().unwrap();
    let constraints = guards(&r, &Rc::new(Cell::new(false)));
    let mut charges = Vec::new();
    while let Ok(memory) = core
        .state
        .as_mut()
        .unwrap()
        .storage
        .charge_core_work_metadata(1024)
    {
        charges.push(memory);
    }
    assert!(!charges.is_empty());
    r.check_current().unwrap();
    let result = r.with_reserved_references(|_, _| {
        core.record_owned_journal_completion(
            &r,
            &UntrustedViewV1::ContactOperationList {
                entries: ContactOperationEntriesV1::new(&[]).unwrap(),
                cursor: None,
            },
            constraints,
        )
    });
    assert!(result.is_err());
    assert!(core.is_closed());
    drop((charges, r, charge, intake, catalogue, intent, selected));
    close_and_check(&pool, &mut core, &mut client);
}
