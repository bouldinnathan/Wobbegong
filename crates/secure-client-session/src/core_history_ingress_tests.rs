//! Actual encrypted pipes and synthetic completed-unlock bookkeeping only.
//! These fixtures do not authenticate a human, validate history or confirm trust.
use super::*;
use crate::core_session::catalogue_request::history::{Table, TestRow};
use std::{rc::Rc, vec};

fn table(core: &LinuxCoreSessionV1) -> Rc<Table> {
    Rc::clone(
        core.state
            .as_ref()
            .unwrap()
            .history_ingress
            .as_ref()
            .unwrap(),
    )
}

fn row(core: &LinuxCoreSessionV1) -> TestRow {
    let mut rows = table(core).test_rows();
    assert_eq!(rows.len(), 1);
    rows.remove(0)
}

fn ready(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    number: u64,
    command: UntrustedCommandV1<'_>,
) {
    let kind = command.kind();
    queue(core, client, &request(number, command));
    assert!(
        matches!(next_event(core, client), PeerRequestEventV1::Accepted { request_number, command } if request_number == number && command == kind)
    );
    assert!(
        matches!(next_event(core, client), PeerRequestEventV1::Terminal { request_number, completion: CompletionV1::Succeeded, effect: EffectDispositionV1::NotApplicable, .. } if request_number == number)
    );
    assert!(
        matches!(next_event(core, client), PeerRequestEventV1::View(PeerViewEventV1::Ready { request_number, kind: ViewKindV1::HistoryImport }) if request_number == number)
    );
}

fn consume(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    number: u64,
    received: u32,
    total: u32,
    complete: bool,
) -> [u8; 16] {
    assert_eq!(client.consume_view(number), Ok(ViewControlResultV1::Queued));
    assert!(
        matches!(next_event(core, client), PeerRequestEventV1::View(PeerViewEventV1::Available { request_number, kind: ViewKindV1::HistoryImport }) if request_number == number)
    );
    let name = client
        .with_peer_view(number, |view| {
            let UntrustedViewV1::HistoryImport {
                candidate,
                received_bytes,
                total_bytes,
                complete: done,
            } = view
            else {
                panic!("wrong import view");
            };
            assert_eq!(
                (*received_bytes, *total_bytes, *done),
                (received, total, complete)
            );
            *candidate.opaque()
        })
        .unwrap()
        .unwrap();
    acknowledge(core, client, number);
    name
}

fn refused_import(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    number: u64,
    command: UntrustedCommandV1<'_>,
    expected: RefusalV1,
) {
    queue(core, client, &request(number, command));
    assert!(
        matches!(next_event(core, client), PeerRequestEventV1::Accepted { request_number, .. } if request_number == number)
    );
    assert!(
        matches!(next_event(core, client), PeerRequestEventV1::Terminal { request_number, completion: CompletionV1::Refused, effect: EffectDispositionV1::NotApplicable, refusal: Some(reason), .. } if request_number == number && reason == expected)
    );
    assert_eq!(client.consume_view(number), Ok(ViewControlResultV1::NoView));
    acknowledge(core, client, number);
}

fn history(name: &[u8; 16]) -> UntrustedReferenceV1<'_> {
    UntrustedReferenceV1::new(ReferenceKindV1::HistoryCandidate, name).unwrap()
}

fn same_name(actual: [u8; 16], expected: [u8; 16]) {
    assert!(actual.eq(&expected), "issued reference changed");
}

#[test]
fn history_checked_parent_preserves_identity_and_inactive_history_refusal() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let (pool_a, mut a, mut client_a) = intent_fixture(&registry, true);
    let (pool_b, mut b, mut client_b) = intent_fixture(&registry, true);
    let selected_a = select_first(&mut a, &mut client_a);
    let selected_b = select_index(&mut b, &mut client_b, 1);
    let (intent_a, handoff_a) = install(&mut a, &mut client_a, &selected_a);
    let (intent_b, handoff_b) = install(&mut b, &mut client_b, &selected_b);
    a.install_history_candidate_ingress(&handoff_a).unwrap();
    let history = table(&a);
    let parent_a = a.state.as_ref().unwrap().catalogue_handoff.clone().unwrap();
    let parent_b = b.state.as_ref().unwrap().catalogue_handoff.clone().unwrap();
    assert_eq!(handoff_a.is_current(), Ok(true));
    assert_eq!(history.check_parent_after_parent_check(&parent_a), Ok(()));
    assert_eq!(handoff_b.is_current(), Ok(true));
    assert!(history.check_parent_after_parent_check(&parent_b).is_err());
    // Closing the core retires history even while the exact parent is retained.
    a.close();
    assert!(history.check_parent_after_parent_check(&parent_a).is_err());
    assert!(history.check_parent(&parent_a).is_err());
    assert_ne!(handoff_a.is_current(), Ok(true));
    drop((
        history, parent_a, parent_b, intent_a, handoff_a, selected_a, intent_b, handoff_b,
        selected_b,
    ));
    close_and_check(&pool_a, &mut a, &mut client_a);
    close_and_check(&pool_b, &mut b, &mut client_b);
}

#[test]
fn history_parent_bound_ready_lookup_preserves_identity_publication_and_lifetime() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let (pool_a, mut a, mut client_a) = intent_fixture(&registry, true);
    let (pool_b, mut b, mut client_b) = intent_fixture(&registry, true);
    let selected_a = select_first(&mut a, &mut client_a);
    let selected_b = select_index(&mut b, &mut client_b, 1);
    let (intent_a, handoff_a) = install(&mut a, &mut client_a, &selected_a);
    let (intent_b, handoff_b) = install(&mut b, &mut client_b, &selected_b);
    a.install_history_candidate_ingress(&handoff_a).unwrap();
    let history_table = table(&a);
    let parent_a = a.state.as_ref().unwrap().catalogue_handoff.clone().unwrap();
    let parent_b = b.state.as_ref().unwrap().catalogue_handoff.clone().unwrap();
    ready(
        &mut a,
        &mut client_a,
        4,
        UntrustedCommandV1::BeginHistoryImport { total_bytes: 1 },
    );
    let name = consume(&mut a, &mut client_a, 4, 0, 1, false);
    let original_deadline = row(&a).deadline;
    assert!(
        history_table
            .ready_deadline_for_parent(&parent_b, &name)
            .is_err()
    );
    assert_eq!(
        history_table.ready_deadline_for_parent(&parent_a, &name),
        Ok(None)
    );
    ready(
        &mut a,
        &mut client_a,
        5,
        UntrustedCommandV1::AppendHistoryImport {
            candidate: history(&name),
            offset: 0,
            bytes: b"x",
        },
    );
    consume(&mut a, &mut client_a, 5, 1, 1, false);
    ready(
        &mut a,
        &mut client_a,
        6,
        UntrustedCommandV1::FinishHistoryImport {
            candidate: history(&name),
        },
    );
    assert_eq!(
        history_table.ready_deadline_for_parent(&parent_a, &name),
        Ok(None)
    );
    same_name(consume(&mut a, &mut client_a, 6, 1, 1, true), name);
    assert_eq!(
        history_table.ready_deadline_for_parent(&parent_a, &name),
        Ok(Some(original_deadline))
    );
    assert!(
        history_table
            .ready_deadline_for_parent(&parent_b, &name)
            .is_err()
    );
    let mut absent = name;
    absent[0] ^= 1;
    assert_eq!(
        history_table.ready_deadline_for_parent(&parent_a, &absent),
        Ok(None)
    );
    history_table.test_expire();
    assert_eq!(
        history_table.ready_deadline_for_parent(&parent_a, &name),
        Ok(None)
    );
    a.close();
    assert!(
        history_table
            .ready_deadline_for_parent(&parent_a, &name)
            .is_err()
    );
    drop((
        history_table,
        parent_a,
        parent_b,
        intent_a,
        handoff_a,
        selected_a,
        intent_b,
        handoff_b,
        selected_b,
    ));
    close_and_check(&pool_a, &mut a, &mut client_a);
    close_and_check(&pool_b, &mut b, &mut client_b);
}

#[test]
fn history_published_reference_cannot_cross_core_or_profile_owners() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let (pool_a, mut a, mut client_a) = intent_fixture(&registry, true);
    let (pool_b, mut b, mut client_b) = intent_fixture(&registry, true);
    let selected_a = select_first(&mut a, &mut client_a);
    let selected_b = select_index(&mut b, &mut client_b, 1);
    let (intent_a, handoff_a) = install(&mut a, &mut client_a, &selected_a);
    let (intent_b, handoff_b) = install(&mut b, &mut client_b, &selected_b);
    a.install_history_candidate_ingress(&handoff_a).unwrap();
    b.install_history_candidate_ingress(&handoff_b).unwrap();
    ready(
        &mut a,
        &mut client_a,
        4,
        UntrustedCommandV1::BeginHistoryImport { total_bytes: 1 },
    );
    let name_a = consume(&mut a, &mut client_a, 4, 0, 1, false);
    ready(
        &mut b,
        &mut client_b,
        4,
        UntrustedCommandV1::BeginHistoryImport { total_bytes: 1 },
    );
    let name_b = consume(&mut b, &mut client_b, 4, 0, 1, false);
    assert!(!name_a.eq(&name_b), "independent issuer collision");
    refused_import(
        &mut a,
        &mut client_a,
        5,
        UntrustedCommandV1::AppendHistoryImport {
            candidate: history(&name_b),
            offset: 0,
            bytes: b"x",
        },
        RefusalV1::Stale,
    );
    refused_import(
        &mut b,
        &mut client_b,
        5,
        UntrustedCommandV1::AppendHistoryImport {
            candidate: history(&name_a),
            offset: 0,
            bytes: b"x",
        },
        RefusalV1::Stale,
    );
    assert_eq!((row(&a).received, row(&b).received), (0, 0));
    drop((
        intent_a, handoff_a, selected_a, intent_b, handoff_b, selected_b,
    ));
    close_and_check(&pool_a, &mut a, &mut client_a);
    close_and_check(&pool_b, &mut b, &mut client_b);
}

#[test]
fn history_invalidation_before_capture_cannot_allocate_or_mutate_input() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, handoff) = install(&mut core, &mut client, &selected);
    core.install_history_candidate_ingress(&handoff).unwrap();
    queue(
        &mut core,
        &mut client,
        &request(
            4,
            UntrustedCommandV1::BeginHistoryImport {
                total_bytes: 147_456,
            },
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
            .any(|request| request.number == 4 && request.phase == Phase::Capture)
    });
    let state = core.state.as_mut().unwrap();
    let index = state.index(4).unwrap();
    state.invalidate_observation_views().unwrap();
    state.capture(index).unwrap();
    assert!(state.requests[index].as_ref().unwrap().snapshot.is_none());
    assert!(
        state.requests[index]
            .as_ref()
            .unwrap()
            .history_reply
            .is_none()
    );
    assert!(table(&core).test_rows().is_empty());
    drop((intent, handoff, selected));
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn history_requires_same_core_install_and_rejects_duplicate_install() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    queue(
        &mut core,
        &mut client,
        &request(1, UntrustedCommandV1::BeginHistoryImport { total_bytes: 1 }),
    );
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::Rejected {
            refusal: RefusalV1::Unavailable,
            ..
        }
    ));
    close_and_check(&pool, &mut core, &mut client);
    for foreign in [false, true] {
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let (intent, handoff) = install(&mut core, &mut client, &selected);
        if foreign {
            let (other_pool, mut other, mut peer) = intent_fixture(&registry, true);
            let selection = select_index(&mut other, &mut peer, 1);
            let (other_intent, other_handoff) = install(&mut other, &mut peer, &selection);
            assert!(
                core.install_history_candidate_ingress(&other_handoff)
                    .is_err()
            );
            assert_eq!(other_handoff.is_current(), Ok(true));
            other
                .install_history_candidate_ingress(&other_handoff)
                .unwrap();
            drop((other_intent, other_handoff, selection));
            close_and_check(&other_pool, &mut other, &mut peer);
        } else {
            queue(
                &mut core,
                &mut client,
                &request(4, UntrustedCommandV1::BeginHistoryImport { total_bytes: 1 }),
            );
            assert!(matches!(
                next_event(&mut core, &mut client),
                PeerRequestEventV1::Rejected {
                    refusal: RefusalV1::Unavailable,
                    ..
                }
            ));
            core.install_history_candidate_ingress(&handoff).unwrap();
            assert!(core.install_history_candidate_ingress(&handoff).is_err());
        }
        assert!(core.is_closed());
        drop((handoff, intent, selected));
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn history_output_fence_revokes_without_polling_and_keeps_only_charged_weak_owners() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for cut in 0..6 {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let (intent, handoff) = install(&mut core, &mut client, &selected);
        core.install_history_candidate_ingress(&handoff).unwrap();
        let mut handoff = Some(handoff);
        ready(
            &mut core,
            &mut client,
            4,
            UntrustedCommandV1::BeginHistoryImport {
                total_bytes: 147_456,
            },
        );
        let state = core.state.as_mut().unwrap();
        let index = state.index(4).unwrap();
        let deadline = state.requests[index]
            .as_ref()
            .unwrap()
            .snapshot
            .as_ref()
            .unwrap()
            .deadline;
        let mut output = state.history_delivery(index, 77, 100, deadline).unwrap();
        let mut fence = output.constraint.take().unwrap();
        drop(output);
        fence.check_current().unwrap();
        match cut {
            0 => table(&core).test_expire(),
            1 => core.close(),
            2 => {
                core.state
                    .as_mut()
                    .unwrap()
                    .invalidate_observation_views()
                    .unwrap();
            }
            3 => acknowledge(&mut core, &mut client, 4),
            4 => {
                assert_eq!(client.release_view(4), Ok(ViewControlResultV1::Queued));
                assert!(matches!(
                    next_event(&mut core, &mut client),
                    PeerRequestEventV1::View(PeerViewEventV1::Released { .. })
                ));
            }
            5 => drop(handoff.take()),
            _ => unreachable!(),
        }
        assert!(fence.check_current().is_err());
        // Restoring a table deadline cannot resurrect a retired weak reply.
        if cut == 0 {
            table(&core).test_restore_deadline(deadline);
        }
        assert!(fence.check_current().is_err());
        core.close();
        client.close();
        drop((handoff, intent, selected));
        assert!(pool.test_usage().0 > 0);
        drop(fence);
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn history_release_control_retires_exact_resource_and_preserves_other_uploads() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, handoff) = install(&mut core, &mut client, &selected);
    core.install_history_candidate_ingress(&handoff).unwrap();
    ready(
        &mut core,
        &mut client,
        4,
        UntrustedCommandV1::BeginHistoryImport { total_bytes: 1 },
    );
    let a = consume(&mut core, &mut client, 4, 0, 1, false);
    ready(
        &mut core,
        &mut client,
        5,
        UntrustedCommandV1::BeginHistoryImport { total_bytes: 1 },
    );
    let b = consume(&mut core, &mut client, 5, 0, 1, false);
    assert_eq!(
        client.release_resource(&history(&a)),
        Ok(crate::ProtocolQueueResultV1::Queued)
    );
    let (mut receipt, mut invalidated) = (false, false);
    while !receipt || !invalidated {
        match next_event(&mut core, &mut client) {
            PeerRequestEventV1::ResourceReleaseReceipt {
                disposition: ControlDispositionV1::Applied,
                ..
            } => receipt = true,
            PeerRequestEventV1::View(PeerViewEventV1::Invalidated { .. }) => invalidated = true,
            _ => panic!("unexpected upload release event"),
        }
    }
    same_name(row(&core).name, b);
    refused_import(
        &mut core,
        &mut client,
        6,
        UntrustedCommandV1::FinishHistoryImport {
            candidate: history(&a),
        },
        RefusalV1::Stale,
    );
    ready(
        &mut core,
        &mut client,
        7,
        UntrustedCommandV1::AppendHistoryImport {
            candidate: history(&b),
            offset: 0,
            bytes: b"x",
        },
    );
    consume(&mut core, &mut client, 7, 1, 1, false);
    drop((handoff, intent, selected));
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn history_maximum_uses_sequential_chunks_and_freezes_only_after_finish_delivery() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, handoff) = install(&mut core, &mut client, &selected);
    core.install_history_candidate_ingress(&handoff).unwrap();
    ready(
        &mut core,
        &mut client,
        4,
        UntrustedCommandV1::BeginHistoryImport {
            total_bytes: 147_456,
        },
    );
    let first = row(&core);
    assert!(!first.published && !first.ready);
    assert_eq!(first.received, 0);
    assert!(first.bytes.iter().all(|byte| *byte == 0));
    let name = consume(&mut core, &mut client, 4, 0, 147_456, false);
    same_name(name, first.name);
    let bytes: Vec<u8> = (0..147_456)
        .map(|index| u8::try_from(index % 251).unwrap())
        .collect();
    let mut offset = 0;
    for (index, chunk) in bytes.chunks(32_768).enumerate() {
        let number = 5 + u64::try_from(index).unwrap();
        ready(
            &mut core,
            &mut client,
            number,
            UntrustedCommandV1::AppendHistoryImport {
                candidate: history(&name),
                offset,
                bytes: chunk,
            },
        );
        offset += u32::try_from(chunk.len()).unwrap();
        same_name(
            consume(&mut core, &mut client, number, offset, 147_456, false),
            name,
        );
        assert_eq!(row(&core).deadline, first.deadline);
    }
    assert!(
        row(&core).bytes.eq(&bytes),
        "synthetic history bytes changed"
    );
    ready(
        &mut core,
        &mut client,
        10,
        UntrustedCommandV1::FinishHistoryImport {
            candidate: history(&name),
        },
    );
    assert!(!row(&core).ready);
    same_name(
        consume(&mut core, &mut client, 10, 147_456, 147_456, true),
        name,
    );
    assert!(row(&core).ready);
    ready(
        &mut core,
        &mut client,
        11,
        UntrustedCommandV1::FinishHistoryImport {
            candidate: history(&name),
        },
    );
    consume(&mut core, &mut client, 11, 147_456, 147_456, true);
    assert_eq!(row(&core).deadline, first.deadline);
    refused_import(
        &mut core,
        &mut client,
        12,
        UntrustedCommandV1::AppendHistoryImport {
            candidate: history(&name),
            offset: 0,
            bytes: b"x",
        },
        RefusalV1::Invalid,
    );
    // Complete bytes are not a verified contact or an installed native consumer.
    refuse_contact_consumer(&mut core, &mut client, &name);
    drop((handoff, intent, selected));
    close_and_check(&pool, &mut core, &mut client);
}

fn refuse_contact_consumer(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    name: &[u8; 16],
) {
    queue(
        core,
        client,
        &request(
            13,
            UntrustedCommandV1::VerifyContact {
                invite: b"untrusted",
                history: history(name),
            },
        ),
    );
    assert!(matches!(
        next_event(core, client),
        PeerRequestEventV1::Rejected {
            refusal: RefusalV1::Unavailable,
            ..
        }
    ));
}

#[test]
fn history_bad_offsets_short_chunks_and_early_finish_do_not_mutate_or_renew() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, handoff) = install(&mut core, &mut client, &selected);
    core.install_history_candidate_ingress(&handoff).unwrap();
    ready(
        &mut core,
        &mut client,
        4,
        UntrustedCommandV1::BeginHistoryImport {
            total_bytes: 32_769,
        },
    );
    let name = consume(&mut core, &mut client, 4, 0, 32_769, false);
    let original = row(&core);
    for (number, offset, chunk) in [
        (5, 0, &b"x"[..]),
        (6, 1, &vec![1; 32_768][..]),
        (7, 32_768, &b"x"[..]),
    ] {
        refused_import(
            &mut core,
            &mut client,
            number,
            UntrustedCommandV1::AppendHistoryImport {
                candidate: history(&name),
                offset,
                bytes: chunk,
            },
            RefusalV1::Invalid,
        );
        let current = row(&core);
        assert_eq!(current.received, 0);
        assert!(
            current.bytes.eq(&original.bytes),
            "refusal changed synthetic history bytes"
        );
        assert_eq!(current.deadline, original.deadline);
    }
    refused_import(
        &mut core,
        &mut client,
        8,
        UntrustedCommandV1::FinishHistoryImport {
            candidate: history(&name),
        },
        RefusalV1::Invalid,
    );
    ready(
        &mut core,
        &mut client,
        9,
        UntrustedCommandV1::AppendHistoryImport {
            candidate: history(&name),
            offset: 0,
            bytes: &vec![7; 32_768],
        },
    );
    consume(&mut core, &mut client, 9, 32_768, 32_769, false);
    refused_import(
        &mut core,
        &mut client,
        10,
        UntrustedCommandV1::AppendHistoryImport {
            candidate: history(&name),
            offset: 0,
            bytes: &vec![7; 32_768],
        },
        RefusalV1::Invalid,
    );
    refused_import(
        &mut core,
        &mut client,
        11,
        UntrustedCommandV1::AppendHistoryImport {
            candidate: history(&name),
            offset: 32_768,
            bytes: b"xx",
        },
        RefusalV1::Invalid,
    );
    ready(
        &mut core,
        &mut client,
        12,
        UntrustedCommandV1::AppendHistoryImport {
            candidate: history(&name),
            offset: 32_768,
            bytes: b"x",
        },
    );
    consume(&mut core, &mut client, 12, 32_769, 32_769, false);
    assert!(!row(&core).ready);
    drop((handoff, intent, selected));
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn history_unpublished_name_is_unusable_and_ack_releases_its_reservation() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, handoff) = install(&mut core, &mut client, &selected);
    core.install_history_candidate_ingress(&handoff).unwrap();
    ready(
        &mut core,
        &mut client,
        4,
        UntrustedCommandV1::BeginHistoryImport { total_bytes: 1 },
    );
    let unpublished = row(&core).name;
    refused_import(
        &mut core,
        &mut client,
        5,
        UntrustedCommandV1::AppendHistoryImport {
            candidate: history(&unpublished),
            offset: 0,
            bytes: b"x",
        },
        RefusalV1::Stale,
    );
    acknowledge(&mut core, &mut client, 4);
    assert!(table(&core).test_rows().is_empty());
    ready(
        &mut core,
        &mut client,
        6,
        UntrustedCommandV1::BeginHistoryImport { total_bytes: 1 },
    );
    let issued = consume(&mut core, &mut client, 6, 0, 1, false);
    assert!(!issued.eq(&unpublished), "discarded name was reused");
    refused_import(
        &mut core,
        &mut client,
        7,
        UntrustedCommandV1::FinishHistoryImport {
            candidate: history(&unpublished),
        },
        RefusalV1::Stale,
    );
    drop((handoff, intent, selected));
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn history_four_resources_enforce_capacity_and_expiry_releases_bytes() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, handoff) = install(&mut core, &mut client, &selected);
    core.install_history_candidate_ingress(&handoff).unwrap();
    let mut names = Vec::new();
    for number in 4..8 {
        ready(
            &mut core,
            &mut client,
            number,
            UntrustedCommandV1::BeginHistoryImport {
                total_bytes: 147_456,
            },
        );
        names.push(consume(&mut core, &mut client, number, 0, 147_456, false));
    }
    assert_eq!(table(&core).test_rows().len(), 4);
    refused_import(
        &mut core,
        &mut client,
        8,
        UntrustedCommandV1::BeginHistoryImport { total_bytes: 1 },
        RefusalV1::Limit,
    );
    table(&core).test_expire();
    refused_import(
        &mut core,
        &mut client,
        9,
        UntrustedCommandV1::FinishHistoryImport {
            candidate: history(&names[0]),
        },
        RefusalV1::Stale,
    );
    assert!(table(&core).test_rows().is_empty());
    ready(
        &mut core,
        &mut client,
        10,
        UntrustedCommandV1::BeginHistoryImport {
            total_bytes: 147_456,
        },
    );
    let fresh = consume(&mut core, &mut client, 10, 0, 147_456, false);
    assert!(!names.contains(&fresh));
    drop((handoff, intent, selected));
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn history_data_budget_refuses_allocation_without_using_control_reserve() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, handoff) = install(&mut core, &mut client, &selected);
    core.install_history_candidate_ingress(&handoff).unwrap();
    let mut held = Vec::new();
    while let Ok(charge) = core
        .state
        .as_mut()
        .unwrap()
        .storage
        .charge_core_work_metadata(32_768)
    {
        held.push(charge);
    }
    let full_classes = pool.test_class_usage();
    refused_import(
        &mut core,
        &mut client,
        4,
        UntrustedCommandV1::BeginHistoryImport {
            total_bytes: 147_456,
        },
        RefusalV1::Limit,
    );
    assert!(table(&core).test_rows().is_empty());
    let after_refusal = pool.test_class_usage();
    // The fixed refusal path may retain ordinary Data backing; it must not
    // borrow either separately reserved class when history Data is exhausted.
    assert_eq!(after_refusal.1, full_classes.1);
    assert_eq!(after_refusal.2, full_classes.2);
    drop(held);
    ready(
        &mut core,
        &mut client,
        5,
        UntrustedCommandV1::BeginHistoryImport {
            total_bytes: 147_456,
        },
    );
    consume(&mut core, &mut client, 5, 0, 147_456, false);
    drop((handoff, intent, selected));
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn history_refused_consume_releases_unpublished_backing_immediately() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for expired in [false, true] {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let (intent, handoff) = install(&mut core, &mut client, &selected);
        core.install_history_candidate_ingress(&handoff).unwrap();
        ready(
            &mut core,
            &mut client,
            4,
            UntrustedCommandV1::BeginHistoryImport {
                total_bytes: 147_456,
            },
        );
        assert!(!row(&core).published);
        let state = core.state.as_mut().unwrap();
        let index = state.index(4).unwrap();
        let token = Zeroizing::new(*state.requests[index].as_ref().unwrap().view);
        let now = state.check().unwrap();
        if expired {
            state.requests[index]
                .as_mut()
                .unwrap()
                .snapshot
                .as_mut()
                .unwrap()
                .deadline = 0;
            state.check().unwrap();
        } else {
            // A pre-existing independent data response blocks this consume.
            // No fabricated message/native output is accepted or transmitted.
            state.data = Some(
                state
                    .encode(
                        UntrustedResponseV1::RequestRejected {
                            request_number: 55,
                            command: CommandKindV1::ExportDiagnostics,
                            refusal: RefusalV1::Busy,
                        },
                        BufferClassV1::Data,
                        now + CONTROL_NS,
                        After::None,
                    )
                    .unwrap(),
            );
        }
        state.consume(77, &token, now).unwrap();
        assert!(
            table(&core).test_rows().is_empty(),
            "discarded upload remained reserved"
        );
        assert!(
            core.state.as_ref().unwrap().requests[index]
                .as_ref()
                .unwrap()
                .history_reply
                .is_none()
        );
        drop((handoff, intent, selected));
        close_and_check(&pool, &mut core, &mut client);
    }
}
