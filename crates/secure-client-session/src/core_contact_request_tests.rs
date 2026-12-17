//! Encrypted core/client requests with synthetic unlocks, never contact trust.
#[path = "core_contact_delivery_tests.rs"]
mod delivery_tests;
use super::*;
use crate::{CoreContactComparisonHandoffV1, CoreContactComparisonWorkV1};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::vec;

// Measure an empty storage owner and restore the exact original byte/class/owner
// totals before the contact operation. This does not allocate payload or slots.
fn empty_owner_metadata_bytes(pool: &mut crate::StoragePoolV1) -> usize {
    let before = pool.test_usage();
    let classes = pool.test_class_usage();
    let owner = pool.attach().unwrap();
    let after = pool.test_usage();
    assert_eq!(after.1, before.1 + 1);
    let bytes = after.0.checked_sub(before.0).unwrap();
    assert_ne!(bytes, 0);
    assert_eq!(
        pool.test_class_usage(),
        (classes.0 + bytes, classes.1, classes.2)
    );
    drop(owner);
    assert_eq!(pool.test_usage(), before);
    assert_eq!(pool.test_class_usage(), classes);
    bytes
}

#[test]
fn contact_reservation_issues_one_memory_only_charge_and_retires_request_independently() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (mut pool, mut core, mut client) = intent_fixture(&registry, true);
    let owner_metadata = empty_owner_metadata_bytes(&mut pool);
    let selected = select_first(&mut core, &mut client);
    let (intent, catalogue) = install(&mut core, &mut client, &selected);
    core.install_history_candidate_ingress(&catalogue).unwrap();
    let mut handoff = core.install_contact_comparison_handoff(&catalogue).unwrap();
    let (name, number) = upload(&mut core, &mut client, b"history", true);
    accept_contact(&mut core, &mut client, number, &name, b"invite");
    let work = contact_work(&mut core, &mut handoff);
    let before = pool.test_usage().0;
    let mut reserved = work.reserve_comparison().unwrap();
    let limit = reserved.backing_limit();
    assert_eq!(limit, 746 * 1024);
    assert_eq!(pool.test_usage().0 - before, limit);
    reserved.check_completed_unlock(&intent).unwrap();
    reserved
        .with_candidate_inputs(|i, h| assert!(i == b"invite" && h == b"history"))
        .unwrap();
    let mut charge = reserved.take_data_charge().unwrap();
    assert!(reserved.take_data_charge().is_err());
    reserved.finish_preparation(&mut charge).unwrap();
    // Preparation releases parser scratch; the data lease retains its backing.
    let retained_limit = reserved.retained_backing_limit();
    assert_eq!(retained_limit, 575 * 1024 + 512);
    assert_eq!(reserved.backing_limit(), retained_limit);
    assert_eq!(pool.test_usage().0 - before, retained_limit);
    drop(reserved);
    assert!(core.poll_once().is_err());
    client.close();
    drop((handoff, catalogue, intent, selected));
    assert_eq!(pool.test_usage().0, retained_limit + owner_metadata);
    drop(charge);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn contact_reservation_refusal_cannot_release_still_retained_native_data_charge() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (mut pool, mut core, mut client) = intent_fixture(&registry, true);
    let owner_metadata = empty_owner_metadata_bytes(&mut pool);
    let selected = select_first(&mut core, &mut client);
    let (intent, catalogue) = install(&mut core, &mut client, &selected);
    core.install_history_candidate_ingress(&catalogue).unwrap();
    let mut handoff = core.install_contact_comparison_handoff(&catalogue).unwrap();
    let (name, number) = upload(&mut core, &mut client, b"history", true);
    accept_contact(&mut core, &mut client, number, &name, b"invite");
    let mut reserved = contact_work(&mut core, &mut handoff)
        .reserve_comparison()
        .unwrap();
    let limit = reserved.backing_limit();
    let charge = reserved.take_data_charge().unwrap();
    reserved.refuse_unavailable().unwrap();
    refuse_contact(&mut core, &mut client, number);
    core.close();
    client.close();
    drop((handoff, catalogue, intent, selected));
    assert_eq!(pool.test_usage().0, limit + owner_metadata);
    drop(charge);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn contact_reservation_fits_maximum_upload_without_raising_attachment_limits() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, catalogue) = install(&mut core, &mut client, &selected);
    core.install_history_candidate_ingress(&catalogue).unwrap();
    let mut handoff = core.install_contact_comparison_handoff(&catalogue).unwrap();
    let (name, number) = upload(&mut core, &mut client, &vec![1; 144 * 1024], true);
    accept_contact(&mut core, &mut client, number, &name, b"invite");
    let reserved = contact_work(&mut core, &mut handoff)
        .reserve_comparison()
        .unwrap();
    reserved
        .with_candidate_inputs(|_, history| assert_eq!(history.len(), 144 * 1024))
        .unwrap();
    reserved.refuse_unavailable().unwrap();
    refuse_contact(&mut core, &mut client, number);
    core.close();
    drop((handoff, catalogue, intent, selected));
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn contact_reservation_refuses_exhausted_data_budget_before_issuing_a_lease() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, catalogue) = install(&mut core, &mut client, &selected);
    core.install_history_candidate_ingress(&catalogue).unwrap();
    let mut handoff = core.install_contact_comparison_handoff(&catalogue).unwrap();
    let (name, number) = upload(&mut core, &mut client, &vec![1; 144 * 1024], true);
    accept_contact(&mut core, &mut client, number, &name, b"invite");
    let work = contact_work(&mut core, &mut handoff);
    // History (144 KiB), comparison (746 KiB), and competing data (128 KiB)
    // exceed the unchanged 1016 KiB Data limit before any other metadata.
    let before = pool.test_class_usage();
    let competing = core
        .state
        .as_mut()
        .unwrap()
        .storage
        .charge_core_work_metadata(128 * 1024)
        .unwrap();
    let after = pool.test_class_usage();
    assert_eq!(after.0 - before.0, 128 * 1024);
    assert_eq!((after.1, after.2), (before.1, before.2));
    assert!(work.reserve_comparison().is_err());
    assert!(core.poll_once().is_err());
    drop((competing, handoff, catalogue, intent, selected));
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn contact_reservation_cannot_issue_data_charge_after_input_release() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, catalogue) = install(&mut core, &mut client, &selected);
    core.install_history_candidate_ingress(&catalogue).unwrap();
    let mut handoff = core.install_contact_comparison_handoff(&catalogue).unwrap();
    let (name, number) = upload(&mut core, &mut client, b"history", true);
    accept_contact(&mut core, &mut client, number, &name, b"invite");
    let work = contact_work(&mut core, &mut handoff);
    let mut reserved = work.reserve_comparison().unwrap();
    core.state
        .as_mut()
        .unwrap()
        .release_history_reference(ReferenceKindV1::HistoryCandidate, &name)
        .unwrap();
    assert!(reserved.take_data_charge().is_err());
    assert!(
        reserved
            .with_candidate_inputs(|_, _| panic!("retired inputs borrowed"))
            .is_err()
    );
    core.close();
    drop((reserved, handoff, catalogue, intent, selected));
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn contact_handoff_exhaustion_before_capture_creates_no_unaccounted_work() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, catalogue) = install(&mut core, &mut client, &selected);
    core.install_history_candidate_ingress(&catalogue).unwrap();
    let mut handoff = core.install_contact_comparison_handoff(&catalogue).unwrap();
    let (name, number) = upload(&mut core, &mut client, b"history", true);
    accept_contact(&mut core, &mut client, number, &name, b"invite");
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
    assert!(core.is_closed());
    assert!(handoff.take_request().is_err());
    drop((held, handoff, catalogue, intent, selected));
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn contact_handoff_never_accepts_another_core_or_profiles_published_history() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let (pool_a, mut a, mut client_a) = intent_fixture(&registry, true);
    let (pool_b, mut b, mut client_b) = intent_fixture(&registry, true);
    let selected_a = select_first(&mut a, &mut client_a);
    let selected_b = select_index(&mut b, &mut client_b, 1);
    let (intent_a, catalogue_a) = install(&mut a, &mut client_a, &selected_a);
    let (intent_b, catalogue_b) = install(&mut b, &mut client_b, &selected_b);
    a.install_history_candidate_ingress(&catalogue_a).unwrap();
    b.install_history_candidate_ingress(&catalogue_b).unwrap();
    let mut handoff_a = a.install_contact_comparison_handoff(&catalogue_a).unwrap();
    let mut handoff_b = b.install_contact_comparison_handoff(&catalogue_b).unwrap();
    let (name_a, number_a) = upload(&mut a, &mut client_a, b"history a", true);
    let (name_b, number_b) = upload(&mut b, &mut client_b, b"history b", true);
    for (core, client, number, foreign) in [
        (&mut a, &mut client_a, number_a, &name_b),
        (&mut b, &mut client_b, number_b, &name_a),
    ] {
        queue(
            core,
            client,
            &request(
                number,
                UntrustedCommandV1::VerifyContact {
                    invite: b"invite",
                    history: history(foreign),
                },
            ),
        );
        assert!(matches!(
            next_event(core, client),
            PeerRequestEventV1::Rejected {
                refusal: RefusalV1::Stale,
                ..
            }
        ));
    }
    accept_contact(&mut a, &mut client_a, number_a + 1, &name_a, b"invite a");
    accept_contact(&mut b, &mut client_b, number_b + 1, &name_b, b"invite b");
    let work_a = contact_work(&mut a, &mut handoff_a);
    let work_b = contact_work(&mut b, &mut handoff_b);
    assert!(work_a.check_completed_unlock(&intent_b).is_err());
    assert!(work_b.check_completed_unlock(&intent_a).is_err());
    work_a
        .with_candidate_inputs(|invite, bytes| {
            assert!(invite == b"invite a" && bytes == b"history a");
        })
        .unwrap();
    work_b
        .with_candidate_inputs(|invite, bytes| {
            assert!(invite == b"invite b" && bytes == b"history b");
        })
        .unwrap();
    work_a.refuse_unavailable().unwrap();
    work_b.refuse_unavailable().unwrap();
    refuse_contact(&mut a, &mut client_a, number_a + 1);
    refuse_contact(&mut b, &mut client_b, number_b + 1);
    a.close();
    b.close();
    drop((
        handoff_a,
        handoff_b,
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

#[test]
fn contact_handoff_requires_finish_delivery_not_success_or_ready_notice() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, catalogue) = install(&mut core, &mut client, &selected);
    core.install_history_candidate_ingress(&catalogue).unwrap();
    let mut handoff = core.install_contact_comparison_handoff(&catalogue).unwrap();
    let (name, number) = upload(&mut core, &mut client, b"history", false);
    queue(
        &mut core,
        &mut client,
        &request(
            number,
            UntrustedCommandV1::FinishHistoryImport {
                candidate: history(&name),
            },
        ),
    );
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::Accepted { .. }
    ));
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::Terminal {
            completion: CompletionV1::Succeeded,
            ..
        }
    ));
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::View(PeerViewEventV1::Ready { .. })
    ));
    queue(
        &mut core,
        &mut client,
        &request(
            number + 1,
            UntrustedCommandV1::VerifyContact {
                invite: b"invite",
                history: history(&name),
            },
        ),
    );
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::Rejected {
            refusal: RefusalV1::Stale,
            ..
        }
    ));
    assert!(handoff.take_request().unwrap().is_none());
    assert_eq!(client.consume_view(number), Ok(ViewControlResultV1::Queued));
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::View(PeerViewEventV1::Available { .. })
    ));
    acknowledge(&mut core, &mut client, number);
    accept_contact(&mut core, &mut client, number + 2, &name, b"invite");
    contact_work(&mut core, &mut handoff)
        .refuse_unavailable()
        .unwrap();
    refuse_contact(&mut core, &mut client, number + 2);
    core.close();
    drop((handoff, catalogue, intent, selected));
    close_and_check(&pool, &mut core, &mut client);
}

struct Returned(std::rc::Rc<std::cell::Cell<bool>>);
impl Drop for Returned {
    fn drop(&mut self) {
        self.0.set(true);
    }
}

fn history(name: &[u8; 16]) -> UntrustedReferenceV1<'_> {
    UntrustedReferenceV1::new(ReferenceKindV1::HistoryCandidate, name).unwrap()
}

fn progress(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    number: u64,
    command: UntrustedCommandV1<'_>,
) -> [u8; 16] {
    queue(core, client, &request(number, command));
    assert!(
        matches!(next_event(core, client), PeerRequestEventV1::Accepted { request_number, .. } if request_number == number)
    );
    assert!(
        matches!(next_event(core, client), PeerRequestEventV1::Terminal { request_number, completion: CompletionV1::Succeeded, .. } if request_number == number)
    );
    assert!(matches!(
        next_event(core, client),
        PeerRequestEventV1::View(PeerViewEventV1::Ready { .. })
    ));
    assert_eq!(client.consume_view(number), Ok(ViewControlResultV1::Queued));
    assert!(matches!(
        next_event(core, client),
        PeerRequestEventV1::View(PeerViewEventV1::Available { .. })
    ));
    let name = client
        .with_peer_view(number, |view| match view {
            UntrustedViewV1::HistoryImport { candidate, .. } => *candidate.opaque(),
            _ => panic!("wrong upload view"),
        })
        .unwrap()
        .unwrap();
    acknowledge(core, client, number);
    name
}

fn upload(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    bytes: &[u8],
    finish: bool,
) -> ([u8; 16], u64) {
    let name = progress(
        core,
        client,
        4,
        UntrustedCommandV1::BeginHistoryImport {
            total_bytes: bytes.len().try_into().unwrap(),
        },
    );
    let mut number = 5;
    for (index, chunk) in bytes.chunks(32_768).enumerate() {
        let same = progress(
            core,
            client,
            number,
            UntrustedCommandV1::AppendHistoryImport {
                candidate: history(&name),
                offset: (index * 32_768).try_into().unwrap(),
                bytes: chunk,
            },
        );
        assert!(name.eq(&same));
        number += 1;
    }
    if finish {
        let same = progress(
            core,
            client,
            number,
            UntrustedCommandV1::FinishHistoryImport {
                candidate: history(&name),
            },
        );
        assert!(name.eq(&same));
        number += 1;
    }
    (name, number)
}

fn accept_contact(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    number: u64,
    name: &[u8; 16],
    invite: &[u8],
) {
    queue(
        core,
        client,
        &request(
            number,
            UntrustedCommandV1::VerifyContact {
                invite,
                history: history(name),
            },
        ),
    );
    bounded(|| {
        core.poll_once().unwrap();
        let state = core.state.as_ref().unwrap();
        state
            .requests
            .iter()
            .flatten()
            .any(|r| r.number == number && r.phase == Phase::Capture)
    });
    // Deliver already accepted TLS bytes only; actual core capture is still later.
    bounded(|| {
        core.state.as_mut().unwrap().protocol.poll_once().unwrap();
        let Some(event) = client.with_next_event(|e| e).unwrap() else {
            return false;
        };
        assert!(
            matches!(event, PeerRequestEventV1::Accepted { request_number, command: CommandKindV1::VerifyContact } if request_number == number)
        );
        true
    });
}

fn contact_work(
    core: &mut LinuxCoreSessionV1,
    handoff: &mut CoreContactComparisonHandoffV1,
) -> CoreContactComparisonWorkV1 {
    core.poll_once().unwrap();
    handoff.take_request().unwrap().unwrap()
}

fn refuse_contact(core: &mut LinuxCoreSessionV1, client: &mut LinuxRequestClientV1, number: u64) {
    assert!(
        matches!(next_event(core, client), PeerRequestEventV1::Terminal {
        request_number, command: CommandKindV1::VerifyContact,
        completion: CompletionV1::Refused, effect: EffectDispositionV1::NotApplicable,
        refusal: Some(RefusalV1::Unavailable),
    } if request_number == number)
    );
    assert_eq!(client.consume_view(number), Ok(ViewControlResultV1::NoView));
    acknowledge(core, client, number);
}

#[test]
fn contact_handoff_retains_exact_maximum_inputs_once_without_output_or_deadline_renewal() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, catalogue) = install(&mut core, &mut client, &selected);
    core.install_history_candidate_ingress(&catalogue).unwrap();
    let mut handoff = core.install_contact_comparison_handoff(&catalogue).unwrap();
    let bytes: Vec<u8> = (0..147_456)
        .map(|n| u8::try_from(n % 251).unwrap())
        .collect();
    let (name, number) = upload(&mut core, &mut client, &bytes, true);
    let original_deadline = core
        .state
        .as_ref()
        .unwrap()
        .history_ingress
        .as_ref()
        .unwrap()
        .ready_deadline(&name)
        .unwrap()
        .unwrap();
    let mut invite = [9; 512];
    accept_contact(&mut core, &mut client, number, &name, &invite);
    invite.fill(8);
    assert!(handoff.take_request().unwrap().is_none());
    let work = contact_work(&mut core, &mut handoff);
    assert!(handoff.take_request().unwrap().is_none());
    work.check_completed_unlock(&intent).unwrap();
    let remaining = work.remaining().unwrap();
    work.with_candidate_inputs(|actual, history| {
        assert!(actual.eq(&[9; 512]));
        assert!(history.eq(&bytes));
    })
    .unwrap();
    assert!(work.remaining().unwrap() <= remaining);
    let state = core.state.as_ref().unwrap();
    let request = state.requests[state.index(number).unwrap()]
        .as_ref()
        .unwrap();
    assert_eq!(request.work_deadline, original_deadline);
    assert!(request.phase == Phase::NativePending && request.snapshot.is_none());
    assert_eq!(
        format!("{work:?}"),
        "CoreContactComparisonWorkV1([redacted])"
    );
    assert_eq!(
        format!("{handoff:?}"),
        "CoreContactComparisonHandoffV1([redacted])"
    );
    work.refuse_unavailable().unwrap();
    refuse_contact(&mut core, &mut client, number);
    accept_contact(&mut core, &mut client, number + 1, &name, &[7]);
    contact_work(&mut core, &mut handoff)
        .refuse_unavailable()
        .unwrap();
    refuse_contact(&mut core, &mut client, number + 1);
    core.close();
    assert_eq!(handoff.is_current(), Ok(false));
    drop((handoff, catalogue, intent, selected));
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn contact_handoff_refuses_unfinished_unknown_and_uninstalled_inputs() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for mode in 0..3 {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let (intent, catalogue) = install(&mut core, &mut client, &selected);
        core.install_history_candidate_ingress(&catalogue).unwrap();
        let (mut name, number) = upload(&mut core, &mut client, b"synthetic history", mode != 0);
        let handoff =
            (mode != 2).then(|| core.install_contact_comparison_handoff(&catalogue).unwrap());
        if mode == 1 {
            name = [0x45; 16];
        }
        queue(
            &mut core,
            &mut client,
            &request(
                number,
                UntrustedCommandV1::VerifyContact {
                    invite: b"invite",
                    history: history(&name),
                },
            ),
        );
        let expected = if mode == 2 {
            RefusalV1::Unavailable
        } else {
            RefusalV1::Stale
        };
        assert!(
            matches!(next_event(&mut core, &mut client), PeerRequestEventV1::Rejected { refusal, .. } if refusal == expected)
        );
        core.close();
        drop((handoff, catalogue, intent, selected));
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn contact_handoff_rechecks_finished_input_and_generation_at_actual_capture() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for invalidation in [false, true] {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let (intent, catalogue) = install(&mut core, &mut client, &selected);
        core.install_history_candidate_ingress(&catalogue).unwrap();
        let mut handoff = core.install_contact_comparison_handoff(&catalogue).unwrap();
        let (name, number) = upload(&mut core, &mut client, b"history", true);
        accept_contact(&mut core, &mut client, number, &name, b"invite");
        let state = core.state.as_mut().unwrap();
        if invalidation {
            state.invalidate_observation_views().unwrap();
        } else {
            state
                .release_history_reference(ReferenceKindV1::HistoryCandidate, &name)
                .unwrap();
        }
        state.capture(state.index(number).unwrap()).unwrap();
        let request = state.requests[state.index(number).unwrap()]
            .as_ref()
            .unwrap();
        assert!(request.phase == Phase::Terminal && request.refusal == Some(RefusalV1::Stale));
        assert!(handoff.take_request().unwrap().is_none());
        core.close();
        drop((handoff, catalogue, intent, selected));
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn contact_handoff_keeps_only_one_pending_request() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, catalogue) = install(&mut core, &mut client, &selected);
    core.install_history_candidate_ingress(&catalogue).unwrap();
    let mut handoff = core.install_contact_comparison_handoff(&catalogue).unwrap();
    let (name, number) = upload(&mut core, &mut client, b"history", true);
    accept_contact(&mut core, &mut client, number, &name, b"invite");
    let work = contact_work(&mut core, &mut handoff);
    queue(
        &mut core,
        &mut client,
        &request(
            number + 1,
            UntrustedCommandV1::VerifyContact {
                invite: b"replacement",
                history: history(&name),
            },
        ),
    );
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::Rejected {
            refusal: RefusalV1::Busy,
            ..
        }
    ));
    work.with_candidate_inputs(|invite, _| assert!(invite.eq(b"invite")))
        .unwrap();
    work.refuse_unavailable().unwrap();
    refuse_contact(&mut core, &mut client, number);
    core.close();
    drop((handoff, catalogue, intent, selected));
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn contact_handoff_revokes_without_core_polling_on_release_expiry_scope_or_storage_loss() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for cut in 0..6 {
        let (_files, registry) = registry(&[0]);
        let (mut pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let (mut intent, catalogue) = install(&mut core, &mut client, &selected);
        core.install_history_candidate_ingress(&catalogue).unwrap();
        let mut handoff = core.install_contact_comparison_handoff(&catalogue).unwrap();
        let (name, number) = upload(&mut core, &mut client, b"history", true);
        accept_contact(&mut core, &mut client, number, &name, b"invite");
        let work = contact_work(&mut core, &mut handoff);
        match cut {
            0 => core
                .state
                .as_ref()
                .unwrap()
                .release_history_reference(ReferenceKindV1::HistoryCandidate, &name)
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
        assert!(
            work.with_candidate_inputs(|_, _| panic!("retired callback invoked"))
                .is_err()
        );
        if cut == 1 {
            core.state
                .as_ref()
                .unwrap()
                .history_ingress
                .as_ref()
                .unwrap()
                .test_restore_deadline(u64::MAX);
            assert!(work.check_current().is_err());
        }
        core.close();
        assert!(pool.test_usage().0 > 0);
        drop((handoff, catalogue, intent, selected));
        assert!(
            pool.test_usage().0 > 0,
            "cancelled retained work lost its charge"
        );
        drop(work);
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn contact_handoff_borrow_revokes_on_reentry_unwind_and_return_edge_loss() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for cut in 0..3 {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let (intent, catalogue) = install(&mut core, &mut client, &selected);
        core.install_history_candidate_ingress(&catalogue).unwrap();
        let mut handoff = core.install_contact_comparison_handoff(&catalogue).unwrap();
        let (name, number) = upload(&mut core, &mut client, b"history", true);
        accept_contact(&mut core, &mut client, number, &name, b"invite");
        let work = contact_work(&mut core, &mut handoff);
        let dropped = std::rc::Rc::new(std::cell::Cell::new(false));
        let result = catch_unwind(AssertUnwindSafe(|| {
            work.with_candidate_inputs(|_, _| {
                match cut {
                    0 => assert!(
                        work.with_candidate_inputs(|_, _| panic!("recursive callback"))
                            .is_err()
                    ),
                    1 => panic!("synthetic preparation unwind"),
                    2 => core.close(),
                    _ => unreachable!(),
                }
                Returned(std::rc::Rc::clone(&dropped))
            })
        }));
        if cut == 1 {
            assert!(result.is_err());
        } else {
            assert!(result.unwrap().is_err());
            assert!(
                dropped.get(),
                "failed return fence leaked its prepared value"
            );
        }
        assert!(work.check_current().is_err());
        core.close();
        drop((work, handoff, catalogue, intent, selected));
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn contact_handoff_install_requires_same_core_and_live_history_and_rejects_duplicates() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for cut in 0..3 {
        let (_files, registry) = registry(&[0, 1]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let (intent, catalogue) = install(&mut core, &mut client, &selected);
        if cut == 0 {
            assert!(core.install_contact_comparison_handoff(&catalogue).is_err());
        } else {
            core.install_history_candidate_ingress(&catalogue).unwrap();
            if cut == 1 {
                let handoff = core.install_contact_comparison_handoff(&catalogue).unwrap();
                assert!(core.install_contact_comparison_handoff(&catalogue).is_err());
                assert_eq!(handoff.is_current(), Ok(false));
            } else {
                let (other_pool, mut other, mut peer) = intent_fixture(&registry, true);
                let selection = select_index(&mut other, &mut peer, 1);
                let (other_intent, other_catalogue) = install(&mut other, &mut peer, &selection);
                assert!(
                    core.install_contact_comparison_handoff(&other_catalogue)
                        .is_err()
                );
                assert_eq!(other_catalogue.is_current(), Ok(true));
                drop((other_intent, other_catalogue, selection));
                close_and_check(&other_pool, &mut other, &mut peer);
            }
        }
        assert!(core.is_closed());
        drop((intent, catalogue, selected));
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn contact_handoff_abandoning_active_work_or_intake_closes_core() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for intake in [false, true] {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let (intent, catalogue) = install(&mut core, &mut client, &selected);
        core.install_history_candidate_ingress(&catalogue).unwrap();
        let mut handoff = core.install_contact_comparison_handoff(&catalogue).unwrap();
        let (name, number) = upload(&mut core, &mut client, b"history", true);
        accept_contact(&mut core, &mut client, number, &name, b"invite");
        let work = contact_work(&mut core, &mut handoff);
        if intake {
            drop(handoff);
            assert!(work.check_current().is_err());
            drop(work);
        } else {
            drop(work);
            assert!(handoff.is_current().is_err());
            drop(handoff);
        }
        assert!(core.poll_once().is_err());
        assert!(core.is_closed());
        drop((catalogue, intent, selected));
        close_and_check(&pool, &mut core, &mut client);
    }
}
