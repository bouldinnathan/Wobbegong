//! Real encrypted-pipe request tests, NOT native authentication or unlock proof.
#[path = "core_catalogue_request_tests.rs"]
mod catalogue_requests;
#[path = "core_contact_invitation_tests.rs"]
mod invitation_tests;

use super::*;
use crate::CoreUnlockIntentV1;
use ::profiles::NativeProfileAttachmentV1;

fn intent_fixture(
    registry: &NativeProfileRegistryV1,
    enabled: bool,
) -> (StoragePoolV1, LinuxCoreSessionV1, LinuxRequestClientV1) {
    let mut pool = StoragePoolV1::test_isolated();
    let (core_protocol, client_protocol) = ready_protocols();
    let constructor = if enabled {
        LinuxCoreSessionV1::with_unlock_intent_handoff
    } else {
        LinuxCoreSessionV1::with_profile_handoff
    };
    let core = constructor(
        core_protocol,
        pool.attach().unwrap(),
        registry.attach().unwrap(),
    )
    .unwrap();
    let client = LinuxRequestClientV1::new(client_protocol, pool.attach().unwrap()).unwrap();
    (pool, core, client)
}

// Registry selection below establishes bookkeeping ONLY. It opens no repository,
// authenticates no user and never creates a native unlock/admission permit.
fn select_first(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
) -> NativeProfileAttachmentV1 {
    select_index(core, client, 0)
}

fn select_index(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    index: usize,
) -> NativeProfileAttachmentV1 {
    ready_list(core, client, 1);
    let entries = consume_list(core, client, 1);
    acknowledge(core, client, 1);
    let profile = UntrustedReferenceV1::new(ReferenceKindV1::Profile, &entries[index].1).unwrap();
    queue(
        core,
        client,
        &request(2, UntrustedCommandV1::SelectProfile { profile }),
    );
    assert!(matches!(
        next_event(core, client),
        PeerRequestEventV1::Accepted {
            request_number: 2,
            command: CommandKindV1::SelectProfile
        }
    ));
    let mut work = None;
    bounded(|| {
        core.poll_once().unwrap();
        work = core.take_profile_selection().unwrap();
        work.is_some()
    });
    let mut work = work.unwrap();
    let mut selected = work.take_attachment().unwrap().unwrap();
    selected
        .select(if index == 0 {
            ProfileSlotV1::One
        } else {
            ProfileSlotV1::Two
        })
        .unwrap();
    work.complete_selected().unwrap();
    let mut terminal = false;
    let mut ready = false;
    bounded(|| {
        match next_event(core, client) {
            PeerRequestEventV1::View(PeerViewEventV1::Invalidated { .. }) => {}
            PeerRequestEventV1::Terminal {
                request_number: 2,
                command: CommandKindV1::SelectProfile,
                completion: CompletionV1::Succeeded,
                effect: EffectDispositionV1::NotApplicable,
                refusal: None,
            } => terminal = true,
            PeerRequestEventV1::View(PeerViewEventV1::Ready {
                request_number: 2,
                kind: ViewKindV1::Lifecycle,
            }) => ready = true,
            _ => panic!("unexpected selection event"),
        }
        terminal && ready
    });
    assert_eq!(client.consume_view(2), Ok(ViewControlResultV1::Queued));
    assert!(matches!(
        next_event(core, client),
        PeerRequestEventV1::View(PeerViewEventV1::Available {
            request_number: 2,
            kind: ViewKindV1::Lifecycle
        })
    ));
    assert_eq!(
        client.with_peer_view(2, |view| matches!(
            view,
            UntrustedViewV1::Lifecycle {
                state: LifecycleStateV1::Locked
            }
        )),
        Ok(Some(true))
    );
    acknowledge(core, client, 2);
    selected
}

fn accepted_unlock(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    number: u64,
) -> u64 {
    queue(core, client, &request(number, UntrustedCommandV1::Unlock));
    assert!(core.take_unlock_intent().unwrap().is_none());
    bounded(|| {
        core.poll_once().unwrap();
        let state = core.state.as_ref().unwrap();
        state
            .requests
            .iter()
            .flatten()
            .any(|request| request.number == number && request.phase == Phase::Capture)
    });
    let state = core.state.as_ref().unwrap();
    let deadline = state.requests[state.index(number).unwrap()]
        .as_ref()
        .unwrap()
        .work_deadline;
    assert!(core.take_unlock_intent().unwrap().is_none());
    assert_eq!(core.has_pending_profile_handoff(), Ok(false));
    // Drive TLS only: delivery of Accepted must not create the handoff itself.
    bounded(|| {
        core.state.as_mut().unwrap().protocol.poll_once().unwrap();
        let Some(event) = client.with_next_event(|event| event).unwrap() else {
            return false;
        };
        assert!(
            matches!(event, PeerRequestEventV1::Accepted { request_number, command: CommandKindV1::Unlock } if request_number == number)
        );
        true
    });
    deadline
}

fn take_unlock(core: &mut LinuxCoreSessionV1) -> CoreUnlockIntentV1 {
    core.poll_once().unwrap();
    assert_eq!(core.has_pending_profile_handoff(), Ok(true));
    assert!(core.take_profile_selection().unwrap().is_none());
    assert!(core.take_profile_detach().unwrap().is_none());
    let intent = core.take_unlock_intent().unwrap().unwrap();
    assert_eq!(core.has_pending_profile_handoff(), Ok(false));
    assert!(core.take_unlock_intent().unwrap().is_none());
    intent.check_current().unwrap();
    intent
}

fn refusal(core: &mut LinuxCoreSessionV1, client: &mut LinuxRequestClientV1, number: u64) {
    assert!(
        matches!(next_event(core, client), PeerRequestEventV1::Terminal {
        request_number, command: CommandKindV1::Unlock, completion: CompletionV1::Refused,
        effect: EffectDispositionV1::NotApplicable, refusal: Some(RefusalV1::Unavailable),
    } if request_number == number)
    );
    assert_eq!(client.consume_view(number), Ok(ViewControlResultV1::NoView));
    acknowledge(core, client, number);
}

#[test]
fn owned_intent_checks_exact_core_and_exact_profile_without_consuming() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    assert_eq!(core.has_pending_unlock_intent(), Ok(false));
    accepted_unlock(&mut core, &mut client, 3);
    core.poll_once().unwrap();
    assert_eq!(core.has_pending_unlock_intent(), Ok(true));
    let intent = take_unlock(&mut core);
    let challenge = intent.challenge().unwrap();
    let remaining = intent.remaining().unwrap();
    for _ in 0..3 {
        core.check_owned_unlock_intent(&intent, &selected).unwrap();
        assert_eq!(intent.challenge().unwrap(), challenge);
        assert!(intent.remaining().unwrap() <= remaining);
        assert_eq!(core.has_pending_unlock_intent(), Ok(false));
    }
    intent.refuse_unavailable().unwrap();
    refusal(&mut core, &mut client, 3);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn foreign_core_ticket_with_its_real_profile_is_not_admitted_by_matching_request_number() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let (pool_a, mut core_a, mut client_a) = intent_fixture(&registry, true);
    let (pool_b, mut core_b, mut client_b) = intent_fixture(&registry, true);
    let selected_a = select_first(&mut core_a, &mut client_a);
    let _selected_b = select_index(&mut core_b, &mut client_b, 1);
    accepted_unlock(&mut core_a, &mut client_a, 3);
    accepted_unlock(&mut core_b, &mut client_b, 3);
    let intent_a = take_unlock(&mut core_a);
    let intent_b = take_unlock(&mut core_b);
    assert_ne!(intent_a.challenge().unwrap(), intent_b.challenge().unwrap());
    // The supplied native owner is genuinely A's. Only exact core ownership,
    // not matching request number or A's valid profile watcher, may reject this.
    assert!(
        core_b
            .check_owned_unlock_intent(&intent_a, &selected_a)
            .is_err()
    );
    assert!(core_b.is_closed());
    assert_eq!(intent_b.is_current(), Ok(false));
    drop(intent_b);
    core_a
        .check_owned_unlock_intent(&intent_a, &selected_a)
        .unwrap();
    intent_a.refuse_unavailable().unwrap();
    refusal(&mut core_a, &mut client_a, 3);
    close_and_check(&pool_a, &mut core_a, &mut client_a);
    close_and_check(&pool_b, &mut core_b, &mut client_b);
}

#[test]
fn another_live_attachment_in_the_same_registry_cannot_substitute_for_the_owner() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let other = registry.attach().unwrap();
    assert_eq!(
        selected.configured_slots().unwrap(),
        other.configured_slots().unwrap()
    );
    accepted_unlock(&mut core, &mut client, 3);
    let intent = take_unlock(&mut core);
    assert!(core.check_owned_unlock_intent(&intent, &other).is_err());
    assert!(core.is_closed());
    assert_eq!(intent.is_current(), Ok(false));
    assert_eq!(other.selection().unwrap(), None);
    drop(intent);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn cancelled_ticket_cannot_be_rejoined_to_its_original_owner() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    accepted_unlock(&mut core, &mut client, 3);
    let mut intent = take_unlock(&mut core);
    intent.cancel();
    assert!(core.check_owned_unlock_intent(&intent, &selected).is_err());
    assert!(core.is_closed());
    drop(intent);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn intent_requires_explicit_constructor_even_with_feature_enabled() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, false);
    let _selected = select_first(&mut core, &mut client);
    queue(
        &mut core,
        &mut client,
        &request(3, UntrustedCommandV1::Unlock),
    );
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::Rejected {
            request_number: 3,
            command: CommandKindV1::Unlock,
            refusal: RefusalV1::Unavailable
        }
    ));
    assert!(core.take_unlock_intent().unwrap().is_none());
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn intent_refuses_without_actual_selected_registry_owner() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    queue(
        &mut core,
        &mut client,
        &request(1, UntrustedCommandV1::Unlock),
    );
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::Rejected {
            request_number: 1,
            command: CommandKindV1::Unlock,
            refusal: RefusalV1::Unavailable
        }
    ));
    assert!(core.take_unlock_intent().unwrap().is_none());
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn intent_follows_accepted_once_preserves_deadline_and_refuses_without_completion() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let _selected = select_first(&mut core, &mut client);
    let deadline = accepted_unlock(&mut core, &mut client, 3);
    let intent = take_unlock(&mut core);
    assert_eq!(intent.selection().unwrap().slot(), ProfileSlotV1::One);
    assert_eq!(format!("{intent:?}"), "CoreUnlockIntentV1([redacted])");
    assert_ne!(intent.challenge().unwrap(), [0; 32]);
    assert_eq!(intent.challenge().unwrap(), intent.challenge().unwrap());
    let first_remaining = intent.remaining().unwrap();
    assert!(first_remaining <= Duration::from_secs(30));
    thread::sleep(Duration::from_millis(2));
    assert!(intent.remaining().unwrap() < first_remaining);
    let state = core.state.as_ref().unwrap();
    assert_eq!(
        state.requests[state.index(3).unwrap()]
            .as_ref()
            .unwrap()
            .work_deadline,
        deadline
    );
    assert!(
        state.requests[state.index(3).unwrap()]
            .as_ref()
            .unwrap()
            .snapshot
            .is_none()
    );
    intent.refuse_unavailable().unwrap();
    refusal(&mut core, &mut client, 3);
    close_and_check(&pool, &mut core, &mut client);
}

// These tests exercise trusted completion BOOKKEEPING only. They do not create
// a credential receipt, open native custody or approve an endpoint trust model.
#[test]
fn unlock_request_cannot_cross_same_slot_reselection_before_or_after_handoff() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for handoff in [false, true] {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let mut selected = select_first(&mut core, &mut client);
        accepted_unlock(&mut core, &mut client, 3);
        let intent = handoff.then(|| take_unlock(&mut core));
        selected.deselect().unwrap();
        selected.select(ProfileSlotV1::One).unwrap();
        if let Some(intent) = &intent {
            assert!(
                core.record_owned_unlock_completion(intent, &selected)
                    .is_err()
            );
        } else {
            assert!(core.poll_once().is_err());
        }
        assert!(core.is_closed());
        drop(intent);
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn completed_witness_waits_for_actual_terminal_queue_not_native_ready_or_captured_output() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    accepted_unlock(&mut core, &mut client, 3);
    let intent = take_unlock(&mut core);
    assert!(
        core.take_completed_unlock_scope(&intent, &selected)
            .unwrap()
            .is_none()
    );
    core.record_owned_unlock_completion(&intent, &selected)
        .unwrap();
    assert!(
        core.take_completed_unlock_scope(&intent, &selected)
            .unwrap()
            .is_none()
    );
    assert!(
        core.state
            .as_mut()
            .unwrap()
            .collect_unlock_intent()
            .unwrap()
    );
    assert!(
        core.take_completed_unlock_scope(&intent, &selected)
            .unwrap()
            .is_none()
    );
    assert!(core.state.as_mut().unwrap().advance().unwrap());
    assert!(matches!(
        core.state.as_ref().unwrap().data.as_ref().unwrap().after,
        After::Terminal(3, true)
    ));
    assert!(
        core.take_completed_unlock_scope(&intent, &selected)
            .unwrap()
            .is_none()
    );
    consume_unlocked(&mut core, &mut client);
    assert!(core.state.as_ref().unwrap().index(3).is_err());
    let scope = core
        .take_completed_unlock_scope(&intent, &selected)
        .unwrap()
        .unwrap();
    scope.check_current().unwrap();
    assert_eq!(format!("{scope:?}"), "CoreCompletedUnlockV1([redacted])");
    assert!(intent.remaining().is_err());
    core.close();
    assert_eq!(scope.is_current(), Ok(false));
    drop(scope);
    drop(intent);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn completed_witness_is_usable_before_ack_and_survives_original_request_retirement() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    accepted_unlock(&mut core, &mut client, 3);
    let intent = take_unlock(&mut core);
    core.record_owned_unlock_completion(&intent, &selected)
        .unwrap();
    let mut scope = None;
    bounded(|| {
        core.poll_once().unwrap();
        scope = core
            .take_completed_unlock_scope(&intent, &selected)
            .unwrap();
        scope.is_some()
    });
    let scope = scope.unwrap();
    assert!(core.state.as_ref().unwrap().index(3).is_ok());
    scope.check_current().unwrap();
    consume_unlocked(&mut core, &mut client);
    assert!(core.state.as_ref().unwrap().index(3).is_err());
    scope.check_current().unwrap();
    drop(intent);
    assert!(
        scope.check_current().is_err(),
        "retaining the witness cannot rescue an abandoned intent"
    );
    assert!(core.poll_once().is_err());
    drop(scope);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn completed_witness_cannot_be_reissued_even_after_its_first_owner_drops() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for retain in [false, true] {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let intent = completed_unlock(&mut core, &mut client, &selected);
        let mut scope = core
            .take_completed_unlock_scope(&intent, &selected)
            .unwrap();
        assert!(scope.is_some());
        if !retain {
            drop(scope.take());
        }
        assert!(
            core.take_completed_unlock_scope(&intent, &selected)
                .is_err()
        );
        assert!(core.is_closed());
        if let Some(scope) = &scope {
            assert_eq!(scope.is_current(), Ok(false));
        }
        drop(scope);
        drop(intent);
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn completed_witness_issuance_rejects_another_core_even_with_its_genuine_profile() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let (pool_a, mut core_a, mut client_a) = intent_fixture(&registry, true);
    let (pool_b, mut core_b, mut client_b) = intent_fixture(&registry, true);
    let selected_a = select_first(&mut core_a, &mut client_a);
    let selected_b = select_index(&mut core_b, &mut client_b, 1);
    let intent_a = completed_unlock(&mut core_a, &mut client_a, &selected_a);
    let intent_b = completed_unlock(&mut core_b, &mut client_b, &selected_b);
    assert!(
        core_b
            .take_completed_unlock_scope(&intent_a, &selected_a)
            .is_err()
    );
    assert!(core_b.is_closed());
    assert_eq!(intent_b.is_current(), Ok(false));
    let scope_a = core_a
        .take_completed_unlock_scope(&intent_a, &selected_a)
        .unwrap()
        .unwrap();
    scope_a.check_current().unwrap();
    core_a.close();
    drop(scope_a);
    drop(intent_a);
    drop(intent_b);
    close_and_check(&pool_a, &mut core_a, &mut client_a);
    close_and_check(&pool_b, &mut core_b, &mut client_b);
}

#[test]
fn completed_witness_rejects_foreign_profile_and_cancelled_work() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for cancel in [false, true] {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let other = registry.attach().unwrap();
        let mut intent = completed_unlock(&mut core, &mut client, &selected);
        if cancel {
            intent.cancel();
        }
        assert!(
            core.take_completed_unlock_scope(&intent, if cancel { &selected } else { &other })
                .is_err()
        );
        assert!(core.is_closed());
        drop(intent);
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn completed_scope_checks_exact_intent_without_accepting_another_live_owner() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (files, registry) = registry(&[0, 1]);
    let (pool_a, mut core_a, mut client_a) = intent_fixture(&registry, true);
    let (pool_b, mut core_b, mut client_b) = intent_fixture(&registry, true);
    let selected_a = select_first(&mut core_a, &mut client_a);
    let selected_b = select_index(&mut core_b, &mut client_b, 1);
    let intent_a = completed_unlock(&mut core_a, &mut client_a, &selected_a);
    let intent_b = completed_unlock(&mut core_b, &mut client_b, &selected_b);
    let scope_a = core_a
        .take_completed_unlock_scope(&intent_a, &selected_a)
        .unwrap()
        .unwrap();
    scope_a.check_intent(&intent_a).unwrap();
    assert!(scope_a.check_intent(&intent_b).is_err());
    // Rejecting a foreign argument cannot replace or invalidate the real owner.
    scope_a.check_intent(&intent_a).unwrap();
    intent_b.check_current().unwrap();

    // Even a foreign identity must still observe current-owner loss. Restore
    // the same pinned inode afterward; the failed check remains sticky.
    let profile = files.root.join("profile-0.db");
    assert!(profile.is_file());
    let displaced = profile.with_extension("held");
    std::fs::rename(&profile, &displaced).unwrap();
    assert!(scope_a.check_intent(&intent_b).is_err());
    std::fs::rename(&displaced, &profile).unwrap();
    assert!(scope_a.check_current().is_err());

    drop(scope_a);
    drop(intent_a);
    drop(intent_b);
    close_and_check(&pool_a, &mut core_a, &mut client_a);
    close_and_check(&pool_b, &mut core_b, &mut client_b);
}

#[test]
fn completed_witness_is_irreversibly_lost_with_registry_storage_selection_or_intent() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for cut in 0..5 {
        let (_files, registry) = registry(&[0]);
        let (mut pool, mut core, mut client) = intent_fixture(&registry, true);
        let mut selected = select_first(&mut core, &mut client);
        let mut intent = completed_unlock(&mut core, &mut client, &selected);
        let scope = core
            .take_completed_unlock_scope(&intent, &selected)
            .unwrap()
            .unwrap();
        scope.check_intent(&intent).unwrap();
        match cut {
            0 => drop(selected),
            1 => drop(registry),
            2 => pool.close(),
            3 => {
                selected.deselect().unwrap();
                selected.select(ProfileSlotV1::One).unwrap();
            }
            _ => intent.cancel(),
        }
        assert!(scope.check_intent(&intent).is_err());
        assert!(
            scope.check_current().is_err(),
            "completed witness survived cut {cut}"
        );
        assert!(scope.check_current().is_err());
        assert!(core.poll_once().is_err());
        drop(scope);
        drop(intent);
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn completed_witness_keeps_original_metadata_charged_until_last_owner_drops() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let intent = completed_unlock(&mut core, &mut client, &selected);
    let scope = core
        .take_completed_unlock_scope(&intent, &selected)
        .unwrap()
        .unwrap();
    core.close();
    client.close();
    drop(intent);
    assert!(
        pool.test_usage().0 > 0,
        "a surviving scope must not retain uncharged request metadata"
    );
    assert_eq!(scope.is_current(), Ok(false));
    drop(scope);
    close_and_check(&pool, &mut core, &mut client);
}

fn consume_unlocked(core: &mut LinuxCoreSessionV1, client: &mut LinuxRequestClientV1) {
    let mut terminal = false;
    let mut ready = false;
    bounded(|| {
        match next_event(core, client) {
            PeerRequestEventV1::View(PeerViewEventV1::Invalidated { .. }) => (),
            PeerRequestEventV1::Terminal {
                request_number: 3,
                command: CommandKindV1::Unlock,
                completion: CompletionV1::Succeeded,
                refusal: None,
                ..
            } => terminal = true,
            PeerRequestEventV1::View(PeerViewEventV1::Ready {
                request_number: 3,
                kind: ViewKindV1::Lifecycle,
            }) => ready = true,
            _ => panic!("unexpected unlock completion"),
        }
        terminal && ready
    });
    assert_eq!(client.consume_view(3), Ok(ViewControlResultV1::Queued));
    assert!(matches!(
        next_event(core, client),
        PeerRequestEventV1::View(PeerViewEventV1::Available {
            request_number: 3,
            kind: ViewKindV1::Lifecycle
        })
    ));
    assert_eq!(
        client.with_peer_view(3, |view| matches!(
            view,
            UntrustedViewV1::Lifecycle {
                state: LifecycleStateV1::Unlocked
            }
        )),
        Ok(Some(true))
    );
    acknowledge(core, client, 3);
}

#[test]
fn completed_unlock_survives_ack_but_cannot_renew_authentication_or_outlive_its_owner() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    accepted_unlock(&mut core, &mut client, 3);
    let state = core.state.as_mut().unwrap();
    let index = state.index(3).unwrap();
    state.requests[index].as_mut().unwrap().work_deadline = state.check().unwrap() + 500_000_000;
    let intent = take_unlock(&mut core);
    let remaining = intent.remaining().unwrap();
    core.record_owned_unlock_completion(&intent, &selected)
        .unwrap();
    assert!(
        intent.remaining().is_err(),
        "completion cannot issue another authentication allowance"
    );
    consume_unlocked(&mut core, &mut client);
    thread::sleep(remaining + Duration::from_millis(5));
    core.check_owned_unlock_intent(&intent, &selected).unwrap();
    assert!(
        core.state.as_ref().unwrap().index(3).is_err(),
        "ACK retired the original request"
    );
    assert!(
        intent.is_current().unwrap(),
        "live custody scope is not a reusable credential"
    );
    drop(intent);
    assert!(
        core.poll_once().is_err(),
        "abandoned live scope closes output"
    );
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn completion_rejects_wrong_owner_duplicate_completion_and_expired_original_work() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for cut in 0..3 {
        let (_files, registry) = registry(&[0, 1]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let mut wrong = registry.attach().unwrap();
        wrong.select(ProfileSlotV1::Two).unwrap();
        accepted_unlock(&mut core, &mut client, 3);
        if cut == 2 {
            let state = core.state.as_mut().unwrap();
            let index = state.index(3).unwrap();
            state.requests[index].as_mut().unwrap().work_deadline =
                state.check().unwrap() + 100_000_000;
        }
        let intent = take_unlock(&mut core);
        if cut == 1 {
            core.record_owned_unlock_completion(&intent, &selected)
                .unwrap();
        }
        if cut == 2 {
            thread::sleep(intent.remaining().unwrap() + Duration::from_millis(5));
        }
        assert!(
            core.record_owned_unlock_completion(&intent, if cut == 0 { &wrong } else { &selected })
                .is_err()
        );
        assert!(core.is_closed());
        drop(intent);
        close_and_check(&pool, &mut core, &mut client);
    }
}

fn completed_unlock(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    selected: &NativeProfileAttachmentV1,
) -> CoreUnlockIntentV1 {
    accepted_unlock(core, client, 3);
    let intent = take_unlock(core);
    core.record_owned_unlock_completion(&intent, selected)
        .unwrap();
    consume_unlocked(core, client);
    intent
}

fn accepted_lock(core: &mut LinuxCoreSessionV1, client: &mut LinuxRequestClientV1) {
    queue(core, client, &request(4, UntrustedCommandV1::Lock));
    assert!(core.take_profile_selection().unwrap().is_none());
    bounded(|| {
        core.poll_once().unwrap();
        let state = core.state.as_ref().unwrap();
        state
            .index(4)
            .is_ok_and(|i| state.requests[i].as_ref().unwrap().phase == Phase::Capture)
    });
    // Drive only TLS: no handoff may precede Accepted publication/collection.
    assert!(core.take_profile_selection().unwrap().is_none());
    let mut accepted = false;
    let mut invalidations = 0;
    bounded(|| {
        core.state.as_mut().unwrap().protocol.poll_once().unwrap();
        if let Some(event) = client.with_next_event(|event| event).unwrap() {
            match event {
                PeerRequestEventV1::Accepted {
                    request_number: 4,
                    command: CommandKindV1::Lock,
                } => accepted = true,
                PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
                    state: LifecycleStateV1::Unavailable,
                    terminal: false,
                    ..
                }) => invalidations += 1,
                _ => panic!("unexpected lock admission event"),
            }
        }
        accepted && invalidations == 1
    });
    assert_eq!(invalidations, 1);
    assert_eq!(core.profile_transition_pending(), Ok(true));
}

#[test]
fn manual_lock_invalidates_once_waits_for_same_slot_handoff_and_requires_new_unlock() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let mut selected = select_first(&mut core, &mut client);
    let intent = completed_unlock(&mut core, &mut client, &selected);
    let previous_challenge = intent.challenge().unwrap();
    let previous_selection = intent.selection().unwrap();
    accepted_lock(&mut core, &mut client);
    assert_eq!(intent.is_current(), Ok(false));
    assert!(intent.remaining().is_err());
    core.poll_once().unwrap();
    let mut work = core.take_profile_selection().unwrap().unwrap();
    assert_eq!(work.slot(), ProfileSlotV1::One);
    assert_eq!(work.lock_requested(), Ok(true));
    assert!(work.take_attachment().unwrap().is_none());
    let state = core.state.as_ref().unwrap();
    let deadline = state.requests[state.index(4).unwrap()]
        .as_ref()
        .unwrap()
        .work_deadline;
    assert_eq!(state.completed_lifecycle(), LifecycleStateV1::Unavailable);
    assert!(
        state.requests[state.index(4).unwrap()]
            .as_ref()
            .unwrap()
            .snapshot
            .is_none()
    );
    for (number, command) in [
        (5, UntrustedCommandV1::Unlock),
        (6, UntrustedCommandV1::Lock),
    ] {
        let kind = command.kind();
        queue(&mut core, &mut client, &request(number, command));
        assert!(
            matches!(next_event(&mut core, &mut client), PeerRequestEventV1::Rejected {
            request_number, command, refusal: RefusalV1::Busy
        } if request_number == number && command == kind)
        );
        work.check_current().unwrap();
        let state = core.state.as_ref().unwrap();
        assert_eq!(
            state.requests[state.index(4).unwrap()]
                .as_ref()
                .unwrap()
                .work_deadline,
            deadline
        );
        assert_eq!(state.completed_lifecycle(), LifecycleStateV1::Unavailable);
    }
    // Synthetic registry bookkeeping only, NOT native cleanup/custody proof.
    selected.deselect().unwrap();
    selected.select(ProfileSlotV1::One).unwrap();
    // The configuration/slot identifier is stable across re-selection. Fresh
    // authorization comes from a new retained request, not a changed ordinal.
    assert_eq!(selected.selection().unwrap(), Some(previous_selection));
    work.complete_selected().unwrap();
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::Terminal {
            request_number: 4,
            command: CommandKindV1::Lock,
            completion: CompletionV1::Succeeded,
            effect: EffectDispositionV1::NotApplicable,
            refusal: None,
        }
    ));
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::View(PeerViewEventV1::Ready {
            request_number: 4,
            kind: ViewKindV1::LockStatus
        })
    ));
    assert_eq!(client.consume_view(4), Ok(ViewControlResultV1::Queued));
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::View(PeerViewEventV1::Available {
            request_number: 4,
            kind: ViewKindV1::LockStatus
        })
    ));
    assert_eq!(
        client.with_peer_view(4, |view| matches!(
            view,
            UntrustedViewV1::LockStatus {
                state: LifecycleStateV1::Locked,
                cleanup: contract::response::CleanupStateV1::Unacknowledged
            }
        )),
        Ok(Some(true))
    );
    acknowledge(&mut core, &mut client, 4);
    assert_eq!(core.profile_transition_pending(), Ok(false));
    accepted_unlock(&mut core, &mut client, 7);
    let fresh = take_unlock(&mut core);
    assert_ne!(fresh.challenge().unwrap(), previous_challenge);
    assert_eq!(fresh.selection().unwrap(), previous_selection);
    assert_eq!(intent.is_current(), Ok(false));
    fresh.refuse_unavailable().unwrap();
    refusal(&mut core, &mut client, 7);
    drop(intent);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn manual_lock_retirement_keeps_original_deadline_and_abandons_without_success() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for expire in [false, true] {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let intent = completed_unlock(&mut core, &mut client, &selected);
        accepted_lock(&mut core, &mut client);
        let state = core.state.as_mut().unwrap();
        let index = state.index(4).unwrap();
        state.requests[index].as_mut().unwrap().work_deadline =
            state.check().unwrap() + 100_000_000;
        core.poll_once().unwrap();
        let work = core.take_profile_selection().unwrap().unwrap();
        if expire {
            thread::sleep(Duration::from_millis(110));
            assert!(work.check_current().is_err());
        }
        drop(work);
        assert!(core.poll_once().is_err());
        assert!(core.is_closed());
        assert_eq!(intent.is_current(), Ok(false));
        drop(intent);
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn rejected_transition_after_completed_unlock_never_restores_locked_or_unlocked_output() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let intent = completed_unlock(&mut core, &mut client, &selected);
    queue(
        &mut core,
        &mut client,
        &request(
            4,
            UntrustedCommandV1::SelectProfile {
                profile: UntrustedReferenceV1::new(ReferenceKindV1::Profile, &[0x73; 16]).unwrap(),
            },
        ),
    );
    let mut invalidated = false;
    let mut rejected = false;
    bounded(|| {
        match next_event(&mut core, &mut client) {
            PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
                state: LifecycleStateV1::Unavailable,
                terminal: false,
                ..
            }) => {
                assert!(!invalidated);
                invalidated = true;
            }
            PeerRequestEventV1::Rejected {
                request_number: 4,
                command: CommandKindV1::SelectProfile,
                refusal: RefusalV1::Stale,
            } => rejected = true,
            _ => panic!("unexpected rejected transition event"),
        }
        invalidated && rejected
    });
    assert_eq!(intent.is_current(), Ok(false));
    assert_eq!(core.profile_transition_pending(), Ok(false));
    assert_eq!(
        core.state.as_ref().unwrap().completed_lifecycle(),
        LifecycleStateV1::Unavailable
    );
    queue(
        &mut core,
        &mut client,
        &request(5, UntrustedCommandV1::ObserveLifecycle),
    );
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::Rejected {
            request_number: 5,
            command: CommandKindV1::ObserveLifecycle,
            refusal: RefusalV1::Busy
        }
    ));
    drop(intent);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn completed_scope_loses_projection_on_registry_storage_or_selected_owner_loss() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for cut in 0..3 {
        let (_files, registry) = registry(&[0]);
        let (mut pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        accepted_unlock(&mut core, &mut client, 3);
        let intent = take_unlock(&mut core);
        core.record_owned_unlock_completion(&intent, &selected)
            .unwrap();
        consume_unlocked(&mut core, &mut client);
        match cut {
            0 => drop(selected),
            1 => drop(registry),
            _ => pool.close(),
        }
        assert!(intent.check_current().is_err());
        assert!(core.poll_once().is_err());
        drop(intent);
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn unlocked_observation_needs_completed_exact_scope_and_delivers_actual_unlocked_state() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for completed in [false, true] {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        accepted_unlock(&mut core, &mut client, 3);
        let intent = take_unlock(&mut core);
        if completed {
            core.record_owned_unlock_completion(&intent, &selected)
                .unwrap();
            consume_unlocked(&mut core, &mut client);
        }
        queue(
            &mut core,
            &mut client,
            &request(4, UntrustedCommandV1::ObserveLifecycle),
        );
        assert!(matches!(
            next_event(&mut core, &mut client),
            PeerRequestEventV1::Accepted {
                request_number: 4,
                command: CommandKindV1::ObserveLifecycle
            }
        ));
        let mut observation = None;
        bounded(|| {
            core.poll_once().unwrap();
            observation = core.take_lifecycle_observation().unwrap();
            observation.is_some()
        });
        let mut observation = observation.unwrap();
        let result = observation
            .begin_capture()
            .unwrap()
            .record_unlocked(&intent);
        if completed {
            result.unwrap();
            let mut terminal = false;
            let mut ready = false;
            bounded(|| {
                match next_event(&mut core, &mut client) {
                    PeerRequestEventV1::Terminal {
                        request_number: 4,
                        completion: CompletionV1::Succeeded,
                        ..
                    } => terminal = true,
                    PeerRequestEventV1::View(PeerViewEventV1::Ready {
                        request_number: 4,
                        kind: ViewKindV1::LifecycleSubscription,
                    }) => ready = true,
                    _ => panic!("unexpected unlocked subscription event"),
                }
                terminal && ready
            });
            assert_eq!(client.consume_view(4), Ok(ViewControlResultV1::Queued));
            assert!(matches!(
                next_event(&mut core, &mut client),
                PeerRequestEventV1::Observation(crate::PeerObservationEventV1::Installed {
                    installation_request_number: 4,
                    state: LifecycleStateV1::Unlocked
                })
            ));
            assert_eq!(
                client.with_peer_view(4, |view| matches!(
                    view,
                    UntrustedViewV1::LifecycleSubscription {
                        state: LifecycleStateV1::Unlocked,
                        ..
                    }
                )),
                Ok(Some(true))
            );
            acknowledge(&mut core, &mut client, 4);
        } else {
            assert!(
                result.is_err(),
                "a merely accepted request cannot report unlocked"
            );
            assert!(core.poll_once().is_err());
        }
        core.close();
        assert!(!observation.is_current().unwrap());
        drop(intent);
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn duplicate_unlock_is_busy_without_retiring_the_first_intent() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let _selected = select_first(&mut core, &mut client);
    accepted_unlock(&mut core, &mut client, 3);
    let intent = take_unlock(&mut core);
    let challenge = intent.challenge().unwrap();
    queue(
        &mut core,
        &mut client,
        &request(4, UntrustedCommandV1::Unlock),
    );
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::Rejected {
            request_number: 4,
            command: CommandKindV1::Unlock,
            refusal: RefusalV1::Busy
        }
    ));
    assert_eq!(intent.challenge().unwrap(), challenge);
    intent.refuse_unavailable().unwrap();
    refusal(&mut core, &mut client, 3);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn projection_refresh_is_not_native_authority_and_preserves_stale_terminal_rules() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let _selected = select_first(&mut core, &mut client);
    let deadline = accepted_unlock(&mut core, &mut client, 3);
    let intent = take_unlock(&mut core);
    let challenge = intent.challenge().unwrap();
    ready_list(&mut core, &mut client, 4);
    let entries = consume_list(&mut core, &mut client, 4);
    acknowledge(&mut core, &mut client, 4);
    assert!(
        release_profile(
            &mut core,
            &mut client,
            &entries[0].1,
            ControlDispositionV1::Applied,
            true
        )
        .is_some()
    );
    // Real encrypted reference retirement changes view freshness, not the
    // retained native registry owner or a native lifecycle epoch.
    assert_eq!(intent.challenge().unwrap(), challenge);
    let state = core.state.as_ref().unwrap();
    assert_eq!(
        state.requests[state.index(3).unwrap()]
            .as_ref()
            .unwrap()
            .work_deadline,
        deadline
    );
    intent.refuse_unavailable().unwrap();
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::Terminal {
            request_number: 3,
            command: CommandKindV1::Unlock,
            completion: CompletionV1::Refused,
            effect: EffectDispositionV1::NotApplicable,
            refusal: Some(RefusalV1::Stale),
        }
    ));
    assert_eq!(client.consume_view(3), Ok(ViewControlResultV1::NoView));
    acknowledge(&mut core, &mut client, 3);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn refused_lock_or_stale_selection_cancels_a_taken_intent_irreversibly() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for select in [false, true] {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let _selected = select_first(&mut core, &mut client);
        accepted_unlock(&mut core, &mut client, 3);
        let mut intent = take_unlock(&mut core);
        let command = if select {
            UntrustedCommandV1::SelectProfile {
                profile: UntrustedReferenceV1::new(ReferenceKindV1::Profile, &[0x73; 16]).unwrap(),
            }
        } else {
            UntrustedCommandV1::Lock
        };
        let kind = command.kind();
        queue(&mut core, &mut client, &request(4, command));
        // Cancellation occurs even though this command itself is refused.
        assert!(
            matches!(next_event(&mut core, &mut client), PeerRequestEventV1::Rejected { request_number: 4, command, refusal } if command == kind && refusal == if select { RefusalV1::Stale } else { RefusalV1::Unavailable })
        );
        assert_eq!(intent.is_current(), Ok(false));
        intent.cancel();
        assert!(intent.challenge().is_err());
        assert!(intent.selection().is_err());
        assert!(intent.remaining().is_err());
        refusal(&mut core, &mut client, 3);
        assert_eq!(intent.is_current(), Ok(false));
        drop(intent);
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn cancellation_before_handoff_produces_no_ticket_and_no_success() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let _selected = select_first(&mut core, &mut client);
    accepted_unlock(&mut core, &mut client, 3);
    queue(
        &mut core,
        &mut client,
        &request(4, UntrustedCommandV1::Lock),
    );
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::Rejected {
            request_number: 4,
            command: CommandKindV1::Lock,
            refusal: RefusalV1::Unavailable
        }
    ));
    assert!(core.take_unlock_intent().unwrap().is_none());
    refusal(&mut core, &mut client, 3);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn retained_cancelled_tickets_stay_charged_after_ack_and_core_loss() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let _selected = select_first(&mut core, &mut client);
    let mut old = Vec::new();
    let mut challenges = Vec::new();
    let mut charged = pool.test_usage().0;
    for number in 3..19 {
        accepted_unlock(&mut core, &mut client, number);
        let mut intent = take_unlock(&mut core);
        let challenge = intent.challenge().unwrap();
        assert!(!challenges.contains(&challenge));
        challenges.push(challenge);
        intent.cancel();
        refusal(&mut core, &mut client, number);
        assert_eq!(intent.is_current(), Ok(false));
        old.push(intent);
        assert!(pool.test_usage().0 > charged);
        charged = pool.test_usage().0;
    }
    core.close();
    client.close();
    assert!(pool.test_usage().0 > 16 * 1024);
    assert_eq!(pool.test_usage().1, 0);
    drop(old);
    assert_eq!(pool.test_usage(), (0, 0));
}

#[test]
fn detach_retires_intent_before_its_native_work_or_completion() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let _selected = select_first(&mut core, &mut client);
    accepted_unlock(&mut core, &mut client, 3);
    let intent = take_unlock(&mut core);
    queue(
        &mut core,
        &mut client,
        &request(4, UntrustedCommandV1::Detach),
    );
    bounded(|| {
        core.poll_once().unwrap();
        core.state.as_ref().unwrap().profile_detaching
    });
    assert_eq!(intent.is_current(), Ok(false));
    let state = core.state.as_ref().unwrap();
    assert!(state.profile_work.is_none());
    assert!(
        state.requests[state.index(4).unwrap()]
            .as_ref()
            .unwrap()
            .phase
            .pending()
    );
    assert!(!state.profile_detach_acked);
    assert!(core.take_unlock_intent().unwrap().is_none());
    drop(intent);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn dropping_live_intent_fences_core_instead_of_finishing_the_request() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let _selected = select_first(&mut core, &mut client);
    accepted_unlock(&mut core, &mut client, 3);
    drop(take_unlock(&mut core));
    assert!(core.poll_once().is_err());
    assert!(core.is_closed());
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn core_loss_revokes_held_intent_without_consumer_or_core_polling() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let _selected = select_first(&mut core, &mut client);
    accepted_unlock(&mut core, &mut client, 3);
    let intent = take_unlock(&mut core);
    core.close();
    assert_eq!(intent.is_current(), Ok(false));
    assert!(intent.check_current().is_err());
    drop(intent);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn unpolled_pool_loss_is_sticky_and_refuses_all_binding_getters() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (mut pool, mut core, mut client) = intent_fixture(&registry, true);
    let _selected = select_first(&mut core, &mut client);
    accepted_unlock(&mut core, &mut client, 3);
    let mut intent = take_unlock(&mut core);
    pool.close();
    assert!(intent.check_current().is_err());
    intent.cancel();
    assert!(intent.is_current().is_err());
    assert!(intent.selection().is_err());
    assert!(intent.challenge().is_err());
    assert!(intent.remaining().is_err());
    assert!(core.poll_once().is_err());
    drop(intent);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn lost_native_owner_cannot_be_replaced_by_matching_registry_ordinal() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    accepted_unlock(&mut core, &mut client, 3);
    let intent = take_unlock(&mut core);
    let old_selection = intent.selection().unwrap();
    drop(selected);
    let mut replacement = registry.attach().unwrap();
    replacement.select(ProfileSlotV1::One).unwrap();
    assert_eq!(replacement.selection().unwrap(), Some(old_selection));
    assert!(intent.check_current().is_err());
    assert!(core.poll_once().is_err());
    drop(intent);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn expired_request_before_handoff_never_mints_a_ticket() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let _selected = select_first(&mut core, &mut client);
    accepted_unlock(&mut core, &mut client, 3);
    let state = core.state.as_mut().unwrap();
    let index = state.index(3).unwrap();
    state.requests[index].as_mut().unwrap().work_deadline = state.check().unwrap();
    assert!(core.take_unlock_intent().is_err());
    assert!(core.is_closed());
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn held_intent_expires_on_original_clock_while_core_is_unpolled() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let _selected = select_first(&mut core, &mut client);
    accepted_unlock(&mut core, &mut client, 3);
    let state = core.state.as_mut().unwrap();
    let index = state.index(3).unwrap();
    state.requests[index].as_mut().unwrap().work_deadline = state.check().unwrap() + 200_000_000;
    let mut intent = take_unlock(&mut core);
    let remaining = intent.remaining().unwrap();
    assert!(remaining <= Duration::from_millis(200));
    thread::sleep(remaining + Duration::from_millis(5));
    assert!(intent.check_current().is_err());
    intent.cancel();
    assert!(intent.is_current().is_err());
    assert!(core.take_unlock_intent().is_err());
    drop(intent);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn actual_metadata_budget_exhaustion_cannot_publish_partial_intent() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let _selected = select_first(&mut core, &mut client);
    accepted_unlock(&mut core, &mut client, 3);
    let mut reservations = Vec::new();
    for size in [16 * 1024, 512] {
        while let Ok(charge) = core
            .state
            .as_mut()
            .unwrap()
            .storage
            .charge_core_work_metadata(size)
        {
            reservations.push(charge);
        }
    }
    assert!(!reservations.is_empty());
    assert!(core.poll_once().is_err());
    assert!(core.is_closed());
    assert!(core.take_unlock_intent().is_err());
    drop(reservations);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn owned_intent_check_first_observes_cancellation_pool_loss_and_expiry() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for cut in 0..3 {
        let (_files, registry) = registry(&[0]);
        let (mut pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        accepted_unlock(&mut core, &mut client, 3);
        if cut == 2 {
            let state = core.state.as_mut().unwrap();
            let index = state.index(3).unwrap();
            state.requests[index].as_mut().unwrap().work_deadline =
                state.check().unwrap() + 200_000_000;
        }
        let mut intent = take_unlock(&mut core);
        core.check_owned_unlock_intent(&intent, &selected).unwrap();
        match cut {
            0 => intent.cancel(),
            1 => pool.close(),
            _ => thread::sleep(intent.remaining().unwrap() + Duration::from_millis(5)),
        }
        // No intervening intent getter or protocol poll may discover the loss.
        assert!(core.check_owned_unlock_intent(&intent, &selected).is_err());
        assert!(core.is_closed());
        assert!(core.check_owned_unlock_intent(&intent, &selected).is_err());
        drop(intent);
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn owned_intent_validation_rejects_registry_loss_and_abandoned_sibling_handoff() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for registry_loss in [false, true] {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let intent = completed_unlock(&mut core, &mut client, &selected);
        let scope = core
            .take_completed_unlock_scope(&intent, &selected)
            .unwrap()
            .unwrap();
        let handoff = core.install_conversation_list_handoff(scope).unwrap();
        core.check_owned_unlock_intent(&intent, &selected).unwrap();
        let mut handoff = Some(handoff);
        if registry_loss {
            drop(registry);
        } else {
            drop(handoff.take());
        }
        // No getter or protocol poll discovers loss before this validation.
        assert!(core.check_owned_unlock_intent(&intent, &selected).is_err());
        assert!(core.is_closed());
        assert!(core.check_owned_unlock_intent(&intent, &selected).is_err());
        drop((handoff, intent, selected));
        close_and_check(&pool, &mut core, &mut client);
    }
}
