//! Encrypted-pipe controls for bounded invitation-route bookkeeping only.
use super::*;
use contract::command::{
    ContactInvitationDirectionV1, MAX_CONTACT_INVITATION_CHUNK_BYTES_V1, UntrustedCommandV1,
    UntrustedReferenceV1,
};
use contract::response::{
    CompletionV1, EffectDispositionV1, RefusalV1, UntrustedViewV1, ViewKindV1,
};
use std::{thread, time::Duration, vec};
use zeroize::Zeroizing;

fn install(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    selected: &NativeProfileAttachmentV1,
) -> (
    CoreUnlockIntentV1,
    CoreConversationListHandoffV1,
    CoreContactInvitationHandoffV1,
) {
    let intent = completed_unlock(core, client, selected);
    let scope = core
        .take_completed_unlock_scope(&intent, selected)
        .unwrap()
        .unwrap();
    let catalogue = core.install_conversation_list_handoff(scope).unwrap();
    let invitations = core.install_contact_invitation_handoff(&catalogue).unwrap();
    (intent, catalogue, invitations)
}

fn expect_success_view(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    number: u64,
    command: CommandKindV1,
) {
    assert!(matches!(
        next_event(core, client),
        PeerRequestEventV1::Terminal {
            request_number,
            command: actual,
            completion: CompletionV1::Succeeded,
            effect: EffectDispositionV1::NotApplicable,
            refusal: None,
        } if request_number == number && actual == command
    ));
    assert!(matches!(
        next_event(core, client),
        PeerRequestEventV1::View(PeerViewEventV1::Ready {
            request_number,
            kind: ViewKindV1::ContactInvitation,
        }) if request_number == number
    ));
}

fn issue(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    number: u64,
    direction: ContactInvitationDirectionV1,
) {
    queue(
        core,
        client,
        &request(
            number,
            UntrustedCommandV1::IssueContactInvitation { direction },
        ),
    );
    assert!(matches!(
        next_event(core, client),
        PeerRequestEventV1::Accepted {
            request_number,
            command: CommandKindV1::IssueContactInvitation,
        } if request_number == number
    ));
}

fn take_issue(
    core: &mut LinuxCoreSessionV1,
    invitations: &mut CoreContactInvitationHandoffV1,
) -> CoreContactInvitationWorkV1 {
    let mut work = None;
    bounded(|| {
        core.poll_once().unwrap();
        work = invitations.take_request().unwrap();
        work.is_some()
    });
    work.unwrap()
}

fn invitation_ref(value: &[u8; 16]) -> UntrustedReferenceV1<'_> {
    UntrustedReferenceV1::new(ReferenceKindV1::ContactInvitation, value).unwrap()
}

fn consume_invitation_chunk(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    number: u64,
    offset: u32,
    total: u32,
    expected: &[u8],
    final_chunk: bool,
) -> [u8; 16] {
    assert_eq!(client.consume_view(number), Ok(ViewControlResultV1::Queued));
    assert!(matches!(
        next_event(core, client),
        PeerRequestEventV1::View(PeerViewEventV1::Available {
            request_number,
            kind: ViewKindV1::ContactInvitation,
        }) if request_number == number
    ));
    let mut invitation = None;
    assert_eq!(
        client.with_peer_view(number, |view| match view {
            UntrustedViewV1::ContactInvitation {
                invitation: reference,
                offset: actual_offset,
                total_bytes,
                bytes,
                complete,
            } if *actual_offset == offset
                && *total_bytes == total
                && *bytes == expected
                && *complete == final_chunk =>
            {
                invitation = Some(*reference.opaque());
                true
            }
            _ => false,
        }),
        Ok(Some(true))
    );
    acknowledge(core, client, number);
    invitation.unwrap()
}

fn consume_invitation_file(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    number: u64,
    expected: &[u8],
) -> [u8; 16] {
    consume_invitation_chunk(
        core,
        client,
        number,
        0,
        u32::try_from(expected.len()).unwrap(),
        expected,
        true,
    )
}

fn publish_invitation(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    invitations: &mut CoreContactInvitationHandoffV1,
    number: u64,
    payload: &[u8],
) -> [u8; 16] {
    issue(core, client, number, ContactInvitationDirectionV1::Offer);
    let work = take_issue(core, invitations);
    assert_eq!(work.direction(), Ok(ContactInvitationDirectionV1::Offer));
    work.complete(Zeroizing::new(payload.to_vec())).unwrap();
    expect_success_view(core, client, number, CommandKindV1::IssueContactInvitation);
    consume_invitation_file(core, client, number, payload)
}

fn read_invitation(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    number: u64,
    reference: &[u8; 16],
    payload: &[u8],
) {
    queue(
        core,
        client,
        &request(
            number,
            UntrustedCommandV1::ReadContactInvitation {
                invitation: invitation_ref(reference),
                offset: 0,
            },
        ),
    );
    assert!(
        matches!(next_event(core, client), PeerRequestEventV1::Accepted {
        request_number, command: CommandKindV1::ReadContactInvitation,
    } if request_number == number)
    );
    expect_success_view(core, client, number, CommandKindV1::ReadContactInvitation);
    // Keep opaque references out of assertion diagnostics.
    assert!(consume_invitation_file(core, client, number, payload) == *reference);
}

fn release_invitation(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    number: u64,
    reference: &[u8; 16],
) {
    queue(
        core,
        client,
        &request(
            number,
            UntrustedCommandV1::ReleaseContactInvitation {
                invitation: invitation_ref(reference),
            },
        ),
    );
    assert!(
        matches!(next_event(core, client), PeerRequestEventV1::Accepted {
        request_number, command: CommandKindV1::ReleaseContactInvitation,
    } if request_number == number)
    );
    assert!(
        matches!(next_event(core, client), PeerRequestEventV1::Terminal {
        request_number, command: CommandKindV1::ReleaseContactInvitation,
        completion: CompletionV1::Succeeded, effect: EffectDispositionV1::NotApplicable,
        refusal: None,
    } if request_number == number)
    );
    assert_eq!(client.consume_view(number), Ok(ViewControlResultV1::NoView));
    acknowledge(core, client, number);
    assert!(core.state.as_ref().unwrap().invitation_completion.is_none());
}

fn reject_invitation_reference(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    number: u64,
    command: UntrustedCommandV1<'_>,
    kind: CommandKindV1,
) {
    queue(core, client, &request(number, command));
    assert!(
        matches!(next_event(core, client), PeerRequestEventV1::Rejected {
        request_number, command, refusal: RefusalV1::Stale,
    } if request_number == number && command == kind)
    );
}

#[test]
fn issue_read_release_is_bounded_and_release_success_has_no_view() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, catalogue, mut invitations) = install(&mut core, &mut client, &selected);
    let payload = [0x5a; 96];
    let invitation = publish_invitation(&mut core, &mut client, &mut invitations, 4, &payload);
    read_invitation(&mut core, &mut client, 5, &invitation, &payload);
    release_invitation(&mut core, &mut client, 6, &invitation);
    reject_invitation_reference(
        &mut core,
        &mut client,
        7,
        UntrustedCommandV1::ReadContactInvitation {
            invitation: invitation_ref(&invitation),
            offset: 0,
        },
        CommandKindV1::ReadContactInvitation,
    );
    drop((invitations, catalogue, intent, selected));
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn issue_preserves_both_exact_directions_and_refuses_without_a_handoff() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for direction in [
        ContactInvitationDirectionV1::Offer,
        ContactInvitationDirectionV1::Response,
    ] {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let (intent, catalogue, mut invitations) = install(&mut core, &mut client, &selected);

        issue(&mut core, &mut client, 4, direction);
        let work = take_issue(&mut core, &mut invitations);
        assert_eq!(work.direction(), Ok(direction));
        assert!(work.remaining().unwrap() <= Duration::from_secs(30));
        work.refuse_unavailable().unwrap();
        assert!(matches!(
            next_event(&mut core, &mut client),
            PeerRequestEventV1::Terminal {
                request_number: 4,
                command: CommandKindV1::IssueContactInvitation,
                completion: CompletionV1::Refused,
                effect: EffectDispositionV1::NotApplicable,
                refusal: Some(RefusalV1::Unavailable),
            }
        ));
        acknowledge(&mut core, &mut client, 4);
        drop((invitations, catalogue, intent, selected));
        close_and_check(&pool, &mut core, &mut client);
    }

    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let intent = completed_unlock(&mut core, &mut client, &selected);
    // Without an installed handoff, rejection precedes any Accepted event.
    queue(
        &mut core,
        &mut client,
        &request(
            4,
            UntrustedCommandV1::IssueContactInvitation {
                direction: ContactInvitationDirectionV1::Offer,
            },
        ),
    );
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::Rejected {
            request_number: 4,
            command: CommandKindV1::IssueContactInvitation,
            refusal: RefusalV1::Unavailable,
        }
    ));
    drop((intent, selected));
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn invitation_chunks_at_32_kib_and_final_tail_is_nonempty() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, catalogue, mut invitations) = install(&mut core, &mut client, &selected);
    let bytes = vec![0x5a; MAX_CONTACT_INVITATION_CHUNK_BYTES_V1 + 1];
    let expected_chunk = vec![0x5a; MAX_CONTACT_INVITATION_CHUNK_BYTES_V1].into_boxed_slice();
    let total = u32::try_from(bytes.len()).unwrap();
    let offset = u32::try_from(MAX_CONTACT_INVITATION_CHUNK_BYTES_V1).unwrap();
    issue(
        &mut core,
        &mut client,
        4,
        ContactInvitationDirectionV1::Response,
    );
    take_issue(&mut core, &mut invitations)
        .complete(Zeroizing::new(bytes))
        .unwrap();
    expect_success_view(
        &mut core,
        &mut client,
        4,
        CommandKindV1::IssueContactInvitation,
    );
    let invitation =
        consume_invitation_chunk(&mut core, &mut client, 4, 0, total, &expected_chunk, false);
    queue(
        &mut core,
        &mut client,
        &request(
            5,
            UntrustedCommandV1::ReadContactInvitation {
                invitation: invitation_ref(&invitation),
                offset,
            },
        ),
    );
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::Accepted {
            request_number: 5,
            command: CommandKindV1::ReadContactInvitation,
        }
    ));
    expect_success_view(
        &mut core,
        &mut client,
        5,
        CommandKindV1::ReadContactInvitation,
    );
    assert!(
        consume_invitation_chunk(&mut core, &mut client, 5, offset, total, &[0x5a], true)
            == invitation
    );
    drop((invitations, catalogue, intent, selected));
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn cancellation_and_expiry_retire_taken_invitation_work_before_completion() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for cancellation in [true, false] {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let (intent, catalogue, mut invitations) = install(&mut core, &mut client, &selected);
        issue(
            &mut core,
            &mut client,
            4,
            ContactInvitationDirectionV1::Offer,
        );
        if !cancellation {
            let state = core.state.as_mut().unwrap();
            let index = state.index(4).unwrap();
            state.requests[index].as_mut().unwrap().work_deadline =
                state.check().unwrap() + 200_000_000;
        }
        let work = take_issue(&mut core, &mut invitations);
        if cancellation {
            queue(
                &mut core,
                &mut client,
                &request(5, UntrustedCommandV1::Lock),
            );
            bounded(|| {
                core.poll_once().unwrap();
                !intent.is_current().unwrap()
            });
        } else {
            thread::sleep(work.remaining().unwrap() + Duration::from_millis(5));
        }
        assert!(work.remaining().is_err());
        assert!(work.complete(Zeroizing::new(vec![0x5a])).is_err());
        if cancellation {
            // Explicit Lock retires the old scope while the core remains usable.
            assert_eq!(invitations.is_current(), Ok(false));
            assert!(core.poll_once().is_ok());
            assert!(!core.is_closed());
            let state = core.state.as_ref().unwrap();
            assert!(state.invitation_handoff.is_none());
            assert!(state.invitation_completion.is_none());
        } else {
            // Unexpected expiry still fences the whole core and its old work.
            assert!(invitations.is_current().is_err());
            assert!(core.poll_once().is_err());
            assert!(core.is_closed());
        }
        assert!(invitations.take_request().is_err());
        drop((invitations, catalogue, intent, selected));
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn foreign_and_repeated_release_never_retire_another_cores_invitation() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let (pool_a, mut a, mut client_a) = intent_fixture(&registry, true);
    let (pool_b, mut b, mut client_b) = intent_fixture(&registry, true);
    let selected_a = select_index(&mut a, &mut client_a, 0);
    let selected_b = select_index(&mut b, &mut client_b, 1);
    let (intent_a, catalogue_a, mut invitations_a) = install(&mut a, &mut client_a, &selected_a);
    let (intent_b, catalogue_b, mut invitations_b) = install(&mut b, &mut client_b, &selected_b);
    let payload_a = [0xa5; 96];
    let payload_b = [0xb6; 96];
    let reference_a = publish_invitation(&mut a, &mut client_a, &mut invitations_a, 4, &payload_a);
    let reference_b = publish_invitation(&mut b, &mut client_b, &mut invitations_b, 4, &payload_b);
    assert!(reference_a != reference_b);
    for (number, release) in [(5, false), (6, true)] {
        let invitation = invitation_ref(&reference_a);
        let (command, kind) = if release {
            (
                UntrustedCommandV1::ReleaseContactInvitation { invitation },
                CommandKindV1::ReleaseContactInvitation,
            )
        } else {
            (
                UntrustedCommandV1::ReadContactInvitation {
                    invitation,
                    offset: 0,
                },
                CommandKindV1::ReadContactInvitation,
            )
        };
        reject_invitation_reference(&mut b, &mut client_b, number, command, kind);
        assert!(invitations_b.take_request().unwrap().is_none());
    }
    read_invitation(&mut b, &mut client_b, 7, &reference_b, &payload_b);
    release_invitation(&mut b, &mut client_b, 8, &reference_b);
    reject_invitation_reference(
        &mut b,
        &mut client_b,
        9,
        UntrustedCommandV1::ReleaseContactInvitation {
            invitation: invitation_ref(&reference_b),
        },
        CommandKindV1::ReleaseContactInvitation,
    );
    read_invitation(&mut a, &mut client_a, 5, &reference_a, &payload_a);
    drop((
        invitations_a,
        invitations_b,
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
fn taken_invitation_keeps_its_charge_after_other_owners_retire() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = intent_fixture(&registry, true);
    let selected = select_first(&mut core, &mut client);
    let (intent, catalogue, mut invitations) = install(&mut core, &mut client, &selected);
    issue(
        &mut core,
        &mut client,
        4,
        ContactInvitationDirectionV1::Offer,
    );
    let work = take_issue(&mut core, &mut invitations);
    core.close();
    client.close();
    assert!(work.remaining().is_err());
    drop((invitations, catalogue, intent, selected));
    assert!(pool.test_usage().0 > 0);
    drop(work);
    close_and_check(&pool, &mut core, &mut client);
}
