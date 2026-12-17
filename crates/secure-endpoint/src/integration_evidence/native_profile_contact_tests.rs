//! Actual encrypted core inputs with controlled native I/O and synthetic unlock.
//! These do not establish actual custody, child/desktop or public checked admission.
#[path = "native_profile_contact_confirmation_tests.rs"]
mod confirmation_tests;

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn contact_disposal_observation_waits_for_both_terminal_and_published_intent_retirement() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for terminal_first in [false, true] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let (intake, mut read, ceiling, _) = read(&mut f);
        let mut result = retained(&mut read, &mut f, ceiling);
        assert!(result.is_core_current().unwrap());
        let safety = result
            .with_native_comparison(&f.native, &f.intent, |data| {
                data.candidate().safety_code().to_bytes()
            })
            .unwrap();
        result
            .record_core_completion(&mut f.core, &f.native, &f.intent)
            .unwrap();
        completed(
            &mut f.core,
            &mut f.client,
            7,
            CommandKindV1::VerifyContact,
            ViewKindV1::ContactComparison,
        );
        let name = preview(&mut f, &safety);
        assert!(result.is_core_current().unwrap());
        if terminal_first {
            ack(&mut f.core, &mut f.client, 7);
            assert!(result.is_core_current().unwrap());
        }
        let reference = UntrustedReferenceV1::new(ReferenceKindV1::Intent, &name).unwrap();
        assert_eq!(
            f.client.release_resource(&reference),
            Ok(ProtocolQueueResultV1::Queued)
        );
        let mut receipt = false;
        let mut invalidated = false;
        // Release emits both records. Keep their combined wait in one original
        // fixture deadline instead of renewing a deadline for each event.
        bounded(|| {
            f.core.poll_once().unwrap();
            if let Some(event) = f.client.with_next_event(|event| event).unwrap() {
                match event {
                    PeerRequestEventV1::ResourceReleaseReceipt {
                        resource_kind: ReferenceKindV1::Intent,
                        disposition: ControlDispositionV1::Applied,
                        ..
                    } => {
                        assert!(!receipt);
                        receipt = true;
                    }
                    PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
                        terminal: false,
                        ..
                    }) => {
                        assert!(!invalidated);
                        invalidated = true;
                    }
                    _ => panic!("unexpected fixed contact release event"),
                }
            }
            receipt && invalidated
        });
        if !terminal_first {
            assert!(result.is_core_current().unwrap());
            ack(&mut f.core, &mut f.client, 7);
        }
        bounded(|| {
            f.core.poll_once().unwrap();
            !result.is_core_current().unwrap()
        });
        // Retirement permits destruction, never one last payload borrow.
        assert!(
            result
                .with_native_comparison(&f.native, &f.intent, |_| panic!("retired comparison used"))
                .is_err()
        );
        assert!(result.is_core_current().is_err());
        drop((result, read));
        f.core.poll_once().unwrap();
        assert!(intake.is_current().unwrap());
        assert!(f.handoff.is_current().unwrap());
        f.replies.assert_empty();
        f.core.close();
        drop(intake);
        f.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn contact_disposal_observation_does_not_authorize_native_data_after_epoch_loss() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let (intake, mut read, ceiling, _) = read(&mut f);
    let mut result = retained(&mut read, &mut f, ceiling);
    assert!(result.is_core_current().unwrap());
    f.replies.advance_epoch();
    // No native use check or core poll has occurred: this is only core bookkeeping.
    assert!(result.is_core_current().unwrap());
    assert!(
        result
            .with_native_comparison(&f.native, &f.intent, |_| panic!("stale native data used"))
            .is_err()
    );
    assert!(result.is_core_current().is_err());
    assert!(f.core.poll_once().is_err());
    f.replies.assert_empty();
    f.core.close();
    drop((result, read, intake));
    f.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn contact_disposal_observation_distinguishes_active_expiry_from_normal_collection() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let (intake, mut read, ceiling, _) = read(&mut f);
    let mut result = retained(&mut read, &mut f, ceiling);
    assert!(result.is_core_current().unwrap());
    tokio::time::advance(Duration::from_secs(21)).await;
    // This advances the native read clock, not the core's original BOOTTIME
    // request/input clock. A bookkeeping observation grants no native data use.
    assert!(result.is_core_current().unwrap());
    assert!(
        result
            .with_native_comparison(&f.native, &f.intent, |_| panic!("expired comparison used"))
            .is_err()
    );
    assert!(result.is_core_current().is_err());
    assert!(result.is_core_current().is_err());
    f.replies.assert_empty();
    f.core.close();
    drop((result, read, intake));
    f.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn contact_preview_rejects_other_core_with_same_request_number_and_repeated_recording() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for repeated in [false, true] {
        let files = Files::new();
        let registry = registry(
            &files,
            &[
                (0, "one.db", ProfileSlotIntentV1::OpenExisting),
                (1, "two.db", ProfileSlotIntentV1::OpenExisting),
            ],
        );
        let local = LocalSet::new();
        let mut a = Fixture::new(&local, &registry);
        let mut b = Fixture::in_pool(&local, &registry, ProfileSlotV1::Two, a.pool.clone());
        let (intake, mut read, ceiling, _) = read(&mut a);
        let mut result = retained(&mut read, &mut a, ceiling);
        let (invite, history) = inputs();
        let (other_intake, other_work, _) = work(&mut b, &invite, &history);
        if repeated {
            result
                .record_core_completion(&mut a.core, &a.native, &a.intent)
                .unwrap();
            assert!(
                result
                    .record_core_completion(&mut a.core, &a.native, &a.intent)
                    .is_err()
            );
        } else {
            assert!(
                result
                    .record_core_completion(&mut b.core, &a.native, &a.intent)
                    .is_err()
            );
            assert!(b.core.is_closed());
        }
        assert!(a.core.poll_once().is_err());
        a.replies.assert_empty();
        b.replies.assert_empty();
        a.core.close();
        b.core.close();
        drop((result, read, intake, other_intake, other_work));
        a.finish(&local).await;
        b.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn contact_preview_delivers_exact_retained_safety_code_and_name_without_confirmation() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let (intake, mut read, ceiling, _) = read(&mut f);
    let mut result = retained(&mut read, &mut f, ceiling);
    let (safety, exact) = result
        .with_native_comparison(&f.native, &f.intent, |data| {
            (
                data.candidate().safety_code().to_bytes(),
                data.candidate().history().as_bytes().to_vec(),
            )
        })
        .unwrap();
    result
        .record_core_completion(&mut f.core, &f.native, &f.intent)
        .unwrap();
    completed(
        &mut f.core,
        &mut f.client,
        7,
        CommandKindV1::VerifyContact,
        ViewKindV1::ContactComparison,
    );
    let name = preview(&mut f, &safety);
    ack(&mut f.core, &mut f.client, 7);
    let reference = UntrustedReferenceV1::new(ReferenceKindV1::Intent, &name).unwrap();
    result
        .with_native_intent(&f.native, &f.intent, &reference, |data| {
            assert!(data.candidate().safety_code().to_bytes().eq(&safety));
            assert!(data.candidate().history().as_bytes().eq(&exact));
        })
        .unwrap();
    queue(
        &mut f.core,
        &mut f.client,
        8,
        UntrustedCommandV1::ConfirmContact { intent: reference },
    );
    assert!(matches!(
        event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Rejected {
            request_number: 8,
            command: CommandKindV1::ConfirmContact,
            refusal: wobbegong_secure_client_contract::response::RefusalV1::Unavailable,
            ..
        }
    ));
    assert_eq!(
        f.client.acknowledge_terminal(8),
        Ok(TerminalRetirementV1::NoTerminal)
    );
    f.replies.assert_empty();
    f.core.close();
    drop((read, result, intake));
    f.finish(&local).await;
}

fn preview(f: &mut Fixture, safety: &[u8; 32]) -> [u8; 16] {
    assert_eq!(f.client.consume_view(7), Ok(ViewControlResultV1::Queued));
    assert!(matches!(
        event(&mut f.core, &mut f.client),
        PeerRequestEventV1::View(PeerViewEventV1::Available {
            request_number: 7,
            kind: ViewKindV1::ContactComparison
        })
    ));
    f.client
        .with_peer_view(7, |view| {
            let UntrustedViewV1::ContactComparison {
                intent,
                safety_code,
            } = view
            else {
                panic!("wrong contact preview")
            };
            assert!((*safety_code).eq(safety));
            *intent.opaque()
        })
        .unwrap()
        .unwrap()
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn contact_preview_queued_guards_recheck_original_losses_at_all_delivery_phases() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for phase in 0..4 {
        for loss in 0..7 {
            let files = Files::new();
            let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
            let local = LocalSet::new();
            let mut f = Fixture::new(&local, &registry);
            let (intake, mut read, ceiling, _) = read(&mut f);
            let mut result = retained(&mut read, &mut f, ceiling);
            let safety = result
                .with_native_comparison(&f.native, &f.intent, |d| {
                    d.candidate().safety_code().to_bytes()
                })
                .unwrap();
            result
                .record_core_completion(&mut f.core, &f.native, &f.intent)
                .unwrap();
            if phase == 1 {
                let _ = event(&mut f.core, &mut f.client);
            }
            if phase >= 2 {
                completed(
                    &mut f.core,
                    &mut f.client,
                    7,
                    CommandKindV1::VerifyContact,
                    ViewKindV1::ContactComparison,
                );
            }
            if phase == 3 {
                preview(&mut f, &safety);
            }
            lose(&mut f, loss).await;
            assert!(f.core.poll_once().is_err());
            assert!(
                result
                    .with_native_comparison(&f.native, &f.intent, |_| panic!(
                        "lost comparison borrowed"
                    ))
                    .is_err()
            );
            f.replies.assert_contact_queue_drained();
            f.core.close();
            drop((result, read, intake));
            f.finish(&local).await;
        }
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn contact_preview_sibling_guards_cannot_revive_after_same_epoch_lock_observation() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let original = *f.native.controller.as_ref().unwrap().status.borrow();
    let (status, receive) = tokio::sync::watch::channel(original);
    f.native.controller.as_mut().unwrap().status = receive;
    let (intake, mut read, ceiling, _) = read(&mut f);
    let mut result = retained(&mut read, &mut f, ceiling);
    let mut first = result
        .native_output_constraint(&f.native, &f.intent)
        .unwrap();
    let mut sibling = result
        .native_output_constraint(&f.native, &f.intent)
        .unwrap();
    status.send_modify(|s| s.state = FirstDeviceUnlockStateV1::Locked);
    assert!(first.check_current().is_err());
    status.send_replace(original);
    assert!(sibling.check_current().is_err());
    assert!(
        result
            .with_native_comparison(&f.native, &f.intent, |_| panic!(
                "revoked comparison revived"
            ))
            .is_err()
    );
    f.replies.assert_empty();
    f.core.close();
    drop((result, read, intake, first, sibling));
    f.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn contact_preview_drop_and_unwind_revoke_charged_guards_without_core_polling() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for unwind in [false, true] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let (intake, mut read, ceiling, _) = read(&mut f);
        let mut result = retained(&mut read, &mut f, ceiling);
        let mut guard = result
            .native_output_constraint(&f.native, &f.intent)
            .unwrap();
        if unwind {
            assert!(
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let _ = result.with_native_comparison(&f.native, &f.intent, |_| {
                        panic!("fixed preview unwind")
                    });
                }))
                .is_err()
            );
        }
        drop(result);
        assert!(guard.check_current().is_err());
        f.core.close();
        f.replies.assert_empty();
        drop((read, intake));
        f.finish(&local).await;
        assert!(
            StoragePoolV1::new().is_err(),
            "guard released fixed backing before actual drop"
        );
        drop(guard);
        assert!(StoragePoolV1::new().is_ok());
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn contact_preview_lookup_rechecks_publication_during_use_and_rejects_other_names() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for case in 0..3 {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let (intake, mut read, ceiling, _) = read(&mut f);
        let mut result = retained(&mut read, &mut f, ceiling);
        let safety = result
            .with_native_comparison(&f.native, &f.intent, |d| {
                d.candidate().safety_code().to_bytes()
            })
            .unwrap();
        result
            .record_core_completion(&mut f.core, &f.native, &f.intent)
            .unwrap();
        completed(
            &mut f.core,
            &mut f.client,
            7,
            CommandKindV1::VerifyContact,
            ViewKindV1::ContactComparison,
        );
        let name = preview(&mut f, &safety);
        let kind = if case == 0 {
            ReferenceKindV1::Contact
        } else {
            ReferenceKindV1::Intent
        };
        let reference =
            UntrustedReferenceV1::new(kind, if case == 1 { &[0x51; 16] } else { &name }).unwrap();
        let mut ran = false;
        assert!(
            result
                .with_native_intent(&f.native, &f.intent, &reference, |_| {
                    ran = true;
                    assert_eq!(
                        f.client.release_resource(&reference),
                        Ok(ProtocolQueueResultV1::Queued)
                    );
                    let mut applied = false;
                    bounded(|| {
                        f.core.poll_once().unwrap();
                        applied |= matches!(
                            f.client.with_next_event(|e| e).unwrap(),
                            Some(PeerRequestEventV1::ResourceReleaseReceipt {
                                disposition: ControlDispositionV1::Applied,
                                ..
                            })
                        );
                        applied
                    });
                })
                .is_err()
        );
        assert_eq!(ran, case == 2);
        f.core.close();
        f.replies.assert_empty();
        drop((result, read, intake));
        f.finish(&local).await;
    }
}

use super::super::super::contact::{NativeProfileContactComparisonV1, NativeProfileContactReadV1};
use super::*;
use crate::integration_evidence::{
    ClientContactComparisonV1, encode_canonical_contact_invite_v1,
    tests::{identity_fixture, signing},
};
use ed25519_dalek::Signer;
use wobbegong_secure_client_session::{
    CoreContactComparisonHandoffV1, CoreContactComparisonWorkV1,
};
use wobbegong_secure_identity::{
    DeviceBoundManifestV1, ExpiringContactInviteV1, InviteDirectionV1,
    expiring_contact_invite_statement_v1,
};
use wobbegong_secure_identity_wire::device_bound::encode_identity_history_v2;

fn inputs() -> (Vec<u8>, Vec<u8>) {
    let peer = identity_fixture(61, 62, 63, 71, [81; 32]);
    let root = peer.manifest.identity_root();
    let statement =
        expiring_contact_invite_statement_v1(root, [0x71; 32], 900, InviteDirectionV1::Offer)
            .unwrap();
    let invite = ExpiringContactInviteV1::from_signed_parts(
        root,
        [0x71; 32],
        900,
        InviteDirectionV1::Offer,
        signing(61).sign(&statement).to_bytes(),
    )
    .unwrap();
    let history = encode_identity_history_v2(
        &DeviceBoundManifestV1::from_genesis(&peer.manifest).unwrap(),
        &[],
    )
    .unwrap();
    (
        encode_canonical_contact_invite_v1(&invite)
            .as_bytes()
            .to_vec(),
        history.as_bytes().to_vec(),
    )
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn contact_preparation_and_retained_borrow_refuse_other_native_owners_and_unlocks() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for phase in 0..3 {
        let files = Files::new();
        let registry = registry(
            &files,
            &[
                (0, "one.db", ProfileSlotIntentV1::OpenExisting),
                (1, "two.db", ProfileSlotIntentV1::OpenExisting),
            ],
        );
        let local = LocalSet::new();
        let mut a = Fixture::new(&local, &registry);
        let mut b = Fixture::in_pool(&local, &registry, ProfileSlotV1::Two, a.pool.clone());
        if phase < 2 {
            let (invite, history) = inputs();
            let (intake, work, _) = work(&mut a, &invite, &history);
            let intent = if phase == 0 { &a.intent } else { &b.intent };
            assert!(
                NativeProfileContactReadV1::prepare(
                    &b.native,
                    intent,
                    work,
                    InviteDirectionV1::Offer,
                    800
                )
                .is_err()
            );
            assert!(a.core.poll_once().is_err());
            drop(intake);
        } else {
            let (intake, mut read, ceiling, _) = read(&mut a);
            let mut result = retained(&mut read, &mut a, ceiling);
            assert!(
                result
                    .with_native_comparison(&b.native, &a.intent, |_| panic!(
                        "foreign native data borrowed"
                    ))
                    .is_err()
            );
            assert!(
                result
                    .with_native_comparison(&a.native, &a.intent, |_| panic!(
                        "retired foreign lookup revived"
                    ))
                    .is_err()
            );
            a.core.close();
            drop((result, read, intake));
        }
        a.replies.assert_empty();
        b.replies.assert_empty();
        a.finish(&local).await;
        b.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn contact_published_input_release_retires_pending_and_retained_data() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for returned in [false, true] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let (intake, mut read, ceiling, name) = read(&mut f);
        let mut result = returned.then(|| retained(&mut read, &mut f, ceiling));
        if !returned {
            assert!(poll(&mut read, &f).is_pending());
        }
        assert_eq!(
            f.client.release_resource(&history(&name)),
            Ok(ProtocolQueueResultV1::Queued)
        );
        let mut failed = false;
        bounded(|| {
            let _ = f.client.poll_once();
            let _ = f.core.poll_once();
            failed = if let Some(value) = result.as_mut() {
                value
                    .with_native_comparison(&f.native, &f.intent, |_| ())
                    .is_err()
            } else {
                matches!(poll(&mut read, &f), Poll::Ready(Err(_)))
            };
            failed
        });
        assert!(failed);
        f.core.close();
        if !returned {
            drop(f.replies.take_cancelled_contact());
        }
        f.replies.assert_empty();
        drop((intake, read, result));
        f.finish(&local).await;
    }
}

fn history(name: &[u8; 16]) -> UntrustedReferenceV1<'_> {
    UntrustedReferenceV1::new(ReferenceKindV1::HistoryCandidate, name).unwrap()
}

fn progress(
    f: &mut Fixture,
    number: u64,
    command: UntrustedCommandV1<'_>,
    kind: CommandKindV1,
) -> [u8; 16] {
    queue(&mut f.core, &mut f.client, number, command);
    accepted(&mut f.core, &mut f.client, number, kind);
    completed(
        &mut f.core,
        &mut f.client,
        number,
        kind,
        ViewKindV1::HistoryImport,
    );
    assert_eq!(
        f.client.consume_view(number),
        Ok(ViewControlResultV1::Queued)
    );
    assert!(matches!(
        event(&mut f.core, &mut f.client),
        PeerRequestEventV1::View(PeerViewEventV1::Available { .. })
    ));
    let name = f
        .client
        .with_peer_view(number, |view| match view {
            UntrustedViewV1::HistoryImport { candidate, .. } => *candidate.opaque(),
            _ => panic!("wrong controlled history view"),
        })
        .unwrap()
        .unwrap();
    ack(&mut f.core, &mut f.client, number);
    name
}

fn work(
    f: &mut Fixture,
    invite: &[u8],
    bytes: &[u8],
) -> (
    CoreContactComparisonHandoffV1,
    CoreContactComparisonWorkV1,
    [u8; 16],
) {
    f.core
        .install_history_candidate_ingress(&f.handoff)
        .unwrap();
    let mut intake = f
        .core
        .install_contact_comparison_handoff(&f.handoff)
        .unwrap();
    let name = progress(
        f,
        4,
        UntrustedCommandV1::BeginHistoryImport {
            total_bytes: bytes.len().try_into().unwrap(),
        },
        CommandKindV1::BeginHistoryImport,
    );
    let same = progress(
        f,
        5,
        UntrustedCommandV1::AppendHistoryImport {
            candidate: history(&name),
            offset: 0,
            bytes,
        },
        CommandKindV1::AppendHistoryImport,
    );
    assert!(same.eq(&name));
    let same = progress(
        f,
        6,
        UntrustedCommandV1::FinishHistoryImport {
            candidate: history(&name),
        },
        CommandKindV1::FinishHistoryImport,
    );
    assert!(same.eq(&name));
    queue(
        &mut f.core,
        &mut f.client,
        7,
        UntrustedCommandV1::VerifyContact {
            invite,
            history: history(&name),
        },
    );
    accepted(&mut f.core, &mut f.client, 7, CommandKindV1::VerifyContact);
    let mut work = None;
    bounded(|| {
        f.core.poll_once().unwrap();
        work = intake.take_request().unwrap();
        work.is_some()
    });
    (intake, work.unwrap(), name)
}

fn read(
    f: &mut Fixture,
) -> (
    CoreContactComparisonHandoffV1,
    NativeProfileContactReadV1,
    Instant,
    [u8; 16],
) {
    let (invite, bytes) = inputs();
    let (intake, work, name) = work(f, &invite, &bytes);
    let ceiling = Instant::now() + work.remaining().unwrap();
    let read = NativeProfileContactReadV1::prepare(
        &f.native,
        &f.intent,
        work,
        InviteDirectionV1::Offer,
        800,
    )
    .unwrap();
    (intake, read, ceiling, name)
}

fn poll(
    read: &mut NativeProfileContactReadV1,
    f: &Fixture,
) -> Poll<Result<ClientContactComparisonV1>> {
    read.poll_native(
        &mut Context::from_waker(Waker::noop()),
        &f.native,
        &f.intent,
    )
}

fn retained(
    read: &mut NativeProfileContactReadV1,
    f: &mut Fixture,
    ceiling: Instant,
) -> NativeProfileContactComparisonV1 {
    assert!(poll(read, f).is_pending());
    f.replies.respond_contact_before(ceiling);
    let Poll::Ready(Ok(data)) = poll(read, f) else {
        panic!("missing controlled contact response");
    };
    read.finish(data).unwrap()
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn contact_read_binds_exact_inputs_preserves_deadline_and_only_refuses() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let weak = Rc::downgrade(f.native.binding.as_ref().unwrap());
    let before = weak.strong_count();
    let (invite, history) = inputs();
    let (intake, work, _) = work(&mut f, &invite, &history);
    let ceiling = Instant::now() + work.remaining().unwrap();
    let mut read = NativeProfileContactReadV1::prepare(
        &f.native,
        &f.intent,
        work,
        InviteDirectionV1::Offer,
        800,
    )
    .unwrap();
    assert_eq!(weak.strong_count(), before);
    f.replies.assert_empty();
    tokio::time::advance(Duration::from_secs(3)).await;
    let mut result = retained(&mut read, &mut f, ceiling);
    assert_eq!(weak.strong_count(), before);
    result
        .with_native_comparison(&f.native, &f.intent, |data| {
            assert!(data.candidate().invite_bytes().eq(&invite));
            assert!(data.candidate().history().as_bytes().eq(&history));
            assert!(data.previous_history().is_none());
            assert_ne!(data.local_identity(), data.candidate().identity_root());
        })
        .unwrap();
    assert!(poll(&mut read, &f).is_ready());
    for _ in 0..4 {
        f.core.poll_once().unwrap();
    }
    assert!(
        f.client.with_next_event(|_| ()).unwrap().is_none(),
        "comparison emitted unsolicited success"
    );
    result.refuse_unavailable().unwrap();
    assert!(matches!(
        event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Terminal {
            request_number: 7,
            completion: CompletionV1::Refused,
            ..
        }
    ));
    assert_eq!(f.client.consume_view(7), Ok(ViewControlResultV1::NoView));
    ack(&mut f.core, &mut f.client, 7);
    f.core.close();
    drop((intake, read));
    f.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn contact_read_rejects_invalid_signature_direction_and_expiry_before_enqueue() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for invalid in 0..4 {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let (mut invite, history) = inputs();
        if invalid == 0 {
            *invite.last_mut().unwrap() ^= 1;
        }
        let (intake, work, _) = work(&mut f, &invite, &history);
        let direction = if invalid == 1 {
            InviteDirectionV1::Response
        } else {
            InviteDirectionV1::Offer
        };
        let bucket = match invalid {
            2 => 0,
            3 => 900,
            _ => 800,
        };
        assert!(
            NativeProfileContactReadV1::prepare(&f.native, &f.intent, work, direction, bucket)
                .is_err()
        );
        f.replies.assert_empty();
        assert!(f.core.poll_once().is_err());
        drop(intake);
        f.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn cancelled_contact_candidate_keeps_charge_until_actual_queue_data_drop() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let weak = Rc::downgrade(f.native.binding.as_ref().unwrap());
    let (intake, mut read, _, _) = read(&mut f);
    assert!(poll(&mut read, &f).is_pending());
    drop(read);
    assert!(f.core.poll_once().is_err());
    let queued = f.replies.take_cancelled_contact();
    drop(intake);
    f.finish(&local).await;
    assert!(weak.upgrade().is_none());
    let mut competitor = registry.attach().unwrap();
    competitor.select(ProfileSlotV1::One).unwrap();
    assert!(
        StoragePoolV1::new().is_err(),
        "cancelled queued data lost its backing charge"
    );
    drop(queued);
    assert!(StoragePoolV1::new().is_ok());
}

async fn lose(f: &mut Fixture, loss: u8) {
    match loss {
        0 => f.intent.cancel(),
        1 => f.core.close(),
        2 => f.pool.close(),
        3 => f.native.begin_cleanup(),
        4 => f.replies.advance_epoch(),
        5 => tokio::time::advance(Duration::from_secs(21)).await,
        6 => {
            f.native
                .controller
                .as_ref()
                .unwrap()
                .lock_source
                .upgrade()
                .unwrap()
                .send_modify(|v| {
                    v.revision += 1;
                    v.value = NativeLifecycleObservationV1::SessionLocked;
                });
        }
        _ => unreachable!(),
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn contact_pending_and_buffered_reads_recheck_all_original_owners_without_worker_progress() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for phase in 0..3 {
        for loss in 0..7 {
            let files = Files::new();
            let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
            let local = LocalSet::new();
            let mut f = Fixture::new(&local, &registry);
            let (intake, mut read, ceiling, _) = read(&mut f);
            if phase > 0 {
                assert!(poll(&mut read, &f).is_pending());
            }
            if phase == 2 {
                f.replies.respond_contact_before(ceiling);
            }
            lose(&mut f, loss).await;
            assert!(matches!(poll(&mut read, &f), Poll::Ready(Err(_))));
            assert!(matches!(poll(&mut read, &f), Poll::Ready(Err(_))));
            if phase == 1 {
                drop(f.replies.take_cancelled_contact());
            } else if loss == 3 {
                f.replies.assert_contact_queue_drained();
            } else {
                f.replies.assert_empty();
            }
            f.core.close();
            drop((read, intake));
            f.finish(&local).await;
        }
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn contact_retained_read_rechecks_loss_before_and_after_borrow() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for during in [false, true] {
        for loss in 0..(if during { 4 } else { 7 }) {
            let files = Files::new();
            let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
            let local = LocalSet::new();
            let mut f = Fixture::new(&local, &registry);
            let (intake, mut read, ceiling, _) = read(&mut f);
            let mut result = retained(&mut read, &mut f, ceiling);
            if during {
                let source = f
                    .native
                    .controller
                    .as_ref()
                    .unwrap()
                    .lock_source
                    .upgrade()
                    .unwrap();
                assert!(
                    result
                        .with_native_comparison(&f.native, &f.intent, |_| {
                            match loss {
                                0 => f.core.close(),
                                1 => f.pool.close(),
                                2 => f.replies.advance_epoch(),
                                3 => source.send_modify(|v| {
                                    v.revision += 1;
                                    v.value = NativeLifecycleObservationV1::SessionLocked;
                                }),
                                _ => unreachable!(),
                            }
                        })
                        .is_err()
                );
            } else {
                lose(&mut f, loss).await;
                assert!(
                    result
                        .with_native_comparison(&f.native, &f.intent, |_| panic!(
                            "retired data borrowed"
                        ))
                        .is_err()
                );
            }
            assert!(
                result
                    .with_native_comparison(&f.native, &f.intent, |_| panic!(
                        "retired result reused"
                    ))
                    .is_err()
            );
            f.core.close();
            drop((read, result, intake));
            f.finish(&local).await;
        }
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn contact_read_never_revives_after_observed_same_epoch_lock() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for returned in [false, true] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let original = *f.native.controller.as_ref().unwrap().status.borrow();
        let (status, receive) = tokio::sync::watch::channel(original);
        f.native.controller.as_mut().unwrap().status = receive;
        let (intake, mut read, ceiling, _) = read(&mut f);
        let mut result = returned.then(|| retained(&mut read, &mut f, ceiling));
        status.send_modify(|s| s.state = FirstDeviceUnlockStateV1::Locked);
        if let Some(value) = result.as_mut() {
            assert!(
                value
                    .with_native_comparison(&f.native, &f.intent, |_| ())
                    .is_err()
            );
        } else {
            assert!(matches!(poll(&mut read, &f), Poll::Ready(Err(_))));
        }
        status.send_replace(original);
        if let Some(value) = result.as_mut() {
            assert!(
                value
                    .with_native_comparison(&f.native, &f.intent, |_| ())
                    .is_err()
            );
        } else {
            assert!(matches!(poll(&mut read, &f), Poll::Ready(Err(_))));
        }
        f.replies.assert_empty();
        f.core.close();
        drop((read, result, intake));
        f.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn contact_retained_borrow_unwind_destroys_data_and_abandons_request() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let (intake, mut read, ceiling, _) = read(&mut f);
    let mut result = retained(&mut read, &mut f, ceiling);
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = result.with_native_comparison(&f.native, &f.intent, |_| {
                panic!("controlled preparation unwind")
            });
        }))
        .is_err()
    );
    assert!(
        result
            .with_native_comparison(&f.native, &f.intent, |_| ())
            .is_err()
    );
    assert!(f.core.poll_once().is_err());
    drop((read, result, intake));
    f.finish(&local).await;
}
