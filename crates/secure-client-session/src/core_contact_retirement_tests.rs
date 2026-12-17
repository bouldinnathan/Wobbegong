//! Exact encrypted retirement with controlled unlock/preview guards, never consent.
#[path = "core_contact_outcome_tests.rs"]
mod outcome_tests;
use super::*;
use crate::CoreContactPromptBackingV1;
use std::time::Duration;

struct Fixture {
    pool: StoragePoolV1,
    core: LinuxCoreSessionV1,
    client: LinuxRequestClientV1,
    selected: NativeProfileAttachmentV1,
    intent: CoreUnlockIntentV1,
    catalogue: CoreConversationListHandoffV1,
    intake: CoreContactComparisonHandoffV1,
    confirming: CoreContactConfirmationHandoffV1,
}
impl Fixture {
    fn new(registry: &NativeProfileRegistryV1, index: usize) -> Self {
        let (pool, core, client) = intent_fixture(registry, true);
        Self::from_parts(pool, core, client, index)
    }
    fn from_parts(
        pool: StoragePoolV1,
        mut core: LinuxCoreSessionV1,
        mut client: LinuxRequestClientV1,
        index: usize,
    ) -> Self {
        let selected = select_index(&mut core, &mut client, index);
        let (intent, catalogue) = install(&mut core, &mut client, &selected);
        core.install_history_candidate_ingress(&catalogue).unwrap();
        let intake = core.install_contact_comparison_handoff(&catalogue).unwrap();
        let confirming = core.install_contact_confirmation_handoff(&intake).unwrap();
        Self {
            pool,
            core,
            client,
            selected,
            intent,
            catalogue,
            intake,
            confirming,
        }
    }
    fn finish(self) {
        let Self {
            pool,
            mut core,
            mut client,
            selected,
            intent,
            catalogue,
            intake,
            confirming,
        } = self;
        core.close();
        drop((confirming, intake, catalogue, intent, selected));
        close_and_check(&pool, &mut core, &mut client);
    }
}
struct Prepared {
    reservation: CoreContactComparisonReservationV1,
    data: CoreContactComparisonDataChargeV1,
    work: CoreContactConfirmationWorkV1,
    backing: CoreContactPromptBackingV1,
    failed: Rc<Cell<bool>>,
    history: [u8; 16],
    number: u64,
}
fn prepare(f: &mut Fixture, lifetime: Option<u64>) -> Prepared {
    let (reservation, data, number, history) =
        prepared(&mut f.core, &mut f.client, &mut f.intake, 7);
    let failed = Rc::new(Cell::new(false));
    let name = stage(&mut f.core, &reservation, &failed);
    ready(&mut f.core, &mut f.client, number);
    delivered(&mut f.core, &mut f.client, number);
    accept_confirmation(&mut f.core, &mut f.client, number + 1, &name);
    if let Some(lifetime) = lifetime {
        let state = f.core.state.as_mut().unwrap();
        let index = state.index(number + 1).unwrap();
        state.requests[index].as_mut().unwrap().work_deadline = state.check().unwrap() + lifetime;
    }
    let mut work = confirmation_work(&mut f.core, &mut f.confirming);
    let backing = work.reserve_prompt_backing().unwrap();
    acknowledge(&mut f.core, &mut f.client, number);
    Prepared {
        reservation,
        data,
        work,
        backing,
        failed,
        history,
        number: number + 1,
    }
}

#[test]
fn retired_comparison_matching_rejects_foreign_parent_and_original_source_loss() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for loss in 0..5 {
        let (_files, registry) = registry(&[0, 1]);
        let mut a = Fixture::new(&registry, 0);
        let mut b = Fixture::new(&registry, 1);
        let p = prepare(&mut a, None);
        let q = prepare(&mut b, None);
        a.core
            .begin_contact_output_retirement(&p.work, &p.backing)
            .unwrap();
        drain(&mut a.core, &mut a.client, &p.work, &p.backing);
        assert!(!p.reservation.is_current().unwrap());
        p.work.matches_comparison(&p.reservation).unwrap();
        assert!(p.work.matches_comparison(&q.reservation).is_err());
        p.work.matches_comparison(&p.reservation).unwrap();
        match loss {
            0 => a
                .core
                .state
                .as_ref()
                .unwrap()
                .release_history_reference(ReferenceKindV1::HistoryCandidate, &p.history)
                .unwrap(),
            1 => a
                .core
                .state
                .as_ref()
                .unwrap()
                .history_ingress
                .as_ref()
                .unwrap()
                .test_expire(),
            2 => a.intent.cancel(),
            3 => a.pool.close(),
            4 => a.core.close(),
            _ => unreachable!(),
        }
        assert!(p.work.matches_comparison(&p.reservation).is_err());
        assert!(p.work.check_current().is_err());
        q.work.matches_comparison(&q.reservation).unwrap();
        a.core.close();
        b.core.close();
        drop((p, q));
        a.finish();
        b.finish();
    }
}

#[test]
fn retired_remaining_directly_rejects_original_loss_without_touching_foreign_owner() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for loss in 0..5 {
        let (_files, registry) = registry(&[0, 1]);
        let mut a = Fixture::new(&registry, 0);
        let mut b = Fixture::new(&registry, 1);
        let p = prepare(&mut a, None);
        let q = prepare(&mut b, None);
        a.core
            .begin_contact_output_retirement(&p.work, &p.backing)
            .unwrap();
        drain(&mut a.core, &mut a.client, &p.work, &p.backing);
        assert!(!p.reservation.is_current().unwrap());
        assert!(!p.work.remaining().unwrap().is_zero());
        match loss {
            0 => a
                .core
                .state
                .as_ref()
                .unwrap()
                .release_history_reference(ReferenceKindV1::HistoryCandidate, &p.history)
                .unwrap(),
            1 => a
                .core
                .state
                .as_ref()
                .unwrap()
                .history_ingress
                .as_ref()
                .unwrap()
                .test_expire(),
            2 => a.intent.cancel(),
            3 => a.pool.close(),
            4 => a.core.close(),
            _ => unreachable!(),
        }
        // Remaining is the first observer after loss; no earlier public work
        // check may retire it on this method's behalf. Refusal stays sticky.
        assert!(p.work.remaining().is_err());
        assert!(p.work.remaining().is_err());
        assert!(!q.work.remaining().unwrap().is_zero());
        a.core.close();
        b.core.close();
        drop((p, q));
        a.finish();
        b.finish();
    }
}

#[test]
fn retained_comparison_reduction_is_one_shot_bound_to_retired_prompt_and_data_lease() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let mut a = Fixture::new(&registry, 0);
    let mut b = Fixture::new(&registry, 1);
    let mut p = prepare(&mut a, None);
    let q = prepare(&mut b, None);
    let target = p.reservation.output_backing_limit();
    let retained = target + 512;
    let original = p.reservation.retained_backing_limit();
    let initial = a.pool.test_usage().0;

    // A prompt that has not completed its operation retirement cannot
    // release retained comparison capacity; prepare already retired parsing.
    assert!(
        p.backing
            .reduce_retained_comparison_backing(&p.work, &p.reservation, &p.data, target)
            .is_err()
    );
    assert_eq!(a.pool.test_usage().0, initial);
    p.work.begin_dispatch_attempt(&p.backing).unwrap();
    assert!(
        p.backing
            .reduce_retained_comparison_backing(&p.work, &p.reservation, &p.data, target)
            .is_err()
    );
    assert_eq!(a.pool.test_usage().0, initial);

    let before_retirement = a.pool.test_usage().0;
    p.backing.retire_operation_backing(&p.work).unwrap();
    assert_eq!(
        before_retirement - a.pool.test_usage().0,
        128 * 1024 - 32 * 1024
    );

    // A foreign data lease and a bound smaller than the fixed output fences
    // both refuse without changing either owner's charge.
    let before_reduction = a.pool.test_usage().0;
    assert!(
        p.backing
            .reduce_retained_comparison_backing(&p.work, &p.reservation, &q.data, target)
            .is_err()
    );
    assert!(
        p.backing
            .reduce_retained_comparison_backing(&p.work, &p.reservation, &p.data, target - 1)
            .is_err()
    );
    assert_eq!(a.pool.test_usage().0, before_reduction);

    p.backing
        .reduce_retained_comparison_backing(&p.work, &p.reservation, &p.data, target)
        .unwrap();
    assert_eq!(p.reservation.retained_backing_limit(), retained);
    assert_eq!(
        before_reduction - a.pool.test_usage().0,
        original - retained
    );
    let after_reduction = a.pool.test_usage().0;
    assert!(
        p.backing
            .reduce_retained_comparison_backing(&p.work, &p.reservation, &p.data, target)
            .is_err()
    );
    assert_eq!(a.pool.test_usage().0, after_reduction);

    // Losing the original intent revokes checks but does not release the
    // reduced reservation while the actual non-cloneable data lease survives.
    a.intent.cancel();
    assert!(p.backing.check_request(&p.work).is_err());
    a.core.close();
    let Prepared {
        reservation,
        data,
        work,
        backing,
        ..
    } = p;
    drop((reservation, work, backing));
    let held = a.pool.test_usage().0;
    drop(data);
    assert_eq!(held - a.pool.test_usage().0, retained);

    a.finish();
    b.core.close();
    drop(q);
    b.finish();
}

#[test]
fn contact_retirement_rejects_foreign_equal_numbered_work_and_poll() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for poll in [false, true] {
        let (_files, registry) = registry(&[0, 1]);
        let mut a = Fixture::new(&registry, 0);
        let mut b = Fixture::new(&registry, 1);
        let p = prepare(&mut a, None);
        let q = prepare(&mut b, None);
        assert_eq!(p.number, q.number);
        assert!(p.work.matches_comparison(&q.reservation).is_err());
        if poll {
            b.core
                .begin_contact_output_retirement(&q.work, &q.backing)
                .unwrap();
            assert!(
                b.core
                    .poll_contact_output_retirement(&p.work, &p.backing)
                    .is_err()
            );
        } else {
            assert!(
                b.core
                    .begin_contact_output_retirement(&p.work, &p.backing)
                    .is_err()
            );
        }
        assert!(b.core.is_closed());
        p.work.check_current().unwrap();
        assert!(p.work.check_retired_output().is_err());
        assert!(p.reservation.is_current().unwrap());
        a.core.close();
        drop((p, q));
        a.finish();
        b.finish();
    }
}

#[test]
fn contact_retirement_rejects_foreign_prompt_backing_before_withdrawing_output() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let mut a = Fixture::new(&registry, 0);
    let mut b = Fixture::new(&registry, 1);
    let p = prepare(&mut a, None);
    let q = prepare(&mut b, None);
    assert!(
        a.core
            .begin_contact_output_retirement(&p.work, &q.backing)
            .is_err()
    );
    assert!(a.core.is_closed());
    q.work.check_current().unwrap();
    assert!(q.work.check_retired_output().is_err());
    assert!(q.reservation.is_current().unwrap());
    // A wrong-work observation makes the supplied backing permanently unusable.
    assert!(&q.backing.check_request(&q.work).is_err());
    b.core.close();
    drop((p, q));
    a.finish();
    b.finish();
}

#[test]
fn contact_retirement_refuses_repeat_and_already_attempted_dispatch() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for case in 1..4 {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, 0);
        let mut p = prepare(&mut f, None);
        match case {
            1 => f
                .core
                .begin_contact_output_retirement(&p.work, &p.backing)
                .unwrap(),
            2 => {
                f.core
                    .begin_contact_output_retirement(&p.work, &p.backing)
                    .unwrap();
                drain(&mut f.core, &mut f.client, &p.work, &p.backing);
            }
            3 => p.work.begin_dispatch_attempt(&p.backing).unwrap(),
            _ => unreachable!(),
        }
        assert!(
            f.core
                .begin_contact_output_retirement(&p.work, &p.backing)
                .is_err()
        );
        assert!(f.core.is_closed());
        assert!(p.work.check_retired_output().is_err());
        drop(p);
        f.finish();
    }
}

#[test]
fn contact_retirement_retains_original_loss_and_history_guards_before_and_after_drain() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for complete in [false, true] {
        for loss in 0..6 {
            let (_files, registry) = registry(&[0]);
            let mut f = Fixture::new(&registry, 0);
            let p = prepare(&mut f, None);
            f.core
                .begin_contact_output_retirement(&p.work, &p.backing)
                .unwrap();
            if complete {
                drain(&mut f.core, &mut f.client, &p.work, &p.backing);
            }
            match loss {
                0 => f
                    .core
                    .state
                    .as_ref()
                    .unwrap()
                    .release_history_reference(ReferenceKindV1::HistoryCandidate, &p.history)
                    .unwrap(),
                1 => f
                    .core
                    .state
                    .as_ref()
                    .unwrap()
                    .history_ingress
                    .as_ref()
                    .unwrap()
                    .test_expire(),
                2 => f.intent.cancel(),
                3 => f.pool.close(),
                4 => f.core.close(),
                5 => p.failed.set(true),
                _ => unreachable!(),
            }
            if complete && loss == 5 {
                p.work.check_retired_output().unwrap();
            } else {
                assert!(
                    f.core
                        .poll_contact_output_retirement(&p.work, &p.backing)
                        .is_err()
                );
                assert!(f.core.is_closed());
                assert!(p.work.check_retired_output().is_err());
            }
            f.core.close();
            drop(p);
            f.finish();
        }
    }
}

#[test]
fn contact_retirement_preserves_original_deadline_and_dispatch_uncertainty() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for complete in [false, true] {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, 0);
        let p = prepare(&mut f, Some(300_000_000));
        f.core
            .begin_contact_output_retirement(&p.work, &p.backing)
            .unwrap();
        if complete {
            drain(&mut f.core, &mut f.client, &p.work, &p.backing);
        }
        let remaining = p.work.remaining().unwrap();
        assert!(remaining <= Duration::from_millis(300));
        std::thread::sleep(remaining + Duration::from_millis(5));
        assert!(
            f.core
                .poll_contact_output_retirement(&p.work, &p.backing)
                .is_err()
        );
        assert!(p.work.check_retired_output().is_err());
        f.core.close();
        drop(p);
        f.finish();
    }
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, 0);
    let mut p = prepare(&mut f, None);
    f.core
        .begin_contact_output_retirement(&p.work, &p.backing)
        .unwrap();
    drain(&mut f.core, &mut f.client, &p.work, &p.backing);
    p.work.begin_dispatch_attempt(&p.backing).unwrap();
    p.work.refuse_unavailable().unwrap();
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Terminal {
            command: CommandKindV1::ConfirmContact,
            completion: CompletionV1::Refused,
            effect: EffectDispositionV1::Indeterminate,
            ..
        }
    ));
    f.core.close();
    drop(p);
    f.finish();
}

fn drain(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    work: &CoreContactConfirmationWorkV1,
    backing: &CoreContactPromptBackingV1,
) {
    let mut invalidated = false;
    let mut drained = false;
    bounded(|| {
        drained |= core.poll_contact_output_retirement(work, backing).unwrap();
        if let Some(event) = client.with_next_event(|e| e).unwrap() {
            assert!(matches!(
                event,
                PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
                    terminal: false,
                    ..
                })
            ));
            assert!(!invalidated);
            invalidated = true;
        }
        invalidated && drained
    });
}

#[test]
fn contact_retirement_drains_exact_preview_preserves_inputs_and_refuses_without_effect() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for size in [7, 144 * 1024] {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = intent_fixture(&registry, true);
        let selected = select_first(&mut core, &mut client);
        let (intent, catalogue) = install(&mut core, &mut client, &selected);
        core.install_history_candidate_ingress(&catalogue).unwrap();
        let mut intake = core.install_contact_comparison_handoff(&catalogue).unwrap();
        let mut confirming = core.install_contact_confirmation_handoff(&intake).unwrap();
        let (reserved, data, number, _) = prepared(&mut core, &mut client, &mut intake, size);
        let failed = Rc::new(Cell::new(false));
        let name = stage(&mut core, &reserved, &failed);
        ready(&mut core, &mut client, number);
        delivered(&mut core, &mut client, number);
        accept_confirmation(&mut core, &mut client, number + 1, &name);
        let mut work = confirmation_work(&mut core, &mut confirming);
        let backing = work.reserve_prompt_backing().unwrap();
        acknowledge(&mut core, &mut client, number);
        let earlier = work.remaining().unwrap();
        assert!(work.check_retired_output().is_err());
        core.begin_contact_output_retirement(&work, &backing)
            .unwrap();
        assert!(work.check_retired_output().is_err());
        assert!(reserved.is_current().unwrap());
        drain(&mut core, &mut client, &work, &backing);
        work.check_retired_output().unwrap();
        work.check_completed_unlock(&intent).unwrap();
        work.matches_comparison(&reserved).unwrap();
        backing.check_request(&work).unwrap();
        assert!(work.remaining().unwrap() <= earlier);
        assert!(!reserved.is_current().unwrap());
        assert!(reserved.with_reserved_intent(|_| ()).is_err());
        assert!(reserved.with_candidate_inputs(|_, _| ()).is_err());
        assert!(core.state.as_ref().unwrap().contact_completion.is_none());
        failed.set(true); // Original output guards were destroyed only after drain.
        work.check_retired_output().unwrap();
        queue(
            &mut core,
            &mut client,
            &request(number + 2, UntrustedCommandV1::ExportDiagnostics),
        );
        assert!(matches!(
            next_event(&mut core, &mut client),
            PeerRequestEventV1::Rejected {
                refusal: RefusalV1::Busy,
                ..
            }
        ));
        work.refuse_unavailable().unwrap();
        assert!(matches!(
            next_event(&mut core, &mut client),
            PeerRequestEventV1::Terminal {
                command: CommandKindV1::ConfirmContact,
                completion: CompletionV1::Refused,
                effect: EffectDispositionV1::NotApplied,
                refusal: Some(RefusalV1::Unavailable),
                ..
            }
        ));
        assert!(
            core.state
                .as_ref()
                .unwrap()
                .contact_output_retirement
                .is_none()
        );
        assert!(!confirming.is_current().unwrap());
        let next = core.install_contact_comparison_handoff(&catalogue).unwrap();
        assert!(next.is_current().unwrap());
        core.close();
        drop((
            backing, work, reserved, data, next, confirming, intake, catalogue, intent, selected,
        ));
        close_and_check(&pool, &mut core, &mut client);
    }
}

use channel::{LinuxPipeDescriptorsV1, TlsPeerMaterialV1};
use rustix::{
    fd::OwnedFd,
    io::{Errno, dup, read, write},
    pipe::{PipeFlags, pipe_with},
};

#[allow(dead_code)]
#[allow(
    clippy::duplicate_mod,
    reason = "Independent cfg(test) suites reuse fixed public certificate data."
)]
#[path = "../../secure-client-channel/src/tls_fixtures.rs"]
mod fixtures;

// Test-only descriptor aliases fill and remove exact non-protocol bytes before
// the peer may read. Real encrypted output remains in its original writer.
struct BlockedLane {
    writer: OwnedFd,
    reader: OwnedFd,
}
impl BlockedLane {
    fn fill(&self) -> usize {
        let mut total = 0;
        loop {
            match write(&self.writer, &[0xa7; 4096]) {
                Ok(n) => total += n,
                Err(Errno::AGAIN) => break,
                _ => panic!("fixture fill failed"),
            }
        }
        assert!(total > 0);
        total
    }
    fn remove(&self, mut bytes: usize) {
        let mut buffer = [0; 4096];
        while bytes != 0 {
            let n = read(&self.reader, &mut buffer[..bytes.min(4096)]).unwrap();
            assert!(n > 0 && buffer[..n].iter().all(|b| *b == 0xa7));
            bytes -= n;
        }
    }
}
fn blocked(registry: &NativeProfileRegistryV1, data: bool) -> (Fixture, BlockedLane) {
    let pipe = || pipe_with(PipeFlags::NONBLOCK | PipeFlags::CLOEXEC).unwrap();
    let (ci, go) = pipe();
    let (gi, co) = pipe();
    let (di, gdo) = pipe();
    let (gdi, dout) = pipe();
    let lane = BlockedLane {
        writer: dup(if data { &dout } else { &co }).unwrap(),
        reader: dup(if data { &gdi } else { &gi }).unwrap(),
    };
    let material = |core| {
        let (own, seed, peer) = if core {
            (fixtures::CORE_DER, 34, fixtures::GUI_DER)
        } else {
            (fixtures::GUI_DER, 51, fixtures::CORE_DER)
        };
        TlsPeerMaterialV1::new(
            own,
            &fixtures::public_test_pkcs8(seed),
            fixtures::CA_DER,
            peer,
        )
        .unwrap()
    };
    let mut core_protocol = LinuxProtocolOwnerV1::core(
        material(true),
        ATTACHMENT,
        LinuxPipeDescriptorsV1::new(ci, co, di, dout).unwrap(),
    )
    .unwrap();
    let mut peer = LinuxProtocolOwnerV1::gui(
        material(false),
        ATTACHMENT,
        LinuxPipeDescriptorsV1::new(gi, go, gdi, gdo).unwrap(),
    )
    .unwrap();
    bounded(|| {
        core_protocol.poll_once().unwrap();
        peer.poll_once().unwrap();
        core_protocol.is_ready().unwrap() && peer.is_ready().unwrap()
    });
    let mut pool = StoragePoolV1::test_isolated();
    let core = LinuxCoreSessionV1::with_unlock_intent_handoff(
        core_protocol,
        pool.attach().unwrap(),
        registry.attach().unwrap(),
    )
    .unwrap();
    let client = LinuxRequestClientV1::new(peer, pool.attach().unwrap()).unwrap();
    (Fixture::from_parts(pool, core, client, 0), lane)
}

#[test]
fn contact_retirement_waits_for_both_real_output_lanes_and_keeps_guards_live() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for data in [false, true] {
        for revoke in [false, true] {
            let (_files, registry) = registry(&[0]);
            let (mut f, lane) = blocked(&registry, data);
            let p = prepare(&mut f, None);
            let filler = lane.fill();
            if data {
                // Data-lane ciphertext queued before invalidation cannot be retracted.
                // This synthetic response is never interpreted as a native result.
                let state = f.core.state.as_mut().unwrap();
                let deadline = state.check().unwrap() + CONTROL_NS;
                let output = state
                    .encode(
                        contract::response::UntrustedResponseV1::RequestRejected {
                            request_number: p.number + 1,
                            command: CommandKindV1::ExportDiagnostics,
                            refusal: RefusalV1::Busy,
                        },
                        BufferClassV1::Data,
                        deadline,
                        After::None,
                    )
                    .unwrap();
                state
                    .storage
                    .with_bytes(&output.bytes, |bytes| {
                        assert_eq!(
                            state
                                .protocol
                                .queue_retained_response(bytes, deadline)
                                .unwrap(),
                            ProtocolQueueResultV1::Queued
                        );
                        Ok(())
                    })
                    .unwrap();
            }
            f.core
                .begin_contact_output_retirement(&p.work, &p.backing)
                .unwrap();
            for _ in 0..16 {
                assert!(
                    !f.core
                        .poll_contact_output_retirement(&p.work, &p.backing)
                        .unwrap()
                );
                assert!(p.work.check_retired_output().is_err());
                assert!(p.reservation.is_current().unwrap());
            }
            if revoke {
                p.failed.set(true);
                assert!(
                    f.core
                        .poll_contact_output_retirement(&p.work, &p.backing)
                        .is_err()
                );
                assert!(f.core.is_closed());
            } else {
                lane.remove(filler);
                bounded(|| {
                    f.core
                        .poll_contact_output_retirement(&p.work, &p.backing)
                        .unwrap()
                });
                p.work.check_retired_output().unwrap();
                assert!(!p.reservation.is_current().unwrap());
            }
            f.core.close();
            drop((p, lane));
            f.finish();
        }
    }
}

#[test]
fn retained_comparison_reduction_requires_exact_retired_operation_and_retains_data_charge() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let mut a = Fixture::new(&registry, 0);
    let mut b = Fixture::new(&registry, 1);
    let mut p = prepare(&mut a, None);
    let q = prepare(&mut b, None);
    let reduce = |p: &Prepared, data: &CoreContactComparisonDataChargeV1, bytes| {
        p.backing
            .reduce_retained_comparison_backing(&p.work, &p.reservation, data, bytes)
    };
    let original = p.reservation.retained_backing_limit();
    let before = a.pool.test_usage();
    assert!(reduce(&p, &p.data, 64 * 1024).is_err());
    assert_eq!(a.pool.test_usage(), before);
    a.core
        .begin_contact_output_retirement(&p.work, &p.backing)
        .unwrap();
    drain(&mut a.core, &mut a.client, &p.work, &p.backing);
    p.work.begin_dispatch_attempt(&p.backing).unwrap();
    assert!(reduce(&p, &p.data, 64 * 1024).is_err());
    p.backing.retire_operation_backing(&p.work).unwrap();
    let before = a.pool.test_usage();
    assert!(reduce(&p, &q.data, 64 * 1024).is_err());
    for invalid in [0, 4095, original, usize::MAX] {
        assert!(reduce(&p, &p.data, invalid).is_err());
        assert_eq!(a.pool.test_usage(), before);
    }
    let remaining = p.work.remaining().unwrap();
    reduce(&p, &p.data, 64 * 1024).unwrap();
    let retained = 64 * 1024 + 512;
    assert_eq!(p.reservation.retained_backing_limit(), retained);
    assert_eq!(before.0 - a.pool.test_usage().0, original - retained);
    assert!(p.work.remaining().unwrap() <= remaining);
    let after = a.pool.test_usage();
    assert!(reduce(&p, &p.data, 32 * 1024).is_err());
    assert_eq!(a.pool.test_usage(), after);
    p.work.matches_comparison(&p.reservation).unwrap();
    a.intent.cancel();
    assert!(reduce(&p, &p.data, 16 * 1024).is_err());
    let Prepared {
        reservation,
        data,
        work,
        backing,
        failed,
        ..
    } = p;
    a.core.close();
    a.client.close();
    drop((reservation, work, backing, failed));
    let held = a.pool.test_usage().0;
    assert!(held >= retained);
    drop(data);
    assert_eq!(held - a.pool.test_usage().0, retained);
    drop(q);
    a.finish();
    b.finish();
}
