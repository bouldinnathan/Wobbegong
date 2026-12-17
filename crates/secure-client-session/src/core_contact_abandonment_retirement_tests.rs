//! Encrypted core retirement with synthetic native guards; never consent or writes.
#[path = "core_contact_abandonment_outcome_tests.rs"]
mod outcome_tests;
use super::*;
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

// Test-only descriptor aliases inject and remove exact filler bytes before the
// peer may read. No production descriptor ownership or protocol is changed.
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
                _ => panic!("fixture pipe fill failed"),
            }
        }
        assert!(total > 0);
        total
    }
    fn remove_filler(&self, mut bytes: usize) {
        let mut buffer = [0; 4096];
        while bytes != 0 {
            let limit = bytes.min(buffer.len());
            let n = read(&self.reader, &mut buffer[..limit]).unwrap();
            assert!(n > 0);
            assert!(buffer[..n].iter().all(|b| *b == 0xa7));
            bytes -= n;
        }
    }
}
fn blocked_fixture(registry: &NativeProfileRegistryV1, data: bool) -> (Fixture, BlockedLane) {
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
    let mut core = LinuxCoreSessionV1::with_unlock_intent_handoff(
        core_protocol,
        pool.attach().unwrap(),
        registry.attach().unwrap(),
    )
    .unwrap();
    let mut client = LinuxRequestClientV1::new(peer, pool.attach().unwrap()).unwrap();
    let selected = select_index(&mut core, &mut client, 0);
    let (intent, catalogue) =
        crate::core_session::profile_tests::unlock_intent_tests::catalogue_requests::install(
            &mut core,
            &mut client,
            &selected,
        );
    let intake = core.install_contact_journal_handoff(&catalogue).unwrap();
    (
        Fixture {
            pool,
            core,
            client,
            intake,
            intent,
            catalogue,
            selected,
        },
        lane,
    )
}

fn queue_synthetic_data(f: &mut Fixture) {
    let state = f.core.state.as_mut().unwrap();
    let deadline = state.check().unwrap() + CONTROL_NS;
    let output = state
        .encode(
            contract::response::UntrustedResponseV1::RequestRejected {
                request_number: 7,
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

fn prepared(
    f: &mut Fixture,
    lifetime: Option<u64>,
) -> (
    Prepared,
    CoreContactAbandonmentConfirmationHandoffV1,
    CoreContactAbandonmentConfirmationWorkV1,
    Rc<Cell<bool>>,
) {
    let p = Prepared::new(f, true);
    let mut intake = install(f, &p);
    let failed = Rc::new(Cell::new(false));
    p.stage(f, &failed);
    preview_ready(f);
    preview_delivered(f, &p);
    accept(f, &p.name);
    if let Some(lifetime) = lifetime {
        let state = f.core.state.as_mut().unwrap();
        let index = state.index(6).unwrap();
        state.requests[index].as_mut().unwrap().work_deadline = state.check().unwrap() + lifetime;
    }
    let work = take(f, &mut intake);
    (p, intake, work, failed)
}

fn drain(f: &mut Fixture, work: &CoreContactAbandonmentConfirmationWorkV1) {
    let mut invalidated = false;
    let mut drained = false;
    bounded(|| {
        drained |= f.core.poll_abandonment_output_retirement(work).unwrap();
        if let Some(event) = f.client.with_next_event(|event| event).unwrap() {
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
fn abandonment_retirement_drains_then_consumes_old_names_without_renewal_or_effect() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, 0);
    let (p, intake, mut work, failed) = prepared(&mut f, None);
    let backing = work.reserve_authentication_backing().unwrap();
    let earlier = work.remaining().unwrap();
    assert!(work.check_retired_output().is_err());
    f.core.begin_abandonment_output_retirement(&work).unwrap();
    assert!(work.check_retired_output().is_err());
    assert!(p.resources.is_core_current().unwrap());
    assert!(p.source.reservation.is_core_current().unwrap());
    assert_eq!(f.core.state.as_ref().unwrap().journal_reference_count(), 0);
    drain(&mut f, &work);
    work.check_retired_output().unwrap();
    work.check_completed_unlock(&f.intent).unwrap();
    backing.check_work(&work).unwrap();
    assert!(work.remaining().unwrap() <= earlier);
    assert!(!p.resources.is_core_current().unwrap());
    assert!(!p.source.reservation.is_core_current().unwrap());
    assert!(p.resources.with_preview_references(|_, _| ()).is_err());
    assert!(
        p.source
            .reservation
            .with_reserved_references(|_, _| ())
            .is_err()
    );
    drop(p);
    failed.set(true); // Old guards were destroyed only after the actual drain.
    work.check_retired_output().unwrap();
    queue(
        &mut f.core,
        &mut f.client,
        &request(7, UntrustedCommandV1::ExportDiagnostics),
    );
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Rejected {
            request_number: 7,
            refusal: RefusalV1::Busy,
            ..
        }
    ));
    work.refuse_unavailable().unwrap();
    terminal(&mut f, RefusalV1::Unavailable);
    assert!(
        f.core
            .state
            .as_ref()
            .unwrap()
            .abandonment_output_retirement
            .is_none()
    );
    // This closed operation cannot resurrect old names; a new native enumeration
    // would need a newly installed intake under the still-original completed unlock.
    let next = f
        .core
        .install_contact_journal_handoff(&f.catalogue)
        .unwrap();
    assert!(next.is_current().unwrap());
    f.core.close();
    drop((backing, work, intake, next));
    f.finish();
}

#[test]
fn abandonment_retirement_refuses_foreign_equal_numbered_core() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let mut a = Fixture::new(&registry, 0);
    let mut b = Fixture::new(&registry, 1);
    let (p, intake, work, _) = prepared(&mut a, None);
    let (q, other_intake, other_work, _) = prepared(&mut b, None);
    let backing = work.reserve_authentication_backing().unwrap();
    let other_backing = other_work.reserve_authentication_backing().unwrap();
    assert!(b.core.begin_abandonment_output_retirement(&work).is_err());
    assert!(b.core.is_closed());
    work.check_current().unwrap();
    assert!(work.check_retired_output().is_err());
    assert!(p.resources.is_core_current().unwrap());
    a.core.close();
    drop((
        backing,
        other_backing,
        work,
        other_work,
        intake,
        other_intake,
        p,
        q,
    ));
    a.finish();
    b.finish();
}

#[test]
fn abandonment_retirement_requires_reserved_once_unattempted_live_work() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for case in 0..4 {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, 0);
        let (p, intake, mut work, _) = prepared(&mut f, None);
        let backing = (case != 0).then(|| work.reserve_authentication_backing().unwrap());
        match case {
            0 => (),
            1 => f.core.begin_abandonment_output_retirement(&work).unwrap(),
            2 => work
                .begin_dispatch_attempt(backing.as_ref().unwrap())
                .unwrap(),
            3 => work.refuse_unavailable().unwrap(),
            _ => unreachable!(),
        }
        assert!(f.core.begin_abandonment_output_retirement(&work).is_err());
        assert!(f.core.is_closed());
        assert!(work.check_retired_output().is_err());
        drop((backing, work, intake, p));
        f.finish();
    }
}

#[test]
fn abandonment_retirement_never_detaches_failed_original_guards_before_drain() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for loss in 0..4 {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, 0);
        let (p, intake, work, failed) = prepared(&mut f, None);
        let backing = work.reserve_authentication_backing().unwrap();
        f.core.begin_abandonment_output_retirement(&work).unwrap();
        match loss {
            0 => failed.set(true),
            1 => f.intent.cancel(),
            2 => f.pool.close(),
            3 => f.core.close(),
            _ => unreachable!(),
        }
        assert!(f.core.poll_abandonment_output_retirement(&work).is_err());
        assert!(f.core.is_closed());
        assert!(work.check_retired_output().is_err());
        drop((backing, work, intake, p));
        f.finish();
    }
}

#[test]
fn abandonment_retirement_preserves_original_expiry_before_and_after_drain() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for complete in [false, true] {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, 0);
        let (p, intake, mut work, _) = prepared(&mut f, Some(300_000_000));
        let backing = work.reserve_authentication_backing().unwrap();
        f.core.begin_abandonment_output_retirement(&work).unwrap();
        if complete {
            drain(&mut f, &work);
            work.check_retired_output().unwrap();
        }
        let remaining = work.remaining().unwrap();
        assert!(remaining <= Duration::from_millis(300));
        std::thread::sleep(remaining + Duration::from_millis(5));
        assert!(work.check_current().is_err());
        assert!(work.check_retired_output().is_err());
        assert!(backing.check_work(&work).is_err());
        assert!(work.begin_dispatch_attempt(&backing).is_err());
        f.core.close();
        drop((backing, work, intake, p));
        f.finish();
    }
}

#[test]
fn abandonment_retirement_output_exhaustion_closes_without_private_transfer() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, 0);
    let (p, intake, work, _) = prepared(&mut f, None);
    let backing = work.reserve_authentication_backing().unwrap();
    let state = f.core.state.as_mut().unwrap();
    let deadline = state.check().unwrap() + CONTROL_NS;
    let held = state
        .encode(
            contract::response::UntrustedResponseV1::Invalidation {
                projection_generation: state.generation + 1,
                state: state.completed_lifecycle(),
                terminal: false,
            },
            BufferClassV1::Invalidation,
            deadline,
            After::None,
        )
        .unwrap();
    work.check_current().unwrap();
    assert!(f.core.begin_abandonment_output_retirement(&work).is_err());
    assert!(f.core.is_closed());
    assert!(work.check_retired_output().is_err());
    drop((held, backing, work, intake, p));
    f.finish();
}

#[test]
fn abandonment_retirement_waits_for_each_real_encrypted_output_lane() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for data in [false, true] {
        for revoke in [false, true] {
            let (_files, registry) = registry(&[0]);
            let (mut f, lane) = blocked_fixture(&registry, data);
            let (p, intake, work, failed) = prepared(&mut f, None);
            let backing = work.reserve_authentication_backing().unwrap();
            let filler = lane.fill();
            if data {
                // Canonical synthetic queued data, never a native result; the
                // client is closed without interpreting this injected response.
                queue_synthetic_data(&mut f);
            }
            f.core.begin_abandonment_output_retirement(&work).unwrap();
            for _ in 0..16 {
                assert!(!f.core.poll_abandonment_output_retirement(&work).unwrap());
                assert!(work.check_retired_output().is_err());
                assert!(p.resources.is_core_current().unwrap());
                assert!(p.source.reservation.is_core_current().unwrap());
            }
            if revoke {
                failed.set(true);
                assert!(f.core.poll_abandonment_output_retirement(&work).is_err());
                assert!(f.core.is_closed());
                assert!(work.check_retired_output().is_err());
            } else {
                lane.remove_filler(filler);
                bounded(|| f.core.poll_abandonment_output_retirement(&work).unwrap());
                work.check_retired_output().unwrap();
                assert!(!p.resources.is_core_current().unwrap());
                assert!(!p.source.reservation.is_core_current().unwrap());
                f.core.close();
            }
            drop((lane, backing, work, intake, p));
            f.finish();
        }
    }
}
