use super::*;
use crate::{LocalTlsIdentityV1, TlsPublicIdentityV1};
use rustix::pipe::{PipeFlags, pipe_with};
use std::{
    format,
    time::{Duration, Instant},
};

fn public(identity: &LocalTlsIdentityV1) -> TlsPublicIdentityV1 {
    let p = identity.public_identity();
    TlsPublicIdentityV1::new(p.root_der(), p.leaf_der()).unwrap()
}
fn pipes() -> (LinuxPipeDescriptorsV1, LinuxPipeDescriptorsV1) {
    let flags = PipeFlags::CLOEXEC | PipeFlags::NONBLOCK;
    let (bi, wo) = pipe_with(flags).unwrap();
    let (wi, bo) = pipe_with(flags).unwrap();
    let (bdi, wdo) = pipe_with(flags).unwrap();
    let (wdi, bdo) = pipe_with(flags).unwrap();
    (
        LinuxPipeDescriptorsV1::new(bi, bo, bdi, bdo).unwrap(),
        LinuxPipeDescriptorsV1::new(wi, wo, wdi, wdo).unwrap(),
    )
}
fn fresh() -> (
    LinuxContactConfirmationPipeOwnerV1,
    LinuxContactConfirmationPipeOwnerV1,
) {
    let b = LocalTlsIdentityV1::contact_confirmation_core().unwrap();
    let w = LocalTlsIdentityV1::contact_confirmation_prompt().unwrap();
    let bp = public(&b);
    let wp = public(&w);
    let (bpipes, wpipes) = pipes();
    (
        LinuxContactConfirmationPipeOwnerV1::core(
            b.bind_peer(wp).unwrap(),
            [1; 16],
            [2; 32],
            [3; 32],
            bpipes,
        )
        .unwrap(),
        LinuxContactConfirmationPipeOwnerV1::prompt(
            w.bind_peer(bp).unwrap(),
            [1; 16],
            [2; 32],
            [3; 32],
            wpipes,
        )
        .unwrap(),
    )
}
fn drive(b: &mut LinuxContactConfirmationPipeOwnerV1, w: &mut LinuxContactConfirmationPipeOwnerV1) {
    let start = Instant::now();
    for _ in 0..8192 {
        assert!(start.elapsed() < Duration::from_secs(3));
        b.poll_once().unwrap();
        w.poll_once().unwrap();
        if b.is_paired().unwrap()
            && w.is_paired().unwrap()
            && [TlsLaneV1::Control, TlsLaneV1::Data]
                .iter()
                .all(|lane| b.is_output_idle(*lane).unwrap() && w.is_output_idle(*lane).unwrap())
        {
            return;
        }
        std::thread::yield_now();
    }
    panic!("bounded contact-comparison transport did not drain");
}

#[test]
fn real_fifos_exchange_both_lanes_with_original_callback_fences() {
    let (mut b, mut w) = fresh();
    drive(&mut b, &mut w);
    for from_broker in [true, false] {
        let (sender, receiver) = if from_broker {
            (&mut b, &mut w)
        } else {
            (&mut w, &mut b)
        };
        sender.queue_control(b"public control fixture").unwrap();
        sender.queue_data(b"public data fixture").unwrap();
        drive(sender, receiver);
        for lane in [TlsLaneV1::Control, TlsLaneV1::Data] {
            let result = receiver
                .with_application(lane, |body, fence| {
                    fence.check_current()?;
                    assert!(body.starts_with(b"public "));
                    Ok(())
                })
                .unwrap();
            assert!(result.is_some());
        }
    }
    assert_eq!(
        format!("{b:?}"),
        "LinuxContactConfirmationPipeOwnerV1([redacted])"
    );
}

#[test]
fn confirmation_retirement_seals_input_and_preserves_exact_output_evidence() {
    let (mut broker, mut worker) = fresh();
    drive(&mut broker, &mut worker);
    broker
        .queue_control(b"public final acknowledgment")
        .unwrap();
    broker.begin_output_retirement().unwrap();
    for _ in 0..8192 {
        let drained = broker.poll_output_retirement().unwrap();
        worker.poll_once().unwrap();
        if drained {
            break;
        }
    }
    assert!(
        worker
            .with_application(TlsLaneV1::Control, |body, fence| {
                fence.check_current()?;
                assert_eq!(body, b"public final acknowledgment");
                Ok(())
            })
            .unwrap()
            .is_some()
    );
    worker.close();
    assert!(broker.poll_output_retirement().unwrap());
    assert!(broker.queue_data(b"late").is_err());
    assert!(broker.is_closed());
}

#[test]
fn confirmation_retirement_never_promotes_failed_write_or_original_expiry() {
    for expired in [false, true] {
        let (mut broker, mut worker) = fresh();
        drive(&mut broker, &mut worker);
        broker.queue_control(b"public pending output").unwrap();
        broker.begin_output_retirement().unwrap();
        if expired {
            broker.inner.state.as_mut().unwrap().control.queue[0].deadline = 0;
        } else {
            worker.close();
        }
        assert!(broker.poll_output_retirement().is_err());
        assert!(broker.is_closed());
    }
}

#[test]
fn each_handshake_or_queued_or_retained_input_deadline_is_terminal() {
    for stage in 0..4 {
        let (mut b, mut w) = fresh();
        if stage == 0 {
            b.inner.state.as_mut().unwrap().handshake_deadline = Some(0);
        } else {
            drive(&mut b, &mut w);
            if stage < 3 {
                b.queue_control(b"public age fixture").unwrap();
                b.queue_data(b"public age fixture").unwrap();
                let state = b.inner.state.as_mut().unwrap();
                if stage == 1 {
                    state.control.queue[0].deadline = 0;
                } else {
                    state.data.queue[0].deadline = 0;
                }
            } else {
                w.queue_data(b"public held fixture").unwrap();
                drive(&mut b, &mut w);
                b.inner.state.as_mut().unwrap().data.incoming_deadline = Some(0);
            }
        }
        assert!(b.poll_once().is_err());
        assert!(b.is_closed());
        assert!(
            b.with_application(TlsLaneV1::Data, |_, _| -> Result<(), _> {
                panic!("expired bytes released")
            })
            .is_err()
        );
    }
}

#[test]
fn callback_refusal_unwind_or_peer_loss_permanently_closes_both_lanes() {
    for mode in 0..3 {
        let (mut b, mut w) = fresh();
        drive(&mut b, &mut w);
        if mode < 2 {
            w.queue_control(b"public refusal fixture").unwrap();
            drive(&mut b, &mut w);
            if mode == 0 {
                assert!(
                    b.with_application(TlsLaneV1::Control, |_, _| Err::<(), _>(TlsChannelErrorV1))
                        .is_err()
                );
            } else {
                let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let _: Result<Option<()>, _> = b
                        .with_application(TlsLaneV1::Control, |_, _| {
                            panic!("public fixture unwind")
                        });
                }));
                assert!(caught.is_err());
            }
        } else {
            w.close();
            assert!(b.poll_once().is_err());
        }
        assert!(b.is_closed());
        assert!(b.queue_control(b"later").is_err());
    }
}

#[test]
fn bounded_data_backpressure_keeps_control_capacity_independent() {
    let (mut b, mut w) = fresh();
    drive(&mut b, &mut w);
    assert_eq!(b.queue_data(b"public data"), Ok(TlsQueueResultV1::Queued));
    assert_eq!(
        b.queue_data(b"public second data"),
        Ok(TlsQueueResultV1::Backpressure)
    );
    for _ in 0..3 {
        assert_eq!(
            b.queue_control(b"public control"),
            Ok(TlsQueueResultV1::Queued)
        );
    }
    assert_eq!(
        b.queue_control(b"public full control"),
        Ok(TlsQueueResultV1::Backpressure)
    );
    assert_eq!(
        b.queue_reserved_control(b"public reserved control"),
        Ok(TlsQueueResultV1::Queued)
    );
    assert_eq!(
        b.queue_reserved_control(b"public second reserve"),
        Err(TlsChannelErrorV1)
    );
    assert!(b.is_closed());
}
