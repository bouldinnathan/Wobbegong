// Controlled native replies; actual local clock sampling, no native custody proof.
use super::*;
use crate::integration_evidence::tests::{identity_fixture, signing};
use ed25519_dalek::Signer;
use wobbegong_secure_identity::{InviteDirectionV1, expiring_contact_invite_statement_v1};

type Invite =
    Pin<Box<dyn Future<Output = Result<ExpiringContactInviteV1, NativeLifecycleErrorV1>>>>;
fn begin(harness: &Manual) -> Invite {
    Box::pin(
        harness
            .owner()
            .issue_fresh_contact_invite_v1(InviteDirectionV1::Offer),
    )
}
fn poll(invite: &mut Invite) -> Poll<Result<ExpiringContactInviteV1, NativeLifecycleErrorV1>> {
    invite
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
}
fn respond(harness: &mut Manual, original: Instant, mismatch: u8) -> ContactInviteRequestV1 {
    let request = harness.receiver.try_recv().unwrap();
    let Command::IssueContactInvite(q) = request.command else {
        panic!("wrong fixed invite command");
    };
    assert_eq!((request.revision, request.epoch), (3, 7));
    assert_eq!(request.deadline, original);
    assert!(q.current_bucket().get() > 800);
    assert_eq!(q.expiry_bucket().get() - q.current_bucket().get(), 12);
    if mismatch == 4 {
        assert!(request.reply.send(Ok(Response::Done)).is_ok());
        return q;
    }
    let direction = if mismatch == 1 {
        InviteDirectionV1::Response
    } else {
        q.direction()
    };
    let expiry = q.expiry_bucket().get() + u64::from(mismatch == 2);
    let root = identity_fixture(61, 62, 63, 71, [81; 32])
        .manifest
        .identity_root();
    let statement =
        expiring_contact_invite_statement_v1(root, [0x71; 32], expiry, direction).unwrap();
    let signature = if mismatch == 3 {
        [7; 64]
    } else {
        signing(61).sign(&statement).to_bytes()
    };
    let value =
        ExpiringContactInviteV1::from_signed_parts(root, [0x71; 32], expiry, direction, signature)
            .unwrap();
    assert!(
        request
            .reply
            .send(Ok(Response::ContactInvite(Box::new(value))))
            .is_ok()
    );
    q
}
fn lose(harness: &mut Manual, loss: u8) {
    match loss {
        0 => drop(harness.owner.take()),
        1 => drop(harness.observer.take()),
        2 => drop(harness.status.take()),
        3 => {
            let observer = harness.observer.as_ref().unwrap();
            observer.observe(NativeLifecycleObservationV1::SessionLocked);
            observer.observe(NativeLifecycleObservationV1::Active);
        }
        4 => harness
            .status
            .as_ref()
            .unwrap()
            .send_modify(|s| s.epoch += 1),
        5 => harness
            .status
            .as_ref()
            .unwrap()
            .send_modify(|s| s.revision += 1),
        6 => harness
            .status
            .as_ref()
            .unwrap()
            .send_modify(|s| s.idle_deadline = Some(Instant::now())),
        7 => harness
            .status
            .as_ref()
            .unwrap()
            .send_modify(|s| s.state = FirstDeviceUnlockStateV1::Locked),
        _ => unreachable!(),
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_contact_time_issuance_preserves_original_deadline_and_idle_without_controller_borrow()
 {
    let local = LocalSet::new();
    let mut harness = Manual::new(&local);
    let before = *harness.owner().status.borrow();
    let deadline = Instant::now() + OPERATION_TIMEOUT;
    let mut invite = begin(&harness);
    tokio::time::advance(Duration::from_secs(3)).await;
    assert!(poll(&mut invite).is_pending());
    let request = respond(&mut harness, deadline, 0);
    let Poll::Ready(Ok(value)) = poll(&mut invite) else {
        panic!("missing fresh signed reply");
    };
    assert_eq!(value.expiry_bucket(), request.expiry_bucket().get());
    assert_eq!(value.direction(), request.direction());
    value.check_signature().unwrap();
    let after = *harness.owner().status.borrow();
    assert_eq!(
        (before.revision, before.epoch, before.idle_deadline),
        (after.revision, after.epoch, after.idle_deadline)
    );
    drop(invite);
    harness.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_contact_time_issuance_rejects_lost_original_owner_before_enqueue_and_buffered_use()
{
    for phase in 0..3 {
        for loss in 0..8 {
            let local = LocalSet::new();
            let mut harness = Manual::new(&local);
            let deadline = Instant::now() + OPERATION_TIMEOUT;
            let mut invite = begin(&harness);
            if phase > 0 {
                assert!(poll(&mut invite).is_pending());
            }
            if phase == 2 {
                respond(&mut harness, deadline, 0);
            }
            lose(&mut harness, loss);
            assert!(
                matches!(poll(&mut invite), Poll::Ready(Err(_))),
                "phase={phase}, loss={loss}"
            );
            if phase == 1 {
                assert!(harness.receiver.try_recv().unwrap().reply.is_closed());
            }
            assert!(matches!(
                harness.receiver.try_recv(),
                Err(mpsc::error::TryRecvError::Empty | mpsc::error::TryRecvError::Disconnected)
            ));
            drop(invite);
            harness.finish(&local).await;
        }
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_contact_time_issuance_delayed_pending_and_buffered_results_do_not_renew_time() {
    for phase in 0..3 {
        let local = LocalSet::new();
        let mut harness = Manual::new(&local);
        let deadline = Instant::now() + OPERATION_TIMEOUT;
        harness
            .status
            .as_ref()
            .unwrap()
            .send_modify(|s| s.idle_deadline = None);
        let mut invite = begin(&harness);
        if phase > 0 {
            assert!(poll(&mut invite).is_pending());
        }
        if phase == 2 {
            respond(&mut harness, deadline, 0);
        }
        tokio::time::advance(OPERATION_TIMEOUT).await;
        assert!(matches!(poll(&mut invite), Poll::Ready(Err(_))));
        if phase == 1 {
            let request = harness.receiver.try_recv().unwrap();
            assert!(request.reply.is_closed());
        }
        drop(invite);
        harness.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_contact_time_issuance_rejects_wrong_direction_expiry_signature_and_response_family()
{
    for mismatch in 1..=4 {
        let local = LocalSet::new();
        let mut harness = Manual::new(&local);
        let deadline = Instant::now() + OPERATION_TIMEOUT;
        let mut invite = begin(&harness);
        assert!(poll(&mut invite).is_pending());
        respond(&mut harness, deadline, mismatch);
        assert!(matches!(
            poll(&mut invite),
            Poll::Ready(Err(NativeLifecycleErrorV1::Interrupted))
        ));
        drop(invite);
        harness.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_contact_time_issuance_cancellation_closes_only_its_exact_native_reply() {
    let local = LocalSet::new();
    let mut harness = Manual::new(&local);
    let mut first = begin(&harness);
    assert!(poll(&mut first).is_pending());
    let mut second = begin(&harness);
    assert!(matches!(
        poll(&mut second),
        Poll::Ready(Err(NativeLifecycleErrorV1::Busy))
    ));
    let request = harness.receiver.try_recv().unwrap();
    assert!(!request.reply.is_closed());
    drop(first);
    assert!(request.reply.is_closed());
    assert!(matches!(request.command, Command::IssueContactInvite(_)));
    drop((request, second));
    harness.finish(&local).await;
}
