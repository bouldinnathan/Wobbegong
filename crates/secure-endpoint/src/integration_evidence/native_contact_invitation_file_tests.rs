// Real signatures/history; controlled queue, not native custody or GUI acceptance.
use super::*;
use crate::integration_evidence::{
    ClientContactCandidateV1,
    tests::{identity_fixture, signing},
};
use ed25519_dalek::Signer;
use wobbegong_secure_identity::{
    DeviceBoundManifestV1, InviteDirectionV1, expiring_contact_invite_statement_v1,
};
use wobbegong_secure_identity_wire::device_bound::encode_identity_history_v2;

type FileRead =
    Pin<Box<dyn Future<Output = Result<zeroize::Zeroizing<Vec<u8>>, NativeLifecycleErrorV1>>>>;

#[tokio::test(flavor = "current_thread")]
async fn invitation_history_dispatch_preserves_both_native_roles_and_locked_refusal() {
    let mut first = Session::first();
    let mut recovered = Session::recovered();
    assert!(matches!(
        first.execute(Command::History).await,
        Err(NativeLifecycleErrorV1::Session(_))
    ));
    assert!(matches!(
        recovered.execute(Command::History).await,
        Err(NativeLifecycleErrorV1::RecoveredSession(_))
    ));
    assert!(matches!(first, Session::First(_)));
    assert!(matches!(recovered, Session::Recovered(_)));
    first.assert_cleared();
    recovered.assert_cleared();
}

fn pending(read: &mut FileRead) {
    assert!(
        read.as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
}
fn invite_response(h: &mut Manual, wrong: bool) -> Instant {
    let queued = h.receiver.try_recv().unwrap();
    let Command::IssueContactInvite(request) = queued.command else {
        panic!("fixed invite command required")
    };
    let peer = identity_fixture(61, 62, 63, 71, [81; 32]);
    let root = peer.manifest.identity_root();
    let direction = if wrong {
        if request.direction() == InviteDirectionV1::Offer {
            InviteDirectionV1::Response
        } else {
            InviteDirectionV1::Offer
        }
    } else {
        request.direction()
    };
    let expiry = request.expiry_bucket().get();
    let statement =
        expiring_contact_invite_statement_v1(root, [0x71; 32], expiry, direction).unwrap();
    let invite = ExpiringContactInviteV1::from_signed_parts(
        root,
        [0x71; 32],
        expiry,
        direction,
        signing(61).sign(&statement).to_bytes(),
    )
    .unwrap();
    assert!(
        queued
            .reply
            .send(Ok(Response::ContactInvite(Box::new(invite))))
            .is_ok()
    );
    queued.deadline
}
fn history_response(h: &mut Manual, deadline: Instant, wrong_root: bool) {
    let queued = h.receiver.try_recv().unwrap();
    assert!(matches!(queued.command, Command::History));
    assert_eq!(queued.deadline, deadline);
    assert_eq!((queued.revision, queued.epoch), (3, 7));
    let peer = identity_fixture(if wrong_root { 91 } else { 61 }, 62, 63, 71, [81; 32]);
    let history = encode_identity_history_v2(
        &DeviceBoundManifestV1::from_genesis(&peer.manifest).unwrap(),
        &[],
    )
    .unwrap();
    assert!(
        queued
            .reply
            .send(Ok(Response::History(Box::new(history))))
            .is_ok()
    );
}

async fn retained_file(h: &mut Manual) -> NativeContactInvitationFileV1 {
    let mut work = Box::pin(
        h.owner()
            .prepare_contact_invitation_file_v1(InviteDirectionV1::Offer),
    );
    assert!(
        work.as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    let deadline = invite_response(h, false);
    assert!(
        work.as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    history_response(h, deadline, false);
    work.await.unwrap()
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn retained_invitation_refuses_source_epoch_deadline_and_owner_loss() {
    for loss in 0..4 {
        let local = LocalSet::new();
        let mut h = Manual::new(&local);
        let mut file = retained_file(&mut h).await;
        assert!(
            file.with_bytes(|bytes| bytes.starts_with(b"WBG-INVITE\0\x01"))
                .unwrap()
        );
        match loss {
            0 => {
                h.observer
                    .as_ref()
                    .unwrap()
                    .observe(NativeLifecycleObservationV1::SessionLocked);
            }
            1 => {
                h.status
                    .as_ref()
                    .unwrap()
                    .send_modify(|status| status.epoch += 1);
            }
            2 => tokio::time::advance(OPERATION_TIMEOUT).await,
            _ => {
                drop(h.owner.take());
            }
        }
        for _ in 0..2 {
            assert!(
                file.with_bytes(|_| panic!("stale bytes reached consumer"))
                    .is_err()
            );
            assert!(file.check().is_err());
        }
        h.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn retained_invitation_checks_after_callback_and_caught_unwind() {
    for panic_callback in [false, true] {
        let local = LocalSet::new();
        let mut h = Manual::new(&local);
        let mut file = retained_file(&mut h).await;
        if panic_callback {
            assert!(
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let _ = file.with_bytes::<()>(|_| panic!("private test callback"));
                }))
                .is_err()
            );
        } else {
            assert!(
                file.with_bytes(|_| {
                    h.observer
                        .as_ref()
                        .unwrap()
                        .observe(NativeLifecycleObservationV1::SessionLocked);
                })
                .is_err()
            );
        }
        assert!(file.check().is_err());
        assert!(
            file.with_bytes(|_| panic!("failed callback renewed export"))
                .is_err()
        );
        h.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn invitation_file_joins_real_signed_inputs_under_one_original_deadline() {
    for direction in [InviteDirectionV1::Offer, InviteDirectionV1::Response] {
        let local = LocalSet::new();
        let mut h = Manual::new(&local);
        let idle = h.owner().status.borrow().idle_deadline;
        let mut read: FileRead =
            Box::pin(h.owner().issue_fresh_contact_invitation_file_v1(direction));
        pending(&mut read);
        let deadline = invite_response(&mut h, false);
        pending(&mut read);
        history_response(&mut h, deadline, false);
        let bytes = read.await.unwrap();
        assert_eq!(&bytes[..12], b"WBG-INVITE\0\x01");
        let invite_len =
            usize::try_from(u32::from_be_bytes(bytes[12..16].try_into().unwrap())).unwrap();
        let history_len =
            usize::try_from(u32::from_be_bytes(bytes[16..20].try_into().unwrap())).unwrap();
        assert_eq!(bytes.len(), 20 + invite_len + history_len);
        let candidate = ClientContactCandidateV1::from_canonical(
            &bytes[20..20 + invite_len],
            &bytes[20 + invite_len..],
        )
        .unwrap();
        assert_eq!(
            candidate.identity_root(),
            identity_fixture(61, 62, 63, 71, [81; 32])
                .manifest
                .identity_root()
        );
        assert!(candidate.check_context(direction, 1).is_ok());
        assert_eq!(h.owner().status.borrow().idle_deadline, idle);
        h.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn invitation_file_refuses_source_loss_before_first_poll_between_reads_and_buffered_reply() {
    for stage in 0..3 {
        let local = LocalSet::new();
        let mut h = Manual::new(&local);
        let mut read: FileRead = Box::pin(
            h.owner()
                .issue_fresh_contact_invitation_file_v1(InviteDirectionV1::Offer),
        );
        if stage > 0 {
            pending(&mut read);
            let deadline = invite_response(&mut h, false);
            if stage == 2 {
                pending(&mut read);
                history_response(&mut h, deadline, false);
            }
        }
        h.status
            .as_ref()
            .unwrap()
            .send_modify(|status| status.epoch += 1);
        assert!(read.await.is_err());
        assert!(matches!(
            h.receiver.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        h.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn invitation_file_rejects_wrong_signed_direction_and_history_root() {
    for wrong_direction in [false, true] {
        let local = LocalSet::new();
        let mut h = Manual::new(&local);
        let mut read: FileRead = Box::pin(
            h.owner()
                .issue_fresh_contact_invitation_file_v1(InviteDirectionV1::Offer),
        );
        pending(&mut read);
        let deadline = invite_response(&mut h, wrong_direction);
        pending(&mut read);
        history_response(&mut h, deadline, !wrong_direction);
        assert!(read.await.is_err());
        h.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn invitation_file_drop_and_expiry_do_not_restart_or_hold_controller() {
    let local = LocalSet::new();
    let mut h = Manual::new(&local);
    drop(
        h.owner()
            .issue_fresh_contact_invitation_file_v1(InviteDirectionV1::Offer),
    );
    assert!(matches!(
        h.receiver.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    let read = h
        .owner()
        .issue_fresh_contact_invitation_file_v1(InviteDirectionV1::Offer);
    assert!(std::mem::size_of_val(&read) < 16 * 1024);
    tokio::time::advance(Duration::from_secs(20)).await;
    assert!(read.await.is_err());
    assert!(matches!(
        h.receiver.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    h.finish(&local).await;

    let mut h = Manual::new(&local);
    let mut read: FileRead = Box::pin(
        h.owner()
            .issue_fresh_contact_invitation_file_v1(InviteDirectionV1::Offer),
    );
    pending(&mut read);
    let request = h.receiver.try_recv().unwrap();
    assert!(!request.reply.is_closed());
    drop(read);
    assert!(request.reply.is_closed());
    drop(request);
    assert!(matches!(
        h.receiver.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    let read = h
        .owner()
        .issue_fresh_contact_invitation_file_v1(InviteDirectionV1::Offer);
    drop(h.owner.take());
    assert!(read.await.is_err());
    h.finish(&local).await;
}
