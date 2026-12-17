//! Actual own-build child cleanup with unavailable or refused send history.
use super::{
    AsFd, BOOTSTRAP_LIMIT, CORE_TEST_LOCK, CommandKindV1, Instant, LinuxClientAttachmentV1,
    LinuxClientExecutableV1, LinuxProtocolOwnerV1, LinuxRequestClientV1, LocalTlsIdentityV1,
    PeerRequestEventV1, ProtocolQueueResultV1, RUN_LIMIT, RefusalV1, Result, StoragePoolV1,
    UntrustedCommandV1, UntrustedRequestV1, adopt, assert_attachment_fenced_and_reaped,
    checked_peer_entry, credentials, getpid, getppid, launch_staged, live, next_event,
    opened_build, parse_public, pause, public_packet, reach_encrypted, receive_packet,
    renderer_attachment, send_packet,
};
use wobbegong_secure_client_session::CoreClosureNoticeV1;

#[cfg_attr(test, allow(dead_code))]
pub(crate) fn peer_entry() -> Result<()> {
    checked_peer_entry(refused_send_worker)
}

#[cfg_attr(test, allow(dead_code))]
pub(crate) fn desktop_peer_entry() -> Result<()> {
    super::checked_desktop_peer_entry(refused_send_worker)
}

fn refused_send_worker() -> Result<()> {
    use contract::command::{ReferenceKindV1, UntrustedReferenceV1};
    let stdin = std::io::stdin();
    let (bytes, fds) = receive_packet(stdin.as_fd(), credentials(getppid().ok_or(())?), 4)?;
    let (attachment, peer) = parse_public(&bytes, 1)?;
    let pipes = adopt(fds)?;
    let identity = LocalTlsIdentityV1::gui().map_err(|_| ())?;
    send_packet(
        stdin.as_fd(),
        &public_packet(2, attachment, identity.public_identity()),
        &[],
    )?;
    let mut protocol =
        LinuxProtocolOwnerV1::gui(identity.bind_peer(peer).map_err(|_| ())?, attachment, pipes)
            .map_err(|_| ())?;
    let began = Instant::now();
    while !protocol.is_ready().map_err(|_| ())? {
        live(began, BOOTSTRAP_LIMIT)?;
        protocol.poll_once().map_err(|_| ())?;
        pause();
    }
    let mut pool = StoragePoolV1::new().map_err(|_| ())?;
    let mut client =
        LinuxRequestClientV1::new(protocol, pool.attach().map_err(|_| ())?).map_err(|_| ())?;
    let draft = [7; 16];
    let request = UntrustedRequestV1::new(
        &attachment,
        1,
        UntrustedCommandV1::SendDm {
            draft: UntrustedReferenceV1::new(ReferenceKindV1::Draft, &draft).map_err(|_| ())?,
        },
    )
    .map_err(|_| ())?;
    if client.queue_command(&request).map_err(|_| ())? != ProtocolQueueResultV1::Queued
        || !matches!(
            next_event(&mut client)?,
            PeerRequestEventV1::Rejected {
                request_number: 1,
                command: CommandKindV1::SendDm,
                refusal: RefusalV1::Unavailable,
            }
        )
    {
        return Err(());
    }
    // Fixed fixture rendezvous only after the exact rejection was consumed.
    // The parent observes STOP without consuming an exit or replacing reaping.
    rustix::process::kill_process(getpid(), rustix::process::Signal::STOP).map_err(|_| ())?;
    Err(())
}

#[test]
fn closure_notice_send_refusal_survives_stop_and_encrypted_storage_loss() {
    use rustix::process::{Signal, WaitId, WaitIdOptions, waitid};
    let _serial = CORE_TEST_LOCK.lock().unwrap();
    for storage_loss in [false, true] {
        let path = env!("CARGO_BIN_EXE_wobbegong-closure-notice-peer-fixture");
        let (source, digest) = opened_build(path).unwrap();
        let executable =
            LinuxClientExecutableV1::stage_authorized_local_build(source, digest).unwrap();
        let child = launch_staged(executable).unwrap();
        let mut pool = StoragePoolV1::new().unwrap();
        let mut attachment = LinuxClientAttachmentV1::start(child, pool.attach().unwrap());
        let (_, pidfd) = attachment.process_observation().unwrap();
        let began = Instant::now();
        loop {
            live(began, RUN_LIMIT).expect("send-refusal child rendezvous deadline");
            attachment.poll_once().unwrap();
            if let Some(status) = waitid(
                WaitId::PidFd(pidfd.as_fd()),
                WaitIdOptions::STOPPED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
            )
            .unwrap()
            {
                assert_eq!(status.stopping_signal(), Some(Signal::STOP.as_raw()));
                break;
            }
            pause();
        }
        assert_eq!(attachment.closure_notice(), None);
        if storage_loss {
            pool.close();
            assert!(attachment.poll_once().is_err());
        } else {
            attachment.request_stop();
        }
        for _ in 0..2 {
            assert_attachment_fenced_and_reaped(&mut attachment);
            assert_eq!(
                attachment.closure_notice(),
                Some(CoreClosureNoticeV1::SendRefused)
            );
            attachment.request_stop();
        }
    }
}

#[test]
fn closure_notice_early_stop_is_unavailable_and_survives_repeated_shutdown() {
    let _serial = CORE_TEST_LOCK.lock().unwrap();
    let (_pool, mut attachment) = renderer_attachment();
    assert_eq!(attachment.closure_notice(), None);
    attachment.request_stop();
    for _ in 0..2 {
        assert_attachment_fenced_and_reaped(&mut attachment);
        assert_eq!(
            attachment.closure_notice(),
            Some(CoreClosureNoticeV1::Unavailable)
        );
        attachment.request_stop();
    }
}

#[test]
fn closure_notice_encrypted_storage_loss_stays_unavailable_after_child_reaping() {
    let _serial = CORE_TEST_LOCK.lock().unwrap();
    let (mut pool, mut attachment) = renderer_attachment();
    reach_encrypted(&mut attachment);
    assert_eq!(attachment.closure_notice(), None);
    pool.close();
    assert!(attachment.poll_once().is_err());
    for _ in 0..2 {
        assert_attachment_fenced_and_reaped(&mut attachment);
        assert_eq!(
            attachment.closure_notice(),
            Some(CoreClosureNoticeV1::Unavailable)
        );
        attachment.request_stop();
    }
}
