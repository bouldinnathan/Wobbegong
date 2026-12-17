use super::*;
use channel::LocalTlsIdentityV1;
use rustix::{
    fd::{AsFd, BorrowedFd, OwnedFd},
    net::{
        AddressFamily, SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketFlags,
        SocketType, UCred, sendmsg, socketpair,
    },
    pipe::{PipeFlags, pipe_with},
    process::{getgid, getpid, getuid},
};
use std::{format, io::IoSlice, mem::MaybeUninit, string::ToString, vec};

fn identity() -> LocalTlsIdentityV1 {
    LocalTlsIdentityV1::core().unwrap()
}

fn reply(attachment: [u8; 16]) -> Vec<u8> {
    let owner = identity();
    let public = owner.public_identity();
    let mut bytes = public_packet(attachment, public).unwrap();
    bytes[DOMAIN.len()] = 2;
    bytes
}

fn credentials() -> UCred {
    UCred {
        pid: getpid(),
        uid: getuid(),
        gid: getgid(),
    }
}

fn send_reply(socket: BorrowedFd<'_>, bytes: &[u8], fds: &[BorrowedFd<'_>]) {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(8))];
    let mut ancillary = SendAncillaryBuffer::new(&mut space);
    if !fds.is_empty() {
        assert!(ancillary.push(SendAncillaryMessage::ScmRights(fds)));
    }
    let sent = sendmsg(
        socket,
        &[IoSlice::new(bytes)],
        &mut ancillary,
        SendFlags::NOSIGNAL | SendFlags::DONTWAIT,
    )
    .unwrap();
    assert_eq!(sent, bytes.len());
}

#[test]
fn public_bootstrap_round_trip_and_content_free_error() {
    let attachment = [0x41; 16];
    let owner = identity();
    let public = owner.public_identity();
    let bytes = public_packet(attachment, public).unwrap();
    let mut parsed = bytes.clone();
    parsed[DOMAIN.len()] = 2;
    assert_eq!(
        parse_reply(&parsed, attachment).unwrap().root_der(),
        public.root_der()
    );
    assert_eq!(
        parse_reply(&parsed, attachment).unwrap().leaf_der(),
        public.leaf_der()
    );

    assert!(public_packet([0; 16], public).is_err());
    assert!(parse_reply(&parsed, [0; 16]).is_err());
    let error = ClientAttachmentErrorV1;
    assert_eq!(format!("{error:?}"), "ClientAttachmentErrorV1");
    assert_eq!(error.to_string(), "secure client attachment unavailable");
}

#[test]
fn reply_parser_refuses_domain_role_attachment_lengths_and_trailing_data() {
    let attachment = [0x42; 16];
    let bytes = reply(attachment);
    assert!(parse_reply(&bytes, attachment).is_ok());
    for end in 0..bytes.len() {
        assert!(parse_reply(&bytes[..end], attachment).is_err());
    }
    let mut wrong_domain = bytes.clone();
    wrong_domain[0] ^= 1;
    assert!(parse_reply(&wrong_domain, attachment).is_err());
    let mut wrong_role = bytes.clone();
    wrong_role[DOMAIN.len()] = 1;
    assert!(parse_reply(&wrong_role, attachment).is_err());
    let mut wrong_attachment = bytes.clone();
    wrong_attachment[DOMAIN.len() + 1] ^= 1;
    assert!(parse_reply(&wrong_attachment, attachment).is_err());
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(parse_reply(&trailing, attachment).is_err());
    let prefix = DOMAIN.len() + 1 + 16;
    for length in [0_u16, 4097, u16::MAX] {
        let mut malformed = bytes.clone();
        malformed[prefix..prefix + 2].copy_from_slice(&length.to_be_bytes());
        assert!(parse_reply(&malformed, attachment).is_err());
    }
    let root_len = usize::from(u16::from_be_bytes(
        bytes[prefix..prefix + 2].try_into().unwrap(),
    ));
    let leaf_prefix = prefix + 2 + root_len;
    for length in [0_u16, 4097, u16::MAX] {
        let mut malformed = bytes.clone();
        malformed[leaf_prefix..leaf_prefix + 2].copy_from_slice(&length.to_be_bytes());
        assert!(parse_reply(&malformed, attachment).is_err());
    }
    let oversized = vec![0; MAX_PACKET + 1];
    assert!(parse_reply(&oversized, attachment).is_err());
}

#[test]
fn send_offer_and_receive_reply_require_credentials_and_no_returned_fds() {
    let (sender, receiver) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )
    .unwrap();
    let (pipes, peers) = pipe_set().unwrap();
    let bytes = public_packet([0x43; 16], identity().public_identity()).unwrap();
    let refs = peers.each_ref().map(AsFd::as_fd);
    assert!(send_offer(sender.as_fd(), &bytes, &refs).unwrap());
    drop(pipes);
    drop(peers);

    drop(sender);
    drop(receiver);
    let (sender, receiver) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )
    .unwrap();
    rustix::net::sockopt::set_socket_passcred(&receiver, true).unwrap();
    let attachment = [0x44; 16];
    assert!(
        receive_reply(receiver.as_fd(), credentials())
            .unwrap()
            .is_none()
    );
    let expected_bytes = reply(attachment);
    send_reply(sender.as_fd(), &expected_bytes, &[]);
    let packet = receive_reply(receiver.as_fd(), credentials())
        .unwrap()
        .unwrap();
    assert_eq!(packet, expected_bytes);
    assert!(parse_reply(&packet, attachment).is_ok());
    for field in ["pid", "uid", "gid"] {
        let mut wrong = credentials();
        match field {
            "pid" => wrong.pid = rustix::process::Pid::from_raw(1).unwrap(),
            "uid" => wrong.uid = rustix::process::Uid::from_raw(wrong.uid.as_raw() ^ 1),
            "gid" => wrong.gid = rustix::process::Gid::from_raw(wrong.gid.as_raw() ^ 1),
            _ => unreachable!(),
        }
        assert_ne!(wrong, credentials());
        send_reply(sender.as_fd(), &expected_bytes, &[]);
        assert!(receive_reply(receiver.as_fd(), wrong).is_err());
    }
    drop(sender);
    assert!(receive_reply(receiver.as_fd(), credentials()).is_err());

    let (missing_sender, missing_receiver) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )
    .unwrap();
    send_reply(missing_sender.as_fd(), &reply([0x45; 16]), &[]);
    assert!(receive_reply(missing_receiver.as_fd(), credentials()).is_err());
}

#[test]
fn receive_reply_rejects_oversized_and_descriptor_bearing_packets_and_closes_fd() {
    let (sender, receiver) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )
    .unwrap();
    rustix::net::sockopt::set_socket_passcred(&receiver, true).unwrap();
    send_reply(sender.as_fd(), &vec![0; MAX_PACKET + 1], &[]);
    assert!(receive_reply(receiver.as_fd(), credentials()).is_err());

    for count in [1, 4, 8] {
        let (reader, writer): (OwnedFd, OwnedFd) =
            pipe_with(PipeFlags::NONBLOCK | PipeFlags::CLOEXEC).unwrap();
        let rights = vec![writer.as_fd(); count];
        send_reply(sender.as_fd(), &reply([0x46; 16]), &rights);
        drop(rights);
        drop(writer);
        assert!(receive_reply(receiver.as_fd(), credentials()).is_err());
        let mut byte = [0; 1];
        assert_eq!(rustix::io::read(&reader, &mut byte), Ok(0));
    }
}

#[test]
fn offer_backpressure_transfers_no_rights_then_success_sends_one_packet() {
    let (sender, receiver) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )
    .unwrap();
    let filler = [0xa5; 4096];
    let mut queued = 0;
    loop {
        match rustix::io::write(&sender, &filler) {
            Ok(count) => {
                assert_eq!(count, filler.len());
                queued += 1;
                assert!(queued < 128);
            }
            Err(Errno::AGAIN) => break,
            other => panic!("unexpected private socket fill: {other:?}"),
        }
    }
    let (pipes, peers) = pipe_set().unwrap();
    let bytes = public_packet([0x51; 16], identity().public_identity()).unwrap();
    // A smaller offer may fit after a large filler fails. Fill using offers
    // until the exact operation under test reports no successful transfer.
    let refs = peers.each_ref().map(AsFd::as_fd);
    let mut offers = 0;
    while send_offer(sender.as_fd(), &bytes, &refs).unwrap() {
        offers += 1;
        assert!(offers < 128);
    }
    for _ in 0..3 {
        assert!(!send_offer(sender.as_fd(), &bytes, &refs).unwrap());
    }
    let mut count = 0;
    loop {
        let mut data = [0; MAX_PACKET];
        let mut control = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(4))];
        let mut ancillary = RecvAncillaryBuffer::new(&mut control);
        match recvmsg(
            receiver.as_fd(),
            &mut [IoSliceMut::new(&mut data)],
            &mut ancillary,
            RecvFlags::DONTWAIT | RecvFlags::CMSG_CLOEXEC,
        ) {
            Ok(result) => {
                assert!(
                    !result
                        .flags
                        .intersects(ReturnFlags::CTRUNC | ReturnFlags::TRUNC)
                );
                if count < queued {
                    assert_eq!(&data[..result.bytes], &filler);
                } else {
                    assert_eq!(&data[..result.bytes], bytes);
                }
                let mut rights = 0;
                for message in ancillary.drain() {
                    match message {
                        RecvAncillaryMessage::ScmRights(fds) => {
                            for fd in fds {
                                rights += 1;
                                drop(fd);
                            }
                        }
                        _ => panic!("unexpected private ancillary message"),
                    }
                }
                assert_eq!(rights, if count < queued { 0 } else { 4 });
                count += 1;
                assert!(count <= queued + offers);
            }
            Err(Errno::AGAIN) => break,
            other => panic!("unexpected private socket drain: {other:?}"),
        }
    }
    assert_eq!(count, queued + offers);
    assert!(send_offer(sender.as_fd(), &bytes, &refs).unwrap());
    // Reject/drain the single descriptor-bearing packet through the runtime
    // receiver, then prove there was no hidden retry or duplicate packet.
    assert!(receive_reply(receiver.as_fd(), credentials()).is_err());
    assert!(
        receive_reply(receiver.as_fd(), credentials())
            .unwrap()
            .is_none()
    );
    drop(peers);
    drop(pipes);
}

#[cfg(feature = "linux-core-profile-evidence")]
#[test]
fn profile_exit_report_is_not_duplicable_and_requires_mutable_owned_checks() {
    // These are API-shape checks only. They neither construct a report nor
    // substitute for the actual supervised-child terminal/exit fixtures.
    macro_rules! not_implemented {
        ($ty:ty, $bound:path) => {
            const _: fn() = || {
                trait AmbiguousIfImplemented<A> {
                    fn probe() {}
                }
                impl<T> AmbiguousIfImplemented<()> for T {}
                impl<T: $bound> AmbiguousIfImplemented<u8> for T {}
                let _ = <$ty as AmbiguousIfImplemented<_>>::probe;
            };
        };
    }
    not_implemented!(crate::ClientProfileExitV1, Clone);
    not_implemented!(crate::ClientProfileExitV1, Copy);
    not_implemented!(crate::ClientProfileExitV1, Default);
    let _: fn(&mut LinuxClientAttachmentV1) -> Result<bool> =
        LinuxClientAttachmentV1::is_profile_retiring;
    let _: fn(&mut LinuxClientAttachmentV1) -> Result<bool> =
        LinuxClientAttachmentV1::poll_profile_retirement;
    let _: fn(&mut LinuxClientAttachmentV1) -> Result<crate::ClientProfileExitV1> =
        LinuxClientAttachmentV1::finish_profile_retirement;
}

#[cfg(feature = "linux-core-unlock-intent-evidence")]
#[test]
fn unlock_ticket_is_nonduplicable_and_attachment_api_requires_exact_owners() {
    // API-shape evidence only, not execution of the new owned-child constructor.
    // Actual request/retirement behavior is covered by the encrypted-pipe suite.
    macro_rules! not_implemented {
        ($bound:path) => {
            const _: fn() = || {
                trait AmbiguousIfImplemented<A> {
                    fn probe() {}
                }
                impl<T> AmbiguousIfImplemented<()> for T {}
                impl<T: $bound> AmbiguousIfImplemented<u8> for T {}
                let _ = <crate::CoreUnlockIntentV1 as AmbiguousIfImplemented<_>>::probe;
            };
        };
    }
    not_implemented!(Clone);
    not_implemented!(Copy);
    not_implemented!(Default);
    not_implemented!(Send);
    not_implemented!(Sync);
    let _: fn(
        LinuxClientChildV1,
        AttachmentStorageV1,
        ::profiles::NativeProfileAttachmentV1,
    ) -> LinuxClientAttachmentV1 = LinuxClientAttachmentV1::start_with_unlock_intent_handoff;
    let _: fn(&mut LinuxClientAttachmentV1) -> Result<Option<crate::CoreUnlockIntentV1>> =
        LinuxClientAttachmentV1::take_unlock_intent;
    let _: fn(&mut LinuxClientAttachmentV1) -> Result<bool> =
        LinuxClientAttachmentV1::has_pending_unlock_intent;
    let _: fn(
        &mut LinuxClientAttachmentV1,
        &crate::CoreUnlockIntentV1,
        &::profiles::NativeProfileAttachmentV1,
    ) -> Result<()> = LinuxClientAttachmentV1::check_owned_unlock_intent;
    #[cfg(feature = "linux-renderer-startup-evidence")]
    let _: fn(
        &mut LinuxClientAttachmentV1,
        &crate::CoreUnlockIntentV1,
        &::profiles::NativeProfileAttachmentV1,
        &crate::TrustedDesktopWaylandV1,
    ) -> Result<()> = LinuxClientAttachmentV1::record_owned_unlock_completion;
    #[cfg(feature = "linux-renderer-startup-evidence")]
    let _: fn(
        &mut LinuxClientAttachmentV1,
        &crate::CoreUnlockIntentV1,
        &::profiles::NativeProfileAttachmentV1,
        &crate::TrustedDesktopWaylandV1,
    ) -> Result<Option<crate::CoreCompletedUnlockV1>> =
        LinuxClientAttachmentV1::take_completed_unlock_scope;
}
