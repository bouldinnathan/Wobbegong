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
use std::{format, io::IoSlice, mem::MaybeUninit, string::ToString, vec, vec::Vec};

fn identity() -> LocalTlsIdentityV1 {
    LocalTlsIdentityV1::core().unwrap()
}

fn offer(attachment: [u8; 16]) -> Vec<u8> {
    let owner = identity();
    let mut bytes = public_reply(attachment, owner.public_identity()).unwrap();
    bytes[DOMAIN.len()] = 1;
    bytes
}

fn current_credentials() -> UCred {
    UCred {
        pid: getpid(),
        uid: getuid(),
        gid: getgid(),
    }
}

fn send_rights(socket: BorrowedFd<'_>, bytes: &[u8], fds: &[BorrowedFd<'_>]) {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(8))];
    let mut ancillary = SendAncillaryBuffer::new(&mut space);
    assert!(ancillary.push(SendAncillaryMessage::ScmRights(fds)));
    let sent = sendmsg(
        socket,
        &[IoSlice::new(bytes)],
        &mut ancillary,
        SendFlags::NOSIGNAL | SendFlags::DONTWAIT,
    )
    .unwrap();
    assert_eq!(sent, bytes.len());
}

fn pipes() -> ([OwnedFd; 4], [OwnedFd; 4]) {
    let flags = PipeFlags::NONBLOCK | PipeFlags::CLOEXEC;
    let (ci, go) = pipe_with(flags).unwrap();
    let (gi, co) = pipe_with(flags).unwrap();
    let (di, gdo) = pipe_with(flags).unwrap();
    let (gdi, d_o) = pipe_with(flags).unwrap();
    ([ci, co, di, d_o], [gi, go, gdi, gdo])
}

#[test]
fn offer_and_reply_are_public_only_and_errors_are_redacted() {
    let attachment = [0x51; 16];
    let bytes = offer(attachment);
    assert_eq!(parse_offer(&bytes).unwrap().0, attachment);
    let owner = identity();
    let reply_bytes = public_reply(attachment, owner.public_identity()).unwrap();
    assert!(reply_bytes.starts_with(DOMAIN));
    assert!(public_reply([0; 16], owner.public_identity()).is_err());
    let mut zero = offer(attachment);
    zero[DOMAIN.len() + 1..DOMAIN.len() + 17].fill(0);
    assert!(parse_offer(&zero).is_err());
    let error = GuiPeerErrorV1;
    assert_eq!(format!("{error:?}"), "GuiPeerErrorV1");
    assert_eq!(error.to_string(), "encrypted GUI peer unavailable");
    assert_eq!(
        format!(
            "{:?}",
            GuiCommandQueuedV1::Queued {
                request_number: 913
            }
        ),
        "GuiCommandQueuedV1([REDACTED])"
    );
}

#[test]
fn offer_parser_refuses_role_attachment_bounds_truncation_and_trailing_data() {
    let attachment = [0x52; 16];
    let bytes = offer(attachment);
    for end in 0..bytes.len() {
        assert!(parse_offer(&bytes[..end]).is_err());
    }
    let mut wrong_domain = bytes.clone();
    wrong_domain[0] ^= 1;
    assert!(parse_offer(&wrong_domain).is_err());
    let mut wrong_role = bytes.clone();
    wrong_role[DOMAIN.len()] = 2;
    assert!(parse_offer(&wrong_role).is_err());
    let mut zero = bytes.clone();
    zero[DOMAIN.len() + 1..DOMAIN.len() + 17].fill(0);
    assert!(parse_offer(&zero).is_err());
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(parse_offer(&trailing).is_err());
    let prefix = DOMAIN.len() + 1 + 16;
    for length in [0_u16, 4097, u16::MAX] {
        let mut malformed = bytes.clone();
        malformed[prefix..prefix + 2].copy_from_slice(&length.to_be_bytes());
        assert!(parse_offer(&malformed).is_err());
    }
    assert!(parse_offer(&vec![0; MAX_PACKET + 1]).is_err());
    // Syntax bounds only; these placeholder certificate bodies do not claim TLS
    // authenticity or a usable key. Exercise both independently bounded fields.
    for (root_len, leaf_len) in [(1, 1), (CERT, 1), (1, CERT), (CERT, CERT)] {
        let mut boundary = DOMAIN.to_vec();
        boundary.push(1);
        boundary.extend_from_slice(&attachment);
        for (count, marker) in [(root_len, 0x51), (leaf_len, 0x52)] {
            boundary.extend_from_slice(&u16::try_from(count).unwrap().to_be_bytes());
            boundary.extend_from_slice(&vec![marker; count]);
        }
        let (_, public) = parse_offer(&boundary).unwrap();
        assert_eq!(public.root_der().len(), root_len);
        assert_eq!(public.leaf_der().len(), leaf_len);
        let leaf_prefix = DOMAIN.len() + 17 + 2 + root_len;
        boundary[leaf_prefix..leaf_prefix + 2].fill(0);
        assert!(parse_offer(&boundary).is_err());
    }
}

#[test]
fn reply_backpressure_preserves_exact_packet_count_and_peer_close_refuses() {
    let (sender, receiver) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )
    .unwrap();
    sockopt::set_socket_send_buffer_size(&sender, 4096).unwrap();
    let bytes = public_reply([0x60; 16], identity().public_identity()).unwrap();
    let mut queued = 0;
    while send_reply(sender.as_fd(), &bytes).unwrap() {
        queued += 1;
        assert!(queued <= 64, "bounded test socket did not backpressure");
    }
    assert!(queued > 0);
    assert!(!send_reply(sender.as_fd(), &bytes).unwrap());
    let mut buffer = [0; MAX_PACKET];
    for _ in 0..queued {
        let n = rustix::io::read(&receiver, &mut buffer).unwrap();
        assert_eq!(&buffer[..n], bytes.as_slice());
    }
    assert_eq!(rustix::io::read(&receiver, &mut buffer), Err(Errno::AGAIN));
    assert!(send_reply(sender.as_fd(), &bytes).unwrap());
    let n = rustix::io::read(&receiver, &mut buffer).unwrap();
    assert_eq!(&buffer[..n], bytes.as_slice());
    drop(receiver);
    assert!(send_reply(sender.as_fd(), &bytes).is_err());
}

#[test]
fn send_reply_is_nonblocking_and_receive_offer_requires_exact_credentials_and_rights() {
    let (sender, receiver) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )
    .unwrap();
    let local_identity = identity();
    let bytes = public_reply([0x53; 16], local_identity.public_identity()).unwrap();
    assert!(send_reply(sender.as_fd(), &bytes).unwrap());
    // Consume the independent no-rights reply before testing an offer. A queued
    // reply is not an offer and must never satisfy the positive rights control.
    let mut packet_bytes = [0; MAX_PACKET];
    let mut ancillary = RecvAncillaryBuffer::new(&mut []);
    let packet = recvmsg(
        &receiver,
        &mut [IoSliceMut::new(&mut packet_bytes)],
        &mut ancillary,
        RecvFlags::DONTWAIT,
    )
    .unwrap();
    assert_eq!(&packet_bytes[..packet.bytes], bytes.as_slice());
    assert_eq!(ancillary.drain().count(), 0);

    rustix::net::sockopt::set_socket_passcred(&receiver, true).unwrap();
    let (owned, peer) = pipes();
    let refs = owned.each_ref().map(AsFd::as_fd);
    send_rights(sender.as_fd(), &offer([0x54; 16]), &refs);
    drop(owned);
    let (offer_bytes, adopted) = receive_offer(receiver.as_fd(), current_credentials())
        .unwrap()
        .unwrap();
    assert_eq!(parse_offer(&offer_bytes).unwrap().0, [0x54; 16]);
    drop(adopted);
    drop(peer);
}

#[test]
fn receive_offer_rejects_missing_wrong_duplicate_truncated_and_wrong_count_rights() {
    for fault in 0..8 {
        let (sender, receiver) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
        .unwrap();
        rustix::net::sockopt::set_socket_passcred(&receiver, fault != 0).unwrap();
        let (owned, peers) = pipes();
        let refs: Vec<_> = owned.iter().map(AsFd::as_fd).collect();
        match fault {
            0 => {
                let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(8))];
                let mut ancillary = SendAncillaryBuffer::new(&mut space);
                let sent = sendmsg(
                    sender.as_fd(),
                    &[IoSlice::new(&offer([0x55; 16]))],
                    &mut ancillary,
                    SendFlags::NOSIGNAL | SendFlags::DONTWAIT,
                )
                .unwrap();
                assert!(sent > 0);
            }
            1 => send_rights(sender.as_fd(), &offer([0x56; 16]), &refs[..3]),
            2 => send_rights(sender.as_fd(), &offer([0x57; 16]), &[refs[0]; 4]),
            3 => send_rights(sender.as_fd(), &offer([0x58; 16]), &[refs[0]; 8]),
            4 => {
                let mut expected = current_credentials();
                expected.uid =
                    rustix::process::Uid::from_raw(expected.uid.as_raw().saturating_add(1));
                send_rights(sender.as_fd(), &offer([0x59; 16]), &refs[..]);
                assert!(receive_offer(receiver.as_fd(), expected).is_err());
                drop(owned);
                assert_released(&peers);
                drop(peers);
                continue;
            }
            5 => {
                assert!(send_reply(sender.as_fd(), &offer([0x5a; 16])).unwrap());
            }
            6 => {
                let mut expected = current_credentials();
                expected.pid = rustix::process::getppid().unwrap();
                assert_ne!(expected.pid, getpid());
                send_rights(sender.as_fd(), &offer([0x5b; 16]), &refs);
                assert!(receive_offer(receiver.as_fd(), expected).is_err());
                drop(owned);
                assert_released(&peers);
                continue;
            }
            7 => {
                let mut expected = current_credentials();
                expected.gid =
                    rustix::process::Gid::from_raw(expected.gid.as_raw().checked_add(1).unwrap());
                send_rights(sender.as_fd(), &offer([0x5c; 16]), &refs);
                assert!(receive_offer(receiver.as_fd(), expected).is_err());
                drop(owned);
                assert_released(&peers);
                continue;
            }
            _ => unreachable!(),
        }
        assert!(receive_offer(receiver.as_fd(), current_credentials()).is_err());
        drop(owned);
        assert_released(&peers);
        drop(peers);
    }
}

fn assert_released(peers: &[OwnedFd; 4]) {
    assert_eq!(rustix::io::read(&peers[0], &mut [0; 1]), Ok(0));
    assert_eq!(rustix::io::read(&peers[2], &mut [0; 1]), Ok(0));
    assert_eq!(rustix::io::write(&peers[1], &[1]), Err(Errno::PIPE));
    assert_eq!(rustix::io::write(&peers[3], &[1]), Err(Errno::PIPE));
}

fn synthetic_display_stream() -> (OwnedFd, OwnedFd) {
    let pair = socketpair(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )
    .unwrap();
    for fd in [&pair.0, &pair.1] {
        assert!(fcntl_getfd(fd).unwrap().contains(FdFlags::CLOEXEC));
        assert!(
            rustix::fs::fcntl_getfl(fd)
                .unwrap()
                .contains(rustix::fs::OFlags::NONBLOCK)
        );
    }
    pair
}

#[test]
fn receive_offer_rejects_fifth_stream_right_and_closes_every_alias() {
    // This connected stream is only a synthetic descriptor-type adversary. It
    // is not a Wayland/display authentication or native GUI fixture.
    let (sender, receiver) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )
    .unwrap();
    rustix::net::sockopt::set_socket_passcred(&receiver, true).unwrap();
    let (owned, peers) = pipes();
    let (stream_alias, stream_peer) = synthetic_display_stream();
    let mut rights: Vec<_> = owned.iter().map(AsFd::as_fd).collect();
    rights.push(stream_alias.as_fd());
    send_rights(sender.as_fd(), &offer([0x61; 16]), &rights);
    drop(rights);
    drop(owned);
    drop(stream_alias);

    // The queued rights still own the stream before receiver-side refusal.
    assert_eq!(
        rustix::io::read(&stream_peer, &mut [0; 1]),
        Err(Errno::AGAIN)
    );
    assert!(receive_offer(receiver.as_fd(), current_credentials()).is_err());
    assert_released(&peers);
    assert_eq!(rustix::io::read(&stream_peer, &mut [0; 1]), Ok(0));
}

#[test]
fn receive_offer_rejects_stream_substituted_for_each_pipe_and_closes_aliases() {
    for replaced in 0..4 {
        let (sender, receiver) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
        .unwrap();
        rustix::net::sockopt::set_socket_passcred(&receiver, true).unwrap();
        let (owned, peers) = pipes();
        let (stream_alias, stream_peer) = synthetic_display_stream();
        let rights: Vec<_> = owned
            .iter()
            .enumerate()
            .map(|(index, fd)| {
                if index == replaced {
                    stream_alias.as_fd()
                } else {
                    fd.as_fd()
                }
            })
            .collect();
        send_rights(sender.as_fd(), &offer([0x62; 16]), &rights);
        drop(rights);
        drop(owned);
        drop(stream_alias);

        assert_eq!(
            rustix::io::read(&stream_peer, &mut [0; 1]),
            Err(Errno::AGAIN)
        );
        assert!(receive_offer(receiver.as_fd(), current_credentials()).is_err());
        assert_released(&peers);
        assert_eq!(rustix::io::read(&stream_peer, &mut [0; 1]), Ok(0));
    }
}

#[test]
fn callback_unwind_and_post_callback_parent_loss_close_the_whole_owner() {
    fn synthetic_owner() -> LinuxGuiPeerV1 {
        // Structure-only fixture: no stdin, public bootstrap, key, native permit
        // or parent admission. Observe but never signal/reap the actual parent.
        let parent = getppid().unwrap();
        LinuxGuiPeerV1 {
            parent: Some(Parent {
                process: getpid(),
                credentials: current_credentials(),
                expected: UCred {
                    pid: parent,
                    uid: getuid(),
                    gid: getgid(),
                },
                pidfd: pidfd_open(parent, PidfdFlags::NONBLOCK).unwrap(),
            }),
            bootstrap: None,
            clock: Some(ProtocolClock::new().unwrap()),
            storage: None,
            phase: Some(Phase::Offer),
            attachment: [0; 16],
            next_request: Some(1),
            source: None,
            #[cfg(feature = "linux-renderer-startup-evidence")]
            renderer_startup: false,
            #[cfg(feature = "linux-renderer-startup-evidence")]
            renderer_reported: false,
        }
    }
    let mut owner = synthetic_owner();
    assert_eq!(owner.run(|_| Ok(17)), Ok(17));
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = owner.run::<()>(|_| panic!("synthetic callback"));
    }));
    assert!(result.is_err());
    assert!(owner.is_closed());
    assert!(owner.parent.is_none() && owner.clock.is_none() && owner.bootstrap.is_none());
    let mut owner = synthetic_owner();
    assert!(
        owner
            .run(|owner| {
                owner.parent = None;
                Ok(17)
            })
            .is_err()
    );
    assert!(owner.is_closed());
}

fn pump(mut work: impl FnMut() -> bool) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(4);
    for _ in 0..32_768 {
        assert!(std::time::Instant::now() < deadline, "GUI fixture deadline");
        if work() {
            return;
        }
        std::thread::yield_now();
    }
    panic!("GUI fixture iteration bound");
}

fn encrypted_gui() -> (crate::StoragePoolV1, LinuxProtocolOwnerV1, LinuxGuiPeerV1) {
    // Test-only composition, not an inherited-bootstrap/renderer admission test.
    // Actual parent identity is observed, never signaled or reaped.
    let core = LocalTlsIdentityV1::core().unwrap();
    let gui = LocalTlsIdentityV1::gui().unwrap();
    let core_public = TlsPublicIdentityV1::new(
        core.public_identity().root_der(),
        core.public_identity().leaf_der(),
    )
    .unwrap();
    let gui_public = TlsPublicIdentityV1::new(
        gui.public_identity().root_der(),
        gui.public_identity().leaf_der(),
    )
    .unwrap();
    let ([ci, co, di, d_o], [gi, go, gdi, gdo]) = pipes();
    let attachment = [0x73; 16];
    let mut core = LinuxProtocolOwnerV1::core(
        core.bind_peer(gui_public).unwrap(),
        attachment,
        LinuxPipeDescriptorsV1::new(ci, co, di, d_o).unwrap(),
    )
    .unwrap();
    let mut gui = LinuxProtocolOwnerV1::gui(
        gui.bind_peer(core_public).unwrap(),
        attachment,
        LinuxPipeDescriptorsV1::new(gi, go, gdi, gdo).unwrap(),
    )
    .unwrap();
    pump(|| {
        core.poll_once().unwrap();
        gui.poll_once().unwrap();
        core.is_ready().unwrap() && gui.is_ready().unwrap()
    });
    let mut pool = crate::StoragePoolV1::test_isolated();
    let client = LinuxRequestClientV1::new(gui, pool.attach().unwrap()).unwrap();
    let parent = getppid().unwrap();
    let mut clock = ProtocolClock::new().unwrap();
    clock.completed().unwrap();
    let owner = LinuxGuiPeerV1 {
        parent: Some(Parent {
            process: getpid(),
            credentials: current_credentials(),
            expected: UCred {
                pid: parent,
                uid: getuid(),
                gid: getgid(),
            },
            pidfd: pidfd_open(parent, PidfdFlags::NONBLOCK).unwrap(),
        }),
        bootstrap: None,
        clock: Some(clock),
        storage: None,
        phase: Some(Phase::Ready(Box::new(client))),
        attachment,
        next_request: Some(1),
        source: None,
        #[cfg(feature = "linux-renderer-startup-evidence")]
        renderer_startup: false,
        #[cfg(feature = "linux-renderer-startup-evidence")]
        renderer_reported: false,
    };
    (pool, core, owner)
}

#[test]
fn gui_source_binding_distinguishes_foreign_equal_names_and_survives_a_move() {
    let (_pool, _core, mut gui) = encrypted_gui();
    let (foreign_pool, _foreign_core, mut foreign) = encrypted_gui();
    assert!(gui.attachment == foreign.attachment);
    for owner in [&mut gui, &mut foreign] {
        assert_eq!(
            owner.queue_command(UntrustedCommandV1::ExportDiagnostics),
            Ok(GuiCommandQueuedV1::Queued { request_number: 1 })
        );
    }
    let binding = gui.source_binding().unwrap();
    assert!(binding.is_current_for(&mut gui).unwrap());
    let foreign_usage = foreign_pool.test_usage();
    assert!(!binding.is_current_for(&mut foreign).unwrap());
    assert_eq!(foreign_pool.test_usage(), foreign_usage);
    assert!(foreign.counts().is_ok());
    let other = foreign.source_binding().unwrap();
    assert!(!binding.is_current_for(&mut foreign).unwrap());
    assert!(!other.is_current_for(&mut gui).unwrap());
    assert!(other.is_current_for(&mut foreign).unwrap());
    let mut moved = Box::new(gui);
    assert!(binding.is_current_for(&mut moved).unwrap());
    moved.close();
    assert!(binding.is_current_for(&mut moved).is_err());
    assert!(!binding.source.current.get());
    assert!(other.is_current_for(&mut foreign).unwrap());
}

#[test]
fn gui_source_binding_refuses_not_ready_and_original_owner_loss() {
    let (_pool, _core, mut gui) = encrypted_gui();
    gui.phase = Some(Phase::Offer);
    assert!(gui.source_binding().is_err());
    assert!(gui.is_closed());
    for loss in 0..4 {
        let (mut pool, _core, mut gui) = encrypted_gui();
        let binding = gui.source_binding().unwrap();
        match loss {
            0 => gui.parent = None,
            1 => gui.clock = None,
            2 => pool.close(),
            3 => gui.client().unwrap().close(),
            _ => unreachable!(),
        }
        assert!(binding.is_current_for(&mut gui).is_err());
        assert!(gui.is_closed());
        assert!(!binding.source.current.get());
        assert!(gui.source_binding().is_err());
    }
}

#[test]
fn gui_source_binding_keeps_its_fixed_charge_until_the_last_handle_drops() {
    let owner_allocation = {
        let mut baseline_pool = crate::StoragePoolV1::test_isolated();
        let storage = baseline_pool.attach().unwrap();
        let allocation = baseline_pool.test_usage().0;
        drop(storage);
        assert_eq!(baseline_pool.test_usage(), (0, 0));
        allocation
    };
    let (pool, core, mut gui) = encrypted_gui();
    let binding = gui.source_binding().unwrap();
    let charged = pool.test_usage();
    let second = gui.source_binding().unwrap();
    assert_eq!(pool.test_usage(), charged);
    let content = gui.reserve_content_backing().unwrap();
    assert!(binding.is_current_for(&mut gui).unwrap());
    gui.close();
    drop(gui);
    drop(core);
    drop(content);
    assert!(!binding.source.current.get());
    let retained = owner_allocation + GuiPeerSourceBindingV1::METADATA_BYTES;
    assert_eq!(pool.test_usage().0, retained);
    assert_eq!(pool.test_class_usage(), (retained, 0, 0));
    drop(binding);
    assert_eq!(pool.test_usage().0, retained);
    assert_eq!(pool.test_class_usage(), (retained, 0, 0));
    drop(second);
    assert_eq!(pool.test_usage(), (0, 0));
    assert_eq!(pool.test_class_usage(), (0, 0, 0));
}

#[test]
fn gui_source_binding_reservation_is_private_fixed_and_once_only() {
    let (pool, _core, mut gui) = encrypted_gui();
    let binding = gui.source_binding().unwrap();
    assert!(gui.client().unwrap().reserve_gui_source_metadata().is_err());
    assert!(binding.is_current_for(&mut gui).is_err());
    assert!(gui.is_closed());
    drop(binding);
    assert_eq!(pool.test_usage(), (0, 0));
}

#[test]
fn gui_source_binding_is_nonduplicable_thread_confined_and_redacted() {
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
    not_implemented!(GuiPeerSourceBindingV1, Clone);
    not_implemented!(GuiPeerSourceBindingV1, Copy);
    not_implemented!(GuiPeerSourceBindingV1, Send);
    not_implemented!(GuiPeerSourceBindingV1, Sync);
    let (_pool, _core, mut gui) = encrypted_gui();
    let binding = gui.source_binding().unwrap();
    assert_eq!(format!("{binding:?}"), "GuiPeerSourceBindingV1([REDACTED])");
}

fn event_only_response(
    core: &mut LinuxProtocolOwnerV1,
    gui: &mut LinuxGuiPeerV1,
    record: contract::response::UntrustedResponseV1<'_>,
) -> PeerRequestEventV1 {
    use contract::response::UntrustedResponseEnvelopeV1;
    let envelope = UntrustedResponseEnvelopeV1::new(&[0x73; 16], record).unwrap();
    pump(|| match core.queue_response_candidate(&envelope).unwrap() {
        ProtocolQueueResultV1::Queued => true,
        ProtocolQueueResultV1::Backpressure => {
            core.poll_once().unwrap();
            assert_eq!(
                gui.with_next_event(|_| panic!("reply before fixture queue admission")),
                Ok(None)
            );
            false
        }
        ProtocolQueueResultV1::NotReady => panic!("event-only fixture no longer ready"),
    });
    let mut event = None;
    pump(|| {
        core.poll_once().unwrap();
        event = gui.with_next_event(|event| event).unwrap();
        event.is_some()
    });
    event.unwrap()
}

fn event_only_acknowledge_terminal(core: &mut LinuxProtocolOwnerV1, gui: &mut LinuxGuiPeerV1) {
    use contract::{
        command::ReferenceKindV1,
        response::{ControlDispositionV1, ControlKindV1, UntrustedControlV1, UntrustedResponseV1},
    };
    assert_eq!(
        gui.acknowledge_terminal(1),
        Ok(TerminalRetirementV1::Queued)
    );
    pump(|| {
        assert_eq!(
            gui.with_next_event(|_| panic!("receipt before core observed ACK")),
            Ok(None)
        );
        core.with_next_incoming(|record| {
            let crate::IncomingProtocolV1::Control(value) = record else {
                panic!("event-only fixture expected terminal ACK");
            };
            assert_eq!(value.control_number(), 1);
            assert!(
                matches!(value.control(), UntrustedControlV1::AcknowledgeTerminal {
                request, terminal_token,
            } if request.kind() == ReferenceKindV1::Request
                && request.opaque() == &[0x74; 16]
                && **terminal_token == [0x75; 16])
            );
        })
        .unwrap()
        .is_some()
    });
    assert!(matches!(
        event_only_response(
            core,
            gui,
            UntrustedResponseV1::ControlReceipt {
                control_number: 1,
                control: ControlKindV1::AcknowledgeTerminal,
                disposition: ControlDispositionV1::Applied,
            }
        ),
        PeerRequestEventV1::RetirementReceipt {
            control_number: 1,
            disposition: ControlDispositionV1::Applied,
        }
    ));
}

#[test]
fn gui_event_only_progress_transmits_request_ack_and_receives_replies_then_core_close() {
    use contract::{
        command::{CommandKindV1, ReferenceKindV1},
        response::{CompletionV1, EffectDispositionV1, RefusalV1, UntrustedResponseV1},
    };
    let (_pool, mut core, mut gui) = encrypted_gui();
    assert_eq!(gui.poll_once(), Ok(GuiPeerProgressV1::Encrypted));
    // After this point there is no GUI poll/wait/count call, including in the
    // response helper. Required queue/ACK actions retain their own normal checks.
    assert_eq!(
        gui.queue_command(UntrustedCommandV1::ExportDiagnostics),
        Ok(GuiCommandQueuedV1::Queued { request_number: 1 })
    );
    pump(|| {
        assert_eq!(
            gui.with_next_event(|_| panic!("reply before core observed request")),
            Ok(None)
        );
        core.with_next_incoming(|record| {
            assert!(matches!(record, crate::IncomingProtocolV1::Command(value)
                if value.request_id() == 1
                    && value.command().kind() == CommandKindV1::ExportDiagnostics));
        })
        .unwrap()
        .is_some()
    });
    let reference = UntrustedReferenceV1::new(ReferenceKindV1::Request, &[0x74; 16]).unwrap();
    assert!(matches!(
        event_only_response(
            &mut core,
            &mut gui,
            UntrustedResponseV1::RequestAccepted {
                request_number: 1,
                command: CommandKindV1::ExportDiagnostics,
                request: reference,
            }
        ),
        PeerRequestEventV1::Accepted {
            request_number: 1,
            command: CommandKindV1::ExportDiagnostics,
        }
    ));
    let reference = UntrustedReferenceV1::new(ReferenceKindV1::Request, &[0x74; 16]).unwrap();
    assert!(matches!(
        event_only_response(
            &mut core,
            &mut gui,
            UntrustedResponseV1::TerminalNotice {
                request_number: 1,
                command: CommandKindV1::ExportDiagnostics,
                request: reference,
                terminal_token: &[0x75; 16],
                completion: CompletionV1::Refused,
                effect: EffectDispositionV1::NotApplicable,
                refusal: Some(RefusalV1::Unavailable),
                view_token: None,
            }
        ),
        PeerRequestEventV1::Terminal {
            request_number: 1,
            command: CommandKindV1::ExportDiagnostics,
            completion: CompletionV1::Refused,
            effect: EffectDispositionV1::NotApplicable,
            refusal: Some(RefusalV1::Unavailable),
        }
    ));
    event_only_acknowledge_terminal(&mut core, &mut gui);
    core.close();
    assert!(
        gui.with_next_event(|_| panic!("callback after core close"))
            .is_err()
    );
    assert!(gui.is_closed());
    assert!(gui.phase.is_none() && gui.parent.is_none() && gui.clock.is_none());
}

#[test]
fn gui_event_only_progress_refuses_queued_reply_after_private_parent_revocation() {
    use contract::{
        command::{CommandKindV1, ReferenceKindV1},
        response::{UntrustedResponseEnvelopeV1, UntrustedResponseV1},
    };
    let (_pool, mut core, mut gui) = encrypted_gui();
    assert_eq!(gui.poll_once(), Ok(GuiPeerProgressV1::Encrypted));
    assert_eq!(
        gui.queue_command(UntrustedCommandV1::ExportDiagnostics),
        Ok(GuiCommandQueuedV1::Queued { request_number: 1 })
    );
    pump(|| {
        assert_eq!(
            gui.with_next_event(|_| panic!("unexpected early reply")),
            Ok(None)
        );
        core.with_next_incoming(|record| {
            assert!(matches!(record, crate::IncomingProtocolV1::Command(value)
                if value.request_id() == 1
                    && value.command().kind() == CommandKindV1::ExportDiagnostics));
        })
        .unwrap()
        .is_some()
    });
    let response = UntrustedResponseEnvelopeV1::new(
        &[0x73; 16],
        UntrustedResponseV1::RequestAccepted {
            request_number: 1,
            command: CommandKindV1::ExportDiagnostics,
            request: UntrustedReferenceV1::new(ReferenceKindV1::Request, &[0x74; 16]).unwrap(),
        },
    )
    .unwrap();
    assert_eq!(
        core.queue_response_candidate(&response),
        Ok(ProtocolQueueResultV1::Queued)
    );
    core.poll_once().unwrap();
    // Existing private lifetime cut only: the actual observed parent is never
    // signaled or reaped, and no alternate parent-admission fixture is introduced.
    gui.parent = None;
    assert!(
        gui.with_next_event(|_| panic!("revoked-parent callback"))
            .is_err()
    );
    assert!(gui.is_closed());
    assert!(gui.phase.is_none() && gui.parent.is_none() && gui.clock.is_none());
    core.close();
}

#[test]
fn gui_event_only_progress_refuses_fresh_receipt_after_original_control_age_expires() {
    use contract::{
        command::ReferenceKindV1,
        response::{
            ControlDispositionV1, ControlKindV1, UntrustedControlV1, UntrustedResponseEnvelopeV1,
            UntrustedResponseV1,
        },
    };
    let (_pool, mut core, mut gui) = encrypted_gui();
    assert_eq!(gui.poll_once(), Ok(GuiPeerProgressV1::Encrypted));
    let reference = UntrustedReferenceV1::new(ReferenceKindV1::Profile, &[0x74; 16]).unwrap();
    assert_eq!(
        gui.release_resource(&reference),
        Ok(ProtocolQueueResultV1::Queued)
    );
    pump(|| {
        assert_eq!(
            gui.with_next_event(|_| panic!("receipt before core reply")),
            Ok(None)
        );
        core.with_next_incoming(|record| {
            let crate::IncomingProtocolV1::Control(value) = record else {
                panic!("event-only fixture expected resource release");
            };
            assert_eq!(value.control_number(), 1);
            assert!(
                matches!(value.control(), UntrustedControlV1::ReleaseResource { resource }
                if resource.kind() == ReferenceKindV1::Profile && resource.opaque() == &[0x74; 16])
            );
        })
        .unwrap()
        .is_some()
    });
    // Let the actual unchanged five-second receipt age expire. No private clock
    // timestamp is replaced, and the core has already consumed the outbound body.
    std::thread::sleep(std::time::Duration::from_millis(5_050));
    // Only now queue a correctly correlated reply: its transport retention age
    // is fresh, but it cannot renew the original client-side control deadline.
    let response = UntrustedResponseEnvelopeV1::new(
        &[0x73; 16],
        UntrustedResponseV1::ControlReceipt {
            control_number: 1,
            control: ControlKindV1::ReleaseResource,
            disposition: ControlDispositionV1::NoCurrentTarget,
        },
    )
    .unwrap();
    assert_eq!(
        core.queue_response_candidate(&response),
        Ok(ProtocolQueueResultV1::Queued)
    );
    core.poll_once().unwrap();
    assert!(
        gui.with_next_event(|_| panic!("expired-control callback"))
            .is_err()
    );
    assert!(gui.is_closed());
    assert!(gui.phase.is_none() && gui.parent.is_none() && gui.clock.is_none());
    core.close();
}

fn observe_release(core: &mut LinuxProtocolOwnerV1, gui: &mut LinuxGuiPeerV1, number: u64) {
    use contract::response::UntrustedControlV1;
    pump(|| {
        gui.poll_once().unwrap();
        core.with_next_incoming(|record| {
            let crate::IncomingProtocolV1::Control(value) = record else {
                panic!("wrong fixture record family");
            };
            assert_eq!(value.control_number(), number);
            let UntrustedControlV1::ReleaseResource { resource } = value.control() else {
                panic!("wrong fixture control");
            };
            assert_eq!(resource.kind(), contract::command::ReferenceKindV1::Profile);
            assert!(
                resource.opaque() == &[0x74; 16],
                "fixture reference changed"
            );
        })
        .unwrap()
        .is_some()
    });
}

fn release_receipt(core: &mut LinuxProtocolOwnerV1, gui: &mut LinuxGuiPeerV1, number: u64) {
    use contract::response::{
        ControlDispositionV1, ControlKindV1, UntrustedResponseEnvelopeV1, UntrustedResponseV1,
    };
    let response = UntrustedResponseEnvelopeV1::new(
        &[0x73; 16],
        UntrustedResponseV1::ControlReceipt {
            control_number: number,
            control: ControlKindV1::ReleaseResource,
            disposition: ControlDispositionV1::NoCurrentTarget,
        },
    )
    .unwrap();
    pump(|| match core.queue_response_candidate(&response).unwrap() {
        ProtocolQueueResultV1::Queued => true,
        ProtocolQueueResultV1::Backpressure => {
            core.poll_once().unwrap();
            gui.poll_once().unwrap();
            false
        }
        ProtocolQueueResultV1::NotReady => panic!("fixture no longer ready"),
    });
}

#[test]
fn gui_resource_release_preserves_backpressure_and_correlates_once_over_tls() {
    use contract::{command::ReferenceKindV1, response::ControlDispositionV1};
    let (_pool, mut core, mut gui) = encrypted_gui();
    let reference = UntrustedReferenceV1::new(ReferenceKindV1::Profile, &[0x74; 16]).unwrap();
    for number in 1..=3 {
        pump(|| match gui.release_resource(&reference).unwrap() {
            ProtocolQueueResultV1::Queued => true,
            ProtocolQueueResultV1::Backpressure => {
                core.poll_once().unwrap();
                gui.poll_once().unwrap();
                false
            }
            ProtocolQueueResultV1::NotReady => panic!("fixture no longer ready"),
        });
        observe_release(&mut core, &mut gui, number);
    }
    for _ in 0..4 {
        assert_eq!(
            gui.release_resource(&reference),
            Ok(ProtocolQueueResultV1::Backpressure)
        );
        assert_eq!(gui.counts().unwrap().retirement_receipts, 3);
        assert_eq!(gui.next_request, Some(1));
    }
    for number in 1..=3 {
        release_receipt(&mut core, &mut gui, number);
        pump(|| {
            core.poll_once().unwrap();
            gui.with_next_event(|event| {
                assert!(matches!(event, PeerRequestEventV1::ResourceReleaseReceipt {
                    control_number, resource_kind: ReferenceKindV1::Profile,
                    disposition: ControlDispositionV1::NoCurrentTarget,
                } if control_number == number));
            })
            .unwrap()
            .is_some()
        });
    }
    assert_eq!(gui.counts().unwrap().retirement_receipts, 0);
    assert_eq!(
        gui.release_resource(&reference),
        Ok(ProtocolQueueResultV1::Queued)
    );
    observe_release(&mut core, &mut gui, 4);
    // Replayed receipt 1 must not retire outstanding control 4.
    release_receipt(&mut core, &mut gui, 1);
    pump(|| {
        core.poll_once().unwrap();
        gui.with_next_event(|_| ()).is_err()
    });
    assert!(gui.is_closed());
    assert!(gui.parent.is_none() && gui.clock.is_none());
    core.close();
}

#[test]
fn gui_resource_release_refuses_request_references_and_missing_parent() {
    use contract::command::ReferenceKindV1;
    for missing_parent in [false, true] {
        let (_pool, mut core, mut gui) = encrypted_gui();
        let kind = if missing_parent {
            gui.parent = None;
            ReferenceKindV1::Profile
        } else {
            ReferenceKindV1::Request
        };
        let reference = UntrustedReferenceV1::new(kind, &[0x74; 16]).unwrap();
        assert!(gui.release_resource(&reference).is_err());
        assert!(gui.is_closed());
        assert!(gui.parent.is_none() && gui.clock.is_none());
        assert!(gui.release_resource(&reference).is_err());
        core.close();
    }
}

#[test]
fn gui_observation_no_target_is_inert_on_live_encrypted_owner() {
    let (_pool, mut core, mut gui) = encrypted_gui();
    assert_eq!(gui.consume_observation(1), Ok(ViewControlResultV1::NoView));
    assert_eq!(
        gui.with_observation(1, |_| panic!("no-target callback")),
        Ok(None)
    );
    assert_eq!(gui.stop_observation(1), Ok(ViewControlResultV1::NoView));
    assert_eq!(gui.next_request, Some(1));
    assert_eq!(gui.counts().unwrap().requests, 0);
    assert_eq!(gui.counts().unwrap().retirement_receipts, 0);
    for _ in 0..4 {
        gui.poll_once().unwrap();
        assert!(
            core.with_next_incoming(|_| panic!("no-target operation queued a record"))
                .unwrap()
                .is_none()
        );
    }
    assert!(!gui.is_closed());
    gui.close();
    core.close();
}

#[test]
fn gui_observation_wrappers_refuse_closed_not_ready_missing_parent_and_clock() {
    for fault in 0..4 {
        for operation in 0..3 {
            let (_pool, mut core, mut gui) = encrypted_gui();
            // Private lifetime/phase cuts only, not an alternate bootstrap or
            // native-parent admission path. No observed process is signaled.
            match fault {
                0 => gui.close(),
                1 => gui.phase = Some(Phase::Offer),
                2 => gui.parent = None,
                3 => gui.clock = None,
                _ => unreachable!(),
            }
            match operation {
                0 => assert!(gui.consume_observation(1).is_err()),
                1 => assert!(
                    gui.with_observation(1, |_| panic!("invalid-owner callback"))
                        .is_err()
                ),
                2 => assert!(gui.stop_observation(1).is_err()),
                _ => unreachable!(),
            }
            assert!(gui.is_closed());
            assert!(gui.phase.is_none() && gui.parent.is_none() && gui.clock.is_none());
            core.close();
        }
    }
}

// Fixed syntax fixtures sent through real independent-identity TLS. These
// records do not claim an actual native profile, source, parent admission or GTK.
fn queue_gui_observation_record(
    core: &mut LinuxProtocolOwnerV1,
    gui: &mut LinuxGuiPeerV1,
    record: contract::response::UntrustedResponseV1<'_>,
) {
    let response =
        contract::response::UntrustedResponseEnvelopeV1::new(&[0x73; 16], record).unwrap();
    pump(|| match core.queue_response_candidate(&response).unwrap() {
        ProtocolQueueResultV1::Queued => true,
        ProtocolQueueResultV1::Backpressure => {
            core.poll_once().unwrap();
            gui.poll_once().unwrap();
            false
        }
        ProtocolQueueResultV1::NotReady => panic!("observation fixture not ready"),
    });
}

fn gui_observation_record(
    core: &mut LinuxProtocolOwnerV1,
    gui: &mut LinuxGuiPeerV1,
    record: contract::response::UntrustedResponseV1<'_>,
) -> PeerRequestEventV1 {
    queue_gui_observation_record(core, gui, record);
    let mut received = None;
    pump(|| {
        core.poll_once().unwrap();
        received = gui.with_next_event(|event| event).unwrap();
        received.is_some()
    });
    received.unwrap()
}

fn gui_observation_control(
    core: &mut LinuxProtocolOwnerV1,
    gui: &mut LinuxGuiPeerV1,
    number: u64,
    kind: contract::response::ControlKindV1,
) {
    pump(|| {
        gui.poll_once().unwrap();
        core.with_next_incoming(|record| {
            let crate::IncomingProtocolV1::Control(value) = record else {
                panic!("observation fixture expected control");
            };
            assert_eq!(value.control_number(), number);
            assert_eq!(value.control().kind(), kind);
        })
        .unwrap()
        .is_some()
    });
}

fn install_gui_observation(core: &mut LinuxProtocolOwnerV1, gui: &mut LinuxGuiPeerV1) {
    use contract::{
        command::{CommandKindV1, ReferenceKindV1},
        response::{CompletionV1, EffectDispositionV1, UntrustedResponseV1, ViewKindV1},
    };
    assert_eq!(
        gui.queue_command(UntrustedCommandV1::ObserveLifecycle),
        Ok(GuiCommandQueuedV1::Queued { request_number: 1 })
    );
    pump(|| {
        gui.poll_once().unwrap();
        core.with_next_incoming(|record| {
            assert!(matches!(record, crate::IncomingProtocolV1::Command(value)
                if value.request_id() == 1 && value.command().kind() == CommandKindV1::ObserveLifecycle));
        }).unwrap().is_some()
    });
    let reference = UntrustedReferenceV1::new(ReferenceKindV1::Request, &[0x74; 16]).unwrap();
    assert!(matches!(
        gui_observation_record(
            core,
            gui,
            UntrustedResponseV1::RequestAccepted {
                request_number: 1,
                command: CommandKindV1::ObserveLifecycle,
                request: reference,
            }
        ),
        PeerRequestEventV1::Accepted {
            request_number: 1,
            command: CommandKindV1::ObserveLifecycle
        }
    ));
    let reference = UntrustedReferenceV1::new(ReferenceKindV1::Request, &[0x74; 16]).unwrap();
    assert!(matches!(
        gui_observation_record(
            core,
            gui,
            UntrustedResponseV1::TerminalNotice {
                request_number: 1,
                command: CommandKindV1::ObserveLifecycle,
                request: reference,
                terminal_token: &[0x75; 16],
                completion: CompletionV1::Succeeded,
                effect: EffectDispositionV1::NotApplicable,
                refusal: None,
                view_token: Some(&[0x76; 16]),
            }
        ),
        PeerRequestEventV1::Terminal {
            request_number: 1,
            completion: CompletionV1::Succeeded,
            ..
        }
    ));
    assert!(matches!(
        gui_observation_record(
            core,
            gui,
            UntrustedResponseV1::ViewReady {
                request_number: 1,
                command: CommandKindV1::ObserveLifecycle,
                view_token: &[0x76; 16],
                view_kind: ViewKindV1::LifecycleSubscription,
                projection_generation: 1,
            }
        ),
        PeerRequestEventV1::View(crate::PeerViewEventV1::Ready {
            request_number: 1,
            kind: ViewKindV1::LifecycleSubscription,
        })
    ));
}

fn consume_gui_install(core: &mut LinuxProtocolOwnerV1, gui: &mut LinuxGuiPeerV1) {
    use contract::response::{
        ControlDispositionV1, ControlKindV1, LifecycleStateV1, UntrustedResponseV1,
    };
    assert_eq!(gui.consume_view(1), Ok(ViewControlResultV1::Queued));
    gui_observation_control(core, gui, 1, ControlKindV1::ConsumeView);
    assert!(matches!(
        gui_observation_record(
            core,
            gui,
            UntrustedResponseV1::ViewDelivery {
                control_number: 1,
                view_token: &[0x76; 16],
                projection_generation: 1,
                remaining_age_ms: 5000,
                payload: UntrustedViewV1::LifecycleSubscription {
                    subscription_token: &[0x77; 16],
                    state: LifecycleStateV1::Locked,
                },
            }
        ),
        PeerRequestEventV1::Observation(crate::PeerObservationEventV1::Installed {
            installation_request_number: 1,
            state: LifecycleStateV1::Locked,
        })
    ));
    assert_eq!(
        gui.acknowledge_terminal(1),
        Ok(TerminalRetirementV1::Queued)
    );
    gui_observation_control(core, gui, 2, ControlKindV1::AcknowledgeTerminal);
    assert!(matches!(
        gui_observation_record(
            core,
            gui,
            UntrustedResponseV1::ControlReceipt {
                control_number: 2,
                control: ControlKindV1::AcknowledgeTerminal,
                disposition: ControlDispositionV1::Applied,
            }
        ),
        PeerRequestEventV1::RetirementReceipt {
            control_number: 2,
            disposition: ControlDispositionV1::Applied,
        }
    ));
    assert_eq!(gui.counts().unwrap().requests, 0);
}

fn gui_observation_snapshot(core: &mut LinuxProtocolOwnerV1, gui: &mut LinuxGuiPeerV1) {
    use contract::response::{ControlKindV1, LifecycleStateV1, UntrustedResponseV1, ViewKindV1};
    install_gui_observation(core, gui);
    consume_gui_install(core, gui);
    assert!(matches!(
        gui_observation_record(
            core,
            gui,
            UntrustedResponseV1::ObservationUpdate {
                subscription_token: &[0x77; 16],
                sequence: 2,
                view_token: &[0x78; 16],
                view_kind: ViewKindV1::LifecycleObservation,
                projection_generation: 1,
            }
        ),
        PeerRequestEventV1::Observation(crate::PeerObservationEventV1::Ready {
            installation_request_number: 1,
            sequence: 2,
        })
    ));
    assert_eq!(gui.consume_observation(1), Ok(ViewControlResultV1::Queued));
    gui_observation_control(core, gui, 3, ControlKindV1::ConsumeView);
    assert!(matches!(
        gui_observation_record(
            core,
            gui,
            UntrustedResponseV1::ViewDelivery {
                control_number: 3,
                view_token: &[0x78; 16],
                projection_generation: 1,
                remaining_age_ms: 5000,
                payload: UntrustedViewV1::LifecycleObservation {
                    state: LifecycleStateV1::Locked,
                    terminal: false,
                },
            }
        ),
        PeerRequestEventV1::Observation(crate::PeerObservationEventV1::Available {
            installation_request_number: 1,
            sequence: 2,
        })
    ));
    assert_eq!(
        gui.with_observation(1, |view| matches!(
            view,
            UntrustedViewV1::LifecycleObservation {
                state: LifecycleStateV1::Locked,
                terminal: false
            }
        )),
        Ok(Some(true))
    );
}

#[test]
fn gui_observation_wrappers_survive_install_ack_and_retire_on_actual_end() {
    use contract::response::{ControlKindV1, ObservationEndReasonV1, UntrustedResponseV1};
    let (_pool, mut core, mut gui) = encrypted_gui();
    gui_observation_snapshot(&mut core, &mut gui);
    assert_eq!(gui.stop_observation(1), Ok(ViewControlResultV1::Queued));
    assert_eq!(
        gui.with_observation(1, |_| panic!("stopped view callback")),
        Ok(None)
    );
    gui_observation_control(&mut core, &mut gui, 4, ControlKindV1::StopObservation);
    assert!(matches!(
        gui_observation_record(
            &mut core,
            &mut gui,
            UntrustedResponseV1::ObservationEnded {
                subscription_token: &[0x77; 16],
                sequence: 3,
                reason: ObservationEndReasonV1::Stopped,
            }
        ),
        PeerRequestEventV1::Observation(crate::PeerObservationEventV1::Ended {
            installation_request_number: 1,
            sequence: 3,
            reason: ObservationEndReasonV1::Stopped,
        })
    ));
    assert_eq!(gui.consume_observation(1), Ok(ViewControlResultV1::NoView));
    assert_eq!(gui.stop_observation(1), Ok(ViewControlResultV1::NoView));
    assert_eq!(
        gui.with_observation(1, |_| panic!("ended view callback")),
        Ok(None)
    );
    assert!(!gui.is_closed());
    gui.close();
    core.close();
}

#[test]
fn gui_observation_callback_owner_loss_end_and_unwind_close_whole_owner() {
    use contract::response::{
        ObservationEndReasonV1, UntrustedResponseEnvelopeV1, UntrustedResponseV1,
    };
    for fault in 0..5 {
        let (mut pool, mut core, mut gui) = encrypted_gui();
        gui_observation_snapshot(&mut core, &mut gui);
        // Lose only retained test-owned fences; no process or clock namespace
        // is changed. Already-delivered bytes must not reach the callback.
        if fault == 3 {
            gui.parent = None;
        } else if fault == 4 {
            gui.clock = None;
        }
        let called = std::cell::Cell::new(false);
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            gui.with_observation(1, |_| {
                called.set(true);
                match fault {
                    0 => panic!("fixed observation callback unwind"),
                    1 => pool.close(),
                    2 => {
                        let response = UntrustedResponseEnvelopeV1::new(
                            &[0x73; 16],
                            UntrustedResponseV1::ObservationEnded {
                                subscription_token: &[0x77; 16],
                                sequence: 3,
                                reason: ObservationEndReasonV1::Unavailable,
                            },
                        )
                        .unwrap();
                        assert_eq!(
                            core.queue_response_candidate(&response),
                            Ok(ProtocolQueueResultV1::Queued)
                        );
                        core.poll_once().unwrap();
                    }
                    _ => unreachable!(),
                }
            })
        }));
        assert_eq!(called.get(), fault < 3);
        if fault == 0 {
            assert!(outcome.is_err());
        } else {
            assert_eq!(outcome.unwrap(), Err(GuiPeerErrorV1));
        }
        assert!(gui.is_closed());
        assert!(gui.phase.is_none() && gui.parent.is_none() && gui.clock.is_none());
        core.close();
    }
}

#[cfg(feature = "linux-renderer-startup-evidence")]
mod renderer_adapter {
    use super::*;

    fn owners() -> (crate::StoragePoolV1, LinuxProtocolOwnerV1, LinuxGuiPeerV1) {
        // Actual owned TLS pipes, starting before their handshake. The literal
        // Parent observes an existing parent pidfd only; no stdin claim, child
        // launch, GTK setup or native admission is represented by this helper.
        let clock = ProtocolClock::new().unwrap();
        let core = LocalTlsIdentityV1::core().unwrap();
        let gui = LocalTlsIdentityV1::gui().unwrap();
        let core_public = TlsPublicIdentityV1::new(
            core.public_identity().root_der(),
            core.public_identity().leaf_der(),
        )
        .unwrap();
        let gui_public = TlsPublicIdentityV1::new(
            gui.public_identity().root_der(),
            gui.public_identity().leaf_der(),
        )
        .unwrap();
        let ([ci, co, di, d_o], [gi, go, gdi, gdo]) = pipes();
        let attachment = [0x73; 16];
        let core = LinuxProtocolOwnerV1::core_with_renderer_startup(
            core.bind_peer(gui_public).unwrap(),
            attachment,
            LinuxPipeDescriptorsV1::new(ci, co, di, d_o).unwrap(),
        )
        .unwrap();
        let protocol = LinuxProtocolOwnerV1::gui_with_renderer_startup(
            gui.bind_peer(core_public).unwrap(),
            attachment,
            LinuxPipeDescriptorsV1::new(gi, go, gdi, gdo).unwrap(),
        )
        .unwrap();
        let mut pool = crate::StoragePoolV1::test_isolated();
        let parent = getppid().unwrap();
        let gui = LinuxGuiPeerV1 {
            parent: Some(Parent {
                process: getpid(),
                credentials: current_credentials(),
                expected: UCred {
                    pid: parent,
                    uid: getuid(),
                    gid: getgid(),
                },
                pidfd: pidfd_open(parent, PidfdFlags::NONBLOCK).unwrap(),
            }),
            bootstrap: None,
            clock: Some(clock),
            storage: Some(pool.attach().unwrap()),
            phase: Some(Phase::Protocol(Box::new(protocol))),
            attachment,
            next_request: Some(1),
            source: None,
            renderer_startup: true,
            renderer_reported: false,
        };
        assert_eq!(pool.test_usage().1, 1);
        (pool, core, gui)
    }

    fn transport_ready(core: &mut LinuxProtocolOwnerV1, gui: &mut LinuxGuiPeerV1) {
        pump(|| {
            core.poll_once().unwrap();
            gui.renderer_transport_ready().unwrap() && core.is_renderer_transport_ready().unwrap()
        });
        assert!(matches!(gui.phase, Some(Phase::Protocol(_))));
        assert_eq!(gui.poll_once(), Ok(GuiPeerProgressV1::Starting));
        assert!(!core.is_ready().unwrap());
        assert!(!gui.renderer_reported);
    }

    fn reported(core: &mut LinuxProtocolOwnerV1, gui: &mut LinuxGuiPeerV1) {
        assert_eq!(
            gui.report_renderer_setup(),
            Ok(ProtocolQueueResultV1::Queued)
        );
        assert!(gui.renderer_reported);
        pump(|| {
            assert_eq!(gui.poll_once(), Ok(GuiPeerProgressV1::Starting));
            core.poll_once().unwrap();
            core.renderer_setup_received().unwrap()
        });
        assert!(matches!(gui.phase, Some(Phase::Protocol(_))));
        assert!(!core.is_ready().unwrap());
    }

    fn accepted(core: &mut LinuxProtocolOwnerV1, gui: &mut LinuxGuiPeerV1) {
        assert_eq!(
            core.accept_renderer_setup(),
            Ok(ProtocolQueueResultV1::Queued)
        );
        // Queue admission does not flush the core's acceptance to the GUI.
        assert_eq!(gui.poll_once(), Ok(GuiPeerProgressV1::Starting));
        pump(|| {
            core.poll_once().unwrap();
            gui.poll_once().unwrap() == GuiPeerProgressV1::Encrypted
                && core.renderer_setup_accepted().unwrap()
        });
        assert!(matches!(gui.phase, Some(Phase::Ready(_))));
        assert!(gui.storage.is_none());
        assert_eq!(
            gui.counts(),
            Ok(RequestClientCountsV1 {
                requests: 0,
                pending: 0,
                retirement_receipts: 0,
            })
        );
    }

    fn closed(
        pool: &crate::StoragePoolV1,
        core: &mut LinuxProtocolOwnerV1,
        gui: &mut LinuxGuiPeerV1,
    ) {
        assert!(gui.is_closed());
        assert!(gui.phase.is_none() && gui.storage.is_none());
        assert!(gui.parent.is_none() && gui.clock.is_none() && gui.bootstrap.is_none());
        assert_eq!(gui.require_renderer_startup_mode(), Err(GuiPeerErrorV1));
        assert_eq!(gui.renderer_transport_ready(), Err(GuiPeerErrorV1));
        assert_eq!(gui.report_renderer_setup(), Err(GuiPeerErrorV1));
        assert_eq!(gui.poll_once(), Err(GuiPeerErrorV1));
        assert_eq!(gui.counts(), Err(GuiPeerErrorV1));
        assert_eq!(core.poll_once(), Err(crate::ProtocolErrorV1));
        assert!(core.is_closed());
        assert_eq!(pool.test_usage(), (0, 0));
    }

    #[test]
    fn unreported_mode_and_not_ready_report_preserve_the_real_attempt() {
        let (pool, mut core, mut gui) = owners();
        for _ in 0..3 {
            assert_eq!(gui.require_renderer_startup_mode(), Ok(()));
            assert_eq!(
                gui.report_renderer_setup(),
                Ok(ProtocolQueueResultV1::NotReady)
            );
            assert!(!gui.renderer_reported);
            assert!(matches!(gui.phase, Some(Phase::Protocol(_))));
            assert_eq!(gui.next_request, Some(1));
            assert_eq!(pool.test_usage().1, 1);
        }
        transport_ready(&mut core, &mut gui);
        for _ in 0..3 {
            assert_eq!(gui.require_renderer_startup_mode(), Ok(()));
        }
        reported(&mut core, &mut gui);
        accepted(&mut core, &mut gui);
        gui.close();
        closed(&pool, &mut core, &mut gui);
    }

    #[test]
    fn legacy_peer_refuses_each_renderer_adapter_without_conversion() {
        for operation in 0..3 {
            let (pool, mut core, mut gui) = encrypted_gui();
            let refused = match operation {
                0 => gui.require_renderer_startup_mode().is_err(),
                1 => gui.renderer_transport_ready().is_err(),
                _ => gui.report_renderer_setup().is_err(),
            };
            assert!(refused);
            closed(&pool, &mut core, &mut gui);
        }
    }

    #[test]
    fn surface_mode_guard_refuses_reported_and_actually_ready_peers() {
        for ready in [false, true] {
            let (pool, mut core, mut gui) = owners();
            transport_ready(&mut core, &mut gui);
            reported(&mut core, &mut gui);
            if ready {
                accepted(&mut core, &mut gui);
                // Negative independent phase guard: only local bookkeeping is
                // corrupted AFTER a real Accepted was consumed over TLS. This
                // flag does not manufacture or substitute startup completion.
                gui.renderer_reported = false;
            }
            assert_eq!(gui.require_renderer_startup_mode(), Err(GuiPeerErrorV1));
            closed(&pool, &mut core, &mut gui);
        }
    }

    #[test]
    fn report_alone_stays_starting_and_acceptance_opens_application_sequence_one() {
        let (pool, mut core, mut gui) = owners();
        transport_ready(&mut core, &mut gui);
        reported(&mut core, &mut gui);
        for _ in 0..3 {
            assert_eq!(gui.poll_once(), Ok(GuiPeerProgressV1::Starting));
            assert_eq!(gui.renderer_transport_ready(), Ok(true));
            assert!(matches!(gui.phase, Some(Phase::Protocol(_))));
            assert_eq!(gui.next_request, Some(1));
        }
        accepted(&mut core, &mut gui);
        assert_eq!(gui.renderer_transport_ready(), Ok(true));
        assert!(matches!(
            gui.queue_command(UntrustedCommandV1::ListProfiles),
            Ok(GuiCommandQueuedV1::Queued { request_number: 1 })
        ));
        let mut seen = false;
        pump(|| {
            assert_eq!(gui.poll_once(), Ok(GuiPeerProgressV1::Encrypted));
            core.with_next_incoming(|value| {
                let crate::IncomingProtocolV1::Command(value) = value else {
                    panic!("wrong application family after startup");
                };
                assert_eq!(value.request_id(), 1);
                assert!(matches!(value.command(), UntrustedCommandV1::ListProfiles));
                assert!(!seen);
                seen = true;
            })
            .unwrap();
            seen
        });
        gui.close();
        closed(&pool, &mut core, &mut gui);
    }

    #[test]
    fn application_command_before_acceptance_closes_without_queue_admission() {
        for report in [false, true] {
            let (pool, mut core, mut gui) = owners();
            transport_ready(&mut core, &mut gui);
            if report {
                reported(&mut core, &mut gui);
            }
            assert!(matches!(
                gui.queue_command(UntrustedCommandV1::ListProfiles),
                Err(GuiPeerErrorV1)
            ));
            closed(&pool, &mut core, &mut gui);
        }
    }

    #[test]
    fn duplicate_report_closes_before_and_after_actual_acceptance() {
        for ready in [false, true] {
            let (pool, mut core, mut gui) = owners();
            transport_ready(&mut core, &mut gui);
            reported(&mut core, &mut gui);
            if ready {
                accepted(&mut core, &mut gui);
            }
            assert_eq!(gui.report_renderer_setup(), Err(GuiPeerErrorV1));
            closed(&pool, &mut core, &mut gui);
        }
    }

    #[test]
    fn startup_and_ready_storage_loss_close_the_peer_and_release_its_charge() {
        for (stage, close_pool) in [(0, false), (1, false), (0, true), (1, true), (2, true)] {
            let (mut pool, mut core, mut gui) = owners();
            transport_ready(&mut core, &mut gui);
            if stage >= 1 {
                reported(&mut core, &mut gui);
            }
            if stage == 2 {
                accepted(&mut core, &mut gui);
            }
            assert!(pool.test_usage().0 > 0);
            if close_pool {
                pool.close();
            } else {
                gui.storage.as_mut().unwrap().close();
            }
            assert_eq!(gui.renderer_transport_ready(), Err(GuiPeerErrorV1));
            closed(&pool, &mut core, &mut gui);
        }
    }
}
