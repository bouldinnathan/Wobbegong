use super::super::tests::{Fixture, OwnedChild, deadline};
use super::*;
use rustix::{
    fd::AsFd,
    net::{AddressFamily, RecvFlags, SocketAddrUnix, SocketFlags, SocketType, sockopt},
};
use std::{
    collections::VecDeque, fs::File, io::IoSlice, mem::MaybeUninit, path::PathBuf, time::Duration,
};

const SCOPE: [u8; 32] = [0x5e; 32]; // Synthetic test context only.
const CAPACITY_PADDING: &[u8] = b"test-only socket capacity control";
const HELPER: &str = "integration_evidence::native_authentication_attempts::peer::encrypted::tests::helper_channel_child";

#[test]
fn public_codecs_require_exact_roles_nonces_certificates_and_bounds() {
    let identity = LocalTlsIdentityV1::authentication_worker().unwrap();
    let packet = public_packet(2, &[7; 32], identity.public_identity()).unwrap();
    assert!(parse_public(&packet, 2, &[7; 32]).is_ok());
    for bytes in [&packet[..packet.len() - 1], &packet[..DOMAIN.len()], b""] {
        assert!(parse_public(bytes, 2, &[7; 32]).is_err());
    }
    for (role, nonce) in [(1, [7; 32]), (2, [8; 32]), (3, [7; 32]), (2, [0; 32])] {
        assert!(parse_public(&packet, role, &nonce).is_err());
    }
    let mut extra = packet.clone();
    extra.push(0);
    assert!(parse_public(&extra, 2, &[7; 32]).is_err());
    assert!(parse_public(&vec![0; PUBLIC_MAX + 1], 2, &[7; 32]).is_err());
    let mut huge = packet.clone();
    huge[DOMAIN.len() + 33..DOMAIN.len() + 35].copy_from_slice(&4097_u16.to_be_bytes());
    assert!(parse_public(&huge, 2, &[7; 32]).is_err());
    assert_ne!(transcript(&packet, &extra), transcript(&extra, &packet));
    assert!(!packet.windows(32).any(|x| x == SCOPE));
}

#[test]
fn cipher_and_application_records_have_fixed_separate_shapes() {
    for lane in LANES {
        for n in [1, CHUNK] {
            let packet = tls_packet(lane, &vec![42; n]).unwrap();
            let (actual, data) = parse_tls(&packet).unwrap();
            assert_eq!(actual, lane);
            assert_eq!(data.len(), n);
        }
        assert!(tls_packet(lane, &[]).is_err());
        assert!(tls_packet(lane, &vec![0; CHUNK + 1]).is_err());
    }
    let request = application(1, &SCOPE, None).unwrap();
    assert_eq!(request.len(), APPLICATION.len() + 33);
    assert!(parse_tls(&request).is_err());
    for role in [2, 3] {
        assert_eq!(
            application(role, &SCOPE, Some(&[9; 32])).unwrap().len(),
            APPLICATION.len() + 65
        );
        assert!(application(role, &SCOPE, None).is_err());
        assert!(application(role, &SCOPE, Some(&[0; 32])).is_err());
    }
    assert!(application(1, &SCOPE, Some(&[9; 32])).is_err());
    assert!(application(1, &[0; 32], None).is_err());
    assert!(application(4, &SCOPE, Some(&[9; 32])).is_err());
}

#[test]
fn transcript_work_is_cumulatively_bounded_not_just_per_packet() {
    let mut packets = Budget::default();
    for _ in 0..PACKETS_MAX {
        packets.charge(1).unwrap();
    }
    assert_eq!(packets.charge(1), Err(REFUSED));
    let mut bytes = Budget::default();
    for _ in 0..TRANSCRIPT_MAX / CHUNK {
        bytes.charge(CHUNK).unwrap();
    }
    assert_eq!(bytes.charge(1), Err(REFUSED));
    assert_eq!(Budget::default().charge(0), Err(REFUSED));
    assert_eq!(
        Budget {
            packets: usize::MAX,
            bytes: 0
        }
        .charge(1),
        Err(REFUSED)
    );
    assert_eq!(
        Budget {
            packets: 0,
            bytes: usize::MAX
        }
        .charge(1),
        Err(REFUSED)
    );
}

fn child(fixture: &Fixture, fault: &str) -> OwnedChild {
    fixture.child_with_helper(fault, HELPER)
}
fn drive(
    owner: &mut NativeAuthenticationAttemptChannelV1,
    ledger: &mut NativeAuthenticationAttemptLedgerV1,
) -> Result<bool> {
    let end = deadline();
    loop {
        let result = owner.poll_debit(ledger);
        if result != Ok(false) {
            return result;
        }
        assert!(Instant::now() < end, "bounded encrypted exchange");
        std::thread::sleep(Duration::from_millis(2));
    }
}
fn stopped(owner: &NativeAuthenticationAttemptChannelV1) {
    assert!(owner.peer.spent && owner.peer.socket.is_none());
    assert!(
        owner.offer.is_none()
            && owner.pair.is_none()
            && owner.input.is_none()
            && owner.output.is_none()
    );
    assert_eq!(*owner.scope, [0; 32]);
    assert_eq!(*owner.confirmation, [0; 32]);
    assert_eq!(
        format!("{owner:?}"),
        "NativeAuthenticationAttemptChannelV1([REDACTED])"
    );
}

#[test]
#[ignore = "actual isolated two-identity namespace and fresh persistent root required"]
fn native_channel_matches_encrypted_context_charges_once_and_survives_reopen() {
    let fixture = Fixture::new();
    let mut ledger = fixture.ledger();
    ledger.provision(fixture.uid, deadline()).unwrap();
    let before = fixture.bytes();
    let mut client = child(&fixture, "good");
    let mut owner = ledger
        .begin_encrypted_peer_debit(fixture.accept(&mut client), deadline())
        .unwrap();
    assert_eq!(fixture.bytes(), before);
    assert_eq!(drive(&mut owner, &mut ledger), Ok(true));
    stopped(&owner);
    assert_ne!(fixture.bytes(), before);
    assert_eq!(owner.poll_debit(&mut ledger), Err(REFUSED));
    client.wait();
    let charged = fixture.bytes();
    drop(ledger);
    let mut ledger = fixture.ledger();
    let mut client = child(&fixture, "cooldown");
    let mut owner = ledger
        .begin_encrypted_peer_debit(fixture.accept(&mut client), deadline())
        .unwrap();
    assert_eq!(drive(&mut owner, &mut ledger), Err(REFUSED));
    assert_eq!(fixture.bytes(), charged);
    stopped(&owner);
    client.wait();
}

#[test]
#[ignore = "actual isolated two-identity namespace and fresh persistent root required"]
fn native_channel_bad_bootstrap_or_tls_context_never_debits() {
    for fault in [
        "bootstrap-nonce",
        "bootstrap-extra",
        "bootstrap-oversize",
        "bootstrap-rights",
        "tls-transcript",
        "tls-pin",
        "tls-packet-budget",
        "tls-tamper",
        "tls-cross-lane",
        "forward",
        "plaintext",
    ] {
        let fixture = Fixture::new();
        let mut ledger = fixture.ledger();
        ledger.provision(fixture.uid, deadline()).unwrap();
        let before = fixture.bytes();
        let mut client = child(&fixture, fault);
        let mut owner = ledger
            .begin_encrypted_peer_debit(fixture.accept(&mut client), deadline())
            .unwrap();
        let fds = std::fs::read_dir("/proc/self/fd").unwrap().count();
        assert_eq!(drive(&mut owner, &mut ledger), Err(REFUSED), "{fault}");
        assert_eq!(
            std::fs::read_dir("/proc/self/fd").unwrap().count(),
            fds - 1,
            "{fault}"
        );
        assert_eq!(fixture.bytes(), before, "{fault}");
        stopped(&owner);
        client.wait();
    }
}

#[test]
#[ignore = "actual isolated two-identity namespace and fresh persistent root required"]
fn native_channel_wrong_or_extra_application_cannot_confirm() {
    for fault in [
        "context",
        "request-role",
        "request-extra",
        "data-request",
        "duplicate-request",
        "early-confirmation",
        "confirmation-nonce",
        "confirmation-context",
    ] {
        let fixture = Fixture::new();
        let mut ledger = fixture.ledger();
        ledger.provision(fixture.uid, deadline()).unwrap();
        let before = fixture.bytes();
        let mut client = child(&fixture, fault);
        let mut owner = ledger
            .begin_encrypted_peer_debit(fixture.accept(&mut client), deadline())
            .unwrap();
        assert_eq!(drive(&mut owner, &mut ledger), Err(REFUSED), "{fault}");
        if matches!(
            fault,
            "context" | "request-role" | "request-extra" | "data-request" | "early-confirmation"
        ) {
            assert_eq!(fixture.bytes(), before, "{fault}");
        } else if fault.starts_with("confirmation-") {
            assert_ne!(fixture.bytes(), before, "{fault}");
        }
        stopped(&owner);
        client.wait();
    }
}

#[test]
#[ignore = "actual isolated two-identity namespace and fresh persistent root required"]
fn native_channel_cancellation_and_peer_loss_do_not_refund() {
    for action in ["cancel", "drop", "death"] {
        let fixture = Fixture::new();
        let mut ledger = fixture.ledger();
        ledger.provision(fixture.uid, deadline()).unwrap();
        let before = fixture.bytes();
        let mut client = child(&fixture, "withhold-confirmation");
        let mut owner = ledger
            .begin_encrypted_peer_debit(fixture.accept(&mut client), deadline())
            .unwrap();
        let end = deadline();
        while owner.phase == Phase::Request {
            assert_eq!(owner.poll_debit(&mut ledger), Ok(false));
            assert!(Instant::now() < end);
            std::thread::sleep(Duration::from_millis(2));
        }
        assert_ne!(fixture.bytes(), before);
        let charged = fixture.bytes();
        match action {
            "cancel" => {
                owner.cancel();
                stopped(&owner);
                assert_eq!(owner.poll_debit(&mut ledger), Err(REFUSED));
            }
            "drop" => drop(owner),
            "death" => {
                client.kill_reap();
                assert_eq!(owner.poll_debit(&mut ledger), Err(REFUSED));
                stopped(&owner);
            }
            _ => unreachable!(),
        }
        assert_eq!(fixture.bytes(), charged);
        assert_eq!(
            fixture.ledger().debit(fixture.uid, deadline()),
            Err(REFUSED)
        );
        if action != "death" {
            client.wait();
        }
    }
}

#[test]
#[ignore = "actual isolated two-identity namespace and fresh persistent root required"]
fn native_channel_original_deadline_expires_before_and_after_debit() {
    for fault in ["withhold-bootstrap", "withhold-confirmation"] {
        let fixture = Fixture::new();
        let mut ledger = fixture.ledger();
        ledger.provision(fixture.uid, deadline()).unwrap();
        let before = fixture.bytes();
        let mut client = child(&fixture, fault);
        let socket = fixture.accept(&mut client);
        let end = Instant::now() + Duration::from_millis(750);
        let mut owner = ledger.begin_encrypted_peer_debit(socket, end).unwrap();
        let original_boot = owner.peer.deadline.end;
        assert_eq!(drive(&mut owner, &mut ledger), Err(REFUSED));
        assert!(Instant::now() >= end);
        assert_eq!(owner.peer.deadline.end, original_boot);
        assert_eq!(fixture.bytes() == before, fault == "withhold-bootstrap");
        stopped(&owner);
        client.wait();
    }
}

#[test]
#[ignore = "actual isolated two-identity namespace and fresh persistent root required"]
fn native_channel_queued_ciphertext_preserves_backpressure_and_budget() {
    let fixture = Fixture::new();
    let mut ledger = fixture.ledger();
    ledger.provision(fixture.uid, deadline()).unwrap();
    let mut client = child(&fixture, "slow-read");
    let mut owner = ledger
        .begin_encrypted_peer_debit(fixture.accept(&mut client), deadline())
        .unwrap();
    sockopt::set_socket_send_buffer_size(owner.peer.socket.as_ref().unwrap(), 1024).unwrap();
    let end = deadline();
    let mut retained = false;
    let mut unchanged_retry = false;
    let mut filled = false;
    loop {
        if !filled && owner.pair.is_some() {
            // Actual owned kernel-queue pressure, not a pretend EAGAIN hook.
            // Only the synthetic slow-reader recognizes this public fixture
            // padding; production parsers have no such exception.
            for _ in 0..64 {
                if !owner.send(CAPACITY_PADDING).unwrap() {
                    filled = true;
                    break;
                }
            }
            assert!(filled, "must actually reach kernel send backpressure");
        }
        let before = owner.output.clone();
        let budget = (owner.sent.bytes, owner.sent.packets);
        let result = owner.poll_debit(&mut ledger);
        retained |= owner.output.is_some();
        unchanged_retry |= before.is_some()
            && before == owner.output
            && budget == (owner.sent.bytes, owner.sent.packets);
        if result != Ok(false) {
            assert_eq!(result, Ok(true));
            break;
        }
        assert!(Instant::now() < end);
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(
        filled && retained && unchanged_retry,
        "must observe an actual EAGAIN-retained retry"
    );
    stopped(&owner);
    client.wait();
}

#[test]
#[ignore = "actual isolated two-identity namespace and fresh persistent root required"]
fn native_channel_concurrent_encrypted_requests_share_the_account_budget() {
    let fixture = Fixture::new();
    let mut ledger = fixture.ledger();
    ledger.provision(fixture.uid, deadline()).unwrap();
    let mut exchanges = Vec::new();
    let mut challenges = std::collections::HashSet::new();
    for _ in 0..4 {
        let mut client = child(&fixture, "cooldown");
        let owner = ledger
            .begin_encrypted_peer_debit(fixture.accept(&mut client), deadline())
            .unwrap();
        assert!(challenges.insert(owner.peer.challenge));
        exchanges.push((owner, client, None));
    }
    let end = deadline();
    while exchanges.iter().any(|(_, _, result)| result.is_none()) {
        for (owner, _, terminal) in &mut exchanges {
            if terminal.is_none() {
                let result = owner.poll_debit(&mut ledger);
                if result != Ok(false) {
                    *terminal = Some(result);
                    stopped(owner);
                }
            }
        }
        assert!(Instant::now() < end);
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(
        exchanges
            .iter()
            .filter(|(_, _, r)| *r == Some(Ok(true)))
            .count(),
        1
    );
    assert_eq!(
        exchanges
            .iter()
            .filter(|(_, _, r)| *r == Some(Err(REFUSED)))
            .count(),
        3
    );
    for (_, mut client, _) in exchanges {
        client.wait();
    }
    assert_eq!(
        fixture.ledger().debit(fixture.uid, deadline()),
        Err(REFUSED)
    );
}

#[test]
#[ignore = "actual isolated two-identity namespace and fresh persistent root required"]
fn native_channel_fragmented_ordered_ciphertext_can_complete() {
    let fixture = Fixture::new();
    let mut ledger = fixture.ledger();
    ledger.provision(fixture.uid, deadline()).unwrap();
    let mut client = child(&fixture, "fragmented");
    let mut owner = ledger
        .begin_encrypted_peer_debit(fixture.accept(&mut client), deadline())
        .unwrap();
    assert_eq!(drive(&mut owner, &mut ledger), Ok(true));
    assert!(owner.received.packets > 20);
    stopped(&owner);
    client.wait();
}

fn no_plain_context(bytes: &[u8]) {
    assert!(!bytes.windows(32).any(|x| x == SCOPE));
}
fn receive(socket: &OwnedFd) -> Result<Option<Vec<u8>>> {
    let mut buffer = [0; PUBLIC_MAX + 1];
    match net::recv(socket, &mut buffer, RecvFlags::DONTWAIT) {
        Ok((n, actual)) if n > 0 && n == actual && n <= PUBLIC_MAX => {
            no_plain_context(&buffer[..n]);
            Ok(Some(buffer[..n].to_vec()))
        }
        Err(Errno::AGAIN | Errno::INTR) => Ok(None),
        _ => Err(REFUSED),
    }
}
fn send(socket: &OwnedFd, bytes: &[u8]) -> Result<bool> {
    match net::send(socket, bytes, SendFlags::DONTWAIT | SendFlags::NOSIGNAL) {
        Ok(n) if n == bytes.len() => Ok(true),
        Err(Errno::AGAIN | Errno::INTR) => Ok(false),
        _ => Err(REFUSED),
    }
}
fn send_all(socket: &OwnedFd, bytes: &[u8]) {
    let end = deadline();
    while !send(socket, bytes).unwrap() {
        assert!(Instant::now() < end);
        std::thread::sleep(Duration::from_millis(2));
    }
}
fn await_close(socket: &OwnedFd) {
    let end = deadline();
    loop {
        if receive(socket).is_err() {
            return;
        }
        assert!(Instant::now() < end);
        std::thread::sleep(Duration::from_millis(2));
    }
}
fn connect_channel(fault: &str) -> Option<(OwnedFd, Pair)> {
    let socket = fixture_socket(fault);
    if fault == "forward" {
        forward_bootstrap(&socket);
        return None;
    }
    let end = deadline();
    let offer = loop {
        if let Some(bytes) = receive(&socket).unwrap() {
            break bytes;
        }
        assert!(Instant::now() < end);
        std::thread::sleep(Duration::from_millis(2));
    };
    let nonce: [u8; 32] = offer[DOMAIN.len() + 1..DOMAIN.len() + 33]
        .try_into()
        .unwrap();
    let public = parse_public(&offer, 1, &nonce).unwrap();
    if fault == "withhold-bootstrap" {
        await_close(&socket);
        return None;
    }
    let identity = LocalTlsIdentityV1::authentication_worker().unwrap();
    let mut reply = public_packet(2, &nonce, identity.public_identity()).unwrap();
    match fault {
        "bootstrap-nonce" => reply[DOMAIN.len() + 1] ^= 1,
        "bootstrap-extra" => reply.push(0),
        "bootstrap-oversize" => reply.resize(PUBLIC_MAX + 32, 0),
        _ => {}
    }
    if fault == "bootstrap-rights" {
        send_rights(&socket, &reply);
    } else {
        send_all(&socket, &reply);
    }
    if fault.starts_with("bootstrap-") || fault == "forwarded" {
        await_close(&socket);
        return None;
    }
    if fault == "plaintext" {
        send_all(&socket, &application(1, &SCOPE, None).unwrap());
        await_close(&socket);
        return None;
    }
    let material = if fault == "tls-pin" {
        LocalTlsIdentityV1::authentication_worker()
            .unwrap()
            .bind_peer(public)
            .unwrap()
    } else {
        identity.bind_peer(public).unwrap()
    };
    let mut context = transcript(&offer, &reply);
    if fault == "tls-transcript" {
        context[0] ^= 1;
    }
    let pair = Pair::worker(material, nonce[..16].try_into().unwrap(), nonce, context).unwrap();
    Some((socket, pair))
}
fn fixture_socket(fault: &str) -> OwnedFd {
    if fault == "forwarded" {
        return rustix::io::fcntl_dupfd_cloexec(std::io::stdin(), 3).unwrap();
    }
    let socket = net::socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )
    .unwrap();
    let path = PathBuf::from(std::env::var_os("WBG_PEER_SOCKET").unwrap());
    net::connect(&socket, &SocketAddrUnix::new(path).unwrap()).unwrap();
    assert!(sockopt::socket_peercred(&socket).unwrap().uid.is_root());
    socket
}
fn forward_bootstrap(socket: &OwnedFd) {
    use std::process::{Command, Stdio};
    let copy = rustix::io::fcntl_dupfd_cloexec(socket, 3).unwrap();
    let child = Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", HELPER])
        .env_clear()
        .env("WBG_PEER_FAULT", "forwarded")
        .stdin(Stdio::from(copy))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    OwnedChild(child).wait();
    await_close(socket);
}
fn send_rights(socket: &OwnedFd, reply: &[u8]) {
    use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage};
    let file = File::open("/dev/null").unwrap();
    let rights = [file.as_fd(); 8];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(8))];
    let mut ancillary = SendAncillaryBuffer::new(&mut space);
    assert!(ancillary.push(SendAncillaryMessage::ScmRights(&rights)));
    assert_eq!(
        net::sendmsg(
            socket,
            &[IoSlice::new(reply)],
            &mut ancillary,
            SendFlags::NOSIGNAL
        )
        .unwrap(),
        reply.len()
    );
}
fn fixture_request(fault: &str) -> Result<(Lane, Zeroizing<Vec<u8>>)> {
    let context = SCOPE;
    let mut body = if fault == "early-confirmation" {
        application(3, &context, Some(&[8; 32]))?
    } else {
        application(1, &context, None)?
    };
    if fault == "context" {
        body[APPLICATION.len() + 1..APPLICATION.len() + 33].fill(0);
    }
    if fault == "request-role" {
        body[APPLICATION.len()] = 2;
    }
    if fault == "request-extra" {
        body.push(0);
    }
    let lane = if fault == "data-request" {
        Lane::Data
    } else {
        Lane::Control
    };
    Ok((lane, body))
}
fn fixture_confirmation(fault: &str, bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    assert_eq!(bytes.len(), APPLICATION.len() + 65);
    let mut confirm: [u8; 32] = bytes[APPLICATION.len() + 33..].try_into().unwrap();
    assert_eq!(bytes, application(2, &SCOPE, Some(&confirm))?.as_slice());
    if fault == "confirmation-nonce" {
        confirm[0] ^= 1;
    }
    let context = if fault == "confirmation-context" {
        [0x6e; 32]
    } else {
        SCOPE
    };
    application(3, &context, Some(&confirm))
}
fn fixture_drain(pair: &mut Pair, output: &mut VecDeque<Vec<u8>>, fault: &str) -> Result<()> {
    for lane in LANES {
        let mut bytes = [0; CHUNK];
        let n = checked(pair.drain_tls(lane, &mut bytes))?;
        if n == 0 {
            continue;
        }
        if fault == "tls-tamper" {
            bytes[n - 1] ^= 1;
        }
        let lane = if fault == "tls-cross-lane" {
            Lane::Data
        } else {
            lane
        };
        let fragment = match fault {
            "tls-packet-budget" => 1,
            "fragmented" => 64,
            _ => CHUNK,
        };
        for chunk in bytes[..n].chunks(fragment) {
            output.push_back(tls_packet(lane, chunk)?);
        }
    }
    Ok(())
}
#[test]
#[ignore = "exact owned synthetic subprocess only, not a product client"]
fn helper_channel_child() {
    let fault = std::env::var("WBG_PEER_FAULT").unwrap();
    let Some((socket, mut pair)) = connect_channel(&fault) else {
        return;
    };
    let end = deadline();
    let tls_fault = fault.starts_with("tls-");
    let mut output = VecDeque::<Vec<u8>>::new();
    let mut input: Option<Input> = None;
    let mut request_sent = false;
    let mut confirmation_sent = false;
    let mut started = false;
    let mut duplicate = false;
    let mut receipt_seen = false;
    let slow_until = Instant::now() + Duration::from_millis(80);
    loop {
        assert!(Instant::now() < end, "bounded synthetic encrypted client");
        let step = (|| -> Result<()> {
            if let Some(bytes) = output.front() {
                no_plain_context(bytes);
                if send(&socket, bytes)? {
                    started = true;
                    output.pop_front();
                }
            }
            if input.is_none()
                && (fault != "slow-read" || Instant::now() >= slow_until)
                && let Some(bytes) = receive(&socket)?
            {
                if fault == "slow-read" && bytes == CAPACITY_PADDING {
                    return Ok(());
                }
                let (lane, bytes) = parse_tls(&bytes)?;
                input = Some(Input {
                    lane,
                    bytes: bytes.to_vec(),
                    used: 0,
                });
            }
            if let Some(value) = &mut input {
                value.used += checked(pair.ingest_tls(value.lane, &value.bytes[value.used..]))?;
                if value.used == value.bytes.len() {
                    input = None;
                }
            }
            if pair.is_paired() && !request_sent {
                let (lane, body) = fixture_request(&fault)?;
                if checked(pair.queue_application(lane, &body))? == TlsQueueResultV1::Queued {
                    request_sent = true;
                }
            } else if request_sent
                && fault == "duplicate-request"
                && !duplicate
                && checked(pair.queue_application(Lane::Control, &application(1, &SCOPE, None)?))?
                    == TlsQueueResultV1::Queued
            {
                duplicate = true;
            }
            if let Some(body) = checked(pair.take_application(Lane::Control))? {
                assert!(request_sent && !receipt_seen);
                let confirmation = fixture_confirmation(&fault, body.as_bytes())?;
                receipt_seen = true;
                if !matches!(
                    fault.as_str(),
                    "withhold-confirmation" | "duplicate-request"
                ) {
                    assert_eq!(
                        checked(pair.queue_application(Lane::Control, &confirmation))?,
                        TlsQueueResultV1::Queued
                    );
                    confirmation_sent = true;
                }
            }
            assert!(checked(pair.take_application(Lane::Data))?.is_none());
            if output.is_empty() {
                fixture_drain(&mut pair, &mut output, &fault)?;
            }
            Ok(())
        })();
        if step.is_err() {
            assert!(started);
            if matches!(fault.as_str(), "good" | "slow-read" | "fragmented") {
                assert!(receipt_seen && confirmation_sent && output.is_empty());
            } else if !tls_fault {
                assert!(request_sent);
            }
            return;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}
