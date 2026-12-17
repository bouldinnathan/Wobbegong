//! Bounded protocol and actual dedicated-process tests, never PAM/human evidence.
use super::*;

fn configuration() -> Configuration {
    Configuration {
        artifacts: [[1; 32], [2; 32], [3; 32]],
        policy: ([4; 32], [5; 32]),
    }
}
fn binding() -> Binding {
    let mut binding = Binding {
        attempt: [7; 16],
        challenge: [8; 32],
        digest: [1; 32],
        start: 10,
        deadline: 100,
        time_namespace: (11, 12),
    };
    binding.digest = configuration().digest(&binding).unwrap();
    binding
}

#[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
fn creation_description() -> NativeProfileCreationConsentViewV1 {
    let mut bytes = b"org.wobbegong.profile-create-consent-description.v1\0".to_vec();
    bytes.push(1);
    bytes.extend_from_slice(&[17; 32]);
    NativeProfileCreationConsentViewV1::from_wire(&bytes).unwrap()
}

#[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
#[test]
fn authentication_host_creation_binds_exact_description_and_separates_all_reply_purposes() {
    let host = binding();
    let config = configuration();
    let description = creation_description();
    let operation = Operation::new_creation(
        1,
        host,
        [9; 32],
        "fixture",
        &host,
        &config,
        description.clone(),
    )
    .unwrap();
    let bytes = operation.encode().unwrap();
    assert!(bytes.len() <= protocol::MAX_APPLICATION);
    let parsed = Operation::parse(&bytes, 1, &host, &config).unwrap();
    assert_eq!(parsed.creation.as_ref(), Some(&description));
    assert!(parsed.abandonment.is_none());
    let expected = Reply::for_operation(&operation, 90);
    assert!(Reply::parse(&expected.encode(), &operation).is_ok());
    for kind in [
        protocol::ReplyKind::Account,
        protocol::ReplyKind::Abandonment,
    ] {
        assert!(Reply::parse(&Reply { kind, ..expected }.encode(), &operation).is_err());
    }
    let account = Operation::new(1, host, [9; 32], "fixture", &host, &config).unwrap();
    let abandonment = Operation::new_abandonment(
        1,
        host,
        [9; 32],
        "fixture",
        &host,
        &config,
        NativeAbandonmentConsentViewV1::parse(&[7; 64]).unwrap(),
    )
    .unwrap();
    for other in [&account, &abandonment] {
        let reflected = Reply {
            kind: protocol::ReplyKind::Creation,
            ..Reply::for_operation(other, 90)
        };
        assert!(Reply::parse(&reflected.encode(), other).is_err());
    }
    assert!(Control::parse(&bytes).is_err());
    assert!(Configuration::parse(&bytes, &host).is_err());
    assert!(super::super::super::parse_request(&bytes, &host).is_err());
}

#[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
#[test]
fn authentication_host_creation_rejects_tamper_replay_mixed_purpose_and_renewed_reply() {
    let host = binding();
    let config = configuration();
    let mut operation = Operation::new_creation(
        1,
        host,
        [9; 32],
        "fixture",
        &host,
        &config,
        creation_description(),
    )
    .unwrap();
    let bytes = operation.encode().unwrap();
    for n in 0..bytes.len() {
        assert!(Operation::parse(&bytes[..n], 1, &host, &config).is_err());
        let mut changed = bytes.to_vec();
        changed[n] ^= 1;
        assert!(Operation::parse(&changed, 1, &host, &config).is_err());
    }
    let mut extra = bytes.to_vec();
    extra.push(0);
    assert!(Operation::parse(&extra, 1, &host, &config).is_err());
    assert!(Operation::parse(&bytes, 2, &host, &config).is_err());
    let mut other = host;
    other.challenge[0] ^= 1;
    assert!(Operation::parse(&bytes, 1, &other, &config).is_err());
    for end in [operation.binding.start, operation.binding.deadline + 1] {
        assert!(Reply::parse(&Reply::for_operation(&operation, end).encode(), &operation).is_err());
    }
    assert!(Reply::parse(&Reply::for_operation(&operation, 0).encode(), &operation).is_ok());
    operation.abandonment = Some(NativeAbandonmentConsentViewV1::parse(&[7; 64]).unwrap());
    assert!(operation.encode().is_err());
}

#[cfg(not(feature = "native-linux-profile-creation-ceremony-evidence"))]
#[test]
fn authentication_host_creation_domain_is_unavailable_without_feature() {
    let host = binding();
    let config = configuration();
    let operation = Operation::new(1, host, [9; 32], "fixture", &host, &config).unwrap();
    let bytes = operation.encode().unwrap();
    let mut relabeled = b"org.wobbegong.authentication.host-creation-request.v1".to_vec();
    relabeled.extend_from_slice(
        bytes
            .strip_prefix(b"org.wobbegong.authentication.host-request.v1")
            .unwrap(),
    );
    assert!(Operation::parse(&relabeled, 1, &host, &config).is_err());
}

#[test]
fn authentication_host_abandonment_purpose_binds_description_and_rejects_legacy_reply() {
    let host = binding();
    let config = configuration();
    let description = NativeAbandonmentConsentViewV1::parse(&[7; 64]).unwrap();
    let operation = Operation::new_abandonment(
        1,
        host,
        [9; 32],
        "fixture",
        &host,
        &config,
        description.clone(),
    )
    .unwrap();
    let bytes = operation.encode().unwrap();
    assert!(bytes.len() <= protocol::MAX_APPLICATION);
    let parsed = Operation::parse(&bytes, 1, &host, &config).unwrap();
    assert_eq!(parsed.abandonment.as_ref(), Some(&description));
    let expected = Reply::for_operation(&operation, 90);
    assert!(Reply::parse(&expected.encode(), &operation).is_ok());
    let legacy = Reply {
        kind: protocol::ReplyKind::Account,
        ..expected
    };
    assert!(Reply::parse(&legacy.encode(), &operation).is_err());
    let account = Operation::new(1, host, [9; 32], "fixture", &host, &config).unwrap();
    // Even identical reply correlation fields cannot cross the purpose domain.
    let reflected = Reply {
        kind: protocol::ReplyKind::Abandonment,
        ..Reply::for_operation(&account, 90)
    };
    assert!(Reply::parse(&reflected.encode(), &account).is_err());
    assert!(Control::parse(&bytes).is_err());
    assert!(Configuration::parse(&bytes, &host).is_err());
    assert!(super::super::super::parse_request(&bytes, &host).is_err());
}

#[test]
fn authentication_host_abandonment_rejects_changed_view_and_replayed_request() {
    let host = binding();
    let config = configuration();
    let description = NativeAbandonmentConsentViewV1::parse(&[7; 64]).unwrap();
    let operation =
        Operation::new_abandonment(1, host, [9; 32], "fixture", &host, &config, description)
            .unwrap();
    let bytes = operation.encode().unwrap();
    for n in 0..bytes.len() {
        assert!(Operation::parse(&bytes[..n], 1, &host, &config).is_err());
        let mut changed = bytes.to_vec();
        changed[n] ^= 1;
        assert!(Operation::parse(&changed, 1, &host, &config).is_err());
    }
    let mut extra = bytes.to_vec();
    extra.push(0);
    assert!(Operation::parse(&extra, 1, &host, &config).is_err());
    assert!(Operation::parse(&bytes, 2, &host, &config).is_err());
    let mut other = host;
    other.challenge[0] ^= 1;
    assert!(Operation::parse(&bytes, 1, &other, &config).is_err());
}

#[test]
fn authentication_host_codec_exact_roundtrip_and_domain_separation() {
    let config = configuration();
    let host = binding();
    let bytes = config.encode().unwrap();
    let parsed = Configuration::parse(&bytes, &host).unwrap();
    assert!(parsed.artifacts == config.artifacts && parsed.policy == config.policy);
    let operation = Operation::new(1, host, [9; 32], "fixture", &host, &config).unwrap();
    let bytes = operation.encode().unwrap();
    let parsed = Operation::parse(&bytes, 1, &host, &config).unwrap();
    assert!(
        parsed.binding == operation.binding
            && parsed.scope.eq(&operation.scope)
            && parsed.account.eq(&operation.account)
    );
    for control in [
        Control::Configure,
        Control::Ready(0),
        Control::Ready(1),
        Control::Cancel(1, [1; 32]),
        Control::Acknowledge(1, [1; 32]),
        Control::Stop,
    ] {
        assert!(Control::parse(&control.encode()).unwrap() == control);
        assert!(Operation::parse(&control.encode(), 1, &host, &config).is_err());
    }
    assert!(Control::parse(&bytes).is_err());
    assert!(Configuration::parse(&bytes, &host).is_err());
    assert!(super::super::super::parse_request(&bytes, &host).is_err());
    for end in [0, 90] {
        let reply = Reply {
            kind: protocol::ReplyKind::Account,
            sequence: 1,
            digest: operation.binding.digest,
            end,
        };
        assert_eq!(Reply::parse(&reply.encode(), &operation).unwrap().end, end);
        assert!(Control::parse(&reply.encode()).is_err());
    }
}

#[test]
fn authentication_host_codec_rejects_truncation_trailing_replay_and_changed_context() {
    let config = configuration();
    let host = binding();
    let operation = Operation::new(1, host, [9; 32], "fixture", &host, &config).unwrap();
    let bytes = operation.encode().unwrap();
    for n in 0..bytes.len() {
        assert!(Operation::parse(&bytes[..n], 1, &host, &config).is_err());
    }
    let mut extra = bytes.to_vec();
    extra.push(0);
    assert!(Operation::parse(&extra, 1, &host, &config).is_err());
    assert!(Operation::parse(&bytes, 2, &host, &config).is_err());
    for index in 0..bytes.len() {
        let mut changed = bytes.to_vec();
        changed[index] ^= 1;
        assert!(Operation::parse(&changed, 1, &host, &config).is_err());
    }
    let mut other = host;
    other.challenge[0] ^= 1;
    assert!(Operation::parse(&bytes, 1, &other, &config).is_err());
    let mut other = config;
    other.policy.0[0] ^= 1;
    assert!(Operation::parse(&bytes, 1, &host, &other).is_err());
    for (sequence, end, digest) in [
        (2, 90, operation.binding.digest),
        (1, 101, operation.binding.digest),
        (1, 10, operation.binding.digest),
        (1, 90, [0; 32]),
    ] {
        assert!(
            Reply::parse(
                &Reply {
                    kind: protocol::ReplyKind::Account,
                    sequence,
                    digest,
                    end
                }
                .encode(),
                &operation
            )
            .is_err()
        );
    }
}

#[test]
fn authentication_host_codec_binds_all_configuration_fields_and_rejects_invalid_accounts() {
    let host = binding();
    let config = configuration();
    let bytes = config.encode().unwrap();
    for i in 0..bytes.len() {
        let mut changed = bytes.to_vec();
        changed[i] ^= 1;
        assert!(Configuration::parse(&changed, &host).is_err());
    }
    for n in 0..bytes.len() {
        assert!(Configuration::parse(&bytes[..n], &host).is_err());
    }
    let mut extra = bytes.to_vec();
    extra.push(0);
    assert!(Configuration::parse(&extra, &host).is_err());
    for name in [
        "",
        "root/other",
        " fixture",
        "fixture\0",
        "fixture\n",
        "fíxture",
        &"x".repeat(65),
    ] {
        assert!(Operation::new(1, host, [9; 32], name, &host, &config).is_err());
    }
    for sequence in [0, 1] {
        let scope = if sequence == 0 { [9; 32] } else { [0; 32] };
        assert!(Operation::new(sequence, host, scope, "fixture", &host, &config).is_err());
    }
    let operation = Operation::new(1, host, [9; 32], "fixture", &host, &config).unwrap();
    let mut other = config;
    other.artifacts[0][0] ^= 1;
    assert!(Operation::parse(&operation.encode().unwrap(), 1, &host, &other).is_err());
    for control in [
        Control::Ready(2),
        Control::Acknowledge(2, [7; 32]),
        Control::Cancel(2, [7; 32]),
        Control::Stop,
    ] {
        let bytes = control.encode();
        for n in 0..bytes.len() {
            assert!(Control::parse(&bytes[..n]).is_err());
        }
        let mut extra = bytes;
        extra.push(0);
        assert!(Control::parse(&extra).is_err());
    }
}

fn artifact(name: &str) -> LinuxClientExecutableV1 {
    use sha2::{Digest, Sha256};
    use std::{fs::File, io::Read};
    let path = std::env::var_os(name).expect("own-build fixture artifact is required");
    let mut bytes = Vec::new();
    File::open(&path)
        .unwrap()
        .take(64 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .unwrap();
    assert!(bytes.len() <= 64 * 1024 * 1024);
    LinuxClientExecutableV1::stage_authorized_local_build(
        File::open(path).unwrap(),
        Sha256::digest(bytes).into(),
    )
    .unwrap()
}

#[test]
fn authentication_host_codec_seven_rights_and_bootstrap_domains_are_disjoint() {
    use rustix::{
        net::{AddressFamily, SocketFlags, SocketType, UCred, socketpair, sockopt},
        process::{getgid, getpid, getuid},
    };
    for expected in [0, 4, 6, 7] {
        let (send, receive) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
        .unwrap();
        sockopt::set_socket_passcred(&receive, true).unwrap();
        let (_pipes, rights) = bootstrap::pipes().unwrap();
        let public = std::fs::File::open("/dev/null").unwrap();
        let mut fds: Vec<_> = rights.iter().map(AsFd::as_fd).collect();
        fds.extend([public.as_fd(), public.as_fd(), public.as_fd()]);
        assert!(bootstrap::send(send.as_fd(), b"public fixture", &fds).is_err());
        assert!(bootstrap::send_prompt(send.as_fd(), b"public fixture", &fds).is_err());
        assert!(bootstrap::send_host(send.as_fd(), b"public fixture", &fds).unwrap());
        let who = UCred {
            pid: getpid(),
            uid: getuid(),
            gid: getgid(),
        };
        let result = match expected {
            4 => bootstrap::receive(receive.as_fd(), who, expected),
            6 => bootstrap::receive_prompt(receive.as_fd(), who, expected),
            _ => bootstrap::receive_host(receive.as_fd(), who, expected),
        };
        if expected == 7 {
            assert_eq!(result.unwrap().unwrap().1.len(), 7);
        } else {
            assert!(result.is_err());
        }
    }
    let identity = LocalTlsIdentityV1::authentication_broker().unwrap();
    let binding = binding();
    let host = protocol::packet(1, &binding, identity.public_identity()).unwrap();
    assert!(protocol::parse_packet(&host, 1).unwrap().0 == binding);
    assert!(protocol::parse_packet(&host, 2).is_err());
    assert!(bootstrap::parse(&host, 1).is_err());
    let worker = bootstrap::packet(1, &binding, identity.public_identity()).unwrap();
    assert!(protocol::parse_packet(&worker, 1).is_err());
    let mut prompt = b"org.wobbegong.authentication.prompt-bootstrap.v1".to_vec();
    prompt.extend_from_slice(&worker);
    assert!(protocol::parse_packet(&prompt, 1).is_err());
    for n in 0..host.len() {
        assert!(protocol::parse_packet(&host[..n], 1).is_err());
    }
    let mut trailing = host;
    trailing.push(0);
    assert!(protocol::parse_packet(&trailing, 1).is_err());
}
fn host() -> NativeAuthenticationHostV1 {
    // The false-account peer checks seals but never executes worker/helper or PAM.
    // All artifacts are exact current own-build programs, not release authorization.
    let mut host = NativeAuthenticationHostV1::spawn_authorized(
        artifact("WOBBEGONG_AUTH_HOST"),
        artifact("WOBBEGONG_AUTH_PEER"),
        artifact("WOBBEGONG_AUTH_WORKER"),
        artifact("WOBBEGONG_AUTH_HOST"),
        &TrustedDesktopWaylandV1::new("/tmp/wobbegong-authentication-host-fixture").unwrap(),
        ([1; 32], [2; 32]),
        Instant::now() + Duration::from_secs(5),
    )
    .unwrap();
    drive(|| host.poll_once().unwrap() == NativeAuthenticationHostProgressV1::Ready);
    assert!(host.take_outcome().unwrap().is_none());
    host
}
fn drive(mut step: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(8);
    while !step() {
        assert!(
            Instant::now() < deadline,
            "bounded host fixture did not complete"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}
fn finish(mut host: NativeAuthenticationHostV1) -> std::process::ExitStatus {
    host.begin_cleanup();
    drive(|| {
        let (reaped, late) = host.poll_cleanup().unwrap();
        assert!(!late);
        reaped
    });
    assert_eq!(host.shutdown(), ClientChildStopV1::DirectChildReaped);
    host.child.poll_exit().unwrap().unwrap()
}
fn prompt_children(host: &mut NativeAuthenticationHostV1) -> Vec<rustix::process::Pid> {
    use std::io::Read;
    let pid = host
        .child
        .peer_credentials()
        .unwrap()
        .pid
        .as_raw_nonzero()
        .get();
    let mut bytes = String::new();
    std::fs::File::open(format!("/proc/{pid}/task/{pid}/children"))
        .unwrap()
        .take(1025)
        .read_to_string(&mut bytes)
        .unwrap();
    assert!(bytes.len() <= 1024);
    let children: Vec<_> = bytes
        .split_ascii_whitespace()
        .map(|v| rustix::process::Pid::from_raw(v.parse().unwrap()).unwrap())
        .collect();
    assert!(children.len() <= 1);
    children
}
fn outcome(host: &mut NativeAuthenticationHostV1) -> NativeAuthenticationHostOutcomeV1 {
    drive(|| host.poll_once().unwrap() == NativeAuthenticationHostProgressV1::Finished);
    let result = host.take_outcome().unwrap().unwrap();
    assert!(host.take_outcome().unwrap().is_none());
    result
}

#[test]
#[ignore = "requires exact own-build host/false-abandonment peer/worker artifacts"]
fn authentication_host_process_abandonment_separates_consent_and_retires_cancelled_prompt() {
    let mut host = host();
    let view = NativeAbandonmentConsentViewV1::parse(&[7; 64]).unwrap();
    host.begin_abandonment_request(
        [6; 32],
        "fixture",
        Instant::now() + Duration::from_secs(5),
        view.clone(),
    )
    .unwrap();
    let NativeAuthenticationHostOutcomeV1::AbandonmentConsented(mut check) = outcome(&mut host)
    else {
        panic!("controlled consent missing")
    };
    assert!(check.check_for(&[6; 32], "fixture", &view).is_ok());
    let changed = NativeAbandonmentConsentViewV1::parse(&[8; 64]).unwrap();
    assert!(check.check_for(&[6; 32], "fixture", &changed).is_err());
    assert!(check.check_for(&[6; 32], "fixture", &view).is_err());
    // This explicit false-consent artifact refuses the legacy account purpose.
    host.begin_request([6; 32], "fixture", Instant::now() + Duration::from_secs(5))
        .unwrap();
    assert!(matches!(
        outcome(&mut host),
        NativeAuthenticationHostOutcomeV1::Refused
    ));
    host.begin_abandonment_request(
        [6; 32],
        "fixture_hold",
        Instant::now() + Duration::from_secs(5),
        view,
    )
    .unwrap();
    drive(|| {
        host.poll_once().unwrap();
        !prompt_children(&mut host).is_empty()
    });
    assert!(host.take_outcome().unwrap().is_none());
    host.cancel_request().unwrap();
    assert!(matches!(
        outcome(&mut host),
        NativeAuthenticationHostOutcomeV1::Refused
    ));
    assert_eq!(prompt_children(&mut host).len(), 0);
    assert!(finish(host).success());
}

#[test]
#[ignore = "requires exact own-build credential host/false-account peer/worker artifacts"]
fn authentication_host_process_repeats_only_after_exact_retirement_and_keeps_receipts_distinct() {
    let mut host = host();
    assert!(NativeAuthenticationHostV1::application_backing_bound() <= 256 * 1024);
    assert_eq!(
        format!("{host:?}"),
        "NativeAuthenticationHostV1([redacted])"
    );
    // Idle host epoch outlives its bootstrap clock; this cannot renew a request.
    assert!(host.epoch.narrow_host_receipt(1).is_err());
    assert_eq!(
        host.poll_once().unwrap(),
        NativeAuthenticationHostProgressV1::Ready
    );
    let mut receipts = Vec::new();
    for index in 1..=3_u8 {
        let scope = [index; 32];
        host.begin_request(scope, "fixture", Instant::now() + Duration::from_secs(5))
            .unwrap();
        let NativeAuthenticationHostOutcomeV1::Checked(mut check) = outcome(&mut host) else {
            panic!("controlled check missing")
        };
        assert!(check.matches_context(&scope));
        check.check_for(&scope, "fixture").unwrap();
        assert!(!check.matches_context(&[index + 1; 32]));
        receipts.push(check);
    }
    assert!(receipts[0].check_for(&[2; 32], "fixture").is_err());
    assert!(receipts[0].check_for(&[1; 32], "fixture").is_err());
    assert!(receipts[1].check_for(&[2; 32], "Fixture").is_err());
    finish(host);
}

#[test]
#[ignore = "requires exact own-build credential host/false-account peer/worker artifacts"]
fn authentication_host_process_refusal_and_early_cancel_do_not_authorize_or_poison_next_request() {
    let mut host = host();
    for cut in 0..3 {
        host.begin_request(
            [7; 32],
            if cut == 0 {
                "fixture_refuse"
            } else {
                "fixture"
            },
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
        if cut != 0 {
            host.cancel_request().unwrap();
            if cut == 2 {
                host.cancel_request().unwrap();
            }
        }
        assert!(matches!(
            outcome(&mut host),
            NativeAuthenticationHostOutcomeV1::Refused
        ));
    }
    host.begin_request([8; 32], "fixture", Instant::now() + Duration::from_secs(5))
        .unwrap();
    assert!(matches!(
        outcome(&mut host),
        NativeAuthenticationHostOutcomeV1::Checked(_)
    ));
    finish(host);
}

#[test]
#[ignore = "requires exact own-build credential host/false-account peer/worker artifacts"]
fn authentication_host_process_expiry_and_crossing_success_stay_refused() {
    let mut host = host();
    host.begin_request(
        [6; 32],
        "fixture_hold",
        Instant::now() + Duration::from_millis(350),
    )
    .unwrap();
    assert!(matches!(
        outcome(&mut host),
        NativeAuthenticationHostOutcomeV1::Refused
    ));
    host.begin_request([7; 32], "fixture", Instant::now() + Duration::from_secs(5))
        .unwrap();
    drive(|| {
        host.poll_once().unwrap();
        host.pending.as_ref().unwrap().reply.is_some()
    });
    host.cancel_request().unwrap();
    assert!(matches!(
        outcome(&mut host),
        NativeAuthenticationHostOutcomeV1::Refused
    ));
    host.begin_request([8; 32], "fixture", Instant::now() + Duration::from_secs(5))
        .unwrap();
    drive(|| host.poll_once().unwrap() == NativeAuthenticationHostProgressV1::Finished);
    assert!(
        host.pending
            .as_mut()
            .unwrap()
            .clock
            .narrow_host_receipt(1)
            .is_err()
    );
    assert!(matches!(
        host.take_outcome().unwrap(),
        Some(NativeAuthenticationHostOutcomeV1::Refused)
    ));
    finish(host);
}

#[test]
#[ignore = "requires exact own-build credential host/false-account peer/worker artifacts"]
fn authentication_host_process_foreign_host_replay_and_lost_host_fail_closed() {
    let mut a = host();
    let mut b = host();
    a.begin_request([3; 32], "fixture", Instant::now() + Duration::from_secs(5))
        .unwrap();
    b.begin_request([3; 32], "fixture", Instant::now() + Duration::from_secs(5))
        .unwrap();
    b.pending = a.pending.take();
    drive(|| b.poll_once().is_err());
    assert!(b.take_outcome().is_err());
    finish(b);
    a.child.request_stop().unwrap();
    drive(|| a.poll_once().is_err());
    assert!(a.take_outcome().is_err());
    finish(a);
}

#[test]
#[ignore = "requires exact own-build credential host/false-account peer/worker artifacts"]
fn authentication_host_process_cleanup_owns_active_prompt_and_sequence_exhaustion_refuses() {
    let mut active = host();
    active
        .begin_request(
            [4; 32],
            "fixture_hold",
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
    // Positively observe the exact host's one child; elapsed time alone is not
    // evidence that a credential process existed or that shutdown owned it.
    let mut prompt = None;
    drive(|| {
        active.poll_once().unwrap();
        if let Some(pid) = prompt_children(&mut active).first() {
            prompt = Some(
                rustix::process::pidfd_open(*pid, rustix::process::PidfdFlags::NONBLOCK).unwrap(),
            );
        }
        prompt.is_some()
    });
    assert!(finish(active).success());
    let mut fds = [rustix::event::PollFd::new(
        prompt.as_ref().unwrap(),
        rustix::event::PollFlags::IN,
    )];
    assert_eq!(
        rustix::event::poll(
            &mut fds,
            Some(&rustix::time::Timespec {
                tv_sec: 0,
                tv_nsec: 0
            })
        )
        .unwrap(),
        1
    );
    assert!(fds[0].revents().contains(rustix::event::PollFlags::IN));
    let mut exhausted = host();
    exhausted.sequence = u64::MAX;
    assert!(
        exhausted
            .begin_request([5; 32], "fixture", Instant::now() + Duration::from_secs(5))
            .is_err()
    );
    assert!(exhausted.poll_once().is_err());
    finish(exhausted);
}

#[test]
#[ignore = "requires exact own-build credential host/false-account peer/worker artifacts"]
fn authentication_host_process_rejects_wrong_lane_premature_ack_and_completed_replay() {
    for case in 0..5 {
        let mut host = host();
        let (lane, bytes) = match case {
            0 => (TlsLaneV1::Control, Control::Configure.encode()),
            1 => (TlsLaneV1::Control, Control::Ready(0).encode()),
            2 => (
                TlsLaneV1::Control,
                Control::Acknowledge(1, [1; 32]).encode(),
            ),
            3 => (TlsLaneV1::Data, Control::Stop.encode()),
            _ => {
                host.begin_request(
                    [4; 32],
                    "fixture_refuse",
                    Instant::now() + Duration::from_secs(5),
                )
                .unwrap();
                let bytes = host.pending.as_ref().unwrap().operation.encode().unwrap();
                assert!(matches!(
                    outcome(&mut host),
                    NativeAuthenticationHostOutcomeV1::Refused
                ));
                (TlsLaneV1::Data, bytes.to_vec())
            }
        };
        let transport = host.transport.as_mut().unwrap();
        let queued = match lane {
            TlsLaneV1::Control => transport.queue_control(&bytes),
            TlsLaneV1::Data => transport.queue_data(&bytes),
        };
        assert_eq!(queued.unwrap(), TlsQueueResultV1::Queued);
        drive(|| host.poll_once().is_err());
        assert!(host.take_outcome().is_err());
        assert!(!finish(host).success());
    }
}

#[test]
#[ignore = "requires exact own-build credential host/false-account peer/worker artifacts"]
fn authentication_host_process_transport_loss_reaps_observed_prompt_without_parent_stop() {
    let mut host = host();
    host.begin_request(
        [5; 32],
        "fixture_hold",
        Instant::now() + Duration::from_secs(5),
    )
    .unwrap();
    let mut prompt = None;
    drive(|| {
        host.poll_once().unwrap();
        if let Some(pid) = prompt_children(&mut host).first() {
            prompt = Some(
                rustix::process::pidfd_open(*pid, rustix::process::PidfdFlags::NONBLOCK).unwrap(),
            );
        }
        prompt.is_some()
    });
    // Close only the parent's encrypted pipes. The actual host must detect EOF,
    // stop and reap its observed prompt before exiting; the test sends no stop.
    host.transport = None;
    let mut status = None;
    drive(|| {
        status = host.child.poll_exit().unwrap();
        status.is_some()
    });
    assert!(!status.unwrap().success());
    let mut fds = [rustix::event::PollFd::new(
        prompt.as_ref().unwrap(),
        rustix::event::PollFlags::IN,
    )];
    assert_eq!(
        rustix::event::poll(
            &mut fds,
            Some(&rustix::time::Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            }),
        )
        .unwrap(),
        1
    );
    assert!(fds[0].revents().contains(rustix::event::PollFlags::IN));
    assert!(host.take_outcome().is_err());
    finish(host);
}
