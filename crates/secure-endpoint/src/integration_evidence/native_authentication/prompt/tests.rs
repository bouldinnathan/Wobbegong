use super::super::channel::LocalTlsIdentityV1;
use super::*;

fn setup() -> (Configuration, Binding) {
    let configuration = Configuration {
        request: Request {
            scope: [7; 32],
            module: [8; 32],
            helper: [9; 32],
            username: "fixture".into(),
        },
        worker: [10; 32],
        exec: [11; 32],
        abandonment: None,
        #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
        creation: None,
    };
    let mut binding = Binding {
        attempt: [1; 16],
        challenge: [2; 32],
        digest: [0; 32],
        start: 100,
        deadline: 1000,
        time_namespace: (3, 4),
    };
    binding.digest = configuration.digest(&binding);
    (configuration, binding)
}
#[test]
fn abandonment_configuration_rejects_changed_description_and_legacy_purpose() {
    let (mut configuration, mut binding) = setup();
    let legacy = configuration.encode().unwrap();
    let legacy_binding = binding;
    configuration.abandonment = Some(NativeAbandonmentConsentViewV1::parse(&[7; 64]).unwrap());
    binding.digest = configuration.digest(&binding);
    let bytes = configuration.encode().unwrap();
    assert!(bytes.len() <= 512);
    assert_eq!(
        Configuration::parse(&bytes, &binding)
            .unwrap()
            .encode()
            .unwrap(),
        bytes
    );
    assert!(Configuration::parse(&bytes, &legacy_binding).is_err());
    assert!(Configuration::parse(&legacy, &binding).is_err());
    assert_ne!(configuration.completion(), CHECKED);
    assert_eq!(configuration.completion(), CONSENTED);
    for at in 0..bytes.len() {
        assert!(Configuration::parse(&bytes[..at], &binding).is_err());
        let mut changed = bytes.clone();
        changed[at] ^= 1;
        assert!(Configuration::parse(&changed, &binding).is_err());
    }
    let mut trailing = bytes;
    trailing.push(0);
    assert!(Configuration::parse(&trailing, &binding).is_err());
}
#[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
#[test]
fn creation_configuration_binds_exact_purpose_description_and_original_attempt() {
    let (mut configuration, mut binding) = setup();
    let original_binding = binding;
    let original = configuration.encode().unwrap();
    let mut description = b"org.wobbegong.profile-create-consent-description.v1\0".to_vec();
    description.push(1);
    description.extend_from_slice(&[13; 32]);
    configuration.creation =
        Some(NativeProfileCreationConsentViewV1::from_wire(&description).unwrap());
    binding.digest = configuration.digest(&binding);
    let bytes = configuration.encode().unwrap();
    assert!(bytes.len() <= MAX_CONFIGURATION);
    assert_eq!(
        Configuration::parse(&bytes, &binding)
            .unwrap()
            .encode()
            .unwrap(),
        bytes
    );
    assert_eq!(configuration.completion(), CREATED_CONSENT);
    assert_ne!(configuration.completion(), CHECKED);
    assert_ne!(configuration.completion(), CONSENTED);
    assert!(Configuration::parse(&bytes, &original_binding).is_err());
    assert!(Configuration::parse(&original, &binding).is_err());
    for at in 0..bytes.len() {
        assert!(Configuration::parse(&bytes[..at], &binding).is_err());
        let mut changed = bytes.clone();
        changed[at] ^= 1;
        assert!(Configuration::parse(&changed, &binding).is_err());
    }
    for field in 0..6 {
        let mut changed = binding;
        match field {
            0 => changed.attempt[0] ^= 1,
            1 => changed.challenge[0] ^= 1,
            2 => changed.start += 1,
            3 => changed.deadline += 1,
            4 => changed.time_namespace.0 += 1,
            _ => changed.time_namespace.1 += 1,
        }
        assert!(Configuration::parse(&bytes, &changed).is_err());
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(Configuration::parse(&trailing, &binding).is_err());
    for domain in [CONFIGURE, ABANDON_CONFIGURE] {
        let mut relabeled = domain.to_vec();
        relabeled.extend_from_slice(bytes.strip_prefix(CREATE_CONFIGURE).unwrap());
        assert!(Configuration::parse(&relabeled, &binding).is_err());
    }
    configuration.abandonment = Some(NativeAbandonmentConsentViewV1::parse(&[7; 64]).unwrap());
    assert!(!configuration.valid());
    assert!(configuration.encode().is_err());
}
#[cfg(not(feature = "native-linux-profile-creation-ceremony-evidence"))]
#[test]
fn creation_configuration_is_unavailable_without_creation_feature() {
    let (configuration, binding) = setup();
    let bytes = configuration.encode().unwrap();
    let mut creation = b"org.wobbegong.authentication.prompt-creation-configure.v1".to_vec();
    creation.extend_from_slice(bytes.strip_prefix(CONFIGURE).unwrap());
    assert!(Configuration::parse(&creation, &binding).is_err());
}
#[test]
fn configuration_is_exact_bounded_and_every_byte_is_bound() {
    let (configuration, binding) = setup();
    let bytes = configuration.encode().unwrap();
    let decoded = Configuration::parse(&bytes, &binding).unwrap();
    assert_eq!(decoded.encode().unwrap(), bytes);
    for n in 0..bytes.len() {
        assert!(Configuration::parse(&bytes[..n], &binding).is_err());
    }
    for n in 0..bytes.len() {
        let mut changed = bytes.clone();
        changed[n] ^= 1;
        assert!(Configuration::parse(&changed, &binding).is_err());
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(Configuration::parse(&trailing, &binding).is_err());
    assert!(Configuration::parse(&vec![0; CONFIGURE.len() + 226], &binding).is_err());
}
#[test]
fn outer_challenge_time_namespace_and_attempt_are_not_reusable() {
    let (configuration, binding) = setup();
    let bytes = configuration.encode().unwrap();
    for n in 0..7 {
        let mut changed = binding;
        match n {
            0 => changed.attempt[0] ^= 1,
            1 => changed.challenge[0] ^= 1,
            2 => changed.digest[0] ^= 1,
            3 => changed.start += 1,
            4 => changed.deadline += 1,
            5 => changed.time_namespace.0 += 1,
            _ => changed.time_namespace.1 += 1,
        }
        assert!(Configuration::parse(&bytes, &changed).is_err());
    }
}
#[test]
fn direct_worker_and_prompt_protocols_cannot_substitute() {
    let (configuration, binding) = setup();
    let identity = LocalTlsIdentityV1::authentication_broker().unwrap();
    for role in [1, 2] {
        let outer = packet(role, &binding, identity.public_identity()).unwrap();
        let inner = bootstrap::packet(role, &binding, identity.public_identity()).unwrap();
        assert!(parse_packet(&outer, role).is_ok());
        assert!(bootstrap::parse(&outer, role).is_err());
        assert!(parse_packet(&inner, role).is_err());
        assert!(parse_packet(&outer, 3 - role).is_err());
        let mut trailing = outer.clone();
        trailing.push(0);
        assert!(parse_packet(&trailing, role).is_err());
    }
    let inner = configuration
        .request
        .encode(b"public-fixture-password")
        .unwrap();
    assert!(Configuration::parse(&inner, &binding).is_err());
    assert!(super::super::parse_request(&configuration.encode().unwrap(), &binding).is_err());
    for (outer, inner) in [
        (READY, super::super::READY),
        (CHECKED, super::super::CHECKED),
        (ACK, super::super::ACK),
    ] {
        assert_ne!(outer, inner);
    }
}
#[test]
fn setup_cannot_authorize_zero_or_interchanged_roles_or_unbounded_user() {
    for bad in 0..8 {
        let (mut configuration, _) = setup();
        match bad {
            0 => configuration.worker = [0; 32],
            1 => configuration.exec = [0; 32],
            2 => configuration.exec = configuration.worker,
            3 => configuration.request.scope = [0; 32],
            4 => configuration.request.module = [0; 32],
            5 => configuration.request.helper = [0; 32],
            6 => configuration.request.username = "x".repeat(65),
            _ => configuration.request.username = "fixture\0other".into(),
        }
        assert!(configuration.encode().is_err());
    }
}

fn public_elf() -> (LinuxClientExecutableV1, [u8; 32]) {
    use std::io::Write;
    let fd =
        rustix::fs::memfd_create(c"public-synthetic-elf", rustix::fs::MemfdFlags::CLOEXEC).unwrap();
    let mut file = File::from(fd);
    let mut bytes = [0; 64];
    bytes[..4].copy_from_slice(b"\x7fELF");
    file.write_all(&bytes).unwrap();
    let hash = Sha256::digest(bytes).into();
    (
        LinuxClientExecutableV1::stage_authorized_local_build(file, hash).unwrap(),
        hash,
    )
}

#[test]
fn transferred_artifacts_require_sealed_readonly_bytes_and_matching_pins() {
    let (artifact, hash) = public_elf();
    assert_eq!(artifact_digest(&artifact).unwrap(), hash);
    let received = fcntl_dupfd_cloexec(artifact.executable_fd(), 3).unwrap();
    let staged = receive_artifact(received, hash).unwrap();
    assert_eq!(artifact_digest(&staged).unwrap(), hash);
    let received = fcntl_dupfd_cloexec(artifact.executable_fd(), 3).unwrap();
    assert!(receive_artifact(received, [1; 32]).is_err());
    let unsealed =
        rustix::fs::memfd_create(c"public-unsealed", rustix::fs::MemfdFlags::CLOEXEC).unwrap();
    assert!(receive_artifact(unsealed, hash).is_err());
    let (pipe, _other) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
    assert!(receive_artifact(pipe, hash).is_err());
}

#[test]
fn six_right_prompt_bootstrap_does_not_widen_worker_or_empty_rights_profile() {
    use rustix::{
        net::{AddressFamily, SocketFlags, SocketType, UCred, socketpair, sockopt},
        process::{getgid, getpid, getuid},
    };
    for expected_rights in [0, 4, 6] {
        let (sender, receiver) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
        .unwrap();
        sockopt::set_socket_passcred(&receiver, true).unwrap();
        let (_pipes, rights) = bootstrap::pipes().unwrap();
        let (artifact, _) = public_elf();
        let duplicate = fcntl_dupfd_cloexec(artifact.executable_fd(), 3).unwrap();
        let mut fds: Vec<_> = rights.iter().map(AsFd::as_fd).collect();
        fds.extend([artifact.executable_fd(), duplicate.as_fd()]);
        assert!(bootstrap::send(sender.as_fd(), b"public fixture", &fds).is_err());
        assert!(bootstrap::send_prompt(sender.as_fd(), b"public fixture", &fds).unwrap());
        let who = UCred {
            pid: getpid(),
            uid: getuid(),
            gid: getgid(),
        };
        let result = if expected_rights == 4 {
            bootstrap::receive(receiver.as_fd(), who, 4)
        } else {
            bootstrap::receive_prompt(receiver.as_fd(), who, expected_rights)
        };
        if expected_rights == 6 {
            assert_eq!(result.unwrap().unwrap().1.len(), 6);
        } else {
            assert!(result.is_err());
        }
    }
}
