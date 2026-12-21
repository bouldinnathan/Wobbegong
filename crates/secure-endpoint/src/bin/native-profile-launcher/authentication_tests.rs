use super::*;
#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
#[path = "contact_tests.rs"]
mod contact_tests;
use sha2::{Digest, Sha256};
use std::{
    fs::{self as files, OpenOptions},
    io::Write,
    os::unix::{
        ffi::OsStringExt,
        fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt, symlink},
    },
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
};

const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const HANDLE: &str = "1111111111111111111111111111111111111111111111111111111111111111";

fn argv() -> Vec<OsString> {
    [
        "--authenticated-config",
        "/synthetic/profiles",
        "--authentication-config",
        "/synthetic/authentication",
        "--authorize-client-sha256",
        DIGEST,
        "--authorize-prompt-sha256",
        DIGEST,
        "--authorize-worker-sha256",
        DIGEST,
        "--authorize-exec-sha256",
        DIGEST,
        "--authorize-pam-module-sha256",
        DIGEST,
        "--authorize-pam-helper-sha256",
        DIGEST,
        "--trust-configured-wayland-desktop",
        "--trust-configured-authentication-service",
    ]
    .map(OsString::from)
    .into()
}

fn input() -> &'static str {
    "wobbegong.native-profile-authentication.v1\nprompt=/synthetic/prompt\nworker=/synthetic/worker\nexec_helper=/synthetic/exec\ncounter_directory=/synthetic/counter\ncounter_socket=socket\n"
}

fn profiles(intent: &str) -> config::Configuration {
    config::parse(format!(
        "wobbegong.native-profile-launcher.v1\nclient=/synthetic/client\nwayland=/synthetic/wayland-0\nidle_seconds=30\nslot1={intent}:1:1:{HANDLE}:/synthetic/one.db\nslot2=unused\nslot3=unused\nslot4=unused\n"
    ).as_bytes()).unwrap()
}

#[test]
fn recovered_existing_profiles_keep_explicit_roles_under_authentication_admission() {
    use wobbegong_secure_endpoint::integration_evidence::NativeProfileRoleV1::{
        FirstDevice, RecoveredDevice,
    };
    let recovered = profiles("open-recovered");
    assert!(existing_profiles(&recovered).is_ok());
    assert_eq!(
        config::native_roles(&recovered),
        [Some(RecoveredDevice), None, None, None]
    );
    for second in [
        "open-existing",
        "open-recovered",
        "create-new",
        "resume-initialization",
    ] {
        let text = format!(
            "wobbegong.native-profile-launcher.v1\nclient=/synthetic/client\nwayland=/synthetic/wayland-0\nidle_seconds=30\nslot1=open-recovered:1:1:{HANDLE}:/synthetic/one.db\nslot2={second}:1:1:{HANDLE}:/synthetic/two.db\nslot3=unused\nslot4=unused\n"
        );
        let configuration = config::parse(text.as_bytes()).unwrap();
        let admitted = matches!(second, "open-existing" | "open-recovered");
        assert_eq!(existing_profiles(&configuration).is_ok(), admitted);
        assert_eq!(
            config::native_roles(&configuration),
            [
                Some(RecoveredDevice),
                Some(if second == "open-recovered" {
                    RecoveredDevice
                } else {
                    FirstDevice
                }),
                None,
                None
            ]
        );
    }
}

#[test]
fn explicit_authenticated_arguments_require_all_authority_fields_in_order() {
    let value = arguments(argv()).unwrap();
    assert_eq!(value.config, Path::new("/synthetic/profiles"));
    assert_eq!(value.authorized_digest, config::hex32(DIGEST).unwrap());
    let authorization = value.authentication.unwrap();
    assert!(
        matches!(authorization.configuration, Source::File(path) if path == Path::new("/synthetic/authentication"))
    );
    for digest in [
        authorization.prompt,
        authorization.worker,
        authorization.exec,
        authorization.policy.0,
        authorization.policy.1,
    ] {
        assert_eq!(digest, config::hex32(DIGEST).unwrap());
    }
    for count in 0..argv().len() {
        assert!(arguments(argv().into_iter().take(count)).is_err());
    }
    for index in 0..argv().len() {
        let mut invalid = argv();
        invalid[index] = "unrecognized".into();
        assert!(arguments(invalid).is_err());
        let mut invalid = argv();
        invalid[index] = OsString::from_vec(vec![0xff]);
        assert!(arguments(invalid).is_err());
    }
    let mut extra = argv();
    extra.push("--trust-configured-authentication-service".into());
    assert!(arguments(extra).is_err());
    let mut reordered = argv();
    reordered.swap(16, 17);
    assert!(arguments(reordered).is_err());
    for index in [5, 7, 9, 11, 13, 15] {
        for digest in [
            "0".repeat(64),
            DIGEST.to_uppercase(),
            "1".repeat(63),
            "1".repeat(65),
            "g".repeat(64),
        ] {
            let mut invalid = argv();
            invalid[index] = digest.into();
            assert!(arguments(invalid).is_err());
        }
    }
}

#[cfg(all(
    feature = "native-linux-profile-creation-ceremony-evidence",
    feature = "native-linux-authentication-attempt-service-evidence",
    feature = "native-device-recovery-desktop"
))]
#[test]
fn guided_open_profile_keeps_the_selected_device_display_and_explicit_authority() {
    use crate::first_device::{check_selection, unlock_approvals};
    use config::format::ConfiguredRole::{FirstDevice, RecoveredDevice};

    let bin = Path::new("/synthetic");
    let display = Path::new("/synthetic/wayland-0");
    for (intent, role) in [
        ("open-existing", FirstDevice),
        ("open-recovered", RecoveredDevice),
    ] {
        let mut selected = profiles(intent);
        selected.client = bin.join("wobbegong-encrypted-profile-client");
        assert!(check_selection(&selected, Some(role), display, bin).is_ok());
        let other = if role == FirstDevice {
            RecoveredDevice
        } else {
            FirstDevice
        };
        assert!(check_selection(&selected, Some(other), display, bin).is_err());
        assert!(check_selection(&selected, None, Path::new("/other"), bin).is_err());
        assert!(check_selection(&selected, None, display, Path::new("/other")).is_err());
        selected.profiles.swap(0, 1);
        selected.roles.swap(0, 1);
        assert!(check_selection(&selected, Some(role), display, bin).is_err());
        assert!(check_selection(&selected, None, display, bin).is_ok());
    }
    for intent in ["create-new", "resume-initialization"] {
        let mut pending = profiles(intent);
        pending.client = bin.join("wobbegong-encrypted-profile-client");
        assert!(check_selection(&pending, None, display, bin).is_err());
    }

    let reviewed = format!("yes\nyes\n{}open\n", format!("{DIGEST}\n").repeat(6));
    let approve = |answers: &str| unlock_approvals(answers.as_bytes(), std::io::sink());
    for i in 0..9 {
        let mut lines: Vec<_> = reviewed.lines().collect();
        lines[i] = "";
        assert!(approve(&(lines.join("\n") + "\n")).is_err());
    }
    assert!(approve(&reviewed.replace("open", "create")).is_err());
    let values = approve(&reviewed).unwrap();
    let args = installed("/synthetic/profiles".into(), bin.into(), values.clone()).unwrap();
    assert!(
        matches!(args.authentication.unwrap().configuration, Source::Installed(dir) if dir == bin)
    );
    for i in 0..6 {
        let mut invalid = values.clone();
        invalid[i] = "0".repeat(64);
        assert!(installed("/synthetic/profiles".into(), bin.into(), invalid).is_err());
    }
}

#[cfg(feature = "native-linux-live-private-revocation-evidence")]
#[test]
fn authenticated_private_receiver_requires_an_exact_slot_and_path() {
    use wobbegong_secure_repository_linux::ProfileSlotV1;

    let mut receiver = argv();
    receiver.extend(
        [
            "--private-revocation-receiver-slot",
            "1",
            "--private-revocation-receiver-path",
            "/synthetic/receiver.conf",
        ]
        .map(OsString::from),
    );
    let configured = arguments(receiver.clone()).unwrap();
    assert!(matches!(
        configured.private_revocation_reception,
        Some((ProfileSlotV1::One, ref path)) if path == Path::new("/synthetic/receiver.conf")
    ));
    assert!(configured.private_revocation.is_none());

    let mut both = argv();
    both.extend(
        [
            "--private-revocation-slot",
            "1",
            "--private-revocation-paths",
            "/synthetic/sender.conf",
        ]
        .map(OsString::from),
    );
    both.extend(receiver.into_iter().skip(argv().len()));
    let configured = arguments(both.clone()).unwrap();
    assert!(configured.private_revocation.is_some());
    assert!(configured.private_revocation_reception.is_some());
    for invalid in [
        [
            "--private-revocation-receiver-slot",
            "0",
            "--private-revocation-receiver-path",
            "/synthetic/receiver.conf",
        ],
        [
            "--private-revocation-receiver-slot",
            "1",
            "--private-revocation-receiver-path",
            "relative",
        ],
        [
            "--private-revocation-receiver-slot",
            "1",
            "--private-revocation-paths",
            "/synthetic/receiver.conf",
        ],
    ] {
        let mut args = argv();
        args.extend(invalid.map(OsString::from));
        assert!(arguments(args).is_err());
    }
    both.extend(
        [
            "--private-revocation-receiver-slot",
            "1",
            "--private-revocation-receiver-path",
            "/synthetic/receiver.conf",
        ]
        .map(OsString::from),
    );
    assert!(arguments(both).is_err());
}

#[test]
fn ordinary_configuration_cannot_silently_enable_authentication() {
    let old: Vec<OsString> = [
        "--config",
        "/synthetic/profiles",
        "--authorize-client-sha256",
        DIGEST,
        "--trust-configured-wayland-desktop",
    ]
    .map(OsString::from)
    .into();
    assert!(
        config::arguments(old.clone())
            .unwrap()
            .authentication
            .is_none()
    );
    assert!(arguments(old.clone()).is_err());
    assert!(config::arguments(argv()).is_err());
    let mut mixed = old;
    mixed.extend(argv().into_iter().skip(2));
    assert!(config::arguments(mixed.clone()).is_err());
    assert!(arguments(mixed).is_err());
}

#[test]
fn authentication_document_is_exact_bounded_and_contains_no_authority_digests() {
    let value = parse(input().as_bytes()).unwrap();
    assert_eq!(value.prompt, Path::new("/synthetic/prompt"));
    assert_eq!(value.worker, Path::new("/synthetic/worker"));
    assert_eq!(value.exec, Path::new("/synthetic/exec"));
    assert_eq!(value.counter_directory, Path::new("/synthetic/counter"));
    assert_eq!(value.counter_socket, "socket");
    for (old, new) in [
        (HEADER, "wobbegong.native-profile-authentication.v2"),
        ("prompt=", "worker="),
        ("worker=", "worker_sha256="),
        ("exec_helper=", "exec="),
        ("counter_directory=", "counter="),
        ("counter_socket=", "socket="),
        ("/synthetic/prompt", "relative"),
        ("/synthetic/worker", "/synthetic/../worker"),
        ("/synthetic/exec", "/synthetic//exec"),
        ("/synthetic/counter", "/"),
        ("counter_socket=socket\n", ""),
    ] {
        let invalid = input().replace(old, new);
        assert_ne!(invalid, input());
        assert!(parse(invalid.as_bytes()).is_err());
    }
    for name in [
        "",
        ".",
        "..",
        ".socket",
        "../socket",
        "/socket",
        "a/b",
        "a b",
    ] {
        assert!(
            parse(
                input()
                    .replace("counter_socket=socket", &format!("counter_socket={name}"))
                    .as_bytes()
            )
            .is_err()
        );
    }
    for length in [1, 48, 49] {
        let text = input().replace(
            "counter_socket=socket",
            &format!("counter_socket={}", "s".repeat(length)),
        );
        assert_eq!(parse(text.as_bytes()).is_ok(), length <= 48);
    }
    for text in [
        format!("{}\n", input()),
        format!("{}prompt_sha256={DIGEST}\n", input()),
        input().replace('\n', "\r\n"),
        input().trim_end().to_owned(),
        String::new(),
    ] {
        assert!(parse(text.as_bytes()).is_err());
    }
    let mut lines: Vec<_> = input().lines().collect();
    lines.swap(1, 2);
    assert!(parse(format!("{}\n", lines.join("\n")).as_bytes()).is_err());
    for byte in [0, b'\r', b'\t', 0x7f, 0xff] {
        let mut invalid = input().as_bytes().to_vec();
        invalid[1] = byte;
        assert!(parse(&invalid).is_err());
    }
    assert!(parse(&vec![b'\n'; config::MAX_CONFIG + 1]).is_err());
}

#[test]
fn authenticated_mode_refuses_creation_or_recovery_without_fallback() {
    assert!(existing_profiles(&profiles("open-existing")).is_ok());
    for intent in ["create-new", "resume-initialization"] {
        let mut configuration = profiles(intent);
        assert!(existing_profiles(&configuration).is_err());
        configuration.profiles.swap(0, 3);
        configuration.profiles[0] = profiles("open-existing").profiles[0].take();
        assert!(existing_profiles(&configuration).is_err());
        let authorization = arguments(argv()).unwrap().authentication.unwrap();
        assert!(Prepared::stage(&authorization, &configuration).is_err());
    }
    let mut empty = profiles("open-existing");
    empty.profiles[0] = None;
    assert!(existing_profiles(&empty).is_err());
}

static NEXT: AtomicU64 = AtomicU64::new(0);
struct Root(PathBuf);
impl Root {
    fn new() -> Self {
        for _ in 0..64 {
            let path = PathBuf::from("/tmp").join(format!(
                "wobbegong-launcher-auth-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match files::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => (),
                Err(error) => panic!(
                    "private authentication fixture allocation failed: {:?}",
                    error.kind()
                ),
            }
        }
        panic!("private authentication fixture allocation exhausted");
    }
    fn file(&self, name: &str, data: &[u8], mode: u32) -> PathBuf {
        let path = self.0.join(name);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        file.write_all(data).unwrap();
        file.set_permissions(files::Permissions::from_mode(mode))
            .unwrap();
        path
    }
}
impl Drop for Root {
    fn drop(&mut self) {
        files::remove_dir_all(&self.0).unwrap();
    }
}

fn read(path: &Path) -> Result<Configuration> {
    let mut file = config::open_regular(path)?;
    parse(&config::read_document(&mut file)?)
}

#[test]
fn authentication_file_requires_exact_private_regular_single_link_input() {
    let root = Root::new();
    for mode in [0o400, 0o600] {
        let path = root.file(&format!("valid-{mode}"), input().as_bytes(), mode);
        assert!(read(&path).is_ok());
    }
    for mode in [0o644, 0o660, 0o700, 0o4600] {
        let path = root.file(&format!("invalid-{mode}"), input().as_bytes(), mode);
        assert!(read(&path).is_err());
    }
    let path = root.file("linked", input().as_bytes(), 0o600);
    files::hard_link(&path, root.0.join("hard-link")).unwrap();
    assert!(read(&path).is_err());
    symlink(&path, root.0.join("link")).unwrap();
    assert!(read(&root.0.join("link")).is_err());
    symlink(&root.0, root.0.join("alias")).unwrap();
    assert!(read(&root.0.join("alias/valid-384")).is_err());
    nix::unistd::mkfifo(&root.0.join("fifo"), nix::sys::stat::Mode::S_IRUSR).unwrap();
    assert!(read(&root.0.join("fifo")).is_err());
    assert!(read(&root.0).is_err());
    let oversized = root.file("oversized", &vec![b'x'; config::MAX_CONFIG + 1], 0o600);
    assert!(read(&oversized).is_err());
}

#[test]
fn counter_directory_checks_all_trusted_components_without_following_links() {
    let root = Root::new();
    let info = fs::fstat(File::open("/").unwrap()).unwrap();
    assert!(trusted_directory(&info).is_ok());
    for cut in 0..7 {
        let mut invalid = info;
        match cut {
            0 => invalid.st_uid = 1,
            1 => invalid.st_gid = 1,
            2 => invalid.st_nlink = 0,
            3 => invalid.st_mode |= 0o020,
            4 => invalid.st_mode |= 0o002,
            5 => invalid.st_mode |= 0o4000,
            6 => invalid.st_mode = (invalid.st_mode & 0o7777) | 0o100_000,
            _ => unreachable!(),
        }
        assert!(trusted_directory(&invalid).is_err());
    }
    let mut sticky = info;
    sticky.st_mode |= 0o1022;
    assert!(trusted_directory(&sticky).is_ok());
    assert!(counter_directory(Path::new("/tmp")).is_ok());
    if !rustix::process::geteuid().is_root() {
        assert!(counter_directory(&root.0).is_err());
    }
    symlink("/tmp", root.0.join("link")).unwrap();
    assert!(counter_directory(&root.0.join("link")).is_err());
    assert!(counter_directory(Path::new("/tmp/../tmp")).is_err());
}

#[test]
fn executable_staging_refuses_wrong_authorization_and_never_executes_input() {
    let root = Root::new();
    // ELF-shape fixture only, never executed or treated as reviewed program code.
    let mut bytes = [0u8; 64];
    bytes[..4].copy_from_slice(b"\x7fELF");
    let path = root.file("elf-shape", &bytes, 0o600);
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    assert!(stage(&path, digest).is_ok());
    assert!(stage(&path, [0; 32]).is_err());
    symlink(&path, root.0.join("link")).unwrap();
    assert!(stage(&root.0.join("link"), digest).is_err());
    let malformed = root.file("non-elf", &[0; 64], 0o600);
    assert!(stage(&malformed, Sha256::digest([0; 64]).into()).is_err());
    let short = root.file("short", b"\x7fELF", 0o600);
    assert!(stage(&short, Sha256::digest(b"\x7fELF").into()).is_err());
}

#[cfg(all(
    feature = "native-linux-authentication-host-evidence",
    feature = "native-linux-contact-ceremony-prompt-evidence"
))]
mod credential_host_tests {
    use super::*;

    fn host_argv() -> Vec<OsString> {
        [
            "--credential-host-config",
            "/synthetic/host-config",
            "--authorize-host-sha256",
            DIGEST,
        ]
        .map(OsString::from)
        .into_iter()
        .chain(argv())
        .collect()
    }

    fn host_input() -> &'static str {
        "wobbegong.native-profile-credential-host.v1\nhost=/synthetic/host\n"
    }

    #[test]
    fn host_prefix_requires_independent_digest_and_complete_original_authentication() {
        let value = host_arguments(host_argv()).unwrap();
        let authorization = value.authentication.unwrap();
        let host = authorization.credential_host.unwrap();
        assert_eq!(host.configuration, Path::new("/synthetic/host-config"));
        assert_eq!(host.digest, config::hex32(DIGEST).unwrap());
        assert_eq!(authorization.prompt, config::hex32(DIGEST).unwrap());
        assert_eq!(authorization.policy.1, config::hex32(DIGEST).unwrap());
        for count in 0..host_argv().len() {
            assert!(host_arguments(host_argv().into_iter().take(count)).is_err());
        }
        for index in 0..host_argv().len() {
            for invalid_value in [
                OsString::from("unrecognized"),
                OsString::from_vec(vec![0xff]),
            ] {
                let mut invalid = host_argv();
                invalid[index] = invalid_value;
                assert!(host_arguments(invalid).is_err());
            }
        }
        for digest in [
            "0".repeat(64),
            DIGEST.to_uppercase(),
            "1".repeat(63),
            "1".repeat(65),
            "g".repeat(64),
        ] {
            let mut invalid = host_argv();
            invalid[3] = digest.into();
            assert!(host_arguments(invalid).is_err());
        }
        for path in [
            "relative",
            "/",
            "/synthetic/../config",
            "/synthetic//config",
        ] {
            let mut invalid = host_argv();
            invalid[1] = path.into();
            assert!(host_arguments(invalid).is_err());
        }
        let mut repeated = host_argv();
        repeated.extend(host_argv().into_iter().take(4));
        assert!(host_arguments(repeated).is_err());
        let mut reordered = host_argv();
        reordered.swap(0, 2);
        assert!(host_arguments(reordered).is_err());
    }

    #[test]
    fn legacy_modes_never_infer_host_authority_or_accept_the_prefix() {
        assert!(
            arguments(argv())
                .unwrap()
                .authentication
                .unwrap()
                .credential_host
                .is_none()
        );
        assert!(arguments(host_argv()).is_err());
        assert!(config::arguments(host_argv()).is_err());
        assert!(host_arguments(argv()).is_err());
        let mut ordinary: Vec<OsString> = host_argv().into_iter().take(4).collect();
        ordinary.extend(
            [
                "--config",
                "/synthetic/profiles",
                "--authorize-client-sha256",
                DIGEST,
                "--trust-configured-wayland-desktop",
            ]
            .map(OsString::from),
        );
        assert!(host_arguments(ordinary).is_err());
        assert!(parse(host_input().as_bytes()).is_err());
        assert!(parse_host(input().as_bytes()).is_err());
        let authorization = host_arguments(host_argv()).unwrap().authentication.unwrap();
        for intent in ["create-new", "resume-initialization"] {
            // These paths do not exist: unsupported custody must refuse before
            // opening any authentication/host file or contacting a service.
            assert!(Prepared::stage(&authorization, &profiles(intent)).is_err());
        }
    }

    #[test]
    fn host_document_is_exact_bounded_and_cannot_supply_authorization() {
        assert_eq!(
            parse_host(host_input().as_bytes()).unwrap(),
            Path::new("/synthetic/host")
        );
        for text in [
            String::new(),
            host_input().trim_end().to_owned(),
            host_input().replace('\n', "\r\n"),
            format!("{}\n", host_input()),
            format!("{}host=/other\n", host_input()),
            format!("{}host_sha256={DIGEST}\n", host_input()),
            format!("{}authenticated=true\n", host_input()),
            host_input().replace(".v1", ".v2"),
            host_input().replace("host=", "prompt="),
            host_input().replace("/synthetic/host", "relative"),
            host_input().replace("/synthetic/host", "/synthetic/../host"),
            host_input().replace("/synthetic/host", "/synthetic//host"),
            host_input().lines().rev().collect::<Vec<_>>().join("\n") + "\n",
        ] {
            assert!(parse_host(text.as_bytes()).is_err());
        }
        for byte in [0, b'\r', b'\t', 0x7f, 0xff] {
            let mut invalid = host_input().as_bytes().to_vec();
            invalid[1] = byte;
            assert!(parse_host(&invalid).is_err());
        }
        assert!(parse_host(&vec![b'\n'; config::MAX_CONFIG + 1]).is_err());
    }

    #[test]
    fn host_staging_preserves_authorized_bytes_and_private_file_rules_without_execution() {
        use std::os::unix::fs::FileExt;
        let root = Root::new();
        let mut bytes = [0u8; 64];
        bytes[..4].copy_from_slice(b"\x7fELF");
        let program = root.file("host", &bytes, 0o600);
        let text = format!(
            "wobbegong.native-profile-credential-host.v1\nhost={}\n",
            program.display()
        );
        let configuration = root.file("host-config", text.as_bytes(), 0o600);
        let mut authorization = CredentialHostAuthorization {
            configuration,
            digest: Sha256::digest(bytes).into(),
        };
        let sealed = stage_host(&authorization).unwrap();
        authorization.digest = [0; 32];
        assert!(stage_host(&authorization).is_err());
        authorization.digest = Sha256::digest(bytes).into();
        for mode in [0o644, 0o660, 0o700, 0o4600] {
            files::set_permissions(
                &authorization.configuration,
                files::Permissions::from_mode(mode),
            )
            .unwrap();
            assert!(stage_host(&authorization).is_err());
        }
        files::set_permissions(
            &authorization.configuration,
            files::Permissions::from_mode(0o600),
        )
        .unwrap();
        let alias = root.0.join("config-alias");
        symlink(&authorization.configuration, &alias).unwrap();
        assert!(
            stage_host(&CredentialHostAuthorization {
                configuration: alias,
                digest: authorization.digest,
            })
            .is_err()
        );
        files::hard_link(
            &authorization.configuration,
            root.0.join("config-hard-link"),
        )
        .unwrap();
        assert!(stage_host(&authorization).is_err());
        // Keep reading the sealed descriptor after destroying the mutable source;
        // the ELF-shaped fixture is never executed or admitted as actual code.
        files::write(&program, b"changed source").unwrap();
        files::remove_file(&program).unwrap();
        let retained = File::from(sealed.executable_fd().try_clone_to_owned().unwrap());
        let mut observed = [0u8; 64];
        assert_eq!(retained.read_at(&mut observed, 0).unwrap(), bytes.len());
        assert_eq!(observed, bytes);
    }
}
