use super::format::HEADER;
use super::*;
use std::{
    fs::{self as files, OpenOptions},
    io::Write,
    os::unix::{
        ffi::OsStringExt,
        fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt, symlink},
    },
    sync::atomic::{AtomicU64, Ordering},
};
use std::{path::Path, time::Duration};
use wobbegong_secure_repository_linux::ProfileSlotIntentV1;

const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const HANDLE: &str = "1111111111111111111111111111111111111111111111111111111111111111";
fn input() -> String {
    format!(
        "wobbegong.native-profile-launcher.v1\nclient=/synthetic/client\nwayland=/synthetic/wayland-0\nidle_seconds=30\nslot1=create-new:1:2:{HANDLE}:/synthetic/one.db\nslot2=resume-initialization:3:4:{HANDLE}:/synthetic/two.db\nslot3=open-existing:5:6:{HANDLE}:/synthetic/three.db\nslot4=unused\n"
    )
}
fn argv() -> Vec<OsString> {
    [
        "--config",
        "/synthetic/config",
        "--authorize-client-sha256",
        DIGEST,
        "--trust-configured-wayland-desktop",
    ]
    .map(OsString::from)
    .into()
}

#[test]
fn configured_recovered_roles_are_explicit_and_survive_launcher_conversion() {
    use std::fmt::Write as _;
    use wobbegong_secure_endpoint::integration_evidence::NativeProfileRoleV1::{
        FirstDevice, RecoveredDevice,
    };
    let legacy = parse(input().as_bytes()).unwrap();
    assert_eq!(
        native_roles(&legacy),
        [
            Some(FirstDevice),
            Some(FirstDevice),
            Some(FirstDevice),
            None
        ]
    );
    for selected in 0..4 {
        let mut text = format!(
            "{HEADER}\nclient=/synthetic/client\nwayland=/synthetic/wayland-0\nidle_seconds=30\n"
        );
        for slot in 0..4 {
            if slot == selected {
                writeln!(
                    text,
                    "slot{}=open-recovered:1:1:{HANDLE}:/synthetic/recovered.db",
                    slot + 1
                )
                .unwrap();
            } else {
                writeln!(text, "slot{}=unused", slot + 1).unwrap();
            }
        }
        let config = parse(text.as_bytes()).unwrap();
        let mut expected = [None; 4];
        expected[selected] = Some(RecoveredDevice);
        assert_eq!(native_roles(&config), expected);
        assert_eq!(
            config.profiles[selected].as_ref().unwrap().1,
            ProfileSlotIntentV1::OpenExisting
        );
    }
    let mixed = input().replace("slot3=open-existing:", "slot3=open-recovered:");
    assert_eq!(
        native_roles(&parse(mixed.as_bytes()).unwrap()),
        [
            Some(FirstDevice),
            Some(FirstDevice),
            Some(RecoveredDevice),
            None
        ]
    );
    for invalid in [
        "recovered",
        "open-recovered ",
        "Open-Recovered",
        "create-recovered",
        "resume-recovered",
        "open-existing:recovered",
        "open-recovered:first-device",
    ] {
        assert!(parse(input().replace("open-existing", invalid).as_bytes()).is_err());
    }
}

#[test]
fn arguments_require_exact_order_and_independent_lower_hex_digest() {
    let value = arguments(argv()).unwrap();
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    assert!(value.authentication.is_none());
    assert_eq!(value.config, Path::new("/synthetic/config"));
    let octets = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
    let expected: [u8; 32] = std::array::from_fn(|i| octets[i % 8]);
    assert_eq!(value.authorized_digest, expected);
    let mut zero = argv();
    zero[3] = "0".repeat(64).into();
    assert_eq!(arguments(zero).unwrap().authorized_digest, [0; 32]);
    for count in 0..5 {
        assert!(arguments(argv().into_iter().take(count)).is_err());
    }
    for (index, replacement) in [
        (0, "--config=x"),
        (1, "relative"),
        (2, "--digest"),
        (3, "automatic"),
        (4, "--trust-configured-wayland-desktop=false"),
    ] {
        let mut invalid = argv();
        invalid[index] = replacement.into();
        assert!(arguments(invalid).is_err());
    }
    let mut reordered = argv();
    reordered.swap(0, 2);
    assert!(arguments(reordered).is_err());
    let mut extra = argv();
    extra.push("--trust-configured-wayland-desktop".into());
    assert!(arguments(extra).is_err());
    for index in [1, 3] {
        let mut invalid = argv();
        invalid[index] = OsString::from_vec(vec![0xff]);
        assert!(arguments(invalid).is_err());
    }
}

#[test]
fn arguments_refuse_noncanonical_digest_bytes() {
    for digest in [
        String::new(),
        "1".repeat(63),
        "1".repeat(65),
        DIGEST.to_uppercase(),
        "g".repeat(64),
        format!("{}\n", &DIGEST[..63]),
        format!("{}\0", &DIGEST[..63]),
    ] {
        let mut invalid = argv();
        invalid[3] = digest.into();
        assert!(arguments(invalid).is_err());
    }
}

#[test]
fn configuration_retains_all_three_intents_and_explicit_unused_slots() {
    let text = input();
    assert_eq!(text.lines().count(), 8);
    let config = parse(text.as_bytes()).unwrap();
    assert_eq!(config.client, Path::new("/synthetic/client"));
    assert_eq!(config.desktop, "/synthetic/wayland-0");
    assert_eq!(config.idle, Duration::from_secs(30));
    for (slot, expected) in config.profiles[..3].iter().zip([
        ProfileSlotIntentV1::CreateNew,
        ProfileSlotIntentV1::ResumeInitialization,
        ProfileSlotIntentV1::OpenExisting,
    ]) {
        assert_eq!(slot.as_ref().unwrap().1, expected);
    }
    assert!(config.profiles[3].is_none());
    for intent in ["create-new", "resume-initialization", "open-existing"] {
        let text = format!(
            "wobbegong.native-profile-launcher.v1\nclient=/synthetic/client\nwayland=/synthetic/wayland-0\nidle_seconds=86400\nslot1=unused\nslot2=unused\nslot3=unused\nslot4={intent}:65535:65535:{HANDLE}:/synthetic/not-created.db\n"
        );
        let config = parse(text.as_bytes()).unwrap();
        assert!(config.profiles[..3].iter().all(Option::is_none));
        assert!(config.profiles[3].is_some());
        assert_eq!(config.idle.as_secs(), 86400);
    }
}

#[test]
fn configuration_refuses_changed_keys_order_and_line_framing() {
    let original = input();
    for (old, new) in [
        (HEADER, "wobbegong.native-profile-launcher.v2"),
        ("client=", "executable="),
        ("wayland=", "display="),
        ("idle_seconds=", "idle="),
        ("slot2=", "slot1="),
        ("slot4=unused", "slot5=unused"),
        ("slot4=unused\n", ""),
        ("slot4=unused", "slot4=unused\nunknown=x"),
    ] {
        let invalid = original.replace(old, new);
        assert_ne!(invalid, original);
        assert!(parse(invalid.as_bytes()).is_err());
    }
    let mut lines: Vec<_> = original.lines().collect();
    lines.swap(1, 2);
    assert!(parse(format!("{}\n", lines.join("\n")).as_bytes()).is_err());
    assert!(parse(original.trim_end_matches('\n').as_bytes()).is_err());
    assert!(parse(original.replace('\n', "\r\n").as_bytes()).is_err());
    assert!(parse(format!("{original}\n").as_bytes()).is_err());
    assert!(parse(b"").is_err());
    for byte in [0, b'\t', b'\r', 0x1f, 0x7f, 0xff] {
        let mut invalid = original.as_bytes().to_vec();
        invalid[1] = byte;
        assert!(parse(&invalid).is_err());
    }
}

#[test]
fn configuration_refuses_malformed_slot_fields_and_idle_values() {
    let original = input();
    let old = format!("create-new:1:2:{HANDLE}:/synthetic/one.db");
    for value in [
        "unused ".to_owned(),
        "create-new".to_owned(),
        format!("other:1:2:{HANDLE}:/synthetic/one.db"),
        format!("create-new:1:2:{HANDLE}"),
        format!("create-new:1:2:{}:/synthetic/one.db", "0".repeat(64)),
        format!("create-new:1:2:{}:/synthetic/one.db", "A".repeat(64)),
        format!("create-new:1:2:{}:/synthetic/one.db", "1".repeat(63)),
        format!("create-new:1:2:{HANDLE}:relative"),
    ] {
        assert!(parse(original.replace(&old, &value).as_bytes()).is_err());
    }
    for number in ["", "0", "01", "+1", "-1", "65536", "18446744073709551616"] {
        for slot in [
            format!("create-new:{number}:2:{HANDLE}:/synthetic/one.db"),
            format!("create-new:1:{number}:{HANDLE}:/synthetic/one.db"),
        ] {
            assert!(parse(original.replace(&old, &slot).as_bytes()).is_err());
        }
    }
    for idle in ["", "0", "030", "+30", "86401", "18446744073709551616"] {
        let invalid = original.replace("idle_seconds=30", &format!("idle_seconds={idle}"));
        assert!(parse(invalid.as_bytes()).is_err());
    }
    let mut lines: Vec<_> = original.lines().take(4).map(str::to_owned).collect();
    lines.extend((1..=4).map(|i| format!("slot{i}=unused")));
    assert!(parse(format!("{}\n", lines.join("\n")).as_bytes()).is_err());
}

#[test]
fn syntax_bounds_preserve_exact_paths_without_filesystem_lookup() {
    for value in [
        "", "/", "relative", "//a", "/a/", "/a//b", "/a/./b", "/a/../b", "/a\0b", "/a\tb", "/é",
    ] {
        assert!(absolute_path(value).is_err());
    }
    for value in [
        "/synthetic/a b:fixed.db".to_owned(),
        format!("/{}", "x".repeat(4095)),
        format!("/{}", ["a"; 64].join("/")),
    ] {
        assert_eq!(absolute_path(&value).unwrap().as_os_str(), value.as_str());
    }
    assert!(absolute_path(&format!("/{}", "x".repeat(4096))).is_err());
    assert!(absolute_path(&format!("/{}", ["a"; 65].join("/"))).is_err());
    for display in ["relative", "/a//b", "/a/../b", "/a b", "/"] {
        assert!(parse(input().replace("/synthetic/wayland-0", display).as_bytes()).is_err());
    }
    for size in [MAX_CONFIG, MAX_CONFIG + 1] {
        let mut invalid = vec![b'x'; size];
        invalid[size - 1] = b'\n';
        assert!(parse(&invalid).is_err());
    }
}

static NEXT: AtomicU64 = AtomicU64::new(0);
struct OwnedDirectory(PathBuf);
impl OwnedDirectory {
    fn new() -> Self {
        for _ in 0..64 {
            let path = PathBuf::from("/tmp").join(format!(
                "wobbegong-launcher-config-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match files::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => (),
                Err(error) => panic!(
                    "owned configuration fixture unavailable: {:?}",
                    error.kind()
                ),
            }
        }
        panic!("owned configuration fixture allocation exhausted");
    }
    fn file(&self, name: &str, bytes: &[u8], mode: u32) -> PathBuf {
        let path = self.0.join(name);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        file.write_all(bytes).unwrap();
        file.set_permissions(files::Permissions::from_mode(mode))
            .unwrap();
        path
    }
}
impl Drop for OwnedDirectory {
    fn drop(&mut self) {
        files::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn owned_regular_configuration_accepts_only_private_read_modes() {
    let root = OwnedDirectory::new();
    for mode in [0o400, 0o600] {
        let path = root.file(&format!("valid-{mode}"), input().as_bytes(), mode);
        assert!(open_regular(&path).is_ok());
        let config = read_configuration(&path).unwrap();
        assert_eq!(config.idle, Duration::from_secs(30));
    }
    for mode in [0, 0o644, 0o660, 0o700, 0o4600] {
        let path = root.file(&format!("invalid-{mode}"), input().as_bytes(), mode);
        assert!(read_configuration(&path).is_err());
    }
    let malformed = b"malformed\n".to_vec();
    for bytes in [Vec::new(), vec![b'x'; MAX_CONFIG + 1], malformed] {
        let path = root.file(&format!("size-{}", bytes.len()), &bytes, 0o600);
        assert!(read_configuration(&path).is_err());
    }
}

#[test]
fn owned_configuration_refuses_links_and_nonregular_objects() {
    let root = OwnedDirectory::new();
    let path = root.file("regular", input().as_bytes(), 0o600);
    files::hard_link(&path, root.0.join("hard-link")).unwrap();
    assert!(read_configuration(&path).is_err());
    assert!(read_configuration(&root.0.join("hard-link")).is_err());
    symlink(&path, root.0.join("link")).unwrap();
    files::DirBuilder::new()
        .mode(0o700)
        .create(root.0.join("dir"))
        .unwrap();
    root.file("dir/config", input().as_bytes(), 0o600);
    symlink(root.0.join("dir"), root.0.join("alias")).unwrap();
    nix::unistd::mkfifo(&root.0.join("fifo"), nix::sys::stat::Mode::S_IRUSR).unwrap();
    for name in ["link", "alias/config", "dir", "fifo", "missing"] {
        assert!(open_regular(&root.0.join(name)).is_err());
        assert!(read_configuration(&root.0.join(name)).is_err());
    }
}
