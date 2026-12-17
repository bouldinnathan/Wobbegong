use super::*;
use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::{fd::AsRawFd, unix::fs::PermissionsExt},
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
};

fn bytes_digest(kind: Kind, bytes: &[u8], chunk: usize) -> Result<[u8; 32]> {
    digest(kind, bytes.len() as u64, |offset, output| {
        let start = usize::try_from(offset).unwrap();
        let count = output.len().min(bytes.len() - start).min(chunk);
        output[..count].copy_from_slice(&bytes[start..start + count]);
        Ok(count)
    })
}

fn elf(length: usize) -> Vec<u8> {
    let mut bytes = vec![0x5a; length];
    bytes[..4].copy_from_slice(b"\x7fELF");
    bytes
}

fn stamp(kind: Kind) -> files::Stamp {
    files::Stamp {
        device: 1,
        inode: 2,
        uid: 0,
        gid: kind.group(),
        links: 1,
        mode: 0o100_000
            | match kind {
                Kind::Policy | Kind::DebianPolicy | Kind::Module => 0o644,
                Kind::Helper => 0o6755,
                Kind::DebianHelper => 0o2755,
            },
        length: if let Some(policy) = kind.policy() {
            policy.len() as u64
        } else {
            64
        },
        modified: (3, 4),
        changed: (5, 6),
    }
}

#[test]
fn only_exact_two_line_policy_is_accepted_even_with_short_reads() {
    for chunk in 1..=POLICY.len() {
        assert_eq!(
            bytes_digest(Kind::Policy, POLICY, chunk).unwrap(),
            <[u8; 32]>::from(Sha256::digest(POLICY))
        );
    }
    for index in 0..POLICY.len() {
        let mut changed = POLICY.to_vec();
        changed[index] ^= 1;
        assert!(bytes_digest(Kind::Policy, &changed, 1).is_err());
    }
}

#[test]
fn debian_policy_is_exact_and_cannot_substitute_for_arch_policy() {
    for chunk in 1..=layout::DEBIAN_POLICY.len() {
        assert_eq!(
            bytes_digest(Kind::DebianPolicy, layout::DEBIAN_POLICY, chunk).unwrap(),
            <[u8; 32]>::from(Sha256::digest(layout::DEBIAN_POLICY))
        );
    }
    assert!(bytes_digest(Kind::Policy, layout::DEBIAN_POLICY, 1).is_err());
    assert!(bytes_digest(Kind::DebianPolicy, POLICY, 1).is_err());
    for index in 0..layout::DEBIAN_POLICY.len() {
        let mut changed = layout::DEBIAN_POLICY.to_vec();
        changed[index] ^= 1;
        assert!(bytes_digest(Kind::DebianPolicy, &changed, 1).is_err());
    }
}

#[test]
fn debian_helper_requires_exact_root_shadow_setgid_identity() {
    let original = stamp(Kind::DebianHelper);
    assert!(original.artifact(Kind::DebianHelper));
    assert!(!original.artifact(Kind::Helper));
    assert!(!stamp(Kind::Helper).artifact(Kind::DebianHelper));
    for gid in [0, 1, 41, 43, 1000, u32::MAX] {
        assert!(!files::Stamp { gid, ..original }.artifact(Kind::DebianHelper));
    }
    for mode in [
        0o100_755, 0o104_755, 0o106_755, 0o102_775, 0o102_777, 0o122_755, 0o042_755,
    ] {
        assert!(!files::Stamp { mode, ..original }.artifact(Kind::DebianHelper));
    }
    for changed in [
        files::Stamp {
            uid: 1000,
            ..original
        },
        files::Stamp {
            links: 2,
            ..original
        },
        files::Stamp {
            length: HELPER_LIMIT + 1,
            ..original
        },
    ] {
        assert!(!changed.artifact(Kind::DebianHelper));
    }
    assert!(bytes_digest(Kind::DebianHelper, &elf(64), 1).is_ok());
    assert!(bytes_digest(Kind::DebianHelper, &[0; 64], 1).is_err());
}

// Read-only file-snapshot probe, never PAM execution or independent code review.
// The test coordinator supplies the exact dedicated policy on a disposable guest.
#[test]
#[ignore = "requires explicitly owned Debian/Ubuntu guest policy; read-only public file probe"]
fn native_installed_debian_policy_and_wrong_digest_refusal() {
    use std::io::Read;
    fn observed_hash(path: &str, limit: u64) -> [u8; 32] {
        let mut bytes = Vec::new();
        File::open(path)
            .unwrap()
            .take(limit + 1)
            .read_to_end(&mut bytes)
            .unwrap();
        assert!(bytes.len() as u64 <= limit);
        Sha256::digest(&bytes).into()
    }
    assert_eq!(
        std::env::var("WOBBEGONG_OWNED_DEBIAN_POLICY_PROBE").as_deref(),
        Ok("1")
    );
    let module = observed_hash(
        "/usr/lib/x86_64-linux-gnu/security/pam_unix.so",
        MODULE_LIMIT,
    );
    let helper = observed_hash("/usr/sbin/unix_chkpwd", HELPER_LIMIT);
    let mut owner = NativePamPolicySnapshotV1::open(module, helper).unwrap();
    owner.check_current().unwrap();
    assert!(matches!(
        owner.snapshot.as_ref().unwrap().directories.layout(),
        layout::Layout::DebianX86_64
    ));
    let mut wrong_module = module;
    wrong_module[0] ^= 1;
    let mut wrong_helper = helper;
    wrong_helper[0] ^= 1;
    assert!(NativePamPolicySnapshotV1::open(wrong_module, helper).is_err());
    assert!(NativePamPolicySnapshotV1::open(module, wrong_helper).is_err());
    // A separate rejected capture cannot retire or replace the first owner.
    owner.check_current().unwrap();
}

#[test]
fn policy_refuses_includes_fallback_options_and_parser_ambiguity() {
    for policy in [
        "auth include system-auth\naccount include system-auth\n",
        "auth substack system-auth\naccount required pam_unix.so\n",
        "auth sufficient /usr/lib/security/pam_unix.so\naccount required /usr/lib/security/pam_unix.so\n",
        "auth required /usr/lib/security/pam_permit.so\naccount required /usr/lib/security/pam_unix.so\n",
        "auth required /usr/lib/security/pam_unix.so nullok\naccount required /usr/lib/security/pam_unix.so\n",
        "auth required /usr/lib/security/pam_unix.so try_first_pass\naccount required /usr/lib/security/pam_unix.so\n",
        "auth required /usr/lib/security/pam_unix.so use_first_pass\naccount required /usr/lib/security/pam_unix.so\n",
        "auth required /usr/lib/security/pam_unix.so\naccount required /usr/lib/security/pam_unix.so no_pass_expiry\n",
        "auth required pam_unix.so\naccount required pam_unix.so\n",
        "@include system-auth\n",
        "auth required /tmp/pam_unix.so\n",
    ] {
        assert!(bytes_digest(Kind::Policy, policy.as_bytes(), 16).is_err());
    }
    for changed in [
        [b"# comment\n".as_slice(), POLICY].concat(),
        [POLICY, b"\n"].concat(),
        [POLICY, b"session required pam_unix.so\n"].concat(),
        [b"\xef\xbb\xbf".as_slice(), POLICY].concat(),
        String::from_utf8(POLICY.to_vec())
            .unwrap()
            .replace('\n', "\r\n")
            .into_bytes(),
        POLICY[..POLICY.len() - 1].to_vec(),
        POLICY
            .iter()
            .map(|byte| if *byte == b' ' { b'\t' } else { *byte })
            .collect(),
    ] {
        assert!(bytes_digest(Kind::Policy, &changed, 16).is_err());
    }
}

#[test]
fn read_length_limits_refuse_before_any_callback() {
    for (kind, lengths) in [
        (
            Kind::Policy,
            [
                0,
                POLICY.len() as u64 - 1,
                POLICY.len() as u64 + 1,
                u64::MAX,
            ],
        ),
        (Kind::Module, [0, 63, MODULE_LIMIT + 1, u64::MAX]),
        (Kind::Helper, [0, 63, HELPER_LIMIT + 1, u64::MAX]),
    ] {
        for length in lengths {
            assert!(digest(kind, length, |_, _| panic!("invalid length reached reader")).is_err());
        }
    }
    assert!(Kind::Module.length(MODULE_LIMIT));
    assert!(Kind::Helper.length(HELPER_LIMIT));
}

#[test]
fn executable_magic_is_required_across_short_reads() {
    for kind in [Kind::Module, Kind::Helper] {
        let bytes = elf(64);
        for chunk in 1..=64 {
            assert_eq!(
                bytes_digest(kind, &bytes, chunk).unwrap(),
                <[u8; 32]>::from(Sha256::digest(&bytes))
            );
        }
        for index in 0..4 {
            let mut changed = bytes.clone();
            changed[index] ^= 1;
            assert!(bytes_digest(kind, &changed, 1).is_err());
        }
    }
}

#[test]
fn reader_refuses_truncation_growth_errors_and_impossible_counts() {
    for fail_at in 0..=64 {
        let bytes = elf(64);
        assert!(
            digest(Kind::Module, 64, |offset, output| {
                if offset == fail_at {
                    return Err(io::Error::other("synthetic read failure"));
                }
                if offset == 64 {
                    return Ok(0);
                }
                output[0] = bytes[usize::try_from(offset).unwrap()];
                Ok(1)
            })
            .is_err()
        );
    }
    for length in 0..64 {
        let bytes = elf(64);
        assert!(
            digest(Kind::Module, 64, |offset, output| {
                if offset == length {
                    return Ok(0);
                }
                output[0] = bytes[usize::try_from(offset).unwrap()];
                Ok(1)
            })
            .is_err()
        );
    }
    assert!(digest(Kind::Module, 64, |_, output| Ok(output.len() + 1)).is_err());
    let bytes = elf(65);
    assert!(
        digest(Kind::Module, 64, |offset, output| {
            let offset = usize::try_from(offset).unwrap();
            output.copy_from_slice(&bytes[offset..offset + output.len()]);
            Ok(output.len())
        })
        .is_err()
    );
}

#[test]
fn reader_caps_every_chunk_and_has_one_bounded_eof_probe() {
    let bytes = elf(32 * 1024 + 7);
    let mut calls = Vec::new();
    digest(Kind::Module, bytes.len() as u64, |offset, output| {
        calls.push((offset, output.len()));
        assert!(output.len() <= 16 * 1024);
        let offset = usize::try_from(offset).unwrap();
        let count = output.len().min(bytes.len() - offset);
        output[..count].copy_from_slice(&bytes[offset..offset + count]);
        Ok(count)
    })
    .unwrap();
    assert_eq!(calls, [(0, 16384), (16384, 16384), (32768, 7), (32775, 1)]);
}

#[test]
fn artifact_metadata_requires_exact_owner_type_links_and_allowed_mode() {
    for kind in [Kind::Policy, Kind::Module, Kind::Helper] {
        let original = stamp(kind);
        assert!(original.artifact(kind));
        for changed in [
            files::Stamp { uid: 1, ..original },
            files::Stamp { gid: 1, ..original },
            files::Stamp {
                links: 0,
                ..original
            },
            files::Stamp {
                links: 2,
                ..original
            },
            files::Stamp {
                length: 0,
                ..original
            },
            files::Stamp {
                mode: original.mode | 0o020,
                ..original
            },
            files::Stamp {
                mode: original.mode | 0o002,
                ..original
            },
            files::Stamp {
                mode: original.mode | 0o1000,
                ..original
            },
        ] {
            assert!(!changed.artifact(kind));
        }
        for file_type in [
            0, 0o010_000, 0o020_000, 0o040_000, 0o060_000, 0o120_000, 0o140_000,
        ] {
            assert!(
                !files::Stamp {
                    mode: (original.mode & 0o7777) | file_type,
                    ..original
                }
                .artifact(kind)
            );
        }
    }
    assert!(
        !files::Stamp {
            mode: 0o104_755,
            ..stamp(Kind::Module)
        }
        .artifact(Kind::Module)
    );
    assert!(
        !files::Stamp {
            mode: 0o100_755,
            ..stamp(Kind::Helper)
        }
        .artifact(Kind::Helper)
    );
    assert!(
        !files::Stamp {
            mode: 0o100_600,
            ..stamp(Kind::Policy)
        }
        .artifact(Kind::Policy)
    );
}

#[test]
fn errors_and_owners_do_not_disclose_paths_digests_or_raw_errors() {
    let mut owner = NativePamPolicySnapshotV1 { snapshot: None };
    assert_eq!(
        format!("{owner:?}"),
        "NativePamPolicySnapshotV1([REDACTED])"
    );
    assert_eq!(
        REFUSED.to_string(),
        "native authentication policy unavailable"
    );
    assert_eq!(format!("{REFUSED:?}"), "NativePamPolicyErrorV1");
    assert!(std::error::Error::source(&REFUSED).is_none());
    assert_eq!(owner.check_root(Err(REFUSED)), Err(REFUSED));
    assert!(owner.snapshot.is_none());
}

// Every native fixture below is explicitly ignored in ordinary cargo test.
// Run this exact module inside an owned `unshare --user --map-root-user`
// namespace, without host-root privileges, with --ignored --test-threads=1.
// Only newly created synthetic public-policy/ELF-shaped files are inspected;
// neither installed policies nor PAM, account databases or helpers are used.
struct Fixture {
    root: PathBuf,
    module: [u8; 32],
    helper: [u8; 32],
}

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        assert!(
            rustix::process::getuid().is_root(),
            "requires owned root-mapped namespace"
        );
        assert!(
            rustix::process::getgid().is_root(),
            "requires owned root-mapped namespace"
        );
        for map in ["/proc/self/uid_map", "/proc/self/gid_map"] {
            let map = fs::read_to_string(map).expect("read own namespace mapping");
            let fields: Vec<_> = map.split_whitespace().collect();
            assert!(
                fields.len() == 3
                    && fields[0] == "0"
                    && fields[2] == "1"
                    && fields[1].parse::<u32>().is_ok_and(|id| id != 0),
                "refuse host-root or broad namespace mapping"
            );
        }
        let root = std::env::temp_dir().join(format!(
            "wobbegong-pam-policy-fixture-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        // create_dir fails on existing names; no existing file/tree is reused.
        fs::create_dir(&root).expect("create fresh fixture");
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        for relative in [
            "etc",
            "etc/pam.d",
            "usr",
            "usr/lib",
            "usr/lib/security",
            "usr/bin",
        ] {
            fs::create_dir(root.join(relative)).unwrap();
            fs::set_permissions(root.join(relative), fs::Permissions::from_mode(0o755)).unwrap();
        }
        let module = elf(256);
        let helper = elf(128);
        let fixture = Self {
            root,
            module: Sha256::digest(&module).into(),
            helper: Sha256::digest(&helper).into(),
        };
        fixture.write("etc/pam.d/wobbegong-local-auth-v1", POLICY, 0o644);
        fixture.write("usr/lib/security/pam_unix.so", &module, 0o755);
        fixture.write("usr/bin/unix_chkpwd", &helper, 0o6755);
        fixture
    }

    fn write(&self, relative: &str, bytes: &[u8], mode: u32) {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(self.root.join(relative))
            .expect("create fresh synthetic file");
        file.write_all(bytes).unwrap();
        file.set_permissions(fs::Permissions::from_mode(mode))
            .unwrap();
    }

    fn root_file(&self) -> File {
        File::open(&self.root).unwrap()
    }

    fn capture(&self) -> Result<NativePamPolicySnapshotV1> {
        let snapshot = Snapshot::capture(self.root_file(), self.module, self.helper)?;
        let mut owner = NativePamPolicySnapshotV1 {
            snapshot: Some(snapshot),
        };
        owner.check_root(Ok(self.root_file()))?;
        Ok(owner)
    }

    fn check(&self, owner: &mut NativePamPolicySnapshotV1) -> Result<()> {
        owner.check_root(Ok(self.root_file()))
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.root.join(relative)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // Exact fresh root created exclusively by this test. No recursive walk
        // is ever used by the production preflight implementation.
        fs::remove_dir_all(&self.root).expect("retire exact owned synthetic fixture");
    }
}

#[test]
#[ignore = "requires owned root-mapped user namespace; synthetic files only"]
fn native_exact_snapshot_and_unrelated_directory_change() {
    let fixture = Fixture::new();
    let mut owner = fixture.capture().unwrap();
    fixture.check(&mut owner).unwrap();
    fixture.write(
        "usr/lib/security/unrelated",
        b"not an authentication input",
        0o644,
    );
    fixture.check(&mut owner).unwrap();
    let snapshot = owner.snapshot.as_ref().unwrap();
    for artifact in [&snapshot.policy, &snapshot.module, &snapshot.helper] {
        assert!(
            rustix::io::fcntl_getfd(&artifact.file)
                .unwrap()
                .contains(rustix::io::FdFlags::CLOEXEC)
        );
        assert_eq!(
            rustix::fs::fcntl_getfl(&artifact.file).unwrap() & rustix::fs::OFlags::ACCMODE,
            rustix::fs::OFlags::RDONLY
        );
        let mut file = &artifact.file;
        assert!(file.write_all(b"refused").is_err());
    }
    fixture.check(&mut owner).unwrap();
}

#[test]
#[ignore = "requires owned root-mapped user namespace; synthetic files only"]
fn native_missing_policy_never_falls_back() {
    let fixture = Fixture::new();
    fs::rename(
        fixture.path("etc/pam.d/wobbegong-local-auth-v1"),
        fixture.path("etc/pam.d/other"),
    )
    .unwrap();
    fixture.write("etc/pam.conf", POLICY, 0o644);
    assert!(fixture.capture().is_err());
}

#[test]
#[ignore = "requires owned root-mapped user namespace; synthetic files only"]
fn native_every_artifact_replacement_is_sticky_and_releases_descriptors() {
    for relative in [
        "etc/pam.d/wobbegong-local-auth-v1",
        "usr/lib/security/pam_unix.so",
        "usr/bin/unix_chkpwd",
    ] {
        let fixture = Fixture::new();
        let mut owner = fixture.capture().unwrap();
        let snapshot = owner.snapshot.as_ref().unwrap();
        let retired = [&snapshot.policy, &snapshot.module, &snapshot.helper]
            .map(|artifact| artifact.file.as_raw_fd());
        let path = fixture.path(relative);
        let old = path.with_extension("original");
        let bytes = fs::read(&path).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        fs::rename(&path, &old).unwrap();
        fixture.write(relative, &bytes, mode);
        assert!(fixture.check(&mut owner).is_err());
        assert!(owner.snapshot.is_none());
        for fd in retired {
            assert!(!Path::new(&format!("/proc/self/fd/{fd}")).exists());
        }
        // Restoring the original inode cannot revive a retired snapshot.
        fs::rename(old, path).unwrap();
        assert!(fixture.check(&mut owner).is_err());
    }
}

#[test]
#[ignore = "requires owned root-mapped user namespace; synthetic files only"]
fn native_rejects_symlinks_at_every_fixed_component() {
    for relative in [
        "etc",
        "etc/pam.d",
        "usr",
        "usr/lib",
        "usr/lib/security",
        "usr/bin",
        "etc/pam.d/wobbegong-local-auth-v1",
        "usr/lib/security/pam_unix.so",
        "usr/bin/unix_chkpwd",
    ] {
        let fixture = Fixture::new();
        let mut owner = fixture.capture().unwrap();
        let path = fixture.path(relative);
        let original = path.with_extension("original");
        fs::rename(&path, &original).unwrap();
        std::os::unix::fs::symlink(&original, &path).unwrap();
        assert!(fixture.capture().is_err());
        assert!(fixture.check(&mut owner).is_err());
    }
}

#[test]
#[ignore = "requires owned root-mapped user namespace; synthetic files only"]
fn native_rejects_writable_parents_and_artifacts() {
    for relative in [
        "",
        "etc",
        "etc/pam.d",
        "usr",
        "usr/lib",
        "usr/lib/security",
        "usr/bin",
        "etc/pam.d/wobbegong-local-auth-v1",
        "usr/lib/security/pam_unix.so",
        "usr/bin/unix_chkpwd",
    ] {
        for extra in [0o020, 0o002] {
            let fixture = Fixture::new();
            let mut owner = fixture.capture().unwrap();
            let path = fixture.path(relative);
            let original = fs::metadata(&path).unwrap().permissions().mode();
            fs::set_permissions(&path, fs::Permissions::from_mode(original | extra)).unwrap();
            assert!(fixture.capture().is_err());
            assert!(fixture.check(&mut owner).is_err());
        }
    }
}

#[test]
#[ignore = "requires owned root-mapped user namespace; synthetic files only"]
fn native_rejects_hardlinks_nonregular_files_and_absence() {
    for relative in [
        "etc/pam.d/wobbegong-local-auth-v1",
        "usr/lib/security/pam_unix.so",
        "usr/bin/unix_chkpwd",
    ] {
        for case in 0..4 {
            let fixture = Fixture::new();
            let mut owner = fixture.capture().unwrap();
            let path = fixture.path(relative);
            if case == 0 {
                fs::hard_link(&path, fixture.path("alias")).unwrap();
            } else {
                fs::remove_file(&path).unwrap();
                match case {
                    1 => fs::create_dir(&path).unwrap(),
                    2 => rustix::fs::mknodat(
                        rustix::fs::CWD,
                        &path,
                        rustix::fs::FileType::Fifo,
                        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
                        0,
                    )
                    .unwrap(),
                    _ => (),
                }
            }
            assert!(fixture.capture().is_err());
            assert!(fixture.check(&mut owner).is_err());
        }
    }
}

#[test]
#[ignore = "requires owned root-mapped user namespace; synthetic files only"]
fn native_refuses_wrong_hash_in_place_change_and_other_root() {
    let fixture = Fixture::new();
    assert!(Snapshot::capture(fixture.root_file(), [0; 32], fixture.helper).is_err());
    assert!(Snapshot::capture(fixture.root_file(), fixture.module, [0; 32]).is_err());
    let mut owner = fixture.capture().unwrap();
    let other = Fixture::new();
    assert!(owner.check_root(Ok(other.root_file())).is_err());
    for relative in [
        "etc/pam.d/wobbegong-local-auth-v1",
        "usr/lib/security/pam_unix.so",
        "usr/bin/unix_chkpwd",
    ] {
        let mut owner = fixture.capture().unwrap();
        let path = fixture.path(relative);
        let original = fs::read(&path).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        let file = OpenOptions::new().write(true).open(&path).unwrap();
        file.write_all_at(b"!", 4).unwrap();
        // Writing can clear set-ID bits. Restore mode: byte/metadata checks must
        // still reject; this case cannot pass just by noticing a missing bit.
        file.set_permissions(fs::Permissions::from_mode(mode))
            .unwrap();
        assert!(fixture.check(&mut owner).is_err());
        assert!(fixture.capture().is_err());
        file.write_all_at(&original, 0).unwrap();
        file.set_permissions(fs::Permissions::from_mode(mode))
            .unwrap();
        assert!(fixture.check(&mut owner).is_err());
    }
}

#[test]
#[ignore = "requires owned root-mapped user namespace; synthetic files only"]
fn native_rejects_identical_ancestor_replacement_and_open_error() {
    let fixture = Fixture::new();
    let mut owner = fixture.capture().unwrap();
    let old = fixture.path("etc/pam.d-original");
    fs::rename(fixture.path("etc/pam.d"), &old).unwrap();
    fs::create_dir(fixture.path("etc/pam.d")).unwrap();
    fs::set_permissions(fixture.path("etc/pam.d"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::rename(
        old.join(POLICY_NAME),
        fixture.path("etc/pam.d/wobbegong-local-auth-v1"),
    )
    .unwrap();
    assert!(fixture.capture().is_ok());
    assert!(fixture.check(&mut owner).is_err());
    let mut owner = fixture.capture().unwrap();
    assert!(owner.check_root(Err(REFUSED)).is_err());
    assert!(fixture.check(&mut owner).is_err());
}

#[test]
#[ignore = "requires owned root-mapped user namespace; synthetic files only"]
fn native_rehashes_contents_independently_of_metadata_checks() {
    for (relative, helper) in [
        ("usr/lib/security/pam_unix.so", false),
        ("usr/bin/unix_chkpwd", true),
    ] {
        let fixture = Fixture::new();
        let mut owner = fixture.capture().unwrap();
        let snapshot = owner.snapshot.as_mut().unwrap();
        let artifact = if helper {
            &mut snapshot.helper
        } else {
            &mut snapshot.module
        };
        let file = OpenOptions::new()
            .write(true)
            .open(fixture.path(relative))
            .unwrap();
        file.write_all_at(b"!", 8).unwrap();
        file.set_permissions(fs::Permissions::from_mode(artifact.stamp.mode))
            .unwrap();
        // Deliberately replace the private expected metadata in this test only:
        // the retained digest must independently catch changed executable bytes.
        artifact.stamp = files::Stamp::of(&artifact.file).unwrap();
        let (directory, name) = if helper {
            (snapshot.directories.helper(), HELPER_NAME)
        } else {
            (snapshot.directories.module(), MODULE_NAME)
        };
        artifact.named(directory, name).unwrap();
        assert!(artifact.check(directory, name).is_err());
    }
}
