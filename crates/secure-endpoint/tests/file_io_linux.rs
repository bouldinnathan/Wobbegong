#![cfg(all(target_os = "linux", feature = "linux-file-io-evidence"))]

//! Actual disposable filesystem evidence, with public synthetic route keys only.
//! Opening an HPKE package yields untrusted candidates, not endpoint delivery.

use hpke::{Deserializable, Serializable, kem::Kem};
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use wobbegong_carrier_api::{
    DurableOperationId, ExactCiphertext, Expiry, OpaqueRouteHandle as CarrierRouteHandle,
    SealedSubmission,
};
use wobbegong_secure_endpoint::integration_evidence::{
    EncodedEncryptedFilePackageV1, FilePackageIoError, FilePackagePublicationV1,
    FilePackageReconciliationV1, LinuxFilePackageDirectoryV1, MAX_FILE_PACKAGE_BYTES_V1,
    PRODUCTION_PHYSICAL_FILE_IO_ENABLED, encode_canonical_physical_file_bundle_v1,
    encode_encrypted_file_package_v1, open_encrypted_file_package_for_evidence_v1,
    seal_encrypted_file_package_for_evidence_v1,
};
use wobbegong_secure_endpoint::{ExpiryBucket, OpaqueRouteHandle, RecipientRoute, RouteDirection};
use wobbegong_secure_identity::DeviceId;
use wobbegong_secure_wire::{CarrierEnvelopeV1, Lane, WireProfileId, encode_v1};

struct Fixture {
    root: PathBuf,
    device: u64,
    inode: u64,
    removed: bool,
}

impl Fixture {
    fn new() -> Self {
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).unwrap();
        let mut name = String::from("wobbegong-file-io-test-");
        for byte in random {
            write!(name, "{byte:02x}").unwrap();
        }
        let root = std::env::temp_dir().canonicalize().unwrap().join(name);
        private_directory(&root);
        let metadata = fs::symlink_metadata(&root).unwrap();
        Self {
            root,
            device: metadata.dev(),
            inode: metadata.ino(),
            removed: false,
        }
    }

    fn open(&self) -> LinuxFilePackageDirectoryV1 {
        LinuxFilePackageDirectoryV1::open(&self.root).unwrap()
    }

    fn same_root(&self) -> bool {
        fs::symlink_metadata(&self.root).is_ok_and(|metadata| {
            metadata.is_dir() && metadata.dev() == self.device && metadata.ino() == self.inode
        })
    }

    fn entries(&self) -> usize {
        fs::read_dir(&self.root).unwrap().count()
    }

    fn finish(mut self) {
        assert!(self.same_root(), "fixture root identity changed");
        fs::remove_dir_all(&self.root).unwrap();
        assert!(
            fs::symlink_metadata(&self.root)
                .is_err_and(|error| { error.kind() == std::io::ErrorKind::NotFound })
        );
        self.removed = true;
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // Unwinding cleanup is limited to this successfully created inode.
        // Every successful test separately requires verified cleanup in finish().
        if !self.removed && self.same_root() {
            let _ = fs::remove_dir_all(&self.root);
        }
    }
}

fn private_directory(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    assert_eq!(fs::symlink_metadata(path).unwrap().mode() & 0o7777, 0o700);
}

fn write_private(path: &Path, bytes: &[u8]) {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
    let metadata = file.metadata().unwrap();
    assert_eq!(metadata.mode() & 0o7777, 0o600);
    assert_eq!(metadata.nlink(), 1);
}

fn same(a: &[u8], b: &[u8]) {
    assert!(a.eq(b), "fixture bytes changed");
}

fn package(tag: u8) -> EncodedEncryptedFilePackageV1 {
    // Structural-only ciphertext for filesystem tests, not an HPKE fixture.
    encode_encrypted_file_package_v1([tag; 16], 900, [tag; 32], &[tag; 17]).unwrap()
}

fn canonical_envelope() -> Vec<u8> {
    encode_v1(
        &CarrierEnvelopeV1::new(
            WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
            Lane::Standard,
            900,
            [0x43; 32],
            vec![0x46; 17],
        )
        .unwrap(),
    )
    .unwrap()
    .as_bytes()
    .to_vec()
}

fn route_fixture() -> ([u8; 32], RecipientRoute, SealedSubmission) {
    type RouteKem = hpke::kem::X25519HkdfSha256;
    let secret = [0x41; 32]; // Public deterministic test key, not user custody.
    let private = <RouteKem as Kem>::PrivateKey::from_bytes(&secret).unwrap();
    let public = RouteKem::sk_to_pk(&private)
        .to_bytes()
        .as_slice()
        .try_into()
        .unwrap();
    let route = RecipientRoute::from_parts(
        DeviceId::from_bytes([0x42; 32]),
        public,
        1,
        RouteDirection::Outbound,
        OpaqueRouteHandle::from_bytes([0x43; 32]),
        Lane::Standard,
        ExpiryBucket::new(900).unwrap(),
    )
    .unwrap();
    let submission = SealedSubmission::new(
        DurableOperationId::from_opaque_bytes([0x44; 32]).unwrap(),
        CarrierRouteHandle::from_opaque_bytes([0x43; 32]).unwrap(),
        Lane::Standard,
        Expiry::from_unix_ms_bucket(900).unwrap(),
        ExactCiphertext::from_canonical_bytes(&canonical_envelope()).unwrap(),
    )
    .unwrap();
    (secret, route, submission)
}

#[test]
fn encrypted_package_survives_export_descriptor_drop_reopen_and_hpke_open() {
    let fixture = Fixture::new();
    let (private, route, submission) = route_fixture();
    let current = ExpiryBucket::new(500).unwrap();
    let expected = seal_encrypted_file_package_for_evidence_v1(
        std::slice::from_ref(&submission),
        &route,
        current,
    )
    .unwrap();
    let directory = fixture.open();
    assert_eq!(
        directory.export_new("received.wbg", &expected).unwrap(),
        FilePackagePublicationV1::PublishedAndSynced
    );
    assert_eq!(fixture.entries(), 1);
    let metadata = fs::symlink_metadata(fixture.root.join("received.wbg")).unwrap();
    assert!(metadata.is_file());
    assert_eq!(metadata.mode() & 0o7777, 0o600);
    assert_eq!(metadata.nlink(), 1);
    drop(directory);

    let reopened = fixture.open();
    let read = reopened
        .read_package("received.wbg", expected.as_bytes().len())
        .unwrap();
    same(read.as_bytes(), expected.as_bytes());
    let opened = open_encrypted_file_package_for_evidence_v1(
        read.as_bytes(),
        &route,
        &private,
        current,
        MAX_FILE_PACKAGE_BYTES_V1,
    )
    .unwrap();
    assert_eq!(opened.submissions().len(), 1);
    assert!(opened.submissions()[0].eq(&submission));
    assert_eq!(
        format!("{read:?}"),
        "EncodedEncryptedFilePackageV1([redacted])"
    );
    assert_eq!(
        format!("{opened:?}"),
        "OpenedEncryptedFilePackageV1([redacted])"
    );
    drop(reopened);
    fixture.finish();
}

#[test]
fn publication_never_overwrites_even_an_identical_existing_file() {
    let fixture = Fixture::new();
    let directory = fixture.open();
    let expected = package(1);
    directory.export_new("existing", &expected).unwrap();
    let before = fs::symlink_metadata(fixture.root.join("existing")).unwrap();
    for candidate in [&expected, &package(2)] {
        assert_eq!(
            directory.export_new("existing", candidate).unwrap_err(),
            FilePackageIoError::Conflict
        );
    }
    let after = fs::symlink_metadata(fixture.root.join("existing")).unwrap();
    assert_eq!((before.dev(), before.ino()), (after.dev(), after.ino()));
    same(
        &fs::read(fixture.root.join("existing")).unwrap(),
        expected.as_bytes(),
    );
    assert_eq!(fixture.entries(), 1);
    drop(directory);
    fixture.finish();
}

#[test]
fn existing_symlink_destination_and_its_target_are_not_changed() {
    let fixture = Fixture::new();
    let target = fixture.root.join("target");
    write_private(&target, b"public sentinel");
    let link = fixture.root.join("destination");
    symlink("target", &link).unwrap();
    let before = fs::symlink_metadata(&link).unwrap();
    let directory = fixture.open();
    assert_eq!(
        directory
            .export_new("destination", &package(1))
            .unwrap_err(),
        FilePackageIoError::Conflict
    );
    assert!(
        fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(fs::symlink_metadata(&link).unwrap().ino(), before.ino());
    same(&fs::read(&target).unwrap(), b"public sentinel");
    assert_eq!(fixture.entries(), 2);
    drop(directory);
    fixture.finish();
}

#[test]
fn reconciliation_observes_exact_bytes_without_attributing_or_republishing() {
    let fixture = Fixture::new();
    let directory = fixture.open();
    let expected = package(1);
    assert_eq!(
        directory.reconcile_export("selected", &expected).unwrap(),
        FilePackageReconciliationV1::NotObserved
    );
    assert_eq!(
        directory
            .resume_staged_export("selected", &expected)
            .unwrap_err(),
        FilePackageIoError::Unavailable
    );
    assert_eq!(
        directory
            .quarantine_staging("selected", &expected)
            .unwrap_err(),
        FilePackageIoError::Unavailable
    );
    assert_eq!(fixture.entries(), 0);
    // This file was independently created by the test, not by export_new.
    write_private(&fixture.root.join("selected"), expected.as_bytes());
    let before = fs::symlink_metadata(fixture.root.join("selected")).unwrap();
    assert_eq!(
        directory.reconcile_export("selected", &expected).unwrap(),
        FilePackageReconciliationV1::PublishedExactAndSynced
    );
    assert_eq!(
        directory
            .reconcile_export("selected", &package(2))
            .unwrap_err(),
        FilePackageIoError::Conflict
    );
    assert_eq!(
        directory
            .resume_staged_export("selected", &expected)
            .unwrap_err(),
        FilePackageIoError::Conflict
    );
    // A final file is not staging authority; its bytes must remain unchanged.
    assert_eq!(
        directory
            .quarantine_staging("selected", &expected)
            .unwrap_err(),
        FilePackageIoError::Unavailable
    );
    assert_eq!(
        fs::symlink_metadata(fixture.root.join("selected"))
            .unwrap()
            .ino(),
        before.ino()
    );
    same(
        &fs::read(fixture.root.join("selected")).unwrap(),
        expected.as_bytes(),
    );
    assert_eq!(fixture.entries(), 1);
    drop(directory);
    fixture.finish();
}

#[test]
fn reads_refuse_actual_symlink_hardlinks_fifo_and_directory() {
    let fixture = Fixture::new();
    let expected = package(1);
    write_private(&fixture.root.join("regular"), expected.as_bytes());
    symlink("regular", fixture.root.join("symlink")).unwrap();
    fs::hard_link(fixture.root.join("regular"), fixture.root.join("hardlink")).unwrap();
    nix::unistd::mkfifo(
        &fixture.root.join("fifo"),
        nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
    )
    .unwrap();
    private_directory(&fixture.root.join("directory"));
    let directory = fixture.open();
    for name in ["regular", "symlink", "hardlink", "fifo", "directory"] {
        assert_eq!(
            directory
                .read_package(name, MAX_FILE_PACKAGE_BYTES_V1)
                .unwrap_err(),
            FilePackageIoError::UnsafeFile
        );
    }
    assert_eq!(fixture.entries(), 5);
    fs::remove_file(fixture.root.join("hardlink")).unwrap();
    same(
        directory
            .read_package("regular", MAX_FILE_PACKAGE_BYTES_V1)
            .unwrap()
            .as_bytes(),
        expected.as_bytes(),
    );
    drop(directory);
    fixture.finish();
}

#[test]
fn reads_require_exact_mode_and_single_link_with_restored_positive_controls() {
    let fixture = Fixture::new();
    let expected = package(1);
    let path = fixture.root.join("selected");
    write_private(&path, expected.as_bytes());
    let directory = fixture.open();
    for mode in [0o000, 0o400, 0o640, 0o644, 0o700, 0o1600, 0o4600] {
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(
            directory
                .read_package("selected", MAX_FILE_PACKAGE_BYTES_V1)
                .unwrap_err(),
            FilePackageIoError::UnsafeFile
        );
    }
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    same(
        directory
            .read_package("selected", MAX_FILE_PACKAGE_BYTES_V1)
            .unwrap()
            .as_bytes(),
        expected.as_bytes(),
    );
    drop(directory);
    fixture.finish();
}

#[test]
fn source_size_is_bounded_before_read_and_caller_limits_are_checked() {
    let fixture = Fixture::new();
    let expected = package(1);
    write_private(&fixture.root.join("selected"), expected.as_bytes());
    write_private(&fixture.root.join("oversized"), &[]);
    OpenOptions::new()
        .write(true)
        .open(fixture.root.join("oversized"))
        .unwrap()
        .set_len(u64::try_from(MAX_FILE_PACKAGE_BYTES_V1 + 1).unwrap())
        .unwrap();
    let directory = fixture.open();
    for cap in [0, MAX_FILE_PACKAGE_BYTES_V1 + 1, usize::MAX] {
        assert_eq!(
            directory.read_package("selected", cap).unwrap_err(),
            FilePackageIoError::InvalidLimits
        );
    }
    assert_eq!(
        directory
            .read_package("selected", expected.as_bytes().len() - 1)
            .unwrap_err(),
        FilePackageIoError::UnsafeFile
    );
    assert_eq!(
        directory
            .read_package("oversized", MAX_FILE_PACKAGE_BYTES_V1)
            .unwrap_err(),
        FilePackageIoError::UnsafeFile
    );
    same(
        directory
            .read_package("selected", expected.as_bytes().len())
            .unwrap()
            .as_bytes(),
        expected.as_bytes(),
    );
    assert_eq!(fixture.entries(), 2);
    drop(directory);
    fixture.finish();
}

#[test]
fn file_reader_accepts_only_one_canonical_schema30_not_schema14_or_legacy() {
    let fixture = Fixture::new();
    let expected = package(1);
    let envelope = canonical_envelope();
    let physical =
        encode_canonical_physical_file_bundle_v1([1; 16], 900, &[&envelope], [2; 32], [3; 32])
            .unwrap();
    let mut trailing = expected.as_bytes().to_vec();
    trailing.push(0);
    let mut concatenated = expected.as_bytes().to_vec();
    concatenated.extend_from_slice(expected.as_bytes());
    let candidates = [
        Vec::new(),
        b"WBGF\x01\0\0\0".to_vec(),
        physical.as_bytes().to_vec(),
        expected.as_bytes()[..expected.as_bytes().len() - 1].to_vec(),
        trailing,
        concatenated,
    ];
    let directory = fixture.open();
    for (index, bytes) in candidates.iter().enumerate() {
        let name = format!("malformed-{index}");
        write_private(&fixture.root.join(&name), bytes);
        assert_eq!(
            directory
                .read_package(&name, MAX_FILE_PACKAGE_BYTES_V1)
                .unwrap_err(),
            FilePackageIoError::InvalidPackage
        );
        same(&fs::read(fixture.root.join(&name)).unwrap(), bytes);
    }
    write_private(&fixture.root.join("positive"), expected.as_bytes());
    same(
        directory
            .read_package("positive", MAX_FILE_PACKAGE_BYTES_V1)
            .unwrap()
            .as_bytes(),
        expected.as_bytes(),
    );
    drop(directory);
    fixture.finish();
}

#[test]
fn every_public_operation_refuses_traversal_controls_and_reserved_names() {
    let fixture = Fixture::new();
    let directory = fixture.open();
    let expected = package(1);
    let mut names: Vec<String> = [
        "",
        ".",
        "..",
        "../outside",
        "nested/leaf",
        "/absolute",
        "back\\slash",
        "nul\0byte",
        "line\nfeed",
        "tab\tname",
        "delete\u{7f}",
        ".wbg-stage-",
        ".wbg-stage-reserved",
        ".wbg-quarantine-",
        ".wbg-quarantine-reserved",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    names.push("a".repeat(129));
    names.push("é".repeat(65));
    for name in names {
        assert_eq!(
            directory
                .read_package(&name, MAX_FILE_PACKAGE_BYTES_V1)
                .unwrap_err(),
            FilePackageIoError::InvalidName
        );
        assert_eq!(
            directory.export_new(&name, &expected).unwrap_err(),
            FilePackageIoError::InvalidName
        );
        assert_eq!(
            directory.reconcile_export(&name, &expected).unwrap_err(),
            FilePackageIoError::InvalidName
        );
        assert_eq!(
            directory
                .resume_staged_export(&name, &expected)
                .unwrap_err(),
            FilePackageIoError::InvalidName
        );
        assert_eq!(
            directory.quarantine_staging(&name, &expected).unwrap_err(),
            FilePackageIoError::InvalidName
        );
    }
    assert_eq!(fixture.entries(), 0);
    drop(directory);
    fixture.finish();
}

#[test]
fn utf8_and_exact_128_byte_leaf_names_are_preserved() {
    let fixture = Fixture::new();
    let directory = fixture.open();
    let expected = package(1);
    for name in ["受信-é.wbg".to_owned(), "a".repeat(128), "é".repeat(64)] {
        directory.export_new(&name, &expected).unwrap();
        same(
            directory
                .read_package(&name, MAX_FILE_PACKAGE_BYTES_V1)
                .unwrap()
                .as_bytes(),
            expected.as_bytes(),
        );
        assert!(
            fs::symlink_metadata(fixture.root.join(name))
                .unwrap()
                .is_file()
        );
    }
    assert_eq!(fixture.entries(), 3);
    drop(directory);
    fixture.finish();
}

#[test]
fn directory_open_refuses_symlink_ancestors_traversal_and_nonprivate_targets() {
    let fixture = Fixture::new();
    let real = fixture.root.join("real");
    private_directory(&real);
    private_directory(&real.join("child"));
    symlink("real", fixture.root.join("link")).unwrap();
    write_private(&fixture.root.join("file"), b"public sentinel");
    for path in [
        fixture.root.join("link"),
        fixture.root.join("link/child"),
        fixture.root.join("real/../real"),
        fixture.root.join("file"),
        PathBuf::from("relative/path"),
    ] {
        assert_eq!(
            LinuxFilePackageDirectoryV1::open(&path).unwrap_err(),
            FilePackageIoError::UnsafeDirectory
        );
    }
    for mode in [0o000, 0o500, 0o710, 0o750, 0o755, 0o1700] {
        fs::set_permissions(&real, fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(
            LinuxFilePackageDirectoryV1::open(&real).unwrap_err(),
            FilePackageIoError::UnsafeDirectory
        );
    }
    fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).unwrap();
    drop(LinuxFilePackageDirectoryV1::open(&real).unwrap());
    fixture.finish();
}

#[test]
fn operations_recheck_private_directory_permissions_after_open() {
    let fixture = Fixture::new();
    let selected = fixture.root.join("selected");
    private_directory(&selected);
    let expected = package(1);
    write_private(&selected.join("existing"), expected.as_bytes());
    let directory = LinuxFilePackageDirectoryV1::open(&selected).unwrap();
    fs::set_permissions(&selected, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        directory
            .read_package("existing", MAX_FILE_PACKAGE_BYTES_V1)
            .unwrap_err(),
        FilePackageIoError::UnsafeDirectory
    );
    assert_eq!(
        directory.export_new("new", &expected).unwrap_err(),
        FilePackageIoError::UnsafeDirectory
    );
    assert_eq!(
        directory
            .reconcile_export("existing", &expected)
            .unwrap_err(),
        FilePackageIoError::UnsafeDirectory
    );
    assert_eq!(
        directory
            .resume_staged_export("new", &expected)
            .unwrap_err(),
        FilePackageIoError::UnsafeDirectory
    );
    assert_eq!(
        directory.quarantine_staging("new", &expected).unwrap_err(),
        FilePackageIoError::UnsafeDirectory
    );
    assert_eq!(fs::read_dir(&selected).unwrap().count(), 1);
    fs::set_permissions(&selected, fs::Permissions::from_mode(0o700)).unwrap();
    same(
        directory
            .read_package("existing", MAX_FILE_PACKAGE_BYTES_V1)
            .unwrap()
            .as_bytes(),
        expected.as_bytes(),
    );
    drop(directory);
    fixture.finish();
}

#[test]
fn directory_descriptor_stays_pinned_when_parent_is_renamed_and_replaced() {
    let fixture = Fixture::new();
    let parent = fixture.root.join("parent");
    let moved = fixture.root.join("moved");
    private_directory(&parent);
    private_directory(&parent.join("selected"));
    let directory = LinuxFilePackageDirectoryV1::open(&parent.join("selected")).unwrap();
    let expected = package(1);
    directory.export_new("before", &expected).unwrap();
    fs::rename(&parent, &moved).unwrap();
    private_directory(&parent);
    private_directory(&parent.join("selected"));
    write_private(
        &parent.join("selected/after"),
        b"public replacement sentinel",
    );

    same(
        directory
            .read_package("before", MAX_FILE_PACKAGE_BYTES_V1)
            .unwrap()
            .as_bytes(),
        expected.as_bytes(),
    );
    directory.export_new("after", &expected).unwrap();
    assert_eq!(
        directory.reconcile_export("after", &expected).unwrap(),
        FilePackageReconciliationV1::PublishedExactAndSynced
    );
    same(
        &fs::read(parent.join("selected/after")).unwrap(),
        b"public replacement sentinel",
    );
    same(
        &fs::read(moved.join("selected/after")).unwrap(),
        expected.as_bytes(),
    );
    assert_eq!(fs::read_dir(parent.join("selected")).unwrap().count(), 1);
    assert_eq!(fs::read_dir(moved.join("selected")).unwrap().count(), 2);
    drop(directory);
    let reopened = LinuxFilePackageDirectoryV1::open(&moved.join("selected")).unwrap();
    same(
        reopened
            .read_package("after", MAX_FILE_PACKAGE_BYTES_V1)
            .unwrap()
            .as_bytes(),
        expected.as_bytes(),
    );
    drop(reopened);
    fixture.finish();
}

#[test]
fn diagnostics_are_closed_and_do_not_disclose_names_or_package_bytes() {
    let fixture = Fixture::new();
    let directory = fixture.open();
    assert_eq!(
        format!("{directory:?}"),
        "LinuxFilePackageDirectoryV1([redacted])"
    );
    let rejected = directory
        .read_package("private-looking-missing-name", MAX_FILE_PACKAGE_BYTES_V1)
        .unwrap_err();
    assert_eq!(rejected, FilePackageIoError::Unavailable);
    for (error, label) in [
        (FilePackageIoError::InvalidName, "InvalidName"),
        (FilePackageIoError::InvalidLimits, "InvalidLimits"),
        (FilePackageIoError::UnsafeDirectory, "UnsafeDirectory"),
        (FilePackageIoError::UnsafeFile, "UnsafeFile"),
        (FilePackageIoError::InvalidPackage, "InvalidPackage"),
        (FilePackageIoError::StateChanged, "StateChanged"),
        (FilePackageIoError::Conflict, "Conflict"),
        (
            FilePackageIoError::ReconciliationRequired,
            "ReconciliationRequired",
        ),
        (
            FilePackageIoError::PublicationUncertain,
            "PublicationUncertain",
        ),
        (FilePackageIoError::Unavailable, "Unavailable"),
    ] {
        assert_eq!(format!("{error:?}"), label);
        assert_eq!(
            format!("{error}"),
            format!("file package I/O rejected: {label}")
        );
    }
    assert!(!std::hint::black_box(PRODUCTION_PHYSICAL_FILE_IO_ENABLED));
    assert_eq!(fixture.entries(), 0);
    drop(directory);
    fixture.finish();
}
