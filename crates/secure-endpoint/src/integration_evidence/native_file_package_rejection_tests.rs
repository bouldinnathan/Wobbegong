//! Native physical-input refusals with genuine stores and synthetic packages.
//! No malformed-input repair, worker/network, desktop or production claim.
use super::*;
use crate::integration_evidence::{
    FilePackageIoError, decode_canonical_encrypted_file_package_v1,
    encode_encrypted_file_package_v1,
};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, symlink};

const REJECTION_READY: &str = "native-file-package-rejection.ready";

#[derive(Clone, Copy)]
enum Bad {
    Empty,
    Truncated,
    Trailing,
    Tag,
    RouteEpoch,
    RouteKey,
    Mode,
    Symlink,
    Hardlink,
    Directory,
    Missing,
    ReadCap,
}
const BAD: [Bad; 12] = [
    Bad::Empty,
    Bad::Truncated,
    Bad::Trailing,
    Bad::Tag,
    Bad::RouteEpoch,
    Bad::RouteKey,
    Bad::Mode,
    Bad::Symlink,
    Bad::Hardlink,
    Bad::Directory,
    Bad::Missing,
    Bad::ReadCap,
];

impl Bad {
    fn fenced(self) -> bool {
        matches!(self, Self::Tag | Self::RouteEpoch | Self::RouteKey)
    }

    fn assert_error(self, kind: Kind, error: NativeLifecycleErrorV1) {
        if self.fenced() {
            assert!(matches!(
                (kind, error),
                (
                    Kind::First,
                    NativeLifecycleErrorV1::Session(NativeFirstDeviceError::Endpoint(
                        FirstDeviceError::Fenced
                    ))
                ) | (
                    Kind::Recovered,
                    NativeLifecycleErrorV1::RecoveredSession(NativeRecoveredDeviceError::Endpoint(
                        RecoveredDeviceError::Fenced
                    ))
                )
            ));
        } else {
            let expected = match self {
                Self::Empty | Self::Truncated | Self::Trailing => {
                    FilePackageIoError::InvalidPackage
                }
                Self::Missing => FilePackageIoError::Unavailable,
                _ => FilePackageIoError::UnsafeFile,
            };
            assert!(matches!(error, NativeLifecycleErrorV1::FileIo(value) if value == expected));
        }
    }
}

fn write_new(path: &Path, bytes: &[u8]) {
    let mut file = checked(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path),
    );
    checked(file.write_all(bytes));
    checked(file.sync_all());
}

fn stage(path: &Path, leaf: &str, original: &EncodedEncryptedFilePackageV1, bad: Bad) {
    let selected = path.join(leaf);
    let mut bytes = original.as_bytes().to_vec();
    match bad {
        Bad::Empty => bytes.clear(),
        Bad::Truncated => {
            bytes.pop();
        }
        Bad::Trailing => bytes.push(0),
        Bad::Tag => {
            let parsed = checked(decode_canonical_encrypted_file_package_v1(
                &bytes,
                MAX_FILE_PACKAGE_BYTES_V1,
            ));
            let mut ciphertext = parsed.ciphertext().to_vec();
            *ciphertext
                .last_mut()
                .expect("fixture has authentication tag") ^= 1;
            bytes = checked(encode_encrypted_file_package_v1(
                parsed.bundle_handle(),
                parsed.expiry_bucket(),
                parsed.encapsulated_key(),
                &ciphertext,
            ))
            .as_bytes()
            .to_vec();
            // Structural success is deliberate: this must reach native key use.
            checked(decode_canonical_encrypted_file_package_v1(
                &bytes,
                MAX_FILE_PACKAGE_BYTES_V1,
            ));
        }
        Bad::Symlink => {
            let target = format!("{leaf}-target");
            write_new(&path.join(&target), &bytes);
            checked(symlink(&target, selected));
            return;
        }
        Bad::Hardlink => {
            // Never link the positive original: its inode must remain admissible.
            let target = path.join(format!("{leaf}-target"));
            write_new(&target, &bytes);
            checked(fs::hard_link(target, selected));
            return;
        }
        Bad::Directory => {
            checked(DirBuilder::new().mode(0o700).create(selected));
            return;
        }
        Bad::Missing => return,
        _ => {}
    }
    write_new(&selected, &bytes);
    if matches!(bad, Bad::Mode) {
        checked(fs::set_permissions(
            selected,
            fs::Permissions::from_mode(0o644),
        ));
    }
}

// No atime claim: ordinary reads can change it. Compare identity, admission
// metadata, modification/change times, exact bytes and unfollowed link targets.
#[derive(Eq, PartialEq)]
struct Entry {
    leaf: std::ffi::OsString,
    metadata: [u64; 10],
    times: [i64; 4],
    bytes: Vec<u8>,
    link: Option<PathBuf>,
}

fn inventory(path: &Path) -> Vec<Entry> {
    let mut entries = Vec::new();
    for entry in checked(fs::read_dir(path)) {
        let entry = checked(entry);
        let metadata = checked(fs::symlink_metadata(entry.path()));
        let bytes = if metadata.is_file() {
            checked(fs::read(entry.path()))
        } else {
            Vec::new()
        };
        let link = if metadata.is_symlink() {
            Some(checked(fs::read_link(entry.path())))
        } else {
            None
        };
        if metadata.is_dir() {
            assert_eq!(checked(fs::read_dir(entry.path())).count(), 0);
        }
        entries.push(Entry {
            leaf: entry.file_name(),
            metadata: [
                metadata.dev(),
                metadata.ino(),
                u64::from(metadata.mode()),
                metadata.nlink(),
                u64::from(metadata.uid()),
                u64::from(metadata.gid()),
                metadata.rdev(),
                metadata.len(),
                metadata.blksize(),
                metadata.blocks(),
            ],
            times: [
                metadata.mtime(),
                metadata.mtime_nsec(),
                metadata.ctime(),
                metadata.ctime_nsec(),
            ],
            bytes,
            link,
        });
    }
    entries.sort_by(|a, b| a.leaf.cmp(&b.leaf));
    entries
}

async fn selected_open(
    controller: &Controller,
    leaf: &str,
    route: &RecipientRoute,
    cap: usize,
) -> Result<OpenedEncryptedFilePackageV1, NativeLifecycleErrorV1> {
    // Constructors must succeed. An early invalid request is not native evidence.
    let request = checked(NativeFilePackagePathRequestV1::new(
        leaf,
        route,
        checked(ExpiryBucket::new(800)),
        cap,
    ));
    match controller {
        Controller::First(value) => value.open_file_package_from_file_v1(&request).await,
        Controller::Recovered(value) => value.open_file_package_from_file_v1(&request).await,
    }
}

fn assert_revoked(controller: &Controller, bad: Bad) {
    if bad.fenced() {
        match controller {
            Controller::First(value) => assert_eq!(value.state(), FirstDeviceUnlockStateV1::Fenced),
            Controller::Recovered(value) => {
                assert_eq!(value.state(), RecoveredDeviceUnlockStateV1::Fenced);
            }
        }
    } else {
        controller.assert_locked();
    }
}

async fn source_rejections(root: &Path, id: u16, kind: Kind, source: Source, local: &LocalSet) {
    let case = Box::pin(PackageCase::new(root, id, kind)).await;
    let path = files(root, id);
    let original = case.package(source);
    let before = snapshot(&case, source).await;
    let party = &case.base.fixture.receiver;
    checked(checked(LinuxFilePackageDirectoryV1::open(&path)).export_new(name(source), &original));
    for (index, bad) in BAD.into_iter().enumerate() {
        let leaf = format!("rejected-{index}.wbg");
        stage(&path, &leaf, &original, bad);
        let physical_before = inventory(&path);
        let (controller, _observation, mut cleanup) = start_files(local, party, &path).await;
        // Each refusal begins with a newly unlocked/attached, proven live owner.
        exact_candidate(
            &opened_file(&controller, &case, source).await,
            case.expected(source),
        );
        let mut route = case.route(source).clone();
        match bad {
            Bad::RouteEpoch => {
                route.route_epoch = checked(route.route_epoch.checked_add(1).ok_or(()));
            }
            Bad::RouteKey => {
                // Public X25519 base point, not the actual recipient's route key.
                route.recipient_prekey = [0; 32];
                route.recipient_prekey[0] = 9;
                assert_ne!(route.recipient_prekey, case.route(source).recipient_prekey);
            }
            _ => {}
        }
        let cap = if matches!(bad, Bad::ReadCap) {
            original.as_bytes().len() - 1
        } else {
            MAX_FILE_PACKAGE_BYTES_V1
        };
        let result = checked(timeout(BOUND, selected_open(&controller, &leaf, &route, cap)).await);
        let Err(error) = result else {
            panic!("native physical input unexpectedly opened");
        };
        bad.assert_error(kind, error);
        incoming_released(party.id).await;
        assert_revoked(&controller, bad);
        drain(&mut cleanup).await;
        // A valid file cannot revive this revoked attachment or fenced session.
        assert!(checked(timeout(BOUND, physical_open(&controller, &case, source)).await).is_err());
        stop_files(controller, party, cleanup).await;
        unchanged_snapshot(&before, &snapshot(&case, source).await);
        assert!(
            inventory(&path) == physical_before,
            "refusal changed physical input"
        );
    }
    // Independent restart after all refusals: original opens, then and only then
    // normal authenticated receive applies the one real DM/ACK exactly once.
    let physical_before = inventory(&path);
    let (controller, _observation, cleanup) = start_files(local, party, &path).await;
    let opened = opened_file(&controller, &case, source).await;
    let outcome = applied(
        &controller,
        &case,
        source,
        exact_candidate(&opened, case.expected(source)),
    )
    .await;
    assert!(!outcome.duplicate());
    stop_files(controller, party, cleanup).await;
    advanced(
        source,
        &before,
        &snapshot(&case, source).await,
        &outcome,
        &case,
    );
    assert!(
        inventory(&path) == physical_before,
        "positive control changed physical input"
    );
    case.base.fixture.released().await;
}

#[test]
fn native_file_package_rejections() {
    if std::env::var_os("WOBBEGONG_RUN_NATIVE_FILE_REJECTION_TEST").as_deref()
        != Some(OsStr::new("1"))
    {
        return;
    }
    let root = test_root(REJECTION_READY)
        .expect("explicit private native file rejection campaign required");
    let executor = checked(
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build(),
    );
    let local = LocalSet::new();
    local.block_on(&executor, async {
        for (id, kind, source) in [
            (6400, Kind::First, Source::Dm),
            (6420, Kind::First, Source::Ack),
            (6440, Kind::Recovered, Source::Dm),
            (6460, Kind::Recovered, Source::Ack),
        ] {
            checked(
                timeout(
                    Duration::from_secs(75),
                    Box::pin(source_rejections(&root, id, kind, source, &local)),
                )
                .await,
            );
        }
    });
    complete(
        &root,
        REJECTION_READY,
        b"native-file-package-rejection-v1:48:52:4\n",
    );
}
