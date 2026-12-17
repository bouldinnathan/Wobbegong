//! Real disposable files and deterministic syscall-boundary faults, not power loss.
use super::*;
use crate::integration_evidence::encode_encrypted_file_package_v1;
use std::fs::{self as stdfs, DirBuilder, OpenOptions, Permissions};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::PathBuf;

struct Fixture {
    root: PathBuf,
    inode: Stat,
}
impl Fixture {
    fn new() -> Self {
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).unwrap();
        let mut leaf = String::from("wbg-file-io-test-");
        for byte in random {
            write!(leaf, "{byte:02x}").unwrap();
        }
        let root = std::env::temp_dir().join(leaf);
        DirBuilder::new().mode(0o700).create(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let inode = fs::fstat(File::open(&root).unwrap()).unwrap();
        Self { root, inode }
    }
    fn directory(&self) -> LinuxFilePackageDirectoryV1 {
        LinuxFilePackageDirectoryV1::open(&self.root).unwrap()
    }
    fn write(&self, name: &str, bytes: &[u8]) {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(self.root.join(name))
            .unwrap();
        file.write_all(bytes).unwrap();
        file.sync_all().unwrap();
    }
    fn entries(&self) -> usize {
        stdfs::read_dir(&self.root).unwrap().count()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        // Exact create-new fixture directory only; never follow a replaced root.
        let checked = stdfs::symlink_metadata(&self.root).is_ok_and(|m| m.is_dir())
            && File::open(&self.root)
                .ok()
                .and_then(|f| fs::fstat(f).ok())
                .is_some_and(|s| s.st_dev == self.inode.st_dev && s.st_ino == self.inode.st_ino);
        if checked {
            let removed = stdfs::remove_dir_all(&self.root).is_ok() && !self.root.exists();
            if !std::thread::panicking() {
                assert!(removed, "owned fixture cleanup failed");
            }
        } else if !std::thread::panicking() {
            panic!("owned fixture root changed");
        }
    }
}
fn encoded() -> EncodedEncryptedFilePackageV1 {
    encode_encrypted_file_package_v1([0x11; 16], 42, [0x22; 32], &vec![0x33; CHUNK * 2]).unwrap()
}
fn same(a: &[u8], b: &[u8]) {
    assert!(a.eq(b), "fixture bytes changed");
}

#[test]
fn every_publication_cut_requires_explicit_reconciliation_and_preserves_exact_bytes() {
    let expected = encoded();
    for cut in [
        Point::Created,
        Point::ChunkWritten,
        Point::BeforeFileSync,
        Point::FileSynced,
        Point::BeforeRename,
        Point::Renamed,
        Point::BeforeDirectorySync,
        Point::DirectorySynced,
    ] {
        let fixture = Fixture::new();
        let directory = fixture.directory();
        let mut reached = false;
        let result = directory.export_with_hook("out.wbg", &expected, &mut |point| {
            if point == cut {
                reached = true;
                Err(FilePackageIoError::Unavailable)
            } else {
                Ok(())
            }
        });
        assert!(reached, "requested fault cut not reached");
        assert_eq!(result, Err(FilePackageIoError::PublicationUncertain));
        drop(directory);
        let reopened = fixture.directory();
        match cut {
            Point::Created | Point::ChunkWritten => {
                assert!(!fixture.root.join("out.wbg").exists());
                let stage = stage_name("out.wbg", expected.as_bytes());
                let retained = stdfs::read(fixture.root.join(&stage)).unwrap();
                assert!(retained.len() < expected.as_bytes().len());
                same(&retained, &expected.as_bytes()[..retained.len()]);
                assert!(reopened.reconcile_export("out.wbg", &expected).is_err());
                assert!(reopened.resume_staged_export("out.wbg", &expected).is_err());
                assert_eq!(
                    reopened.export_new("out.wbg", &expected),
                    Err(FilePackageIoError::ReconciliationRequired)
                );
                same(&stdfs::read(fixture.root.join(stage)).unwrap(), &retained);
            }
            Point::BeforeFileSync | Point::FileSynced | Point::BeforeRename => {
                assert_eq!(
                    reopened.reconcile_export("out.wbg", &expected).unwrap(),
                    FilePackageReconciliationV1::StagedExact
                );
                assert_eq!(
                    reopened.export_new("out.wbg", &expected),
                    Err(FilePackageIoError::ReconciliationRequired)
                );
                assert_eq!(
                    reopened.resume_staged_export("out.wbg", &expected).unwrap(),
                    FilePackagePublicationV1::PublishedAndSynced
                );
                same(
                    reopened
                        .read_package("out.wbg", MAX_FILE_PACKAGE_BYTES_V1)
                        .unwrap()
                        .as_bytes(),
                    expected.as_bytes(),
                );
                assert_eq!(fixture.entries(), 1);
            }
            _ => {
                assert_eq!(
                    reopened.reconcile_export("out.wbg", &expected).unwrap(),
                    FilePackageReconciliationV1::PublishedExactAndSynced
                );
                assert_eq!(
                    reopened.export_new("out.wbg", &expected),
                    Err(FilePackageIoError::Conflict)
                );
                assert_eq!(
                    reopened.resume_staged_export("out.wbg", &expected),
                    Err(FilePackageIoError::Conflict)
                );
                same(
                    reopened
                        .read_package("out.wbg", MAX_FILE_PACKAGE_BYTES_V1)
                        .unwrap()
                        .as_bytes(),
                    expected.as_bytes(),
                );
                assert_eq!(fixture.entries(), 1);
            }
        }
    }
}

#[test]
fn read_observation_failures_before_and_after_rename_do_not_report_publication() {
    for target_read in [false, true] {
        for cut in [Point::ReadOpened, Point::ReadComplete] {
            let fixture = Fixture::new();
            let directory = fixture.directory();
            let expected = encoded();
            let mut reads = 0;
            assert_eq!(
                directory.export_with_hook("out.wbg", &expected, &mut |point| {
                    if point == Point::ReadOpened {
                        reads += 1;
                    }
                    if point == cut && reads == if target_read { 2 } else { 1 } {
                        Err(FilePackageIoError::Unavailable)
                    } else {
                        Ok(())
                    }
                }),
                Err(FilePackageIoError::PublicationUncertain)
            );
            assert_eq!(
                directory.reconcile_export("out.wbg", &expected).unwrap(),
                if target_read {
                    FilePackageReconciliationV1::PublishedExactAndSynced
                } else {
                    FilePackageReconciliationV1::StagedExact
                }
            );
        }
    }
}

#[test]
fn racing_destination_is_never_overwritten_and_complete_stage_is_retained() {
    let fixture = Fixture::new();
    let directory = fixture.directory();
    let expected = encoded();
    assert_eq!(
        directory.export_with_hook("out.wbg", &expected, &mut |point| {
            if point == Point::BeforeRename {
                fixture.write("out.wbg", b"existing fixture, never overwrite");
            }
            Ok(())
        }),
        Err(FilePackageIoError::PublicationUncertain)
    );
    same(
        &stdfs::read(fixture.root.join("out.wbg")).unwrap(),
        b"existing fixture, never overwrite",
    );
    same(
        &stdfs::read(
            fixture
                .root
                .join(stage_name("out.wbg", expected.as_bytes())),
        )
        .unwrap(),
        expected.as_bytes(),
    );
    assert!(directory.reconcile_export("out.wbg", &expected).is_err());
    assert_eq!(
        directory.resume_staged_export("out.wbg", &expected),
        Err(FilePackageIoError::Conflict)
    );
}

#[test]
fn staged_replacement_before_rename_refuses_without_moving_the_replacement() {
    let fixture = Fixture::new();
    let directory = fixture.directory();
    let expected = encoded();
    let stage = stage_name("out.wbg", expected.as_bytes());
    assert_eq!(
        directory.export_with_hook("out.wbg", &expected, &mut |point| {
            if point == Point::BeforeRename {
                stdfs::rename(fixture.root.join(&stage), fixture.root.join("retained.wbg"))
                    .unwrap();
                fixture.write(&stage, b"replacement fixture");
            }
            Ok(())
        }),
        Err(FilePackageIoError::PublicationUncertain)
    );
    assert!(!fixture.root.join("out.wbg").exists());
    same(
        &stdfs::read(fixture.root.join(stage)).unwrap(),
        b"replacement fixture",
    );
    same(
        &stdfs::read(fixture.root.join("retained.wbg")).unwrap(),
        expected.as_bytes(),
    );
}

#[test]
fn final_replacement_after_rename_or_sync_is_uncertain_not_a_rollback_claim() {
    for cut in [Point::Renamed, Point::DirectorySynced] {
        let fixture = Fixture::new();
        let directory = fixture.directory();
        let expected = encoded();
        assert_eq!(
            directory.export_with_hook("out.wbg", &expected, &mut |point| {
                if point == cut {
                    stdfs::rename(
                        fixture.root.join("out.wbg"),
                        fixture.root.join("retained.wbg"),
                    )
                    .unwrap();
                    fixture.write("out.wbg", b"replacement fixture");
                }
                Ok(())
            }),
            Err(FilePackageIoError::PublicationUncertain)
        );
        same(
            &stdfs::read(fixture.root.join("out.wbg")).unwrap(),
            b"replacement fixture",
        );
        same(
            &stdfs::read(fixture.root.join("retained.wbg")).unwrap(),
            expected.as_bytes(),
        );
        assert!(directory.reconcile_export("out.wbg", &expected).is_err());
    }
}

#[test]
fn unsafe_mutations_during_read_never_return_a_package() {
    for mutation in 0..6 {
        let fixture = Fixture::new();
        let directory = fixture.directory();
        let expected = encoded();
        fixture.write("in.wbg", expected.as_bytes());
        let (mut file, _) = directory
            .open_regular("in.wbg", MAX_FILE_PACKAGE_BYTES_V1)
            .unwrap();
        let result = directory.read_open(
            "in.wbg",
            &mut file,
            MAX_FILE_PACKAGE_BYTES_V1,
            &mut |point| {
                if point == Point::ReadOpened {
                    match mutation {
                        0 => {
                            stdfs::rename(
                                fixture.root.join("in.wbg"),
                                fixture.root.join("retained.wbg"),
                            )
                            .unwrap();
                            fixture.write("in.wbg", expected.as_bytes());
                        }
                        1 => {
                            stdfs::rename(
                                fixture.root.join("in.wbg"),
                                fixture.root.join("retained.wbg"),
                            )
                            .unwrap();
                            symlink("retained.wbg", fixture.root.join("in.wbg")).unwrap();
                        }
                        2 => {
                            OpenOptions::new()
                                .append(true)
                                .open(fixture.root.join("in.wbg"))
                                .unwrap()
                                .write_all(&[0])
                                .unwrap();
                        }
                        3 => {
                            OpenOptions::new()
                                .write(true)
                                .open(fixture.root.join("in.wbg"))
                                .unwrap()
                                .set_len(8)
                                .unwrap();
                        }
                        4 => {
                            stdfs::hard_link(
                                fixture.root.join("in.wbg"),
                                fixture.root.join("extra-link"),
                            )
                            .unwrap();
                        }
                        _ => {
                            stdfs::set_permissions(
                                fixture.root.join("in.wbg"),
                                Permissions::from_mode(0o644),
                            )
                            .unwrap();
                        }
                    }
                }
                Ok(())
            },
        );
        assert!(result.is_err(), "mutated input accepted");
    }
}

#[test]
fn changed_directory_permissions_revoke_existing_handle_before_new_effects() {
    let fixture = Fixture::new();
    let directory = fixture.directory();
    let expected = encoded();
    stdfs::set_permissions(&fixture.root, Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        directory.export_new("out.wbg", &expected),
        Err(FilePackageIoError::UnsafeDirectory)
    );
    assert!(
        directory
            .read_package("out.wbg", MAX_FILE_PACKAGE_BYTES_V1)
            .is_err()
    );
    assert!(directory.reconcile_export("out.wbg", &expected).is_err());
    assert_eq!(fixture.entries(), 0);
    stdfs::set_permissions(&fixture.root, Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        directory.export_new("out.wbg", &expected).unwrap(),
        FilePackagePublicationV1::PublishedAndSynced
    );
}

#[test]
fn invalid_expected_package_is_rejected_before_any_file_is_created() {
    let fixture = Fixture::new();
    let directory = fixture.directory();
    for bytes in [b"WBGF".to_vec(), vec![0; MAX_FILE_PACKAGE_BYTES_V1 + 1]] {
        let invalid = EncodedEncryptedFilePackageV1(bytes);
        assert_eq!(
            directory.export_new("out.wbg", &invalid),
            Err(FilePackageIoError::InvalidPackage)
        );
        assert!(directory.resume_staged_export("out.wbg", &invalid).is_err());
        assert!(directory.reconcile_export("out.wbg", &invalid).is_err());
        assert!(directory.quarantine_staging("out.wbg", &invalid).is_err());
        assert_eq!(fixture.entries(), 0);
    }
}

#[test]
fn matching_prefix_quarantine_preserves_bytes_and_inode_and_allows_exact_retry() {
    let expected = encoded();
    for len in [0, 1, CHUNK, expected.as_bytes().len()] {
        let fixture = Fixture::new();
        let directory = fixture.directory();
        let stage = stage_name("out.wbg", expected.as_bytes());
        fixture.write(&stage, &expected.as_bytes()[..len]);
        let before = directory.stat(&stage).unwrap().unwrap();
        let receipt = directory.quarantine_staging("out.wbg", &expected).unwrap();
        assert!(receipt.local_name().starts_with(QUARANTINE_PREFIX));
        assert!(!format!("{receipt:?}").contains(receipt.local_name()));
        assert_eq!(
            leaf(receipt.local_name()),
            Err(FilePackageIoError::InvalidName)
        );
        assert!(directory.stat(&stage).unwrap().is_none());
        let after = directory.stat(receipt.local_name()).unwrap().unwrap();
        assert!(same_object(&before, &after));
        same(
            &stdfs::read(fixture.root.join(receipt.local_name())).unwrap(),
            &expected.as_bytes()[..len],
        );
        assert!(!fixture.root.join("out.wbg").exists());
        assert_eq!(
            directory.export_new("out.wbg", &expected).unwrap(),
            FilePackagePublicationV1::PublishedAndSynced
        );
        same(
            directory
                .read_package("out.wbg", MAX_FILE_PACKAGE_BYTES_V1)
                .unwrap()
                .as_bytes(),
            expected.as_bytes(),
        );
        assert_eq!(fixture.entries(), 2);
    }
}

#[test]
fn quarantine_never_moves_differing_oversize_linked_or_unsafe_staging() {
    let expected = encoded();
    for mode in 0..6 {
        let fixture = Fixture::new();
        let directory = fixture.directory();
        let stage = stage_name("out.wbg", expected.as_bytes());
        let mut bytes = expected.as_bytes()[..16].to_vec();
        if mode == 0 {
            bytes[0] ^= 1;
        }
        if mode == 1 {
            bytes = vec![0; expected.as_bytes().len() + 1];
        }
        if mode == 3 {
            fixture.write("other", &bytes);
            symlink("other", fixture.root.join(&stage)).unwrap();
        } else if mode == 4 {
            DirBuilder::new()
                .mode(0o700)
                .create(fixture.root.join(&stage))
                .unwrap();
        } else {
            fixture.write(&stage, &bytes);
        }
        if mode == 2 {
            stdfs::hard_link(fixture.root.join(&stage), fixture.root.join("other")).unwrap();
        }
        if mode == 5 {
            stdfs::set_permissions(fixture.root.join(&stage), Permissions::from_mode(0o644))
                .unwrap();
        }
        let before = directory.stat(&stage).unwrap().unwrap();
        let count = fixture.entries();
        assert!(directory.quarantine_staging("out.wbg", &expected).is_err());
        assert!(stable(&before, &directory.stat(&stage).unwrap().unwrap()));
        assert_eq!(count, fixture.entries());
        assert!(!fixture.root.join("out.wbg").exists());
        if mode != 4 {
            same(&stdfs::read(fixture.root.join(&stage)).unwrap(), &bytes);
        }
    }
}

#[test]
fn quarantine_faults_keep_staged_or_quarantined_bytes_without_false_receipt() {
    let expected = encoded();
    for cut in [
        Point::ReadOpened,
        Point::ReadComplete,
        Point::BeforeFileSync,
        Point::FileSynced,
        Point::BeforeRename,
        Point::Renamed,
        Point::BeforeDirectorySync,
        Point::DirectorySynced,
    ] {
        let fixture = Fixture::new();
        let directory = fixture.directory();
        let stage = stage_name("out.wbg", expected.as_bytes());
        let bytes = &expected.as_bytes()[..CHUNK];
        fixture.write(&stage, bytes);
        fixture.write("out.wbg", b"unrelated final fixture");
        let before = directory.stat(&stage).unwrap().unwrap();
        let mut reached = false;
        let result = directory.quarantine_with_hook("out.wbg", &expected, &mut |point| {
            if point == cut {
                reached = true;
                Err(FilePackageIoError::Unavailable)
            } else {
                Ok(())
            }
        });
        assert!(reached);
        let renamed = matches!(
            cut,
            Point::Renamed | Point::BeforeDirectorySync | Point::DirectorySynced
        );
        assert!(matches!(result, Err(e) if e == if renamed {
            FilePackageIoError::PublicationUncertain
        } else { FilePackageIoError::Unavailable }));
        let mut retained = None;
        for entry in stdfs::read_dir(&fixture.root).unwrap() {
            let entry = entry.unwrap();
            if entry.file_name() == "out.wbg" {
                continue;
            }
            assert!(retained.is_none());
            let leaf = entry.file_name().into_string().unwrap();
            if renamed {
                assert!(leaf.starts_with(QUARANTINE_PREFIX));
            } else {
                assert_eq!(leaf, stage);
            }
            assert!(same_object(
                &before,
                &directory.stat(&leaf).unwrap().unwrap()
            ));
            same(&stdfs::read(entry.path()).unwrap(), bytes);
            retained = Some(leaf);
        }
        assert!(retained.is_some());
        same(
            &stdfs::read(fixture.root.join("out.wbg")).unwrap(),
            b"unrelated final fixture",
        );
        assert_eq!(fixture.entries(), 2);
    }
}

#[test]
fn quarantine_collision_and_entropy_failure_preserve_both_names_and_bytes() {
    let expected = encoded();
    for entropy_failed in [false, true] {
        let fixture = Fixture::new();
        let directory = fixture.directory();
        let stage = stage_name("out.wbg", expected.as_bytes());
        let target = format!("{QUARANTINE_PREFIX}{}", "66".repeat(16));
        fixture.write(&stage, &expected.as_bytes()[..16]);
        fixture.write(&target, b"existing quarantine fixture");
        let source_before = directory.stat(&stage).unwrap().unwrap();
        let target_before = directory.stat(&target).unwrap().unwrap();
        let result = directory.quarantine_with_entropy(
            "out.wbg",
            &expected,
            &mut |_| Ok(()),
            &mut |random| {
                if entropy_failed {
                    Err(FilePackageIoError::Unavailable)
                } else {
                    random.fill(0x66);
                    Ok(())
                }
            },
        );
        assert!(matches!(result, Err(e) if e == if entropy_failed {
            FilePackageIoError::Unavailable
        } else { FilePackageIoError::PublicationUncertain }));
        assert!(stable(
            &source_before,
            &directory.stat(&stage).unwrap().unwrap()
        ));
        assert!(stable(
            &target_before,
            &directory.stat(&target).unwrap().unwrap()
        ));
        same(
            &stdfs::read(fixture.root.join(&stage)).unwrap(),
            &expected.as_bytes()[..16],
        );
        same(
            &stdfs::read(fixture.root.join(&target)).unwrap(),
            b"existing quarantine fixture",
        );
        assert_eq!(fixture.entries(), 2);
    }
}

#[test]
fn quarantine_final_path_race_is_detected_but_cannot_isolate_same_uid_namespace() {
    let fixture = Fixture::new();
    let directory = fixture.directory();
    let expected = encoded();
    let stage = stage_name("out.wbg", expected.as_bytes());
    fixture.write(&stage, &expected.as_bytes()[..16]);
    let mut reached = false;
    let result = directory.quarantine_with_hook("out.wbg", &expected, &mut |point| {
        if point == Point::RenameReady {
            reached = true;
            stdfs::rename(fixture.root.join(&stage), fixture.root.join("original")).unwrap();
            fixture.write(&stage, b"same-UID replacement fixture");
        }
        Ok(())
    });
    assert!(reached);
    assert!(matches!(
        result,
        Err(FilePackageIoError::PublicationUncertain)
    ));
    // Outside the threat model, a same-UID actor can change the pathname between
    // check and rename. We detect the changed binding, not undo their operation.
    assert!(directory.stat(&stage).unwrap().is_none());
    same(
        &stdfs::read(fixture.root.join("original")).unwrap(),
        &expected.as_bytes()[..16],
    );
    let quarantined = stdfs::read_dir(&fixture.root)
        .unwrap()
        .map(Result::unwrap)
        .find(|e| {
            e.file_name()
                .as_bytes()
                .starts_with(QUARANTINE_PREFIX.as_bytes())
        })
        .unwrap();
    same(
        &stdfs::read(quarantined.path()).unwrap(),
        b"same-UID replacement fixture",
    );
    assert_eq!(fixture.entries(), 2);
}

#[test]
fn quarantine_post_rename_substitution_link_and_mode_changes_never_return_receipt() {
    let expected = encoded();
    for cut in [
        Point::Renamed,
        Point::BeforeDirectorySync,
        Point::DirectorySynced,
    ] {
        for mode in 0..3 {
            let fixture = Fixture::new();
            let directory = fixture.directory();
            fixture.write(
                &stage_name("out.wbg", expected.as_bytes()),
                &expected.as_bytes()[..16],
            );
            let mut reached = false;
            let result = directory.quarantine_with_hook("out.wbg", &expected, &mut |point| {
                if point == cut {
                    reached = true;
                    let entry = stdfs::read_dir(&fixture.root)
                        .unwrap()
                        .next()
                        .unwrap()
                        .unwrap();
                    match mode {
                        0 => {
                            stdfs::rename(entry.path(), fixture.root.join("original")).unwrap();
                            fixture
                                .write(entry.file_name().to_str().unwrap(), b"replacement fixture");
                        }
                        1 => {
                            stdfs::hard_link(entry.path(), fixture.root.join("extra-link"))
                                .unwrap();
                        }
                        _ => stdfs::set_permissions(entry.path(), Permissions::from_mode(0o644))
                            .unwrap(),
                    }
                }
                Ok(())
            });
            assert!(reached);
            assert!(matches!(
                result,
                Err(FilePackageIoError::PublicationUncertain)
            ));
            assert!(!fixture.root.join("out.wbg").exists());
        }
    }
}

#[test]
fn successful_quarantine_does_not_modify_an_existing_final() {
    let fixture = Fixture::new();
    let directory = fixture.directory();
    let expected = encoded();
    let stage = stage_name("out.wbg", expected.as_bytes());
    fixture.write(&stage, &expected.as_bytes()[..16]);
    fixture.write("out.wbg", b"unrelated final fixture");
    let before = directory.stat("out.wbg").unwrap().unwrap();
    let receipt = directory.quarantine_staging("out.wbg", &expected).unwrap();
    assert!(stable(
        &before,
        &directory.stat("out.wbg").unwrap().unwrap()
    ));
    assert!(directory.stat(&stage).unwrap().is_none());
    same(
        &stdfs::read(fixture.root.join(receipt.local_name())).unwrap(),
        &expected.as_bytes()[..16],
    );
    same(
        &stdfs::read(fixture.root.join("out.wbg")).unwrap(),
        b"unrelated final fixture",
    );
    assert_eq!(fixture.entries(), 2);
}

#[test]
fn quarantine_rechecks_stage_binding_before_rename_and_content_after_rename() {
    let expected = encoded();
    for cut in [Point::BeforeRename, Point::Renamed, Point::DirectorySynced] {
        let fixture = Fixture::new();
        let directory = fixture.directory();
        let stage = stage_name("out.wbg", expected.as_bytes());
        fixture.write(&stage, &expected.as_bytes()[..16]);
        let mut reached = false;
        let result = directory.quarantine_with_hook("out.wbg", &expected, &mut |point| {
            if point == cut {
                reached = true;
                if point == Point::BeforeRename {
                    stdfs::rename(fixture.root.join(&stage), fixture.root.join("original"))
                        .unwrap();
                    fixture.write(&stage, b"replacement fixture");
                } else {
                    let entry = stdfs::read_dir(&fixture.root)
                        .unwrap()
                        .next()
                        .unwrap()
                        .unwrap();
                    OpenOptions::new()
                        .append(true)
                        .open(entry.path())
                        .unwrap()
                        .write_all(b"extra")
                        .unwrap();
                }
            }
            Ok(())
        });
        assert!(reached);
        assert!(
            matches!(result, Err(e) if e == if cut == Point::BeforeRename {
            FilePackageIoError::StateChanged
        } else { FilePackageIoError::PublicationUncertain })
        );
        assert!(!fixture.root.join("out.wbg").exists());
        if cut == Point::BeforeRename {
            same(
                &stdfs::read(fixture.root.join(&stage)).unwrap(),
                b"replacement fixture",
            );
            same(
                &stdfs::read(fixture.root.join("original")).unwrap(),
                &expected.as_bytes()[..16],
            );
        }
    }
}

#[test]
fn concurrent_different_packages_have_one_no_replace_winner_and_retained_loser() {
    let fixture = Fixture::new();
    let directory = fixture.directory();
    let packages = [
        encoded(),
        encode_encrypted_file_package_v1([0x44; 16], 42, [0x22; 32], &vec![0x55; CHUNK * 2])
            .unwrap(),
    ];
    let barrier = std::sync::Barrier::new(2);
    let results = std::thread::scope(|scope| {
        let jobs: Vec<_> = packages
            .iter()
            .map(|expected| {
                let barrier = &barrier;
                let directory = &directory;
                scope.spawn(move || {
                    directory.export_with_hook("out.wbg", expected, &mut |point| {
                        if point == Point::BeforeRename {
                            barrier.wait();
                        }
                        Ok(())
                    })
                })
            })
            .collect();
        jobs.into_iter()
            .map(|job| job.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    let winner = results.iter().position(Result::is_ok).unwrap();
    let loser = 1 - winner;
    assert_eq!(
        results[loser],
        Err(FilePackageIoError::PublicationUncertain)
    );
    same(
        &stdfs::read(fixture.root.join("out.wbg")).unwrap(),
        packages[winner].as_bytes(),
    );
    same(
        &stdfs::read(
            fixture
                .root
                .join(stage_name("out.wbg", packages[loser].as_bytes())),
        )
        .unwrap(),
        packages[loser].as_bytes(),
    );
    assert_eq!(fixture.entries(), 2);
}

#[test]
fn partial_conflicting_or_linked_staging_is_never_repaired_deleted_or_replaced() {
    for mode in 0..3 {
        let fixture = Fixture::new();
        let directory = fixture.directory();
        let expected = encoded();
        let stage = stage_name("out.wbg", expected.as_bytes());
        let bytes = if mode == 0 {
            &expected.as_bytes()[..16]
        } else {
            b"unknown staging fixture"
        };
        fixture.write(&stage, bytes);
        if mode == 2 {
            stdfs::hard_link(fixture.root.join(&stage), fixture.root.join("other")).unwrap();
        }
        assert_eq!(
            directory.export_new("out.wbg", &expected),
            Err(FilePackageIoError::ReconciliationRequired)
        );
        assert!(
            directory
                .resume_staged_export("out.wbg", &expected)
                .is_err()
        );
        assert!(directory.reconcile_export("out.wbg", &expected).is_err());
        same(&stdfs::read(fixture.root.join(stage)).unwrap(), bytes);
        assert!(!fixture.root.join("out.wbg").exists());
    }
}
