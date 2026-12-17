use super::*;
use rustix::{
    fs::{MemfdFlags, OFlags, SealFlags, fcntl_get_seals, memfd_create},
    io::{FdFlags, fcntl_getfd},
};
use sha2::{Digest, Sha256};
use std::{
    format,
    fs::File,
    io::{self, Seek, SeekFrom, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{FileExt, PermissionsExt},
    },
    string::ToString,
    vec,
    vec::Vec,
};

fn candidate(length: usize) -> Vec<u8> {
    let mut bytes = vec![0x5a; length];
    bytes[..4].copy_from_slice(b"\x7fELF");
    bytes
}

fn source(bytes: &[u8]) -> File {
    let mut file =
        File::from(memfd_create("wbg-client-artifact-test", MemfdFlags::CLOEXEC).unwrap());
    file.write_all(bytes).unwrap();
    file.rewind().unwrap();
    file
}

fn expected(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn stage(bytes: &[u8]) -> LinuxClientExecutableV1 {
    LinuxClientExecutableV1::stage_authorized_local_build(source(bytes), expected(bytes)).unwrap()
}

fn retained_bytes(staged: &LinuxClientExecutableV1, length: usize) -> Vec<u8> {
    let mut bytes = vec![0; length];
    staged.file.read_exact_at(&mut bytes, 0).unwrap();
    bytes
}

#[test]
fn duplicate_retains_exact_sealed_readonly_bytes_without_source_or_original_owner() {
    let bytes = candidate(257);
    let original = stage(&bytes);
    let duplicate = original.try_duplicate().unwrap();
    let before = original.file.metadata().unwrap();
    let after = duplicate.file.metadata().unwrap();
    assert_ne!(original.file.as_raw_fd(), duplicate.file.as_raw_fd());
    assert!(duplicate.file.as_raw_fd() >= 3);
    assert_eq!(
        (before.dev(), before.ino(), before.len()),
        (after.dev(), after.ino(), after.len())
    );
    assert!(
        fcntl_getfd(&duplicate.file)
            .unwrap()
            .contains(FdFlags::CLOEXEC)
    );
    assert_eq!(
        rustix::fs::fcntl_getfl(&duplicate.file).unwrap() & OFlags::ACCMODE,
        OFlags::RDONLY
    );
    assert!(
        fcntl_get_seals(&duplicate.file)
            .unwrap()
            .contains(SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL)
    );
    assert!(duplicate.file.write_at(b"changed", 0).is_err());
    assert!(duplicate.file.set_len(0).is_err());
    drop(original);
    assert_eq!(retained_bytes(&duplicate, bytes.len()), bytes);
    let third = duplicate.try_duplicate().unwrap();
    drop(duplicate);
    assert_eq!(retained_bytes(&third, bytes.len()), bytes);
}

#[test]
fn positioned_reader_accepts_legal_short_reads_and_accumulates_magic() {
    let bytes = candidate(257);
    for maximum in [1, 3, 31] {
        let staged = LinuxClientExecutableV1::stage_reader(
            bytes.len() as u64,
            expected(&bytes),
            |offset, output| {
                let offset = usize::try_from(offset).unwrap();
                if offset == bytes.len() {
                    return Ok(0);
                }
                let count = maximum.min(output.len()).min(bytes.len() - offset);
                output[..count].copy_from_slice(&bytes[offset..offset + count]);
                Ok(count)
            },
        )
        .unwrap();
        assert!(
            retained_bytes(&staged, bytes.len()) == bytes,
            "short-read staging changed bytes"
        );
    }
}

#[test]
fn staging_does_not_change_a_shared_source_seek_offset() {
    let bytes = candidate(256);
    let mut observer = source(&bytes);
    observer.seek(SeekFrom::Start(37)).unwrap();
    let shared = observer.try_clone().unwrap();
    let staged =
        LinuxClientExecutableV1::stage_authorized_local_build(shared, expected(&bytes)).unwrap();
    assert_eq!(observer.stream_position().unwrap(), 37);
    assert!(
        retained_bytes(&staged, bytes.len()) == bytes,
        "positioned staging changed bytes"
    );
}

#[test]
fn source_shape_magic_and_digest_fail_closed() {
    let valid = candidate(128);
    assert!(
        LinuxClientExecutableV1::stage_authorized_local_build(source(&valid), [0; 32]).is_err()
    );

    let mut bad_magic = valid.clone();
    bad_magic[..4].copy_from_slice(b"NOPE");
    assert!(
        LinuxClientExecutableV1::stage_authorized_local_build(
            source(&bad_magic),
            expected(&bad_magic),
        )
        .is_err()
    );

    let script = b"#!/bin/sh\nexit 0\n";
    assert!(
        LinuxClientExecutableV1::stage_authorized_local_build(source(script), expected(script))
            .is_err()
    );
    assert!(
        LinuxClientExecutableV1::stage_authorized_local_build(File::open("/").unwrap(), [0; 32])
            .is_err()
    );

    for length in [0, 63] {
        let bytes = vec![0; length];
        assert!(
            LinuxClientExecutableV1::stage_authorized_local_build(source(&bytes), expected(&bytes))
                .is_err()
        );
    }
    let oversized = source(&valid);
    oversized
        .set_len(MAX_CLIENT_EXECUTABLE_BYTES_V1 + 1)
        .unwrap();
    assert!(LinuxClientExecutableV1::stage_authorized_local_build(oversized, [0; 32]).is_err());
}

#[test]
fn reader_refuses_eof_growth_errors_and_impossible_counts() {
    let bytes = candidate(128);
    let digest = expected(&bytes);

    assert!(
        LinuxClientExecutableV1::stage_reader(128, digest, |offset, output| {
            let offset = usize::try_from(offset).unwrap();
            if offset >= 127 {
                return Ok(0);
            }
            let count = output.len().min(127 - offset);
            output[..count].copy_from_slice(&bytes[offset..offset + count]);
            Ok(count)
        })
        .is_err()
    );

    assert!(
        LinuxClientExecutableV1::stage_reader(128, digest, |offset, output| {
            let offset = usize::try_from(offset).unwrap();
            if offset == bytes.len() {
                output[0] = 1;
                return Ok(1);
            }
            let count = output.len().min(bytes.len() - offset);
            output[..count].copy_from_slice(&bytes[offset..offset + count]);
            Ok(count)
        })
        .is_err()
    );

    assert!(
        LinuxClientExecutableV1::stage_reader(128, digest, |_, _| {
            Err(io::Error::other("synthetic read refusal"))
        })
        .is_err()
    );
    assert!(
        LinuxClientExecutableV1::stage_reader(128, digest, |_, output| Ok(output.len() + 1))
            .is_err()
    );
}

#[test]
fn exact_length_boundaries_are_checked_before_copy_allocation() {
    let minimum = candidate(64);
    assert_eq!(stage(&minimum).file.metadata().unwrap().len(), 64);

    for length in [63, MAX_CLIENT_EXECUTABLE_BYTES_V1 + 1] {
        let mut called = false;
        assert!(
            LinuxClientExecutableV1::stage_reader(length, [0; 32], |_, _| {
                called = true;
                Ok(0)
            })
            .is_err()
        );
        assert!(!called, "out-of-range reader was called");
    }

    // The exact maximum passes the initial ceiling and reaches the reader. This
    // deliberately refuses immediately rather than allocating or writing 64 MiB.
    let mut called = false;
    assert!(
        LinuxClientExecutableV1::stage_reader(MAX_CLIENT_EXECUTABLE_BYTES_V1, [0; 32], |_, _| {
            called = true;
            Ok(0)
        },)
        .is_err()
    );
    assert!(
        called,
        "exact maximum was rejected before its bounded reader"
    );
}

#[test]
fn exact_maximum_is_copied_and_sealed_with_bounded_reader_requests() {
    // Hash and stream a fixed repeated public fixture, never a 64-MiB Vec.
    let mut block = [0x5a; 16 * 1024];
    block[..4].copy_from_slice(b"\x7fELF");
    let mut digest = Sha256::new();
    digest.update(block);
    block[..4].fill(0x5a);
    let blocks = MAX_CLIENT_EXECUTABLE_BYTES_V1 / block.len() as u64;
    for _ in 1..blocks {
        digest.update(block);
    }
    let mut next = 0_u64;
    let mut eof = false;
    let staged = LinuxClientExecutableV1::stage_reader(
        MAX_CLIENT_EXECUTABLE_BYTES_V1,
        digest.finalize().into(),
        |offset, output| {
            assert_eq!(offset, next);
            if offset == MAX_CLIENT_EXECUTABLE_BYTES_V1 {
                assert_eq!(output.len(), 1);
                eof = true;
                return Ok(0);
            }
            assert_eq!(output.len(), block.len());
            output.fill(0x5a);
            if offset == 0 {
                output[..4].copy_from_slice(b"\x7fELF");
            }
            next += output.len() as u64;
            Ok(output.len())
        },
    )
    .unwrap();
    assert!(eof);
    assert_eq!(
        staged.file.metadata().unwrap().len(),
        MAX_CLIENT_EXECUTABLE_BYTES_V1
    );
    let mut tail = [0; 4];
    staged
        .file
        .read_exact_at(&mut tail, MAX_CLIENT_EXECUTABLE_BYTES_V1 - 4)
        .unwrap();
    assert_eq!(tail, [0x5a; 4]);
    assert!(
        fcntl_get_seals(&staged.file)
            .unwrap()
            .contains(SealFlags::WRITE)
    );
}

#[test]
fn retained_descriptor_is_readonly_cloexec_sealed_and_source_independent() {
    let bytes = candidate(512);
    let input = source(&bytes);
    let mutable = input.try_clone().unwrap();
    let staged =
        LinuxClientExecutableV1::stage_authorized_local_build(input, expected(&bytes)).unwrap();

    mutable.write_all_at(&[0; 32], 0).unwrap();
    mutable.set_len(64).unwrap();
    assert!(
        retained_bytes(&staged, bytes.len()) == bytes,
        "source mutation changed staged bytes"
    );

    assert!(staged.file.as_raw_fd() >= 3);
    assert!(
        fcntl_getfd(&staged.file)
            .unwrap()
            .contains(FdFlags::CLOEXEC)
    );
    assert_eq!(
        rustix::fs::fcntl_getfl(&staged.file).unwrap() & OFlags::ACCMODE,
        OFlags::RDONLY
    );
    assert_eq!(
        staged.file.metadata().unwrap().permissions().mode() & 0o777,
        0o500
    );
    let seals = SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL;
    assert!(fcntl_get_seals(&staged.file).unwrap().contains(seals));

    staged
        .file
        .set_permissions(std::fs::Permissions::from_mode(0o700))
        .unwrap();
    let mut writable = File::options()
        .read(true)
        .write(true)
        .open(format!("/proc/self/fd/{}", staged.file.as_raw_fd()))
        .unwrap();
    assert!(writable.write_all(&[1]).is_err());
    assert!(writable.set_len(1).is_err());
    assert!(writable.set_len(1024).is_err());
    assert!(
        retained_bytes(&staged, bytes.len()) == bytes,
        "sealed bytes changed after write attempts"
    );
}

#[test]
fn diagnostics_and_runtime_gate_disclose_no_candidate_content() {
    let staged = stage(&candidate(64));
    assert_eq!(format!("{staged:?}"), "LinuxClientExecutableV1([REDACTED])");
    let refusal = ClientArtifactErrorV1;
    assert_eq!(format!("{refusal:?}"), "ClientArtifactErrorV1");
    assert_eq!(
        ClientArtifactErrorV1.to_string(),
        "client executable staging refused"
    );
    const { assert!(!crate::SECURE_CLIENT_ARTIFACT_RUNTIME_ENABLED) };
    assert!(staged.executable_fd().as_raw_fd() >= 3);
}
