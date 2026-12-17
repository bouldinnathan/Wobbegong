//! Immutable public executable bytes, not release or graphical-session admission.

use rustix::fs::{
    MemfdFlags, Mode, SealFlags, fchmod, fcntl_add_seals, fcntl_get_seals, memfd_create,
};
use sha2::{Digest, Sha256};
use std::{
    fmt::{Debug, Display, Formatter},
    fs::File,
    io::{self, Write},
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd},
        unix::fs::{FileExt, MetadataExt},
    },
};

/// Maximum admitted source length; staging uses a fixed 16-KiB copy buffer.
pub const MAX_CLIENT_EXECUTABLE_BYTES_V1: u64 = 64 * 1024 * 1024;

/// Content-free refusal of executable staging. No source path or digest is exposed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ClientArtifactErrorV1;

impl Debug for ClientArtifactErrorV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("ClientArtifactErrorV1")
    }
}
impl Display for ClientArtifactErrorV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("client executable staging refused")
    }
}
impl std::error::Error for ClientArtifactErrorV1 {}

/// Retained read-only, CLOEXEC, content-sealed Linux executable candidate.
///
/// Evidence only: the caller independently authorizes the exact expected SHA-256.
/// Hashing an untrusted download (even over HTTPS) does not authorize execution.
/// This owner supplies neither a release policy nor permission to access native
/// profiles, authenticate a graphical session, or dispatch application commands.
/// The operating system, procfs, ELF interpreter and dynamic libraries remain
/// trusted; only this executable's bytes are pinned. Content seals do not freeze
/// permissions or protect against a compromised caller, same-UID process or root.
pub struct LinuxClientExecutableV1 {
    file: File,
}

impl LinuxClientExecutableV1 {
    /// Retain another owner of these same already-authorized sealed bytes.
    ///
    /// Duplicates the held read-only descriptor above stdio with CLOEXEC. It
    /// neither reopens a pathname nor copies mutable source bytes. The owners
    /// share a file offset; executable readers must continue using positioned
    /// reads. This grants no new execution, authentication or release authority.
    /// # Errors
    /// Descriptor duplication fails; the original owner remains unchanged.
    pub fn try_duplicate(&self) -> Result<Self, ClientArtifactErrorV1> {
        let retained =
            rustix::io::fcntl_dupfd_cloexec(&self.file, 3).map_err(|_| ClientArtifactErrorV1)?;
        Ok(Self {
            file: File::from(retained),
        })
    }

    /// Copies an already-open, independently authorized local build into a memfd.
    ///
    /// Requires a regular file of 64 bytes through the published maximum, ELF
    /// magic, exact observed length and matching digest over the bytes copied.
    /// Full ELF validity is checked by the kernel at exec, not by this function.
    /// Positioned reads tolerate short reads without changing a shared source
    /// offset. The source is consumed; its original pathname is never reopened.
    ///
    /// Synchronous file/kernel operations are byte-bounded, not latency-bounded.
    /// Stage before active custody/deadlines, or on a caller-owned blocking task.
    /// No downloads, fallback execution, policy relaxation or source provenance
    /// validation occur here. The caller must establish provenance separately.
    ///
    /// # Errors
    /// Refuses invalid shape/length/digest, observed truncation/growth, read/write
    /// errors, unavailable memfds/seals, or failure to retain a read-only fd.
    pub fn stage_authorized_local_build(
        source: File,
        independently_authorized_sha256: [u8; 32],
    ) -> Result<Self, ClientArtifactErrorV1> {
        let metadata = source.metadata().map_err(|_| ClientArtifactErrorV1)?;
        if !metadata.is_file() {
            return Err(ClientArtifactErrorV1);
        }
        let staged = Self::stage_reader(
            metadata.len(),
            independently_authorized_sha256,
            |offset, bytes| source.read_at(bytes, offset),
        );
        // Retire this source reference before returning the sealed owner.
        drop(source);
        staged
    }

    fn stage_reader(
        length: u64,
        expected: [u8; 32],
        mut read_at: impl FnMut(u64, &mut [u8]) -> io::Result<usize>,
    ) -> Result<Self, ClientArtifactErrorV1> {
        if !(64..=MAX_CLIENT_EXECUTABLE_BYTES_V1).contains(&length) {
            return Err(ClientArtifactErrorV1);
        }
        let mut staged = File::from(
            memfd_create(
                "wobbegong-client-code",
                MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
            )
            .map_err(|_| ClientArtifactErrorV1)?,
        );
        let mut digest = Sha256::new();
        let mut buffer = [0_u8; 16 * 1024];
        let mut magic = [0_u8; 4];
        let mut offset = 0_u64;
        while offset < length {
            let remaining = usize::try_from(length - offset).map_err(|_| ClientArtifactErrorV1)?;
            let request = remaining.min(buffer.len());
            let count =
                read_at(offset, &mut buffer[..request]).map_err(|_| ClientArtifactErrorV1)?;
            if count == 0 || count > request {
                return Err(ClientArtifactErrorV1);
            }
            if offset < 4 {
                let start = usize::try_from(offset).map_err(|_| ClientArtifactErrorV1)?;
                let take = count.min(4 - start);
                magic[start..start + take].copy_from_slice(&buffer[..take]);
            }
            digest.update(&buffer[..count]);
            staged
                .write_all(&buffer[..count])
                .map_err(|_| ClientArtifactErrorV1)?;
            offset += u64::try_from(count).map_err(|_| ClientArtifactErrorV1)?;
        }
        // One bounded positioned probe catches growth observed at the initial
        // EOF. Later source changes do not affect these already-copied bytes.
        if read_at(length, &mut buffer[..1]).map_err(|_| ClientArtifactErrorV1)? != 0 {
            return Err(ClientArtifactErrorV1);
        }
        let actual: [u8; 32] = digest.finalize().into();
        if magic != *b"\x7fELF" || actual != expected {
            return Err(ClientArtifactErrorV1);
        }
        fchmod(&staged, Mode::RUSR | Mode::XUSR).map_err(|_| ClientArtifactErrorV1)?;
        let seals = SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL;
        fcntl_add_seals(&staged, seals).map_err(|_| ClientArtifactErrorV1)?;
        if !fcntl_get_seals(&staged)
            .map_err(|_| ClientArtifactErrorV1)?
            .contains(seals)
        {
            return Err(ClientArtifactErrorV1);
        }
        // Reopen only our own still-held anonymous descriptor, never the source.
        // Duplication alone would retain the original read/write access mode.
        let readonly = File::open(std::format!("/proc/self/fd/{}", staged.as_raw_fd()))
            .map_err(|_| ClientArtifactErrorV1)?;
        let before = staged.metadata().map_err(|_| ClientArtifactErrorV1)?;
        let after = readonly.metadata().map_err(|_| ClientArtifactErrorV1)?;
        if before.dev() != after.dev() || before.ino() != after.ino() || after.len() != length {
            return Err(ClientArtifactErrorV1);
        }
        // Keep above stdio so child remapping cannot replace the executable fd.
        let retained =
            rustix::io::fcntl_dupfd_cloexec(&readonly, 3).map_err(|_| ClientArtifactErrorV1)?;
        Ok(Self {
            file: File::from(retained),
        })
    }

    /// Borrows the sealed public executable descriptor; never returns a source path.
    ///
    /// A launcher must retain this owner until kernel exec has completed. Linux
    /// can open `/proc/self/fd/N` for this ELF before successful exec closes the
    /// CLOEXEC fd. Turning the borrow into a raw fd/path loses Rust's lifetime
    /// guarantee: do not detach a command and drop the owner before spawning it.
    /// Exec may still be refused by ELF validation or system memfd policy; do not
    /// weaken that policy or fall back to the mutable source. This is not a
    /// complete launcher, artifact-authorization or process-admission API.
    #[must_use]
    pub fn executable_fd(&self) -> BorrowedFd<'_> {
        self.file.as_fd()
    }
}

impl Debug for LinuxClientExecutableV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("LinuxClientExecutableV1([REDACTED])")
    }
}

#[cfg(test)]
#[path = "artifact_tests.rs"]
mod tests;
