//! Descriptor-relative physical package I/O; no keys, unlock or receive effects.
//! A selected private directory is the authority, not a mutable pathname. This
//! does not isolate hostile same-UID/root processes or certify power-loss safety.
//! Metadata checks detect changes, not immutable snapshots; authenticated package
//! opening remains required. Trusted OS/filesystem semantics are assumed: mounts
//! are not isolated and ordinary regular-file I/O may block.
use super::{
    EncodedEncryptedFilePackageV1, MAX_FILE_PACKAGE_BYTES_V1,
    decode_canonical_encrypted_file_package_v1,
};
use rustix::fs::{self, AtFlags, FileType, Mode, OFlags, RenameFlags, Stat};
use rustix::io::Errno;
use sha2::{Digest, Sha256};
use std::error::Error;
use std::fmt::{Debug, Display, Formatter, Write as FmtWrite};
use std::fs::File;
use std::io::{Read, Seek, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path};
use zeroize::Zeroizing;

/// This evidence-only I/O never enables product sending or `LocalDurable`.
pub const PRODUCTION_PHYSICAL_FILE_IO_ENABLED: bool = false;
const STAGE_PREFIX: &str = ".wbg-stage-";
const QUARANTINE_PREFIX: &str = ".wbg-quarantine-";
const MAX_NAME: usize = 128;
const CHUNK: usize = 64 * 1024;

#[cfg(feature = "native-linux-file-io-evidence")]
#[path = "file_io_linux_async.rs"]
pub(super) mod asynchronous;

/// Content-free filesystem failure classes. No path, bytes or OS error is exposed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FilePackageIoError {
    /// Not one bounded leaf name, or an internal staging/quarantine name.
    InvalidName,
    /// Caller limit is zero or exceeds the registered ceiling.
    InvalidLimits,
    /// Directory is not privately owned, linked, mode0700, or safely traversed.
    UnsafeDirectory,
    /// Input is not an owned single-link mode0600 regular file.
    UnsafeFile,
    /// The input does not contain exactly one canonical schema30 package.
    InvalidPackage,
    /// File identity, metadata or path binding changed during observation.
    StateChanged,
    /// A final destination already exists or differs from the expected package.
    Conflict,
    /// An existing staging artifact requires explicit reconciliation.
    ReconciliationRequired,
    /// An attempted create/write/sync/rename may have left staged, final or
    /// quarantined bytes, including a quarantine name whose receipt was not returned.
    /// Never interpret this as rollback or retry a new export blindly.
    PublicationUncertain,
    /// A read/open/stat/sync operation could not be completed.
    Unavailable,
}
impl Display for FilePackageIoError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "file package I/O rejected: {self:?}")
    }
}
impl Error for FilePackageIoError {}

/// Observed successful file and parent synchronization, not message delivery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FilePackagePublicationV1 {
    /// A newly named complete package was verified and both sync calls returned.
    PublishedAndSynced,
}
/// Explicit observation against caller-retained exact expected encrypted bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FilePackageReconciliationV1 {
    /// Neither final nor deterministic staging name was observed. Not a rollback proof.
    NotObserved,
    /// Exact complete staging bytes exist; only explicit resume may publish them.
    StagedExact,
    /// Exact final bytes were observed, verified and synchronized again.
    /// This does not attribute their creation or authorize deletion of another file.
    PublishedExactAndSynced,
}

/// Receipt for a preserved staging inode whose file/parent sync calls succeeded.
/// Not publication, delivery, creation attribution or permission to delete it.
pub struct FilePackageQuarantineV1 {
    name: String,
}
impl FilePackageQuarantineV1 {
    /// Local inspection basename only. Never include it in logs or discovery.
    /// The receipt is not authority over whatever may later occupy this name.
    #[must_use]
    pub fn local_name(&self) -> &str {
        &self.name
    }
}
impl Debug for FilePackageQuarantineV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("FilePackageQuarantineV1([redacted])")
    }
}

/// A pinned caller-selected private directory. No path or directory listing is exposed.
pub struct LinuxFilePackageDirectoryV1 {
    directory: File,
    identity: Stat,
}
impl Debug for LinuxFilePackageDirectoryV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("LinuxFilePackageDirectoryV1([redacted])")
    }
}

// Private deterministic observation cuts. There is no environment-controlled
// fault switch, public callback or production bypass of any check.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Point {
    Created,
    ChunkWritten,
    BeforeFileSync,
    FileSynced,
    BeforeRename,
    RenameReady,
    Renamed,
    BeforeDirectorySync,
    DirectorySynced,
    ReadOpened,
    ReadComplete,
}
type IoResult<T> = Result<T, FilePackageIoError>;

fn leaf(name: &str) -> IoResult<()> {
    if name.is_empty()
        || name.len() > MAX_NAME
        || matches!(name, "." | "..")
        || name.starts_with(STAGE_PREFIX)
        || name.starts_with(QUARANTINE_PREFIX)
        || name
            .chars()
            .any(|c| c.is_control() || matches!(c, '/' | '\\'))
    {
        return Err(FilePackageIoError::InvalidName);
    }
    Ok(())
}
fn selected_path(path: &Path) -> IoResult<()> {
    if !path.is_absolute()
        || path.as_os_str().as_bytes().len() > 4096
        || path.components().count() > 64
        || path
            .components()
            .any(|part| !matches!(part, Component::RootDir | Component::Normal(_)))
    {
        return Err(FilePackageIoError::UnsafeDirectory);
    }
    Ok(())
}
fn limit(value: usize) -> IoResult<()> {
    if value == 0 || value > MAX_FILE_PACKAGE_BYTES_V1 {
        return Err(FilePackageIoError::InvalidLimits);
    }
    Ok(())
}
fn owner() -> u32 {
    rustix::process::geteuid().as_raw()
}
fn private_directory(stat: &Stat) -> bool {
    FileType::from_raw_mode(stat.st_mode) == FileType::Directory
        && stat.st_uid == owner()
        && stat.st_mode & 0o7777 == 0o700
        && stat.st_nlink > 0
}
fn same_object(a: &Stat, b: &Stat) -> bool {
    a.st_dev == b.st_dev
        && a.st_ino == b.st_ino
        && a.st_mode == b.st_mode
        && a.st_uid == b.st_uid
        && a.st_gid == b.st_gid
        && a.st_nlink == b.st_nlink
}
fn stable(a: &Stat, b: &Stat) -> bool {
    same_object(a, b)
        && a.st_size == b.st_size
        && a.st_mtime == b.st_mtime
        && a.st_mtime_nsec == b.st_mtime_nsec
        && a.st_ctime == b.st_ctime
        && a.st_ctime_nsec == b.st_ctime_nsec
}
fn regular(stat: &Stat, cap: usize) -> IoResult<usize> {
    let len = usize::try_from(stat.st_size).map_err(|_| FilePackageIoError::UnsafeFile)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
        || stat.st_uid != owner()
        || stat.st_nlink != 1
        || stat.st_mode & 0o7777 != 0o600
        || len > cap
    {
        return Err(FilePackageIoError::UnsafeFile);
    }
    Ok(len)
}
fn package(bytes: &[u8], cap: usize) -> IoResult<()> {
    decode_canonical_encrypted_file_package_v1(bytes, cap)
        .map_err(|_| FilePackageIoError::InvalidPackage)?;
    Ok(())
}
fn stage_name(name: &str, bytes: &[u8]) -> String {
    let mut hash = Sha256::new();
    hash.update(b"wobbegong/file-stage/v1\0");
    // External callers already passed the 128-byte name bound.
    hash.update((name.len() as u64).to_be_bytes());
    hash.update(name.as_bytes());
    hash.update(bytes);
    let mut output = STAGE_PREFIX.to_owned();
    for byte in hash.finalize() {
        write!(output, "{byte:02x}").expect("String formatting is infallible");
    }
    output
}

impl LinuxFilePackageDirectoryV1 {
    /// Opens an explicitly selected absolute directory without following any
    /// pathname-component symlink. The resulting descriptor, not the pathname,
    /// remains authoritative if an ancestor is later renamed.
    /// # Errors
    /// Rejects relative/traversal/overlong paths, unsafe objects or a final
    /// directory not owned by the effective user with exact mode0700.
    pub fn open(path: &Path) -> IoResult<Self> {
        selected_path(path)?;
        let mut directory = File::open("/").map_err(|_| FilePackageIoError::UnsafeDirectory)?;
        for component in path.components() {
            match component {
                Component::RootDir => (),
                Component::Normal(part) => {
                    directory = File::from(
                        fs::openat(
                            &directory,
                            part,
                            OFlags::RDONLY
                                | OFlags::DIRECTORY
                                | OFlags::NOFOLLOW
                                | OFlags::NONBLOCK
                                | OFlags::CLOEXEC,
                            Mode::empty(),
                        )
                        .map_err(|_| FilePackageIoError::UnsafeDirectory)?,
                    );
                }
                _ => return Err(FilePackageIoError::UnsafeDirectory),
            }
        }
        let identity = fs::fstat(&directory).map_err(|_| FilePackageIoError::UnsafeDirectory)?;
        if !private_directory(&identity) {
            return Err(FilePackageIoError::UnsafeDirectory);
        }
        Ok(Self {
            directory,
            identity,
        })
    }
    fn checked(&self) -> IoResult<()> {
        let current =
            fs::fstat(&self.directory).map_err(|_| FilePackageIoError::UnsafeDirectory)?;
        // Directory link counts may change when its owner creates subdirectories.
        if !private_directory(&current)
            || current.st_dev != self.identity.st_dev
            || current.st_ino != self.identity.st_ino
            || current.st_gid != self.identity.st_gid
        {
            return Err(FilePackageIoError::UnsafeDirectory);
        }
        Ok(())
    }
    fn stat(&self, name: &str) -> IoResult<Option<Stat>> {
        match fs::statat(&self.directory, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => Ok(Some(stat)),
            Err(Errno::NOENT) => Ok(None),
            Err(_) => Err(FilePackageIoError::Unavailable),
        }
    }
    fn bound(&self, name: &str, snapshot: &Stat) -> IoResult<()> {
        self.checked()?;
        if !self.stat(name)?.is_some_and(|now| stable(snapshot, &now)) {
            return Err(FilePackageIoError::StateChanged);
        }
        Ok(())
    }
    fn open_regular(&self, name: &str, cap: usize) -> IoResult<(File, Stat)> {
        self.checked()?;
        let before = self.stat(name)?.ok_or(FilePackageIoError::Unavailable)?;
        regular(&before, cap)?;
        let file = File::from(
            fs::openat(
                &self.directory,
                name,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|_| FilePackageIoError::UnsafeFile)?,
        );
        let opened = fs::fstat(&file).map_err(|_| FilePackageIoError::Unavailable)?;
        regular(&opened, cap)?;
        if !stable(&before, &opened) {
            return Err(FilePackageIoError::StateChanged);
        }
        Ok((file, opened))
    }
    fn read_snapshot(
        &self,
        name: &str,
        file: &mut File,
        cap: usize,
        hook: &mut impl FnMut(Point) -> IoResult<()>,
    ) -> IoResult<Zeroizing<Vec<u8>>> {
        let before = fs::fstat(&*file).map_err(|_| FilePackageIoError::Unavailable)?;
        let len = regular(&before, cap)?;
        self.bound(name, &before)?;
        hook(Point::ReadOpened)?;
        let mut bytes = Zeroizing::new(vec![0u8; len]);
        file.rewind().map_err(|_| FilePackageIoError::Unavailable)?;
        file.read_exact(&mut bytes)
            .map_err(|_| FilePackageIoError::StateChanged)?;
        let mut extra = [0u8; 1];
        if file
            .read(&mut extra)
            .map_err(|_| FilePackageIoError::Unavailable)?
            != 0
        {
            return Err(FilePackageIoError::StateChanged);
        }
        hook(Point::ReadComplete)?;
        let after = fs::fstat(&*file).map_err(|_| FilePackageIoError::Unavailable)?;
        if !stable(&before, &after) {
            return Err(FilePackageIoError::StateChanged);
        }
        self.bound(name, &after)?;
        Ok(bytes)
    }
    fn read_open(
        &self,
        name: &str,
        file: &mut File,
        cap: usize,
        hook: &mut impl FnMut(Point) -> IoResult<()>,
    ) -> IoResult<EncodedEncryptedFilePackageV1> {
        let mut bytes = self.read_snapshot(name, file, cap, hook)?;
        package(&bytes, cap)?;
        Ok(EncodedEncryptedFilePackageV1(std::mem::take(&mut *bytes)))
    }
    /// Reads one exact canonical encrypted package from an owned mode0600
    /// single-link regular file. This validates framing, never HPKE/sender trust.
    /// # Errors
    /// Rejects unsafe objects, limits, detected replacement/growth/truncation and
    /// non-schema30 bytes. This is not an immutable snapshot or authenticity check.
    pub fn read_package(
        &self,
        name: &str,
        max_bytes: usize,
    ) -> IoResult<EncodedEncryptedFilePackageV1> {
        leaf(name)?;
        limit(max_bytes)?;
        let (mut file, _) = self.open_regular(name, max_bytes)?;
        self.read_open(name, &mut file, max_bytes, &mut |_| Ok(()))
    }
    /// Exclusively stages ciphertext then publishes through Linux NOREPLACE.
    /// No existing final/staging object is overwritten, truncated or unlinked.
    /// Successful publication renames the staging inode to the final name.
    /// # Errors
    /// Any failure after attempting staging creation may leave bytes; use explicit
    /// reconciliation with the original package, not an automatic new export.
    /// Unsupported kernel/filesystem semantics fail without rename fallback.
    pub fn export_new(
        &self,
        name: &str,
        expected: &EncodedEncryptedFilePackageV1,
    ) -> IoResult<FilePackagePublicationV1> {
        self.export_with_hook(name, expected, &mut |_| Ok(()))
    }
    fn export_with_hook(
        &self,
        name: &str,
        expected: &EncodedEncryptedFilePackageV1,
        hook: &mut impl FnMut(Point) -> IoResult<()>,
    ) -> IoResult<FilePackagePublicationV1> {
        leaf(name)?;
        package(expected.as_bytes(), MAX_FILE_PACKAGE_BYTES_V1)?;
        self.checked()?;
        if self.stat(name)?.is_some() {
            return Err(FilePackageIoError::Conflict);
        }
        let stage = stage_name(name, expected.as_bytes());
        let descriptor = fs::openat(
            &self.directory,
            stage.as_str(),
            OFlags::RDWR
                | OFlags::CREATE
                | OFlags::EXCL
                | OFlags::NOFOLLOW
                | OFlags::NONBLOCK
                | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|error| {
            if error == Errno::EXIST {
                FilePackageIoError::ReconciliationRequired
            } else {
                FilePackageIoError::PublicationUncertain
            }
        })?;
        let mut file = File::from(descriptor);
        // Deliberately retain the staging inode on every uncertain failure.
        (|| {
            let created = fs::fstat(&file).map_err(|_| FilePackageIoError::Unavailable)?;
            if regular(&created, 0)? != 0 {
                return Err(FilePackageIoError::StateChanged);
            }
            self.bound(&stage, &created)?;
            hook(Point::Created)?;
            for chunk in expected.as_bytes().chunks(CHUNK) {
                file.write_all(chunk)
                    .map_err(|_| FilePackageIoError::Unavailable)?;
                hook(Point::ChunkWritten)?;
            }
            self.publish_stage(name, &stage, &mut file, &created, expected, hook)
        })()
        .map_err(|_| FilePackageIoError::PublicationUncertain)
    }
    fn publish_stage(
        &self,
        name: &str,
        stage: &str,
        file: &mut File,
        identity: &Stat,
        expected: &EncodedEncryptedFilePackageV1,
        hook: &mut impl FnMut(Point) -> IoResult<()>,
    ) -> IoResult<FilePackagePublicationV1> {
        hook(Point::BeforeFileSync)?;
        file.sync_all()
            .map_err(|_| FilePackageIoError::Unavailable)?;
        hook(Point::FileSynced)?;
        let before = fs::fstat(&*file).map_err(|_| FilePackageIoError::Unavailable)?;
        if !same_object(identity, &before) {
            return Err(FilePackageIoError::StateChanged);
        }
        let observed = self.read_open(stage, file, MAX_FILE_PACKAGE_BYTES_V1, hook)?;
        if observed.as_bytes() != expected.as_bytes() {
            return Err(FilePackageIoError::Conflict);
        }
        hook(Point::BeforeRename)?;
        self.bound(stage, &before)?;
        fs::renameat_with(
            &self.directory,
            stage,
            &self.directory,
            name,
            RenameFlags::NOREPLACE,
        )
        .map_err(|_| FilePackageIoError::Unavailable)?;
        hook(Point::Renamed)?;
        let published = fs::fstat(&*file).map_err(|_| FilePackageIoError::Unavailable)?;
        if !same_object(identity, &published) {
            return Err(FilePackageIoError::StateChanged);
        }
        let observed = self.read_open(name, file, MAX_FILE_PACKAGE_BYTES_V1, hook)?;
        if observed.as_bytes() != expected.as_bytes() {
            return Err(FilePackageIoError::Conflict);
        }
        hook(Point::BeforeDirectorySync)?;
        self.directory
            .sync_all()
            .map_err(|_| FilePackageIoError::Unavailable)?;
        hook(Point::DirectorySynced)?;
        self.bound(name, &published)?;
        Ok(FilePackagePublicationV1::PublishedAndSynced)
    }
    /// Reconciles only against caller-retained exact expected package bytes.
    /// A matching final file is synchronized again; no file is changed or removed.
    /// # Errors
    /// Refuses incomplete, differing or unsafe staging/final files and changed state.
    /// `NotObserved` is an observation, not proof of rollback or new-send authority.
    pub fn reconcile_export(
        &self,
        name: &str,
        expected: &EncodedEncryptedFilePackageV1,
    ) -> IoResult<FilePackageReconciliationV1> {
        leaf(name)?;
        package(expected.as_bytes(), MAX_FILE_PACKAGE_BYTES_V1)?;
        self.checked()?;
        let stage = stage_name(name, expected.as_bytes());
        let final_present = self.stat(name)?.is_some();
        let selected = if final_present { name } else { &stage };
        if !final_present && self.stat(&stage)?.is_none() {
            return Ok(FilePackageReconciliationV1::NotObserved);
        }
        let (mut file, before) = self.open_regular(selected, MAX_FILE_PACKAGE_BYTES_V1)?;
        let observed =
            self.read_open(selected, &mut file, MAX_FILE_PACKAGE_BYTES_V1, &mut |_| {
                Ok(())
            })?;
        if observed.as_bytes() != expected.as_bytes() {
            return Err(FilePackageIoError::Conflict);
        }
        if !final_present {
            return Ok(FilePackageReconciliationV1::StagedExact);
        }
        file.sync_all()
            .map_err(|_| FilePackageIoError::PublicationUncertain)?;
        self.directory
            .sync_all()
            .map_err(|_| FilePackageIoError::PublicationUncertain)?;
        self.bound(selected, &before)?;
        Ok(FilePackageReconciliationV1::PublishedExactAndSynced)
    }
    /// Explicitly resumes a complete exact staged package; never repairs partial
    /// bytes, generates fresh encryption, deletes a conflict or overwrites a target.
    /// # Errors
    /// Rejects absent/incomplete/different staging or an existing target. A failed
    /// publication/sync remains uncertain and requires reconciliation again.
    pub fn resume_staged_export(
        &self,
        name: &str,
        expected: &EncodedEncryptedFilePackageV1,
    ) -> IoResult<FilePackagePublicationV1> {
        leaf(name)?;
        package(expected.as_bytes(), MAX_FILE_PACKAGE_BYTES_V1)?;
        self.checked()?;
        if self.stat(name)?.is_some() {
            return Err(FilePackageIoError::Conflict);
        }
        let stage = stage_name(name, expected.as_bytes());
        let (mut file, identity) = self.open_regular(&stage, MAX_FILE_PACKAGE_BYTES_V1)?;
        self.publish_stage(
            name,
            &stage,
            &mut file,
            &identity,
            expected,
            &mut |_| Ok(()),
        )
        .map_err(|_| FilePackageIoError::PublicationUncertain)
    }

    /// Explicitly preserves matching partial or complete staging under a fresh
    /// reserved local name, releasing the deterministic staging name for recovery.
    /// Requires exact caller-retained expected bytes; the existing staged bytes
    /// must be their exact prefix. No final target is changed, nothing is deleted,
    /// and no encryption/message effect is created. Empty staging is a valid prefix.
    /// # Errors
    /// Refuses detected unsafe or differing staging without changing its content
    /// or names; reads may update access metadata. Failure after rename
    /// is attempted is uncertain; bytes may be quarantined without a returned
    /// receipt. Inspect local state before recovery, never infer rollback. This
    /// does not repair arbitrary staging corruption or guarantee crash durability.
    pub fn quarantine_staging(
        &self,
        name: &str,
        expected: &EncodedEncryptedFilePackageV1,
    ) -> IoResult<FilePackageQuarantineV1> {
        self.quarantine_with_hook(name, expected, &mut |_| Ok(()))
    }
    fn quarantine_with_hook(
        &self,
        name: &str,
        expected: &EncodedEncryptedFilePackageV1,
        hook: &mut impl FnMut(Point) -> IoResult<()>,
    ) -> IoResult<FilePackageQuarantineV1> {
        self.quarantine_with_entropy(name, expected, hook, &mut |random| {
            getrandom::fill(random).map_err(|_| FilePackageIoError::Unavailable)
        })
    }
    // Test-only injection seam is private; every public operation uses OS entropy.
    fn quarantine_with_entropy(
        &self,
        name: &str,
        expected: &EncodedEncryptedFilePackageV1,
        hook: &mut impl FnMut(Point) -> IoResult<()>,
        entropy: &mut impl FnMut(&mut [u8; 16]) -> IoResult<()>,
    ) -> IoResult<FilePackageQuarantineV1> {
        leaf(name)?;
        package(expected.as_bytes(), MAX_FILE_PACKAGE_BYTES_V1)?;
        let stage = stage_name(name, expected.as_bytes());
        let cap = expected.as_bytes().len();
        let (mut file, identity) = self.open_regular(&stage, cap)?;
        let preserved = self.read_snapshot(&stage, &mut file, cap, hook)?;
        if !expected.as_bytes().starts_with(&preserved) {
            return Err(FilePackageIoError::Conflict);
        }
        let mut random = [0u8; 16];
        entropy(&mut random)?;
        let mut quarantine = QUARANTINE_PREFIX.to_owned();
        for byte in random {
            write!(quarantine, "{byte:02x}").expect("String formatting is infallible");
        }
        hook(Point::BeforeFileSync)?;
        file.sync_all()
            .map_err(|_| FilePackageIoError::Unavailable)?;
        hook(Point::FileSynced)?;
        hook(Point::BeforeRename)?;
        self.bound(&stage, &identity)?;
        // Every failure from this point is conservatively ambiguous. A filesystem
        // can report a failed operation whose mutation actually took effect.
        (|| {
            hook(Point::RenameReady)?;
            fs::renameat_with(
                &self.directory,
                stage.as_str(),
                &self.directory,
                quarantine.as_str(),
                RenameFlags::NOREPLACE,
            )
            .map_err(|_| FilePackageIoError::Unavailable)?;
            hook(Point::Renamed)?;
            let renamed = fs::fstat(&file).map_err(|_| FilePackageIoError::Unavailable)?;
            if !same_object(&identity, &renamed) {
                return Err(FilePackageIoError::StateChanged);
            }
            let observed = self.read_snapshot(&quarantine, &mut file, cap, hook)?;
            if *preserved != *observed {
                return Err(FilePackageIoError::StateChanged);
            }
            hook(Point::BeforeDirectorySync)?;
            self.directory
                .sync_all()
                .map_err(|_| FilePackageIoError::Unavailable)?;
            hook(Point::DirectorySynced)?;
            self.bound(&quarantine, &renamed)?;
            Ok(FilePackageQuarantineV1 { name: quarantine })
        })()
        .map_err(|_| FilePackageIoError::PublicationUncertain)
    }
}

#[cfg(test)]
#[path = "file_io_linux_tests.rs"]
mod tests;
