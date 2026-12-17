//! Private descriptor-held filesystem checks shared by preparation/provisioning.
use super::config;
use rustix::{
    fs::{self, AtFlags, Mode, OFlags, RenameFlags},
    io::Errno,
    process::{getegid, geteuid, getgid, getuid},
};
use std::{
    ffi::OsStr,
    fs::{File, Metadata},
    io::{Read, Seek, Write},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;
type Result<T> = std::result::Result<T, ()>;
pub(crate) const SIDECARS: [&str; 5] = ["", ".lock", "-wal", "-shm", "-journal"];
const DIRECTORY_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);

pub(crate) fn credentials() -> Result<[u32; 4]> {
    if getuid().is_root() || getuid() != geteuid() || getgid() != getegid() {
        return Err(());
    }
    Ok([
        getuid().as_raw(),
        geteuid().as_raw(),
        getgid().as_raw(),
        getegid().as_raw(),
    ])
}

pub(crate) fn hex(bytes: &[u8]) -> Zeroizing<String> {
    let alphabet = b"0123456789abcdef";
    let mut result = Zeroizing::new(String::with_capacity(bytes.len() * 2));
    for byte in bytes {
        result.push(char::from(alphabet[usize::from(byte >> 4)]));
        result.push(char::from(alphabet[usize::from(byte & 15)]));
    }
    result
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Identity {
    device: u64,
    inode: u64,
    uid: u32,
    gid: u32,
    mode: u32,
}
impl Identity {
    pub(crate) fn of(metadata: &Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            uid: metadata.uid(),
            gid: metadata.gid(),
            mode: metadata.mode(),
        }
    }
}

/// Retained ancestors prevent inode recycling during ordinary topology changes.
/// Rewalking detects substitutions; it is not atomic protection from root or
/// malicious same-user software. No symlink or writable foreign ancestor passes.
pub(crate) struct Directory {
    path: PathBuf,
    credentials: [u32; 4],
    ancestors: Vec<(File, Identity)>,
}
impl Directory {
    pub(crate) fn open(path: &Path) -> Result<Self> {
        let path = config::absolute_path(path.to_str().ok_or(())?)?;
        let credentials = credentials()?;
        let mut file = File::from(fs::open(c"/", DIRECTORY_FLAGS, Mode::empty()).map_err(|_| ())?);
        let mut ancestors = Vec::new();
        let mut parts = path.to_str().ok_or(())?[1..].split('/');
        loop {
            let metadata = file.metadata().map_err(|_| ())?;
            if !metadata.is_dir()
                || metadata.nlink() == 0
                || (metadata.uid() != 0 && metadata.uid() != credentials[1])
                || (metadata.mode() & 0o022 != 0
                    && !(metadata.uid() == 0 && metadata.mode() & 0o1000 != 0))
            {
                return Err(());
            }
            let next = parts.next();
            if next.is_none()
                && (metadata.uid() != credentials[1] || metadata.mode() & 0o7777 != 0o700)
            {
                return Err(());
            }
            let next_file = next
                .map(|name| {
                    fs::openat(&file, name, DIRECTORY_FLAGS, Mode::empty())
                        .map(File::from)
                        .map_err(|_| ())
                })
                .transpose()?;
            ancestors.push((file, Identity::of(&metadata)));
            match next_file {
                Some(next) => file = next,
                None => break,
            }
        }
        Ok(Self {
            path,
            credentials,
            ancestors,
        })
    }
    pub(crate) fn file(&self) -> Result<&File> {
        self.ancestors.last().map(|entry| &entry.0).ok_or(())
    }
    pub(crate) fn identity(&self) -> Result<Identity> {
        self.ancestors.last().map(|entry| entry.1).ok_or(())
    }
    pub(crate) fn check(&self) -> Result<()> {
        let current = Self::open(&self.path)?;
        if self.credentials != current.credentials
            || self.ancestors.len() != current.ancestors.len()
        {
            return Err(());
        }
        for ((held, expected), (_, observed)) in self.ancestors.iter().zip(&current.ancestors) {
            let metadata = held.metadata().map_err(|_| ())?;
            // Directory link counts change when unrelated sibling directories
            // are added or removed. Keep the identity/owner/mode checks and
            // refuse unlinking, without confusing sibling activity with replacement.
            if expected != observed || metadata.nlink() == 0 || Identity::of(&metadata) != *expected
            {
                return Err(());
            }
        }
        Ok(())
    }
    pub(crate) fn absent(&self, name: &OsStr) -> Result<()> {
        match fs::statat(self.file()?, name, AtFlags::SYMLINK_NOFOLLOW) {
            Err(Errno::NOENT) => Ok(()),
            _ => Err(()),
        }
    }
}

pub(crate) fn disjoint(
    directory: &Directory,
    name: &OsStr,
    database: &Directory,
    db_name: &OsStr,
) -> Result<()> {
    let a = directory.identity()?;
    let b = database.identity()?;
    if (a.device, a.inode) == (b.device, b.inode) {
        for suffix in SIDECARS {
            let mut reserved = db_name.to_owned();
            reserved.push(suffix);
            if name == reserved {
                return Err(());
            }
        }
    }
    Ok(())
}

pub(crate) fn empty_profile(database: &Directory, name: &OsStr) -> Result<()> {
    database.check()?;
    for suffix in SIDECARS {
        let mut reserved = name.to_owned();
        reserved.push(suffix);
        database.absent(&reserved)?;
    }
    Ok(())
}

pub(crate) fn check_file(
    directory: &Directory,
    name: &OsStr,
    file: &mut File,
    bytes: &[u8],
) -> Result<()> {
    let before = file.metadata().map_err(|_| ())?;
    let named = fs::statat(directory.file()?, name, AtFlags::SYMLINK_NOFOLLOW).map_err(|_| ())?;
    if !before.is_file()
        || before.uid() != directory.credentials[1]
        || before.nlink() != 1
        || before.mode() & 0o7777 != 0o600
        || before.len() != bytes.len() as u64
        || (before.dev(), before.ino()) != (named.st_dev, named.st_ino)
    {
        return Err(());
    }
    file.rewind().map_err(|_| ())?;
    let mut observed = Zeroizing::new(vec![0_u8; bytes.len()]);
    file.read_exact(&mut observed).map_err(|_| ())?;
    let mut extra = [0_u8; 1];
    if observed.as_slice() != bytes || file.read(&mut extra).map_err(|_| ())? != 0 {
        return Err(());
    }
    let after = file.metadata().map_err(|_| ())?;
    let stamp = |m: &Metadata| {
        (
            Identity::of(m),
            m.nlink(),
            m.len(),
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
        )
    };
    if stamp(&before) != stamp(&after) {
        return Err(());
    }
    Ok(())
}

/// Only complete synced bytes are published, with atomic no-replacement rename.
/// On error, retain any staging/final file: do not delete by a mutable pathname
/// or turn a post-publication sync/revalidation failure into success.
pub(crate) fn publish(
    directory: &Directory,
    name: &OsStr,
    stage: &OsStr,
    bytes: &[u8],
    mut revalidate: impl FnMut() -> Result<()>,
) -> Result<()> {
    if bytes.is_empty() || bytes.len() > config::MAX_CONFIG || name == stage {
        return Err(());
    }
    directory.check()?;
    directory.absent(name)?;
    revalidate()?;
    let mode = Mode::RUSR | Mode::WUSR;
    let mut file = File::from(
        fs::openat(
            directory.file()?,
            stage,
            OFlags::RDWR
                | OFlags::CREATE
                | OFlags::EXCL
                | OFlags::NOFOLLOW
                | OFlags::NONBLOCK
                | OFlags::CLOEXEC,
            mode,
        )
        .map_err(|_| ())?,
    );
    fs::fchmod(&file, mode).map_err(|_| ())?;
    file.write_all(bytes).map_err(|_| ())?;
    file.sync_all().map_err(|_| ())?;
    check_file(directory, stage, &mut file, bytes)?;
    directory.check()?;
    revalidate()?;
    fs::renameat_with(
        directory.file()?,
        stage,
        directory.file()?,
        name,
        RenameFlags::NOREPLACE,
    )
    .map_err(|_| ())?;
    directory.file()?.sync_all().map_err(|_| ())?;
    directory.check()?;
    revalidate()?;
    check_file(directory, name, &mut file, bytes)
}
