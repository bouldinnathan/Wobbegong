//! Root-broker storage building block, not an authentication or unlock permit.
#[path = "native_authentication_attempt_peer.rs"]
mod peer;
#[cfg(feature = "native-linux-authentication-attempt-channel-evidence")]
pub use peer::NativeAuthenticationAttemptChannelV1;
pub use peer::NativeAuthenticationAttemptPeerV1;

use nix::unistd::{getresgid, getresuid};
use rustix::{
    fs::{self, FileType, FlockOperation, Mode, OFlags, Stat},
    time::{ClockId, clock_gettime},
};
use sha2::{Digest, Sha256};
use std::{
    fmt,
    fs::File,
    io,
    os::unix::fs::FileExt,
    time::{Duration, Instant},
};

use super::native_authentication_attempt_common as common;
use common::{Deadline, Namespace, REFUSED, Result, SECOND, checked, nanos};
#[cfg(test)]
use rustix::time::Timespec;

const INTERVAL: u64 = 30 * SECOND;
const MAGIC: &[u8; 16] = b"WBGAUTHATTEMPT01";
const PAYLOAD: usize = 16 + 4 + 8 + 8;
const LENGTH: usize = PAYLOAD + 32;
const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);
const FILE: OFlags = OFlags::RDWR
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Record {
    uid: u32,
    last: u64,
    next: u64,
}
impl Record {
    fn valid(&self) -> bool {
        self.uid != 0
            && self.uid != u32::MAX
            && ((self.last == 0 && self.next == 0)
                || (self.last != 0 && self.last.checked_add(INTERVAL) == Some(self.next)))
    }
    fn encode(self) -> [u8; LENGTH] {
        let mut out = [0; LENGTH];
        out[..16].copy_from_slice(MAGIC);
        out[16..20].copy_from_slice(&self.uid.to_be_bytes());
        out[20..28].copy_from_slice(&self.last.to_be_bytes());
        out[28..36].copy_from_slice(&self.next.to_be_bytes());
        let digest = Sha256::digest(&out[..PAYLOAD]);
        out[PAYLOAD..].copy_from_slice(&digest);
        out
    }
    fn parse(bytes: &[u8], uid: u32) -> Result<Self> {
        if bytes.len() != LENGTH
            || &bytes[..16] != MAGIC
            || Sha256::digest(&bytes[..PAYLOAD])[..] != bytes[PAYLOAD..]
        {
            return Err(REFUSED);
        }
        let record = Self {
            uid: u32::from_be_bytes(checked(bytes[16..20].try_into())?),
            last: u64::from_be_bytes(checked(bytes[20..28].try_into())?),
            next: u64::from_be_bytes(checked(bytes[28..36].try_into())?),
        };
        if record.uid != uid || !record.valid() {
            return Err(REFUSED);
        }
        Ok(record)
    }
    fn debit(self, now: u64) -> Result<Self> {
        if !self.valid() || now == 0 || now < self.last || now < self.next {
            return Err(REFUSED);
        }
        Ok(Self {
            uid: self.uid,
            last: now,
            next: now.checked_add(INTERVAL).ok_or(REFUSED)?,
        })
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Stamp {
    device: u64,
    inode: u64,
    mode: u32,
    uid: u32,
    gid: u32,
}
impl Stamp {
    fn of(info: &Stat) -> Self {
        Self {
            device: info.st_dev,
            inode: info.st_ino,
            mode: info.st_mode,
            uid: info.st_uid,
            gid: info.st_gid,
        }
    }
}
fn directory(file: &File) -> Result<Stamp> {
    let info = checked(fs::fstat(file))?;
    // Local filesystem families only. This is not a power-loss certification of
    // mount options, the device or controller; deployment must establish those.
    let filesystem = checked(fs::fstatfs(file))?;
    if !matches!(
        u64::try_from(filesystem.f_type),
        Ok(0xef53 | 0x5846_5342 | 0x9123_683e)
    ) || FileType::from_raw_mode(info.st_mode) != FileType::Directory
        || info.st_mode & 0o7777 != 0o700
        || info.st_uid != 0
        || info.st_gid != 0
        || info.st_nlink == 0
    {
        return Err(REFUSED);
    }
    Ok(Stamp::of(&info))
}
fn file_stamp(file: &File, root: Stamp) -> Result<Stamp> {
    let info = checked(fs::fstat(file))?;
    if FileType::from_raw_mode(info.st_mode) != FileType::RegularFile
        || info.st_mode & 0o7777 != 0o600
        || info.st_uid != 0
        || info.st_gid != 0
        || info.st_nlink != 1
        || info.st_dev != root.device
    {
        return Err(REFUSED);
    }
    Ok(Stamp::of(&info))
}
fn root_process() -> Result<()> {
    let uid = checked(getresuid())?;
    let gid = checked(getresgid())?;
    if !uid.real.is_root()
        || !uid.effective.is_root()
        || !uid.saved.is_root()
        || gid.real.as_raw() != 0
        || gid.effective.as_raw() != 0
        || gid.saved.as_raw() != 0
    {
        return Err(REFUSED);
    }
    Ok(())
}
fn realtime() -> Result<u64> {
    nanos(clock_gettime(ClockId::Realtime))
}
/// Persistent, account-wide debit storage for a separately admitted root broker.
///
/// Not used by the unprivileged GTK/PAM processes or normal launcher. Root in a
/// user namespace is not host-root authority. The future broker must separately
/// authenticate its caller/account, bind each debit to one operation, and enforce
/// the cooldown across every worker spawn. `Ok(())` is NOT an unlock permit.
///
/// The root-owned 0700 directory descriptor must be independently selected from
/// protected persistent storage; no ambient path is discovered. The broker must
/// use this one directory across processes/restarts. Privileged rollback, another
/// directory, compromised OS/clock/storage and hostile root remain outside scope.
/// ext-family/XFS/Btrfs identification is not durability or mount-policy approval.
/// Operations do bounded I/O with original-deadline checks, not preemptible I/O;
/// never execute them on a live GUI/native supervision loop.
pub struct NativeAuthenticationAttemptLedgerV1 {
    root: File,
    stamp: Stamp,
    process: u32,
    user: Namespace,
    time: Namespace,
    failed: bool,
}
impl fmt::Debug for NativeAuthenticationAttemptLedgerV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeAuthenticationAttemptLedgerV1([REDACTED])")
    }
}
impl NativeAuthenticationAttemptLedgerV1 {
    /// Consume an independently admitted root-owned storage directory descriptor.
    /// # Errors
    /// Non-root/mixed credentials, unsupported storage, metadata or namespace loss.
    pub fn open(root: File) -> Result<Self> {
        root_process()?;
        let reopened = File::from(checked(fs::openat(&root, c".", DIRECTORY, Mode::empty()))?);
        drop(root);
        let root = reopened;
        let owner = Self {
            stamp: directory(&root)?,
            root,
            process: std::process::id(),
            user: Namespace::open(c"/proc/thread-self/ns/user")?,
            time: Namespace::open(c"/proc/thread-self/ns/time")?,
            failed: false,
        };
        owner.check(&Deadline::new(
            Instant::now()
                .checked_add(Duration::from_secs(5))
                .ok_or(REFUSED)?,
        )?)?;
        Ok(owner)
    }
    fn check(&self, deadline: &Deadline) -> Result<()> {
        deadline.check()?;
        if self.failed || self.process != std::process::id() {
            return Err(REFUSED);
        }
        root_process()?;
        if directory(&self.root)? != self.stamp
            || Namespace::open(c"/proc/thread-self/ns/user")?.identity != self.user.identity
            || Namespace::open(c"/proc/thread-self/ns/time")?.identity != self.time.identity
        {
            return Err(REFUSED);
        }
        deadline.check()
    }
    /// Read-only health check for the retained broker storage owner.
    ///
    /// Checks sticky mutation failure, directory/process/namespace identity and
    /// the supplied deadline. It does not open account records, repair storage,
    /// reset cooldowns or establish authentication, deployment or unlock authority.
    /// A service can distinguish a retired ledger from an ordinary refused peer
    /// without exposing the reason for either refusal to that peer.
    /// # Errors
    /// Retired owner, unsafe or changed directory/process/namespace, or deadline.
    pub fn check_health(&self, original_deadline: Instant) -> Result<()> {
        self.check(&Deadline::new(original_deadline)?)
    }
    fn lock(&self, deadline: &Deadline) -> Result<File> {
        self.check(deadline)?;
        // Open, do NOT dup: independent open-file descriptions are required to
        // serialize different owners, including owners in the same process.
        let lock = File::from(checked(fs::openat(
            &self.root,
            c".",
            DIRECTORY,
            Mode::empty(),
        ))?);
        if directory(&lock)? != self.stamp {
            return Err(REFUSED);
        }
        checked(fs::flock(&lock, FlockOperation::NonBlockingLockExclusive))?;
        self.check(deadline)?;
        Ok(lock) // Last close releases this operation's lock, including errors.
    }
    fn name(uid: u32) -> Result<String> {
        if uid == 0 || uid == u32::MAX {
            return Err(REFUSED);
        }
        Ok(format!("account-{uid}.v1"))
    }
    fn named(&self, name: &str, file: &File, stamp: Stamp) -> Result<()> {
        let named = File::from(checked(fs::openat(&self.root, name, FILE, Mode::empty()))?);
        if file_stamp(file, self.stamp)? != stamp || file_stamp(&named, self.stamp)? != stamp {
            return Err(REFUSED);
        }
        Ok(())
    }
    /// Explicit operator provisioning only; never called by debit or on absence.
    /// Creates exactly one non-root UID record, exclusively, and syncs file and
    /// directory. Existing/malformed records are never repaired, reset or replaced.
    /// # Errors
    /// Invalid account, existing name, contention, metadata, deadline or I/O refusal.
    pub fn provision(&mut self, uid: u32, deadline: Instant) -> Result<()> {
        let deadline = Deadline::new(deadline)?;
        let name = Self::name(uid)?;
        let _lock = self.lock(&deadline)?;
        let file = File::from(checked(fs::openat(
            &self.root,
            name.as_str(),
            FILE | OFlags::CREATE | OFlags::EXCL,
            Mode::RUSR | Mode::WUSR,
        ))?);
        self.failed = true; // Any post-create failure poisons this owner; leave evidence.
        let stamp = file_stamp(&file, self.stamp)?;
        let bytes = Record {
            uid,
            last: 0,
            next: 0,
        }
        .encode();
        checked(file.write_all_at(&bytes, 0))?;
        checked(file.sync_all())?;
        checked(self.root.sync_all())?;
        self.named(&name, &file, stamp)?;
        self.failed = false;
        if self.check(&deadline).is_err() {
            self.failed = true;
            return Err(REFUSED);
        }
        Ok(())
    }
    /// Charge an existing account before attempting credentials: at most one
    /// admitted attempt per 30 seconds of trusted REALTIME. No refund on success,
    /// wrong password, cancellation, crash or lost reply. Restart is not reset.
    /// A backwards clock, absent/corrupt record, or unknown outcome refuses.
    /// # Errors
    /// Cooldown, missing account, contention, metadata, clock, deadline or I/O loss.
    pub fn debit(&mut self, uid: u32, deadline: Instant) -> Result<()> {
        let deadline = Deadline::new(deadline)?;
        self.debit_scoped(uid, &deadline)
    }
    fn debit_scoped(&mut self, uid: u32, deadline: &Deadline) -> Result<()> {
        let name = Self::name(uid)?;
        let _lock = self.lock(deadline)?;
        let file = File::from(checked(fs::openat(
            &self.root,
            name.as_str(),
            FILE,
            Mode::empty(),
        ))?);
        let stamp = file_stamp(&file, self.stamp)?;
        let mut bytes = [0_u8; LENGTH];
        if checked(fs::fstat(&file))?.st_size != checked(i64::try_from(LENGTH))? {
            return Err(REFUSED);
        }
        checked(file.read_exact_at(&mut bytes, 0))?;
        let mut extra = [0];
        if checked(file.read_at(&mut extra, LENGTH as u64))? != 0 {
            return Err(REFUSED);
        }
        let record = Record::parse(&bytes, uid)?.debit(realtime()?)?;
        self.named(&name, &file, stamp)?;
        self.check(deadline)?;
        self.failed = true; // No in-process retry after any uncertain mutation.
        store(
            record.encode(),
            |bytes| file.write_all_at(bytes, 0),
            || file.sync_all(),
        )?;
        // A valid record may survive a failed provisioning directory sync.
        // Visible directory membership alone is not durability evidence.
        checked(self.root.sync_all())?;
        self.named(&name, &file, stamp)?;
        self.failed = false;
        if self.check(deadline).is_err() {
            self.failed = true;
            return Err(REFUSED);
        }
        Ok(())
    }
}

// Pure injection is private to the storage implementation, never an admission
// callback. The actual debit always supplies the retained file's write and sync.
fn store(
    bytes: [u8; LENGTH],
    write: impl FnOnce(&[u8]) -> io::Result<()>,
    sync: impl FnOnce() -> io::Result<()>,
) -> Result<()> {
    checked(write(&bytes))?;
    checked(sync())
}

#[cfg(test)]
#[path = "native_authentication_attempt_tests.rs"]
mod tests;
