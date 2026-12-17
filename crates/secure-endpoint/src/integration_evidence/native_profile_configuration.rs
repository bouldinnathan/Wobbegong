//! Owned configuration transitions, not human authentication or a product command.
use super::{
    create_native_profile_v1, initialize_native_profile_v1, reconcile_native_profile_v1,
    resume_native_profile_creation_v1,
};
use rustix::{
    fs::{self, AtFlags, FlockOperation, Mode, OFlags},
    io::Errno,
};
use std::{
    ffi::{OsStr, OsString},
    fmt,
    fs::{File, Metadata},
    future::Future,
    io::{Seek, Write},
    os::unix::fs::MetadataExt,
    path::Path,
    time::{Duration, Instant},
};
use wobbegong_secure_repository_linux::{
    NativeProfileAttachmentV1, NativeProfileRegistryV1, ProfileSlotIntentV1, ProfileSlotV1,
};
use zeroize::Zeroizing;

// These exact sources are also compiled by the normal launcher. Its parser,
// preparation and provisioning consumers intentionally use different subsets.
#[allow(dead_code)]
#[path = "native_profile_configuration/format.rs"]
mod config;
#[allow(dead_code)]
#[path = "native_profile_configuration/files.rs"]
mod files;

/// Content-free configuration/ownership failure. A failure can follow publication;
/// callers must reload and explicitly reconcile, never assume rollback or retry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeProfileConfigurationErrorV1;
impl fmt::Display for NativeProfileConfigurationErrorV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("native profile configuration unavailable")
    }
}
impl std::error::Error for NativeProfileConfigurationErrorV1 {}
type Result<T> = std::result::Result<T, NativeProfileConfigurationErrorV1>;
const LOST: NativeProfileConfigurationErrorV1 = NativeProfileConfigurationErrorV1;
const LIMIT: Duration = Duration::from_secs(30);

fn unavailable<T>(_: T) -> NativeProfileConfigurationErrorV1 {
    LOST
}

/// Explicit operation; neither missing files nor a failure selects a fallback.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeProfileConfigurationOperationV1 {
    /// Requires original `CreateNew` intent and absence. Persists recovery intent first.
    CreateNew,
    /// Requires `ResumeInitialization` and pending custodied creation, not a ready root.
    ResumeCreation,
    /// Requires `ResumeInitialization` and already ready, pristine native storage.
    InitializeReady,
    /// Requires `ResumeInitialization` and an existing authentic endpoint identity.
    ReconcileIdentity,
}

fn timely(deadline: Instant) -> Result<()> {
    if Instant::now() < deadline {
        Ok(())
    } else {
        Err(LOST)
    }
}

fn same_metadata(a: &Metadata, b: &Metadata) -> bool {
    let stamp = |m: &Metadata| {
        (
            m.dev(),
            m.ino(),
            m.uid(),
            m.gid(),
            m.mode(),
            m.nlink(),
            m.len(),
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
        )
    };
    stamp(a) == stamp(b)
}

fn named(directory: &files::Directory, name: &OsStr, file: &File) -> Result<()> {
    let held = file.metadata().map_err(unavailable)?;
    let current = fs::statat(
        directory.file().map_err(unavailable)?,
        name,
        AtFlags::SYMLINK_NOFOLLOW,
    )
    .map_err(unavailable)?;
    if held.is_file()
        && held.nlink() == 1
        && (held.dev(), held.ino()) == (current.st_dev, current.st_ino)
    {
        Ok(())
    } else {
        Err(LOST)
    }
}

#[path = "native_profile_configuration/creation.rs"]
mod creation;
#[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
pub use creation::NativeProfileCreationAdmissionV1;
pub use creation::{NativeProfileCreationConsentViewV1, NativeProfileCreationIntentV1};

struct Snapshot {
    directory: files::Directory,
    name: OsString,
    file: File,
    metadata: Metadata,
    bytes: Zeroizing<Vec<u8>>,
    lock_name: OsString,
    lock: File,
    lock_metadata: Metadata,
    databases: Vec<(files::Directory, OsString)>,
}

impl Snapshot {
    fn open(path: &Path) -> Result<(Self, config::Configuration)> {
        let path = config::absolute_path(path.to_str().ok_or(LOST)?).map_err(unavailable)?;
        let directory = files::Directory::open(path.parent().ok_or(LOST)?).map_err(unavailable)?;
        let name = path.file_name().ok_or(LOST)?.to_owned();
        let mut file = config::open_regular(&path).map_err(unavailable)?;
        let bytes = config::read_document(&mut file).map_err(unavailable)?;
        let metadata = file.metadata().map_err(unavailable)?;
        named(&directory, &name, &file)?;
        let configuration = config::parse(&bytes).map_err(unavailable)?;
        let mut lock_name = name.clone();
        lock_name.push(".wobbegong-lock");
        let mut databases = Vec::new();
        // Syntax has already been checked by the one shared strict parser.
        for line in std::str::from_utf8(&bytes)
            .map_err(unavailable)?
            .lines()
            .skip(4)
        {
            let (_, value) = line.split_once('=').ok_or(LOST)?;
            if value == "unused" {
                continue;
            }
            let path = config::absolute_path(value.splitn(5, ':').nth(4).ok_or(LOST)?)
                .map_err(unavailable)?;
            let parent = files::Directory::open(path.parent().ok_or(LOST)?).map_err(unavailable)?;
            let target = path.file_name().ok_or(LOST)?.to_owned();
            for candidate in [&name, &lock_name] {
                files::disjoint(&directory, candidate, &parent, &target).map_err(unavailable)?;
            }
            databases.push((parent, target));
        }
        let flags = OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let mode = Mode::RUSR | Mode::WUSR;
        let (lock, created) = match fs::openat(
            directory.file().map_err(unavailable)?,
            &lock_name,
            flags | OFlags::CREATE | OFlags::EXCL,
            mode,
        ) {
            Ok(fd) => (File::from(fd), true),
            Err(Errno::EXIST) => (
                File::from(
                    fs::openat(
                        directory.file().map_err(unavailable)?,
                        &lock_name,
                        flags,
                        Mode::empty(),
                    )
                    .map_err(unavailable)?,
                ),
                false,
            ),
            Err(_) => return Err(LOST),
        };
        if created {
            fs::fchmod(&lock, mode).map_err(unavailable)?;
        }
        let lock_metadata = lock.metadata().map_err(unavailable)?;
        if !lock_metadata.is_file()
            || lock_metadata.nlink() != 1
            || lock_metadata.len() != 0
            || lock_metadata.uid() != rustix::process::geteuid().as_raw()
            || lock_metadata.mode() & 0o7777 != 0o600
        {
            return Err(LOST);
        }
        fs::flock(&lock, FlockOperation::NonBlockingLockExclusive).map_err(unavailable)?;
        if created {
            lock.sync_all().map_err(unavailable)?;
            directory
                .file()
                .map_err(unavailable)?
                .sync_all()
                .map_err(unavailable)?;
        }
        let mut snapshot = Self {
            directory,
            name,
            file,
            metadata,
            bytes,
            lock_name,
            lock,
            lock_metadata,
            databases,
        };
        snapshot.check()?;
        Ok((snapshot, configuration))
    }

    fn check(&mut self) -> Result<()> {
        self.directory.check().map_err(unavailable)?;
        for (directory, _) in &self.databases {
            directory.check().map_err(unavailable)?;
        }
        named(&self.directory, &self.lock_name, &self.lock)?;
        if !same_metadata(
            &self.lock_metadata,
            &self.lock.metadata().map_err(unavailable)?,
        ) {
            return Err(LOST);
        }
        named(&self.directory, &self.name, &self.file)?;
        if !same_metadata(&self.metadata, &self.file.metadata().map_err(unavailable)?) {
            return Err(LOST);
        }
        self.file.rewind().map_err(unavailable)?;
        let observed = config::read_document(&mut self.file).map_err(unavailable)?;
        if observed.as_slice() != self.bytes.as_slice()
            || !same_metadata(&self.metadata, &self.file.metadata().map_err(unavailable)?)
        {
            return Err(LOST);
        }
        named(&self.directory, &self.name, &self.file)?;
        self.directory.check().map_err(unavailable)
    }

    fn transition(
        &mut self,
        slot: ProfileSlotV1,
        intent: ProfileSlotIntentV1,
        deadline: Instant,
        mut live: impl FnMut() -> Result<()>,
    ) -> Result<()> {
        timely(deadline)?;
        self.check()?;
        live()?;
        let bytes = transition_document(&self.bytes, slot, intent)?;
        let mut random = Zeroizing::new([0; 16]);
        getrandom::fill(&mut *random).map_err(unavailable)?;
        let stage = OsString::from(format!(
            ".wobbegong-profile-transition-{}",
            files::hex(&*random).as_str()
        ));
        for (parent, target) in &self.databases {
            files::disjoint(&self.directory, &stage, parent, target).map_err(unavailable)?;
        }
        if stage == self.name || stage == self.lock_name {
            return Err(LOST);
        }
        let mode = Mode::RUSR | Mode::WUSR;
        let mut next = File::from(
            fs::openat(
                self.directory.file().map_err(unavailable)?,
                &stage,
                OFlags::RDWR
                    | OFlags::CREATE
                    | OFlags::EXCL
                    | OFlags::NOFOLLOW
                    | OFlags::NONBLOCK
                    | OFlags::CLOEXEC,
                mode,
            )
            .map_err(unavailable)?,
        );
        fs::fchmod(&next, mode).map_err(unavailable)?;
        next.write_all(&bytes).map_err(unavailable)?;
        next.sync_all().map_err(unavailable)?;
        files::check_file(&self.directory, &stage, &mut next, &bytes).map_err(unavailable)?;
        self.check()?;
        live()?;
        self.check()?;
        files::check_file(&self.directory, &stage, &mut next, &bytes).map_err(unavailable)?;
        timely(deadline)?;
        // Cooperating writers hold the permanent sidecar lock. Recheck the exact
        // old inode/bytes immediately before atomic replacement. This is not a
        // compare-and-swap against malicious same-user/root pathname mutations.
        fs::renameat(
            self.directory.file().map_err(unavailable)?,
            &stage,
            self.directory.file().map_err(unavailable)?,
            &self.name,
        )
        .map_err(unavailable)?;
        self.file = next;
        self.bytes = bytes;
        self.metadata = self.file.metadata().map_err(unavailable)?;
        self.directory
            .file()
            .map_err(unavailable)?
            .sync_all()
            .map_err(unavailable)?;
        self.check()?;
        live()?;
        self.check()?;
        timely(deadline)
    }
}

fn transition_document(
    bytes: &[u8],
    slot: ProfileSlotV1,
    intent: ProfileSlotIntentV1,
) -> Result<Zeroizing<Vec<u8>>> {
    config::parse(bytes).map_err(unavailable)?;
    let text = std::str::from_utf8(bytes).map_err(unavailable)?;
    let mut result = Zeroizing::new(Vec::with_capacity(bytes.len() + 16));
    for (index, line) in text.lines().enumerate() {
        if index == usize::from(slot.ordinal()) + 3 {
            let (key, old) = line.split_once('=').ok_or(LOST)?;
            let (previous, fields) = old.split_once(':').ok_or(LOST)?;
            let value = match (previous, intent) {
                ("create-new", ProfileSlotIntentV1::ResumeInitialization) => {
                    "resume-initialization"
                }
                ("resume-initialization", ProfileSlotIntentV1::OpenExisting) => "open-existing",
                _ => return Err(LOST),
            };
            result.extend_from_slice(key.as_bytes());
            result.push(b'=');
            result.extend_from_slice(value.as_bytes());
            result.push(b':');
            result.extend_from_slice(fields.as_bytes());
        } else {
            result.extend_from_slice(line.as_bytes());
        }
        result.push(b'\n');
    }
    config::parse(&result).map_err(unavailable)?;
    Ok(result)
}

/// Non-clonable private-file/registry owner for explicit local provisioning.
/// Requires both initialization and launcher evidence features. No CLI or normal
/// GUI exposes this API, which supplies neither fresh-human nor private-output
/// authorization. Only fixed endpoint operations can publish `OpenExisting`.
///
/// Holds a permanent single-link 0600 advisory-lock sidecar and an exact retained
/// configuration snapshot. All cooperating provisioning writers use this lock;
/// root/malicious same-user interference is outside this filesystem trust model.
/// Errors retain files, keys and uncertain publication; there is no deletion,
/// rollback, overwrite retry, caller success receipt or raw configuration getter.
pub struct NativeProfileConfigurationV1 {
    snapshot: Snapshot,
    registry: NativeProfileRegistryV1,
    attachment: Option<NativeProfileAttachmentV1>,
    intents: [Option<ProfileSlotIntentV1>; 4],
}
impl NativeProfileConfigurationV1 {
    /// Load exact launcher-format bytes, acquire a nonblocking writer lock and
    /// pin the actual registry. Creates only a missing coordination sidecar, not
    /// a database, keyring item, identity or desktop/client process.
    /// # Errors
    /// Unsafe/private-path, malformed/changed file, sidecar collision, concurrent
    /// writer, registry/topology or credential refusal. Existing files are retained.
    pub fn open(path: &Path) -> Result<Self> {
        let (snapshot, configuration) = Snapshot::open(path)?;
        let intents = std::array::from_fn(|i| configuration.profiles[i].as_ref().map(|p| p.1));
        let registry = NativeProfileRegistryV1::new(configuration.profiles).map_err(unavailable)?;
        let attachment = Some(registry.attach().map_err(unavailable)?);
        Ok(Self {
            snapshot,
            registry,
            attachment,
            intents,
        })
    }

    /// Run one explicit operation under the original capped 30-second deadline.
    /// New creation first persists `ResumeInitialization` before native side effects;
    /// success persists `OpenExisting` only after authentic restoration and cleanup.
    /// The same attachment remains unselected. Bytes outside this slot's intent
    /// remain exact. `InitializeReady` never reconciles an existing identity and
    /// `ReconcileIdentity` never initializes an empty or missing store.
    /// `ResumeCreation` retains existing pending custody, then initializes the
    /// first identity; it never falls back to new custody or an already ready root.
    ///
    /// Cancellation consumes this owner and fences its registry, retaining the
    /// last published configuration for explicit recovery. An unpolled future
    /// starts no transition. Filesystem work is bounded, not hard real-time.
    /// # Errors
    /// Wrong intent, stale config/owner/custody, deadline or any uncertain operation
    /// or publication fails. Failure does not imply that the old file still exists.
    pub fn apply(
        self,
        slot: ProfileSlotV1,
        operation: NativeProfileConfigurationOperationV1,
        deadline: Instant,
    ) -> impl Future<Output = Result<Self>> {
        let deadline = deadline.min(Instant::now() + LIMIT);
        Box::pin(async move {
            let mut owner = self;
            timely(deadline)?;
            owner.snapshot.check()?;
            let expected = match operation {
                NativeProfileConfigurationOperationV1::CreateNew => ProfileSlotIntentV1::CreateNew,
                _ => ProfileSlotIntentV1::ResumeInitialization,
            };
            let index = usize::from(slot.ordinal()) - 1;
            if owner.intents[index] != Some(expected) {
                return Err(LOST);
            }
            owner.check_attachment()?;
            if operation == NativeProfileConfigurationOperationV1::CreateNew {
                owner.publish(slot, ProfileSlotIntentV1::ResumeInitialization, deadline)?;
            }
            let attachment = owner.attachment.take().ok_or(LOST)?;
            let watch = attachment.observe_lifetime().map_err(unavailable)?;
            let attachment = match operation {
                NativeProfileConfigurationOperationV1::CreateNew => {
                    create_native_profile_v1(attachment, slot, deadline).await
                }
                NativeProfileConfigurationOperationV1::ResumeCreation => {
                    resume_native_profile_creation_v1(attachment, slot, deadline).await
                }
                NativeProfileConfigurationOperationV1::InitializeReady => {
                    initialize_native_profile_v1(attachment, slot, deadline).await
                }
                NativeProfileConfigurationOperationV1::ReconcileIdentity => {
                    reconcile_native_profile_v1(attachment, slot, deadline).await
                }
            }
            .map_err(unavailable)?;
            if !watch.observes_owner(&attachment).map_err(unavailable)? {
                return Err(LOST);
            }
            owner.attachment = Some(attachment);
            let attached = owner.attachment.as_mut().ok_or(LOST)?;
            if attached.select(slot).map_err(unavailable)?.intent()
                != ProfileSlotIntentV1::OpenExisting
            {
                return Err(LOST);
            }
            attached.deselect().map_err(unavailable)?;
            owner.publish(slot, ProfileSlotIntentV1::OpenExisting, deadline)?;
            Ok(owner)
        })
    }

    fn check_attachment(&self) -> Result<()> {
        self.registry.configured_slots().map_err(unavailable)?;
        if self
            .attachment
            .as_ref()
            .ok_or(LOST)?
            .selection()
            .map_err(unavailable)?
            .is_some()
        {
            return Err(LOST);
        }
        Ok(())
    }

    fn publish(
        &mut self,
        slot: ProfileSlotV1,
        intent: ProfileSlotIntentV1,
        deadline: Instant,
    ) -> Result<()> {
        let registry = &self.registry;
        let attachment = self.attachment.as_ref().ok_or(LOST)?;
        self.snapshot.transition(slot, intent, deadline, || {
            registry.configured_slots().map_err(unavailable)?;
            if attachment.selection().map_err(unavailable)?.is_some() {
                return Err(LOST);
            }
            Ok(())
        })?;
        self.intents[usize::from(slot.ordinal()) - 1] = Some(intent);
        Ok(())
    }
}

#[cfg(test)]
#[path = "native_profile_configuration/tests.rs"]
mod tests;
