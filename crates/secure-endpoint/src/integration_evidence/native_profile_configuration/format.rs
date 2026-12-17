//! Explicit operator inputs. No discovery, downloads, digest generation or logs.

use rustix::fs::{self, Mode, OFlags};
use std::{
    fs::File,
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::Duration,
};
use wobbegong_secure_repository::RepositoryProfile;
use wobbegong_secure_repository_linux::{
    NativeRepositoryConfig, ProfileSlotIntentV1, SecretStoreHandle,
};
use zeroize::Zeroizing;

pub(crate) const MAX_CONFIG: usize = 24 * 1024;
pub(crate) const HEADER: &str = "wobbegong.native-profile-launcher.v1";
type Result<T> = std::result::Result<T, ()>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ConfiguredRole {
    FirstDevice,
    RecoveredDevice,
}

pub(crate) struct Configuration {
    pub(crate) client: PathBuf,
    pub(crate) desktop: String,
    pub(crate) idle: Duration,
    pub(crate) profiles: [Option<(NativeRepositoryConfig, ProfileSlotIntentV1)>; 4],
    pub(crate) roles: [Option<ConfiguredRole>; 4],
}

pub(crate) fn absolute_path(value: &str) -> Result<PathBuf> {
    if value.len() > 4096
        || !value.starts_with('/')
        || value == "/"
        || !value.bytes().all(|byte| (b' '..=b'~').contains(&byte))
        || value[1..]
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
        || value[1..].split('/').count() > 64
    {
        return Err(());
    }
    Ok(PathBuf::from(value))
}

pub(crate) fn hex32(value: &str) -> Result<[u8; 32]> {
    fn nibble(byte: u8) -> Result<u8> {
        match byte {
            b'0'..=b'9' => Ok(byte - b'0'),
            b'a'..=b'f' => Ok(byte - b'a' + 10),
            _ => Err(()),
        }
    }
    if value.len() != 64 {
        return Err(());
    }
    let mut result = [0_u8; 32];
    for (byte, pair) in result.iter_mut().zip(value.as_bytes().as_chunks::<2>().0) {
        *byte = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Ok(result)
}

fn decimal(value: &str, maximum: u64) -> Result<u64> {
    if value.is_empty() || value.starts_with('0') || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(());
    }
    value
        .parse::<u64>()
        .map_err(|_| ())
        .and_then(|value| if value <= maximum { Ok(value) } else { Err(()) })
}

/// Open each pathname component relative to its still-held directory. Nothing
/// follows symlinks or opens a device/FIFO in blocking mode. This pins the opened
/// object, not its mutable bytes, parent pathname or future directory membership.
pub(crate) fn open_regular(path: &Path) -> Result<File> {
    let path = absolute_path(path.to_str().ok_or(())?)?;
    let mut parts = path.to_str().ok_or(())?[1..].split('/').peekable();
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut parent = fs::open(c"/", flags, Mode::empty()).map_err(|_| ())?;
    while let Some(part) = parts.next() {
        if parts.peek().is_some() {
            parent = fs::openat(&parent, part, flags, Mode::empty()).map_err(|_| ())?;
        } else {
            let file = File::from(
                fs::openat(
                    &parent,
                    part,
                    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|_| ())?,
            );
            if !file.metadata().map_err(|_| ())?.is_file() {
                return Err(());
            }
            return Ok(file);
        }
    }
    Err(())
}

pub(crate) fn read_configuration(path: &Path) -> Result<Configuration> {
    let mut file = open_regular(path)?;
    parse(&read_document(&mut file)?)
}

pub(crate) fn read_document(file: &mut File) -> Result<Zeroizing<Vec<u8>>> {
    let before = file.metadata().map_err(|_| ())?;
    let uid = rustix::process::geteuid().as_raw();
    if before.uid() != uid
        || before.nlink() != 1
        || !matches!(before.mode() & 0o7777, 0o400 | 0o600)
        || before.len() == 0
        || before.len() > MAX_CONFIG as u64
    {
        return Err(());
    }
    let mut bytes = Zeroizing::new(vec![0; usize::try_from(before.len()).map_err(|_| ())?]);
    file.read_exact(&mut bytes).map_err(|_| ())?;
    let mut extra = [0_u8; 1];
    if file.read(&mut extra).map_err(|_| ())? != 0 {
        return Err(());
    }
    let after = file.metadata().map_err(|_| ())?;
    if (
        before.dev(),
        before.ino(),
        before.len(),
        before.uid(),
        before.mode(),
        before.nlink(),
        before.mtime(),
        before.mtime_nsec(),
        before.ctime(),
        before.ctime_nsec(),
    ) != (
        after.dev(),
        after.ino(),
        after.len(),
        after.uid(),
        after.mode(),
        after.nlink(),
        after.mtime(),
        after.mtime_nsec(),
        after.ctime(),
        after.ctime_nsec(),
    ) {
        return Err(());
    }
    Ok(bytes)
}

pub(crate) fn parse(bytes: &[u8]) -> Result<Configuration> {
    if bytes.len() > MAX_CONFIG
        || !bytes.ends_with(b"\n")
        || !bytes
            .iter()
            .all(|byte| *byte == b'\n' || (b' '..=b'~').contains(byte))
    {
        return Err(());
    }
    let text = std::str::from_utf8(bytes).map_err(|_| ())?;
    let mut lines = text[..text.len() - 1].split('\n');
    if lines.next() != Some(HEADER) {
        return Err(());
    }
    let client = absolute_path(
        lines
            .next()
            .and_then(|line| line.strip_prefix("client="))
            .ok_or(())?,
    )?;
    let desktop = lines
        .next()
        .and_then(|line| line.strip_prefix("wayland="))
        .ok_or(())?;
    wobbegong_secure_client_session::TrustedDesktopWaylandV1::new(desktop).map_err(|_| ())?;
    let idle = decimal(
        lines
            .next()
            .and_then(|line| line.strip_prefix("idle_seconds="))
            .ok_or(())?,
        86400,
    )?;
    let mut profiles = std::array::from_fn(|_| None);
    let mut roles = [None; 4];
    for ((slot, role), prefix) in profiles
        .iter_mut()
        .zip(roles.iter_mut())
        .zip(["slot1=", "slot2=", "slot3=", "slot4="])
    {
        let value = lines
            .next()
            .and_then(|line| line.strip_prefix(prefix))
            .ok_or(())?;
        if value == "unused" {
            continue;
        }
        let mut fields = value.splitn(5, ':');
        let (intent, configured_role) = match fields.next() {
            Some("create-new") => (ProfileSlotIntentV1::CreateNew, ConfiguredRole::FirstDevice),
            Some("resume-initialization") => (
                ProfileSlotIntentV1::ResumeInitialization,
                ConfiguredRole::FirstDevice,
            ),
            Some("open-existing") => (
                ProfileSlotIntentV1::OpenExisting,
                ConfiguredRole::FirstDevice,
            ),
            Some("open-recovered") => (
                ProfileSlotIntentV1::OpenExisting,
                ConfiguredRole::RecoveredDevice,
            ),
            _ => return Err(()),
        };
        let schema = u16::try_from(decimal(fields.next().ok_or(())?, u64::from(u16::MAX))?)
            .map_err(|_| ())?;
        let wire = u16::try_from(decimal(fields.next().ok_or(())?, u64::from(u16::MAX))?)
            .map_err(|_| ())?;
        let handle = SecretStoreHandle::from_opaque_bytes(hex32(fields.next().ok_or(())?)?)
            .map_err(|_| ())?;
        let path = absolute_path(fields.next().ok_or(())?)?;
        let profile = RepositoryProfile::new(schema, wire).map_err(|_| ())?;
        *slot = Some((
            NativeRepositoryConfig::new(path, handle, profile).map_err(|_| ())?,
            intent,
        ));
        *role = Some(configured_role);
    }
    if lines.next().is_some() || profiles.iter().all(Option::is_none) {
        return Err(());
    }
    Ok(Configuration {
        client,
        desktop: desktop.to_owned(),
        idle: Duration::from_secs(idle),
        profiles,
        roles,
    })
}
