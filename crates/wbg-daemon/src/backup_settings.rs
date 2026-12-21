//! Compare only named client preferences. Never enumerate a backup or
//! follow instructions, addresses or filenames found inside it.

use super::{
    MAX_MEDIA_LIMIT_FILE_BYTES, MAX_SAVED_RELAY_FILE_BYTES, MAX_SERVER_CONFIG_FILE_BYTES,
    MEDIA_DENIED_ROUTERS, MEDIA_LIMIT_FILENAME, MEDIA_RELAY_LIMIT_FILENAME,
    NETWORK_PREFERENCES_FILENAME, PROFILE_ROLE_FILENAME, ROUTER_BLOCKS, SAVED_RELAYS_FILENAME,
    SERVER_CONFIG_FILENAME,
};
use crate::{DaemonError, Result, mesh_access, router_directory};
use rustix::fs::{Mode, OFlags, open, openat};
use rustix::io::Errno;
use std::collections::HashSet;
use std::fs::{File, Metadata};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use zeroize::Zeroizing;

type SavedSetting = Option<Zeroizing<Vec<u8>>>;

const CLIENT: &[(&str, u64)] = &[
    (PROFILE_ROLE_FILENAME, 16),
    (NETWORK_PREFERENCES_FILENAME, 512),
    (SERVER_CONFIG_FILENAME, MAX_SERVER_CONFIG_FILE_BYTES),
    (SAVED_RELAYS_FILENAME, MAX_SAVED_RELAY_FILE_BYTES),
    (ROUTER_BLOCKS, MAX_SAVED_RELAY_FILE_BYTES),
    (MEDIA_DENIED_ROUTERS, MAX_SAVED_RELAY_FILE_BYTES),
    (MEDIA_LIMIT_FILENAME, MAX_MEDIA_LIMIT_FILE_BYTES),
    (MEDIA_RELAY_LIMIT_FILENAME, MAX_MEDIA_LIMIT_FILE_BYTES),
    (mesh_access::FILE, mesh_access::MAX_BYTES),
    (mesh_access::REQUIRED, 64),
];
const DIRECTORY: &[(&str, u64)] = &[
    (router_directory::KEY_FILE, 128),
    (router_directory::LIST_FILE, 4096),
];

fn unsafe_settings() -> DaemonError {
    DaemonError::InvalidInput("unsafe client settings".into())
}

// Keep the directory handles locked against directory publication and rotation.
// Directory change times also cover removed or newly appearing files.
#[derive(Default)]
struct Inputs {
    seen: HashSet<(u64, u64)>,
    opened: Vec<(File, Metadata)>,
}

impl Inputs {
    fn retain(&mut self, file: File, directory: bool) -> Result<()> {
        let meta = file.metadata()?;
        if meta.uid() != rustix::process::geteuid().as_raw()
            || meta.mode() & 0o022 != 0
            || !self.seen.insert((meta.dev(), meta.ino()))
            || (!directory && (!meta.is_file() || meta.nlink() != 1))
        {
            return Err(unsafe_settings());
        }
        if directory {
            file.try_lock_shared().map_err(|_| unsafe_settings())?;
        }
        self.opened.push((file, meta));
        Ok(())
    }

    fn read(&mut self, dir: &Path) -> Result<Vec<SavedSetting>> {
        let flags =
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY;
        let root = File::from(
            open(dir, flags | OFlags::DIRECTORY, Mode::empty()).map_err(|_| unsafe_settings())?,
        );
        self.retain(root.try_clone()?, true)?;
        let transit = match openat(&root, "transit", flags | OFlags::DIRECTORY, Mode::empty()) {
            Ok(fd) => {
                let transit = File::from(fd);
                self.retain(transit.try_clone()?, true)?;
                Some(transit)
            }
            Err(Errno::NOENT) => None,
            Err(_) => return Err(unsafe_settings()),
        };
        let mut settings = Vec::new();
        for (folder, files) in [
            (Some(&root), CLIENT),
            (Some(&root), DIRECTORY),
            (transit.as_ref(), DIRECTORY),
        ] {
            for &(name, limit) in files {
                let Some(folder) = folder else {
                    settings.push(None);
                    continue;
                };
                let file = match openat(folder, name, flags, Mode::empty()) {
                    Ok(fd) => File::from(fd),
                    Err(Errno::NOENT) => {
                        settings.push(None);
                        continue;
                    }
                    Err(_) => return Err(unsafe_settings()),
                };
                self.retain(file.try_clone()?, false)?;
                let len = file.metadata()?.len();
                if len > limit {
                    return Err(unsafe_settings());
                }
                let mut bytes = Zeroizing::new(Vec::new());
                file.take(limit + 1).read_to_end(&mut bytes)?;
                if bytes.len() as u64 != len
                    || (name == PROFILE_ROLE_FILENAME && bytes.as_slice() != b"client\n")
                {
                    return Err(unsafe_settings());
                }
                settings.push(Some(bytes));
            }
        }
        Ok(settings)
    }
}

pub(super) fn compare(backup: &Path, original: &Path) -> Result<()> {
    let mut inputs = Inputs::default();
    let same = inputs.read(backup)? == inputs.read(original)?;
    for (file, before) in &inputs.opened {
        let after = file.metadata()?;
        if before.ctime() != after.ctime()
            || before.ctime_nsec() != after.ctime_nsec()
            || before.len() != after.len()
            || before.modified()? != after.modified()?
        {
            return Err(unsafe_settings());
        }
    }
    if !same {
        return Err(DaemonError::Conflict(
            "stopped client settings differ".into(),
        ));
    }
    Ok(())
}
