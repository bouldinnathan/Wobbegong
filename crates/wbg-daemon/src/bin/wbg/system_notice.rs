//! Read this login's withdrawal record from the Linux installer, without fetching a notice.

use rustix::fs::{Mode, OFlags, open, openat};
use rustix::io::Errno;
use std::fs::{self, File, Metadata};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

const RECORD: &str = "native-stable-x86_64-6FBAD2C7D57EFB7F47EDCC0866CED987EB41D252.through";
pub(super) const WITHDRAWN: &str = "The publisher has withdrawn this system package revision. Keep your data, check the security advisory and install a newer signed revision before restarting.";
pub(super) const UNAVAILABLE: &str = "Cannot check saved system withdrawals. Wait for any installer or notice check to finish, then check the private installer state and package revision before retrying.";

pub(super) fn version(text: &str) -> Result<[u32; 4], &'static str> {
    let (build, release) = text.split_once('-').ok_or(UNAVAILABLE)?;
    let mut parts = build.split('.').chain([release]);
    let mut values = [0; 4];
    for value in &mut values {
        let part = parts.next().ok_or(UNAVAILABLE)?;
        if !(1..=6).contains(&part.len())
            || !part.bytes().all(|b| b.is_ascii_digit())
            || (part.len() > 1 && part.starts_with('0'))
        {
            return Err(UNAVAILABLE);
        }
        *value = part.parse().map_err(|_| UNAVAILABLE)?;
    }
    if parts.next().is_some() || values[3] == 0 {
        return Err(UNAVAILABLE);
    }
    Ok(values)
}

fn private(info: &Metadata) -> bool {
    info.uid() == rustix::process::getuid().as_raw() && info.mode() & 0o077 == 0
}

/// Keep the returned file open through restart so the installer cannot replace
/// the notice between this check and the service action.
pub(super) fn check(state_home: &Path, revision: &str) -> Result<Option<File>, &'static str> {
    if !state_home.is_absolute() {
        return Err(UNAVAILABLE);
    }
    let installed = version(revision)?;
    let path = state_home.join("wobbegong-installer");
    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
    let dir = match open(&path, flags | OFlags::DIRECTORY, Mode::empty()) {
        Ok(fd) => File::from(fd),
        Err(Errno::NOENT) => return Ok(None),
        Err(_) => return Err(UNAVAILABLE),
    };
    dir.try_lock_shared().map_err(|_| UNAVAILABLE)?;
    let info = dir.metadata().map_err(|_| UNAVAILABLE)?;
    let current = fs::symlink_metadata(&path).map_err(|_| UNAVAILABLE)?;
    if !private(&info) || (info.dev(), info.ino()) != (current.dev(), current.ino()) {
        return Err(UNAVAILABLE);
    }
    let record = match openat(&dir, RECORD, flags | OFlags::NOCTTY, Mode::empty()) {
        Ok(fd) => File::from(fd),
        Err(Errno::NOENT) => return Ok(Some(dir)),
        Err(_) => return Err(UNAVAILABLE),
    };
    let info = record.metadata().map_err(|_| UNAVAILABLE)?;
    if !info.is_file() || !private(&info) || info.nlink() != 1 || !(1..=28).contains(&info.len()) {
        return Err(UNAVAILABLE);
    }
    let mut text = String::new();
    record
        .take(29)
        .read_to_string(&mut text)
        .map_err(|_| UNAVAILABLE)?;
    if text.len() as u64 != info.len() {
        return Err(UNAVAILABLE);
    }
    if installed <= version(&text)? {
        return Err(WITHDRAWN);
    }
    Ok(Some(dir))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};

    #[test]
    fn system_withdrawals_use_the_native_scope_and_numeric_revisions() {
        let home = tempfile::tempdir().unwrap();
        let check = |revision: &str| check(home.path(), revision);
        assert!(check("0.1.9-1").unwrap().is_none());
        let dir = home.path().join("wobbegong-installer");
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let portable = dir.join(RECORD.strip_prefix("native-").unwrap());
        fs::write(&portable, "0.1.10-1").unwrap();
        fs::set_permissions(&portable, fs::Permissions::from_mode(0o600)).unwrap();
        let reader = check("0.1.9-1").unwrap().unwrap();
        let installer = File::open(&dir).unwrap();
        assert!(installer.try_lock().is_err());
        drop(reader);
        installer.try_lock().unwrap();
        assert_eq!(check("0.1.9-1").unwrap_err(), UNAVAILABLE);
        drop(installer);

        let record = dir.join(RECORD);
        symlink(&portable, &record).unwrap();
        assert_eq!(check("0.1.9-1").unwrap_err(), UNAVAILABLE);
        fs::remove_file(&record).unwrap();
        fs::hard_link(&portable, &record).unwrap();
        assert_eq!(check("0.1.9-1").unwrap_err(), UNAVAILABLE);
        fs::remove_file(portable).unwrap();
        fs::write(&record, "0.1.9-9").unwrap();
        assert_eq!(check("0.1.9-9").unwrap_err(), WITHDRAWN);
        assert_eq!(check("0.1.8-10").unwrap_err(), WITHDRAWN);
        assert!(check("0.1.9-10").is_ok());
        assert!(check("0.1.10-1").is_ok());
        fs::set_permissions(&record, fs::Permissions::from_mode(0o640)).unwrap();
        assert_eq!(check("0.1.10-1").unwrap_err(), UNAVAILABLE);
        fs::set_permissions(&record, fs::Permissions::from_mode(0o600)).unwrap();
        for invalid in [
            "0.1.9-0",
            "0.01.9-1",
            "0.1-9.1",
            "0.1.9-1\n",
            "0.1.9-1000000",
        ] {
            fs::write(&record, invalid).unwrap();
            assert_eq!(check("0.1.10-1").unwrap_err(), UNAVAILABLE);
        }
    }
}
