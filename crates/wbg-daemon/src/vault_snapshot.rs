//! Offline, same-owner snapshots of a stopped Linux chat vault. No
//! directory enumeration, restore, media transfer or node identity copy.
use super::{
    DAEMON_LOCK_FILENAME, backup_settings, checked_vault_directory, compare_leased_vaults,
    lock_vault_copy, open_private_local_file, verify_stopped_account,
};
use crate::{DaemonError, Result};
use rustix::fs::{RenameFlags, renameat_with};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use wbg_vault::vault::{SNAPSHOT_SALT_FILENAME, require_no_sidecars};
use wbg_vault::{VAULT_DB_FILENAME, VAULT_SALT_FILENAME, VaultDb, VaultFiles};

fn invalid_destination() -> DaemonError {
    DaemonError::InvalidInput("unsafe snapshot destination".into())
}

// Do not stage sensitive account state below a directory someone else
// can rename. Allow root-owned sticky ancestors such as /tmp.
fn check_ancestors(path: &Path) -> Result<()> {
    let user = rustix::process::geteuid().as_raw();
    for dir in path.ancestors() {
        let meta = fs::symlink_metadata(dir)?;
        if !meta.is_dir()
            || (meta.uid() != user && meta.uid() != 0)
            || (meta.mode() & 0o022 != 0 && meta.mode() & 0o1000 == 0)
        {
            return Err(invalid_destination());
        }
    }
    Ok(())
}

/// Create a verified, non-launchable chat snapshot in a new directory on
/// trusted encrypted storage. The database keeps its original encryption.
/// Selected settings may be plaintext. The snapshot excludes the attachment
/// store, IPC credentials, the separate node key and other device state.
///
/// # Errors
/// Rejects unsafe paths, existing destinations, active profiles, journals,
/// failed authentication and incomplete writes. If parent sync fails after
/// publication, retain the original and check the destination separately.
pub fn create_vault_snapshot(original: &Path, destination: &Path, passphrase: &[u8]) -> Result<()> {
    let original = fs::canonicalize(checked_vault_directory(original)?)?;
    check_ancestors(&original)?;
    let destination = std::path::absolute(destination)?;
    let name = destination.file_name().ok_or_else(invalid_destination)?;
    let parent = destination.parent().ok_or_else(invalid_destination)?;
    let parent =
        fs::canonicalize(checked_vault_directory(parent).map_err(|_| invalid_destination())?)?;
    check_ancestors(&parent)?;
    if parent.starts_with(&original) {
        return Err(invalid_destination());
    }
    let parent_fd = File::open(&parent)?;
    // Check before writing, then enforce no replacement atomically at publish.
    match fs::symlink_metadata(parent.join(name)) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Ok(_) => return Err(DaemonError::Conflict("snapshot destination exists".into())),
        Err(_) => return Err(invalid_destination()),
    }
    let original_lock = lock_vault_copy(&original)?;
    require_no_sidecars(&original)?;
    if VaultDb::inspect_files(&original) != VaultFiles::Found {
        return Err(DaemonError::InvalidVault);
    }
    verify_stopped_account(&original, passphrase, None)?;

    let staged = tempfile::Builder::new()
        .prefix(".wbg-incomplete-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(&parent)?;
    let dir = staged.path();
    // A fresh private, read-only lock supports offline verification without
    // copying lock contents. Older clients also need vault.salt to launch.
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o400)
        .open(dir.join(DAEMON_LOCK_FILENAME))?
        .sync_all()?;
    let backup_lock = lock_vault_copy(dir)?;
    for (input, output) in [
        (VAULT_SALT_FILENAME, SNAPSHOT_SALT_FILENAME),
        (VAULT_DB_FILENAME, VAULT_DB_FILENAME),
    ] {
        let source = open_private_local_file(&original.join(input))?;
        let length = source.metadata()?.len();
        let mut copy = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(dir.join(output))?;
        if io::copy(&mut source.take(length), &mut copy)? != length {
            return Err(DaemonError::Io);
        }
        copy.sync_all()?;
    }
    backup_settings::copy_to_staging(&original, dir)?;
    File::open(dir)?.sync_all()?;
    compare_leased_vaults(
        (dir, &backup_lock),
        (&original, &original_lock),
        passphrase,
        None,
        false,
        true,
    )?;
    renameat_with(
        &parent_fd,
        dir.file_name().ok_or_else(invalid_destination)?,
        &parent_fd,
        name,
        RenameFlags::NOREPLACE,
    )
    .map_err(|error| match error {
        rustix::io::Errno::EXIST => DaemonError::Conflict("snapshot destination exists".into()),
        _ => DaemonError::Io,
    })?;
    drop(staged.keep());
    parent_fd
        .sync_all()
        .map_err(|_| DaemonError::Conflict("snapshot sync uncertain".into()))?;
    Ok(())
}
