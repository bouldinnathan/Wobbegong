//! A stopped database backup is not permission to resume linked-device access.
//! Keep a random local marker outside `SQLCipher`. It carries no account or
//! device identifier and cannot authorize anything without a matching row.
use super::{MAX_LINKS, Result, VaultDb, VaultError, has_table, invalid};
#[cfg(unix)]
use crate::vault::{VAULT_DB_FILENAME, vault_file_metadata};
use crate::vault::{open_vault_reader, sync_setup_directory, write_atomic_0600};
use rusqlite::{Connection, OptionalExtension, params};
use std::{io::Read, path::Path};

const MARKER: &str = "device-links.local";
const PEER_MARKER: &str = "device-inboxes.local";

#[cfg(target_os = "linux")]
#[path = "device_tpm.rs"]
mod tpm;

pub(crate) enum PermissionStore {
    #[cfg(target_os = "linux")]
    Directory(std::path::PathBuf),
    #[cfg(target_os = "linux")]
    Boot(std::path::PathBuf, [u8; 16]),
    #[cfg(target_os = "linux")]
    Tpm([u32; 2]),
    #[cfg(target_os = "linux")]
    Invalid,
}

impl PermissionStore {
    pub(crate) fn configured() -> Option<Self> {
        #[cfg(target_os = "linux")]
        {
            let files = std::env::var_os("WBG_DEVICE_PERMISSION_DIR");
            let hardware = std::env::var_os("WBG_DEVICE_PERMISSION_TPM");
            let runtime = std::env::var_os("WBG_DEVICE_PERMISSION_BOOT_DIR");
            match (files, hardware, runtime) {
                (None, None, None) => None,
                (Some(dir), None, None) => Some(Self::Directory(dir.into())),
                (None, None, Some(dir)) => Some(
                    kernel_boot_id().map_or(Self::Invalid, |boot| Self::Boot(dir.into(), boot)),
                ),
                (None, Some(value), None) => Some(
                    value
                        .to_str()
                        .and_then(tpm::indices)
                        .map_or(Self::Invalid, Self::Tpm),
                ),
                _ => Some(Self::Invalid),
            }
        }
        #[cfg(not(target_os = "linux"))]
        None
    }

    #[cfg(target_os = "linux")]
    fn access(
        &self,
        dir: &Path,
        name: &str,
        saved: Option<[u8; 32]>,
        action: MarkerAction,
    ) -> Result<([u8; 32], [u8; 32])> {
        match self {
            Self::Invalid => Err(unavailable()),
            Self::Tpm(pair) => tpm::access(*pair, name == MARKER, saved, action),
            Self::Boot(path, boot) => {
                let (id, action) = boot_slot(boot, saved, action)?;
                Ok((id, independent_marker(dir, path, &id, action)?))
            }
            Self::Directory(path) => {
                let mut id = saved.unwrap_or_default();
                if saved.is_none() {
                    getrandom::getrandom(&mut id).map_err(|_| unavailable())?;
                }
                // Never let another backend stand in for a protected slot,
                // even if a file with matching public TPM contents exists.
                if tpm::is_slot(&id) || id.starts_with(BOOT_SLOT) {
                    return Err(unavailable());
                }
                Ok((id, independent_marker(dir, path, &id, action)?))
            }
        }
    }
}

/// Which independently stored permission the owner has permanently lost.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
pub enum PermissionScope {
    /// This account's approvals for its other devices.
    Links,
    /// Sessions hosted here for verified contacts' linked devices.
    Inboxes,
}

fn local_binding(dir: &Path, name: &str) -> Result<Option<[u8; 32]>> {
    let Some(mut file) = open_vault_reader(&dir.join(name))? else {
        return Ok(None);
    };
    let metadata = file.metadata()?;
    if metadata.len() != 32 {
        return Err(invalid());
    }
    let mut bytes = [0; 32];
    file.read_exact(&mut bytes)?;
    let mut digest = blake3::Hasher::new();
    digest.update(b"wbg.v0.device-link.local.v1\0");
    digest.update(&bytes);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.nlink() != 1 || metadata.mode() & 0o077 != 0 {
            return Err(invalid());
        }
        // A file-by-file copy of the entire directory must also start paused.
        let database = vault_file_metadata(&dir.join(VAULT_DB_FILENAME))?.ok_or_else(invalid)?;
        digest.update(&database.ino().to_le_bytes());
        digest.update(&metadata.ino().to_le_bytes());
    }
    Ok(Some(*digest.finalize().as_bytes()))
}

fn rotate_local(dir: &Path, name: &str) -> Result<[u8; 32]> {
    local_binding(dir, name)?;
    let mut value = [0; 32];
    getrandom::getrandom(&mut value).map_err(|_| invalid())?;
    write_atomic_0600(&dir.join(name), &value)?;
    sync_setup_directory(dir)?;
    local_binding(dir, name)?.ok_or_else(invalid)
}

fn unavailable() -> VaultError {
    VaultError::InvalidInput(
        "Reconnect the private device permission storage before changing access.".into(),
    )
}

// A file name or TPM allocation ID. Neither contains an account or device key.
fn slot(conn: &Connection, name: &str) -> Result<Option<[u8; 32]>> {
    if !has_table(conn, "device_permission_slots")? {
        return Ok(None);
    }
    Ok(conn
        .query_row(
            "SELECT slot FROM device_permission_slots WHERE role=?1",
            [name],
            |row| row.get(0),
        )
        .optional()?)
}

fn retired(conn: &Connection, name: &str) -> Result<bool> {
    Ok(has_table(conn, "device_permission_retired")?
        && conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM device_permission_retired WHERE role=?1)",
            [name],
            |row| row.get(0),
        )?)
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum MarkerAction {
    Read,
    Create,
    Rotate,
    ReplaceLost,
}

#[cfg(target_os = "linux")]
const BOOT_SLOT: &[u8; 8] = b"WBG0-RUN";

#[cfg(target_os = "linux")]
fn kernel_boot_id() -> Result<[u8; 16]> {
    use rustix::fs::{OFlags, PROC_SUPER_MAGIC, fstatfs};
    use std::os::unix::fs::OpenOptionsExt;

    let mut file = std::fs::File::options()
        .read(true)
        .custom_flags(OFlags::NOFOLLOW.bits().cast_signed())
        .open("/proc/sys/kernel/random/boot_id")?;
    if fstatfs(&file).map_err(|_| unavailable())?.f_type != PROC_SUPER_MAGIC {
        return Err(unavailable());
    }
    let mut line = [0; 37];
    file.read_exact(&mut line)?;
    if line[36] != b'\n' || [8, 13, 18, 23].iter().any(|&i| line[i] != b'-') {
        return Err(unavailable());
    }
    let digits: Vec<_> = line[..36].iter().copied().filter(|&b| b != b'-').collect();
    let mut id = [0; 16];
    hex::decode_to_slice(digits, &mut id).map_err(|_| unavailable())?;
    if id == [0; 16] {
        return Err(unavailable());
    }
    Ok(id)
}

// Slot names have a random salt and a per-slot boot stamp. Neither the
// kernel boot ID nor a shared identifier for this boot goes into the vault.
// Losing the directory during the same boot must never create a second
// active generation in another directory.
#[cfg(target_os = "linux")]
fn boot_slot(
    boot: &[u8; 16],
    saved: Option<[u8; 32]>,
    action: MarkerAction,
) -> Result<([u8; 32], MarkerAction)> {
    let stamp = |salt: &[u8]| {
        let mut digest = blake3::Hasher::new();
        digest.update(b"wbg.v0.device-link.boot-slot.v1\0");
        digest.update(boot);
        digest.update(salt);
        digest.finalize()
    };
    if let Some(id) = saved {
        if !id.starts_with(BOOT_SLOT) {
            return Err(unavailable());
        }
        if id[20..] == stamp(&id[8..20]).as_bytes()[..12] {
            return Ok((id, action));
        }
        // A different boot cannot authorize any old session, even if its
        // tmpfs file was copied back. Only an explicit change gets a new slot.
        if action == MarkerAction::Read {
            return Err(unavailable());
        }
    }
    let mut id = [0; 32];
    id[..8].copy_from_slice(BOOT_SLOT);
    getrandom::getrandom(&mut id[8..20]).map_err(|_| unavailable())?;
    let current = stamp(&id[8..20]);
    id[20..].copy_from_slice(&current.as_bytes()[..12]);
    Ok((id, MarkerAction::Create))
}

#[cfg(target_os = "linux")]
fn independent_marker(
    dir: &Path,
    store: &Path,
    slot: &[u8; 32],
    action: MarkerAction,
) -> Result<[u8; 32]> {
    use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, openat2};
    use std::{
        fs::File,
        os::{fd::AsRawFd, unix::fs::MetadataExt},
        path::PathBuf,
    };
    if !store.is_absolute() {
        return Err(unavailable());
    }
    // Pin the checked directory across the read, atomic replace and fsync.
    let handle = File::from(
        openat2(
            CWD,
            store,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        )
        .map_err(|_| unavailable())?,
    );
    let meta = handle.metadata()?;
    // Linux TMPFS_MAGIC. Check the pinned descriptor, never a path that
    // could have been changed between validation and the marker write.
    if slot.starts_with(BOOT_SLOT)
        && rustix::fs::fstatfs(&handle)
            .map_err(|_| unavailable())?
            .f_type
            != 0x0102_1994
    {
        return Err(unavailable());
    }
    let database = vault_file_metadata(&dir.join(VAULT_DB_FILENAME))?.ok_or_else(invalid)?;
    if meta.dev() == database.dev() || meta.uid() != database.uid() || meta.mode() & 0o777 != 0o700
    {
        return Err(unavailable());
    }
    let root = PathBuf::from(format!("/proc/self/fd/{}", handle.as_raw_fd()));
    let path = root.join(hex::encode(slot));
    let mut value = [0; 32];
    match open_vault_reader(&path)? {
        Some(mut file) if action != MarkerAction::Create => {
            let info = file.metadata()?;
            if info.len() != 32
                || info.uid() != meta.uid()
                || info.nlink() != 1
                || info.mode() & 0o777 != 0o600
                || info.dev() != meta.dev()
            {
                return Err(unavailable());
            }
            file.read_exact(&mut value)?;
        }
        None if matches!(action, MarkerAction::Create | MarkerAction::ReplaceLost) => (),
        _ => return Err(unavailable()),
    }
    if action != MarkerAction::Read {
        getrandom::getrandom(&mut value).map_err(|_| invalid())?;
        write_atomic_0600(&path, &value)?;
        handle.sync_all()?;
    }
    Ok(value)
}

impl VaultDb {
    /// Permanently end a lost permission's grants on this installation.
    /// Retain the external slot requirement for all future approvals. A
    /// missing disk cannot be updated, so retire it and any matching backup.
    ///
    /// # Errors
    /// Rejects a foreign owner, an unprotected, accessible or already retired
    /// role, and any failure to withdraw the affected grants together.
    #[cfg(target_os = "linux")]
    pub fn retire_device_storage(
        &self,
        signer: &wbg_crypto::IdentityKeyPair,
        scope: PermissionScope,
    ) -> Result<usize> {
        let dir = self.vault_dir.as_deref().ok_or_else(invalid)?;
        let name = match scope {
            PermissionScope::Links => MARKER,
            PermissionScope::Inboxes => PEER_MARKER,
        };
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let id = slot(&tx, name)?.ok_or_else(invalid)?;
        if !tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM local_account WHERE account_id=?1)",
            [signer.account_id().to_wbg0_string()],
            |row| row.get::<_, bool>(0),
        )? || retired(&tx, name)?
            || self.permission_store.as_ref().is_some_and(|store| {
                store
                    .access(dir, name, Some(id), MarkerAction::Read)
                    .is_ok()
            })
        {
            return Err(invalid());
        }
        // Advancing the local marker also invalidates an in-place database
        // restore if the old volume returns. Never silently downgrade to local.
        rotate_local(dir, name)?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS device_permission_retired(
            role TEXT PRIMARY KEY REFERENCES device_permission_slots(role)
        );",
        )?;
        tx.execute("INSERT INTO device_permission_retired VALUES (?1)", [name])?;
        let count = match scope {
            PermissionScope::Links => {
                let keys = Self::saved_approvals(&tx)?;
                for device in &keys {
                    self.withdraw_approval(&tx, signer, device)?;
                }
                keys.len()
            }
            PermissionScope::Inboxes => {
                tx.execute("DELETE FROM device_inbox_permission", [])?;
                // Keep issued/observed for replay checks. Existing triggers
                // remove only the copies for these sessions.
                tx.execute(
                    "UPDATE linked_text_sessions SET state=NULL WHERE state IS NOT NULL",
                    [],
                )?
            }
        };
        tx.commit()?;
        Ok(count)
    }

    // Keep the local marker stable once enrolled. Only the independent
    // generation changes, so even an inode-preserving rollback pauses access.
    fn permission(
        &self,
        conn: &Connection,
        dir: &Path,
        name: &str,
        rotate: bool,
    ) -> Result<Option<[u8; 32]>> {
        let saved = slot(conn, name)?;
        let Some(store) = &self.permission_store else {
            if saved.is_some() {
                return Err(unavailable());
            }
            return if rotate {
                rotate_local(dir, name).map(Some)
            } else {
                local_binding(dir, name)
            };
        };
        #[cfg(not(target_os = "linux"))]
        {
            let _ = store;
            Err(unavailable())
        }
        #[cfg(target_os = "linux")]
        {
            if saved.is_none() && !rotate {
                // Opting in never silently upgrades a restored local grant.
                return Ok(None);
            }
            let action = match (saved.is_some(), rotate, retired(conn, name)?) {
                (_, false, true) => return Ok(None),
                (_, false, false) => MarkerAction::Read,
                (false, true, _) => MarkerAction::Create,
                (true, true, true) => MarkerAction::ReplaceLost,
                (true, true, false) => MarkerAction::Rotate,
            };
            let (id, generation) = store
                .access(dir, name, saved, action)
                .map_err(|_| unavailable())?;
            if saved != Some(id) {
                conn.execute_batch(
                    "CREATE TABLE IF NOT EXISTS device_permission_slots(
                    role TEXT PRIMARY KEY, slot BLOB NOT NULL UNIQUE CHECK(length(slot)=32)
                );",
                )?;
                conn.execute(
                    "INSERT INTO device_permission_slots VALUES (?1, ?2)
                     ON CONFLICT(role) DO UPDATE SET slot=excluded.slot",
                    params![name, id],
                )?;
            }
            if action == MarkerAction::ReplaceLost {
                conn.execute(
                    "DELETE FROM device_permission_retired WHERE role=?1",
                    [name],
                )?;
            }
            let local = match local_binding(dir, name)? {
                Some(local) if saved.is_some() => local,
                _ if rotate => rotate_local(dir, name)?,
                _ => return Ok(None),
            };
            let mut digest = blake3::Hasher::new();
            if tpm::is_slot(&id) {
                digest.update(b"wbg.v0.device-link.tpm.v1\0");
                digest.update(&id);
            } else if id.starts_with(BOOT_SLOT) {
                digest.update(b"wbg.v0.device-link.boot.v1\0");
                digest.update(&id);
            } else {
                digest.update(b"wbg.v0.device-link.independent.v1\0");
            }
            digest.update(&local);
            digest.update(&generation);
            Ok(Some(*digest.finalize().as_bytes()))
        }
    }

    // A paused entry may still have a matching pre-restore snapshot.
    // Never report a withdrawal as complete if its generation can't advance.
    pub(super) fn protected_approvals(conn: &Connection) -> Result<bool> {
        Ok(slot(conn, MARKER)?.is_some() && !retired(conn, MARKER)?)
    }

    pub(super) fn peer_permission_retired(conn: &Connection) -> Result<bool> {
        retired(conn, PEER_MARKER)
    }

    // Called only on the verified contact's side. Never erase the linked
    // profile's local history or the contact's ordinary account ratchet.
    // Retaining issued/observed prevents replay of the same introduction.
    // The existing expiry trigger also drops queued and pre-sealed copies.
    pub(super) fn guard_peer_sessions(&self, conn: &Connection) -> Result<()> {
        let Some(dir) = &self.vault_dir else {
            return Ok(());
        };
        if has_table(conn, "device_inbox_permission")?
            && let Ok(Some(current)) = self.permission(conn, dir, PEER_MARKER, false)
            && conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM device_inbox_permission WHERE binding=?1)",
                [current],
                |row| row.get::<_, bool>(0),
            )?
        {
            return Ok(());
        }
        if has_table(conn, "linked_text_sessions")? {
            conn.execute(
                "UPDATE linked_text_sessions SET state=NULL WHERE state IS NOT NULL",
                [],
            )?;
        }
        Ok(())
    }

    // Under the same write transaction as a new consent or withdrawal,
    // after checking the old marker. A rollback can only end sessions.
    pub(super) fn rotate_peer_permission(&self, conn: &Connection) -> Result<()> {
        let Some(dir) = &self.vault_dir else {
            return Ok(());
        };
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS device_inbox_permission(
                singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                binding BLOB NOT NULL CHECK(length(binding)=32)
            );",
        )?;
        conn.execute(
            "INSERT OR REPLACE INTO device_inbox_permission VALUES (1,?1)",
            [self
                .permission(conn, dir, PEER_MARKER, true)?
                .ok_or_else(invalid)?],
        )?;
        Ok(())
    }

    // In-memory fixtures cannot be reopened from a backup. On disk, missing
    // or unreadable local state must never invalidate ordinary account access.
    pub(super) fn local_approvals(&self, conn: &Connection) -> Result<Vec<[u8; 32]>> {
        let mut keys = Self::saved_approvals(conn)?;
        let Some(dir) = &self.vault_dir else {
            return Ok(keys);
        };
        let Ok(Some(current)) = self.permission(conn, dir, MARKER, false) else {
            return Ok(Vec::new());
        };
        if !has_table(conn, "device_link_permissions")? {
            return Ok(Vec::new());
        }
        let mut query =
            conn.prepare("SELECT device FROM device_link_permissions WHERE binding=?1 LIMIT ?2")?;
        let allowed = query
            .query_map(params![current, MAX_LINKS], |row| row.get(0))?
            .collect::<rusqlite::Result<Vec<[u8; 32]>>>()?;
        keys.retain(|key| allowed.contains(key));
        Ok(keys)
    }

    /// Saved approvals that cannot share history or authorize a new inbox.
    /// The owner can still revoke them or check for a signed withdrawal.
    ///
    /// # Errors
    /// Rejects a missing account, unreadable vault or malformed record.
    pub fn paused_device_approvals(&self) -> Result<Vec<[u8; 32]>> {
        let conn = self.lock_conn()?;
        let mut saved = Self::saved_approvals(&conn)?;
        let active = self.local_approvals(&conn)?;
        saved.retain(|key| !active.contains(key));
        Ok(saved)
    }

    // Run under the approval transaction. Write the durable marker first.
    // A crash between the two commits can only pause access. Never promote
    // unrelated restored approvals when the owner adds a new device.
    pub(super) fn update_link_permissions(
        &self,
        conn: &Connection,
        new_device: Option<&[u8; 32]>,
    ) -> Result<()> {
        let Some(dir) = &self.vault_dir else {
            return Ok(());
        };
        let mut active = self.local_approvals(conn)?;
        if let Some(device) = new_device {
            active.push(*device);
        }
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS device_link_permissions(
                device BLOB PRIMARY KEY REFERENCES device_link_approvals(device) ON DELETE CASCADE,
                binding BLOB NOT NULL CHECK(length(binding)=32)
            );
            DELETE FROM device_link_permissions;",
        )?;
        let next = self
            .permission(conn, dir, MARKER, true)?
            .ok_or_else(invalid)?;
        for key in active {
            conn.execute(
                "INSERT INTO device_link_permissions(device,binding) VALUES (?1,?2)",
                params![key, next],
            )?;
        }
        Ok(())
    }
}
