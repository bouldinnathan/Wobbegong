//! Keep an owner's signed withdrawal across a database-only restore on this
//! installation. This is not protection against a rollback of the entire store.
use super::{REVOKED_PREFIX, Result, VaultDb, has_table, invalid};
use crate::vault::{open_vault_reader, sync_setup_directory, write_atomic_0600};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce, aead::Aead};
use rusqlite::{Connection, TransactionBehavior};
use std::{
    io::Read,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

// A fixed-length signed notice, a random XChaCha nonce and the AEAD tag.
const NONCE: usize = 24;
const SIZE: usize = NONCE + REVOKED_PREFIX.len() + (128usize * 8).div_ceil(6) + 16;

struct Withdrawal {
    path: PathBuf,
    cipher: XChaCha20Poly1305,
}

impl Withdrawal {
    fn for_link(conn: &Connection, dir: &Path) -> Result<Self> {
        // The independent installation seed survives passphrase changes.
        // Do not put any public identity or account information in the name.
        let seed = conn.query_row(
            "SELECT seed FROM device_link_target WHERE singleton=1",
            [],
            |row| row.get::<_, [u8; 32]>(0).map(Zeroizing::new),
        )?;
        let name = blake3::derive_key("wbg.v0.link-withdrawal.filename.v1", &*seed);
        let key = Zeroizing::new(blake3::derive_key(
            "wbg.v0.link-withdrawal.encryption.v1",
            &*seed,
        ));
        Ok(Self {
            path: dir.join(format!("withdrawal-{}.local", hex::encode(&name[..16]))),
            cipher: XChaCha20Poly1305::new((&*key).into()),
        })
    }

    fn write(&self, dir: &Path, notice: &str) -> Result<()> {
        let mut nonce = [0; NONCE];
        getrandom::getrandom(&mut nonce).map_err(|_| invalid())?;
        let sealed = self
            .cipher
            .encrypt(XNonce::from_slice(&nonce), notice.as_bytes())
            .map_err(|_| invalid())?;
        write_atomic_0600(&self.path, &[nonce.as_slice(), &sealed].concat())?;
        sync_setup_directory(dir)
    }

    fn read(&self) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let Some(mut file) = open_vault_reader(&self.path)? else {
            return Ok(None);
        };
        if file.metadata()?.len() != SIZE as u64 {
            return Err(invalid());
        }
        let mut bytes = [0; SIZE];
        file.read_exact(&mut bytes)?;
        let (nonce, sealed) = bytes.split_at(NONCE);
        let clear = self
            .cipher
            .decrypt(XNonce::from_slice(nonce), sealed)
            .map_err(|_| invalid())?;
        Ok(Some(Zeroizing::new(clear)))
    }
}

impl VaultDb {
    // Only called after record_revocation has checked the owner and device.
    // Commit the database lock even if the additional local write fails.
    pub(super) fn retain_withdrawal(&self, conn: &Connection, notice: &str) -> Result<()> {
        let Some(dir) = &self.vault_dir else {
            return Ok(());
        };
        Withdrawal::for_link(conn, dir)?.write(dir, notice)
    }
}

// Run after SQLCipher authentication and before returning a live vault handle.
// No application operation, including a background inbox check, has to opt in.
pub(in crate::vault) fn restore_withdrawal(conn: &mut Connection, dir: &Path) -> Result<()> {
    if !has_table(conn, "device_link_target")? {
        return Ok(());
    }
    let local = Withdrawal::for_link(conn, dir)?;
    let stored = local.read();
    let saved: Option<String> = conn.query_row(
        "SELECT approval FROM device_link_target WHERE singleton=1",
        [],
        |row| row.get(0),
    )?;
    if let Some(code) = saved.filter(|code| code.starts_with(REVOKED_PREFIX)) {
        VaultDb::record_revocation(conn, &code)?;
        if !matches!(stored, Ok(Some(clear)) if clear.as_slice() == code.as_bytes()) {
            // Older installations can already be locked in SQL. Repair the
            // local copy if possible without preventing explicit cleanup.
            let _ = local.write(dir, &code);
        }
        return Ok(());
    }
    let Some(clear) = stored? else { return Ok(()) };
    let notice = std::str::from_utf8(&clear).map_err(|_| invalid())?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    // A backup made before confirmation lacks the original account pin.
    // Only an authenticated installation record may retire a pending key.
    // Never accept an externally supplied notice for a pending request.
    let (request, approval) = super::target(&tx)?;
    if approval.is_none() {
        super::verify_owner(notice, REVOKED_PREFIX, super::REVOCATION, &request.0[..32])?;
        if tx.execute(
            "UPDATE device_link_target SET approval=?1 WHERE singleton=1 AND approval IS NULL",
            [notice],
        )? != 1
        {
            return Err(invalid());
        }
    } else {
        VaultDb::record_revocation(&tx, notice)?;
    }
    tx.commit()?;
    Ok(())
}
