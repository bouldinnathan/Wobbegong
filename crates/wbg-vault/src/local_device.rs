//! First-device signing key for the local WBG0 account. No peer authorization
//! or network use. Copying the encrypted database also copies this identity.

use super::{Result, VaultDb, VaultError};
use ed25519_dalek::SigningKey;
use rusqlite::{Connection, Transaction, TransactionBehavior, params};
use wbg_crypto::{AccountId, IdentityDescriptor, IdentityKeyPair};
use zeroize::Zeroizing;

const DOMAIN: &[u8] = b"wbg.v0.local-device-signing-key.v1\0";

fn binding(account: AccountId, public: &[u8; 32]) -> Vec<u8> {
    [DOMAIN, account.as_bytes(), public].concat()
}

fn invalid() -> VaultError {
    VaultError::CorruptVault("invalid local device identity".into())
}

// Only the complete absence of the table indicates a pre-device vault.
// Never replace a missing row, damaged key or mismatched signature on unlock.
pub(super) fn read(conn: &Connection, account: &str) -> Result<Option<[u8; 32]>> {
    if !conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name = 'local_device_identity')",
        [],
        |row| row.get::<_, bool>(0),
    )? {
        return Ok(None);
    }
    let (descriptor, seed, signature) = conn
        .query_row(
            "SELECT descriptor, seed, signature FROM local_device_identity
             WHERE singleton = 1 AND length(descriptor) BETWEEN 1 AND 512",
            [],
            |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    Zeroizing::new(row.get::<_, [u8; 32]>(1)?),
                    row.get::<_, [u8; 64]>(2)?,
                ))
            },
        )
        .map_err(|_| invalid())?;
    let owner = IdentityDescriptor::from_bytes(&descriptor).map_err(|_| invalid())?;
    if owner.account_id().to_wbg0_string() != account {
        return Err(invalid());
    }
    let public = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    if public == owner.ed25519_pk {
        return Err(invalid());
    }
    owner
        .verify_message(&binding(owner.account_id(), &public), &signature)
        .map_err(|_| invalid())?;
    Ok(Some(public))
}

pub(super) fn issue(
    tx: &Transaction<'_>,
    account: &str,
    signer: &IdentityKeyPair,
) -> Result<[u8; 32]> {
    if signer.account_id().to_wbg0_string() != account {
        return Err(invalid());
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(seed.as_mut())
        .map_err(|_| VaultError::Crypto("device entropy unavailable".into()))?;
    let public = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    if public == signer.ed25519_public_bytes() {
        return Err(invalid());
    }
    let signature = signer.sign(&binding(signer.account_id(), &public));
    let descriptor = signer.descriptor().to_bytes().map_err(|_| invalid())?;
    tx.execute_batch(
        "CREATE TABLE local_device_identity (
            singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
            descriptor BLOB NOT NULL CHECK (length(descriptor) BETWEEN 1 AND 512),
            seed BLOB NOT NULL CHECK (length(seed) = 32),
            signature BLOB NOT NULL CHECK (length(signature) = 64)
        );",
    )?;
    tx.execute(
        "INSERT INTO local_device_identity (singleton, descriptor, seed, signature)
         VALUES (1, ?1, ?2, ?3)",
        params![descriptor, seed.as_slice(), signature.as_slice()],
    )?;
    Ok(public)
}

impl VaultDb {
    /// Verify the local device and return its public signing key. Upgrade a
    /// legacy vault once, only after the caller authenticated the account.
    ///
    /// # Errors
    /// Rejects inconsistent account or device data and failed migrations.
    pub fn local_device_id(&self, signer: &IdentityKeyPair) -> Result<[u8; 32]> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let account: String = tx.query_row(
            "SELECT account_id FROM local_account WHERE singleton_id = 1",
            [],
            |row| row.get(0),
        )?;
        if signer.account_id().to_wbg0_string() != account {
            return Err(invalid());
        }
        let public = match read(&tx, &account)? {
            Some(public) => public,
            None => issue(&tx, &account, signer)?,
        };
        tx.commit()?;
        Ok(public)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::LocalAccountRecord;

    fn account(owner: &IdentityKeyPair) -> LocalAccountRecord {
        LocalAccountRecord {
            account_id: owner.account_id().to_wbg0_string(),
            alias: "test".into(),
            identity_seed_or_keys_blob: owner.to_secret_bytes().to_vec(),
            route_secret_blob: vec![],
            local_seq_floor: 17,
            created_at_ms: 1,
        }
    }

    #[test]
    fn local_device_upgrade_preserves_account_and_survives_restart() {
        let owner = IdentityKeyPair::generate().unwrap();
        let record = account(&owner);
        let dir = tempfile::tempdir().unwrap();
        let pass = b"local-device-test";
        drop(VaultDb::create_initialized(dir.path(), pass, &record, &[]).unwrap());
        #[cfg(target_os = "linux")]
        VaultDb::verify_offline(dir.path(), pass).unwrap();
        let vault = VaultDb::open_existing(dir.path(), pass).unwrap();
        assert!(
            vault
                .local_device_id(&IdentityKeyPair::generate().unwrap())
                .is_err()
        );
        assert!(
            read(&vault.lock_conn().unwrap(), &record.account_id)
                .unwrap()
                .is_none()
        );
        let id = vault.local_device_id(&owner).unwrap();
        assert_ne!(id, owner.ed25519_public_bytes());
        assert_ne!(id, owner.account_id().to_bytes());
        assert_eq!(vault.get_local_account().unwrap().unwrap(), record);
        drop(vault);
        let reopened = VaultDb::open_existing(dir.path(), pass).unwrap();
        assert_eq!(reopened.local_device_id(&owner).unwrap(), id);
        assert_eq!(reopened.get_local_account().unwrap().unwrap(), record);
        #[cfg(target_os = "linux")]
        {
            drop(reopened);
            VaultDb::verify_offline(dir.path(), pass).unwrap();
        }
    }

    #[test]
    fn local_device_is_independent_and_rejects_substitution_or_loss() {
        let owner = IdentityKeyPair::generate().unwrap();
        let record = account(&owner);
        let mut ids = Vec::new();
        for damage in [
            "UPDATE local_device_identity SET seed = randomblob(32)",
            "UPDATE local_device_identity SET signature = zeroblob(64)",
            "DELETE FROM local_device_identity",
        ] {
            let dir = tempfile::tempdir().unwrap();
            let pass = b"local-device-test";
            let vault = VaultDb::create_initialized_with_device(
                dir.path(),
                pass,
                &record,
                &[],
                Some(&owner),
            )
            .unwrap();
            let id = read(&vault.lock_conn().unwrap(), &record.account_id)
                .unwrap()
                .unwrap();
            assert!(!ids.contains(&id));
            ids.push(id);
            assert_eq!(vault.local_device_id(&owner).unwrap(), id);
            let other = IdentityKeyPair::generate().unwrap();
            assert!(
                read(
                    &vault.lock_conn().unwrap(),
                    &other.account_id().to_wbg0_string()
                )
                .is_err()
            );
            vault.lock_conn().unwrap().execute(damage, []).unwrap();
            assert!(matches!(
                vault.local_device_id(&owner),
                Err(VaultError::CorruptVault(_))
            ));
            drop(vault);
            #[cfg(target_os = "linux")]
            assert!(matches!(
                VaultDb::verify_offline(dir.path(), pass),
                Err(VaultError::CorruptVault(_))
            ));
        }
    }
}
