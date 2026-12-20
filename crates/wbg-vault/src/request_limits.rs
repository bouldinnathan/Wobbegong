//! Recipient controls inside the encrypted vault. The rolling counters are
//! shared by new DM contacts and unsolicited space admissions. Only the
//! separate, user-maintained block list contains account identities.
use super::{
    Connection, OptionalExtension, Result, SpaceRecord, TransactionBehavior, VaultDb, VaultError,
    params,
};
use rusqlite::Transaction;
use wbg_crypto::AccountId;

fn limits(conn: &Connection) -> Result<(u32, u32)> {
    Ok(conn
        .query_row(
            "SELECT hourly, daily FROM request_limits WHERE singleton = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
        .unwrap_or((10, 50)))
}

fn is_blocked(conn: &Connection, account_id: &str) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM blocked_request_senders WHERE account_id = ?1)",
        [account_id],
        |row| row.get(0),
    )?)
}

pub(super) fn check_sender(conn: &Connection, account_id: &str) -> Result<()> {
    if is_blocked(conn, account_id)? {
        return Err(VaultError::RequestSenderBlocked);
    }
    Ok(())
}

// Always charge within the transaction that installs the request. Never trust
// message timestamps. A local clock rollback cannot grant extra admissions.
pub(super) fn admit(tx: &Transaction<'_>, account_id: &str) -> Result<()> {
    check_sender(tx, account_id)?;
    let (hourly, daily) = limits(tx)?;
    let now: i64 = tx.query_row("SELECT unixepoch()", [], |row| row.get(0))?;
    tx.execute(
        "DELETE FROM request_counts WHERE received_at_s <= ?1 - 86400",
        [now],
    )?;
    let (hour, day): (u32, u32) = tx.query_row(
        "SELECT COALESCE(SUM(accepted) FILTER (WHERE received_at_s > ?1 - 3600), 0),
                COALESCE(SUM(accepted), 0) FROM request_counts",
        [now],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if hour >= hourly || day >= daily {
        return Err(VaultError::RequestLimitReached);
    }
    // At most 1,000 admissions fit in a day, even across policy changes.
    tx.execute(
        "INSERT INTO request_counts (received_at_s, accepted) VALUES (?1, 1)
         ON CONFLICT(received_at_s) DO UPDATE SET accepted = accepted + 1",
        [now],
    )?;
    Ok(())
}

impl VaultDb {
    /// Returns the hourly and daily allowances for new unsolicited requests.
    ///
    /// # Errors
    /// Returns an error if the encrypted policy cannot be read.
    pub fn request_limits(&self) -> Result<(u32, u32)> {
        let conn = self.lock_conn()?;
        limits(&conn)
    }

    /// Sets both rolling allowances without clearing prior usage. Zero denies new requests.
    ///
    /// # Errors
    /// Returns an error for values above 1,000 or a database write failure.
    pub fn set_request_limits(&self, hourly: u32, daily: u32) -> Result<()> {
        if hourly > 1000 || daily > 1000 {
            return Err(VaultError::InvalidInput(
                "request limits must be between 0 and 1000".into(),
            ));
        }
        self.lock_conn()?.execute(
            "INSERT INTO request_limits (singleton, hourly, daily) VALUES (1, ?1, ?2)
             ON CONFLICT(singleton) DO UPDATE SET hourly = excluded.hourly, daily = excluded.daily",
            params![hourly, daily],
        )?;
        Ok(())
    }

    /// Lists the accounts blocked from sending new requests in this vault.
    ///
    /// # Errors
    /// Returns an error if the block list cannot be read.
    pub fn blocked_request_senders(&self) -> Result<Vec<String>> {
        let conn = self.lock_conn()?;
        let mut stmt =
            conn.prepare("SELECT account_id FROM blocked_request_senders ORDER BY account_id")?;
        Ok(stmt
            .query_map([], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?)
    }

    /// Checks whether the recipient has blocked new requests from this account.
    ///
    /// # Errors
    /// Returns an error if the block list cannot be read.
    pub fn request_sender_blocked(&self, account_id: &str) -> Result<bool> {
        let conn = self.lock_conn()?;
        is_blocked(&conn, account_id)
    }

    /// Changes a local block without removing existing contacts, messages or memberships.
    ///
    /// # Errors
    /// Rejects invalid account IDs, more than 256 blocks or database failures.
    pub fn set_request_sender_blocked(&self, account_id: &str, blocked: bool) -> Result<()> {
        if account_id.len() != 48 || AccountId::from_wbg0_string(account_id).is_err() {
            return Err(VaultError::InvalidInput(
                "invalid request sender account ID".into(),
            ));
        }
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if blocked {
            let changed = tx.execute(
                "INSERT OR IGNORE INTO blocked_request_senders (account_id)
                 SELECT ?1 WHERE (SELECT COUNT(*) FROM blocked_request_senders) < 256",
                [account_id],
            )?;
            if changed == 0 && !is_blocked(&tx, account_id)? {
                return Err(VaultError::InvalidInput(
                    "the request block list is full".into(),
                ));
            }
        } else {
            tx.execute(
                "DELETE FROM blocked_request_senders WHERE account_id = ?1",
                [account_id],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Admits a verified owner invitation, charging only a new membership.
    /// Existing members can still receive signed key rotations and updates.
    ///
    /// # Errors
    /// Rejects blocked or over-limit admissions, owner changes, stale epochs
    /// and database failures.
    pub fn put_unsolicited_space(&self, space: &SpaceRecord) -> Result<()> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let prior: Option<(String, i64, bool)> = tx.query_row(
            "SELECT owner_id, epoch, length(epoch_key_bytes) > 0 FROM spaces WHERE space_id = ?1",
            [&space.space_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        ).optional()?;
        let active = if let Some((owner, epoch, active)) = prior {
            let epoch = super::sql_to_u64(epoch, "epoch")?;
            if owner != space.owner_id || space.epoch < epoch || (!active && space.epoch == epoch) {
                return Err(VaultError::InvalidInput(
                    "stale space invitation or owner mismatch".into(),
                ));
            }
            active
        } else {
            false
        };
        if !active {
            admit(&tx, &space.owner_id)?;
        }
        Self::write_space(&tx, space)?;
        tx.commit()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ContactRecord, DmSessionRecord, PreKeyKind, PreKeyRecord};

    fn sender(byte: u8) -> (ContactRecord, DmSessionRecord) {
        let contact_id = AccountId([byte; 32]).to_wbg0_string();
        let contact = ContactRecord {
            contact_id: contact_id.clone(),
            alias: "Peer".into(),
            descriptor_cbor: vec![byte],
            safety_code: "12345".into(),
            verified: false,
            route_blob: vec![byte],
            dht_record_cap_opt: None,
            updated_at_ms: 1,
        };
        (
            contact,
            DmSessionRecord {
                contact_id,
                ratchet_state_bytes: vec![byte],
                updated_at_ms: 1,
            },
        )
    }

    #[test]
    fn request_limits_roll_back_and_survive_restart() {
        let dir = tempfile::tempdir().unwrap();
        let vault = VaultDb::create_new(dir.path(), b"request fixture").unwrap();
        assert_eq!(vault.request_limits().unwrap(), (10, 50));
        vault.set_request_limits(1, 2).unwrap();
        assert!(vault.set_request_limits(1001, 2).is_err());
        let (a, mut first) = sender(1);
        let (b, second) = sender(2);
        // A session write failure rolls back both the contact and its charge.
        first.updated_at_ms = u64::MAX;
        assert!(vault.commit_inbound_dm(&first, &a, None).is_err());
        assert!(vault.get_contact(&a.contact_id).unwrap().is_none());
        first.updated_at_ms = 1;
        vault.commit_inbound_dm(&first, &a, None).unwrap();
        vault
            .set_request_sender_blocked(&b.contact_id, true)
            .unwrap();
        drop(vault);

        let vault = VaultDb::open_existing(dir.path(), b"request fixture").unwrap();
        assert_eq!(vault.request_limits().unwrap(), (1, 2));
        assert_eq!(
            vault.blocked_request_senders().unwrap().as_slice(),
            std::slice::from_ref(&b.contact_id)
        );
        vault.commit_inbound_dm(&first, &a, None).unwrap();
        let invite = [7; 32];
        assert!(matches!(
            vault.commit_accepted_contact_invite(&invite, 10, &b, &second),
            Err(VaultError::RequestSenderBlocked)
        ));
        assert!(!vault.has_accepted_contact_invite(&invite).unwrap());
        let mut space = SpaceRecord {
            space_id: "space".into(),
            name: "Study".into(),
            owner_id: b.contact_id.clone(),
            epoch: 1,
            epoch_key_bytes: vec![1; 32],
            dht_cap: vec![1],
            member_ids_json: "[]".into(),
            revoked_ids_json: "[]".into(),
            created_at_ms: 0,
        };
        assert!(matches!(
            vault.put_unsolicited_space(&space),
            Err(VaultError::RequestSenderBlocked)
        ));
        vault
            .set_request_sender_blocked(&b.contact_id, false)
            .unwrap();
        assert!(matches!(
            vault.put_unsolicited_space(&space),
            Err(VaultError::RequestLimitReached)
        ));
        assert!(vault.get_space(&space.space_id).unwrap().is_none());

        // Move the local counters across the windows without sleeping or trusting sender clocks.
        let age = |seconds: i64| {
            vault
                .lock_conn()
                .unwrap()
                .execute(
                    "UPDATE request_counts SET received_at_s = received_at_s - ?1",
                    [seconds],
                )
                .unwrap()
        };
        age(3600);
        vault.put_unsolicited_space(&space).unwrap();
        vault.set_request_limits(1000, 2).unwrap();
        assert!(matches!(
            vault.commit_inbound_dm(&second, &b, None),
            Err(VaultError::RequestLimitReached)
        ));
        assert!(vault.get_contact(&b.contact_id).unwrap().is_none());
        assert!(vault.get_dm_session(&b.contact_id).unwrap().is_none());
        age(86400);
        let (c, third) = sender(3);
        vault.commit_inbound_dm(&third, &c, None).unwrap();
        vault.set_request_limits(0, 0).unwrap();
        assert!(matches!(
            vault.commit_inbound_dm(&second, &b, None),
            Err(VaultError::RequestLimitReached)
        ));
        space.epoch += 1;
        vault.put_unsolicited_space(&space).unwrap();
        vault
            .commit_accepted_contact_invite(&invite, 10, &b, &second)
            .unwrap();

        let (d, reply) = sender(4);
        vault
            .put_prekey(&PreKeyRecord {
                prekey_id: 1,
                kind: PreKeyKind::OneTime,
                secret_bytes: vec![1; 32],
                public_bytes: vec![2; 32],
                sig_bytes: vec![],
                consumed: false,
            })
            .unwrap();
        vault
            .set_request_sender_blocked(&d.contact_id, true)
            .unwrap();
        assert!(matches!(
            vault.commit_contact_invite_response(1, &d, &reply),
            Err(VaultError::RequestSenderBlocked)
        ));
        vault
            .set_request_sender_blocked(&d.contact_id, false)
            .unwrap();
        vault.commit_contact_invite_response(1, &d, &reply).unwrap();
    }
}
