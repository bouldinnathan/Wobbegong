//! Recipient controls inside the encrypted vault. The rolling counters are
//! shared by new DM contacts and unsolicited Space offers. The counters
//! never contain account identities or request contents.
use super::{
    Connection, OptionalExtension, Result, SpaceRecord, TransactionBehavior, VaultDb, VaultError,
    params, sql_to_u64, u64_to_sql,
};
use rusqlite::Transaction;
use wbg_crypto::AccountId;

const MAX_SPACE_OFFERS: u32 = 128;
const MAX_SPACE_OFFER_BYTES: usize = 8 * 1024 * 1024;

fn prune_offers(conn: &Connection) -> Result<()> {
    conn.execute(
        "DELETE FROM pending_space_offers WHERE expires_at_s <= unixepoch()",
        [],
    )?;
    Ok(())
}

// New admission only. After removal, lifting an exclusion and reissuing
// membership need not rotate the key again. Only explicit pasted invitations
// may rejoin at that same epoch, never a push or an older invitation.
fn check_offer(
    tx: &Transaction<'_>,
    space: &SpaceRecord,
    pasted: bool,
) -> Result<(i64, Option<blake3::Hash>)> {
    check_sender(tx, &space.owner_id)?;
    let epoch = u64_to_sql(space.epoch, "epoch")?;
    let digest = space
        .house_rules_v1
        .as_ref()
        .map(|text| blake3::hash(text.as_bytes()));
    prune_offers(tx)?;
    // Even a higher epoch or a new version of the built-in rules cannot
    // replace, add or drop the owner's terms after a prior acceptance.
    let stale: bool = tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM spaces WHERE space_id = ?1
            AND (owner_id != ?2 OR epoch > ?3 OR (epoch = ?3 AND NOT ?4)
                 OR length(epoch_key_bytes) > 0))
         OR EXISTS (SELECT 1 FROM pending_space_offers WHERE space_id = ?1
            AND (owner_id != ?2 OR epoch > ?3))
         OR EXISTS (SELECT 1 FROM accepted_space_rules
            WHERE account_id = (SELECT account_id FROM local_account WHERE singleton_id = 1)
              AND space_id = ?1 AND owner_id = ?2 AND house_rules_v1_digest IS NOT ?5)",
        params![
            space.space_id,
            space.owner_id,
            epoch,
            pasted,
            digest.as_ref().map(|hash| hash.as_bytes().as_slice()),
        ],
        |row| row.get(0),
    )?;
    if stale {
        return Err(VaultError::InvalidInput(
            "stale Space offer, owner or house rules mismatch".into(),
        ));
    }
    Ok((epoch, digest))
}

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
            tx.execute(
                "DELETE FROM pending_space_offers WHERE owner_id = ?1",
                [account_id],
            )?;
        } else {
            tx.execute(
                "DELETE FROM blocked_request_senders WHERE account_id = ?1",
                [account_id],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Stage a verified invitation without activating the Space or saving its opened key.
    /// Changes to a pending offer keep the first receipt's seven-day deadline and charge.
    ///
    /// # Errors
    /// Rejects blocked senders, stale offers, over-limit requests and database errors.
    pub fn stage_space_offer(&self, space: &SpaceRecord, payload: &[u8]) -> Result<bool> {
        if payload.is_empty()
            || space.space_id.is_empty()
            || space.space_id.len() > 256
            || space.name.trim().is_empty()
            || space.name.len() > 320
            || space.owner_id.is_empty()
            || space.owner_id.len() > 256
            || !space.valid_house_rules()
        {
            return Err(VaultError::InvalidInput("invalid Space offer".into()));
        }
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (epoch, _) = check_offer(&tx, space, false)?;
        let (count, bytes, replacing): (u32, u32, bool) = tx.query_row(
            "SELECT COUNT(*), COALESCE(SUM(length(payload)), 0),
                    EXISTS (SELECT 1 FROM pending_space_offers WHERE space_id = ?1)
             FROM pending_space_offers WHERE space_id != ?1",
            [&space.space_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        if count >= MAX_SPACE_OFFERS
            || (bytes as usize).saturating_add(payload.len()) > MAX_SPACE_OFFER_BYTES
        {
            return Err(VaultError::RequestLimitReached);
        }
        if !replacing {
            admit(&tx, &space.owner_id)?;
        }
        let changed = tx.execute(
            "INSERT INTO pending_space_offers (space_id, name, owner_id, epoch, payload, expires_at_s)
             VALUES (?1, ?2, ?3, ?4, ?5, unixepoch() + 604800)
             ON CONFLICT(space_id) DO UPDATE SET
                name = excluded.name, epoch = excluded.epoch, payload = excluded.payload
             WHERE name != excluded.name OR epoch != excluded.epoch OR payload != excluded.payload",
            params![space.space_id, space.name, space.owner_id, epoch, payload],
        )?;
        tx.commit()?;
        Ok(changed != 0)
    }

    /// List unexpired (Space ID, display name, owner ID) offers, oldest first.
    ///
    /// # Errors
    /// Returns an error if the encrypted inbox cannot be read.
    pub fn pending_space_offers(&self) -> Result<Vec<(String, String, String)>> {
        let conn = self.lock_conn()?;
        prune_offers(&conn)?;
        let mut query = conn.prepare(
            "SELECT space_id, name, owner_id FROM pending_space_offers ORDER BY expires_at_s, space_id"
        )?;
        Ok(query
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?)
    }

    /// Get the original, unopened invitation for local verification and review.
    ///
    /// # Errors
    /// Returns an error if the encrypted inbox cannot be read.
    pub fn pending_space_offer(&self, space_id: &str) -> Result<Option<Vec<u8>>> {
        let conn = self.lock_conn()?;
        prune_offers(&conn)?;
        Ok(conn
            .query_row(
                "SELECT payload FROM pending_space_offers WHERE space_id = ?1",
                [space_id],
                |row| row.get(0),
            )
            .optional()?)
    }

    /// Remove only the exact offer the user reviewed.
    ///
    /// # Errors
    /// Returns an error if the offer expired, changed or could not be removed.
    pub fn dismiss_space_offer(&self, space_id: &str, expected: &[u8]) -> Result<()> {
        if self.lock_conn()?.execute(
            "DELETE FROM pending_space_offers WHERE space_id = ?1 AND payload = ?2
                 AND expires_at_s > unixepoch()",
            params![space_id, expected],
        )? == 0
        {
            return Err(VaultError::InvalidInput(
                "Space offer changed or expired".into(),
            ));
        }
        Ok(())
    }

    /// Record signed removal of a pending member. Unknown Spaces, other
    /// owners and active memberships cannot be modified through this path.
    ///
    /// # Errors
    /// Returns an error for an invalid epoch or a database failure.
    pub fn revoke_space_offer(&self, space_id: &str, owner_id: &str, epoch: u64) -> Result<bool> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        prune_offers(&tx)?;
        let changed = tx.execute(
            "INSERT INTO spaces (space_id, name, owner_id, epoch, epoch_key_bytes,
                                 dht_cap, member_ids_json, revoked_ids_json, created_at_ms)
             SELECT ?1, '', ?2, ?3, X'', X'', '[]', '[]', 0
             WHERE (EXISTS (SELECT 1 FROM pending_space_offers WHERE space_id = ?1)
                 OR EXISTS (SELECT 1 FROM spaces WHERE space_id = ?1))
               AND NOT EXISTS (SELECT 1 FROM pending_space_offers WHERE space_id = ?1
                               AND (owner_id != ?2 OR epoch >= ?3))
             ON CONFLICT(space_id) DO UPDATE SET epoch = excluded.epoch
             WHERE spaces.owner_id = ?2 AND spaces.epoch < ?3 AND length(spaces.epoch_key_bytes) = 0",
            params![space_id, owner_id, u64_to_sql(epoch, "epoch")?],
        )?;
        if changed != 0 {
            tx.execute(
                "DELETE FROM pending_space_offers WHERE space_id = ?1",
                [space_id],
            )?;
        }
        tx.commit()?;
        Ok(changed != 0)
    }

    /// Accept a verified Space and record the local account's explicit agreement.
    /// A pasted invite (`None`) is exempt from request counts, never from blocks.
    ///
    /// # Errors
    /// Rejects stale reviews, invalid membership, a different account or database errors.
    pub fn accept_space_offer(
        &self,
        space: &SpaceRecord,
        account_id: &str,
        rules_version: u32,
        expected: Option<&[u8]>,
    ) -> Result<()> {
        if rules_version == 0
            || !space.valid_house_rules()
            || space.epoch_key_bytes.len() != 32
            || !space.member_ids()?.iter().any(|id| id == account_id)
            || space.revoked_ids()?.iter().any(|id| id == account_id)
        {
            return Err(VaultError::InvalidInput(
                "invalid Space membership or rules version".into(),
            ));
        }
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (epoch, digest) = check_offer(&tx, space, expected.is_none())?;
        let removed = tx.execute(
            "DELETE FROM pending_space_offers WHERE space_id = ?1 AND
                (?2 IS NULL OR (payload = ?2 AND name = ?3 AND epoch = ?4 AND expires_at_s > unixepoch()))",
            params![space.space_id, expected, space.name, epoch],
        )?;
        if expected.is_some() && removed != 1 {
            return Err(VaultError::InvalidInput(
                "Space offer changed or expired".into(),
            ));
        }
        Self::write_space(&tx, space, true)?;
        let recorded = tx.execute(
            "INSERT INTO accepted_space_rules (account_id, space_id, owner_id, rules_version,
                                               accepted_at_ms, house_rules_v1_digest)
             SELECT account_id, ?2, ?3, ?4, CAST(unixepoch('subsec') * 1000 AS INTEGER), ?5
             FROM local_account WHERE singleton_id = 1 AND account_id = ?1
               AND NOT EXISTS (SELECT 1 FROM accepted_space_rules WHERE account_id = ?1
                               AND space_id = ?2 AND owner_id = ?3 AND rules_version > ?4)
             ON CONFLICT(account_id, space_id, owner_id, rules_version) DO UPDATE SET
                accepted_at_ms = excluded.accepted_at_ms",
            params![
                account_id,
                space.space_id,
                space.owner_id,
                rules_version,
                digest.as_ref().map(|hash| hash.as_bytes().as_slice()),
            ],
        )?;
        if recorded != 1 {
            return Err(VaultError::InvalidInput(
                "local account or rules version changed".into(),
            ));
        }
        tx.commit()?;
        Ok(())
    }

    /// Return the latest (accepted rules version, local acceptance time in milliseconds).
    ///
    /// # Errors
    /// Returns an error if the encrypted agreement cannot be read.
    pub fn accepted_space_rules(
        &self,
        space_id: &str,
        account_id: &str,
        owner_id: &str,
    ) -> Result<Option<(u32, u64)>> {
        let conn = self.lock_conn()?;
        let row: Option<(u32, i64)> = conn
            .query_row(
                "SELECT rules_version, accepted_at_ms FROM accepted_space_rules
             WHERE space_id = ?1 AND account_id = ?2 AND owner_id = ?3
             ORDER BY rules_version DESC LIMIT 1",
                params![space_id, account_id, owner_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        row.map(|(version, ms)| Ok((version, sql_to_u64(ms, "accepted_at_ms")?)))
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ContactRecord, DmSessionRecord, LocalAccountRecord, PreKeyKind, PreKeyRecord};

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

    fn offer(owner: &str, member: &str) -> SpaceRecord {
        SpaceRecord {
            space_id: "space".into(),
            name: "Study".into(),
            owner_id: owner.to_owned(),
            epoch: 1,
            epoch_key_bytes: vec![1; 32],
            dht_cap: vec![1],
            member_ids_json: serde_json::to_string(&[owner, member]).unwrap(),
            revoked_ids_json: "[]".into(),
            created_at_ms: 0,
            house_rules_v1: None,
        }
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
        let mut space = offer(&b.contact_id, &a.contact_id);
        assert!(matches!(
            vault.stage_space_offer(&space, b"offer"),
            Err(VaultError::RequestSenderBlocked)
        ));
        vault
            .set_request_sender_blocked(&b.contact_id, false)
            .unwrap();
        assert!(matches!(
            vault.stage_space_offer(&space, b"offer"),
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
        assert!(vault.stage_space_offer(&space, b"offer").unwrap());
        assert!(!vault.stage_space_offer(&space, b"offer").unwrap());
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
        assert!(vault.stage_space_offer(&space, b"updated").unwrap());
        assert!(vault.get_space(&space.space_id).unwrap().is_none());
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

    #[test]
    fn space_offers_require_current_consent_and_respect_revocation() {
        let dir = tempfile::tempdir().unwrap();
        let vault = VaultDb::create_new(dir.path(), b"offer fixture").unwrap();
        let account = sender(1).0.contact_id.clone();
        let owner = sender(2).0.contact_id.clone();
        vault
            .put_local_account(&LocalAccountRecord {
                account_id: account.clone(),
                alias: "Local".into(),
                identity_seed_or_keys_blob: vec![1],
                route_secret_blob: vec![2],
                local_seq_floor: 1,
                created_at_ms: 1,
            })
            .unwrap();
        let mut space = offer(&owner, &account);
        let id = "space";
        space.epoch_key_bytes.clear();
        space.dht_cap.clear();
        assert!(vault.stage_space_offer(&space, b"one").unwrap());
        vault
            .lock_conn()
            .unwrap()
            .execute(
                "UPDATE pending_space_offers SET expires_at_s = unixepoch() + 3600",
                [],
            )
            .unwrap();
        space.epoch = 2;
        assert!(vault.stage_space_offer(&space, b"two").unwrap());
        // Reopen an earlier vault with an existing membership and agreement.
        let mut legacy = offer(&owner, &account);
        legacy.space_id = "legacy".into();
        vault
            .accept_space_offer(&legacy, &account, 1, None)
            .unwrap();
        vault
            .lock_conn()
            .unwrap()
            .execute_batch(
                "ALTER TABLE spaces DROP COLUMN house_rules_v1;
                 ALTER TABLE accepted_space_rules DROP COLUMN house_rules_v1_digest;",
            )
            .unwrap();
        drop(vault);
        let vault = VaultDb::open_existing(dir.path(), b"offer fixture").unwrap();
        let remaining: i64 = vault
            .lock_conn()
            .unwrap()
            .query_row(
                "SELECT expires_at_s - unixepoch() FROM pending_space_offers",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!((1..=3600).contains(&remaining));
        assert_eq!(
            vault.pending_space_offers().unwrap(),
            [(id.into(), "Study".into(), owner.clone())]
        );
        space.epoch_key_bytes = vec![1; 32];
        space.dht_cap = vec![1];
        assert!(vault.dismiss_space_offer(id, b"one").is_err());
        assert!(
            vault
                .accept_space_offer(&space, &account, 1, Some(b"one"))
                .is_err()
        );
        assert!(
            vault
                .accept_space_offer(&space, &owner, 1, Some(b"two"))
                .is_err()
        );
        assert_eq!(vault.list_spaces().unwrap(), [legacy.clone()]);
        legacy.house_rules_v1 = Some("A new restriction".into());
        assert!(vault.put_space(&legacy).is_err());
        vault
            .record_space_revocation(&legacy.space_id, 2, |_, _| None)
            .unwrap();
        legacy.epoch = 2;
        assert!(
            vault
                .accept_space_offer(&legacy, &account, 1, None)
                .is_err()
        );
        assert_eq!(vault.pending_space_offer(id).unwrap().unwrap(), b"two");
        assert!(
            vault
                .accepted_space_rules(id, &account, &owner)
                .unwrap()
                .is_none()
        );
        assert!(
            vault
                .accept_space_offer(&offer(&owner, &account), &account, 1, None)
                .is_err()
        );
        assert!(!vault.revoke_space_offer("unknown", &owner, 3).unwrap());
        assert!(vault.get_space("unknown").unwrap().is_none());
        assert!(!vault.revoke_space_offer(id, &account, 3).unwrap());
        assert!(!vault.revoke_space_offer(id, &owner, 2).unwrap());
        assert!(vault.revoke_space_offer(id, &owner, 3).unwrap());
        assert!(vault.pending_space_offer(id).unwrap().is_none());
        assert!(
            vault
                .get_space(id)
                .unwrap()
                .unwrap()
                .epoch_key_bytes
                .is_empty()
        );
        assert!(vault.accept_space_offer(&space, &account, 1, None).is_err());
        space.epoch = 3;
        assert!(vault.stage_space_offer(&space, b"stale").is_err());
        space.epoch = 4;
        space.house_rules_v1 = Some("Give credit for artwork.".into());
        vault.stage_space_offer(&space, b"new").unwrap();
        vault.set_request_sender_blocked(&owner, true).unwrap();
        assert!(vault.pending_space_offers().unwrap().is_empty());
        assert!(matches!(
            vault.accept_space_offer(&space, &account, 1, None),
            Err(VaultError::RequestSenderBlocked)
        ));
        vault.set_request_sender_blocked(&owner, false).unwrap();
        vault.stage_space_offer(&space, b"new").unwrap();
        vault
            .accept_space_offer(&space, &account, 1, Some(b"new"))
            .unwrap();
        assert!(!vault.revoke_space_offer(id, &owner, 5).unwrap());
        drop(vault);
        let vault = VaultDb::open_existing(dir.path(), b"offer fixture").unwrap();
        assert_eq!(vault.get_space(id).unwrap().as_ref(), Some(&space));
        assert!(vault.pending_space_offers().unwrap().is_empty());
        let (version, at) = vault
            .accepted_space_rules(id, &account, &owner)
            .unwrap()
            .unwrap();
        assert_eq!(version, 1);
        assert!(at > 0);
        assert!(
            vault
                .accepted_space_rules(id, &owner, &account)
                .unwrap()
                .is_none()
        );
        vault.set_request_limits(0, 0).unwrap();
        let mut changed = space.clone();
        changed.house_rules_v1 = None;
        assert!(vault.put_space(&changed).is_err());
        changed.house_rules_v1 = Some("Different terms".into());
        assert!(vault.put_space(&changed).is_err());
        assert_eq!(vault.get_space(id).unwrap().as_ref(), Some(&space));
        vault.record_space_revocation(id, 5, |_, _| None).unwrap();
        assert!(
            vault
                .get_space(id)
                .unwrap()
                .unwrap()
                .house_rules_v1
                .is_none()
        );
        space.epoch = 5;
        assert!(vault.put_space(&space).is_err());
        changed.epoch = 5;
        assert!(
            vault
                .accept_space_offer(&changed, &account, 2, None)
                .is_err()
        );
        changed.house_rules_v1 = None;
        assert!(
            vault
                .accept_space_offer(&changed, &account, 2, None)
                .is_err()
        );
        assert!(vault.stage_space_offer(&space, b"push").is_err());
        vault.accept_space_offer(&space, &account, 2, None).unwrap();
        assert_eq!(vault.get_space(id).unwrap().as_ref(), Some(&space));
        assert_eq!(
            vault
                .accepted_space_rules(id, &account, &owner)
                .unwrap()
                .unwrap()
                .0,
            2
        );
    }

    #[test]
    fn pending_space_offers_expire_and_share_a_bounded_inbox() {
        let vault = VaultDb::open_in_memory(b"offer limits").unwrap();
        vault.set_request_limits(1000, 1000).unwrap();
        let mut space = offer("owner", "member");
        for i in 0..MAX_SPACE_OFFERS {
            space.space_id = format!("space-{i}");
            assert!(vault.stage_space_offer(&space, b"a").unwrap());
        }
        assert!(vault.stage_space_offer(&space, b"b").unwrap());
        assert!(
            vault
                .stage_space_offer(&space, &vec![0; MAX_SPACE_OFFER_BYTES])
                .is_err()
        );
        vault.dismiss_space_offer(&space.space_id, b"b").unwrap();
        vault.stage_space_offer(&space, b"a").unwrap();
        space.space_id = "new".into();
        assert!(matches!(
            vault.stage_space_offer(&space, b"a"),
            Err(VaultError::RequestLimitReached)
        ));
        vault
            .lock_conn()
            .unwrap()
            .execute(
                "UPDATE pending_space_offers SET expires_at_s = unixepoch()",
                [],
            )
            .unwrap();
        space.space_id = "space-0".into();
        assert!(
            vault
                .accept_space_offer(&space, "member", 1, Some(b"a"))
                .is_err()
        );
        assert!(vault.pending_space_offers().unwrap().is_empty());
        assert!(vault.stage_space_offer(&space, b"fresh").unwrap());
    }
}
