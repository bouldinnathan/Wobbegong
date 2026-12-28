//! Only a verified contact granted a live chat gets a sealed withdrawal.
//! Keep the local ban independent of network availability and receipt loss.
use super::super::super::{owner_proof, verify_owner};
use super::super::{Endpoint, ban_device, load_session};
use super::{
    Handoff, Packet, Reply, Result, ReturnCopy, check_owner, has_table, invalid, open, random,
    seal, verified_contact,
};
use crate::{OutboxEntry, VaultDb};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use wbg_crypto::{AccountId, IdentityKeyPair};
use zeroize::{Zeroize, ZeroizeOnDrop};

const WITHDRAW: &[u8] = b"wbg.v0.device-chat.withdraw.v1\0";
const PREFIX: &str = "wbg-withdraw1:";
const CHECK: &[u8] = b"wbg.v0.device-chat.check-revocation.v1\0";
const CHECK_PREFIX: &str = "wbg-check-revocation1:";
const RECALL: &[u8] = b"wbg.v0.device-chat.recall-withdrawal.v1\0";
const RECALL_PREFIX: &str = "wbg-recall1:";

// A restored owner can ask one previously authorized contact whether it
// still has the owner's withdrawal. Silence never renews a grant.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub(super) struct Recall {
    device: [u8; 32],
    relay: [u8; 32],
    issued: u64,
    proof: String,
}

impl Recall {
    fn subject(&self, peer: AccountId) -> Vec<u8> {
        [
            peer.as_bytes().as_slice(),
            &self.device,
            &self.relay,
            &self.issued.to_be_bytes(),
        ]
        .concat()
    }

    pub(super) fn answer(
        &self,
        conn: &Connection,
        peer: AccountId,
        now: u64,
    ) -> Result<Option<ReturnCopy>> {
        if self.issued == 0 || self.issued.abs_diff(now) > 30 {
            return Err(invalid());
        }
        let owner = verify_owner(&self.proof, RECALL_PREFIX, RECALL, &self.subject(peer))?;
        let contact = owner.to_wbg0_string();
        verified_contact(conn, &peer.to_wbg0_string(), &contact)?;
        if !has_table(conn, "device_notice_witnesses")? {
            return Ok(None);
        }
        // The response has no caller-provided destination. Replaying a
        // request must not repeatedly submit the same proof to the router.
        let wire: Option<Vec<u8>> = conn
            .query_row(
                "UPDATE device_notice_witnesses SET checked=?4
             WHERE contact=?1 AND device=?2 AND relay=?3 AND checked<?4 RETURNING sealed",
                params![
                    contact,
                    self.device,
                    self.relay,
                    i64::try_from(self.issued).map_err(|_| invalid())?
                ],
                |row| row.get(0),
            )
            .optional()?;
        Ok(wire.map(|payload| ReturnCopy {
            contact,
            relay: self.relay,
            reply: Reply::Receipt(payload),
            message_id: None,
        }))
    }
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    peer: String,
    notice: Notice,
}

impl Record {
    pub(super) fn apply(
        &self,
        vault: &VaultDb,
        conn: &Connection,
        signer: &IdentityKeyPair,
        now: u64,
    ) -> Result<()> {
        let owner = signer.account_id();
        let (_, peer) = verified_contact(conn, &owner.to_wbg0_string(), &self.peer)?;
        let notice = &self.notice;
        if verify_owner(
            &notice.proof,
            PREFIX,
            WITHDRAW,
            &notice.subject(peer.account_id()),
        )? != owner
        {
            return Err(invalid());
        }
        // A newly sealed envelope is not authority. Require the original
        // signature and the exact local request before mutating the roster.
        if !has_table(conn, "device_notice_recalls")?
            || conn.execute(
                "DELETE FROM device_notice_recalls WHERE target IN (
                    SELECT id FROM device_notice_targets t JOIN device_link_approvals USING(device)
                    WHERE t.contact=?1 AND t.device=?2 AND t.relay=?3
                 ) AND issued<=?4 AND ?4-issued<7",
                params![
                    self.peer,
                    notice.device,
                    notice.relay,
                    i64::try_from(now).map_err(|_| invalid())?
                ],
            )? != 1
        {
            return Err(invalid());
        }
        vault.withdraw_approval(conn, signer, &notice.device)
    }
}

// No account route, session key or text is included. Only an outstanding
// withdrawal can be returned, never the account's other outbox entries.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub(super) struct Check {
    device: [u8; 32],
    relay: [u8; 32],
    hop: [u8; 32],
    issued: u64,
    proof: String,
}

impl Check {
    fn subject(&self, owner: AccountId) -> Vec<u8> {
        [
            owner.as_bytes().as_slice(),
            &self.device,
            &self.relay,
            &self.hop,
            &self.issued.to_be_bytes(),
        ]
        .concat()
    }

    pub(super) fn answer(
        &self,
        conn: &Connection,
        owner: AccountId,
        now: u64,
    ) -> Result<Option<ReturnCopy>> {
        if self.issued == 0 || self.issued.abs_diff(now) > 30 || self.hop == self.relay {
            return Err(invalid());
        }
        let peer = verify_owner(&self.proof, CHECK_PREFIX, CHECK, &self.subject(owner))?;
        let contact = peer.to_wbg0_string();
        verified_contact(conn, &owner.to_wbg0_string(), &contact)?;
        if !has_table(conn, "device_notice_pending")?
            || !has_table(conn, "device_link_revocations")?
        {
            return Ok(None);
        }
        let entry: Option<String> = conn
            .query_row(
                "SELECT p.entry FROM device_notice_pending p
             JOIN device_notice_targets t ON p.target=t.id
             JOIN device_link_revocations r ON t.device=r.device
             WHERE t.contact=?1 AND t.device=?2 AND t.relay=?3",
                params![contact, self.device, self.relay],
                |row| row.get(0),
            )
            .optional()?;
        let Some(entry) = entry else {
            return Ok(None);
        };
        // Replayed checks cannot repeatedly redirect a queued packet. The
        // normal inbox retry schedule and its receipt remain independent.
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS device_notice_checks(
            entry TEXT PRIMARY KEY REFERENCES device_notice_pending(entry) ON DELETE CASCADE,
            issued INTEGER NOT NULL
        );",
        )?;
        if conn.execute(
            "INSERT INTO device_notice_checks(entry,issued) VALUES (?1,?2)
             ON CONFLICT(entry) DO UPDATE SET issued=excluded.issued
             WHERE device_notice_checks.issued<excluded.issued",
            params![entry, i64::try_from(self.issued).map_err(|_| invalid())?],
        )? == 0
        {
            return Ok(None);
        }
        Ok(Some(ReturnCopy {
            contact,
            relay: self.relay,
            reply: Reply::PendingNotice {
                entry,
                hop: self.hop,
            },
            message_id: None,
        }))
    }
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub(super) struct Notice {
    device: [u8; 32],
    pub(super) relay: [u8; 32],
    receipt: [u8; 32],
    proof: String,
}

impl Notice {
    fn subject(&self, recipient: AccountId) -> Vec<u8> {
        [
            recipient.as_bytes().as_slice(),
            &self.device,
            &self.relay,
            &self.receipt,
        ]
        .concat()
    }

    pub(super) fn accept(
        &self,
        db: &VaultDb,
        conn: &Connection,
        account: AccountId,
        codec: &impl Handoff,
        expected: Option<(AccountId, [u8; 32], [u8; 32])>,
    ) -> Result<ReturnCopy> {
        let owner = verify_owner(&self.proof, PREFIX, WITHDRAW, &self.subject(account))?;
        if expected.is_some_and(|scope| scope != (owner, self.device, self.relay)) {
            return Err(invalid());
        }
        let contact = owner.to_wbg0_string();
        let (_, descriptor) = verified_contact(conn, &account.to_wbg0_string(), &contact)?;
        // A notice may arrive before the grant itself. Persist the ban even
        // if there is no session. Repeat acknowledgements are safe.
        ban_device(db, conn, &contact, &self.device)?;
        // Keep only a copy sealed back to the signer. The receipt and
        // withdrawal stay inside the envelope even during a later check.
        super::tables(conn)?;
        let record = Packet::Recovered(Record {
            peer: account.to_wbg0_string(),
            notice: self.clone(),
        });
        conn.execute(
            "INSERT OR IGNORE INTO device_notice_witnesses(contact,device,relay,sealed)
             VALUES (?1,?2,?3,?4)",
            params![
                contact,
                self.device,
                self.relay,
                seal(codec, &descriptor.x25519_pk, &record)?
            ],
        )?;
        Ok(ReturnCopy {
            contact,
            relay: self.relay,
            reply: Reply::Receipt(seal(
                codec,
                &descriptor.x25519_pk,
                &Packet::NoticeReceived(self.receipt),
            )?),
            message_id: None,
        })
    }
}

pub(super) fn tables(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS device_notice_targets(
            id INTEGER PRIMARY KEY, contact TEXT NOT NULL, device BLOB NOT NULL, relay BLOB NOT NULL,
            UNIQUE(contact,device,relay)
        );
        CREATE TABLE IF NOT EXISTS device_notice_witnesses(
            contact TEXT NOT NULL, device BLOB NOT NULL, relay BLOB NOT NULL,
            sealed BLOB NOT NULL, checked INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY(contact,device,relay)
        );
        CREATE TABLE IF NOT EXISTS device_notice_recalls(
            target INTEGER PRIMARY KEY REFERENCES device_notice_targets(id) ON DELETE CASCADE,
            issued INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS device_notice_pending(
            target INTEGER PRIMARY KEY REFERENCES device_notice_targets(id) ON DELETE CASCADE,
            entry TEXT NOT NULL UNIQUE REFERENCES outbox_journal(entry_id) ON DELETE CASCADE,
            receipt BLOB NOT NULL UNIQUE
        );
        CREATE TRIGGER IF NOT EXISTS device_notice_cancel AFTER DELETE ON device_notice_pending
        BEGIN DELETE FROM outbox_journal WHERE entry_id=OLD.entry; END;"
    )?;
    Ok(())
}

pub(super) fn relay(conn: &Connection, entry: &str, contact: &str) -> Result<Option<[u8; 32]>> {
    if !has_table(conn, "device_notice_pending")? {
        return Ok(None);
    }
    Ok(conn.query_row(
        "SELECT relay FROM device_notice_pending p JOIN device_notice_targets t ON p.target=t.id
         WHERE p.entry=?1 AND t.contact=?2",
        params![entry,contact], |r| r.get(0),
    ).optional()?)
}

pub(super) fn acknowledge(
    conn: &Connection,
    receipt: &[u8; 32],
    pins: Option<&[[u8; 32]]>,
) -> Result<()> {
    let digest = blake3::hash(receipt);
    if let Some(pins) = pins {
        let pin: [u8; 32] = conn.query_row(
            "SELECT t.relay FROM device_notice_pending p
             JOIN device_notice_targets t ON t.id=p.target WHERE p.receipt=?1",
            [digest.as_bytes()],
            |row| row.get(0),
        )?;
        if !pins.contains(&pin) {
            return Err(invalid());
        }
    }
    if conn.execute(
        "DELETE FROM device_notice_targets WHERE id=(
            SELECT target FROM device_notice_pending WHERE receipt=?1)",
        [digest.as_bytes()],
    )? != 1
    {
        return Err(invalid());
    }
    Ok(())
}

const READY: &str = "SELECT t.id,t.contact,t.device,t.relay
    FROM device_notice_targets t JOIN device_link_revocations USING(device)
    WHERE EXISTS (SELECT 1 FROM dm_sessions s WHERE s.contact_id=t.contact)
    AND NOT EXISTS (SELECT 1 FROM device_notice_pending p WHERE p.target=t.id)
    ORDER BY t.id LIMIT 32";

impl VaultDb {
    /// Request the original signed withdrawal for one approved device.
    /// Only a matching verified contact and previously granted router may be used.
    ///
    /// # Errors
    /// Rejects a foreign signer, missing grant, restricted contact or invalid clock.
    pub fn recall_device_notice(
        &self,
        signer: &IdentityKeyPair,
        device: &[u8; 32],
        peer: AccountId,
        relay: [u8; 32],
        now: u64,
        codec: &impl Handoff,
    ) -> Result<Vec<u8>> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let owner = check_owner(&tx, signer)?;
        let contact = peer.to_wbg0_string();
        let (_, recipient) = verified_contact(&tx, &owner.to_wbg0_string(), &contact)?;
        if now == 0 || !has_table(&tx, "device_notice_targets")? {
            return Err(invalid());
        }
        let target: i64 = tx
            .query_row(
                "SELECT id FROM device_notice_targets t JOIN device_link_approvals USING(device)
             WHERE t.contact=?1 AND t.device=?2 AND t.relay=?3",
                params![contact, device, relay],
                |row| row.get(0),
            )
            .optional()?
            .ok_or_else(invalid)?;
        tables(&tx)?;
        tx.execute(
            "INSERT OR REPLACE INTO device_notice_recalls(target,issued) VALUES (?1,?2)",
            params![target, i64::try_from(now).map_err(|_| invalid())?],
        )?;
        let mut check = Recall {
            device: *device,
            relay,
            issued: now,
            proof: String::new(),
        };
        check.proof = owner_proof(signer, RECALL_PREFIX, RECALL, &check.subject(peer));
        let wire = seal(codec, &recipient.x25519_pk, &Packet::Recall(check))?;
        tx.commit()?;
        Ok(wire)
    }

    /// Ask the original about this active device using the peer's own
    /// authenticated tunnel. No caller-supplied return address is signed.
    ///
    /// # Errors
    /// Refuses an expired, inactive, unverified or differently pinned chat.
    pub fn device_notice_check(
        &self,
        local: Endpoint<'_>,
        owner: AccountId,
        relay: [u8; 32],
        now: u64,
        codec: &impl Handoff,
    ) -> Result<Vec<u8>> {
        let Endpoint::Peer(peer, device) = local else {
            return Err(invalid());
        };
        let conn = self.lock_conn()?;
        let account = check_owner(&conn, peer)?;
        let contact = owner.to_wbg0_string();
        let (_, descriptor) = verified_contact(&conn, &account.to_wbg0_string(), &contact)?;
        self.guard_peer_sessions(&conn)?;
        let (_, session) = load_session(&conn, &contact, &device, now)?.ok_or_else(invalid)?;
        let live = session
            .live
            .as_ref()
            .filter(|s| s.relay == relay)
            .ok_or_else(invalid)?;
        let mut check = Check {
            device,
            relay,
            hop: live.hop(),
            issued: now,
            proof: String::new(),
        };
        check.proof = owner_proof(peer, CHECK_PREFIX, CHECK, &check.subject(owner));
        seal(
            codec,
            &descriptor.x25519_pk,
            &Packet::CheckRevocation(check),
        )
    }

    /// A live terminal only accepts withdrawals for its exact chat. Apply
    /// the ban and cancel pending copies before returning a sealed receipt.
    ///
    /// # Errors
    /// Rejects another contact, device, router, malformed proof or packet type.
    pub fn receive_live_device_notice(
        &self,
        local: Endpoint<'_>,
        owner: AccountId,
        relay: [u8; 32],
        wire: &[u8],
        codec: &impl Handoff,
    ) -> Result<Vec<u8>> {
        let Endpoint::Peer(peer, device) = local else {
            return Err(invalid());
        };
        let Packet::Revoked(notice) = &open(codec, peer, wire)? else {
            return Err(invalid());
        };
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let account = check_owner(&tx, peer)?;
        let accepted = notice.accept(self, &tx, account, codec, Some((owner, device, relay)))?;
        let Reply::Receipt(receipt) = accepted.reply else {
            return Err(invalid());
        };
        tx.commit()?;
        Ok(receipt)
    }

    /// Seal a bounded batch after revocation, including after a restart.
    /// Outbox loss leaves the target eligible until an authenticated receipt.
    ///
    /// # Errors
    /// Rejects a wrong signer, unavailable vault or failed sealing operation.
    pub fn prepare_device_notices(
        &self,
        signer: &IdentityKeyPair,
        now_ms: u64,
        codec: &impl Handoff,
    ) -> Result<usize> {
        let mut conn = self.lock_conn()?;
        if !has_table(&conn, "device_notice_targets")?
            || !has_table(&conn, "device_link_revocations")?
            || !conn.prepare(READY)?.exists([])?
        {
            return Ok(0);
        }
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let account = check_owner(&tx, signer)?.to_wbg0_string();
        let targets = tx
            .prepare(READY)?
            .query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, [u8; 32]>(2)?,
                    row.get::<_, [u8; 32]>(3)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut count = 0;
        for (target, contact, device, relay) in targets {
            let (_, peer) = verified_contact(&tx, &account, &contact)?;
            let mut notice = Notice {
                device,
                relay,
                receipt: random()?,
                proof: String::new(),
            };
            notice.proof =
                owner_proof(signer, PREFIX, WITHDRAW, &notice.subject(peer.account_id()));
            let digest = blake3::hash(&notice.receipt);
            let wire = seal(codec, &peer.x25519_pk, &Packet::Revoked(notice))?;
            let entry = OutboxEntry {
                entry_id: format!("device-notice:{digest}"),
                target_id: contact.clone(),
                packet_bytes: codec.sync_task(&contact, wire)?,
                attempts: 0,
                next_retry_ms: now_ms,
                created_at_ms: now_ms,
            };
            Self::write_outbox_entry(&tx, &entry)?;
            tx.execute(
                "INSERT INTO device_notice_pending(target,entry,receipt) VALUES (?1,?2,?3)",
                params![target, entry.entry_id, digest.as_bytes()],
            )?;
            count += 1;
        }
        tx.commit()?;
        Ok(count)
    }
}
