//! Offline WBG0 account associations. A link records an approved signing key.
//! It grants no live messaging access. A separate owner-authorized transfer
//! can refresh selected text conversations on a confirmed device.

#[path = "device_chat.rs"]
pub mod chat;
#[path = "device_history.rs"]
pub mod history;
#[path = "device_permissions.rs"]
mod permissions;
#[cfg(target_os = "linux")]
pub use permissions::PermissionScope;
pub(crate) use permissions::PermissionStore;
#[path = "device_roster.rs"]
pub mod roster;
#[path = "device_withdrawal.rs"]
mod withdrawal;
pub(super) use withdrawal::restore_withdrawal;

use super::{Result, VaultDb, VaultError};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::collections::BTreeMap;
use wbg_crypto::{AccountId, IdentityKeyPair};
use zeroize::Zeroizing;

const REQUEST: &[u8] = b"wbg.v0.device-link.request.v1\0";
const APPROVAL: &[u8] = b"wbg.v0.device-link.approval.v1\0";
const PINNED: &[u8] = b"wbg.v0.device-link.approval.v2\0";
const PINNED_PREFIX: &str = "WBG-APPROVAL-2:";
const REVOCATION: &[u8] = b"wbg.v0.device-link.revocation.v1\0";
const REVOKED_PREFIX: &str = "WBG-REVOKED-1:";
const LIFETIME_SECONDS: u64 = 900;
const MAX_LINKS: u16 = 16;

fn invalid() -> VaultError {
    VaultError::InvalidInput("invalid device link or identity mismatch".into())
}

fn decode<const N: usize>(text: &str, prefix: &str) -> Result<[u8; N]> {
    let body = text.strip_prefix(prefix).ok_or_else(invalid)?;
    if body.len() != (N * 8).div_ceil(6) {
        return Err(invalid());
    }
    let mut bytes = [0u8; N];
    let size = URL_SAFE_NO_PAD
        .decode_slice(body, &mut bytes)
        .map_err(|_| invalid())?;
    if size != N {
        return Err(invalid());
    }
    Ok(bytes)
}

fn verify(key: &[u8; 32], message: &[u8], signature: &[u8]) -> Result<()> {
    let key = VerifyingKey::from_bytes(key).map_err(|_| invalid())?;
    let signature = Signature::from_slice(signature).map_err(|_| invalid())?;
    key.verify_strict(message, &signature)
        .map_err(|_| invalid())
}

/// Signed request from the new installation. No account is selected yet.
pub struct LinkRequest([u8; 136]);

impl LinkRequest {
    fn from_seed(seed: &[u8; 32], nonce: &[u8; 32], issued: u64) -> Self {
        let key = SigningKey::from_bytes(seed);
        let mut bytes = [0; 136];
        bytes[..32].copy_from_slice(key.verifying_key().as_bytes());
        bytes[32..64].copy_from_slice(nonce);
        bytes[64..72].copy_from_slice(&issued.to_be_bytes());
        let sig = key.sign(&[REQUEST, &bytes[..72]].concat());
        bytes[72..].copy_from_slice(&sig.to_bytes());
        Self(bytes)
    }

    fn issued(&self) -> Result<u64> {
        Ok(u64::from_be_bytes(
            self.0[64..72].try_into().map_err(|_| invalid())?,
        ))
    }

    /// Exclusive deadline in Unix seconds, derived from the signed request.
    ///
    /// # Errors
    /// Rejects a deadline outside the representable clock range.
    pub fn expires_at(&self) -> Result<u64> {
        self.issued()?
            .checked_add(LIFETIME_SECONDS)
            .ok_or_else(invalid)
    }

    fn check_time(&self, now: u64) -> Result<()> {
        let issued = self.issued()?;
        if issued == 0 || now < issued || now - issued >= LIFETIME_SECONDS {
            return Err(VaultError::InvalidInput(
                "device request expired or clocks disagree".into(),
            ));
        }
        Ok(())
    }

    /// Decode and check the request against the separately confirmed device ID.
    ///
    /// # Errors
    /// Rejects stale, mismatched, malformed or incorrectly signed requests.
    pub fn check(code: &str, expected: &[u8; 32], now: u64) -> Result<Self> {
        let req = Self(decode(code, "WBG-REQUEST-1:")?);
        req.verify_for_device(expected, now)?;
        Ok(req)
    }

    fn verify_for_device(&self, expected: &[u8; 32], now: u64) -> Result<()> {
        if self.0[..32] != *expected {
            return Err(invalid());
        }
        self.check_time(now)?;
        verify(expected, &[REQUEST, &self.0[..72]].concat(), &self.0[72..])
    }

    fn approved_account(&self, code: &str) -> Result<AccountId> {
        if code.starts_with(PINNED_PREFIX) {
            let (proof, checkpoint) = split_approval(code)?;
            return verify_owner(
                proof,
                PINNED_PREFIX,
                PINNED,
                &[self.0.as_slice(), &checkpoint].concat(),
            );
        }
        verify_owner(code, "WBG-APPROVAL-1:", APPROVAL, &self.0)
    }
}

fn split_approval(code: &str) -> Result<(&str, [u8; 32])> {
    let (proof, suffix) = code.split_once('.').ok_or_else(invalid)?;
    let checkpoint = decode(suffix, "")?;
    if !proof.starts_with(PINNED_PREFIX) || checkpoint == roster::EMPTY {
        return Err(invalid());
    }
    Ok((proof, checkpoint))
}

fn pinned_code(proof: &str, checkpoint: &[u8; 32]) -> String {
    format!("{proof}.{}", URL_SAFE_NO_PAD.encode(checkpoint))
}

fn owner_proof(signer: &IdentityKeyPair, prefix: &str, domain: &[u8], subject: &[u8]) -> String {
    let sig = signer.sign(&[domain, signer.account_id().as_bytes(), subject].concat());
    let proof = [
        signer.ed25519_public_bytes().as_slice(),
        &signer.x25519_public_bytes(),
        &sig,
    ]
    .concat();
    format!("{prefix}{}", URL_SAFE_NO_PAD.encode(proof))
}

fn verify_owner(code: &str, prefix: &str, domain: &[u8], subject: &[u8]) -> Result<AccountId> {
    let proof: [u8; 128] = decode(code, prefix)?;
    let signing = proof[..32].try_into().map_err(|_| invalid())?;
    let dh = proof[32..64].try_into().map_err(|_| invalid())?;
    let account = AccountId::from_public_keys(&signing, &dh);
    verify(
        &signing,
        &[domain, account.as_bytes(), subject].concat(),
        &proof[64..],
    )?;
    Ok(account)
}

/// Public information for the owner of the new installation.
pub enum LinkState {
    /// The request can be displayed again until it expires.
    Pending {
        /// Compare this ID independently before approving.
        device: [u8; 32],
        /// Signed request, never a session or account secret.
        code: String,
    },
    /// The target verified its approval and the expected account.
    Linked {
        /// Original WBG0 account ID.
        account: AccountId,
        /// Public signing key held by this installation.
        device: [u8; 32],
    },
    /// A verified, permanent revocation replaced the approval on this device.
    Revoked {
        /// Account that signed the notice.
        account: AccountId,
        /// Device key that can no longer be approved by this account.
        device: [u8; 32],
        /// Local copies remain locked until the user explicitly clears them.
        cleanup_available: bool,
    },
}

fn target(conn: &Connection) -> Result<(LinkRequest, Option<String>)> {
    if conn.query_row("SELECT EXISTS(SELECT 1 FROM local_account)", [], |row| {
        row.get::<_, bool>(0)
    })? {
        return Err(invalid());
    }
    let (request, mut saved) = conn.query_row(
        "SELECT seed, nonce, issued, approval FROM device_link_target WHERE singleton = 1",
        [],
        |row| {
            let seed = Zeroizing::new(row.get::<_, [u8; 32]>(0)?);
            Ok((
                LinkRequest::from_seed(&seed, &row.get(1)?, u64::from_be_bytes(row.get(2)?)),
                row.get::<_, Option<String>>(3)?,
            ))
        },
    )?;
    if let Some(proof) = &saved
        && proof.starts_with(PINNED_PREFIX)
    {
        saved = Some(pinned_code(proof, &roster::initial(conn)?));
    }
    Ok((request, saved))
}

impl VaultDb {
    /// Create independent key material in a new empty device store.
    ///
    /// # Errors
    /// Refuses an existing store, invalid clock, failed entropy or storage failure.
    pub fn new_device_link(dir: &std::path::Path, pass: &[u8], now: u64) -> Result<LinkState> {
        if now == 0 || pass.is_empty() {
            return Err(invalid());
        }
        let mut secret = Zeroizing::new([0u8; 64]);
        getrandom::getrandom(secret.as_mut())
            .map_err(|_| VaultError::Crypto("device entropy unavailable".into()))?;
        let db = Self::create_new(dir, pass)?;
        {
            let mut conn = db.lock_conn()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute_batch(
                "CREATE TABLE device_link_target (
                singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
                seed BLOB NOT NULL CHECK(length(seed) = 32),
                nonce BLOB NOT NULL CHECK(length(nonce) = 32),
                issued BLOB NOT NULL CHECK(length(issued) = 8),
                approval TEXT CHECK(length(approval) <= 200)
            )",
            )?;
            tx.execute(
                "INSERT INTO device_link_target VALUES (1, ?1, ?2, ?3, NULL)",
                params![&secret[..32], &secret[32..], now.to_be_bytes().as_slice()],
            )?;
            tx.commit()?;
        }
        db.device_link_state(now)
    }

    /// Reopen an outstanding request or reverify an already confirmed link.
    ///
    /// # Errors
    /// Refuses expired pending requests, invalid approvals and unrelated stores.
    pub fn device_link_state(&self, now: u64) -> Result<LinkState> {
        let conn = self.lock_conn()?;
        Self::read_device_link_state(&conn, now)
    }

    fn read_device_link_state(conn: &Connection, now: u64) -> Result<LinkState> {
        let (req, approval) = target(conn)?;
        let device: [u8; 32] = req.0[..32].try_into().map_err(|_| invalid())?;
        if let Some(code) = approval {
            if code.starts_with(REVOKED_PREFIX) {
                return Ok(LinkState::Revoked {
                    account: verify_owner(&code, REVOKED_PREFIX, REVOCATION, &device)?,
                    device,
                    cleanup_available: has_table(conn, "device_link_conversations")?
                        && conn.query_row(
                            "SELECT EXISTS(SELECT 1 FROM device_link_conversations)",
                            [],
                            |row| row.get(0),
                        )?,
                });
            }
            Ok(LinkState::Linked {
                account: req.approved_account(&code)?,
                device,
            })
        } else {
            req.check_time(now)?;
            Ok(LinkState::Pending {
                device,
                code: format!("WBG-REQUEST-1:{}", URL_SAFE_NO_PAD.encode(req.0)),
            })
        }
    }

    /// Resume setup in a fixed app directory. Replace only an expired pending
    /// request, never a confirmed association or a request dated in the future.
    ///
    /// # Errors
    /// Rejects invalid clocks, malformed stores, failed entropy and write errors.
    pub fn resume_device_link(&self, now: u64) -> Result<LinkState> {
        self.resume_device_link_with_renewal(now)
            .map(|(state, _)| state)
    }

    /// Report whether this reopen replaced an expired pending device ID.
    ///
    /// # Errors
    /// Rejects invalid clocks, malformed stores, failed entropy and write errors.
    pub fn resume_device_link_with_renewal(&self, now: u64) -> Result<(LinkState, bool)> {
        self.resume_device_link_with_previous_id(now)
            .map(|(state, previous)| (state, previous.is_some()))
    }

    /// Return the replaced public ID only on the call that renews the request.
    /// The owner may have approved it. No old key or approval is carried forward.
    ///
    /// # Errors
    /// Rejects invalid clocks, malformed stores, failed entropy and write errors.
    pub fn resume_device_link_with_previous_id(
        &self,
        now: u64,
    ) -> Result<(LinkState, Option<[u8; 32]>)> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (req, approval) = target(&tx)?;
        let issued = req.issued()?;
        let previous =
            if approval.is_none() && issued > 0 && now.saturating_sub(issued) >= LIFETIME_SECONDS {
                let mut secret = Zeroizing::new([0u8; 64]);
                getrandom::getrandom(secret.as_mut())
                    .map_err(|_| VaultError::Crypto("device entropy unavailable".into()))?;
                if tx.execute(
                    "UPDATE device_link_target SET seed = ?1, nonce = ?2, issued = ?3
                     WHERE singleton = 1 AND approval IS NULL",
                    params![&secret[..32], &secret[32..], now.to_be_bytes().as_slice()],
                )? != 1
                {
                    return Err(invalid());
                }
                Some(req.0[..32].try_into().map_err(|_| invalid())?)
            } else {
                None
            };
        let state = Self::read_device_link_state(&tx, now)?;
        tx.commit()?;
        Ok((state, previous))
    }

    /// Record an explicit owner approval and return its public proof.
    /// The same unexpired request can be retried if the display was interrupted.
    ///
    /// # Errors
    /// Refuses a wrong signer, self-link, conflicting request, expired request or full roster.
    pub fn approve_device_link(
        &self,
        signer: &IdentityKeyPair,
        req: &LinkRequest,
        now: u64,
    ) -> Result<String> {
        self.approve_device_link_with_name(signer, req, now, "")
    }

    /// Save a private name with a new approval. A retry can recover the
    /// proof with the same name or no name, but can never rename a device.
    ///
    /// # Errors
    /// Rejects invalid approvals, unsafe names, conflicting retries and failed writes.
    pub fn approve_device_link_with_name(
        &self,
        signer: &IdentityKeyPair,
        req: &LinkRequest,
        now: u64,
        name: &str,
    ) -> Result<String> {
        req.check_time(now)?;
        if !name.is_empty() && !super::valid_display_name(name) {
            return Err(invalid());
        }
        let device: &[u8; 32] = req.0[..32].try_into().map_err(|_| invalid())?;
        if *device == self.local_device_id(signer)? || *device == signer.ed25519_public_bytes() {
            return Err(invalid());
        }
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS device_link_approvals (
            device BLOB PRIMARY KEY NOT NULL CHECK(length(device) = 32),
            request BLOB NOT NULL CHECK(length(request) = 136)
        )",
        )?;
        if revoked(&tx, device)? {
            return Err(VaultError::InvalidInput(
                "this device key was revoked".into(),
            ));
        }
        let saved = tx
            .query_row(
                "SELECT request FROM device_link_approvals WHERE device = ?1",
                [device],
                |row| row.get::<_, [u8; 136]>(0),
            )
            .optional()?;
        if let Some(saved) = saved {
            if saved != req.0 || !self.local_approvals(&tx)?.contains(device) {
                return Err(invalid());
            }
            if !name.is_empty() && Self::device_name(&tx, device)?.as_deref() != Some(name) {
                return Err(invalid());
            }
        } else {
            if tx.query_row("SELECT count(*) FROM device_link_approvals", [], |row| {
                row.get::<_, i64>(0)
            })? >= i64::from(MAX_LINKS)
            {
                return Err(VaultError::InvalidInput(
                    "device approval limit reached".into(),
                ));
            }
            tx.execute(
                "INSERT INTO device_link_approvals VALUES (?1, ?2)",
                params![device, req.0.as_slice()],
            )?;
            if !name.is_empty() {
                Self::save_device_name(&tx, device, name)?;
            }
            self.update_link_permissions(&tx, Some(device))?;
        }
        let proof = self.link_approval_proof(&tx, signer, req)?;
        tx.commit()?;
        Ok(proof)
    }

    fn link_approval_proof(
        &self,
        conn: &Connection,
        signer: &IdentityKeyPair,
        req: &LinkRequest,
    ) -> Result<String> {
        let view = roster::owner_view(self, conn, signer.account_id(), &roster::EMPTY)?;
        let subject = [req.0.as_slice(), view.checkpoint()].concat();
        let proof = owner_proof(signer, PINNED_PREFIX, PINNED, &subject);
        Ok(pinned_code(&proof, view.checkpoint()))
    }

    fn saved_link_request(conn: &Connection, device: &[u8; 32], now: u64) -> Result<LinkRequest> {
        let req = conn.query_row(
            "SELECT request FROM device_link_approvals WHERE device = ?1",
            [device],
            |row| row.get(0).map(LinkRequest),
        )?;
        req.verify_for_device(device, now)?;
        Ok(req)
    }

    /// Offer only the original deadlines. An approval on this device does
    /// not establish whether the new device has finished linking.
    ///
    /// # Errors
    /// Returns an error if the owner or local permissions cannot be read.
    pub fn device_approval_deadlines(&self, now: u64) -> Result<BTreeMap<[u8; 32], u64>> {
        let conn = self.lock_conn()?;
        let mut deadlines = BTreeMap::new();
        for device in self.local_approvals(&conn)? {
            if !revoked(&conn, &device)?
                && let Ok(req) = Self::saved_link_request(&conn, &device, now)
            {
                deadlines.insert(device, req.expires_at()?);
            }
        }
        Ok(deadlines)
    }

    /// Regenerate a proof for an existing local approval using the current
    /// roster. Never insert an approval, change its name or extend its life.
    ///
    /// # Errors
    /// Rejects foreign signers, inactive keys, stale deadlines and invalid requests.
    pub fn reopen_device_approval(
        &self,
        signer: &IdentityKeyPair,
        device: &[u8; 32],
        expires_at: u64,
        now: u64,
    ) -> Result<String> {
        if *device == self.local_device_id(signer)? || *device == signer.ed25519_public_bytes() {
            return Err(invalid());
        }
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if revoked(&tx, device)? || !self.local_approvals(&tx)?.contains(device) {
            return Err(invalid());
        }
        let req = Self::saved_link_request(&tx, device, now)?;
        if req.expires_at()? != expires_at {
            return Err(invalid());
        }
        let proof = self.link_approval_proof(&tx, signer, &req)?;
        tx.commit()?;
        Ok(proof)
    }

    /// Permanently remove this key from the owner's active approvals. The
    /// notice can be regenerated after a lost response or an offline interval.
    ///
    /// # Errors
    /// Rejects a foreign signer, the primary device, unknown keys or a failed commit.
    pub fn revoke_device_link(
        &self,
        signer: &IdentityKeyPair,
        device: &[u8; 32],
    ) -> Result<String> {
        self.local_device_id(signer)?;
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        self.withdraw_approval(&tx, signer, device)?;
        let notice = owner_proof(signer, REVOKED_PREFIX, REVOCATION, device);
        tx.commit()?;
        Ok(notice)
    }

    // Also used when a restored owner verifies its earlier signed withdrawal.
    // The ban, roster and cancellation of grants must commit together.
    fn withdraw_approval(
        &self,
        tx: &Connection,
        signer: &IdentityKeyPair,
        device: &[u8; 32],
    ) -> Result<()> {
        let primary = super::local_device::read(tx, &signer.account_id().to_wbg0_string())?
            .ok_or_else(invalid)?;
        if *device == primary
            || *device == signer.ed25519_public_bytes()
            || !has_table(tx, "device_link_approvals")?
        {
            return Err(invalid());
        }
        // Older previews insert into the same active table. Enforce the ban at
        // the storage boundary as well, even if a caller skips the Rust check.
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS device_link_revocations (
                device BLOB PRIMARY KEY NOT NULL CHECK(length(device) = 32)
            );
            CREATE TRIGGER IF NOT EXISTS device_link_check_revoked
            BEFORE INSERT ON device_link_approvals
            WHEN EXISTS(SELECT 1 FROM device_link_revocations WHERE device = NEW.device)
            BEGIN SELECT RAISE(ABORT, 'device revoked'); END;",
        )?;
        if !revoked(tx, device)? {
            let active = self.local_approvals(tx)?.contains(device);
            chat::sync::capture_notice_targets(tx, device)?;
            history::feed::capture_withdrawal(tx, device)?;
            if tx.execute(
                "DELETE FROM device_link_approvals WHERE device = ?1",
                [device],
            )? != 1
            {
                return Err(invalid());
            }
            tx.execute(
                "INSERT INTO device_link_revocations (device) VALUES (?1)",
                [device],
            )?;
            if active || Self::protected_approvals(tx)? {
                self.update_link_permissions(tx, None)?;
            }
        }
        roster::owner_view(self, tx, signer.account_id(), &roster::EMPTY)?;
        history::catchup::revoke(tx, device)?;
        Ok(())
    }

    /// Reissue a signed notice without changing any approvals.
    ///
    /// # Errors
    /// Rejects a foreign signer or a device that is not already revoked.
    pub fn device_revocation_notice(
        &self,
        signer: &IdentityKeyPair,
        device: &[u8; 32],
    ) -> Result<String> {
        let conn = self.lock_conn()?;
        let account: String = conn.query_row(
            "SELECT account_id FROM local_account WHERE singleton_id = 1",
            [],
            |row| row.get(0),
        )?;
        if signer.account_id().to_wbg0_string() != account || !revoked(&conn, device)? {
            return Err(invalid());
        }
        Ok(owner_proof(signer, REVOKED_PREFIX, REVOCATION, device))
    }

    /// Record a notice on an already confirmed device. This is idempotent
    /// and cannot be undone by presenting the old approval again.
    ///
    /// # Errors
    /// Rejects pending links, foreign or invalid notices, and failed writes.
    pub fn apply_device_revocation(&self, notice: &str) -> Result<()> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        Self::record_revocation(&tx, notice)?;
        let retained = self.retain_withdrawal(&tx, notice);
        Self::clear_linked_data(&tx)?;
        tx.commit()?;
        retained
    }

    fn clear_linked_data(tx: &Connection) -> Result<()> {
        history::catchup::forget(tx, None)?;
        for table in [
            "device_link_history",
            "device_link_names",
            "device_link_conversations",
            "device_roster_target",
            "linked_text_sessions",
            "linked_inbox_local",
            "linked_inbox_seen",
        ] {
            if has_table(tx, table)? {
                tx.execute(&format!("DELETE FROM {table}"), [])?;
            }
        }
        Ok(())
    }

    /// After explicit consent, discard a withdrawn link and request a new
    /// device identity. No approval or chat permission carries over.
    ///
    /// # Errors
    /// Rejects stale selections, pending or active links and invalid notices.
    /// Failure to retain the old withdrawal or clear the profile aborts setup.
    pub fn replace_withdrawn_link(
        &self,
        device: &[u8; 32],
        account: AccountId,
        now: u64,
    ) -> Result<LinkState> {
        if now == 0 || now.checked_add(LIFETIME_SECONDS).is_none() {
            return Err(invalid());
        }
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (old, saved) = target(&tx)?;
        let notice = saved.ok_or_else(invalid)?;
        if old.0[..32] != *device
            || verify_owner(&notice, REVOKED_PREFIX, REVOCATION, device)? != account
        {
            return Err(invalid());
        }
        self.retain_withdrawal(&tx, &notice)?;
        let mut secret = Zeroizing::new([0u8; 64]);
        getrandom::getrandom(secret.as_mut())
            .map_err(|_| VaultError::Crypto("device entropy unavailable".into()))?;
        Self::clear_linked_data(&tx)?;
        // Confirmation creates a new roster pinned to the new approval.
        tx.execute_batch("DROP TABLE IF EXISTS device_roster_target")?;
        if tx.execute(
            "UPDATE device_link_target SET seed=?1, nonce=?2, issued=?3, approval=NULL
             WHERE singleton=1 AND approval=?4",
            params![
                &secret[..32],
                &secret[32..],
                now.to_be_bytes().as_slice(),
                notice
            ],
        )? != 1
        {
            return Err(invalid());
        }
        let (request, _) = target(&tx)?;
        let fresh: [u8; 32] = request.0[..32].try_into().map_err(|_| invalid())?;
        if fresh == *device {
            return Err(invalid());
        }
        tx.commit()?;
        Ok(LinkState::Pending {
            device: fresh,
            code: format!("WBG-REQUEST-1:{}", URL_SAFE_NO_PAD.encode(request.0)),
        })
    }

    // A signed notice received during sync locks the profile. Only the
    // explicit local action above also clears stored copies and sessions.
    fn record_revocation(tx: &Connection, notice: &str) -> Result<()> {
        let (req, saved) = target(tx)?;
        let code = saved.ok_or_else(invalid)?;
        let account = verify_owner(notice, REVOKED_PREFIX, REVOCATION, &req.0[..32])?;
        if code != notice {
            if req.approved_account(&code)? != account {
                return Err(invalid());
            }
            if tx.execute(
                "UPDATE device_link_target SET approval = ?1 WHERE singleton = 1",
                [notice],
            )? != 1
            {
                return Err(invalid());
            }
        }
        Ok(())
    }

    /// Most recent revoked IDs for display. All older bans remain enforced.
    ///
    /// # Errors
    /// Returns an error for unreadable or malformed records.
    pub fn recent_device_revocations(&self) -> Result<Vec<[u8; 32]>> {
        let conn = self.lock_conn()?;
        if !has_table(&conn, "device_link_revocations")? {
            return Ok(vec![]);
        }
        let mut statement = conn
            .prepare("SELECT device FROM device_link_revocations ORDER BY rowid DESC LIMIT ?1")?;
        Ok(statement
            .query_map([MAX_LINKS], |row| row.get(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Count contacts still targeted by each recent revocation. A contact
    /// may need notices on multiple routers. Targets survive outbox loss
    /// but can also disappear when a contact is removed or blocked, so
    /// zero does not prove delivery or a remote wipe.
    ///
    /// # Errors
    /// Returns an error for unreadable or malformed records.
    pub fn pending_device_notice_contacts(&self) -> Result<BTreeMap<[u8; 32], i64>> {
        let conn = self.lock_conn()?;
        if !has_table(&conn, "device_link_revocations")? {
            return Ok(BTreeMap::new());
        }
        let query = if has_table(&conn, "device_notice_targets")? {
            "SELECT r.device, count(DISTINCT t.contact)
             FROM (SELECT device FROM device_link_revocations ORDER BY rowid DESC LIMIT ?1) r
             LEFT JOIN device_notice_targets t ON t.device=r.device GROUP BY r.device"
        } else {
            "SELECT device, 0 FROM device_link_revocations ORDER BY rowid DESC LIMIT ?1"
        };
        let mut statement = conn.prepare(query)?;
        Ok(statement
            .query_map([MAX_LINKS], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?)
    }

    /// Read one page of contacts still targeted by a revoked device's notices.
    /// A receipt can remove rows between reads. Resume after the last contact
    /// ID so those removals never shift another contact past the cursor.
    ///
    /// # Errors
    /// Rejects active or unknown devices, invalid IDs and unreadable records.
    pub fn pending_notice_recipients(
        &self,
        device: &[u8; 32],
        after: Option<&str>,
    ) -> Result<(Vec<String>, bool)> {
        const PAGE: u16 = 16;
        let conn = self.lock_conn()?;
        let valid = |id: &str| {
            id.len() == 48
                && AccountId::from_wbg0_string(id).is_ok_and(|a| a.to_wbg0_string() == id)
        };
        if !revoked(&conn, device)? || after.is_some_and(|id| !valid(id)) {
            return Err(invalid());
        }
        if !has_table(&conn, "device_notice_targets")? {
            return Ok((Vec::new(), false));
        }
        let mut query = conn.prepare(
            "SELECT DISTINCT contact FROM device_notice_targets
             WHERE device = ?1 AND (?2 IS NULL OR contact > ?2)
             ORDER BY contact LIMIT ?3",
        )?;
        let mut contacts = query
            .query_map(params![device, after, PAGE + 1], |row| row.get(0))?
            .collect::<rusqlite::Result<Vec<String>>>()?;
        if contacts.iter().any(|id| !valid(id)) {
            return Err(invalid());
        }
        let more = contacts.len() > usize::from(PAGE);
        contacts.truncate(usize::from(PAGE));
        Ok((contacts, more))
    }

    /// List public device keys approved on this account. Approval does not
    /// imply that the other device completed confirmation.
    ///
    /// # Errors
    /// Refuses missing accounts and malformed or oversized approval lists.
    pub fn device_approvals(&self) -> Result<Vec<[u8; 32]>> {
        let conn = self.lock_conn()?;
        Self::saved_approvals(&conn)
    }

    /// Private names kept only on the original device, outside signed rosters.
    ///
    /// # Errors
    /// Returns an error for an unreadable vault.
    pub fn device_names(&self) -> Result<BTreeMap<[u8; 32], String>> {
        let conn = self.lock_conn()?;
        if !has_table(&conn, "device_link_names")? {
            return Ok(BTreeMap::new());
        }
        let mut query = conn.prepare("SELECT device, name FROM device_link_names")?;
        let rows = query.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Rename an active approval if its previous name still matches. Empty
    /// names remove the label. No permission, checkpoint or proof is changed.
    ///
    /// # Errors
    /// Rejects stale edits, inactive keys, unsafe names and failed writes.
    pub fn set_device_name(&self, device: &[u8; 32], expected: &str, name: &str) -> Result<()> {
        if !name.is_empty() && !super::valid_display_name(name) {
            return Err(invalid());
        }
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !self.local_approvals(&tx)?.contains(device) || revoked(&tx, device)? {
            return Err(invalid());
        }
        let prior = Self::device_name(&tx, device)?;
        if prior.as_deref().unwrap_or_default() != expected {
            return Err(invalid());
        }
        if name.is_empty() && prior.is_some() {
            tx.execute("DELETE FROM device_link_names WHERE device=?1", [device])?;
        } else if !name.is_empty() {
            Self::save_device_name(&tx, device, name)?;
        }
        tx.commit()?;
        Ok(())
    }

    fn device_name(conn: &Connection, device: &[u8; 32]) -> Result<Option<String>> {
        if !has_table(conn, "device_link_names")? {
            return Ok(None);
        }
        Ok(conn
            .query_row(
                "SELECT name FROM device_link_names WHERE device=?1",
                [device],
                |row| row.get(0),
            )
            .optional()?)
    }

    fn save_device_name(conn: &Connection, device: &[u8; 32], name: &str) -> Result<()> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS device_link_names (
                 device BLOB PRIMARY KEY NOT NULL REFERENCES device_link_approvals(device) ON DELETE CASCADE,
                 name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 64)
             )",
        )?;
        conn.execute(
            "INSERT INTO device_link_names VALUES (?1,?2)
            ON CONFLICT(device) DO UPDATE SET name=excluded.name",
            params![device, name],
        )?;
        Ok(())
    }

    fn saved_approvals(conn: &Connection) -> Result<Vec<[u8; 32]>> {
        if !conn.query_row("SELECT EXISTS(SELECT 1 FROM local_account)", [], |row| {
            row.get::<_, bool>(0)
        })? {
            return Err(VaultError::NoLocalAccount);
        }
        if !has_table(conn, "device_link_approvals")? {
            return Ok(vec![]);
        }
        let mut statement =
            conn.prepare("SELECT device FROM device_link_approvals ORDER BY rowid LIMIT ?1")?;
        let devices = statement
            .query_map([MAX_LINKS + 1], |row| row.get(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if devices.len() > usize::from(MAX_LINKS) {
            return Err(invalid());
        }
        Ok(devices)
    }

    /// Confirm once, after comparing the original account ID independently.
    ///
    /// # Errors
    /// Refuses a stale or consumed request, foreign proof, account mismatch or failed commit.
    pub fn finish_device_link(&self, code: &str, expected: AccountId, now: u64) -> Result<()> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (req, approved) = target(&tx)?;
        req.check_time(now)?;
        if approved.is_some() || req.approved_account(code)? != expected {
            return Err(invalid());
        }
        // Preserve the legacy approval column's 200-character size constraint.
        // New confirmations require the signed checkpoint. A saved v1 link
        // remains readable and acquires a checkpoint on first transfer.
        let (code, initial) = split_approval(code)?;
        roster::initialize(&tx, &initial)?;
        if tx.execute(
            "UPDATE device_link_target SET approval = ?1 WHERE singleton = 1 AND approval IS NULL",
            [code],
        )? != 1
        {
            return Err(invalid());
        }
        tx.commit()?;
        Ok(())
    }
}

fn has_table(conn: &Connection, name: &str) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?1)",
        [name],
        |row| row.get(0),
    )?)
}

fn revoked(conn: &Connection, device: &[u8]) -> Result<bool> {
    Ok(has_table(conn, "device_link_revocations")?
        && conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM device_link_revocations WHERE device = ?1)",
            [device],
            |row| row.get::<_, bool>(0),
        )?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::LocalAccountRecord;

    fn owner_fixture() -> (IdentityKeyPair, VaultDb, LocalAccountRecord) {
        let owner = IdentityKeyPair::generate().unwrap();
        let account = owner.account_id();
        let source = VaultDb::open_in_memory(b"source").unwrap();
        let record = LocalAccountRecord {
            account_id: account.to_wbg0_string(),
            alias: "Owner".into(),
            identity_seed_or_keys_blob: owner.to_secret_bytes().to_vec(),
            route_secret_blob: vec![],
            local_seq_floor: 45,
            created_at_ms: 1,
        };
        source.put_local_account(&record).unwrap();
        (owner, source, record)
    }

    #[test]
    fn device_link_legacy_confirmation_reopens_but_new_links_require_a_signed_checkpoint() {
        let (owner, source, _) = owner_fixture();
        let dir = tempfile::tempdir().unwrap();
        let now = 1000;
        let pass = b"legacy fixture";
        let LinkState::Pending { device, code } =
            VaultDb::new_device_link(dir.path(), pass, now).unwrap()
        else {
            panic!()
        };
        let req = LinkRequest::check(&code, &device, now).unwrap();
        let current = source.approve_device_link(&owner, &req, now).unwrap();
        let legacy = owner_proof(&owner, "WBG-APPROVAL-1:", APPROVAL, &req.0);
        let db = VaultDb::open_existing(dir.path(), pass).unwrap();
        let finish = |proof: &str| db.finish_device_link(proof, owner.account_id(), now);
        let (proof, _) = split_approval(&current).unwrap();
        assert!(finish(&pinned_code(proof, &[42; 32])).is_err());
        assert!(finish(proof).is_err());
        assert!(finish(&legacy).is_err());
        // Reproduce the v1 on-disk record without issuing a new legacy approval.
        db.lock_conn()
            .unwrap()
            .execute("UPDATE device_link_target SET approval = ?1", [&legacy])
            .unwrap();
        drop(db);
        let db = VaultDb::open_existing(dir.path(), pass).unwrap();
        assert!(matches!(
            db.device_link_state(now).unwrap(),
            LinkState::Linked { .. }
        ));
        let request = db.request_linked_history(now).unwrap();
        // A legacy snapshot can coexist with an outstanding request. Reading
        // the old copy must preserve the secret needed to import the response.
        let peer = IdentityKeyPair::generate()
            .unwrap()
            .account_id()
            .to_wbg0_string();
        let prior = serde_json::to_vec(&serde_json::json!({
            "contact":peer,"alias":"Saved contact","messages":[
                {"outgoing":false,"created_at_ms":123,"body":"before migration"}
            ]
        }))
        .unwrap();
        db.lock_conn()
            .unwrap()
            .execute("UPDATE device_link_history SET snapshot=?1", [prior])
            .unwrap();
        assert_eq!(db.linked_contacts().unwrap().len(), 1);
        assert_eq!(
            db.linked_history().unwrap().messages[0].body,
            "before migration"
        );
        db.name_linked_contact(
            &owner.account_id().to_wbg0_string(),
            &hex::encode(device),
            &peer,
            "Saved contact",
            false,
            "On this phone",
        )
        .unwrap();
        let packet = source
            .export_linked_history(&owner, &device, &request, &[], now, |_, bytes| {
                Ok(bytes.to_vec())
            })
            .unwrap();
        let update = db.import_linked_history(now, |_| Ok(packet)).unwrap();
        assert_eq!(update.roster.approved, [device]);
        assert!(db.linked_device_roster().unwrap().unwrap() == update.roster);
        assert_eq!(
            db.linked_history_for(Some(&peer)).unwrap().messages.len(),
            1
        );
        db.apply_device_revocation(&source.revoke_device_link(&owner, &device).unwrap())
            .unwrap();
        assert_eq!(
            db.lock_conn()
                .unwrap()
                .query_row(
                    "SELECT (SELECT count(*) FROM device_link_conversations)
                        + (SELECT count(*) FROM device_link_names)",
                    [],
                    |r| r.get::<_, i64>(0),
                )
                .unwrap(),
            0
        );
    }

    #[test]
    fn device_link_name_is_private_atomic_and_retry_safe() {
        let (owner, db, _) = owner_fixture();
        let request = LinkRequest::from_seed(&[1; 32], &[6; 32], 100);
        let approve = |name: &str| db.approve_device_link_with_name(&owner, &request, 100, name);
        for bad in [" ", "a\nb", "a\u{202e}b", &"x".repeat(65)] {
            assert!(approve(bad).is_err());
        }
        assert!(db.device_approvals().unwrap().is_empty());
        let proof = approve("Phone").unwrap();
        let device = db.device_approvals().unwrap()[0];
        assert_eq!(db.device_names().unwrap()[&device], "Phone");
        assert_eq!(db.device_approval_deadlines(101).unwrap()[&device], 1000);
        assert!(db.device_approval_deadlines(1000).unwrap().is_empty());
        assert!(
            db.reopen_device_approval(&owner, &device, 1000, 999)
                .unwrap()
                == proof
        );
        assert!(
            db.reopen_device_approval(&owner, &device, 1000, 1000)
                .is_err()
        );
        assert!(
            db.reopen_device_approval(&owner, &device, 1001, 101)
                .is_err()
        );
        assert!(
            db.reopen_device_approval(&owner, &[0; 32], 1000, 101)
                .is_err()
        );
        assert_eq!(approve("Phone").unwrap(), proof);
        db.set_device_name(&device, "Phone", "Travel").unwrap();
        assert!(approve("Phone").is_err());
        assert_eq!(
            db.approve_device_link(&owner, &request, 101).unwrap(),
            proof
        );
        assert_eq!(db.device_names().unwrap()[&device], "Travel");

        db.lock_conn()
            .unwrap()
            .execute_batch(
                "CREATE TEMP TRIGGER reject_name BEFORE INSERT ON device_link_names
                 BEGIN SELECT RAISE(ABORT, 'write failed'); END;",
            )
            .unwrap();
        let other = LinkRequest::from_seed(&[2; 32], &[7; 32], 100);
        assert!(
            db.approve_device_link_with_name(&owner, &other, 101, "Laptop")
                .is_err()
        );
        assert_eq!(db.device_approvals().unwrap(), vec![device]);
        assert_eq!(db.device_names().unwrap().len(), 1);
        db.revoke_device_link(&owner, &device).unwrap();
        assert!(db.device_names().unwrap().is_empty());
        assert!(approve("Phone").is_err());
    }

    #[test]
    fn device_link_restore_pauses_old_permissions_without_blocking_the_account() {
        let root = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let dir = root.path();
        let (owner, _, record) = owner_fixture();
        let db = VaultDb::create_new(dir, b"fixture").unwrap();
        db.put_local_account(&record).unwrap();
        let request = |n| LinkRequest::from_seed(&[n; 32], &[6; 32], 100);
        let first = request(1);
        let second = request(2);
        db.approve_device_link(&owner, &first, 100).unwrap();
        db.approve_device_link(&owner, &second, 100).unwrap();
        let keys = db.device_approvals().unwrap();
        let proof = db.approve_device_link(&owner, &first, 100).unwrap();
        assert!(db.device_names().unwrap().is_empty());
        for bad in ["  ", "a\nb", "a\u{202e}b", &"x".repeat(65)] {
            assert!(db.set_device_name(&keys[0], "", bad).is_err());
        }
        assert!(db.set_device_name(&[0; 32], "", "Unknown").is_err());
        db.set_device_name(&keys[0], "", "Phone").unwrap();
        assert!(db.set_device_name(&keys[0], "", "Stale").is_err());
        db.set_device_name(&keys[1], "", "Phone").unwrap();
        db.set_device_name(&keys[1], "Phone", "").unwrap();
        assert_eq!(db.approve_device_link(&owner, &first, 100).unwrap(), proof);
        assert!(db.paused_device_approvals().unwrap().is_empty());
        drop(db);
        let marker = dir.join("device-links.local");
        let database = dir.join("vault.db");
        let saved = backup.path().join("vault.db");
        std::fs::copy(&database, &saved).unwrap();
        let open = || VaultDb::open_existing(dir, b"fixture").unwrap();
        let db = open();
        assert_eq!(
            db.device_names().unwrap(),
            BTreeMap::from([(keys[0], "Phone".to_owned())])
        );
        assert!(db.paused_device_approvals().unwrap().is_empty());
        assert!(
            db.reopen_device_approval(&owner, &keys[0], 1000, 101)
                .unwrap()
                == proof
        );
        db.revoke_device_link(&owner, &keys[0]).unwrap();
        assert!(
            db.reopen_device_approval(&owner, &keys[0], 1000, 101)
                .is_err()
        );
        assert!(
            !db.device_approval_deadlines(101)
                .unwrap()
                .contains_key(&keys[0])
        );
        assert!(db.device_names().unwrap().is_empty());
        assert!(db.set_device_name(&keys[0], "", "Revoked").is_err());
        assert!(db.paused_device_approvals().unwrap().is_empty());
        assert_eq!(db.device_approvals().unwrap(), [keys[1]]);
        drop(db);
        // Replacing only the contents preserves the database inode. The
        // marker still needs to distinguish the old pre-revocation state.
        std::fs::copy(&saved, &database).unwrap();
        let db = open();
        assert_eq!(db.get_local_account().unwrap().unwrap(), record);
        assert_eq!(db.paused_device_approvals().unwrap(), keys);
        assert!(db.set_device_name(&keys[0], "Phone", "Paused").is_err());
        assert!(db.device_approval_deadlines(101).unwrap().is_empty());
        assert!(
            db.reopen_device_approval(&owner, &keys[0], 1000, 101)
                .is_err()
        );
        assert!(db.approve_device_link(&owner, &first, 101).is_err());
        db.approve_device_link(&owner, &request(3), 101).unwrap();
        assert_eq!(db.paused_device_approvals().unwrap(), keys);
        db.revoke_device_link(&owner, &keys[0]).unwrap();
        assert_eq!(db.paused_device_approvals().unwrap(), [keys[1]]);
        let saved = db.device_approvals().unwrap();
        drop(db);
        std::fs::write(&marker, b"truncated").unwrap();
        let db = open();
        assert_eq!(db.paused_device_approvals().unwrap(), saved);
        assert!(db.approve_device_link(&owner, &request(4), 101).is_err());
        assert_eq!(db.device_approvals().unwrap(), saved);
        db.revoke_device_link(&owner, &keys[1]).unwrap();
        assert!(db.get_local_account().unwrap().is_some());
    }

    #[cfg(unix)]
    #[test]
    fn device_link_permissions_refuse_copied_and_aliased_markers() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let copy = tempfile::tempdir().unwrap();
        let (owner, _, record) = owner_fixture();
        let db = VaultDb::create_new(root.path(), b"fixture").unwrap();
        db.put_local_account(&record).unwrap();
        let request = LinkRequest::from_seed(&[3; 32], &[4; 32], 100);
        db.approve_device_link(&owner, &request, 100).unwrap();
        let keys = db.device_approvals().unwrap();
        drop(db);
        for name in ["vault.db", "vault.salt", "device-links.local"] {
            std::fs::copy(root.path().join(name), copy.path().join(name)).unwrap();
        }
        let copied = VaultDb::open_existing(copy.path(), b"fixture").unwrap();
        assert_eq!(copied.paused_device_approvals().unwrap(), keys);
        let marker = copy.path().join("device-links.local");
        let original = root.path().join("device-links.local");
        std::fs::remove_file(&marker).unwrap();
        symlink(&original, &marker).unwrap();
        assert_eq!(copied.paused_device_approvals().unwrap(), keys);
        assert!(copied.approve_device_link(&owner, &request, 101).is_err());
        std::fs::remove_file(&marker).unwrap();
        std::fs::hard_link(&original, &marker).unwrap();
        let db = VaultDb::open_existing(root.path(), b"fixture").unwrap();
        assert_eq!(db.paused_device_approvals().unwrap(), keys);
        std::fs::remove_file(&marker).unwrap();
        assert!(db.paused_device_approvals().unwrap().is_empty());
        assert_eq!(copied.paused_device_approvals().unwrap(), keys);
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires WBG_DEVICE_PERMISSION_BOOT_DIR on a separate private tmpfs"]
    fn device_link_boot_permissions_pause_after_reboot_and_restore() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().unwrap();
        let dir = root.path();
        let (owner, _, record) = owner_fixture();
        let request = |n| LinkRequest::from_seed(&[n; 32], &[6; 32], 100);
        let db = VaultDb::create_new(dir, b"fixture").unwrap();
        let Some(PermissionStore::Boot(path, boot)) = &db.permission_store else {
            panic!("expected a boot-scoped permission directory");
        };
        let (store, first_boot) = (path.clone(), *boot);
        db.put_local_account(&record).unwrap();
        db.approve_device_link(&owner, &request(1), 100).unwrap();
        let key = db.device_approvals().unwrap()[0];
        drop(db);

        let open = || VaultDb::open_existing(dir, b"fixture").unwrap();
        let database = dir.join("vault.db");
        let snapshot = std::fs::read(&database).unwrap();
        let mut db = open();
        assert!(db.paused_device_approvals().unwrap().is_empty());
        // Pointing the persistent backend at the exact same bytes cannot
        // reclassify a volatile grant. Missing settings also fail closed.
        db.permission_store = Some(PermissionStore::Directory(store.clone()));
        assert_eq!(db.paused_device_approvals().unwrap(), [key]);
        assert!(db.approve_device_link(&owner, &request(2), 100).is_err());
        db.permission_store = None;
        assert_eq!(db.paused_device_approvals().unwrap(), [key]);
        assert!(db.revoke_device_link(&owner, &key).is_err());
        let wrong = tempfile::tempdir_in(&store).unwrap();
        std::fs::set_permissions(wrong.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        db.permission_store = Some(PermissionStore::Boot(wrong.path().into(), first_boot));
        assert!(db.revoke_device_link(&owner, &key).is_err());
        drop(db);

        // Reverse the two filesystems. Even a private directory on another
        // device is unsuitable for this mode if it is persistent.
        let disk = tempfile::tempdir().unwrap();
        std::fs::set_permissions(disk.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let scratch = tempfile::tempdir_in(&store).unwrap();
        let mut other = VaultDb::create_new(scratch.path(), b"fixture").unwrap();
        other.put_local_account(&record).unwrap();
        other.permission_store = Some(PermissionStore::Boot(disk.path().into(), first_boot));
        assert!(other.approve_device_link(&owner, &request(2), 100).is_err());
        assert!(other.device_approvals().unwrap().is_empty());
        drop(other);

        // Simulate a reboot even with the entire old runtime directory
        // still present. A fresh approval must not reactivate the old key.
        let mut next_boot = first_boot;
        next_boot[0] ^= 1;
        let rebooted = || {
            let mut db = open();
            db.permission_store = Some(PermissionStore::Boot(store.clone(), next_boot));
            db
        };
        let db = rebooted();
        assert_eq!(db.paused_device_approvals().unwrap(), [key]);
        assert!(db.approve_device_link(&owner, &request(1), 100).is_err());
        db.approve_device_link(&owner, &request(2), 100).unwrap();
        assert_eq!(db.paused_device_approvals().unwrap(), [key]);
        db.revoke_device_link(&owner, &key).unwrap();
        drop(db);
        let db = rebooted();
        assert!(db.paused_device_approvals().unwrap().is_empty());
        assert_eq!(db.device_approvals().unwrap().len(), 1);
        drop(db);
        // Restore the old stopped database, preserving its inode and the
        // matching local marker. Neither profile gains the old permission.
        std::fs::write(database, snapshot).unwrap();
        let db = rebooted();
        assert_eq!(db.paused_device_approvals().unwrap(), [key]);
        assert_eq!(db.get_local_account().unwrap().unwrap(), record);
        db.revoke_device_link(&owner, &key).unwrap();
        assert!(db.device_approvals().unwrap().is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn device_link_separate_permission_survives_restart_and_rejects_matching_restore() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
        let root = tempfile::tempdir().unwrap();
        let dir = root.path();
        let (owner, _, record) = owner_fixture();
        let mut db = VaultDb::create_new(dir, b"fixture").unwrap();
        db.permission_store = None;
        db.put_local_account(&record).unwrap();
        let request = |n| LinkRequest::from_seed(&[n; 32], &[6; 32], 100);
        db.approve_device_link(&owner, &request(1), 100).unwrap();
        let legacy = db.device_approvals().unwrap()[0];
        db.permission_store = Some(PermissionStore::Directory(dir.to_owned()));
        assert_eq!(db.paused_device_approvals().unwrap(), [legacy]);
        assert!(db.approve_device_link(&owner, &request(2), 100).is_err());
        // A split workspace and temporary filesystem exercise real device IDs.
        let other = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        let store = other.path();
        if dir.metadata().unwrap().dev() == store.metadata().unwrap().dev() {
            db.permission_store = Some(PermissionStore::Directory(store.to_owned()));
            assert!(db.approve_device_link(&owner, &request(2), 100).is_err());
            eprintln!(
                "Separate filesystem restore requires TMPDIR on a different filesystem from the workspace."
            );
            return;
        }
        let alias = dir.join("alias");
        symlink(store, &alias).unwrap();
        db.permission_store = Some(PermissionStore::Directory(alias));
        assert!(db.approve_device_link(&owner, &request(2), 100).is_err());
        db.permission_store = Some(PermissionStore::Directory(store.to_owned()));
        std::fs::set_permissions(store, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(db.approve_device_link(&owner, &request(2), 100).is_err());
        std::fs::set_permissions(store, std::fs::Permissions::from_mode(0o700)).unwrap();
        db.approve_device_link(&owner, &request(2), 100).unwrap();
        assert_eq!(db.paused_device_approvals().unwrap(), [legacy]);
        let keys = db.device_approvals().unwrap();
        let key = *keys.iter().find(|k| **k != legacy).unwrap();
        drop(db);
        let open = |configured: bool| {
            let mut db = VaultDb::open_existing(dir, b"fixture").unwrap();
            db.permission_store = configured.then(|| PermissionStore::Directory(store.to_owned()));
            db
        };
        let database = dir.join("vault.db");
        let marker = dir.join("device-links.local");
        let saved = std::fs::read(&database).unwrap();
        let saved_marker = std::fs::read(&marker).unwrap();
        let inode = marker.metadata().unwrap().ino();
        let db = open(false);
        assert_eq!(db.paused_device_approvals().unwrap(), keys);
        assert!(db.approve_device_link(&owner, &request(3), 100).is_err());
        assert!(db.revoke_device_link(&owner, &key).is_err());
        assert_eq!(db.get_local_account().unwrap().unwrap(), record);
        drop(db);
        let db = open(true);
        assert_eq!(db.paused_device_approvals().unwrap(), [legacy]);
        let external = std::fs::read_dir(store)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let previous = std::fs::read(&external).unwrap();
        assert_eq!(previous.len(), 32);
        assert_eq!(external.metadata().unwrap().mode() & 0o777, 0o600);
        let other_name = store.join("moved");
        std::fs::rename(&external, &other_name).unwrap();
        assert_eq!(db.paused_device_approvals().unwrap(), keys);
        assert!(db.revoke_device_link(&owner, &key).is_err());
        assert!(!external.exists());
        symlink(&other_name, &external).unwrap();
        assert_eq!(db.paused_device_approvals().unwrap(), keys);
        assert!(db.approve_device_link(&owner, &request(3), 100).is_err());
        std::fs::remove_file(&external).unwrap();
        std::fs::hard_link(&other_name, &external).unwrap();
        assert_eq!(db.paused_device_approvals().unwrap(), keys);
        std::fs::remove_file(&other_name).unwrap();
        assert_eq!(db.paused_device_approvals().unwrap(), [legacy]);
        db.revoke_device_link(&owner, &key).unwrap();
        drop(db);
        assert!(std::fs::read(external).unwrap() != previous);
        assert_eq!(marker.metadata().unwrap().ino(), inode);
        assert_eq!(std::fs::read(&marker).unwrap(), saved_marker);
        std::fs::write(database, saved).unwrap();
        let db = open(true);
        assert_eq!(db.paused_device_approvals().unwrap(), keys);
        assert!(db.approve_device_link(&owner, &request(2), 101).is_err());
        db.approve_device_link(&owner, &request(3), 101).unwrap();
        assert_eq!(db.paused_device_approvals().unwrap(), keys);
    }

    #[test]
    fn device_link_checks_both_devices_and_persists_without_account_secrets() {
        let (owner, source, record) = owner_fixture();
        let account = owner.account_id();
        let primary = source.local_device_id(&owner).unwrap();
        assert!(source.device_approvals().unwrap().is_empty());
        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        let pass = b"target";
        let now = 1000;
        let LinkState::Pending { device, code } =
            VaultDb::new_device_link(first.path(), pass, now).unwrap()
        else {
            panic!()
        };
        assert_ne!(primary, device);
        assert!(VaultDb::new_device_link(first.path(), pass, now).is_err());
        assert!(LinkRequest::check(&code, &primary, now).is_err());
        assert!(LinkRequest::check(&code, &device, now - 1).is_err());
        assert!(LinkRequest::check(&code, &device, now + LIFETIME_SECONDS).is_err());
        let mut altered = code.clone();
        altered.replace_range(80..82, if &code[80..82] == "AA" { "BB" } else { "AA" });
        assert!(LinkRequest::check(&altered, &device, now).is_err());
        let req = LinkRequest::check(&code, &device, now).unwrap();
        assert!(
            source
                .approve_device_link(&IdentityKeyPair::generate().unwrap(), &req, now)
                .is_err()
        );
        let reply = source.approve_device_link(&owner, &req, now).unwrap();
        assert!(source.approve_device_link(&owner, &req, now + 900).is_err());
        assert!(source.approve_device_link(&owner, &req, now + 1).unwrap() == reply);
        assert_eq!(source.device_approvals().unwrap(), [device]);
        assert_eq!(source.get_local_account().unwrap().unwrap(), record);
        let LinkState::Pending {
            device: another,
            code: another_code,
        } = VaultDb::new_device_link(second.path(), pass, now).unwrap()
        else {
            panic!()
        };
        let other = VaultDb::open_existing(second.path(), pass).unwrap();
        assert!(other.finish_device_link(&reply, account, now).is_err());
        let second_request = LinkRequest::check(&another_code, &another, now).unwrap();
        let second_reply = source
            .approve_device_link(&owner, &second_request, now)
            .unwrap();
        other
            .finish_device_link(&second_reply, account, now)
            .unwrap();
        assert_ne!(another, device);
        assert_eq!(source.device_approvals().unwrap(), [device, another]);
        assert!(VaultDb::open_existing(first.path(), b"wrong").is_err());
        let target = VaultDb::open_existing(first.path(), pass).unwrap();
        assert!(
            target
                .finish_device_link(&reply, AccountId([4; 32]), now)
                .is_err()
        );
        assert!(
            target
                .finish_device_link(&reply, account, now + 900)
                .is_err()
        );
        let mut changed = reply.clone();
        changed.replace_range(140..142, if &reply[140..142] == "AA" { "BB" } else { "AA" });
        assert!(target.finish_device_link(&changed, account, now).is_err());
        assert!(
            matches!(target.device_link_state(now).unwrap(), LinkState::Pending {code: saved, ..} if saved == code)
        );
        target.finish_device_link(&reply, account, now + 1).unwrap();
        assert!(target.finish_device_link(&reply, account, now + 2).is_err());
        drop(target);
        let linked = VaultDb::open_existing(first.path(), pass).unwrap();
        assert!(linked.get_local_account().unwrap().is_none());
        assert!(linked.list_prekeys().unwrap().is_empty());
        assert!(matches!(linked.resume_device_link(now + 901).unwrap(),
            LinkState::Linked {account: confirmed, device: held} if confirmed == account && held == device));
    }

    #[test]
    fn device_link_revocation_survives_restart_and_only_affects_the_selected_key() {
        let now = 1000;
        let (owner, _, record) = owner_fixture();
        let account = owner.account_id();
        let original = tempfile::tempdir().unwrap();
        let source = VaultDb::create_new(original.path(), b"owner").unwrap();
        source.put_local_account(&record).unwrap();
        let primary = source.local_device_id(&owner).unwrap();
        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        let link = |dir: &std::path::Path| {
            let LinkState::Pending { device, code } =
                VaultDb::new_device_link(dir, b"device", now).unwrap()
            else {
                panic!()
            };
            let req = LinkRequest::check(&code, &device, now).unwrap();
            let proof = source.approve_device_link(&owner, &req, now).unwrap();
            (device, req, proof)
        };
        let (lost, request, proof) = link(first.path());
        let (kept, _, other_proof) = link(second.path());
        let db_path = first.path().join("vault.db");
        let pending_backup = first.path().join("pending-copy");
        let linked_backup = first.path().join("linked-copy");
        std::fs::copy(&db_path, &pending_backup).unwrap();
        let stranger = IdentityKeyPair::generate().unwrap();
        assert!(source.revoke_device_link(&stranger, &lost).is_err());
        assert!(source.revoke_device_link(&owner, &primary).is_err());
        assert!(source.revoke_device_link(&owner, &[0; 32]).is_err());
        assert!(source.device_revocation_notice(&owner, &lost).is_err());
        assert_eq!(source.device_approvals().unwrap(), [lost, kept]);
        let db = VaultDb::open_existing(first.path(), b"device").unwrap();
        db.finish_device_link(&proof, account, now).unwrap();
        drop(db);
        std::fs::copy(&db_path, &linked_backup).unwrap();
        let db = VaultDb::open_existing(first.path(), b"device").unwrap();
        let other = VaultDb::open_existing(second.path(), b"device").unwrap();
        let notice = source.revoke_device_link(&owner, &lost).unwrap();
        drop(source);
        let source = VaultDb::open_existing(original.path(), b"owner").unwrap();
        assert_eq!(source.device_approvals().unwrap(), [kept]);
        assert_eq!(source.recent_device_revocations().unwrap(), [lost]);
        assert_eq!(source.pending_device_notice_contacts().unwrap()[&lost], 0);
        let page = |after| source.pending_notice_recipients(&lost, after).unwrap();
        assert_eq!(page(None), (vec![], false));
        assert!(source.pending_notice_recipients(&kept, None).is_err());
        assert!(
            source
                .pending_notice_recipients(&lost, Some("bad"))
                .is_err()
        );
        let mut contacts: Vec<_> = (1..=17)
            .map(|i| AccountId([i; 32]).to_wbg0_string())
            .collect();
        contacts.sort();
        {
            let conn = source.lock_conn().unwrap();
            conn.execute_batch("CREATE TABLE IF NOT EXISTS device_notice_targets(
                id INTEGER PRIMARY KEY, contact TEXT NOT NULL, device BLOB NOT NULL, relay BLOB NOT NULL,
                UNIQUE(contact,device,relay))").unwrap();
            for (device, contact, router) in [
                (lost, &contacts[0], 1u8),
                (lost, &contacts[0], 2),
                (kept, &contacts[1], 1),
            ]
            .into_iter()
            .chain(contacts[1..].iter().map(|id| (lost, id, 1)))
            {
                conn.execute(
                    "INSERT INTO device_notice_targets(contact,device,relay) VALUES (?1,?2,?3)",
                    params![contact, device, [router; 32]],
                )
                .unwrap();
            }
        }
        assert_eq!(
            source.pending_device_notice_contacts().unwrap(),
            BTreeMap::from([(lost, 17)])
        );
        let (first_page, more) = page(None);
        assert!(more);
        assert_eq!(first_page, contacts[..16]);
        source
            .lock_conn()
            .unwrap()
            .execute(
                "DELETE FROM device_notice_targets WHERE device=?1 AND contact=?2",
                params![lost, contacts[0]],
            )
            .unwrap();
        assert_eq!(
            page(Some(&first_page[15])),
            (contacts[16..].to_vec(), false)
        );
        assert_eq!(page(None), (contacts[1..].to_vec(), false));
        assert!(source.device_revocation_notice(&owner, &lost).unwrap() == notice);
        assert!(source.device_revocation_notice(&stranger, &lost).is_err());
        assert!(source.device_revocation_notice(&owner, &kept).is_err());
        assert!(source.revoke_device_link(&owner, &lost).unwrap() == notice);
        assert!(
            source
                .approve_device_link(&owner, &request, now + 1)
                .is_err()
        );
        assert!(
            source
                .lock_conn()
                .unwrap()
                .execute(
                    "INSERT INTO device_link_approvals VALUES (?1, ?2)",
                    params![lost, request.0.as_slice()],
                )
                .is_err()
        );
        assert!(other.apply_device_revocation(&notice).is_err());
        other
            .finish_device_link(&other_proof, account, now + 1)
            .unwrap();
        assert!(other.apply_device_revocation(&notice).is_err());
        let foreign = owner_proof(&stranger, REVOKED_PREFIX, REVOCATION, &lost);
        assert!(db.apply_device_revocation(&foreign).is_err());
        let mut altered = notice.clone();
        altered.replace_range(
            144..146,
            if &notice[144..146] == "AA" {
                "BB"
            } else {
                "AA"
            },
        );
        assert!(db.apply_device_revocation(&altered).is_err());
        assert!(db.apply_device_revocation(&proof).is_err());
        assert!(matches!(
            db.device_link_state(now).unwrap(),
            LinkState::Linked { .. }
        ));
        db.apply_device_revocation(&notice).unwrap();
        db.apply_device_revocation(&notice).unwrap();
        drop(db);
        let reopened = VaultDb::open_existing(first.path(), b"device").unwrap();
        assert!(
            reopened
                .finish_device_link(&proof, account, now + 2)
                .is_err()
        );
        assert!(matches!(reopened.resume_device_link(now + 901).unwrap(),
            LinkState::Revoked {device, account: id, cleanup_available: false} if device == lost && id == account));
        assert!(matches!(other.device_link_state(now + 901).unwrap(),
            LinkState::Linked {device, account: id} if device == kept && id == account));
        drop((other, reopened));
        let marker = std::fs::read_dir(first.path())
            .unwrap()
            .flatten()
            .find(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with("withdrawal-")
            })
            .unwrap()
            .path();
        // Simulate upgrading a previously revoked database without a local
        // copy, then repairing damage while the SQL ban is still intact.
        std::fs::remove_file(&marker).unwrap();
        drop(VaultDb::open_existing(first.path(), b"device").unwrap());
        assert!(marker.is_file());
        std::fs::write(&marker, b"damaged").unwrap();
        drop(VaultDb::open_existing(first.path(), b"device").unwrap());
        let mut sealed = std::fs::read(&marker).unwrap();
        assert!(
            !sealed
                .windows(32)
                .any(|part| part == lost || part == account.as_bytes())
        );
        assert!(
            !sealed
                .windows(notice.len())
                .any(|part| part == notice.as_bytes())
        );
        std::fs::copy(&marker, second.path().join(marker.file_name().unwrap())).unwrap();
        let other = VaultDb::open_existing(second.path(), b"device").unwrap();
        assert!(matches!(other.device_link_state(now).unwrap(),
            LinkState::Linked {device, ..} if device == kept));
        std::fs::copy(&pending_backup, &db_path).unwrap();
        let pending = VaultDb::open_existing(first.path(), b"device").unwrap();
        assert!(matches!(pending.resume_device_link(now + 901).unwrap(),
            LinkState::Revoked {device, ..} if device == lost));
        assert!(
            pending
                .finish_device_link(&proof, account, now + 1)
                .is_err()
        );
        drop(pending);
        std::fs::copy(&linked_backup, &db_path).unwrap();
        sealed[24] ^= 1;
        std::fs::write(&marker, &sealed).unwrap();
        assert!(VaultDb::open_existing(first.path(), b"device").is_err());
        sealed[24] ^= 1;
        std::fs::write(&marker, &sealed).unwrap();
        let restored = VaultDb::open(first.path(), b"device").unwrap();
        assert!(matches!(restored.device_link_state(now).unwrap(),
            LinkState::Revoked {device, ..} if device == lost));
        assert!(
            restored
                .finish_device_link(&proof, account, now + 1)
                .is_err()
        );
        assert!(other.replace_withdrawn_link(&kept, account, now).is_err());
        assert!(
            restored
                .replace_withdrawn_link(&kept, account, now)
                .is_err()
        );
        assert!(
            restored
                .replace_withdrawn_link(&lost, stranger.account_id(), now)
                .is_err()
        );
        let LinkState::Pending {
            device: fresh,
            code,
        } = restored
            .replace_withdrawn_link(&lost, account, now + 1)
            .unwrap()
        else {
            panic!()
        };
        assert_ne!(fresh, lost);
        assert!(
            restored
                .replace_withdrawn_link(&lost, account, now + 1)
                .is_err()
        );
        assert!(restored.apply_device_revocation(&notice).is_err());
        assert!(
            restored
                .finish_device_link(&proof, account, now + 1)
                .is_err()
        );
        let request = LinkRequest::check(&code, &fresh, now + 1).unwrap();
        let approval = source
            .approve_device_link(&owner, &request, now + 1)
            .unwrap();
        restored
            .finish_device_link(&approval, account, now + 1)
            .unwrap();
        assert!(restored.apply_device_revocation(&notice).is_err());
        assert_eq!(
            source.device_revocation_notice(&owner, &lost).unwrap(),
            notice
        );
        drop(restored);
        // The first withdrawal still guards a later rollback of this same directory.
        std::fs::copy(&linked_backup, &db_path).unwrap();
        let again = VaultDb::open_existing(first.path(), b"device").unwrap();
        assert!(matches!(again.device_link_state(now + 2).unwrap(),
            LinkState::Revoked {device, ..} if device == lost));
    }

    #[test]
    fn device_link_renewal_rejects_an_expired_approval() {
        let (owner, source, _) = owner_fixture();
        let account = owner.account_id();
        let pass = b"target";
        let now = 1000;
        let pending = tempfile::tempdir().unwrap();
        let LinkState::Pending {
            device: old,
            code: before,
        } = VaultDb::new_device_link(pending.path(), pass, now).unwrap()
        else {
            panic!()
        };
        let db = VaultDb::open_existing(pending.path(), pass).unwrap();
        assert!(db.resume_device_link(now - 1).is_err());
        assert!(
            matches!(db.resume_device_link_with_renewal(now + 899).unwrap(),
            (LinkState::Pending { code, .. }, false) if code == before)
        );
        let old_request = LinkRequest::check(&before, &old, now).unwrap();
        assert_eq!(old_request.expires_at().unwrap(), now + 900);
        let old_proof = source
            .approve_device_link(&owner, &old_request, now)
            .unwrap();
        let (LinkState::Pending { device, code }, Some(previous)) =
            db.resume_device_link_with_previous_id(now + 900).unwrap()
        else {
            panic!()
        };
        assert_eq!(previous, old);
        assert_ne!(device, old);
        assert_eq!(
            LinkRequest::check(&code, &device, now + 900)
                .unwrap()
                .expires_at()
                .unwrap(),
            now + 1800
        );
        assert!(
            matches!(db.resume_device_link_with_previous_id(now + 901).unwrap(),
            (LinkState::Pending { device: held, .. }, None) if held == device)
        );
        assert!(
            db.finish_device_link(&old_proof, account, now + 901)
                .is_err()
        );
    }
}
