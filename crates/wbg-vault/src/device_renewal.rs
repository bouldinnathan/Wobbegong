//! A linked inbox can change keys before expiry without dropping an
//! unconfirmed reply or a contact's queue. The original owner approves the
//! successor exactly as for a new inbox. Only the contact can confirm cutover.
use super::super::{has_table, owner_proof};
use super::{
    Action, Endpoint, GRANT, Handoff, InboxDuration, Outcome, Result, Session, Window, confirmed,
    fresh, inbox, invalid, parse_request, signed_body, store_session, verified_contact,
    verify_owner,
};
use rusqlite::{Connection, TransactionBehavior, params};
use wbg_crypto::{AccountId, IdentityKeyPair, decode_wbg0_cbor, encode_wbg0_cbor};
use zeroize::Zeroizing;

const ACCEPTED: &[u8] = b"wbg.v0.device-inbox.renewed.v1\0";
const PREFIX: &str = "WBG-INBOX-RENEWED-1:";

/// Inside an envelope to the original only. Distinct from a history pull.
pub const ROUTED_REQUEST: &[u8] = b"wbg.v0.device-inbox.proposal.v1\0";

/// The operation selected by the user must match the signed request.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum InboxProposal {
    Initial,
    Renewal,
}

/// A previously signed request sealed for its original desktop route.
pub struct RetriedInbox {
    pub contact: AccountId,
    pub owner: [u8; 32],
    pub payload: Vec<u8>,
    pub expires_at: u64,
}

/// A local review hint. Never return the signed request, grant or tunnel keys.
pub struct InboxReview {
    pub device: [u8; 32],
    pub own_device: bool,
    pub renewal: bool,
    /// This owner's recorded device list has changed since the request.
    pub previous_device_list: bool,
    /// The contact must explicitly consent to starting delivery from scratch.
    pub start_after_missed_setup: bool,
    pub duration: InboxDuration,
    pub setup_until: u64,
}

impl InboxReview {
    fn from_request(
        request: &[u8],
        account: AccountId,
        contact: AccountId,
        device: &[u8; 32],
        relay: [u8; 32],
        now: u64,
        latest: Option<[u8; 32]>,
    ) -> Result<Option<Self>> {
        let offer = parse_request(request, account, contact, device)?;
        if fresh(offer.issued, now).is_err()
            || !offer
                .live
                .as_ref()
                .is_some_and(|live| live.relay == relay && live.inbox && live.save)
        {
            return Ok(None);
        }
        let mut item = Self::from_offer(&offer, true)?;
        item.previous_device_list =
            offer.duration.shares_replies() && latest != Some(offer.checkpoint);
        Ok(Some(item))
    }

    fn from_offer(offer: &super::Offer, own_device: bool) -> Result<Self> {
        Ok(Self {
            device: offer.device,
            own_device,
            renewal: offer.replaces.is_some(),
            previous_device_list: false,
            start_after_missed_setup: false,
            duration: offer.duration,
            setup_until: offer
                .issued
                .checked_add(super::LIFETIME_SECONDS)
                .ok_or_else(invalid)?,
        })
    }
}

// A staged request may only be replaced by one with a strictly later signed
// issuance. Compare in the same transaction that consumes the selected row.
fn reviewed_issue(until: Option<u64>) -> Result<Option<i64>> {
    until
        .map(|end| {
            let issued = end
                .checked_sub(super::LIFETIME_SECONDS)
                .ok_or_else(invalid)?;
            i64::try_from(issued).map_err(|_| invalid())
        })
        .transpose()
}

// A request is never authority. Keep at most one per current sharing
// grant and recheck the original device signature at approval time.
pub(super) fn received(
    conn: &Connection,
    device: &[u8; 32],
    peer: AccountId,
    pin: [u8; 32],
    owner: [u8; 32],
    now: u64,
) -> Result<Zeroizing<Vec<u8>>> {
    if !has_table(conn, "device_inbox_requests")? {
        return Err(invalid());
    }
    let request = conn.query_row(
        "SELECT r.request FROM device_inbox_requests r JOIN device_feed_grants g USING(grant_id)
         WHERE g.device=?1 AND g.contact=?2 AND g.relay=?3 AND g.owner=?4 AND r.received<=?5",
        params![
            device,
            peer.to_wbg0_string(),
            pin,
            owner,
            i64::try_from(now).map_err(|_| invalid())?
        ],
        |row| row.get::<_, Vec<u8>>(0),
    )?;
    Ok(Zeroizing::new(request))
}

pub(super) fn forget(conn: &Connection, contact: &str, device: &[u8; 32]) -> Result<()> {
    if has_table(conn, "linked_inbox_renewals")? {
        conn.execute(
            "DELETE FROM linked_inbox_renewals WHERE contact=?1 AND device=?2",
            params![contact, device],
        )?;
    }
    Ok(())
}

pub(super) fn expire(conn: &Connection, clock: i64) -> Result<()> {
    if has_table(conn, "device_inbox_initial")? {
        conn.execute(
            "DELETE FROM device_inbox_initial WHERE issued<=?1",
            [
                clock
                    .saturating_sub(i64::try_from(super::LIFETIME_SECONDS).map_err(|_| invalid())?),
            ],
        )?;
    }
    if has_table(conn, "device_inbox_approvals")? {
        conn.execute(
            "DELETE FROM device_inbox_approvals WHERE issued<=?1",
            [
                clock
                    .saturating_sub(i64::try_from(super::LIFETIME_SECONDS).map_err(|_| invalid())?),
            ],
        )?;
    }
    if has_table(conn, "linked_inbox_renewals")? {
        conn.execute(
            "DELETE FROM linked_inbox_renewals WHERE deadline<=?1",
            [clock],
        )?;
    }
    Ok(())
}

pub(super) struct Context<'a, C> {
    pub(super) db: &'a super::VaultDb,
    pub(super) conn: &'a Connection,
    pub(super) contact: AccountId,
    pub(super) device: [u8; 32],
    pub(super) now: u64,
    pub(super) codec: &'a C,
}

// A separate local format keeps older clients from silently discarding a
// reviewed queue. The signed proposal still contains only the request.
#[derive(serde::Serialize, serde::Deserialize)]
struct ReviewedRenewal {
    successor: Session,
    queue_after: [u8; 32],
}

fn current(state: &Session, pin: [u8; 32], review: Option<[u8; 32]>) -> Result<()> {
    if !state.last_sent.is_empty()
        || !state.live.as_ref().is_some_and(|l| {
            l.inbox && l.save && l.relay == pin && l.unsent_review(state) == review
        })
    {
        return Err(invalid());
    }
    Ok(())
}

impl super::VaultDb {
    /// Open only the pending successor's receive tunnel. No active grant is
    /// replaced until `FinishInbox` verifies the contact's signed confirmation.
    ///
    /// # Errors
    /// Rejects missing, revoked, expired or mismatched drafts and clock rollback.
    pub fn inbox_renewal_tunnel(
        &self,
        contact: AccountId,
        pin: [u8; 32],
        now: u64,
    ) -> Result<Zeroizing<[u8; 32]>> {
        let conn = self.lock_conn()?;
        let (_, draft) = self.renewal_draft(&conn, contact, pin, now)?;
        Ok(Zeroizing::new(
            draft.live.as_ref().ok_or_else(invalid)?.secret,
        ))
    }

    fn renewal_draft(
        &self,
        conn: &Connection,
        contact: AccountId,
        pin: [u8; 32],
        now: u64,
    ) -> Result<(Window, Session)> {
        super::expire_sessions(conn, now)?;
        let device = confirmed(conn)?.device;
        let context = Context {
            db: self,
            conn,
            contact,
            device,
            now,
            codec: &(),
        };
        let (window, draft, _) = context.draft(pin)?;
        // Check the existing observation watermark even when the old inbox
        // has expired and its keys are already gone.
        super::load_session(conn, &contact.to_wbg0_string(), &device, now)?;
        context.observe()?;
        Ok((window, draft))
    }

    /// Re-seal a selection of waiting first requests before sending any of
    /// them. Never start a new session or move either original deadline.
    ///
    /// # Errors
    /// Rejects expired, duplicate, replaced or already established inboxes,
    /// pending renewals and any change to the reviewed route or duration.
    pub fn retry_shared_inboxes(
        &self,
        contacts: &[AccountId],
        pin: [u8; 32],
        duration: InboxDuration,
        approve_by: u64,
        now: u64,
        codec: &impl Handoff,
    ) -> Result<Vec<RetriedInbox>> {
        self.retry_proposals(
            contacts,
            (pin, duration, InboxProposal::Initial, approve_by),
            now,
            codec,
        )
    }

    /// Recover private codes for an entire saved renewal group or a subset.
    /// This only re-seals the original signed requests for the original device.
    ///
    /// # Errors
    /// Refuses unrelated groups, queued replies, changed grants, expired
    /// approval windows and any mismatch with the reviewed pin or duration.
    pub fn recover_private_renewals(
        &self,
        contacts: &[AccountId],
        pin: [u8; 32],
        duration: InboxDuration,
        approve_by: u64,
        now: u64,
        codec: &impl Handoff,
    ) -> Result<super::PrivateInboxRenewals> {
        if !(2..=super::super::history::feed::MAX_SHARED_CHATS).contains(&contacts.len()) {
            return Err(invalid());
        }
        let issued = approve_by
            .checked_sub(super::LIFETIME_SECONDS)
            .ok_or_else(invalid)?;
        fresh(issued, now)?;
        let expires_at = issued.checked_add(duration.seconds()).ok_or_else(invalid)?;
        let setup = inbox::RenewalSetup {
            approve_by: i64::try_from(approve_by).map_err(|_| invalid())?,
            duration,
            needs_reapproval: false,
        };
        let mut conn = self.lock_conn()?;
        super::expire_sessions(&conn, now)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let link = confirmed(&tx)?;
        if !has_table(&tx, "linked_renewal_groups")? {
            return Err(invalid());
        }
        let mut group = None;
        let mut packets = Vec::with_capacity(contacts.len());
        for (index, &contact) in contacts.iter().enumerate() {
            if contact == link.account || contacts[..index].contains(&contact) {
                return Err(invalid());
            }
            let id = contact.to_wbg0_string();
            // Equal deadlines and pins cannot establish group membership.
            let batch: [u8; 16] = tx.query_row(
                "SELECT batch FROM linked_renewal_groups WHERE contact=?1 AND device=?2",
                params![id, link.device],
                |row| row.get(0),
            )?;
            if group
                .replace(batch)
                .is_some_and(|previous| previous != batch)
            {
                return Err(invalid());
            }
            let context = Context {
                db: self,
                conn: &tx,
                contact,
                device: link.device,
                now,
                codec,
            };
            // The active inbox may have expired while the successor is pending.
            if let Some((_, active)) = super::load_session(&tx, &id, &link.device, now)? {
                current(&active, pin, None)?;
            }
            let (window, draft, queue_after) = context.draft(pin)?;
            if queue_after.is_some() || window.issued != issued || window.duration != duration {
                return Err(invalid());
            }
            draft.check_request_list(&tx, &link.device)?;
            packets.push(codec.seal(&link.owner_route, &draft.request)?);
            context.observe()?;
        }
        tx.commit()?;
        Ok(super::PrivateInboxRenewals {
            expires_at,
            setup,
            packets,
        })
    }

    /// Re-send pending renewals without signing replacements or changing
    /// current access. Renewals that carry queued replies stay individual.
    ///
    /// # Errors
    /// Rejects the selection if any renewal is missing, expired, on another
    /// route, or no longer matches the reviewed deadline or device list.
    pub fn retry_shared_renewals(
        &self,
        contacts: &[AccountId],
        pin: [u8; 32],
        duration: InboxDuration,
        approve_by: u64,
        now: u64,
        codec: &impl Handoff,
    ) -> Result<Vec<RetriedInbox>> {
        self.retry_proposals(
            contacts,
            (pin, duration, InboxProposal::Renewal, approve_by),
            now,
            codec,
        )
    }

    fn retry_proposals(
        &self,
        contacts: &[AccountId],
        (pin, duration, kind, approve_by): ([u8; 32], InboxDuration, InboxProposal, u64),
        now: u64,
        codec: &impl Handoff,
    ) -> Result<Vec<RetriedInbox>> {
        if !(2..=super::super::history::feed::MAX_SHARED_CHATS).contains(&contacts.len()) {
            return Err(invalid());
        }
        let mut conn = self.lock_conn()?;
        super::expire_sessions(&conn, now)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let link = confirmed(&tx)?;
        let mut retries = Vec::<RetriedInbox>::with_capacity(contacts.len());
        for (index, &contact) in contacts.iter().enumerate() {
            let id = contact.to_wbg0_string();
            let context = Context {
                db: self,
                conn: &tx,
                contact,
                device: link.device,
                now,
                codec,
            };
            if contacts[..index].contains(&contact) {
                return Err(invalid());
            }
            // Loading checks the clock watermark even when the old grant
            // ended before the pending renewal's approval window.
            let saved = super::load_session(&tx, &id, &link.device, now)?;
            let (window, draft) = match kind {
                InboxProposal::Initial => {
                    let (window, draft) = saved.ok_or_else(invalid)?;
                    if context.pending()?
                        || !draft.ratchet.is_empty()
                        || !matches!(
                            inbox::setup_hint(&tx, &link, &id, window, &draft.request, pin)?,
                            inbox::InboxSetup::Requested {
                                shared_route: true,
                                ..
                            }
                        )
                    {
                        return Err(invalid());
                    }
                    (window, draft)
                }
                InboxProposal::Renewal => {
                    let (window, draft, queue_after) = context.draft(pin)?;
                    if queue_after.is_some() {
                        return Err(invalid());
                    }
                    if let Some((_, active)) = saved {
                        current(&active, pin, None)?;
                    }
                    (window, draft)
                }
            };
            fresh(window.issued, now)?;
            current(&draft, pin, None)?;
            if window.duration != duration
                || window.issued.checked_add(super::LIFETIME_SECONDS) != Some(approve_by)
            {
                return Err(invalid());
            }
            let (owner, payload) = Self::seal_proposal(&tx, contact, pin, &draft, codec)?;
            if retries.first().is_some_and(|first| first.owner != owner) {
                return Err(invalid());
            }
            context.observe()?;
            retries.push(RetriedInbox {
                contact,
                owner,
                payload,
                expires_at: window
                    .issued
                    .checked_add(duration.seconds())
                    .ok_or_else(invalid)?,
            });
        }
        tx.commit()?;
        Ok(retries)
    }

    /// Seal the pending signed request for the original desktop on this
    /// conversation's existing route. This never requests a history page.
    ///
    /// # Errors
    /// Refuses an expired setup window, changed pin or disconnected route.
    pub fn route_inbox_proposal(
        &self,
        contact: AccountId,
        pin: [u8; 32],
        kind: InboxProposal,
        now: u64,
        codec: &impl Handoff,
    ) -> Result<([u8; 32], Vec<u8>)> {
        let conn = self.lock_conn()?;
        let (window, draft) = match kind {
            InboxProposal::Renewal => self.renewal_draft(&conn, contact, pin, now)?,
            InboxProposal::Initial => {
                super::expire_sessions(&conn, now)?;
                let device = confirmed(&conn)?.device;
                let saved = super::load_session(&conn, &contact.to_wbg0_string(), &device, now)?
                    .ok_or_else(invalid)?;
                current(&saved.1, pin, None)?;
                if !saved.1.ratchet.is_empty() {
                    return Err(invalid());
                }
                saved
            }
        };
        fresh(window.issued, now)?;
        Self::seal_proposal(&conn, contact, pin, &draft, codec)
    }

    fn seal_proposal(
        conn: &Connection,
        contact: AccountId,
        pin: [u8; 32],
        draft: &Session,
        codec: &impl Handoff,
    ) -> Result<([u8; 32], Vec<u8>)> {
        if !has_table(conn, "device_feed_local")? {
            return Err(invalid());
        }
        let (id, owner): ([u8; 32], [u8; 32]) = conn.query_row(
            "SELECT grant_id,owner FROM device_feed_local WHERE contact=?1 AND relay=?2",
            params![contact.to_wbg0_string(), pin],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let link = confirmed(conn)?;
        draft.check_request_list(conn, &link.device)?;
        let payload = Zeroizing::new([ROUTED_REQUEST, &id, &draft.request].concat());
        let sealed = codec.seal(&link.owner_route, &payload)?;
        if sealed.len() > 4096 {
            return Err(invalid());
        }
        Ok((owner, sealed))
    }

    /// Save a verified proposal received over an active shared route.
    /// No grant is signed and no text or history is returned on receipt.
    ///
    /// # Errors
    /// Rejects unknown grants, stale requests, wrong peers and revoked links.
    pub fn receive_inbox_proposal(
        &self,
        signer: &IdentityKeyPair,
        owner: [u8; 32],
        pins: &[[u8; 32]],
        payload: &[u8],
        now: u64,
    ) -> Result<()> {
        let bytes = payload.strip_prefix(ROUTED_REQUEST).ok_or_else(invalid)?;
        let (id, request) = bytes.split_at_checked(32).ok_or_else(invalid)?;
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if payload.len() > 4096 || !has_table(&tx, "device_feed_grants")? {
            return Err(invalid());
        }
        let (device, contact, pin): ([u8; 32], String, [u8; 32]) = tx.query_row(
            "SELECT device,contact,relay FROM device_feed_grants WHERE grant_id=?1 AND owner=?2",
            params![id, owner],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        if !pins.contains(&pin) || super::revoked(&tx, &device)? {
            return Err(invalid());
        }
        let account = super::check_owner(&tx, signer)?;
        let peer = AccountId::from_wbg0_string(&contact).map_err(|_| invalid())?;
        let offer = parse_request(request, account, peer, &device)?;
        fresh(offer.issued, now)?;
        if !offer
            .live
            .as_ref()
            .is_some_and(|o| o.relay == pin && o.inbox && o.save)
            || !super::roster::owner_view(self, &tx, account, &offer.checkpoint)?
                .approved
                .contains(&device)
        {
            return Err(invalid());
        }
        verified_contact(&tx, &account.to_wbg0_string(), &contact)?;
        let clock = i64::try_from(now).map_err(|_| invalid())?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS device_inbox_requests(
            grant_id BLOB PRIMARY KEY REFERENCES device_feed_grants(grant_id) ON DELETE CASCADE,
            issued INTEGER NOT NULL, received INTEGER NOT NULL, request BLOB NOT NULL
        );",
        )?;
        tx.execute(
            "DELETE FROM device_inbox_requests WHERE issued<=?1",
            [
                i64::try_from(now.saturating_sub(super::LIFETIME_SECONDS))
                    .map_err(|_| invalid())?,
            ],
        )?;
        tx.execute("INSERT INTO device_inbox_requests VALUES (?1,?2,?3,?4)
            ON CONFLICT(grant_id) DO UPDATE SET issued=excluded.issued,received=excluded.received,request=excluded.request
            WHERE excluded.issued>issued AND excluded.received>=received",
            params![id,i64::try_from(offer.issued).map_err(|_|invalid())?,clock,request])?;
        tx.commit()?;
        Ok(())
    }

    /// Review one of our devices across its shared chats on one router.
    /// Return only signed request metadata, including requests still
    /// available for forwarding again. This does not consume a request.
    ///
    /// # Errors
    /// Rejects paused or revoked devices, invalid contacts and malformed requests.
    pub fn review_device_inbox_requests(
        &self,
        identity: &IdentityKeyPair,
        device: &[u8; 32],
        route: super::super::history::feed::Route,
        now: u64,
    ) -> Result<Vec<(String, InboxReview)>> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        let account = super::check_owner(&tx, identity)?;
        if !self.local_approvals(&tx)?.contains(device) || super::revoked(&tx, device)? {
            return Err(invalid());
        }
        let mut reviews = Vec::new();
        if !has_table(&tx, "device_inbox_requests")? {
            return Ok(reviews);
        }
        let clock = i64::try_from(now).map_err(|_| invalid())?;
        let cutoff =
            clock.saturating_sub(i64::try_from(super::LIFETIME_SECONDS).map_err(|_| invalid())?);
        let mut stmt = tx.prepare(
            "SELECT g.contact,r.request FROM device_inbox_requests r JOIN device_feed_grants g USING(grant_id)
             WHERE g.device=?1 AND g.relay=?2 AND g.owner=?3 AND r.received<=?4 AND r.issued>?5
             ORDER BY r.issued,g.contact LIMIT 129",
        )?;
        let mut rows = stmt.query(params![device, route.relay, route.owner, clock, cutoff])?;
        let account_id = account.to_wbg0_string();
        let latest = super::roster::latest_owner_checkpoint(&tx)?;
        while let Some(row) = rows.next()? {
            // Match the linked profile's saved chat limit. Never show a
            // partial list as a complete device review.
            if reviews.len() == 128 {
                return Err(invalid());
            }
            let id = row.get::<_, String>(0)?;
            verified_contact(&tx, &account_id, &id)?;
            let contact = AccountId::from_wbg0_string(&id).map_err(|_| invalid())?;
            let request = row.get_ref(1)?.as_blob().map_err(|_| invalid())?;
            if let Some(item) = InboxReview::from_request(
                request,
                account,
                contact,
                device,
                route.relay,
                now,
                latest,
            )? {
                reviews.push((id, item));
            }
        }
        Ok(reviews)
    }

    /// Inspect recent signed requests in both directions for one verified
    /// conversation. No signature, grant, acknowledgment or connection is made.
    /// Approval still requires a separate, freshly authenticated action.
    ///
    /// # Errors
    /// Rejects an invalid account, contact, clock or inaccessible vault.
    pub fn review_inbox_requests(
        &self,
        identity: &IdentityKeyPair,
        contact: AccountId,
        route: super::super::history::feed::Route,
        now: u64,
        codec: &impl Handoff,
    ) -> Result<Vec<InboxReview>> {
        let mut conn = self.lock_conn()?;
        // Keep the snapshot consistent. The usual session guard can invalidate
        // rows on restore. Reviewing must never commit any such changes.
        let tx = conn.transaction()?;
        let account = super::check_owner(&tx, identity)?;
        let id = contact.to_wbg0_string();
        let (_, descriptor) = verified_contact(&tx, &account.to_wbg0_string(), &id)?;
        let clock = i64::try_from(now).map_err(|_| invalid())?;
        let cutoff =
            clock.saturating_sub(i64::try_from(super::LIFETIME_SECONDS).map_err(|_| invalid())?);
        let limit = i64::from(super::super::MAX_LINKS);
        let mut reviews = Vec::new();
        if has_table(&tx, "device_inbox_requests")? {
            let allowed = self.local_approvals(&tx)?;
            let latest = super::roster::latest_owner_checkpoint(&tx)?;
            let mut stmt = tx.prepare(
                "SELECT g.device,r.request FROM device_inbox_requests r JOIN device_feed_grants g USING(grant_id)
                 WHERE g.contact=?1 AND g.relay=?2 AND g.owner=?3 AND r.received<=?4 AND r.issued>?5
                 ORDER BY r.issued DESC,g.device LIMIT ?6",
            )?;
            let mut rows =
                stmt.query(params![id, route.relay, route.owner, clock, cutoff, limit])?;
            while let Some(row) = rows.next()? {
                let device = row.get::<_, [u8; 32]>(0)?;
                if !allowed.contains(&device) || super::revoked(&tx, &device)? {
                    continue;
                }
                let request = row.get_ref(1)?.as_blob().map_err(|_| invalid())?;
                if let Some(item) = InboxReview::from_request(
                    request,
                    account,
                    contact,
                    &device,
                    route.relay,
                    now,
                    latest,
                )? {
                    reviews.push(item);
                }
            }
        }
        for (table, attached, sql) in [
            ("device_inbox_initial", false,
             "SELECT device,wire FROM device_inbox_initial
              WHERE contact=?1 AND received<=?2 AND issued>?3 ORDER BY issued DESC,device LIMIT ?4"),
            ("device_inbox_approvals", true,
             "SELECT g.device,r.wire FROM device_inbox_approvals r JOIN device_inbox_grants g USING(grant_id)
              WHERE g.contact=?1 AND r.received<=?2 AND r.issued>?3 ORDER BY r.issued DESC,g.device LIMIT ?4"),
        ] {
            if !has_table(&tx, table)? {
                continue;
            }
            let mut stmt = tx.prepare(sql)?;
            let mut rows = stmt.query(params![id, clock, cutoff, limit])?;
            while let Some(row) = rows.next()? {
                let device = row.get::<_, [u8; 32]>(0)?;
                let wire = row.get_ref(1)?.as_blob().map_err(|_| invalid())?;
                super::session_device(self, &tx, Endpoint::Peer(identity, device), &id)?;
                let saved = super::load_session(&tx, &id, &device, now)?;
                if attached != saved.is_some() {
                    continue;
                }
                let offer = if attached {
                    let context = Context { db:self, conn:&tx, contact, device, now, codec };
                    context.approval(identity, saved.as_ref(), wire)?.1
                } else {
                    let grant = codec.open(identity, wire)?;
                    let request = signed_body(&grant, GRANT, &descriptor.ed25519_pk)?;
                    parse_request(request, contact, account, &device)?
                };
                if fresh(offer.issued, now).is_ok()
                    && offer.live.as_ref().is_some_and(|live| live.relay == route.relay && live.inbox && live.save)
                {
                    let mut item = InboxReview::from_offer(&offer, false)?;
                    item.start_after_missed_setup = !attached && item.renewal;
                    reviews.push(item);
                }
            }
        }
        tx.rollback()?;
        reviews.sort_by_key(|item| item.setup_until);
        Ok(reviews)
    }

    /// Explicitly approve the selected routed request with the same checks
    /// and contact-only encryption as private code approval.
    ///
    /// # Errors
    /// Refuses absent, withdrawn, expired or mismatched requests.
    pub fn approve_received_proposal(
        &self,
        signer: &IdentityKeyPair,
        device: &[u8; 32],
        peer: AccountId,
        route: (
            super::super::history::feed::Route,
            InboxDuration,
            InboxProposal,
            Option<u64>,
        ),
        now: u64,
        codec: &impl Handoff,
    ) -> Result<Vec<u8>> {
        let (route, duration, kind, reviewed_until) = route;
        self.authorize_chat(
            signer,
            device,
            peer,
            (
                super::RequestSource::Received {
                    owner_hop: route.owner,
                    kind,
                    reviewed_until,
                },
                Some(route.relay),
                true,
                Some(duration),
            ),
            now,
            codec,
        )
        .map(|(wire, _)| wire)
    }
}

impl<C> Context<'_, C> {
    fn clock(&self) -> Result<i64> {
        i64::try_from(self.now).map_err(|_| invalid())
    }

    pub(super) fn pending(&self) -> Result<bool> {
        Ok(has_table(self.conn, "linked_inbox_renewals")?
            && self.conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM linked_inbox_renewals WHERE contact=?1 AND device=?2)",
                params![self.contact.to_wbg0_string(), self.device],
                |r| r.get(0),
            )?)
    }

    pub(super) fn restrict_replies(
        &self,
        local: Endpoint<'_>,
        action: Action<'_>,
        active: bool,
    ) -> Result<bool> {
        use super::live::Operation;
        if !matches!(local, Endpoint::Linked) || !self.pending()? {
            return Ok(false);
        }
        if !active
            || !matches!(
                action,
                Action::Show
                    | Action::Inbox(
                        _,
                        Operation::Poll
                            | Operation::Receive(_)
                            | Operation::ReceiveOnly(_)
                            | Operation::ImportCopy(_)
                    )
            )
        {
            return Err(invalid());
        }
        Ok(true)
    }

    pub(super) fn observe(&self) -> Result<()> {
        self.conn.execute("UPDATE linked_text_sessions SET observed=?3 WHERE contact=?1 AND device=?2 AND observed<?3",
            params![self.contact.to_wbg0_string(),self.device,self.clock()?])?;
        Ok(())
    }

    pub(super) fn handle(
        &self,
        local: Endpoint<'_>,
        action: Action<'_>,
        saved: Option<&(Window, Session)>,
    ) -> Result<Option<Outcome>>
    where
        C: Handoff,
    {
        let result = match (local, action) {
            (Endpoint::Linked, Action::RenewInbox(pin, duration)) => {
                self.request(saved, pin, duration, None)?
            }
            (Endpoint::Linked, Action::RetryRenewalInbox(pin, duration, until)) => {
                let state = self.retry_request(pin, duration, Some(until))?;
                self.seal_request(&state)?
            }
            (Endpoint::Linked, Action::RenewQueuedInbox(pin, duration, after)) => {
                self.request(saved, pin, duration, Some(after))?
            }
            (Endpoint::Peer(peer, _), Action::ReplaceInbox(wire, pin, duration)) => {
                self.accept(peer, saved, wire, pin, duration, false)?
            }
            (Endpoint::Peer(peer, _), Action::DeliverInbox(wire, pin, duration)) => {
                self.accept(peer, saved, wire, pin, duration, true)?
            }
            (Endpoint::Peer(peer, _), Action::AcceptMissedSetup(pin, duration, until)) => {
                if saved.is_some() {
                    return Err(invalid());
                }
                let wire = self.initial_approval(Some(until))?;
                // Require a signed successor even though the predecessor
                // was never accepted here. A new-inbox approval cannot match.
                self.accept(peer, None, &wire, pin, duration, true)?
            }
            (
                Endpoint::Peer(peer, _),
                Action::AcceptReceivedInbox(pin, duration, reviewed_until),
            ) => {
                let (_, state) = saved.ok_or_else(invalid)?;
                if !has_table(self.conn, "device_inbox_approvals")? {
                    return Err(invalid());
                }
                let wire: Vec<u8> = self.conn.query_row(
                    "SELECT wire FROM device_inbox_approvals WHERE grant_id=?1 AND received<=?2
                     AND (?3 IS NULL OR issued=?3)",
                    params![
                        blake3::hash(&state.grant).as_bytes(),
                        self.clock()?,
                        reviewed_issue(reviewed_until)?
                    ],
                    |r| r.get(0),
                )?;
                self.accept(peer, saved, &wire, pin, duration, true)?
            }
            (Endpoint::Linked, Action::FinishInbox(wire, pin)) => self.finish(saved, wire, pin)?,
            (Endpoint::Linked, Action::CancelInbox(pin)) => {
                let (window, _, _) = self.draft(pin)?;
                // An approval already handed off can still be accepted until
                // the setup deadline. Never discard its keys during that race.
                if fresh(window.issued, self.now).is_ok() {
                    return Err(invalid());
                }
                forget(self.conn, &self.contact.to_wbg0_string(), &self.device)?;
                Outcome::Accepted
            }
            _ => return Ok(None),
        };
        self.observe()?;
        Ok(Some(result))
    }

    fn draft(&self, pin: [u8; 32]) -> Result<(Window, Session, Option<[u8; 32]>)> {
        if !self.pending()? {
            return Err(invalid());
        }
        let data = self.conn.query_row(
            "SELECT draft FROM linked_inbox_renewals WHERE contact=?1 AND device=?2 AND deadline>?3",
            params![self.contact.to_wbg0_string(),self.device,self.clock()?],
            |r|r.get::<_,Vec<u8>>(0).map(Zeroizing::new))?;
        let (state, review) = match decode_wbg0_cbor::<ReviewedRenewal>(&data) {
            Ok(saved) => (saved.successor, Some(saved.queue_after)),
            Err(_) => (decode_wbg0_cbor(&data).map_err(|_| invalid())?, None),
        };
        current(&state, pin, None)?;
        let link = confirmed(self.conn)?;
        let offer = parse_request(&state.request, link.account, self.contact, &self.device)?;
        let window = Window {
            issued: offer.issued,
            duration: offer.duration,
        };
        window.check(self.now)?;
        if offer.replaces.is_none() {
            return Err(invalid());
        }
        Ok((window, state, review))
    }

    // A reviewed retry must never fall through to creating a new successor.
    fn retry_request(
        &self,
        pin: [u8; 32],
        duration: InboxDuration,
        until: Option<u64>,
    ) -> Result<Session> {
        let (window, draft, _) = self.draft(pin)?;
        fresh(window.issued, self.now)?;
        if duration != window.duration
            || until
                .is_some_and(|end| window.issued.checked_add(super::LIFETIME_SECONDS) != Some(end))
        {
            return Err(invalid());
        }
        draft.check_request_list(self.conn, &self.device)?;
        Ok(draft)
    }

    pub(super) fn prepare_request(
        &self,
        saved: Option<&(Window, Session)>,
        pin: [u8; 32],
        duration: InboxDuration,
        review: Option<[u8; 32]>,
    ) -> Result<Session> {
        let state = if self.pending()? {
            if review.is_some() {
                return Err(invalid());
            }
            self.retry_request(pin, duration, None)?
        } else {
            let (old, active) = saved.ok_or_else(invalid)?;
            current(active, pin, review)?;
            if self.now <= old.issued {
                return Err(invalid());
            }
            let prior = *blake3::hash(&active.request).as_bytes();
            let draft = Session::request(
                self.conn,
                self.contact,
                self.now,
                Action::RenewInbox(pin, duration),
                Some(prior),
            )?;
            let (draft, data) = if let Some(queue_after) = review {
                let local = ReviewedRenewal {
                    successor: draft,
                    queue_after,
                };
                let data = encode_wbg0_cbor(&local).map_err(|_| invalid())?;
                (local.successor, Zeroizing::new(data))
            } else {
                let data = encode_wbg0_cbor(&draft).map_err(|_| invalid())?;
                (draft, Zeroizing::new(data))
            };
            let deadline = self
                .clock()?
                .checked_add(duration.sql_seconds()?)
                .ok_or_else(invalid)?;
            self.conn.execute_batch("CREATE TABLE IF NOT EXISTS linked_inbox_renewals(
                contact TEXT NOT NULL, device BLOB NOT NULL, deadline INTEGER NOT NULL, draft BLOB NOT NULL,
                PRIMARY KEY(contact,device),
                FOREIGN KEY(contact,device) REFERENCES linked_text_sessions(contact,device) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS linked_inbox_renewal_setup(
                contact TEXT NOT NULL, device BLOB NOT NULL, duration BLOB NOT NULL, reply_checkpoint BLOB,
                PRIMARY KEY(contact,device),
                FOREIGN KEY(contact,device) REFERENCES linked_inbox_renewals(contact,device) ON DELETE CASCADE
            );")?;
            self.conn.execute(
                "INSERT INTO linked_inbox_renewals VALUES (?1,?2,?3,?4)",
                params![
                    self.contact.to_wbg0_string(),
                    self.device,
                    deadline,
                    data.as_slice()
                ],
            )?;
            // Keep display hints separate from the secret draft. Retrying an
            // existing request must never move its original approval deadline.
            self.conn.execute(
                "INSERT INTO linked_inbox_renewal_setup VALUES (?1,?2,?3,?4)",
                params![
                    self.contact.to_wbg0_string(),
                    self.device,
                    encode_wbg0_cbor(&duration).map_err(|_| invalid())?,
                    draft.reply_checkpoint
                ],
            )?;
            // Remember only the association with an already saved history
            // shortcut. Forgetting or replacing either side breaks the link.
            // Reading the directory must never require opening a secret draft.
            if has_table(self.conn, "device_feed_routers")? {
                self.conn.execute_batch(
                    "CREATE TABLE IF NOT EXISTS linked_renewal_history(
                        contact TEXT NOT NULL REFERENCES device_feed_routers(contact) ON DELETE CASCADE,
                        device BLOB NOT NULL,
                        PRIMARY KEY(contact,device),
                        FOREIGN KEY(contact,device) REFERENCES linked_inbox_renewals(contact,device) ON DELETE CASCADE
                    );",
                )?;
                self.conn.execute(
                    "INSERT INTO linked_renewal_history(contact,device)
                     SELECT contact,?2 FROM device_feed_routers JOIN device_feed_local USING(contact)
                     WHERE contact=?1 AND relay=?3",
                    params![self.contact.to_wbg0_string(), self.device, pin],
                )?;
            }
            draft
        };
        Ok(state)
    }
}

impl<C: Handoff> Context<'_, C> {
    fn request(
        &self,
        saved: Option<&(Window, Session)>,
        pin: [u8; 32],
        duration: InboxDuration,
        review: Option<[u8; 32]>,
    ) -> Result<Outcome> {
        let state = self.prepare_request(saved, pin, duration, review)?;
        self.seal_request(&state)
    }

    fn seal_request(&self, state: &Session) -> Result<Outcome> {
        Ok(Outcome::Sealed(self.codec.seal(
            &confirmed(self.conn)?.owner_route,
            &state.request,
        )?))
    }

    // Check the signatures and exact predecessor both at delivery and when
    // consent is given. A private code can also re-export a lost confirmation.
    fn approval(
        &self,
        peer: &IdentityKeyPair,
        saved: Option<&(Window, Session)>,
        wire: &[u8],
    ) -> Result<(Zeroizing<Vec<u8>>, super::Offer)> {
        let id = self.contact.to_wbg0_string();
        let (_, owner) = verified_contact(self.conn, &peer.account_id().to_wbg0_string(), &id)?;
        let grant = self.codec.open(peer, wire)?;
        let request = signed_body(&grant, GRANT, &owner.ed25519_pk)?;
        let offer = parse_request(request, self.contact, peer.account_id(), &self.device)?;
        let prior = offer.replaces.ok_or_else(invalid)?;
        let pin = offer.live.as_ref().ok_or_else(invalid)?.relay;
        if let Some((previous, state)) = saved
            && state.grant != *grant
        {
            current(state, pin, None)?;
            let predecessor = signed_body(&state.grant, GRANT, &owner.ed25519_pk)?;
            if previous.issued >= offer.issued || blake3::hash(predecessor).as_bytes() != &prior {
                return Err(invalid());
            }
        }
        Ok((grant, offer))
    }

    // There is no grant yet to attach a first approval to. Store only its
    // sealed wire bytes, bounded by the device limit per verified contact.
    fn stage_first(
        &self,
        peer: &IdentityKeyPair,
        wire: &[u8],
        pins: &[[u8; 32]],
        kind: InboxProposal,
    ) -> Result<()> {
        let id = self.contact.to_wbg0_string();
        let (_, owner) = verified_contact(self.conn, &peer.account_id().to_wbg0_string(), &id)?;
        let grant = self.codec.open(peer, wire)?;
        let request = signed_body(&grant, GRANT, &owner.ed25519_pk)?;
        let offer = parse_request(request, self.contact, peer.account_id(), &self.device)?;
        fresh(offer.issued, self.now)?;
        if offer.replaces.is_some() != (kind == InboxProposal::Renewal)
            || !offer
                .live
                .as_ref()
                .is_some_and(|o| o.inbox && o.save && pins.contains(&o.relay))
        {
            return Err(invalid());
        }
        self.conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS device_inbox_initial(
                contact TEXT NOT NULL REFERENCES contacts(contact_id) ON DELETE CASCADE,
                device BLOB NOT NULL, issued INTEGER NOT NULL, received INTEGER NOT NULL,
                wire BLOB NOT NULL, PRIMARY KEY(contact,device)
            );
            CREATE TRIGGER IF NOT EXISTS initial_ban AFTER INSERT ON linked_text_revocations
            BEGIN DELETE FROM device_inbox_initial WHERE contact=NEW.contact AND device=NEW.device; END;
            CREATE TRIGGER IF NOT EXISTS initial_block AFTER INSERT ON blocked_dm_contacts
            BEGIN DELETE FROM device_inbox_initial WHERE contact=NEW.contact_id; END;
            CREATE TRIGGER IF NOT EXISTS initial_remove AFTER INSERT ON removed_dm_contacts
            BEGIN DELETE FROM device_inbox_initial WHERE contact=NEW.contact_id; END;
            CREATE TRIGGER IF NOT EXISTS initial_timer AFTER INSERT ON dm_retention
            BEGIN DELETE FROM device_inbox_initial WHERE contact=NEW.contact_id; END;
            CREATE TRIGGER IF NOT EXISTS initial_unverify AFTER UPDATE ON contacts
            WHEN NEW.verified=0 OR OLD.descriptor_cbor <> NEW.descriptor_cbor
            BEGIN DELETE FROM device_inbox_initial WHERE contact=OLD.contact_id; END;",
        )?;
        expire(self.conn, self.clock()?)?;
        let others: i64 = self.conn.query_row(
            "SELECT count(*) FROM device_inbox_initial WHERE contact=?1 AND device<>?2",
            params![id, self.device],
            |row| row.get(0),
        )?;
        if others >= i64::from(super::super::MAX_LINKS) {
            return Err(invalid());
        }
        self.conn.execute(
            "INSERT INTO device_inbox_initial VALUES (?1,?2,?3,?4,?5)
             ON CONFLICT(contact,device) DO UPDATE SET issued=excluded.issued,received=excluded.received,wire=excluded.wire
             WHERE excluded.issued>issued AND excluded.received>=received",
            params![id, self.device, i64::try_from(offer.issued).map_err(|_|invalid())?, self.clock()?, wire],
        )?;
        Ok(())
    }

    pub(super) fn initial_approval(
        &self,
        reviewed_until: Option<u64>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        if !has_table(self.conn, "device_inbox_initial")? {
            return Err(invalid());
        }
        Ok(Zeroizing::new(self.conn.query_row(
            "SELECT wire FROM device_inbox_initial WHERE contact=?1 AND device=?2 AND received<=?3
             AND (?4 IS NULL OR issued=?4)",
            params![
                self.contact.to_wbg0_string(),
                self.device,
                self.clock()?,
                reviewed_issue(reviewed_until)?
            ],
            |row| row.get(0),
        )?))
    }

    pub(super) fn forget_initial(&self) -> Result<()> {
        if has_table(self.conn, "device_inbox_initial")? {
            self.conn.execute(
                "DELETE FROM device_inbox_initial WHERE contact=?1 AND device=?2",
                params![self.contact.to_wbg0_string(), self.device],
            )?;
        }
        Ok(())
    }

    /// Receiving a routed approval never changes keys or starts delivery.
    /// With an active grant, require its exact predecessor and keep the
    /// proposal attached to it. Otherwise use the bounded first-approval
    /// store and require a separate decision before starting delivery.
    pub(super) fn stage_approval(
        &self,
        peer: &IdentityKeyPair,
        wire: &[u8],
        pins: &[[u8; 32]],
        kind: InboxProposal,
    ) -> Result<()> {
        if pins.is_empty() || wire.len() > 8192 {
            return Err(invalid());
        }
        super::setup(self.conn)?;
        let id = self.contact.to_wbg0_string();
        super::session_device(self.db, self.conn, Endpoint::Peer(peer, self.device), &id)?;
        let Some(saved) = super::load_session(self.conn, &id, &self.device, self.now)? else {
            return self.stage_first(peer, wire, pins, kind);
        };
        if kind != InboxProposal::Renewal || !has_table(self.conn, "device_inbox_grants")? {
            return Err(invalid());
        }
        let (grant, offer) = self.approval(peer, Some(&saved), wire)?;
        fresh(offer.issued, self.now)?;
        if saved.1.grant == *grant
            || !pins.contains(&offer.live.as_ref().ok_or_else(invalid)?.relay)
        {
            return Err(invalid());
        }
        self.conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS device_inbox_approvals(
                grant_id BLOB PRIMARY KEY REFERENCES device_inbox_grants(grant_id) ON DELETE CASCADE,
                issued INTEGER NOT NULL, received INTEGER NOT NULL, wire BLOB NOT NULL
            );",
        )?;
        self.conn.execute(
            "INSERT INTO device_inbox_approvals VALUES (?1,?2,?3,?4)
             ON CONFLICT(grant_id) DO UPDATE SET issued=excluded.issued,received=excluded.received,wire=excluded.wire
             WHERE excluded.issued>issued AND excluded.received>=received",
            params![blake3::hash(&saved.1.grant).as_bytes(),
                i64::try_from(offer.issued).map_err(|_|invalid())?, self.clock()?, wire],
        )?;
        self.observe()
    }

    fn accept(
        &self,
        peer: &IdentityKeyPair,
        saved: Option<&(Window, Session)>,
        wire: &[u8],
        pin: [u8; 32],
        duration: InboxDuration,
        deliver: bool,
    ) -> Result<Outcome> {
        let id = self.contact.to_wbg0_string();
        let (grant, offer) = self.approval(peer, saved, wire)?;
        let window = Window {
            issued: offer.issued,
            duration: offer.duration,
        };
        window.check(self.now)?;
        if duration != offer.duration || offer.live.as_ref().map(|l| l.relay) != Some(pin) {
            return Err(invalid());
        }
        // Re-exporting a lost confirmation never resets the ratchet or queue.
        if saved.is_none_or(|(_, state)| state.grant != *grant) {
            fresh(offer.issued, self.now)?;
            if let Some((_, state)) = saved
                && self.conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM device_inbox_queue WHERE grant_id=?1)",
                    [blake3::hash(&state.grant).as_bytes()],
                    |r| r.get::<_, bool>(0),
                )?
            {
                return Err(invalid());
            }
            // With no prior acceptance (or after its expiry), this is the
            // first active grant. The same fresh three-way consent applies.
            let state = Session::accept(peer, &offer, &grant)?;
            self.forget_initial()?;
            inbox::register(self.conn, &id, &self.device, &state, offer.issued, self.now)?;
            store_session(
                self.conn,
                &id,
                &self.device,
                window,
                &state,
                self.clock()?,
                true,
            )?;
            self.db.rotate_peer_permission(self.conn)?;
        }
        let proof = owner_proof(peer, PREFIX, ACCEPTED, blake3::hash(&grant).as_bytes());
        let body = encode_wbg0_cbor(&(grant.as_slice(), proof)).map_err(|_| invalid())?;
        let sealed = self.codec.seal(&offer.bundle.identity.x25519_pk, &body)?;
        if deliver {
            // The grant fixes both the destination and the router. Keep the
            // manual code usable if delivery is missed. Re-exporting never
            // extends the grant or disturbs a queued text.
            self.conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS device_inbox_confirmations(
                    grant_id BLOB PRIMARY KEY REFERENCES device_inbox_grants(grant_id) ON DELETE CASCADE,
                    wire BLOB NOT NULL, deadline INTEGER NOT NULL, retry INTEGER NOT NULL DEFAULT 0
                );",
            )?;
            self.conn.execute(
                "INSERT OR REPLACE INTO device_inbox_confirmations(grant_id,wire,deadline)
                 VALUES (?1,?2,?3)",
                params![
                    blake3::hash(&grant).as_bytes(),
                    sealed,
                    self.clock()?.checked_add(60).ok_or_else(invalid)?
                ],
            )?;
        }
        Ok(Outcome::Sealed(sealed))
    }

    fn finish(
        &self,
        saved: Option<&(Window, Session)>,
        wire: &[u8],
        pin: [u8; 32],
    ) -> Result<Outcome> {
        let (window, mut draft, review) = self.draft(pin)?;
        let bytes = self.codec.open(&draft.identity()?, wire)?;
        let (grant, proof): (Vec<u8>, String) = decode_wbg0_cbor(&bytes).map_err(|_| invalid())?;
        let link = confirmed(self.conn)?;
        if signed_body(&grant, GRANT, &link.owner_key)? != draft.request
            || verify_owner(&proof, PREFIX, ACCEPTED, blake3::hash(&grant).as_bytes())?
                != self.contact
        {
            return Err(invalid());
        }
        // The successor never stores a backup of the queue. Expiring the
        // previous grant still erases its unsent replies, even mid-renewal.
        if let Some((_, active)) = saved {
            current(active, pin, review)?;
            let offer = parse_request(&draft.request, link.account, self.contact, &self.device)?;
            if offer.replaces != Some(*blake3::hash(&active.request).as_bytes()) {
                return Err(invalid());
            }
            if review.is_some() {
                draft
                    .live
                    .as_mut()
                    .ok_or_else(invalid)?
                    .keep_unsent(active.live.as_ref().ok_or_else(invalid)?)?;
            }
        }
        let id = self.contact.to_wbg0_string();
        inbox::begin(self.conn, &id)?;
        store_session(
            self.conn,
            &id,
            &self.device,
            window,
            &draft,
            self.clock()?,
            true,
        )?;
        forget(self.conn, &id, &self.device)?;
        Ok(Outcome::Accepted)
    }
}
