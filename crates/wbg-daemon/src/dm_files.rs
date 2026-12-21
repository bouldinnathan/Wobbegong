//! Owner-selected WBG0 handoff. The filesystem side only handles a sealed
//! envelope. Never dispatch a carrier-controlled frame as a general RPC.
use super::*;
use serde_json::Value;
use wbg_overlay::SealedEnvelope;

const DOMAIN: &[u8] = b"wbg.v0.offline-dm-file.v1\0";
const MAX_AGE_MS: u64 = 7 * 24 * 60 * 60 * 1000;
const CLOCK_SKEW_MS: u64 = 5 * 60 * 1000;
const MAX_TEXT: usize = 32 * 1024;

/// Check a locally generated DM ID before storing or displaying a file result.
#[must_use]
pub fn valid_offline_dm_id(id: &str) -> bool {
    let Some((seq, suffix)) = id.strip_prefix("dm-").and_then(|s| s.split_once('-')) else {
        return false;
    };
    (1..=20).contains(&seq.len())
        && seq.bytes().all(|b| b.is_ascii_digit())
        && suffix.len() == 8
        && suffix
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Export {
    consent: bool,
    message_id: String,
    receipt: bool,
    #[serde(default)]
    contact_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Import {
    consent: bool,
    contact_id: String,
    sealed: String,
}

fn invalid() -> DaemonError {
    DaemonError::InvalidInput("invalid or ineligible offline DM file".into())
}

fn duplicate() -> DaemonError {
    DaemonError::Conflict("DM file already applied or no longer pending".into())
}

fn eligible_time(created_at_ms: u64) -> bool {
    let now = unix_ms();
    created_at_ms <= now.saturating_add(CLOCK_SKEW_MS)
        && now.saturating_sub(created_at_ms) < MAX_AGE_MS
}

fn verified_peer(rt: &UnlockedRuntime, id: &str) -> Result<(ContactRecord, IdentityDescriptor)> {
    let contact = rt.authorized_dm_contact(id)?;
    let peer = IdentityDescriptor::from_bytes(&contact.descriptor_cbor)?;
    if !contact.verified
        || peer.account_id().to_wbg0_string() != id
        || rt.account_id_str == id
        || rt.vault.dm_removed(id)?
        || rt.vault.get_dm_session(id)?.is_none()
    {
        return Err(DaemonError::Forbidden(
            "verify this established DM contact first".into(),
        ));
    }
    Ok((contact, peer))
}

fn stored_text(rt: &UnlockedRuntime, id: &str) -> Result<MessageRecord> {
    if !valid_offline_dm_id(id) {
        return Err(invalid());
    }
    let record = rt.vault.get_message(id)?.ok_or_else(invalid)?;
    if record.scope_kind != MessageScopeKind::Dm
        || record.deleted
        || record.edited_at_ms.is_some()
        || record.reply_to_id.is_some()
        || !record.embed_json.is_empty()
        || record.attachments_json != "[]"
        || record.body.trim().is_empty()
        || record.body.len() > MAX_TEXT
        || !eligible_time(record.created_at_ms)
        || rt.vault.get_tombstone(id)?.is_some()
    {
        return Err(invalid());
    }
    Ok(record)
}

// The selected journal entry is authoritative. Never rebuild an old message
// from current plaintext, advance the sender ratchet, or expose journal bytes.
fn pending_text(
    rt: &UnlockedRuntime,
    record: &MessageRecord,
    peer: AccountId,
) -> Result<AppMessage> {
    if record.sender_id != rt.account_id_str
        || record.receipt_state.is_recipient_confirmed()
        || record.scope_id != peer.to_wbg0_string()
    {
        return Err(duplicate());
    }
    let entry = rt
        .vault
        .get_outbox_entry(&format!("dm:{}", record.message_id))?
        .ok_or_else(duplicate)?;
    let OutboxJournalTask::DmDelivery {
        msg_id,
        contact_id,
        message,
        tunnel_only,
    } = decode_cbor_slice(&entry.packet_bytes)?
    else {
        return Err(invalid());
    };
    if tunnel_only {
        return Err(DaemonError::RouterOnlyHold);
    }
    match &message {
        AppMessage::DmRatchetFrame {
            sender_id,
            recipient_id,
            msg_id: frame_id,
            payload,
        } if sender_id == &rt.account_id.to_bytes()
            && recipient_id == &peer.to_bytes()
            && *frame_id == msg_id
            && msg_id == record.message_id
            && entry.target_id == contact_id
            && contact_id == record.scope_id
            && !payload.starts_with(DIRECT_X3DH_MAGIC) =>
        {
            Ok(message)
        }
        _ => Err(invalid()),
    }
}

impl DaemonCore {
    fn permits_offline_handoff(&self, rt: &UnlockedRuntime) -> bool {
        self.network.offline()
            && !self.network.strict()
            && !self.overlay.mesh_restricted()
            && !rt.roster().managed()
    }

    pub(crate) async fn mobile_dm_codes_enabled(&self) -> bool {
        let guard = self.unlocked.lock().await;
        guard
            .as_ref()
            .is_some_and(|rt| self.permits_offline_handoff(rt))
    }

    pub(crate) async fn dm_file_request(
        &self,
        action: &str,
        body: &[u8],
        require_contact: bool,
    ) -> Result<Value> {
        if body.len() > 192 * 1024 {
            return Err(DaemonError::PayloadTooLarge);
        }
        let mut guard = self.unlocked.lock().await;
        let rt = guard.as_mut().ok_or(DaemonError::VaultLocked)?;
        if !self.permits_offline_handoff(rt) {
            return Err(DaemonError::Forbidden(
                "offline DM handoff is disabled".into(),
            ));
        }
        match action {
            "export" => {
                let request: Export = serde_json::from_slice(body)?;
                if require_contact && request.contact_id.is_none() {
                    return Err(invalid());
                }
                Self::export_dm_file(rt, request)
            }
            "import" => self.import_dm_file(rt, serde_json::from_slice(body)?),
            _ => Err(invalid()),
        }
    }

    fn export_dm_file(rt: &UnlockedRuntime, request: Export) -> Result<Value> {
        if !request.consent {
            return Err(DaemonError::ConsentRequired);
        }
        let record = stored_text(rt, &request.message_id)?;
        if request.contact_id.is_some_and(|id| id != record.scope_id) {
            return Err(invalid());
        }
        let (_, peer) = verified_peer(rt, &record.scope_id)?;
        let frame = if request.receipt {
            // Confirm delivery only. A handoff never discloses read state.
            if record.sender_id != record.scope_id || !record.receipt_state.is_recipient_confirmed()
            {
                return Err(invalid());
            }
            Self::dm_receipt_ack(
                &rt.vault,
                rt.account_id.to_bytes(),
                &record.scope_id,
                &request.message_id,
                2,
            )?
            .ok_or_else(invalid)?
        } else {
            if rt.vault.dm_handoff_cancelled(
                &record.message_id,
                None,
                &record.scope_id,
                unix_ms(),
            )? {
                return Err(invalid());
            }
            pending_text(rt, &record, peer.account_id())?
        };

        // Distinct from ordinary network traffic. Bind the recipient and the
        // exact already-encrypted frame or proof to this explicit export.
        let mut signed = Zeroizing::new(DOMAIN.to_vec());
        signed.extend_from_slice(&peer.account_id().to_bytes());
        signed.extend_from_slice(&encode_cbor_vec(&frame)?);
        let signature = rt.identity.sign(&signed);
        signed.extend_from_slice(&signature);
        let sealed =
            SealedEnvelope::seal_to_x25519(&peer.x25519_pk, &signed).map_err(|_| invalid())?;
        Ok(json!({"sealed": STANDARD.encode(sealed.as_wire_bytes())}))
    }

    fn import_dm_file(&self, rt: &mut UnlockedRuntime, request: Import) -> Result<Value> {
        if !request.consent {
            return Err(DaemonError::ConsentRequired);
        }
        let (contact, peer) = verified_peer(rt, &request.contact_id)?;
        let sender = peer.account_id().to_bytes();
        let envelope = SealedEnvelope::from_wire_bytes(
            STANDARD.decode(request.sealed).map_err(|_| invalid())?,
        )
        .map_err(|_| invalid())?;
        let opened = Zeroizing::new(
            envelope
                .open_for_identity(&rt.identity)
                .map_err(|_| invalid())?,
        );
        let (signed, signature) =
            opened.split_at(opened.len().checked_sub(64).ok_or_else(invalid)?);
        peer.verify_message(signed, signature.try_into().map_err(|_| invalid())?)
            .map_err(|_| invalid())?;
        let bytes = signed
            .strip_prefix(DOMAIN)
            .and_then(|b| b.strip_prefix(rt.account_id.to_bytes().as_slice()))
            .ok_or_else(invalid)?;
        let frame: AppMessage = decode_cbor_slice(bytes).map_err(|_| invalid())?;
        match frame {
            AppMessage::DmRatchetFrame {
                sender_id,
                recipient_id,
                msg_id,
                payload,
            } if sender_id == sender
                && recipient_id == rt.account_id.to_bytes()
                && valid_offline_dm_id(&msg_id)
                && !payload.starts_with(DIRECT_X3DH_MAGIC) =>
            {
                if rt.vault.get_message(&msg_id)?.is_some()
                    || rt.vault.get_tombstone(&msg_id)?.is_some()
                {
                    return Err(duplicate());
                }
                // Decrypt into a temporary ratchet. Reject non-chat payloads
                // before any persistent change, route refresh or network ACK.
                let (session, decoded) = Self::authenticate_established_dm(
                    rt,
                    &contact,
                    &sender,
                    &request.contact_id,
                    &msg_id,
                    &payload,
                )
                .map_err(|_| invalid())?;
                if !matches!(&decoded, DmWirePayload::Chat {
                    body, reply_to_id: None, attachments, embed: None,
                    receipt_key: Some(_), created_at_ms, ..
                } if attachments.is_empty() && !body.trim().is_empty() && body.len() <= MAX_TEXT
                    && eligible_time(*created_at_ms))
                {
                    return Err(invalid());
                }
                // The session lock covers this check and storage. An early edit
                // would make the imported message ineligible for a file receipt.
                if rt.vault.has_pending_dm_edit(
                    &request.contact_id,
                    &msg_id,
                    session.updated_at_ms,
                )? {
                    return Err(invalid());
                }
                let InboundDmOutcome::Chat { view, .. } =
                    Self::store_authenticated_dm_locked(rt, &contact, &session, decoded)?
                else {
                    return Err(invalid());
                };
                self.emit_event(
                    "dm_message",
                    json!({"contact_id": request.contact_id, "message": view}),
                );
                Ok(json!({"kind":"message", "message_id":msg_id}))
            }
            AppMessage::DmReceiptAck {
                sender_id,
                msg_id,
                state: 2,
                proof,
            } if sender_id == sender => {
                let record = stored_text(rt, &msg_id)?;
                pending_text(rt, &record, peer.account_id())?;
                let key = rt.vault.dm_receipt_key(&msg_id)?.ok_or_else(invalid)?;
                if !verify_dm_receipt_proof(
                    &key,
                    &sender,
                    &rt.account_id.to_bytes(),
                    &msg_id,
                    2,
                    &proof,
                ) {
                    return Err(invalid());
                }
                let state = rt
                    .vault
                    .commit_dm_receipt(&msg_id, ReceiptState::DeliveredToRecipient)?;
                let label = format_receipt_pascal(state);
                self.emit_event(
                    "dm_receipt",
                    json!({"message_id": msg_id, "state":label, "receipt_state":label}),
                );
                Ok(json!({"kind":"receipt", "message_id":msg_id}))
            }
            _ => Err(invalid()),
        }
    }
}
