//! Original post authorship survives a new member reading a Space snapshot.
//! It never conveys a device route, membership grant or deletion authority.
use base64::{Engine as _, engine::general_purpose::STANDARD};
use wbg_crypto::{IdentityDescriptor, IdentityKeyPair};
use wbg_vault::{MessageRecord, MessageScopeKind, ReceiptState, VaultDb};
use zeroize::Zeroizing;

use crate::error::{DaemonError, Result};
use crate::service::encode_cbor_vec;
use crate::types::ChannelWirePayload;

const MAX_PROOF: usize = 16 * 1024;

fn invalid() -> DaemonError {
    DaemonError::InvalidInput("Invalid original Space post signature.".into())
}

// Fixed-order CBOR, including exact attachment and embed JSON as stored by
// the sender. An epoch change can rewrap the same signed post. Receipt state,
// routing and reactions belong to other participants and can change.
fn transcript(space: &str, rec: &MessageRecord) -> Result<Zeroizing<Vec<u8>>> {
    if rec.scope_kind != MessageScopeKind::Channel
        || rec.deleted
        || rec.edited_at_ms.is_some()
        || rec.created_at_ms > i64::MAX as u64
    {
        return Err(invalid());
    }
    Ok(Zeroizing::new(encode_cbor_vec(&(
        "wbg.v1.space-original",
        space,
        &rec.scope_id,
        &rec.message_id,
        &rec.sender_id,
        &rec.sender_alias,
        &rec.thread_root_id,
        &rec.reply_to_id,
        rec.created_at_ms,
        &rec.body,
        &rec.attachments_json,
        &rec.embed_json,
    ))?))
}

pub(crate) fn sign(
    identity: &IdentityKeyPair,
    space: &str,
    rec: &MessageRecord,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let signature = identity.sign(&transcript(space, rec)?);
    let mut proof = signature.to_vec();
    proof.extend_from_slice(&identity.descriptor().to_bytes()?);
    Ok((signature.to_vec(), proof))
}

fn verify(space: &str, rec: &MessageRecord, proof: &[u8]) -> Result<()> {
    if proof.len() > MAX_PROOF {
        return Err(invalid());
    }
    let (sig, descriptor) = proof.split_first_chunk::<64>().ok_or_else(invalid)?;
    let identity = IdentityDescriptor::from_bytes(descriptor).map_err(|_| invalid())?;
    if identity.account_id().to_wbg0_string() != rec.sender_id {
        return Err(invalid());
    }
    identity
        .verify_message(&transcript(space, rec)?, sig)
        .map_err(|_| invalid())
}

pub(crate) fn from_wire(
    wire: &ChannelWirePayload,
    receipt_state: ReceiptState,
) -> Result<MessageRecord> {
    Ok(MessageRecord {
        message_id: wire.message_id.clone(),
        scope_kind: MessageScopeKind::Channel,
        scope_id: wire.channel_id.clone(),
        thread_root_id: wire.thread_root_id.clone(),
        reply_to_id: wire.reply_to_id.clone(),
        sender_id: wire.sender_id.clone(),
        sender_alias: wire.sender_alias.clone(),
        body: wire.body.clone(),
        attachments_json: serde_json::to_string(&wire.attachments)?,
        embed_json: wire
            .embed
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?
            .unwrap_or_default(),
        receipt_state,
        deleted: false,
        created_at_ms: wire.created_at_ms,
        edited_at_ms: None,
    })
}

pub(crate) fn receive(
    wire: &mut ChannelWirePayload,
) -> Result<Option<(MessageRecord, Option<Vec<u8>>)>> {
    if wire.typing_only || wire.edit_target_id.is_some() {
        return if wire.post_sig.is_some() {
            Err(invalid())
        } else {
            Ok(None)
        };
    }
    crate::video::sanitize_video_choices(MessageScopeKind::Channel, &mut wire.attachments);
    let rec = from_wire(wire, ReceiptState::DeliveredToRecipient)?;
    let proof = if let Some(sig) = &wire.post_sig {
        if sig.len() != 64 || wire.sender_descriptor_bytes.len() > MAX_PROOF - 64 {
            return Err(invalid());
        }
        let mut proof = sig.clone();
        proof.extend_from_slice(&wire.sender_descriptor_bytes);
        verify(&wire.space_id, &rec, &proof)?;
        Some(proof)
    } else {
        None
    };
    Ok(Some((rec, proof)))
}

// Keep optional legacy history unconfirmed. Never convert a failed
// verification into a successful unsigned import.
pub(crate) fn history(
    space: &str,
    encoded: Option<&str>,
    rec: &MessageRecord,
) -> Result<Option<Vec<u8>>> {
    if rec.deleted {
        return Ok(None);
    }
    let Some(encoded) = encoded else {
        return Ok(None);
    };
    if encoded.len() > MAX_PROOF.div_ceil(3) * 4 || rec.edited_at_ms.is_some() {
        return Err(invalid());
    }
    let proof = STANDARD.decode(encoded).map_err(|_| invalid())?;
    verify(space, rec, &proof)?;
    Ok(Some(proof))
}

pub(crate) fn saved(vault: &VaultDb, space: &str, rec: &MessageRecord) -> Result<Option<Vec<u8>>> {
    if rec.deleted || rec.edited_at_ms.is_some() {
        return Ok(None);
    }
    Ok(vault
        .channel_post_proof(&rec.message_id)?
        .filter(|proof| verify(space, rec, proof).is_ok()))
}

pub(crate) fn verified(vault: &VaultDb, rec: &MessageRecord) -> Result<bool> {
    let Some(proof) = vault.channel_post_proof(&rec.message_id)? else {
        return Ok(false);
    };
    Ok(vault
        .get_channel(&rec.scope_id)?
        .is_some_and(|ch| verify(&ch.space_id, rec, &proof).is_ok()))
}

#[test]
fn original_post_proof_covers_scope_content_and_author_but_not_receipts() {
    let author = IdentityKeyPair::generate().unwrap();
    let mut post = MessageRecord {
        message_id: "post-a".into(),
        scope_kind: MessageScopeKind::Channel,
        scope_id: "channel-a".into(),
        thread_root_id: None,
        reply_to_id: Some("post-b".into()),
        sender_id: author.descriptor().account_id().to_wbg0_string(),
        sender_alias: "Sender".into(),
        body: "Original".into(),
        attachments_json: "[]".into(),
        embed_json: String::new(),
        receipt_state: ReceiptState::QueuedLocal,
        deleted: false,
        created_at_ms: 42,
        edited_at_ms: None,
    };
    let (_, proof) = sign(&author, "space", &post).unwrap();
    post.receipt_state = ReceiptState::DeliveredToRecipient;
    verify("space", &post, &proof).unwrap();
    assert!(verify("other-space", &post, &proof).is_err());
    assert!(verify("space", &post, &proof[..64]).is_err());
    for field in [
        "scope",
        "alias",
        "body",
        "id",
        "time",
        "attachments",
        "preview",
        "thread",
        "reply",
        "edit",
        "delete",
        "sender",
    ] {
        let mut changed = post.clone();
        match field {
            "scope" => changed.scope_id.push('2'),
            "alias" => changed.sender_alias.push('2'),
            "body" => changed.body.push('2'),
            "id" => changed.message_id.push('2'),
            "time" => changed.created_at_ms += 1,
            "attachments" => changed.attachments_json = "[{}]".into(),
            "preview" => changed.embed_json = "{}".into(),
            "thread" => changed.thread_root_id = Some("other".into()),
            "reply" => changed.reply_to_id = None,
            "edit" => changed.edited_at_ms = Some(43),
            "delete" => changed.deleted = true,
            _ => changed.sender_id = "someone-else".into(),
        }
        assert!(verify("space", &changed, &proof).is_err(), "{field}");
    }
}
