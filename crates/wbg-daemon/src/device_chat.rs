//! Offline development preview for the private phone gateway and Linux terminal.
#[cfg(target_os = "linux")]
use crate::config;
use crate::{error::Result, service::unix_ms};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
#[cfg(target_os = "linux")]
use std::path::Path;
use wbg_crypto::{AccountId, IdentityKeyPair};
use wbg_overlay::SealedEnvelope;
use wbg_vault::{
    VaultDb, VaultError,
    vault::device_link::chat::{Action, Endpoint, Handoff, InboxDuration, Outcome},
};
use zeroize::Zeroizing;

pub(crate) struct Envelopes;

const CODE_PREFIX: &str = "WBG-DEVICE-TEXT-1:";

/// The largest supported single encrypted transfer, including the prefix.
pub const CODE_LIMIT: usize = CODE_PREFIX.len() + (65536_usize * 8).div_ceil(6);

/// Encode a bounded envelope for private transfer to another device.
///
/// # Errors
/// Refuses oversized packets.
pub fn to_code(envelope: &SealedEnvelope) -> Result<String> {
    if envelope.bucket_size() > 65536 {
        return Err(invalid().into());
    }
    Ok(format!(
        "{CODE_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(envelope.as_wire_bytes())
    ))
}

/// Render the same offline camera frames as Android, from a sealed folder.
/// The operator chooses the receiving form. The vault verifies the packet.
#[cfg(target_os = "linux")]
pub fn offline_camera_frames(envelope: &SealedEnvelope, kind: &str) -> Option<Vec<Vec<String>>> {
    let label = match kind {
        "request" => "REQUEST",
        "approval" => "APPROVAL",
        "text" => "TEXT",
        _ => return None,
    };
    crate::service::offline_qrs(&to_code(envelope).ok()?, label)
}

/// Decode one complete, canonical code without invoking any message handler.
///
/// # Errors
/// Refuses unrelated formats, malformed envelopes and surplus bytes.
pub fn from_code(code: &str) -> Result<SealedEnvelope> {
    if code.len() > CODE_LIMIT {
        return Err(invalid().into());
    }
    let encoded = code.strip_prefix(CODE_PREFIX).ok_or_else(invalid)?;
    let wire = URL_SAFE_NO_PAD.decode(encoded).map_err(|_| invalid())?;
    Ok(SealedEnvelope::from_wire_bytes(wire).map_err(|_| invalid())?)
}

fn invalid() -> VaultError {
    VaultError::InvalidInput("invalid offline device exchange".into())
}

impl Handoff for Envelopes {
    fn sync_task(&self, contact: &str, wire: Vec<u8>) -> wbg_vault::Result<Vec<u8>> {
        let packet = SealedEnvelope::from_wire_bytes(wire).map_err(|_| invalid())?;
        if packet.bucket_size() > 65536 {
            return Err(invalid());
        }
        crate::service::encode_cbor_vec(&crate::types::OutboxJournalTask::RoutePush {
            route_bytes: vec![],
            peer_id: Some(contact.to_owned()),
            message: wbg_overlay::AppMessage::DeviceSync {
                payload: packet.into_wire_bytes(),
            },
            tunnel_only: true,
        })
        .map_err(|_| invalid())
    }
    fn seal(&self, recipient: &[u8; 32], payload: &[u8]) -> wbg_vault::Result<Vec<u8>> {
        let sealed = SealedEnvelope::seal_to_x25519(recipient, payload).map_err(|_| invalid())?;
        if sealed.bucket_size() > 65536 {
            return Err(invalid());
        }
        Ok(sealed.into_wire_bytes())
    }
    fn open(
        &self,
        identity: &IdentityKeyPair,
        wire: &[u8],
    ) -> wbg_vault::Result<Zeroizing<Vec<u8>>> {
        if wire.len() > 65536 {
            return Err(invalid());
        }
        let sealed = SealedEnvelope::from_wire_bytes(wire.to_vec()).map_err(|_| invalid())?;
        sealed
            .open_for_identity(identity)
            .map(Zeroizing::new)
            .map_err(|_| invalid())
    }
}

/// Explicitly selected local role. Only the original can issue a grant.
#[derive(Clone, Copy)]
pub enum Command<'a> {
    /// Linked store and verified contact's account ID.
    Linked(Action<'a>),
    /// Owner approves a specific device for that verified contact.
    Approve([u8; 32], &'a [u8]),
    /// Owner approves the selected device, contact and live relay pin.
    ApproveLive([u8; 32], &'a [u8], [u8; 32]),
    /// Approve persisted conversation copies for this device and contact.
    ApproveSync([u8; 32], &'a [u8], [u8; 32]),
    /// Allow copies of new ordinary texts from one verified contact.
    ApproveInbox([u8; 32], &'a [u8], [u8; 32], InboxDuration),
    /// Peer selects a linked device under the verified owner account.
    Peer([u8; 32], Action<'a>),
    /// Peer records the original's permanent revocation of that device.
    Revoke([u8; 32], &'a str),
}

/// Run one private, stopped-profile handoff. Never open a new chat vault.
///
/// # Errors
/// Refuses live or restricted account profiles, invalid credentials, missing
/// approvals, expired exchanges, unverified peers and malformed handoffs.
#[cfg(target_os = "linux")]
pub fn run(dir: &Path, pass: &[u8], contact: AccountId, command: Command<'_>) -> Result<Outcome> {
    if let Command::Linked(action) = command {
        let db = config::open_device_link(&dir.join("device-link"), pass)?;
        return Ok(db.device_text(
            Endpoint::Linked,
            contact,
            action,
            unix_ms() / 1000,
            &Envelopes,
        )?);
    }
    config::with_personal_device_vault(dir, pass, |db, identity| {
        account_action(db, identity, contact, command)
    })
}

pub(crate) fn account_action(
    db: &VaultDb,
    identity: &IdentityKeyPair,
    contact: AccountId,
    command: Command<'_>,
) -> Result<Outcome> {
    let now = || unix_ms() / 1000;
    Ok(match command {
        Command::ApproveInbox(key, request, relay, duration) => {
            Outcome::Sealed(db.authorize_inbox_text(
                identity,
                &key,
                contact,
                (request, relay, duration),
                now(),
                &Envelopes,
            )?)
        }
        Command::ApproveSync(key, request, relay) => Outcome::Sealed(db.authorize_synced_text(
            identity,
            &key,
            contact,
            (request, relay),
            now(),
            &Envelopes,
        )?),
        Command::ApproveLive(key, request, relay) => Outcome::Sealed(db.authorize_text_request(
            identity,
            &key,
            contact,
            (request, Some(relay)),
            now(),
            &Envelopes,
        )?),
        Command::Approve(key, request) => Outcome::Sealed(db.authorize_device_text(
            identity,
            &key,
            contact,
            request,
            now(),
            &Envelopes,
        )?),
        Command::Peer(key, action) => db.device_text(
            Endpoint::Peer(identity, key),
            contact,
            action,
            now(),
            &Envelopes,
        )?,
        Command::Revoke(key, notice) => {
            db.revoke_peer_device_text(identity, contact, &key, notice)?;
            Outcome::Revoked
        }
        Command::Linked(_) => return Err(invalid().into()),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::device_history::tests::{conversation_with, linked};
    use wbg_vault::{LocalAccountRecord, VaultDb};

    pub(crate) fn vault(path: &Path, identity: &IdentityKeyPair) -> VaultDb {
        let db = VaultDb::create_new(path, b"fixture").unwrap();
        db.put_local_account(&LocalAccountRecord {
            account_id: identity.account_id().to_wbg0_string(),
            alias: "test".into(),
            identity_seed_or_keys_blob: identity.to_secret_bytes().to_vec(),
            route_secret_blob: vec![],
            local_seq_floor: 0,
            created_at_ms: 1,
        })
        .unwrap();
        db
    }

    pub(crate) fn primary_pair(
        owner: &VaultDb,
        alice: &IdentityKeyPair,
        peer: &VaultDb,
        bob: &IdentityKeyPair,
    ) {
        use wbg_crypto::{
            DoubleRatchetSession, PreKeyBundle, SignedPreKeyPair, X3dhRecipientKeys, x3dh_initiate,
            x3dh_respond,
        };
        let a = alice.account_id();
        let b = bob.account_id();
        let key = SignedPreKeyPair::generate(bob, 1).unwrap();
        let bundle = PreKeyBundle::new(bob.descriptor(), &key, None);
        let (root, header) = x3dh_initiate(alice, &bundle).unwrap();
        let other = x3dh_respond(
            &X3dhRecipientKeys {
                identity: bob,
                signed_prekey: &key,
                one_time_prekey: None,
            },
            &alice.descriptor(),
            &header,
        )
        .unwrap();
        let mut outgoing =
            DoubleRatchetSession::new_initiator_for_pair(&root, key.public_bytes(), a, b).unwrap();
        let mut incoming = DoubleRatchetSession::new_responder_for_pair(&other, &key, b, a);
        let prime = outgoing.encrypt(b"prime").unwrap();
        assert!(incoming.decrypt(&prime).unwrap() == b"prime");
        for (db, contact, session) in [(owner, b, outgoing), (peer, a, incoming)] {
            db.put_dm_session(&wbg_vault::DmSessionRecord {
                contact_id: contact.to_wbg0_string(),
                ratchet_state_bytes: session.to_bytes().unwrap(),
                updated_at_ms: 2,
            })
            .unwrap();
        }
    }

    fn sealed(outcome: Outcome) -> Vec<u8> {
        let Outcome::Sealed(bytes) = outcome else {
            panic!()
        };
        bytes
    }

    fn received(outcome: Outcome, text: &str) {
        let Outcome::Messages(messages) = outcome else {
            panic!()
        };
        assert!(messages.len() == 1 && !messages[0].outgoing && messages[0].body == text);
    }

    #[test]
    fn device_chat_independent_offline_sessions_and_revocation() {
        let original = tempfile::tempdir().unwrap();
        let remote = tempfile::tempdir().unwrap();
        let mobile = tempfile::tempdir().unwrap();
        let tablet = tempfile::tempdir().unwrap();
        let alice = IdentityKeyPair::generate().unwrap();
        let bob = IdentityKeyPair::generate().unwrap();
        let owner = vault(original.path(), &alice);
        let peer = vault(remote.path(), &bob);
        let a = alice.account_id();
        let b = bob.account_id();
        let a_id = conversation_with(&peer, &bob, &alice);
        let b_id = conversation_with(&owner, &alice, &bob);
        primary_pair(&owner, &alice, &peer, &bob);
        let primary = peer.get_dm_session(&a_id).unwrap().unwrap();
        let (phone, device) = linked(&owner, &alice, mobile.path());
        let (other, second) = linked(&owner, &alice, tablet.path());
        let now = unix_ms() / 1000;
        let request = sealed(
            phone
                .device_text(Endpoint::Linked, b, Action::Request, now, &Envelopes)
                .unwrap(),
        );
        assert!(
            phone
                .device_text(Endpoint::Linked, b, Action::Send("early"), now, &Envelopes)
                .is_err()
        );
        assert!(
            owner
                .authorize_device_text(&alice, &second, b, &request, now, &Envelopes)
                .is_err()
        );
        owner.set_contact_verified(&b_id, false, 2).unwrap();
        assert!(
            owner
                .authorize_device_text(&alice, &device, b, &request, now, &Envelopes)
                .is_err()
        );
        owner.set_contact_verified(&b_id, true, 3).unwrap();
        let grant = owner
            .authorize_device_text(&alice, &device, b, &request, now, &Envelopes)
            .unwrap();
        let other_request = sealed(
            other
                .device_text(Endpoint::Linked, b, Action::Request, now, &Envelopes)
                .unwrap(),
        );
        let other_grant = owner
            .authorize_device_text(&alice, &second, b, &other_request, now, &Envelopes)
            .unwrap();
        drop(owner);
        let remote_action =
            |key, action| peer.device_text(Endpoint::Peer(&bob, key), a, action, now, &Envelopes);
        assert!(remote_action(second, Action::Accept(&grant)).is_err());
        remote_action(device, Action::Accept(&grant)).unwrap();
        remote_action(second, Action::Accept(&other_grant)).unwrap();
        assert!(remote_action(device, Action::Accept(&grant)).is_err());
        let first = sealed(remote_action(device, Action::Send("first fixture")).unwrap());
        let next = sealed(remote_action(device, Action::Send("second fixture")).unwrap());
        assert!(sealed(remote_action(device, Action::Retry).unwrap()) == next);
        assert!(!next.windows(6).any(|w| w == b"second"));
        assert!(
            other
                .device_text(Endpoint::Linked, b, Action::Read(&first), now, &Envelopes)
                .is_err()
        );
        let mut corrupt = next.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        assert!(
            phone
                .device_text(Endpoint::Linked, b, Action::Read(&corrupt), now, &Envelopes)
                .is_err()
        );
        received(
            phone
                .device_text(Endpoint::Linked, b, Action::Read(&next), now, &Envelopes)
                .unwrap(),
            "second fixture",
        );
        drop(phone);
        let phone = VaultDb::open_existing(mobile.path(), b"separate fixture").unwrap();
        received(
            phone
                .device_text(Endpoint::Linked, b, Action::Read(&first), now, &Envelopes)
                .unwrap(),
            "first fixture",
        );
        assert!(
            phone
                .device_text(Endpoint::Linked, b, Action::Read(&next), now, &Envelopes)
                .is_err()
        );
        let reply = sealed(
            phone
                .device_text(
                    Endpoint::Linked,
                    b,
                    Action::Send("phone reply"),
                    now,
                    &Envelopes,
                )
                .unwrap(),
        );
        assert!(remote_action(second, Action::Read(&reply)).is_err());
        received(
            remote_action(device, Action::Read(&reply)).unwrap(),
            "phone reply",
        );
        assert!(peer.get_dm_session(&a_id).unwrap().unwrap() == primary);
        assert!(phone.get_local_account().unwrap().is_none());
        drop(peer);
        let peer = VaultDb::open_existing(remote.path(), b"fixture").unwrap();
        assert!(
            peer.device_text(
                Endpoint::Peer(&bob, device),
                a,
                Action::Read(&reply),
                now,
                &Envelopes
            )
            .is_err()
        );
        let owner = VaultDb::open_existing(original.path(), b"fixture").unwrap();
        let load = |db: &VaultDb, id: &str| {
            let record = db.get_dm_session(id).unwrap().unwrap();
            wbg_crypto::DoubleRatchetSession::from_bytes(&record.ratchet_state_bytes).unwrap()
        };
        let normal = load(&owner, &b_id)
            .encrypt(b"desktop after restart")
            .unwrap();
        assert!(load(&peer, &a_id).decrypt(&normal).unwrap() == b"desktop after restart");
        let notice = owner.revoke_device_link(&alice, &device).unwrap();
        assert!(
            owner
                .authorize_device_text(&alice, &device, b, &request, now, &Envelopes)
                .is_err()
        );
        assert!(
            peer.revoke_peer_device_text(&bob, a, &second, &notice)
                .is_err()
        );
        peer.revoke_peer_device_text(&bob, a, &device, &notice)
            .unwrap();
        phone.apply_device_revocation(&notice).unwrap();
        assert!(
            phone
                .device_text(Endpoint::Linked, b, Action::Retry, now, &Envelopes)
                .is_err()
        );
        assert!(
            peer.device_text(
                Endpoint::Peer(&bob, device),
                a,
                Action::Accept(&grant),
                now,
                &Envelopes
            )
            .is_err()
        );
        assert!(
            peer.device_text(
                Endpoint::Peer(&bob, device),
                a,
                Action::Send("late"),
                now,
                &Envelopes
            )
            .is_err()
        );
        let active = sealed(
            peer.device_text(
                Endpoint::Peer(&bob, second),
                a,
                Action::Send("still active"),
                now,
                &Envelopes,
            )
            .unwrap(),
        );
        received(
            other
                .device_text(Endpoint::Linked, b, Action::Read(&active), now, &Envelopes)
                .unwrap(),
            "still active",
        );
        assert!(
            other
                .device_text(
                    Endpoint::Linked,
                    b,
                    Action::Send("expired"),
                    now + 900,
                    &Envelopes
                )
                .is_err()
        );
        drop(other);
        let other = VaultDb::open_existing(tablet.path(), b"separate fixture").unwrap();
        assert!(
            other
                .device_text(Endpoint::Linked, b, Action::Show, now, &Envelopes)
                .is_err()
        );
        let renewed = sealed(
            other
                .device_text(Endpoint::Linked, b, Action::Request, now + 901, &Envelopes)
                .unwrap(),
        );
        assert!(
            owner
                .authorize_device_text(&alice, &second, b, &renewed, now + 901, &Envelopes)
                .is_ok()
        );
        assert!(
            other
                .device_text(
                    Endpoint::Linked,
                    b,
                    Action::Read(&active),
                    now + 901,
                    &Envelopes
                )
                .is_err()
        );
        peer.set_dm_blocked(&a_id, true).unwrap();
        peer.set_dm_blocked(&a_id, false).unwrap();
        assert!(
            peer.device_text(
                Endpoint::Peer(&bob, second),
                a,
                Action::Retry,
                now,
                &Envelopes
            )
            .is_err()
        );
        assert!(
            peer.device_text(
                Endpoint::Peer(&bob, second),
                a,
                Action::Accept(&other_grant),
                now,
                &Envelopes
            )
            .is_err()
        );
    }
}
