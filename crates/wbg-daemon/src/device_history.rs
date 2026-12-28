//! Sealed, owner-selected text transfers. Never interpret an imported
//! envelope as a network frame, a route, a contact grant or a new session.

use crate::error::{DaemonError, Result};
use crate::service::unix_ms;
use wbg_crypto::IdentityKeyPair;
use wbg_overlay::SealedEnvelope;
use wbg_vault::vault::device_link::history::MixedSelection;
use wbg_vault::{VaultDb, VaultError, vault::device_link::history::LinkedUpdate};

fn invalid() -> VaultError {
    VaultError::InvalidInput("invalid linked device history envelope".into())
}

pub(crate) fn export(
    db: &VaultDb,
    owner: &IdentityKeyPair,
    device: &[u8; 32],
    request: &str,
    contacts: &[&str],
) -> Result<SealedEnvelope> {
    let wire =
        db.export_linked_history(owner, device, request, contacts, unix_ms() / 1000, seal)?;
    SealedEnvelope::from_wire_bytes(wire).map_err(|_| DaemonError::from(invalid()))
}

pub(crate) fn export_contacts(
    db: &VaultDb,
    owner: &IdentityKeyPair,
    device: &[u8; 32],
    request: &str,
    contacts: &[&str],
) -> Result<SealedEnvelope> {
    let wire =
        db.export_linked_contacts(owner, device, request, contacts, unix_ms() / 1000, seal)?;
    SealedEnvelope::from_wire_bytes(wire).map_err(|_| DaemonError::from(invalid()))
}

pub(crate) fn export_mixed(
    db: &VaultDb,
    owner: &IdentityKeyPair,
    device: &[u8; 32],
    request: &str,
    conversations: &[&str],
    names_only: &[&str],
) -> Result<SealedEnvelope> {
    let wire = db.export_linked_mixed(
        owner,
        device,
        request,
        MixedSelection {
            conversations,
            names_only,
        },
        unix_ms() / 1000,
        seal,
    )?;
    SealedEnvelope::from_wire_bytes(wire).map_err(|_| DaemonError::from(invalid()))
}

fn seal(recipient: &[u8; 32], signed: &[u8]) -> wbg_vault::Result<Vec<u8>> {
    SealedEnvelope::seal_to_x25519(recipient, signed)
        .map(SealedEnvelope::into_wire_bytes)
        .map_err(|_| invalid())
}

pub(crate) fn catch_up(
    db: &VaultDb,
    owner: &IdentityKeyPair,
    device: &[u8; 32],
    request: &str,
    contact: &str,
) -> Result<SealedEnvelope> {
    let wire = db.export_linked_catchup(owner, device, request, contact, unix_ms() / 1000, seal)?;
    SealedEnvelope::from_wire_bytes(wire).map_err(|_| DaemonError::from(invalid()))
}

/// Import a signed copy using the pending one-time request in this device store.
///
/// # Errors
/// Rejects malformed, unauthorized, expired or previously consumed transfers.
pub fn import(db: &VaultDb, envelope: &SealedEnvelope) -> Result<LinkedUpdate> {
    if envelope.bucket_size() > 65536 {
        return Err(invalid().into());
    }
    Ok(db.import_linked_history(unix_ms() / 1000, |secret| {
        envelope.open_with_x25519(secret).map_err(|_| invalid())
    })?)
}

pub(crate) struct DisplayedUpdate {
    pub(crate) update: LinkedUpdate,
    pub(crate) new_positions: Vec<usize>,
    pub(crate) other_device_positions: Vec<usize>,
}

/// The app shows the first selected chat immediately. A recent transfer
/// is only the owner's snapshot, which can predate locally delivered texts.
/// Only the displayed page clears local reminders. CLI transfer counts
/// and the other selected conversations stay independent of this read.
pub(crate) fn import_for_display(
    db: &VaultDb,
    envelope: &SealedEnvelope,
) -> Result<DisplayedUpdate> {
    let mut update = import(db, envelope)?;
    let (new_positions, other_device_positions) = if let Some(first) = update.histories.first_mut()
    {
        let page = db.open_saved_page(Some(&first.contact), Some(0))?;
        *first = page.history;
        (page.new_positions, page.other_device_positions)
    } else {
        (Vec::new(), Vec::new())
    };
    Ok(DisplayedUpdate {
        update,
        new_positions,
        other_device_positions,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use wbg_vault::vault::device_link::{LinkRequest, LinkState};
    use wbg_vault::{
        ContactRecord, DmSessionRecord, LocalAccountRecord, MessageRecord, MessageScopeKind,
        ReceiptState,
    };

    fn conversation(source: &VaultDb, owner: &IdentityKeyPair) -> String {
        let peer = IdentityKeyPair::generate().unwrap();
        conversation_with(source, owner, &peer)
    }

    pub(crate) fn conversation_with(
        source: &VaultDb,
        owner: &IdentityKeyPair,
        peer: &IdentityKeyPair,
    ) -> String {
        let contact = peer.account_id().to_wbg0_string();
        let account = owner.account_id().to_wbg0_string();
        source
            .upsert_contact(&ContactRecord {
                contact_id: contact.clone(),
                alias: "Pilot".into(),
                descriptor_cbor: peer.descriptor().to_bytes().unwrap(),
                safety_code: wbg_crypto::safety_code(&owner.descriptor(), &peer.descriptor()),
                verified: true,
                route_blob: vec![],
                dht_record_cap_opt: None,
                updated_at_ms: 1,
            })
            .unwrap();
        source
            .put_dm_session(&DmSessionRecord {
                contact_id: contact.clone(),
                ratchet_state_bytes: vec![17; 32],
                updated_at_ms: 1,
            })
            .unwrap();
        for (id, sender, body, at) in [
            ("first", &contact, "incoming fixture", 1),
            ("second", &account, "outgoing fixture", 2),
            ("deleted", &contact, "deleted fixture", 3),
            ("media", &contact, "media fixture", 4),
            ("embed", &account, "embed fixture", 5),
        ] {
            source
                .put_message(&MessageRecord {
                    message_id: format!("{contact}-{id}"),
                    scope_kind: MessageScopeKind::Dm,
                    scope_id: contact.clone(),
                    thread_root_id: None,
                    reply_to_id: None,
                    sender_id: sender.clone(),
                    sender_alias: "fixture".into(),
                    body: body.into(),
                    attachments_json: if id == "media" { "[{}]" } else { "[]" }.into(),
                    embed_json: if id == "embed" { "{}" } else { "" }.into(),
                    receipt_state: ReceiptState::DeliveredToRecipient,
                    deleted: false,
                    edited_at_ms: None,
                    created_at_ms: at,
                })
                .unwrap();
        }
        source
            .apply_tombstone(&format!("{contact}-deleted"), &contact, 6, |_, _| None)
            .unwrap();
        contact
    }

    pub(crate) fn linked(
        source: &VaultDb,
        owner: &IdentityKeyPair,
        path: &std::path::Path,
    ) -> (VaultDb, [u8; 32]) {
        linked_at(source, owner, path, unix_ms() / 1000)
    }

    pub(crate) fn linked_at(
        source: &VaultDb,
        owner: &IdentityKeyPair,
        path: &std::path::Path,
        now: u64,
    ) -> (VaultDb, [u8; 32]) {
        let LinkState::Pending { device, code } =
            VaultDb::new_device_link(path, b"separate fixture", now).unwrap()
        else {
            panic!()
        };
        let db = VaultDb::open_existing(path, b"separate fixture").unwrap();
        assert!(db.request_linked_history(now).is_err());
        let request = LinkRequest::check(&code, &device, now).unwrap();
        let proof = source.approve_device_link(owner, &request, now).unwrap();
        db.finish_device_link(&proof, owner.account_id(), now)
            .unwrap();
        (db, device)
    }

    #[test]
    fn linked_history_rejects_restored_and_divergent_device_lists() {
        let owner = IdentityKeyPair::generate().unwrap();
        let original = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        let source = VaultDb::create_new(original.path(), b"owner").unwrap();
        source
            .put_local_account(&LocalAccountRecord {
                account_id: owner.account_id().to_wbg0_string(),
                alias: "Owner".into(),
                identity_seed_or_keys_blob: owner.to_secret_bytes().to_vec(),
                route_secret_blob: vec![],
                local_seq_floor: 0,
                created_at_ms: 1,
            })
            .unwrap();
        let (phone, device) = linked(&source, &owner, first.path());
        let (_, lost) = linked(&source, &owner, second.path());
        drop(source);
        for file in ["vault.db", "vault.salt"] {
            std::fs::copy(original.path().join(file), backup.path().join(file)).unwrap();
        }
        let source = VaultDb::open_existing(original.path(), b"owner").unwrap();
        let old = VaultDb::open_existing(backup.path(), b"owner").unwrap();
        let request = phone.request_linked_history(unix_ms() / 1000).unwrap();
        let before = export(&source, &owner, &device, &request, &[]).unwrap();
        assert_eq!(old.paused_device_approvals().unwrap(), [device, lost]);
        // Even before the phone observes a newer list, the database copy
        // cannot answer a valid request from a previously approved key.
        assert!(export(&old, &owner, &device, &request, &[]).is_err());
        source.revoke_device_link(&owner, &lost).unwrap();
        let after = export(&source, &owner, &device, &request, &[]).unwrap();
        let current = import(&phone, &after).unwrap().roster;
        assert_eq!(current.approved, [device]);
        assert_eq!(current.revision, 3);
        assert_eq!(current.primary, source.local_device_id(&owner).unwrap());
        drop(phone);
        let phone = VaultDb::open_existing(first.path(), b"separate fixture").unwrap();
        assert!(phone.linked_device_roster().unwrap().unwrap() == current);
        let next = phone.request_linked_history(unix_ms() / 1000).unwrap();
        assert!(import(&phone, &before).is_err());
        assert!(export(&old, &owner, &device, &next, &[]).is_err());
        let third = tempfile::tempdir().unwrap();
        let (new_phone, third_key) = linked(&old, &owner, third.path());
        assert_eq!(old.paused_device_approvals().unwrap(), [device, lost]);
        let fresh = new_phone.request_linked_history(unix_ms() / 1000).unwrap();
        let reply = export(&old, &owner, &third_key, &fresh, &[]).unwrap();
        assert_eq!(
            import(&new_phone, &reply).unwrap().roster.approved,
            [third_key]
        );
        assert!(export(&old, &owner, &device, &next, &[]).is_err());
        old.revoke_device_link(&owner, &third_key).unwrap();
        assert!(export(&old, &owner, &device, &next, &[]).is_err());
        assert!(phone.linked_device_roster().unwrap().unwrap() == current);
        let active = export(&source, &owner, &device, &next, &[]).unwrap();
        assert!(import(&phone, &active).unwrap().roster == current);
    }

    pub(crate) fn personal_vault() -> (IdentityKeyPair, VaultDb) {
        let owner = IdentityKeyPair::generate().unwrap();
        let source = VaultDb::open_in_memory(b"owner fixture").unwrap();
        source
            .put_local_account(&LocalAccountRecord {
                account_id: owner.account_id().to_wbg0_string(),
                alias: "Owner".into(),
                identity_seed_or_keys_blob: owner.to_secret_bytes().to_vec(),
                route_secret_blob: vec![],
                local_seq_floor: 0,
                created_at_ms: 1,
            })
            .unwrap();
        (owner, source)
    }

    #[test]
    fn partial_catchup_keeps_recent_texts_until_reconciled_across_restart() {
        let (owner, source) = personal_vault();
        let peer = conversation(&source, &owner);
        let root = tempfile::tempdir().unwrap();
        let (phone, device) = linked(&source, &owner, root.path());
        let now = unix_ms() / 1000;
        let mut row = source
            .get_message(&format!("{peer}-first"))
            .unwrap()
            .unwrap();
        let mut add = |id: &str, at, body: &str| {
            row.message_id = id.to_owned();
            row.created_at_ms = at;
            row.body = body.to_owned();
            assert!(source.put_message(&row).unwrap());
        };
        add("dm-keep", 10, "still here");
        add("dm-remove", 11, "removed before sync");
        add("dm-overlap", 100, "before edit");
        let request = phone.request_linked_history(now).unwrap();
        let copy = export(&source, &owner, &device, &request, &[&peer]).unwrap();
        import(&phone, &copy).unwrap();
        source
            .apply_tombstone("dm-remove", &peer, 120, |_, _| None)
            .unwrap();
        source
            .edit_message("dm-overlap", &peer, "after edit", 121)
            .unwrap();
        // Each escaped body forces a separate encrypted page. The first
        // contains the edited text but cannot yet account for the other two.
        for n in 0..3 {
            add(&format!("dm-split-{n}"), 20 + n, &"\u{0001}".repeat(6000));
        }
        let sync = |db: &VaultDb, resume: bool| {
            let request = db
                .request_linked_catchup(resume.then_some(peer.as_str()), now)
                .unwrap();
            let copy = catch_up(&source, &owner, &device, &request, &peer).unwrap();
            import(db, &copy).unwrap();
        };
        let check = |db: &VaultDb, more| {
            let page = db.linked_history_for(Some(&peer)).unwrap();
            assert_eq!(page.catch_up, Some(more));
            let count = |body: &str| page.messages.iter().filter(|m| m.body == body).count();
            assert_eq!(count("still here"), 1);
            assert_eq!(count("removed before sync"), usize::from(more));
            assert_eq!(count("before edit"), 0);
            assert_eq!(count("after edit"), 1);
            assert!(db.linked_unopened_counts().unwrap().is_empty());
        };
        sync(&phone, false);
        check(&phone, true);
        drop(phone);
        let phone = VaultDb::open_existing(root.path(), b"separate fixture").unwrap();
        check(&phone, true);
        sync(&phone, true);
        check(&phone, true);
        sync(&phone, true);
        check(&phone, false);
        let complete = phone.linked_history_for(Some(&peer)).unwrap();
        assert_eq!(complete.messages.len(), 7);
    }

    #[test]
    fn linked_history_catchup_resumes_across_restart_and_reconciles_late_changes() {
        let (owner, source) = personal_vault();
        let peer = conversation(&source, &owner);
        let other = conversation(&source, &owner);
        let root = tempfile::tempdir().unwrap();
        let (phone, device) = linked(&source, &owner, root.path());
        let now = unix_ms() / 1000;
        let mut text = source
            .get_message(&format!("{peer}-first"))
            .unwrap()
            .unwrap();
        for n in 0..305 {
            text.created_at_ms = 100 + n / 2;
            text.message_id = format!("missed-{n}");
            text.body = format!("same words {}", n % 2);
            assert!(source.put_message(&text).unwrap());
        }
        let recent = phone.request_linked_history(now).unwrap();
        assert!(catch_up(&source, &owner, &device, &recent, &peer).is_err());
        let first = phone.request_linked_catchup(None, now).unwrap();
        assert!(export(&source, &owner, &device, &first, &[&peer]).is_err());
        let send = |code: &str| catch_up(&source, &owner, &device, code, &peer);
        let first_packet = send(&first).unwrap();
        let repeat = send(&first).unwrap();
        let update = import(&phone, &repeat).unwrap();
        assert_eq!(update.histories[0].catch_up, Some(true));
        assert!(phone.linked_unopened_counts().unwrap().is_empty());
        assert!(import(&phone, &first_packet).is_err());
        drop(phone);
        let phone = VaultDb::open_existing(root.path(), b"separate fixture").unwrap();
        let request = || phone.request_linked_catchup(Some(&peer), now).unwrap();
        let directory = || phone.linked_contacts().unwrap().pop().unwrap();
        assert!(directory().history_incomplete);
        assert!(!directory().history_shared);
        let code = request();
        assert!(!code.contains(&peer));
        assert!(catch_up(&source, &owner, &device, &code, &other).is_err());
        source.set_dm_blocked(&peer, true).unwrap();
        assert!(send(&code).is_err());
        source.set_dm_blocked(&peer, false).unwrap();
        let lost = send(&code).unwrap();
        let replacement = request();
        assert!(import(&phone, &lost).is_err());
        assert!(directory().history_incomplete);
        let update = import(&phone, &send(&replacement).unwrap()).unwrap();
        assert_eq!(update.histories[0].catch_up, Some(false));
        assert!(!directory().history_incomplete);
        assert!(phone.linked_unopened_counts().unwrap().is_empty());
        let read = || {
            let mut bodies = vec![];
            loop {
                let page = phone
                    .linked_history_page(Some(&peer), bodies.len() as u64)
                    .unwrap();
                assert!(page.messages.len() <= 50);
                bodies.extend(page.messages.iter().map(|m| m.body.clone()));
                if !page.older {
                    break;
                }
            }
            bodies
        };
        assert_eq!(read().len(), 307);
        text.message_id = "late".into();
        text.created_at_ms = 1;
        text.body = "backdated".into();
        source.put_message(&text).unwrap();
        source
            .edit_message("missed-1", &peer, "changed", 400)
            .unwrap();
        source
            .apply_tombstone("missed-299", &peer, 401, |_, _| None)
            .unwrap();
        for _ in 0..2 {
            let packet = send(&request()).unwrap();
            assert!(packet.bucket_size() < first_packet.bucket_size());
            import(&phone, &packet).unwrap();
            let all = read();
            assert_eq!(all.len(), 307);
            assert_eq!(
                all.iter().filter(|s| s.as_str() == "same words 1").count(),
                150
            );
            assert_eq!(all.iter().filter(|s| s.as_str() == "changed").count(), 1);
            assert_eq!(all.iter().filter(|s| s.as_str() == "backdated").count(), 1);
            assert_eq!(phone.linked_unopened_counts().unwrap().get(&peer), Some(&1));
        }
        let opened = phone.open_only_unread_chat(&peer).unwrap();
        assert!(opened.offset > 0);
        assert_eq!(opened.new_positions.len(), 1);
        assert_eq!(
            opened.history.messages[opened.new_positions[0]].body,
            "backdated"
        );
        assert!(phone.linked_unopened_counts().unwrap().is_empty());
        let small = phone.request_linked_history(now).unwrap();
        assert!(
            import(
                &phone,
                &export(&source, &owner, &device, &small, &[&peer]).unwrap()
            )
            .is_err()
        );
        assert_eq!(read().len(), 307);
        // Force a byte-limited split far below the change-count limit.
        for n in 0..2 {
            text.message_id = format!("escaped-{n}");
            text.body = "\u{0001}".repeat(8192);
            source.put_message(&text).unwrap();
        }
        for more in [true, false] {
            let page = import(&phone, &send(&request()).unwrap()).unwrap();
            assert_eq!(page.histories[0].catch_up, Some(more));
        }
        assert_eq!(read().len(), 309);
        assert_eq!(phone.linked_unopened_counts().unwrap()[&peer], 2);
        let pending = send(&request()).unwrap();
        phone.forget_linked_history(&peer).unwrap();
        assert!(phone.linked_unopened_counts().unwrap().is_empty());
        assert!(phone.request_linked_catchup(Some(&peer), now).is_err());
        assert!(import(&phone, &pending).is_err());
        let start = phone.request_linked_catchup(None, now).unwrap();
        import(&phone, &send(&start).unwrap()).unwrap();
        assert!(phone.linked_unopened_counts().unwrap().is_empty());
        let code = request();
        let notice = source.revoke_device_link(&owner, &device).unwrap();
        assert!(send(&code).is_err());
        phone.apply_device_revocation(&notice).unwrap();
        assert!(phone.linked_history_page(Some(&peer), 0).is_err());
    }

    #[test]
    fn linked_history_batch_is_atomic_and_keeps_grants_independent() {
        use crate::device_chat::Envelopes;
        use wbg_vault::vault::device_link::{
            chat::Handoff,
            history::feed::{Request, Route},
        };
        let (owner, source) = personal_vault();
        let a = conversation(&source, &owner);
        let b = conversation(&source, &owner);
        let c = conversation(&source, &owner);
        let d = conversation(&source, &owner);
        let excluded = conversation(&source, &owner);
        // Four sizable first pages must still fit one envelope. Each chat
        // also has a second page that requires its own continuation.
        for contact in [&a, &b, &c, &d] {
            let mut text = source
                .get_message(&format!("{contact}-first"))
                .unwrap()
                .unwrap();
            for index in 0..2 {
                text.message_id = format!("{contact}-large-{index}");
                text.created_at_ms = 7 + index;
                text.body = "x".repeat(8192);
                assert!(source.put_message(&text).unwrap());
            }
        }
        let root = tempfile::tempdir().unwrap();
        let (phone, device) = linked(&source, &owner, root.path());
        let now = unix_ms() / 1000;
        let route = Route {
            relay: [11; 32],
            owner: [12; 32],
        };
        assert!(phone.shared_history_groups().unwrap().is_empty());
        let share = |code: &str, contacts: &[&str]| {
            source.share_linked_histories(&owner, &device, code, (contacts, route), now, seal)
        };
        let single = phone.request_linked_catchup(None, now).unwrap();
        assert!(share(&single, &[&a, &b]).is_err());
        let code = phone.request_shared_histories(now).unwrap();
        assert!(
            source
                .share_linked_history(&owner, &device, &code, (&a, route), now, seal)
                .is_err()
        );
        assert!(share(&code, &[&a]).is_err());
        assert!(share(&code, &[&a, &a]).is_err());
        assert!(share(&code, &[&a, &b, &c, &d, &excluded]).is_err());
        source.set_dm_blocked(&b, true).unwrap();
        assert!(share(&code, &[&a, &b]).is_err());
        source.set_dm_blocked(&b, false).unwrap();
        assert!(
            source
                .share_linked_histories(
                    &owner,
                    &device,
                    &code,
                    (&[&a, &b], route),
                    now,
                    |_, _| Err(invalid())
                )
                .is_err()
        );
        assert!(source.stop_history_sharing(&owner, &device, &a).is_err());
        let packet = share(&code, &[&a, &b, &c, &d]).unwrap();
        let sealed = SealedEnvelope::from_wire_bytes(packet).unwrap();
        assert!(
            phone
                .import_linked_history(now + 900, |key| sealed
                    .open_with_x25519(key)
                    .map_err(|_| invalid()))
                .is_err()
        );
        assert!(phone.history_subscriptions(route.relay).unwrap().is_empty());
        let result = import(&phone, &sealed).unwrap();
        assert_eq!(result.histories.len(), 4);
        assert!(
            result
                .histories
                .iter()
                .all(|chat| chat.catch_up == Some(true))
        );
        assert!(result.histories[0].contact == a && result.histories[3].contact == d);
        assert!(import(&phone, &sealed).is_err());
        assert!(phone.linked_history_for(Some(&excluded)).is_err());
        assert!(phone.linked_inbox_contacts(now).unwrap().is_empty());
        drop(phone);
        let phone = VaultDb::open_existing(root.path(), b"separate fixture").unwrap();
        assert_eq!(phone.history_subscriptions(route.relay).unwrap().len(), 4);
        assert!(phone.history_subscriptions([42; 32]).unwrap().is_empty());
        let mut group = vec![a.clone(), b.clone(), c.clone(), d.clone()];
        group.sort();
        assert_eq!(phone.shared_history_groups().unwrap(), [group.clone()]);
        let directory = phone.linked_contacts().unwrap();
        assert_eq!(directory.len(), 4);
        assert!(
            directory
                .iter()
                .all(|chat| chat.history_shared && chat.history_incomplete)
        );
        // A saved continuation cannot be replaced by a second initial
        // transfer. Even a valid new chat in that transfer rolls back.
        let code = phone.request_shared_histories(now).unwrap();
        let conflict =
            SealedEnvelope::from_wire_bytes(share(&code, &[&a, &excluded]).unwrap()).unwrap();
        assert!(import(&phone, &conflict).is_err());
        assert!(phone.linked_history_for(Some(&excluded)).is_err());
        assert_eq!(phone.history_subscriptions(route.relay).unwrap().len(), 4);
        let next = phone.request_linked_catchup(Some(&c), now).unwrap();
        let continuation = catch_up(&source, &owner, &device, &next, &c).unwrap();
        assert_eq!(import(&phone, &continuation).unwrap().histories.len(), 1);
        source.stop_history_sharing(&owner, &device, &a).unwrap();
        assert!(
            source
                .device_history_access(&device)
                .unwrap()
                .sync_requested
                .is_empty()
        );
        assert!(
            source
                .edit_message(
                    &format!("{b}-second"),
                    &owner.account_id().to_wbg0_string(),
                    "edited on desktop",
                    20
                )
                .unwrap()
        );
        for sub in phone.history_subscriptions(route.relay).unwrap() {
            let (mut pending, request) = phone.pull_history(&sub, [13; 32], now, seal).unwrap();
            let body = Envelopes.open(&owner, &request).unwrap();
            let query = Request::parse(&body, route.owner).unwrap();
            let answer = source.answer_history_pull(&owner, &query, now, seal);
            if sub.contact() == a {
                assert!(answer.is_err());
                continue;
            }
            let reply = SealedEnvelope::from_wire_bytes(answer.unwrap()).unwrap();
            let update = phone
                .accept_history_pull(&mut pending, now, |key| {
                    reply.open_with_x25519(key).map_err(|_| invalid())
                })
                .unwrap()
                .expect("history page");
            assert_eq!(update.histories.len(), 1);
            assert!(update.histories[0].contact == sub.contact());
            assert_eq!(update.histories[0].catch_up, Some(false));
            assert_eq!(update.histories[0].messages.len(), 4);
            assert_eq!(
                update.histories[0]
                    .messages
                    .iter()
                    .any(|msg| msg.body == "edited on desktop"),
                sub.contact() == b
            );
        }
        // A quiet chat should carry the new signed device list without
        // sending a separate update or giving the tablet any history.
        let tablet_root = tempfile::tempdir().unwrap();
        let (tablet, tablet_key) = linked_at(&source, &owner, tablet_root.path(), now);
        let access = source.device_history_access(&device).unwrap();
        let mut requested = vec![b.clone(), c.clone(), d.clone()];
        requested.sort();
        assert_eq!(access.sync_requested, requested);
        assert!(access.contacts.contains(&excluded));
        let by_chat = source.history_access(&b).unwrap();
        assert_eq!(by_chat.len(), 2);
        let combined = source
            .owner_chat_access(wbg_crypto::AccountId::from_wbg0_string(&b).unwrap(), now)
            .unwrap();
        assert_eq!(combined.len(), 2);
        for row in combined {
            let history = row.history.unwrap();
            assert_eq!(history.shared, row.device == device);
            assert_eq!(history.sync_requested, row.device == device);
            assert!(row.approval.is_none());
        }
        assert!(
            by_chat
                .iter()
                .all(|row| row.sync_requested == (row.device == device))
        );
        let before = phone.linked_device_list_version().unwrap();
        let sub = phone
            .history_subscriptions(route.relay)
            .unwrap()
            .into_iter()
            .find(|sub| sub.contact() == b)
            .unwrap();
        let (mut pending, request) = phone.pull_history(&sub, [14; 32], now, seal).unwrap();
        let body = Envelopes.open(&owner, &request).unwrap();
        let query = Request::parse(&body, route.owner).unwrap();
        let answer = source
            .answer_history_pull(&owner, &query, now, seal)
            .unwrap();
        let reply = SealedEnvelope::from_wire_bytes(answer).unwrap();
        let update = phone
            .accept_history_pull(&mut pending, now, |key| {
                reply.open_with_x25519(key).map_err(|_| invalid())
            })
            .unwrap()
            .expect("unchanged history");
        assert!(!pending.advanced());
        assert!(before != phone.linked_device_list_version().unwrap());
        assert!(update.roster.approved.contains(&tablet_key));
        assert!(phone.linked_device_roster().unwrap().unwrap() == update.roster);
        assert!(tablet.linked_contacts().unwrap().is_empty());
        assert!(
            tablet
                .history_subscriptions(route.relay)
                .unwrap()
                .is_empty()
        );
        // A later transfer from the same account on another relay is
        // independent. Neither group needs an address saved on the phone.
        let extra = conversation(&source, &owner);
        let request = phone.request_shared_histories(now).unwrap();
        let other_route = Route {
            relay: [42; 32],
            ..route
        };
        let grant_pair = |first: &str| {
            source.share_linked_histories(
                &owner,
                &device,
                &request,
                (&[first, &extra], other_route),
                now,
                seal,
            )
        };
        // The conflicting transfer already granted this chat on the
        // original relay, even though its import rolled back on the phone.
        assert!(grant_pair(&excluded).is_err());
        let fresh = conversation(&source, &owner);
        let wire = grant_pair(&fresh).unwrap();
        import(&phone, &SealedEnvelope::from_wire_bytes(wire).unwrap()).unwrap();
        let mut pair = vec![fresh.clone(), extra];
        pair.sort();
        let mut expected = [group.clone(), pair];
        expected.sort();
        assert_eq!(phone.shared_history_groups().unwrap(), expected);
        assert!(phone.history_routers().unwrap().is_empty());
        phone.disconnect_history(&fresh).unwrap();
        assert_eq!(phone.shared_history_groups().unwrap(), [group]);

        // Only the selected chat's continuation can move its route.
        // A mismatch must roll back without breaking another subscription.
        let pull = |id: &str, route: Route| {
            let sub = phone
                .history_subscriptions(route.relay)
                .unwrap()
                .into_iter()
                .find(|sub| sub.contact() == id)
                .unwrap();
            let (_, wire) = phone.pull_history(&sub, [13; 32], now, seal).unwrap();
            Request::parse(&Envelopes.open(&owner, &wire).unwrap(), route.owner).unwrap()
        };
        let old = pull(&b, route);
        let request = phone.request_linked_catchup(Some(&b), now).unwrap();
        let move_chat = |contact| {
            source.share_linked_history(
                &owner,
                &device,
                &request,
                (contact, other_route),
                now,
                seal,
            )
        };
        assert!(move_chat(&c).is_err());
        assert!(
            source
                .answer_history_pull(&owner, &pull(&c, route), now, seal)
                .is_ok()
        );
        let wire = move_chat(&b).unwrap();
        import(&phone, &SealedEnvelope::from_wire_bytes(wire).unwrap()).unwrap();
        assert!(source.answer_history_pull(&owner, &old, now, seal).is_err());
        let requested_b = || {
            source
                .device_history_access(&device)
                .unwrap()
                .sync_requested
                .contains(&b)
        };
        assert!(!requested_b());
        assert!(
            source
                .answer_history_pull(&owner, &pull(&b, other_route), now, seal)
                .is_ok()
        );
        // The owner received the request even though the phone never opened the response.
        assert!(requested_b());
    }

    #[test]
    fn linked_history_refreshes_only_selected_contacts_and_cancels_pending_restores() {
        let (owner, source) = personal_vault();
        let a = conversation(&source, &owner);
        let b = conversation(&source, &owner);
        let c = conversation(&source, &owner);
        let root = tempfile::tempdir().unwrap();
        let (phone, device) = linked(&source, &owner, root.path());
        let request = || unix_ms() / 1000;
        let first = phone.request_linked_history(request()).unwrap();
        let share = |contacts: &[&str]| export(&source, &owner, &device, &first, contacts);
        assert!(share(&[&a, &a]).is_err());
        source.set_dm_blocked(&b, true).unwrap();
        assert!(share(&[&a, &b]).is_err());
        source.set_dm_blocked(&b, false).unwrap();
        let sealed = share(&[&a, &b]).unwrap();
        assert_eq!(import(&phone, &sealed).unwrap().histories.len(), 2);
        assert!(import(&phone, &sealed).is_err());
        drop(phone);
        let phone = VaultDb::open_existing(root.path(), b"separate fixture").unwrap();
        let saved = phone.linked_contacts().unwrap();
        assert_eq!(saved.len(), 2);
        assert!(saved[0].contact == a && saved[1].contact == b);
        assert!(phone.linked_history_for(Some(&c)).is_err());
        assert!(phone.get_dm_session(&a).unwrap().is_none());
        let account = owner.account_id().to_wbg0_string();
        source
            .apply_tombstone(&format!("{a}-first"), &a, 10, |_, _| None)
            .unwrap();
        assert!(
            source
                .edit_message(&format!("{a}-second"), &account, "edited", 11)
                .unwrap()
        );
        let transfer = |ids: &[&str]| {
            let code = phone.request_linked_history(request()).unwrap();
            export(&source, &owner, &device, &code, ids).unwrap()
        };
        for _ in 0..2 {
            import(&phone, &transfer(&[&a, &c])).unwrap();
            assert_eq!(phone.linked_contacts().unwrap().len(), 3);
            let latest = phone.linked_history().unwrap();
            assert!(
                latest.contact == a
                    && latest.messages.len() == 1
                    && latest.messages[0].body == "edited"
            );
            assert_eq!(
                phone.linked_history_for(Some(&b)).unwrap().messages.len(),
                2
            );
        }
        source
            .apply_tombstone(&format!("{a}-second"), &account, 12, |_, _| None)
            .unwrap();
        import(&phone, &transfer(&[&a])).unwrap();
        assert!(phone.linked_history().unwrap().messages.is_empty());
        let pending = transfer(&[&b]);
        phone.forget_linked_history(&b).unwrap();
        assert!(import(&phone, &pending).is_err());
        assert!(phone.linked_history_for(Some(&b)).is_err());
        assert_eq!(phone.linked_contacts().unwrap().len(), 2);
        assert_eq!(
            source
                .list_dm_messages(&b)
                .unwrap()
                .iter()
                .filter(|m| m.body == "incoming fixture")
                .count(),
            1
        );
        let notice = source.revoke_device_link(&owner, &device).unwrap();
        phone.apply_device_revocation(&notice).unwrap();
        assert!(phone.linked_contacts().is_err());
        assert!(phone.linked_history_for(Some(&c)).is_err());
    }

    #[test]
    fn linked_history_contacts_only_never_exports_or_replaces_texts() {
        let (owner, source) = personal_vault();
        let a = conversation(&source, &owner);
        let b = conversation(&source, &owner);
        let skipped = conversation(&source, &owner);
        let root = tempfile::tempdir().unwrap();
        let (phone, device) = linked(&source, &owner, root.path());
        let now = unix_ms() / 1000;
        let first = phone.request_linked_history(now).unwrap();
        let copy = export(&source, &owner, &device, &first, &[&a]).unwrap();
        import(&phone, &copy).unwrap();
        let original = source.get_contact(&a).unwrap().unwrap();
        for bad in ["", "  ", "A\nB", "\u{202e}name", &"x".repeat(65)] {
            assert!(
                source
                    .set_contact_display_name(&a, "Pilot", Some(bad))
                    .is_err()
            );
        }
        assert!(
            source
                .set_contact_display_name(&a, "Pilot", Some("Updated name"))
                .unwrap()
        );
        assert!(
            !source
                .set_contact_display_name(&a, "Pilot", Some("Stale tab"))
                .unwrap()
        );
        let peer = source.get_contact(&a).unwrap().unwrap();
        assert_eq!(peer.alias, original.alias);
        assert_eq!(peer.updated_at_ms, original.updated_at_ms);
        assert_eq!(peer.verified, original.verified);
        assert_eq!(peer.safety_code, original.safety_code);
        assert_eq!(peer.route_blob, original.route_blob);
        assert_eq!(peer.descriptor_cbor, original.descriptor_cbor);
        source
            .apply_tombstone(&format!("{a}-first"), &a, 10, |_, _| None)
            .unwrap();
        let request = phone.request_linked_history(now).unwrap();
        let send = |ids: &[&str]| export_contacts(&source, &owner, &device, &request, ids);
        assert!(send(&[]).is_err());
        assert!(send(&[&a, &a]).is_err());
        source.set_dm_blocked(&b, true).unwrap();
        assert!(
            !source
                .set_contact_display_name(&b, "Pilot", Some("Blocked"))
                .unwrap()
        );
        assert!(send(&[&a, &b]).is_err());
        source.set_dm_blocked(&b, false).unwrap();
        let labels = send(&[&a, &b]).unwrap();
        let update = phone
            .import_linked_history(now, |secret| {
                let packet = labels.open_with_x25519(secret).unwrap();
                for forbidden in ["incoming fixture", "outgoing fixture", "messages", &skipped] {
                    assert!(
                        !packet
                            .windows(forbidden.len())
                            .any(|p| p == forbidden.as_bytes())
                    );
                }
                Ok(packet)
            })
            .unwrap();
        assert!(update.histories.is_empty());
        assert_eq!(update.contacts_only, 2);
        assert_eq!(update.copied_contacts, [a.clone(), b.clone()]);
        assert!(import(&phone, &labels).is_err());
        drop(phone);
        let phone = VaultDb::open_existing(root.path(), b"separate fixture").unwrap();
        assert_eq!(phone.linked_contacts().unwrap().len(), 2);
        let saved = phone.linked_history_for(Some(&a)).unwrap();
        assert_eq!(saved.alias, "Updated name");
        assert_eq!(saved.messages.len(), 2);
        assert_eq!(saved.messages[0].body, "incoming fixture");
        assert!(
            phone
                .linked_history_for(Some(&b))
                .unwrap()
                .messages
                .is_empty()
        );
        assert!(phone.linked_history_for(Some(&skipped)).is_err());
        assert!(phone.get_dm_session(&b).unwrap().is_none());
        assert!(!phone.history_sync_configured(&b).unwrap());
        assert!(phone.linked_inbox_contacts(now).unwrap().is_empty());
    }

    #[test]
    fn linked_history_mixed_copy_keeps_names_only_contacts_out_of_texts() {
        let (owner, source) = personal_vault();
        let chat = conversation(&source, &owner);
        let saved = conversation(&source, &owner);
        let name = conversation(&source, &owner);
        let skipped = conversation(&source, &owner);
        let root = tempfile::tempdir().unwrap();
        let (phone, device) = linked(&source, &owner, root.path());
        let now = unix_ms() / 1000;
        let first = phone.request_linked_history(now).unwrap();
        import(
            &phone,
            &export(&source, &owner, &device, &first, &[&saved]).unwrap(),
        )
        .unwrap();
        source
            .set_contact_display_name(&saved, "Pilot", Some("New name"))
            .unwrap();
        for id in [&saved, &name] {
            let mut private = source.get_message(&format!("{id}-first")).unwrap().unwrap();
            private.body = "Excluded from the copy".into();
            source.put_message(&private).unwrap();
        }
        let request = phone.request_linked_history(now).unwrap();
        let send = |texts: &[&str], labels: &[&str]| {
            export_mixed(&source, &owner, &device, &request, texts, labels)
        };
        assert!(send(&[], &[&name]).is_err());
        assert!(send(&[&chat], &[]).is_err());
        assert!(send(&[&chat], &[&name, &chat]).is_err());
        assert!(send(&[&chat], &[&name, &name]).is_err());
        source.set_dm_blocked(&name, true).unwrap();
        assert!(send(&[&chat], &[&name]).is_err());
        source.set_dm_blocked(&name, false).unwrap();
        let copy = send(&[&chat], &[&saved, &name]).unwrap();
        let update = phone
            .import_linked_history(now, |secret| {
                let packet = copy.open_with_x25519(secret).unwrap();
                for forbidden in ["Excluded from the copy", &skipped] {
                    assert!(
                        !packet
                            .windows(forbidden.len())
                            .any(|part| part == forbidden.as_bytes())
                    );
                }
                Ok(packet)
            })
            .unwrap();
        assert_eq!(update.contacts_only, 2);
        assert!(update.copied_contacts.is_empty());
        assert_eq!(update.histories.len(), 1);
        assert_eq!(update.histories[0].contact, chat);
        assert_eq!(update.histories[0].messages.len(), 2);
        assert!(import(&phone, &copy).is_err());
        drop(phone);
        let phone = VaultDb::open_existing(root.path(), b"separate fixture").unwrap();
        let old = phone.linked_history_for(Some(&saved)).unwrap();
        assert_eq!(old.alias, "New name");
        assert_eq!(old.messages[0].body, "incoming fixture");
        assert!(
            phone
                .linked_history_for(Some(&name))
                .unwrap()
                .messages
                .is_empty()
        );
        assert!(phone.linked_history_for(Some(&skipped)).is_err());
        assert!(phone.linked_inbox_contacts(now).unwrap().is_empty());
        assert!(
            phone
                .linked_contacts()
                .unwrap()
                .iter()
                .all(|item| !item.history_shared)
        );
    }

    #[test]
    fn linked_history_is_selective_single_use_and_bound_to_the_current_approval() {
        let (owner, source) = personal_vault();
        let peer = conversation(&source, &owner);
        let _unselected = conversation(&source, &owner);
        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        let (db, device) = linked(&source, &owner, first.path());
        let (other, wrong_device) = linked(&source, &owner, second.path());
        let now = unix_ms() / 1000;
        let request = db.request_linked_history(now).unwrap();
        other.request_linked_history(now).unwrap();
        let send = || export(&source, &owner, &device, &request, &[&peer]);
        assert!(export(&source, &owner, &wrong_device, &request, &[&peer]).is_err());
        assert!(
            source
                .export_linked_history(
                    &owner,
                    &device,
                    &request,
                    &[&peer],
                    now + 900,
                    |_, _| panic!()
                )
                .is_err()
        );
        source.set_contact_verified(&peer, false, 2).unwrap();
        assert!(send().is_err());
        source.set_contact_verified(&peer, true, 3).unwrap();
        source.set_dm_blocked(&peer, true).unwrap();
        assert!(send().is_err());
        source.set_dm_blocked(&peer, false).unwrap();
        let timer = source.set_dm_retention(&peer, 1, 0).unwrap().unwrap();
        assert!(send().is_err());
        source
            .set_dm_retention(&peer, 0, timer.revision)
            .unwrap()
            .unwrap();
        let envelope = send().unwrap();
        assert!(import(&other, &envelope).is_err());
        let mut bytes = envelope.as_wire_bytes().to_vec();
        *bytes.last_mut().unwrap() ^= 1;
        assert!(import(&db, &SealedEnvelope::from_wire_bytes(bytes).unwrap()).is_err());
        let forged = source
            .export_linked_history(&owner, &device, &request, &[&peer], now, |pk, signed| {
                let mut altered = signed.to_vec();
                *altered.last_mut().unwrap() ^= 1;
                Ok(SealedEnvelope::seal_to_x25519(pk, &altered)
                    .unwrap()
                    .into_wire_bytes())
            })
            .unwrap();
        assert!(import(&db, &SealedEnvelope::from_wire_bytes(forged).unwrap()).is_err());
        assert!(db.linked_device_roster().unwrap().is_none());
        let update = import(&db, &envelope).unwrap();
        assert_eq!(update.roster.approved.len(), 2);
        let copy = update.histories.first().unwrap();
        assert!(copy.contact == peer && copy.messages.len() == 2);
        assert!(!copy.messages[0].outgoing && copy.messages[0].body == "incoming fixture");
        assert!(copy.messages[1].outgoing && copy.messages[1].body == "outgoing fixture");
        assert!(import(&db, &envelope).is_err());
        drop(db);
        let db = VaultDb::open_existing(first.path(), b"separate fixture").unwrap();
        assert!(db.linked_history().unwrap().messages.len() == 2);
        assert!(db.get_local_account().unwrap().is_none());
        assert!(db.get_dm_session(&peer).unwrap().is_none());
        let next = db.request_linked_history(now).unwrap();
        assert!(import(&db, &envelope).is_err());
        assert!(db.linked_history().unwrap().messages.len() == 2);
        let roster_only = export(&source, &owner, &device, &next, &[]).unwrap();
        let refreshed = import(&db, &roster_only).unwrap();
        assert!(refreshed.histories.is_empty());
        assert!(refreshed.roster == update.roster);
        assert_eq!(db.linked_history().unwrap().messages.len(), 2);
        let next = db.request_linked_history(now).unwrap();
        let notice = source.revoke_device_link(&owner, &device).unwrap();
        assert!(export(&source, &owner, &device, &next, &[&peer]).is_err());
        assert!(export(&source, &owner, &device, &next, &[]).is_err());
        db.apply_device_revocation(&notice).unwrap();
        assert!(db.linked_device_roster().is_err());
        assert!(db.linked_history().is_err());
        assert!(db.request_linked_history(now).is_err());
    }
}
