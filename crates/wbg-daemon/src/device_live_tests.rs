use super::*;
use crate::device_chat::tests::vault;
use crate::device_history::tests::{conversation_with, linked};
use tempfile::{TempDir, tempdir};
use wbg_crypto::IdentityKeyPair;
use wbg_overlay::{OverlayPacket, PeelOutcome, build_private_route_envelope, peel_onion_layer};
use wbg_vault::vault::device_link::chat::{InboxDuration, sync::Reply};

#[cfg(feature = "experimental-remote")]
#[path = "device_offline_day.rs"]
mod offline_day;

fn receipt(reply: &Reply) -> &[u8] {
    let Reply::Receipt(wire) = reply else {
        panic!("expected a receipt")
    };
    wire
}

struct Pair {
    save: bool,
    original: TempDir,
    mobile: TempDir,
    remote: TempDir,
    alice: IdentityKeyPair,
    bob: IdentityKeyPair,
    key: [u8; 32],
    relay: RouteHop,
}

impl Pair {
    fn new(relay: RouteHop) -> Self {
        Self::with_consent(relay, false)
    }

    fn with_consent(relay: RouteHop, save: bool) -> Self {
        let (pair, grant) = Self::grant(relay, save);
        let peer = VaultDb::open_existing(pair.remote.path(), b"fixture").unwrap();
        pair.accept(&peer, &grant);
        pair
    }

    fn grant(relay: RouteHop, save: bool) -> (Self, Vec<u8>) {
        let (original, mobile, remote) =
            (tempdir().unwrap(), tempdir().unwrap(), tempdir().unwrap());
        let alice = IdentityKeyPair::generate().unwrap();
        let bob = IdentityKeyPair::generate().unwrap();
        let owner = vault(original.path(), &alice);
        let peer = vault(remote.path(), &bob);
        conversation_with(&owner, &alice, &bob);
        conversation_with(&peer, &bob, &alice);
        let (phone, key) = linked(&owner, &alice, mobile.path());
        let b = bob.account_id();
        let now = unix_ms() / 1000;
        let pin = relay.hop_pk;
        let Outcome::Sealed(request) = phone
            .device_text(
                Endpoint::Linked,
                b,
                if save {
                    Action::RequestSync(pin)
                } else {
                    Action::RequestLive(pin)
                },
                now,
                &Envelopes,
            )
            .unwrap()
        else {
            panic!()
        };
        assert!(
            owner
                .authorize_device_text(&alice, &key, b, &request, now, &Envelopes)
                .is_err()
        );
        assert!(
            owner
                .authorize_text_request(
                    &alice,
                    &key,
                    b,
                    (&request, Some([41; 32])),
                    now,
                    &Envelopes
                )
                .is_err()
        );
        let temporary = || {
            owner.authorize_text_request(&alice, &key, b, (&request, Some(pin)), now, &Envelopes)
        };
        let persistent =
            || owner.authorize_synced_text(&alice, &key, b, (&request, pin), now, &Envelopes);
        let grant = if save {
            assert!(temporary().is_err());
            persistent().unwrap()
        } else {
            assert!(persistent().is_err());
            temporary().unwrap()
        };
        drop(owner);
        (
            Self {
                save,
                original,
                mobile,
                remote,
                alice,
                bob,
                key,
                relay,
            },
            grant,
        )
    }

    fn accept(&self, peer: &VaultDb, grant: &[u8]) {
        let (a, key, pin, save, now) = (
            self.alice.account_id(),
            self.key,
            self.relay.hop_pk,
            self.save,
            unix_ms() / 1000,
        );
        let accept =
            |action| peer.device_text(Endpoint::Peer(&self.bob, key), a, action, now, &Envelopes);
        assert!(accept(Action::Accept(grant)).is_err());
        assert!(accept(Action::AcceptLive(grant, [41; 32])).is_err());
        let (approved, wrong) = if save {
            (
                Action::AcceptSync(grant, pin),
                Action::AcceptLive(grant, pin),
            )
        } else {
            (
                Action::AcceptLive(grant, pin),
                Action::AcceptSync(grant, pin),
            )
        };
        assert!(accept(wrong).is_err());
        assert!(matches!(accept(approved), Ok(Outcome::Accepted)));
        assert!(
            accept(if save {
                Action::Live(pin, Operation::Poll)
            } else {
                Action::Sync(pin, Operation::Poll)
            })
            .is_err()
        );
        assert!(accept(Action::Send("offline")).is_err());
        assert!(accept(Action::Live([41; 32], Operation::Poll)).is_err());
    }
    fn phone<'a>(&'a self, db: &'a VaultDb) -> Live<'a> {
        Live {
            inbox: false,
            save: self.save,
            dir: self.mobile.path(),
            db,
            endpoint: Endpoint::Linked,
            contact: self.bob.account_id(),
            relay: self.relay.clone(),
        }
    }
    fn peer<'a>(&'a self, db: &'a VaultDb) -> Live<'a> {
        Live {
            inbox: false,
            save: self.save,
            dir: self.remote.path(),
            db,
            endpoint: Endpoint::Peer(&self.bob, self.key),
            contact: self.alice.account_id(),
            relay: self.relay.clone(),
        }
    }
    fn open(&self) -> (VaultDb, VaultDb) {
        (
            VaultDb::open_existing(self.mobile.path(), b"separate fixture").unwrap(),
            VaultDb::open_existing(self.remote.path(), b"fixture").unwrap(),
        )
    }
}

// Exercise both encrypted hops independently of socket availability.
fn forward(update: &Update, router: &HopKeyPair, target: &Update, relay: &RouteHop) -> Vec<u8> {
    let remote = update.remote.unwrap();
    assert_eq!(
        remote,
        HopKeyPair::from_secret_bytes(*target.tunnel_secret).public_key()
    );
    let path = route(relay, remote).unwrap();
    let message = AppMessage::DeviceText {
        payload: update.outbound.clone().unwrap(),
    };
    let AppMessage::DeviceText { payload } =
        through_router(&path, router, &target.tunnel_secret, message)
    else {
        panic!()
    };
    payload
}

fn through_router(
    path: &PrivateRoute,
    router: &HopKeyPair,
    target: &[u8; 32],
    message: AppMessage,
) -> AppMessage {
    let packet = OverlayPacket::Message {
        return_route: None,
        message,
    }
    .to_bytes()
    .unwrap();
    let (addr, outer) = build_private_route_envelope(None, path, &packet).unwrap();
    assert_eq!(addr, path.hops[0].addr);
    let PeelOutcome::Forward {
        next_addr,
        envelope,
        ..
    } = peel_onion_layer(router.secret_bytes(), &outer).unwrap()
    else {
        panic!()
    };
    assert_eq!(next_addr, format_tunnel_addr(&path.target_pk));
    assert!(peel_onion_layer(router.secret_bytes(), &envelope).is_err());
    let PeelOutcome::DeliverLocal { route_id, payload } =
        peel_onion_layer(target, &envelope).unwrap()
    else {
        panic!()
    };
    assert_eq!(route_id, Some(path.route_id));
    let OverlayPacket::Message {
        return_route: None,
        message,
    } = OverlayPacket::from_bytes(&payload).unwrap()
    else {
        panic!()
    };
    message
}

#[test]
fn linked_history_automatic_pages_are_scoped_replay_safe_and_resume_after_loss() {
    use crate::device_history::import;
    use wbg_vault::vault::device_link::{
        chat::Handoff,
        history::feed::{Pending, Request, Route},
    };
    let original = tempdir().unwrap();
    let alice = IdentityKeyPair::generate().unwrap();
    let bob = IdentityKeyPair::generate().unwrap();
    let source = vault(original.path(), &alice);
    let contact = conversation_with(&source, &alice, &bob);
    let other = conversation_with(&source, &alice, &IdentityKeyPair::generate().unwrap());
    let (root, second) = (tempdir().unwrap(), tempdir().unwrap());
    let (phone, device) = linked(&source, &alice, root.path());
    let now = unix_ms() / 1000;
    let (router, desktop, mobile) = (
        HopKeyPair::generate().unwrap(),
        HopKeyPair::generate().unwrap(),
        HopKeyPair::generate().unwrap(),
    );
    let relay = RouteHop::new("127.0.0.1:48019", router.public_key());
    let pins = Route {
        relay: relay.hop_pk,
        owner: desktop.public_key(),
    };
    let seal = |to: &[u8; 32], bytes: &[u8]| Envelopes.seal(to, bytes);
    let share = |db: &VaultDb, key: &[u8; 32], id: &str, prior: Option<&str>| {
        let code = db.request_linked_catchup(prior, now).unwrap();
        let wire = source
            .share_linked_history(&alice, key, &code, (id, pins), now, seal)
            .unwrap();
        import(db, &SealedEnvelope::from_wire_bytes(wire).unwrap()).unwrap()
    };
    let first = share(&phone, &device, &contact, None);
    assert_eq!(first.histories[0].messages.len(), 2);
    let (tablet, key2) = linked(&source, &alice, second.path());
    share(&tablet, &key2, &contact, None);
    assert!(phone.history_subscriptions([99; 32]).unwrap().is_empty());
    let address = "127.0.0.1:48021".parse().unwrap();
    assert!(
        phone
            .remember_history_router(&contact, address, [99; 32])
            .is_err()
    );
    assert!(phone.history_routers().unwrap().is_empty());
    phone
        .remember_history_router(&contact, address, pins.relay)
        .unwrap();
    assert!(tablet.history_routers().unwrap().is_empty());
    let sub = phone
        .history_subscriptions(pins.relay)
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!(sub.owner_hop(), pins.owner);
    let transit = |payload, target: &HopKeyPair| {
        let path = route(&relay, target.public_key()).unwrap();
        let AppMessage::DeviceHistory { payload } = through_router(
            &path,
            &router,
            target.secret_bytes(),
            AppMessage::DeviceHistory { payload },
        ) else {
            panic!()
        };
        payload
    };
    let start = |db: &VaultDb| {
        db.pull_history(&sub, mobile.public_key(), now, seal)
            .unwrap()
    };
    // A matching grant alone cannot authorize unattended export on a
    // restored desktop. A rejected pull must not consume the request.
    let (_, wire) = start(&phone);
    let bytes = Envelopes.open(&alice, &wire).unwrap();
    let query = Request::parse(&bytes, pins.owner).unwrap();
    let marker = original.path().join("device-links.local");
    let aside = original.path().join("held-marker");
    std::fs::rename(&marker, &aside).unwrap();
    assert!(
        source
            .answer_history_pull(&alice, &query, now, seal)
            .is_err()
    );
    std::fs::rename(&aside, &marker).unwrap();
    assert!(
        source
            .answer_history_pull(&alice, &query, now, seal)
            .is_ok()
    );
    // An accidental new request cannot replace an existing checkpoint.
    // Rejecting the copy on the phone must leave automatic pulls working.
    let again = phone.request_linked_catchup(None, now).unwrap();
    let resend =
        |route| source.share_linked_history(&alice, &device, &again, (&contact, route), now, seal);
    assert!(
        resend(Route {
            relay: [99; 32],
            ..pins
        })
        .is_err()
    );
    assert!(
        resend(Route {
            owner: [99; 32],
            ..pins
        })
        .is_err()
    );
    let conflict = SealedEnvelope::from_wire_bytes(resend(pins).unwrap()).unwrap();
    assert!(import(&phone, &conflict).is_err());
    let (_, retry) = start(&phone);
    let request = Request::parse(&Envelopes.open(&alice, &retry).unwrap(), pins.owner).unwrap();
    assert!(
        source
            .answer_history_pull(&alice, &request, now, seal)
            .is_ok()
    );
    // A continuation on this same route preserves the saved address and
    // cannot make an already consumed automatic request usable again.
    share(&phone, &device, &contact, Some(&contact));
    assert_eq!(phone.history_routers().unwrap()[0].address, address);
    assert!(
        source
            .answer_history_pull(&alice, &request, now, seal)
            .is_err()
    );
    let answer = |query: Vec<u8>| {
        let bytes = Envelopes.open(&alice, &transit(query, &desktop)).unwrap();
        let req = Request::parse(&bytes, pins.owner).unwrap();
        assert_eq!(req.relay(), pins.relay);
        assert_eq!(req.hop(), mobile.public_key());
        let wire = source.answer_history_pull(&alice, &req, now, seal).unwrap();
        assert!(wire.len() <= 16384);
        assert!(source.answer_history_pull(&alice, &req, now, seal).is_err());
        transit(wire, &mobile)
    };
    let accept = |db: &VaultDb, p: &mut Pending<'_>, wire: &[u8]| {
        let sealed = SealedEnvelope::from_wire_bytes(wire.to_vec()).unwrap();
        db.accept_history_pull(p, now, |s| {
            sealed
                .open_with_x25519(s)
                .map_err(|_| wbg_vault::VaultError::InvalidInput("wrong recipient".into()))
        })
    };
    let mut text = source
        .get_message(&format!("{contact}-first"))
        .unwrap()
        .unwrap();
    for i in 0..4 {
        text.message_id = format!("new-{i}");
        text.created_at_ms = 50 + i;
        text.body = format!("{i}{}", "\n".repeat(8191));
        assert!(source.put_message(&text).unwrap());
    }
    let (old, query) = start(&phone);
    let mut bytes = Envelopes.open(&alice, &query).unwrap();
    let request = Request::parse(&bytes, pins.owner).unwrap();
    // The original must reject a future request without spending it.
    // The exact same sealed request succeeds once its issue second arrives.
    assert!(
        source
            .answer_history_pull(&alice, &request, now - 2, seal)
            .is_err()
    );
    assert!(phone.check_history_retry(&old, now + 2).is_ok());
    assert!(phone.check_history_retry(&old, now + 61).is_err());
    assert!(
        source
            .answer_history_pull(&alice, &request, now + 61, seal)
            .is_err()
    );
    let wrong = Request::parse(&bytes, [8; 32]).unwrap();
    assert!(
        source
            .answer_history_pull(&alice, &wrong, now, seal)
            .is_err()
    );
    bytes[200] ^= 1;
    assert!(
        source
            .answer_history_pull(
                &alice,
                &Request::parse(&bytes, pins.owner).unwrap(),
                now,
                seal
            )
            .is_err()
    );
    let lost = answer(query);
    drop((old, phone));
    let mut phone = VaultDb::open_existing(root.path(), b"separate fixture").unwrap();
    let hints = phone.history_routers().unwrap();
    assert_eq!(hints.len(), 1);
    assert_eq!(hints[0].contact, contact);
    assert_eq!(hints[0].address, address);
    assert_eq!(hints[0].relay, pins.relay);
    assert!(phone.linked_unopened_counts().unwrap().is_empty());
    for i in 0..4 {
        if i == 2 {
            drop(phone);
            phone = VaultDb::open_existing(root.path(), b"separate fixture").unwrap();
        }
        let (mut pending, wire) = start(&phone);
        let reply = answer(wire);
        assert!(accept(&phone, &mut pending, &lost).is_err());
        let update = accept(&phone, &mut pending, &reply).unwrap().expect("page");
        assert!(update.roster.approved.contains(&key2));
        assert_eq!(update.histories[0].catch_up, Some(i < 3));
        assert!(accept(&phone, &mut pending, &reply).is_err());
        assert_eq!(
            phone.linked_unopened_counts().unwrap().get(&contact),
            Some(&(i + 1))
        );
    }
    assert_eq!(
        phone
            .linked_history_for(Some(&contact))
            .unwrap()
            .messages
            .len(),
        6
    );
    assert!(phone.linked_history_for(Some(&other)).is_err());
    // A manual copy can arrive after a live rename. Keep only the
    // overlapping chat's synced name, even after restarting the phone.
    let labels = |db: &VaultDb, ids: &[&str]| {
        let code = db.request_linked_history(now).unwrap();
        crate::device_history::export_contacts(&source, &alice, &device, &code, ids).unwrap()
    };
    let stale = labels(&phone, &[&contact, &other]);
    assert!(
        source
            .set_contact_display_name(&contact, "Pilot", Some("New name"))
            .unwrap()
    );
    let (mut pending, wire) = start(&phone);
    accept(&phone, &mut pending, &answer(wire))
        .unwrap()
        .unwrap();
    drop(phone);
    let phone = VaultDb::open_existing(root.path(), b"separate fixture").unwrap();
    let applied = import(&phone, &stale).unwrap();
    assert_eq!((applied.contacts_only, applied.kept_names), (1, 1));
    assert!(import(&phone, &stale).is_err());
    assert_eq!(
        phone.linked_history_for(Some(&contact)).unwrap().alias,
        "New name"
    );
    assert!(
        phone
            .linked_history_for(Some(&other))
            .unwrap()
            .messages
            .is_empty()
    );
    assert!(!phone.history_sync_configured(&other).unwrap());
    assert_eq!(phone.linked_unopened_counts().unwrap()[&contact], 4);
    // This protection ends with the request. A fresh manual update can
    // still restore the name, even when the wall clock has not advanced.
    assert!(
        source
            .set_contact_display_name(&contact, "New name", None)
            .unwrap()
    );
    let fresh = import(&phone, &labels(&phone, &[&contact])).unwrap();
    assert_eq!((fresh.contacts_only, fresh.kept_names), (1, 0));
    assert_eq!(
        phone.linked_history_for(Some(&contact)).unwrap().alias,
        "Pilot"
    );
    source
        .edit_message("new-0", &contact, "edited", 100)
        .unwrap();
    source
        .apply_tombstone("new-1", &contact, 101, |_, _| None)
        .unwrap();
    text.message_id = "late".into();
    text.created_at_ms = 1;
    text.body = "backdated".into();
    source.put_message(&text).unwrap();
    for _ in 0..2 {
        let (mut pending, wire) = start(&phone);
        let result = accept(&phone, &mut pending, &answer(wire))
            .unwrap()
            .expect("page");
        let rows = &result.histories[0].messages;
        assert_eq!(rows.len(), 6);
        for body in ["edited", "backdated"] {
            assert_eq!(rows.iter().filter(|m| m.body == body).count(), 1);
        }
        assert_eq!(phone.linked_unopened_counts().unwrap()[&contact], 4);
    }
    let opened = phone.open_only_unread_chat(&contact).unwrap();
    assert_eq!(opened.new_positions.len(), 4);
    assert!(phone.linked_unopened_counts().unwrap().is_empty());
    // A manual continuation is still usable after an unchanged sync.
    // A verified advance for this chat makes its saved code obsolete.
    let code = phone.request_linked_catchup(Some(&contact), now).unwrap();
    let manual =
        crate::device_history::catch_up(&source, &alice, &device, &code, &contact).unwrap();
    let (mut idle, wire) = start(&phone);
    let idle_reply = answer(wire);
    accept(&phone, &mut idle, &idle_reply).unwrap().unwrap();
    assert!(!idle.advanced());
    assert!(phone.check_history_retry(&idle, now).is_err());
    assert!(phone.pending_linked_update(now).unwrap().code == code);
    source
        .edit_message("new-0", &contact, "edited again", 102)
        .unwrap();
    text.sender_id = alice.account_id().to_wbg0_string();
    text.message_id = "sent-elsewhere".into();
    text.body = "sent from the desktop".into();
    source.put_message(&text).unwrap();
    let (mut pending, wire) = start(&phone);
    assert!(accept(&phone, &mut pending, &idle_reply).is_err());
    assert!(phone.pending_linked_update(now).unwrap().code == code);
    accept(&phone, &mut pending, &answer(wire))
        .unwrap()
        .unwrap();
    assert!(pending.advanced());
    drop(phone);
    let phone = VaultDb::open_existing(root.path(), b"separate fixture").unwrap();
    assert!(phone.pending_linked_update(now).is_err());
    assert!(import(&phone, &manual).is_err());
    // A transfer for another chat must survive this chat advancing again.
    let initial = phone.request_linked_catchup(None, now).unwrap();
    let copy = crate::device_history::catch_up(&source, &alice, &device, &initial, &other).unwrap();
    import(&phone, &copy).unwrap();
    let separate = phone.request_linked_catchup(Some(&other), now).unwrap();
    source
        .edit_message("new-0", &contact, "edited once more", 103)
        .unwrap();
    let (mut progress, wire) = start(&phone);
    accept(&phone, &mut progress, &answer(wire))
        .unwrap()
        .unwrap();
    assert!(progress.advanced());
    assert!(phone.pending_linked_update(now).unwrap().code == separate);
    let copy =
        crate::device_history::catch_up(&source, &alice, &device, &separate, &other).unwrap();
    import(&phone, &copy).unwrap();
    assert!(phone.linked_unopened_counts().unwrap().is_empty());
    let (mut pending, wire) = start(&phone);
    let reply = answer(wire);
    let (_, delayed) = start(&phone);
    let delayed = Request::parse(&Envelopes.open(&alice, &delayed).unwrap(), pins.owner).unwrap();
    phone.forget_linked_history(&contact).unwrap();
    assert!(phone.check_history_retry(&pending, now).is_err());
    assert!(accept(&phone, &mut pending, &reply).is_err());
    assert!(phone.history_routers().unwrap().is_empty());
    assert!(phone.history_subscriptions(pins.relay).unwrap().is_empty());
    assert!(
        phone
            .pull_history(&sub, mobile.public_key(), now, seal)
            .is_err()
    );
    source
        .stop_history_sharing(&alice, &device, &contact)
        .unwrap();
    assert!(
        source
            .answer_history_pull(&alice, &delayed, now, seal)
            .is_err()
    );
    let tablet_sub = tablet
        .history_subscriptions(pins.relay)
        .unwrap()
        .pop()
        .unwrap();
    // The tablet has its own earlier checkpoint. Its large missed texts
    // arrive before the edit, even after the phone's grant was withdrawn.
    for _ in 0..4 {
        let (mut page, wire) = tablet
            .pull_history(&tablet_sub, mobile.public_key(), now, seal)
            .unwrap();
        let update = accept(&tablet, &mut page, &answer(wire))
            .unwrap()
            .expect("page");
        if update.histories[0].catch_up == Some(false) {
            break;
        }
    }
    let current = tablet.linked_history_for(Some(&contact)).unwrap();
    assert_eq!(current.catch_up, Some(false));
    assert_eq!(current.messages.len(), 7);
    assert!(
        current
            .messages
            .iter()
            .any(|m| m.body == "edited once more")
    );
    assert!(
        current
            .messages
            .iter()
            .any(|m| m.outgoing && m.body == "sent from the desktop")
    );
    assert_eq!(tablet.linked_unopened_counts().unwrap()[&contact], 4);
    let (_, wire) = tablet
        .pull_history(&tablet_sub, mobile.public_key(), now, seal)
        .unwrap();
    let req = Request::parse(&Envelopes.open(&alice, &wire).unwrap(), pins.owner).unwrap();
    source.set_dm_blocked(&contact, true).unwrap();
    source.set_dm_blocked(&contact, false).unwrap();
    assert!(source.answer_history_pull(&alice, &req, now, seal).is_err());
    tablet
        .remember_history_router(&contact, address, pins.relay)
        .unwrap();
    share(&tablet, &key2, &contact, Some(&contact));
    assert!(tablet.history_routers().unwrap().is_empty());
    tablet
        .remember_history_router(&contact, address, pins.relay)
        .unwrap();
    drop(tablet);
    let tablet_db = second.path().join("vault.db");
    let backup = second.path().join("before-withdrawal");
    std::fs::copy(&tablet_db, &backup).unwrap();
    let tablet = VaultDb::open_existing(second.path(), b"separate fixture").unwrap();
    let fresh = tablet
        .history_subscriptions(pins.relay)
        .unwrap()
        .pop()
        .unwrap();
    let (mut stale, wire) = tablet
        .pull_history(&fresh, mobile.public_key(), now, seal)
        .unwrap();
    let prior = Request::parse(&Envelopes.open(&alice, &wire).unwrap(), pins.owner).unwrap();
    let in_flight = source
        .answer_history_pull(&alice, &prior, now, seal)
        .unwrap();
    let (mut pending, wire) = tablet
        .pull_history(&fresh, mobile.public_key(), now + 1, seal)
        .unwrap();
    let mut bytes = Envelopes.open(&alice, &wire).unwrap();
    let pull = Request::parse(&bytes, pins.owner).unwrap();
    let wrong = Request::parse(&bytes, [8; 32]).unwrap();
    bytes[200] ^= 1;
    let damaged = Request::parse(&bytes, pins.owner).unwrap();
    source.revoke_device_link(&alice, &key2).unwrap();
    for rejected in [&prior, &req, &wrong, &damaged] {
        assert!(
            source
                .answer_history_pull(&alice, rejected, now + 1, seal)
                .is_err()
        );
    }
    assert!(
        source
            .answer_history_pull(&alice, &pull, now + 62, seal)
            .is_err()
    );
    let notice = source
        .answer_history_pull(&alice, &pull, now + 1, seal)
        .unwrap();
    assert!(
        source
            .answer_history_pull(&alice, &pull, now + 1, seal)
            .is_err()
    );
    let other_notice = source.revoke_device_link(&alice, &device).unwrap();
    assert!(
        tablet
            .accept_history_pull(&mut pending, now + 1, |_| Ok(other_notice.into_bytes()))
            .is_err()
    );
    assert!(tablet.linked_history_for(Some(&contact)).is_ok());
    let sealed = SealedEnvelope::from_wire_bytes(transit(notice, &mobile)).unwrap();
    let receive = |p: &mut Pending<'_>| {
        tablet.accept_history_pull(p, now + 1, |s| {
            sealed
                .open_with_x25519(s)
                .map_err(|_| wbg_vault::VaultError::InvalidInput("wrong recipient".into()))
        })
    };
    assert!(receive(&mut pending).unwrap().is_none());
    assert!(receive(&mut pending).is_err());
    assert!(accept(&tablet, &mut stale, &in_flight).is_err());
    drop(tablet);
    let locked = VaultDb::open_existing(second.path(), b"separate fixture").unwrap();
    assert!(matches!(locked.device_link_state(now+2).unwrap(),
        wbg_vault::vault::device_link::LinkState::Revoked {device, cleanup_available: true, ..} if device == key2));
    assert!(locked.linked_contacts().is_err());
    assert!(locked.linked_history_for(Some(&contact)).is_err());
    assert!(locked.history_subscriptions(pins.relay).is_err());
    assert!(locked.history_routers().is_err());
    drop(locked);
    // Replace only the stopped database. Do not contact the original
    // or re-enter the notice before checking the restored profile.
    std::fs::copy(&backup, &tablet_db).unwrap();
    let locked = VaultDb::open_existing(second.path(), b"separate fixture").unwrap();
    assert!(matches!(locked.resume_device_link(now + 2).unwrap(),
        wbg_vault::vault::device_link::LinkState::Revoked {device, cleanup_available:true, ..} if device == key2));
    assert!(locked.linked_history_for(Some(&contact)).is_err());
    assert!(locked.request_linked_history(now + 2).is_err());
    assert!(locked.history_subscriptions(pins.relay).is_err());
    // Re-enrolling after an automatic lock clears old copies and grants,
    // even if the user no longer has the original manual notice.
    use wbg_vault::vault::device_link::{LinkRequest, LinkState};
    let LinkState::Pending {
        device: fresh,
        code,
    } = locked
        .replace_withdrawn_link(&key2, alice.account_id(), now + 2)
        .unwrap()
    else {
        panic!()
    };
    let req = LinkRequest::check(&code, &fresh, now + 2).unwrap();
    let proof = source.approve_device_link(&alice, &req, now + 2).unwrap();
    locked
        .finish_device_link(&proof, alice.account_id(), now + 2)
        .unwrap();
    assert!(locked.linked_contacts().unwrap().is_empty());
    assert!(locked.history_subscriptions(pins.relay).unwrap().is_empty());
    assert!(locked.history_routers().unwrap().is_empty());
    assert!(locked.linked_history_for(Some(&contact)).is_err());
    assert!(source.device_revocation_notice(&alice, &key2).is_ok());
    let at = now + 2;
    let request = locked.request_linked_catchup(None, at).unwrap();
    let wire = source
        .share_linked_history(&alice, &fresh, &request, (&other, pins), at, seal)
        .unwrap();
    locked
        .import_linked_history(at, |s| {
            SealedEnvelope::from_wire_bytes(wire)
                .unwrap()
                .open_with_x25519(s)
                .map_err(|_| wbg_vault::VaultError::InvalidInput("wrong recipient".into()))
        })
        .unwrap();
    assert!(locked.linked_history_for(Some(&other)).is_ok());
    assert!(locked.linked_history_for(Some(&contact)).is_err());
    drop(locked);
    // A later rollback still permits manual cleanup of the locked copies.
    std::fs::copy(&backup, &tablet_db).unwrap();
    let locked = VaultDb::open_existing(second.path(), b"separate fixture").unwrap();
    locked
        .apply_device_revocation(&source.device_revocation_notice(&alice, &key2).unwrap())
        .unwrap();
    assert!(matches!(locked.device_link_state(at).unwrap(),
        LinkState::Revoked {device, cleanup_available: false, ..} if device == key2));
}

fn opt_in(
    owner: &VaultDb,
    alice: &IdentityKeyPair,
    peer: &VaultDb,
    bob: &IdentityKeyPair,
    dir: &std::path::Path,
    pin: [u8; 32],
    duration: InboxDuration,
) -> (VaultDb, [u8; 32]) {
    let (phone, key) = linked(owner, alice, dir);
    approve_contact_inbox(
        (owner, alice),
        (peer, bob),
        &phone,
        key,
        pin,
        duration,
        unix_ms() / 1000,
    );
    (phone, key)
}

fn approve_contact_inbox(
    (owner, alice): (&VaultDb, &IdentityKeyPair),
    (peer, bob): (&VaultDb, &IdentityKeyPair),
    phone: &VaultDb,
    key: [u8; 32],
    pin: [u8; 32],
    duration: InboxDuration,
    now: u64,
) {
    let b = bob.account_id();
    let Outcome::Sealed(req) = phone
        .device_text(
            Endpoint::Linked,
            b,
            Action::RequestInbox(pin, duration),
            now,
            &Envelopes,
        )
        .unwrap()
    else {
        panic!()
    };
    assert!(
        owner
            .authorize_synced_text(alice, &key, b, (&req, pin), now, &Envelopes)
            .is_err()
    );
    let grant = owner
        .authorize_inbox_text(alice, &key, b, (&req, pin, duration), now, &Envelopes)
        .unwrap();
    let mismatch = match duration {
        InboxDuration::Preview => InboxDuration::OneDay,
        InboxDuration::OneDay | InboxDuration::DayWithSetup | InboxDuration::PreviewWithReplies => {
            InboxDuration::Preview
        }
        InboxDuration::OneDayWithReplies => InboxDuration::OneDay,
        InboxDuration::DayWithSetupAndReplies => InboxDuration::DayWithSetup,
    };
    if matches!(
        duration,
        InboxDuration::PreviewWithReplies
            | InboxDuration::OneDayWithReplies
            | InboxDuration::DayWithSetupAndReplies
    ) {
        assert!(
            owner
                .authorize_inbox_text(alice, &key, b, (&req, pin, mismatch), now, &Envelopes)
                .is_err()
        );
    }
    let accept = |action| {
        peer.device_text(
            Endpoint::Peer(bob, key),
            alice.account_id(),
            action,
            now,
            &Envelopes,
        )
    };
    assert!(accept(Action::AcceptSync(&grant, pin)).is_err());
    assert!(accept(Action::AcceptInbox(&grant, [42; 32], duration)).is_err());
    assert!(accept(Action::AcceptInbox(&grant, pin, mismatch)).is_err());
    accept(Action::AcceptInbox(&grant, pin, duration)).unwrap();
    assert!(
        phone
            .device_text(
                Endpoint::Linked,
                b,
                Action::Sync(pin, Operation::Poll),
                now,
                &Envelopes
            )
            .is_err()
    );
}

pub(crate) fn enqueue_ordinary(
    peer: &VaultDb,
    a: AccountId,
    b: AccountId,
    message: &str,
    body: &str,
    time: u64,
) {
    enqueue_ordinary_ms(peer, a, b, message, body, time * 1000);
}

fn enqueue_ordinary_ms(
    peer: &VaultDb,
    a: AccountId,
    b: AccountId,
    message: &str,
    body: &str,
    created_ms: u64,
) {
    use wbg_vault::{OutboxEntry, ReceiptState};
    let id = a.to_wbg0_string();
    let session = peer.get_dm_session(&id).unwrap().unwrap();
    let mut msg = peer.get_message(&format!("{id}-first")).unwrap().unwrap();
    msg.message_id = message.into();
    msg.sender_id = b.to_wbg0_string();
    msg.body = body.into();
    msg.created_at_ms = created_ms;
    msg.receipt_state = ReceiptState::QueuedLocal;
    let row = OutboxEntry {
        entry_id: format!("dm:{}", msg.message_id),
        target_id: id,
        packet_bytes: vec![1],
        attempts: 0,
        next_retry_ms: created_ms,
        created_at_ms: created_ms,
    };
    peer.commit_outbound_dm(&session, &msg, &row, &[10; 32])
        .unwrap();
}

#[test]
fn day_inbox_replays_all_receipts_before_sending_another_batch() {
    let pin = HopKeyPair::generate().unwrap().public_key();
    let host = HopKeyPair::generate().unwrap().public_key();
    let (original, remote, mobile) = (tempdir().unwrap(), tempdir().unwrap(), tempdir().unwrap());
    let alice = IdentityKeyPair::generate().unwrap();
    let bob = IdentityKeyPair::generate().unwrap();
    let owner = vault(original.path(), &alice);
    let peer = vault(remote.path(), &bob);
    conversation_with(&owner, &alice, &bob);
    conversation_with(&peer, &bob, &alice);
    let (phone, _) = opt_in(
        &owner,
        &alice,
        &peer,
        &bob,
        mobile.path(),
        pin,
        InboxDuration::OneDay,
    );
    drop(owner);
    let now = unix_ms();
    let send = |id, body| {
        enqueue_ordinary(
            &peer,
            alice.account_id(),
            bob.account_id(),
            id,
            body,
            now / 1000,
        )
    };
    let next = |at| {
        // A different live tunnel cannot consume the head, later copies
        // or a retry. Reconnecting the approved one resumes in place.
        assert!(peer.due_inbox_texts_on(at, &[host]).unwrap().is_empty());
        let due = peer.due_inbox_texts_on(at, &[host, pin]).unwrap();
        assert_eq!(due.len(), 1, "expected one newly eligible text");
        assert_eq!(due[0].relay, pin);
        peer.prepare_inbox_text(&bob, host, &due[0], at, &Envelopes)
            .unwrap()
            .wire
            .unwrap()
    };
    let review = |elapsed| {
        peer.inbox_destinations(&bob, alice.account_id(), now / 1000 + elapsed)
            .unwrap()
            .pop()
            .unwrap()
    };
    send("dm-731-1234abcd", "first");
    let initial = review(0);
    assert_eq!((initial.queued, initial.prepared), (1, 0));
    let first = next(now);
    assert!(
        peer.stop_inbox_delivery(
            &bob,
            alice.account_id(),
            &initial.device,
            &initial.revision,
            now / 1000,
            &Envelopes
        )
        .is_err()
    );
    send("dm-732-1234abcd", "second");
    let second = next(now + 1000);
    send("dm-733-1234abcd", "third");
    let pair = review(1);
    assert_eq!((pair.queued, pair.prepared), (3, 2));
    let mut wires = vec![first, second];
    if cfg!(feature = "android-app") {
        send("dm-734-1234abcd", "fourth");
        send("dm-735-1234abcd", "fifth");
        wires.push(next(now + 1500));
        wires.push(next(now + 1750));
        let full = review(2);
        assert_eq!((full.queued, full.prepared), (5, 4));
    }
    assert!(peer.due_inbox_texts(now + 2000).unwrap().is_empty());
    let read = |phone: &VaultDb, wire: &[u8]| {
        let Outcome::Live(update) = phone
            .device_text(
                Endpoint::Linked,
                bob.account_id(),
                Action::Inbox(pin, Operation::Receive(wire)),
                now / 1000,
                &Envelopes,
            )
            .unwrap()
        else {
            panic!()
        };
        update
    };
    // Reverse delivery and lose all receipts across restart.
    let mut updates: Vec<_> = wires.iter().rev().map(|wire| read(&phone, wire)).collect();
    updates.reverse();
    assert!(updates.iter().all(|update| update.incoming.is_some()));
    drop(phone);
    let phone = VaultDb::open_existing(mobile.path(), b"separate fixture").unwrap();
    for (wire, saved) in wires.iter().zip(&updates) {
        let replay = read(&phone, wire);
        assert!(replay.incoming.is_none() && replay.outbound == saved.outbound);
    }
    let acknowledge = |update: &Update, elapsed| {
        peer.receive_inbox_text(
            &bob,
            host,
            &[pin],
            update.outbound.as_deref().unwrap(),
            now / 1000 + elapsed,
            &Envelopes,
        )
    };
    for update in &updates[1..] {
        assert!(acknowledge(update, 2).unwrap().next_text.is_none());
        assert!(acknowledge(update, 2).is_err());
        assert!(peer.due_inbox_texts(now + 2000).unwrap().is_empty());
    }
    let pending = review(2);
    assert_eq!((pending.queued, pending.prepared), (2, 1));
    assert!(peer.due_inbox_texts(now + 3000).unwrap().is_empty());
    assert!(next(now + 4000) == wires[0]);
    assert!(review(4).revision == pending.revision);
    assert!(acknowledge(&updates[0], 4).unwrap().next_text.is_some());
    let remaining = review(4);
    assert_eq!((remaining.queued, remaining.prepared), (1, 0));
    let following = next(now + 5000);
    assert!(read(&phone, &following).incoming.is_some());
}

#[cfg(feature = "android-inbox-lab")]
#[tokio::test]
async fn linked_tunnel_loopback_tcp_locked_copy_reopens_without_router() {
    use crate::service::mobile_mail::linked::{copy_on_route, issue_batch, replay};
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    use tokio::net::TcpStream;
    let router_dir = tempdir().unwrap();
    let mut cfg = crate::DaemonConfig::new(router_dir.path());
    cfg.relay_enabled = true;
    cfg.managed_router = true;
    cfg.allow_pinned_remote_relays = true;
    cfg.automatic_relay_discovery = false;
    cfg.allow_mailbox_checks = true;
    cfg.allow_mailbox_copies = true;
    let router = crate::DaemonHandle::spawn(cfg.clone()).await.unwrap();
    let relay = RouteHop::from_peer_spec(&router.peer_spec()).unwrap();
    let sender = OverlayNode::bind_loopback(false).await.unwrap();
    let original = tempdir().unwrap();
    let remote = tempdir().unwrap();
    // The profile lease requires a private parent even on shared test hosts.
    let mobile = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let dir = mobile.path();
    let profile = dir.join("device-link");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&profile)
        .unwrap();
    let lease = config::lock_link_profile(dir).unwrap();
    let alice = IdentityKeyPair::generate().unwrap();
    let bob = IdentityKeyPair::generate().unwrap();
    let owner = vault(original.path(), &alice);
    let peer = vault(remote.path(), &bob);
    conversation_with(&owner, &alice, &bob);
    conversation_with(&peer, &bob, &alice);
    let (phone, key) = opt_in(
        &owner,
        &alice,
        &peer,
        &bob,
        &profile,
        relay.hop_pk,
        InboxDuration::OneDay,
    );
    let id = bob.account_id();
    let extra = tempdir().unwrap();
    let carol = IdentityKeyPair::generate().unwrap();
    let second = vault(extra.path(), &carol);
    let other = carol.account_id();
    conversation_with(&owner, &alice, &carol);
    conversation_with(&second, &carol, &alice);
    assert!(issue_batch(dir, &phone, &[id, other], &relay, false).is_err());
    approve_contact_inbox(
        (&owner, &alice),
        (&second, &carol),
        &phone,
        key,
        relay.hop_pk,
        InboxDuration::Preview,
        unix_ms() / 1000,
    );
    drop(owner);
    assert!(issue_batch(dir, &phone, &[id, id], &relay, false).is_err());
    assert!(issue_batch(dir, &phone, &[id, other], &relay, true).is_err());
    let batch = issue_batch(dir, &phone, &[id, other], &relay, false).unwrap();
    let ticket = &batch[0];
    let start = u64::from_be_bytes(ticket[..8].try_into().unwrap());
    assert_eq!(batch.len(), 2);
    assert_eq!(batch[1][..8], ticket[..8]);
    assert!(u64::from_be_bytes(batch[1][8..16].try_into().unwrap()) < start + 8 * 3600 * 1000);
    let now = unix_ms();
    assert_eq!(
        u64::from_be_bytes(ticket[8..16].try_into().unwrap()),
        start + 8 * 3600 * 1000
    );
    drop(phone);
    let policy = |root: &Path| device_relay(root, &relay.to_peer_spec());
    assert!(
        copy_on_route::<TcpStream, _>(dir, ticket, policy, |_| async { panic!("active engine") })
            .await
            .is_err()
    );
    drop(lease);
    enqueue_ordinary(
        &peer,
        alice.account_id(),
        id,
        "dm-734-1234abcd",
        "sealed while closed",
        now / 1000,
    );
    let task = peer.due_inbox_texts(now).unwrap().pop().unwrap();
    let delivery = peer
        .prepare_inbox_text(&bob, sender.hop_public_key(), &task, now, &Envelopes)
        .unwrap();
    let payload = delivery.wire.unwrap();
    sender
        .send_message_route(
            None,
            &route(&relay, delivery.remote).unwrap(),
            AppMessage::DeviceText {
                payload: payload.clone(),
            },
        )
        .await
        .unwrap();
    enqueue_ordinary(
        &second,
        alice.account_id(),
        other,
        "dm-735-1234abcd",
        "other sealed text",
        now / 1000,
    );
    let task = second.due_inbox_texts(now).unwrap().pop().unwrap();
    let delivery = second
        .prepare_inbox_text(&carol, sender.hop_public_key(), &task, now, &Envelopes)
        .unwrap();
    sender
        .send_message_route(
            None,
            &route(&relay, delivery.remote).unwrap(),
            AppMessage::DeviceText {
                payload: delivery.wire.unwrap(),
            },
        )
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(4), async {
        while router.overlay().mailbox_counts().await.0 < 2 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let queued = router.overlay().mailbox_counts().await;
    let collected = router.overlay().router_traffic().mailbox_collected;
    for ticket in &batch {
        assert_eq!(
            copy_on_route(dir, ticket, policy, TcpStream::connect)
                .await
                .unwrap(),
            crate::MobileMailboxResult::Copied
        );
    }
    assert_eq!(router.overlay().mailbox_counts().await, queued);
    assert_eq!(
        router.overlay().router_traffic().mailbox_collected,
        collected
    );
    // The first check cannot acknowledge a text while the vault is locked.
    // A second check preserves the first copy and adds three to the same
    // slot. Distinct timestamps keep the expected order independent of tags.
    let later_texts = [
        "later sealed text",
        "third sealed text",
        "fourth sealed text",
    ];
    for (i, body) in later_texts.iter().enumerate() {
        enqueue_ordinary_ms(
            &peer,
            alice.account_id(),
            id,
            &format!("dm-{}-1234abcd", 736 + i),
            body,
            now / 1000 * 1000 + 1 + i as u64,
        );
        let due = peer.due_inbox_texts(now + 1000).unwrap();
        assert_eq!(due.len(), 1);
        let later = peer
            .prepare_inbox_text(
                &bob,
                sender.hop_public_key(),
                &due[0],
                now + 1000,
                &Envelopes,
            )
            .unwrap();
        sender
            .send_message_route(
                None,
                &route(&relay, later.remote).unwrap(),
                AppMessage::DeviceText {
                    payload: later.wire.unwrap(),
                },
            )
            .await
            .unwrap();
    }
    tokio::time::timeout(Duration::from_secs(4), async {
        while router.overlay().mailbox_counts().await.0 < queued.0 + later_texts.len() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    sender.shutdown();
    assert_eq!(
        copy_on_route(dir, ticket, policy, TcpStream::connect)
            .await
            .unwrap(),
        crate::MobileMailboxResult::Copied
    );
    assert_eq!(
        router.overlay().router_traffic().mailbox_collected,
        collected
    );
    router.shutdown().await;
    let saved = std::fs::read(dir.join("linked-mailbox.pending")).unwrap();
    let body = b"sealed while closed";
    assert!(!saved.windows(body.len()).any(|part| part == body));
    let second = std::fs::read(dir.join("linked-mailbox-2.pending")).unwrap();
    assert!(
        !second
            .windows(b"other sealed text".len())
            .any(|part| part == b"other sealed text")
    );
    let phone = VaultDb::open_existing(&profile, b"separate fixture").unwrap();
    // Put an unreadable slot between two good copies. It must neither
    // hide the first committed arrival nor prevent the second one.
    let middle = dir.join("linked-mailbox-2.pending");
    std::fs::rename(&middle, dir.join("linked-mailbox-3.pending")).unwrap();
    std::fs::create_dir(&middle).unwrap();
    let report = replay(dir, &phone, &relay);
    assert!(report.unavailable);
    std::fs::remove_dir(&middle).unwrap();
    let received = report.received;
    assert_eq!(received.len(), 2);
    assert_eq!(received[&id.to_wbg0_string()], 4);
    assert_eq!(received[&other.to_wbg0_string()], 1);
    // Replaying the same still-queued snapshots must not mark either chat new.
    config::write_atomic_0600(&dir.join("linked-mailbox.pending"), &saved).unwrap();
    config::write_atomic_0600(&dir.join("linked-mailbox-2.pending"), &second).unwrap();
    let repeat = replay(dir, &phone, &relay);
    assert!(!repeat.unavailable);
    assert!(repeat.received.is_empty());
    assert!(!dir.join("linked-mailbox.pending").exists());
    assert!(!dir.join("linked-mailbox-2.pending").exists());
    let other_copy = phone
        .linked_history_for(Some(&other.to_wbg0_string()))
        .unwrap();
    assert_eq!(other_copy.messages.len(), 1);
    assert_eq!(other_copy.messages[0].body, "other sealed text");
    let Outcome::Live(retry) = phone
        .device_text(
            Endpoint::Linked,
            id,
            Action::Inbox(relay.hop_pk, Operation::Receive(&payload)),
            unix_ms() / 1000,
            &Envelopes,
        )
        .unwrap()
    else {
        panic!()
    };
    assert!(retry.incoming.is_none() && retry.outbound.is_some());
    assert_eq!(
        phone
            .linked_history_for(Some(&id.to_wbg0_string()))
            .unwrap()
            .messages
            .len(),
        4
    );
    let contact = id.to_wbg0_string();
    assert!(phone.open_only_unread_chat(&contact).is_err());
    assert_eq!(phone.linked_unopened_counts().unwrap().len(), 2);
    drop(phone);

    // With the router stopped, an explicit request opens one chat only
    // when the choice is unambiguous. Normal resume never consumes a page.
    let mut config = crate::DaemonConfig::new(dir);
    config.mobile_media_controls = true;
    config.automatic_relay_discovery = false;
    let app = crate::DaemonHandle::spawn(config).await.unwrap();
    let read = br#"{"passphrase":"separate fixture","read_new_if_single":true}"#;
    let last = br#"{"passphrase":"separate fixture","read_last_chat":true}"#;
    let ambiguous =
        br#"{"passphrase":"separate fixture","read_last_chat":true,"read_new_if_single":true}"#;
    assert!(app.core.resume_inboxes(ambiguous, None).await.is_err());
    let replies = br#"{"passphrase":"separate fixture","read_linked_replies_if_single":true}"#;
    for other in [
        "read_last_chat",
        "read_new_if_single",
        "read_activity_if_single",
    ] {
        let mut mixed: serde_json::Value = serde_json::from_slice(replies).unwrap();
        mixed[other] = serde_json::json!(true);
        assert!(
            app.core
                .resume_inboxes(&serde_json::to_vec(&mixed).unwrap(), None)
                .await
                .is_err()
        );
    }
    let no_replies = app.core.resume_inboxes(replies, None).await.unwrap();
    assert!(no_replies.get("opened").is_none());
    assert_eq!(no_replies["unopened_chats"].as_object().unwrap().len(), 2);
    let both = app.core.resume_inboxes(read, None).await.unwrap();
    assert!(both.get("opened").is_none());
    assert_eq!(both["unopened_chats"].as_object().unwrap().len(), 2);
    let activity = br#"{"passphrase":"separate fixture","read_activity_if_single":true}"#;
    let mixed = app.core.resume_inboxes(activity, None).await.unwrap();
    assert!(mixed.get("opened").is_none());
    assert_eq!(mixed["unopened_chats"], both["unopened_chats"]);
    // No router, no extra unlock and no read receipts. Only a single
    // pending chat may expose its drafts on explicit private resume.
    let queue = br#"{"passphrase":"separate fixture","review_queue_if_single":true}"#;
    let empty = app.core.resume_inboxes(queue, None).await.unwrap();
    assert!(empty.get("reviewed_queue").is_none());
    for (i, id) in [id, other].iter().enumerate() {
        let contact = id.to_wbg0_string();
        let access = empty["inbox_access"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["contact"] == contact)
            .unwrap();
        let stage = serde_json::to_vec(&serde_json::json!({
            "action":"stage_inbox", "linked":true, "device":hex::encode(key),
            "account":alice.account_id().to_wbg0_string(), "contact":contact,
            "consent":true, "inbox_consent":true, "passphrase":"separate fixture",
            "router":"", "input":format!("draft {i}"), "reviewed_until":access["expires_at"]
        }))
        .unwrap();
        let staged = app.core.mobile_device_text(&stage).await.unwrap();
        let plain = app
            .core
            .resume_inboxes(br#"{"passphrase":"separate fixture"}"#, None)
            .await
            .unwrap();
        assert!(plain.get("reviewed_queue").is_none());
        let review = app.core.resume_inboxes(queue, None).await.unwrap();
        assert_eq!(review["unopened_chats"], both["unopened_chats"]);
        assert!(review.get("opened").is_none());
        assert_eq!(review["pending_replies"].as_array().unwrap().len(), i + 1);
        if i == 0 {
            let view = &review["reviewed_queue"];
            assert_eq!(view["contact"], contact);
            assert_eq!(view["queue_after"], staged["queue_after"]);
            assert_eq!(view["reviewed_replies"], serde_json::json!(["draft 0"]));
            assert!(view.get("messages").is_none() && view.get("router").is_none());
        } else {
            assert!(review.get("reviewed_queue").is_none());
        }
    }
    // The user now picks one chat. Ambiguous requests must not consume
    // its reminder, and a stale choice cannot fall back to another chat.
    let read_other = serde_json::json!({
        "action":"history_show", "passphrase":"separate fixture", "include_inbox":true,
        "contact":other.to_wbg0_string(), "first_activity":true
    });
    let open = |request| {
        app.core
            .device_link(serde_json::from_value(request).unwrap(), None)
    };
    for (field, value) in [
        ("include_inbox", serde_json::json!(false)),
        ("offset", serde_json::json!(50)),
        ("contact", serde_json::Value::Null),
        ("first_unopened", serde_json::json!(true)),
        ("first_linked_reply", serde_json::json!(true)),
    ] {
        let mut invalid = read_other.clone();
        invalid[field] = value;
        assert!(open(invalid).await.is_err());
    }
    let chosen = open(read_other.clone()).await.unwrap();
    assert_eq!(chosen["history"]["contact"], other.to_wbg0_string());
    assert_eq!(chosen["new_positions"], serde_json::json!([0]));
    assert!(open(read_other).await.is_err());
    let normal = app
        .core
        .resume_inboxes(br#"{"passphrase":"separate fixture"}"#, None)
        .await
        .unwrap();
    assert!(normal.get("opened").is_none());
    assert_eq!(normal["unopened_chats"][&contact], 4);
    let recent = app.core.resume_inboxes(last, None).await.unwrap();
    assert_eq!(
        recent["opened"]["history"]["contact"],
        other.to_wbg0_string()
    );
    assert_eq!(recent["unopened_chats"][&contact], 4);
    let one = app.core.resume_inboxes(activity, None).await.unwrap();
    assert_eq!(one["opened"]["history"]["contact"], contact);
    assert_eq!(
        one["opened"]["history"]["messages"][0]["body"],
        "sealed while closed"
    );
    for (i, body) in later_texts.iter().enumerate() {
        assert_eq!(one["opened"]["history"]["messages"][i + 1]["body"], *body);
    }
    assert_eq!(
        one["opened"]["new_positions"],
        serde_json::json!([0, 1, 2, 3])
    );
    assert_eq!(one["unopened_chats"], serde_json::json!({}));
    let none = app.core.resume_inboxes(read, None).await.unwrap();
    assert!(none.get("opened").is_none());
    assert_eq!(none["unopened_chats"], serde_json::json!({}));
    app.shutdown().await;

    // Reading both pages offline, relocking and staging drafts must not
    // retire either review. The public access rows never reveal the flags.
    let phone = VaultDb::open_existing(&profile, b"separate fixture").unwrap();
    let directory = || phone.linked_inbox_directory(unix_ms() / 1000).unwrap();
    let both = directory();
    assert_eq!(both.copy_reviews(&relay.hop_pk).len(), 2);
    assert!(both.copy_reviews(&[0; 32]).is_empty());
    assert!(
        !serde_json::to_string(&both.access)
            .unwrap()
            .contains("copy_review")
    );
    let finish = |expires| {
        phone.device_text(
            Endpoint::Linked,
            id,
            Action::Inbox(relay.hop_pk, Operation::FinishCopyReview(expires)),
            unix_ms() / 1000,
            &Envelopes,
        )
    };
    assert!(finish(retry.expires_at + 1).is_err());
    let offline = ForegroundInbox::new(dir, &phone, id, relay.clone());
    assert!(offline.receive_only(false).await.is_err());
    assert_eq!(directory().copy_reviews(&relay.hop_pk).len(), 2);
    let router = crate::DaemonHandle::spawn(cfg).await.unwrap();
    let restored = RouteHop::from_peer_spec(&router.peer_spec()).unwrap();
    assert!(restored.hop_pk == relay.hop_pk);
    let online = ForegroundInbox::new(dir, &phone, id, restored);
    let before = online.ready(false).unwrap();
    assert!(before.copy_review && before.first_unsent && before.queue_after.is_some());
    let checked = online.receive_only(false).await.unwrap();
    assert!(!checked.wait_interrupted && checked.first_unsent && checked.confirmed_replies == 0);
    let done = online.ready(false).unwrap();
    assert!(!done.copy_review && done.outbound.is_none() && done.queue_after == before.queue_after);
    router.shutdown().await;
    assert!(finish(retry.expires_at).is_err());
    assert_eq!(
        directory().copy_reviews(&relay.hop_pk),
        [other.to_wbg0_string()]
    );
    // A delayed duplicate still regenerates its receipt without creating
    // a new review, changing the draft queue or marking the chat unread.
    let Outcome::Live(again) = phone
        .device_text(
            Endpoint::Linked,
            id,
            Action::Inbox(relay.hop_pk, Operation::ImportCopy(&payload)),
            unix_ms() / 1000,
            &Envelopes,
        )
        .unwrap()
    else {
        panic!()
    };
    assert!(again.outbound == retry.outbound && !again.copy_review && again.incoming.is_none());
    assert_eq!(again.queue_after, done.queue_after);
    assert!(phone.linked_unopened_counts().unwrap().is_empty());
}

#[test]
fn device_inbox_contact_rollback_cannot_retry_a_revoked_copy() {
    check_inbox_withdrawal_after_restore(false);
}

#[test]
fn device_inbox_contact_rollback_cannot_retry_locally_stopped_delivery() {
    check_inbox_withdrawal_after_restore(true);
}

fn check_inbox_withdrawal_after_restore(local_stop: bool) {
    let pin = HopKeyPair::generate().unwrap().public_key();
    let host = HopKeyPair::generate().unwrap().public_key();
    let (original, remote, mobile) = (tempdir().unwrap(), tempdir().unwrap(), tempdir().unwrap());
    let alice = IdentityKeyPair::generate().unwrap();
    let bob = IdentityKeyPair::generate().unwrap();
    let (a, b) = (alice.account_id(), bob.account_id());
    let owner = vault(original.path(), &alice);
    let peer = vault(remote.path(), &bob);
    conversation_with(&owner, &alice, &bob);
    conversation_with(&peer, &bob, &alice);
    crate::device_chat::tests::primary_pair(&owner, &alice, &peer, &bob);
    let (linked_db, key) = opt_in(
        &owner,
        &alice,
        &peer,
        &bob,
        mobile.path(),
        pin,
        InboxDuration::OneDay,
    );
    let now = unix_ms() / 1000 + 1;
    let before = "dm-1-1234abcd";
    enqueue_ordinary(&peer, a, b, before, "before", now);
    let pending = peer.due_inbox_texts(now * 1000).unwrap().pop().unwrap();
    let prepare =
        |db: &VaultDb, time| db.prepare_inbox_text(&bob, host, &pending, time, &Envelopes);
    let sealed = prepare(&peer, now * 1000).unwrap().wire.unwrap();
    drop(peer);
    let db = remote.path().join("vault.db");
    let backup = remote.path().join("stopped-copy");
    std::fs::copy(&db, &backup).unwrap();
    let open = || VaultDb::open_existing(remote.path(), b"fixture").unwrap();
    let peer = open();
    let retry = (now + 5) * 1000;
    assert!(prepare(&peer, retry).unwrap().wire == Some(sealed));
    #[cfg(target_os = "linux")]
    let local_marker = std::env::var_os("WBG_DEVICE_PERMISSION_DIR")
        .or_else(|| std::env::var_os("WBG_DEVICE_PERMISSION_BOOT_DIR"))
        .map(|_| {
            use std::os::unix::fs::MetadataExt;
            let path = remote.path().join("device-inboxes.local");
            (path.metadata().unwrap().ino(), std::fs::read(path).unwrap())
        });
    if local_stop {
        let reviewed = peer
            .inbox_destinations(&bob, a, retry / 1000)
            .unwrap()
            .remove(0);
        let notice = peer
            .stop_inbox_delivery(&bob, a, &key, &reviewed.revision, retry / 1000, &Envelopes)
            .unwrap()
            .unwrap();
        // Neither setup nor a first message reached this device.
        let code =
            crate::device_chat::to_code(&SealedEnvelope::from_wire_bytes(notice).unwrap()).unwrap();
        let packet = crate::device_chat::from_code(&code).unwrap();
        assert_eq!(
            linked_db
                .apply_inbox_stop(b, packet.as_wire_bytes(), retry / 1000, &Envelopes)
                .unwrap(),
            reviewed.expires_at
        );
        assert!(
            linked_db
                .linked_inbox_contacts(retry / 1000)
                .unwrap()
                .is_empty()
        );
        assert!(prepare(&peer, retry + 4000).is_err());
        assert!(
            peer.get_outbox_entry(&format!("dm:{before}"))
                .unwrap()
                .is_some()
        );
    } else {
        let withdrawal = owner.revoke_device_link(&alice, &key).unwrap();
        peer.revoke_peer_device_text(&bob, a, &key, &withdrawal)
            .unwrap();
    }
    drop(peer);
    #[cfg(target_os = "linux")]
    if let Some((inode, contents)) = local_marker {
        use std::os::unix::fs::MetadataExt;
        // Only the independent record can distinguish this restored snapshot.
        let path = remote.path().join("device-inboxes.local");
        assert_eq!(path.metadata().unwrap().ino(), inode);
        assert!(std::fs::read(path).unwrap() == contents);
    }
    // Roll back the contents in place, preserving the file identity.
    std::fs::copy(&backup, &db).unwrap();
    let peer = open();
    assert!(
        peer.inbox_destinations(&bob, a, retry / 1000)
            .unwrap()
            .is_empty()
    );
    assert!(prepare(&peer, retry).is_err());
    assert!(peer.due_inbox_texts(retry).unwrap().is_empty());
    let after = "dm-2-1234abcd";
    enqueue_ordinary(&peer, a, b, after, "after", now + 6);
    assert!(peer.due_inbox_texts(retry + 1000).unwrap().is_empty());
    for id in [before, after] {
        assert!(
            peer.get_outbox_entry(&format!("dm:{id}"))
                .unwrap()
                .is_some()
        );
    }
    let fresh = tempdir().unwrap();
    opt_in(
        &owner,
        &alice,
        &peer,
        &bob,
        fresh.path(),
        pin,
        InboxDuration::Preview,
    );
    enqueue_ordinary(&peer, a, b, "dm-3-1234abcd", "new inbox", now + 7);
    let due = peer.due_inbox_texts(retry + 2000).unwrap();
    assert_eq!(due.len(), 1);
    assert!(prepare(&peer, retry + 2000).is_err());
    assert!(
        peer.prepare_inbox_text(&bob, host, &due[0], retry + 2000, &Envelopes)
            .unwrap()
            .wire
            .is_some()
    );
}

// A separate operator snapshots or restores only the named, stopped test
// volumes. Never give this process mount privileges or real account data.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires disposable mounted volumes and a restore operator, see wbg-vault README"]
fn device_inbox_independent_volume_restore() {
    use std::{io::Write, os::unix::fs::MetadataExt, path::PathBuf};
    let lab = PathBuf::from(std::env::var_os("WBG_DEVICE_RESTORE_LAB").unwrap());
    let original = tempfile::tempdir_in(lab.join("owner")).unwrap();
    let remote = tempfile::tempdir_in(lab.join("contact")).unwrap();
    let disks = [original.path(), remote.path()].map(|p| p.metadata().unwrap().dev());
    assert_ne!(disks[0], disks[1]);
    if let Some(dir) = std::env::var_os("WBG_DEVICE_PERMISSION_DIR") {
        assert!(std::env::var_os("WBG_DEVICE_PERMISSION_TPM").is_none());
        assert!(!disks.contains(&PathBuf::from(dir).metadata().unwrap().dev()));
    } else {
        // This test consumes two fresh allocations. Never run it on the
        // machine's physical TPM or silently fall back to local markers.
        assert!(std::env::var_os("WBG_DEVICE_PERMISSION_TPM").is_some());
        assert_eq!(
            std::fs::canonicalize("/sys/class/tpm/tpm0").unwrap(),
            PathBuf::from("/sys/devices/virtual/tpm/tpm0")
        );
    }
    let checkpoint = |step: &str| {
        println!("volume-check {step}");
        std::io::stdout().flush().unwrap();
        let mut reply = String::new();
        std::io::stdin().read_line(&mut reply).unwrap();
        assert!(reply.trim() == step);
    };
    let identity = |dir: &TempDir, marker: &str| {
        ["vault.db", marker].map(|name| {
            let path = dir.path().join(name);
            (
                path.metadata().unwrap().ino(),
                blake3::hash(&std::fs::read(path).unwrap()),
            )
        })
    };
    let alice = IdentityKeyPair::generate().unwrap();
    let bob = IdentityKeyPair::generate().unwrap();
    let (a, b) = (alice.account_id(), bob.account_id());
    let owner = vault(original.path(), &alice);
    let peer = vault(remote.path(), &bob);
    conversation_with(&owner, &alice, &bob);
    conversation_with(&peer, &bob, &alice);
    crate::device_chat::tests::primary_pair(&owner, &alice, &peer, &bob);
    let pin = HopKeyPair::generate().unwrap().public_key();
    let host = HopKeyPair::generate().unwrap().public_key();
    let phone = tempdir().unwrap();
    let (_, key) = opt_in(
        &owner,
        &alice,
        &peer,
        &bob,
        phone.path(),
        pin,
        InboxDuration::OneDay,
    );
    let now = unix_ms() / 1000 + 1;
    let id = "dm-1-1234abcd";
    enqueue_ordinary(&peer, a, b, id, "before", now);
    let pending = peer.due_inbox_texts(now * 1000).unwrap().pop().unwrap();
    let prepare =
        |db: &VaultDb, time| db.prepare_inbox_text(&bob, host, &pending, time, &Envelopes);
    let sealed = prepare(&peer, now * 1000).unwrap().wire.unwrap();
    drop((owner, peer));
    let owner_before = identity(&original, "device-links.local");
    let peer_before = identity(&remote, "device-inboxes.local");
    let open = |dir: &TempDir| VaultDb::open_existing(dir.path(), b"fixture").unwrap();
    let retry = (now + 5) * 1000;
    if std::env::var_os("WBG_DEVICE_PERMISSION_TPM").is_some() {
        checkpoint("disconnect-tpm");
        assert!(!std::path::Path::new("/dev/tpmrm0").exists());
        let owner = open(&original);
        let peer = open(&remote);
        assert_eq!(owner.paused_device_approvals().unwrap(), [key]);
        assert!(owner.revoke_device_link(&alice, &key).is_err());
        assert!(owner.device_revocation_notice(&alice, &key).is_err());
        assert!(prepare(&peer, retry).is_err());
        drop((owner, peer));
        checkpoint("reconnect-tpm");
    }
    checkpoint("snapshot-both");
    let owner = open(&original);
    let peer = open(&remote);
    assert!(owner.paused_device_approvals().unwrap().is_empty());
    assert!(prepare(&peer, retry).unwrap().wire == Some(sealed));
    let signed = owner.revoke_device_link(&alice, &key).unwrap();
    assert_eq!(
        owner
            .prepare_device_notices(&alice, retry, &Envelopes)
            .unwrap(),
        1
    );
    let notice = copies(&owner).pop().unwrap();
    let ack = peer
        .receive_device_sync(&bob, &notice, now + 5, &Envelopes)
        .unwrap()
        .unwrap();
    owner
        .receive_device_sync(&alice, receipt(&ack.reply), now + 5, &Envelopes)
        .unwrap();
    assert!(peer.due_inbox_texts(retry).unwrap().is_empty());
    drop((owner, peer));
    assert!(identity(&original, "device-links.local") != owner_before);
    assert!(identity(&remote, "device-inboxes.local") != peer_before);
    checkpoint("restore-owner");

    assert!(identity(&original, "device-links.local") == owner_before);
    let owner = open(&original);
    let peer = open(&remote);
    assert_eq!(owner.paused_device_approvals().unwrap(), [key]);
    let request = owner
        .recall_device_notice(&alice, &key, b, pin, now + 6, &Envelopes)
        .unwrap();
    let answer = peer
        .receive_device_sync(&bob, &request, now + 6, &Envelopes)
        .unwrap()
        .unwrap();
    owner
        .receive_device_sync(&alice, receipt(&answer.reply), now + 6, &Envelopes)
        .unwrap();
    assert!(owner.device_revocation_notice(&alice, &key).unwrap() == signed);
    drop((owner, peer));
    checkpoint("restore-contact");

    assert!(identity(&remote, "device-inboxes.local") == peer_before);
    let owner = open(&original);
    let peer = open(&remote);
    assert!(owner.device_approvals().unwrap().is_empty());
    assert!(prepare(&peer, retry).is_err());
    assert!(peer.due_inbox_texts(retry).unwrap().is_empty());
    assert!(
        peer.get_outbox_entry(&format!("dm:{id}"))
            .unwrap()
            .is_some()
    );
    let fresh = tempdir().unwrap();
    let (replacement, _) = opt_in(
        &owner,
        &alice,
        &peer,
        &bob,
        fresh.path(),
        pin,
        InboxDuration::Preview,
    );
    // Operator time can exceed the synthetic retry interval. A new grant
    // uses the real clock and rejects a send dated before its acceptance.
    let after = (unix_ms() / 1000).max(now + 7);
    enqueue_ordinary(&peer, a, b, "dm-2-1234abcd", "after", after);
    let due = peer.due_inbox_texts(after * 1000).unwrap();
    assert_eq!(due.len(), 1);
    let wire = peer
        .prepare_inbox_text(&bob, host, &due[0], after * 1000, &Envelopes)
        .unwrap()
        .wire
        .unwrap();
    let receive = || {
        let Outcome::Live(update) = replacement
            .device_text(
                Endpoint::Linked,
                b,
                Action::Inbox(pin, Operation::Receive(&wire)),
                after,
                &Envelopes,
            )
            .unwrap()
        else {
            panic!()
        };
        update
    };
    let delivered = receive();
    assert!(
        delivered
            .incoming
            .as_ref()
            .is_some_and(|msg| msg.body == "after")
    );
    assert!(receive().incoming.is_none());
    peer.receive_inbox_text(
        &bob,
        host,
        &[pin],
        delivered.outbound.as_deref().unwrap(),
        after,
        &Envelopes,
    )
    .unwrap();
    assert!(prepare(&peer, after * 1000).is_err());
    assert!(peer.due_inbox_texts((after + 5) * 1000).unwrap().is_empty());
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "set WBG_DEVICE_PERMISSION_DIR to a new private test directory on another filesystem"]
fn device_storage_retirement_ends_links_and_hosted_sessions_without_the_disk() {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    use wbg_vault::vault::device_link::PermissionScope::{Inboxes, Links};
    let store = std::path::PathBuf::from(std::env::var_os("WBG_DEVICE_PERMISSION_DIR").unwrap());
    let create_store = || {
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&store)
            .unwrap()
    };
    create_store(); // Refuse any existing directory, even if empty.
    let saved = tempfile::tempdir_in(store.parent().unwrap()).unwrap();
    let (original, remote, mobile) = (tempdir().unwrap(), tempdir().unwrap(), tempdir().unwrap());
    for dir in [&original, &remote] {
        std::fs::OpenOptions::new()
            .write(true)
            .mode(0o600)
            .create_new(true)
            .open(dir.path().join("daemon.lock"))
            .unwrap();
    }
    let alice = IdentityKeyPair::generate().unwrap();
    let bob = IdentityKeyPair::generate().unwrap();
    let (a, b) = (alice.account_id(), bob.account_id());
    let owner = vault(original.path(), &alice);
    let peer = vault(remote.path(), &bob);
    conversation_with(&owner, &alice, &bob);
    conversation_with(&peer, &bob, &alice);
    crate::device_chat::tests::primary_pair(&owner, &alice, &peer, &bob);
    let pin = HopKeyPair::generate().unwrap().public_key();
    let (phone, key) = opt_in(
        &owner,
        &alice,
        &peer,
        &bob,
        mobile.path(),
        pin,
        InboxDuration::OneDay,
    );
    let (_, second) = linked(&owner, &alice, tempdir().unwrap().path());
    let (_, unrelated) = linked(&peer, &bob, tempdir().unwrap().path());
    let now = unix_ms() / 1000 + 1;
    let host = HopKeyPair::generate().unwrap().public_key();
    enqueue_ordinary(&peer, a, b, "dm-1-1234abcd", "before", now);
    let pending = peer.due_inbox_texts(now * 1000).unwrap().pop().unwrap();
    assert!(
        peer.prepare_inbox_text(&bob, host, &pending, now * 1000, &Envelopes)
            .unwrap()
            .wire
            .is_some()
    );
    assert!(owner.retire_device_storage(&alice, Links).is_err());
    assert!(peer.retire_device_storage(&bob, Inboxes).is_err());
    std::fs::rename(&store, saved.path().join("lost")).unwrap();
    assert!(owner.retire_device_storage(&bob, Links).is_err());
    assert!(owner.retire_device_storage(&alice, Inboxes).is_err());
    assert!(owner.revoke_device_link(&alice, &key).is_err());
    drop((owner, peer));
    let retire =
        |dir: &TempDir, scope| crate::config::retire_device_storage(dir.path(), b"fixture", scope);
    let lease = crate::config::lock_initialized_profile(original.path()).unwrap();
    assert!(matches!(
        retire(&original, Links),
        Err(crate::DaemonError::DataDirInUse)
    ));
    drop(lease);
    assert!(crate::config::retire_device_storage(original.path(), b"wrong", Links).is_err());
    assert_eq!(retire(&original, Links).unwrap(), 2);
    assert_eq!(retire(&remote, Inboxes).unwrap(), 1);
    assert!(retire(&original, Links).is_err());
    let owner = VaultDb::open_existing(original.path(), b"fixture").unwrap();
    let peer = VaultDb::open_existing(remote.path(), b"fixture").unwrap();
    assert!(owner.device_approvals().unwrap().is_empty());
    assert!(owner.device_revocation_notice(&alice, &second).is_ok());
    let notice = owner.device_revocation_notice(&alice, &key).unwrap();
    phone.apply_device_revocation(&notice).unwrap();
    // A recovered volume cannot resurrect retired sessions, even before
    // the signed withdrawal arrives. The other role still has its grant.
    let lost = saved.path().join("lost");
    std::fs::rename(&lost, &store).unwrap();
    assert_eq!(peer.device_approvals().unwrap(), [unrelated]);
    assert!(peer.paused_device_approvals().unwrap().is_empty());
    let retry = (now + 5) * 1000;
    assert!(peer.due_inbox_texts(retry).unwrap().is_empty());
    assert!(
        peer.prepare_inbox_text(&bob, host, &pending, retry, &Envelopes)
            .is_err()
    );
    assert!(peer.get_outbox_entry("dm:dm-1-1234abcd").unwrap().is_some());
    std::fs::rename(&store, &lost).unwrap();
    assert_eq!(
        owner
            .prepare_device_notices(&alice, retry, &Envelopes)
            .unwrap(),
        1
    );
    let wire = copies(&owner).pop().unwrap();
    let ack = peer
        .receive_device_sync(&bob, &wire, now + 5, &Envelopes)
        .unwrap()
        .unwrap();
    owner
        .receive_device_sync(&alice, receipt(&ack.reply), now + 5, &Envelopes)
        .unwrap();
    assert!(copies(&owner).is_empty());
    assert!(!store.exists());
    create_store();
    let fresh = tempdir().unwrap();
    opt_in(
        &owner,
        &alice,
        &peer,
        &bob,
        fresh.path(),
        pin,
        InboxDuration::Preview,
    );
    assert_eq!(owner.device_approvals().unwrap().len(), 1);
    assert!(owner.device_revocation_notice(&alice, &key).is_ok());
    enqueue_ordinary(&peer, a, b, "dm-2-1234abcd", "after", now + 6);
    assert_eq!(peer.due_inbox_texts(retry + 1000).unwrap().len(), 1);
    assert!(
        peer.prepare_inbox_text(&bob, host, &pending, retry + 1000, &Envelopes)
            .is_err()
    );
}

#[test]
fn device_inbox_missing_contact_marker_rejects_live_poll_and_replay() {
    let pin = HopKeyPair::generate().unwrap().public_key();
    let (pair, grant) = Pair::grant(RouteHop::new("127.0.0.1:48572", pin), false);
    let peer = VaultDb::open_existing(pair.remote.path(), b"fixture").unwrap();
    pair.accept(&peer, &grant);
    let run = |action| {
        peer.device_text(
            Endpoint::Peer(&pair.bob, pair.key),
            pair.alice.account_id(),
            action,
            unix_ms() / 1000,
            &Envelopes,
        )
    };
    assert!(run(Action::Live(pin, Operation::Poll)).is_ok());
    std::fs::remove_file(pair.remote.path().join("device-inboxes.local")).unwrap();
    assert!(run(Action::Live(pin, Operation::Poll)).is_err());
    assert!(run(Action::AcceptLive(&grant, pin)).is_err());
}

#[test]
fn device_inbox_linked_device_can_start_without_a_contact_text() {
    let (original, remote, mobile, tablet) = (
        tempdir().unwrap(),
        tempdir().unwrap(),
        tempdir().unwrap(),
        tempdir().unwrap(),
    );
    let alice = IdentityKeyPair::generate().unwrap();
    let bob = IdentityKeyPair::generate().unwrap();
    let a = alice.account_id();
    let b = bob.account_id();
    let pin = HopKeyPair::generate().unwrap().public_key();
    let host = HopKeyPair::generate().unwrap().public_key();
    let owner = vault(original.path(), &alice);
    let peer = vault(remote.path(), &bob);
    conversation_with(&owner, &alice, &bob);
    conversation_with(&peer, &bob, &alice);
    crate::device_chat::tests::primary_pair(&owner, &alice, &peer, &bob);
    let enroll = |dir| {
        opt_in(
            &owner,
            &alice,
            &peer,
            &bob,
            dir,
            pin,
            InboxDuration::Preview,
        )
    };
    let (phone, phone_key) = enroll(mobile.path());
    let (second, tablet_key) = enroll(tablet.path());
    drop(owner);
    let now = unix_ms() / 1000;
    let step = |db: &VaultDb, op, at| {
        db.device_text(Endpoint::Linked, b, Action::Inbox(pin, op), at, &Envelopes)
    };
    let live = |result| {
        let Outcome::Live(update) = result else {
            panic!()
        };
        update
    };
    assert!(step(&phone, Operation::Send("too early"), now).is_err());
    let poll = live(step(&phone, Operation::Poll, now).unwrap());
    let address = "127.0.0.1:48021".parse().unwrap();
    let contact = b.to_wbg0_string();
    assert!(
        phone
            .remember_inbox_router(&contact, address, pin, now)
            .is_err()
    );
    let hint = |db: &VaultDb, at| {
        serde_json::to_value(db.saved_inbox(&b.to_wbg0_string(), at).unwrap()).unwrap()
    };
    assert_eq!(
        hint(&phone, now),
        serde_json::json!({"state":"waiting","expires_at":poll.expires_at,
            "setup":{"kind":"requested","approve_by":poll.expires_at,
                "duration":"preview","shared_route":false}})
    );
    let account = a.to_wbg0_string();
    let key = hex::encode(phone_key);
    let until = poll.expires_at;
    let name = |db: &VaultDb, device: &str, deadline, label: &str, at| {
        db.name_linked_inbox(&account, device, &contact, deadline, label, at)
    };
    assert!(name(&phone, &key, until, "Bob", now).is_err());
    let target = HopKeyPair::from_secret_bytes(*poll.tunnel_secret).public_key();
    let initial = peer.due_inbox_texts(now * 1000).unwrap();
    assert_eq!(initial.len(), 2);
    let prepare = |db: &VaultDb, task, at: u64| {
        db.prepare_inbox_text(&bob, host, task, at * 1000, &Envelopes)
    };
    let mut first = None;
    let mut missed = None;
    for task in &initial {
        let next = prepare(&peer, task, now).unwrap();
        if next.remote == target {
            first = next.wire;
        } else {
            missed = next.wire;
        }
    }
    let wire = first.unwrap();
    assert!(step(&second, Operation::Receive(&wire), now).is_err());
    let opened = live(step(&phone, Operation::Receive(&wire), now).unwrap());
    assert_eq!(opened.remote, Some(host));
    assert!(!opened.delivered && opened.incoming.is_none());
    assert!(
        phone
            .remember_inbox_router(&contact, address, host, now)
            .is_err()
    );
    assert_eq!(
        phone
            .remember_inbox_router(&contact, address, pin, now)
            .unwrap(),
        poll.expires_at
    );
    assert!(phone.linked_contacts().unwrap().is_empty());
    // The original is off. Save the ID and a local name only after the
    // signed setup has arrived, without advancing or using the inbox.
    assert!(name(&phone, &hex::encode(tablet_key), until, "Bob", now).is_err());
    assert!(name(&phone, &key, until - 1, "Bob", now).is_err());
    assert!(name(&phone, &key, until, "Bob", until).is_err());
    assert!(name(&phone, &key, until, "Bob\n", now).is_err());
    assert!(phone.linked_contacts().unwrap().is_empty());
    name(&phone, &key, until, "Bob", now).unwrap();
    assert!(name(&phone, &key, until, "Changed", now).is_err());
    assert_eq!(hint(&phone, now)["state"], "ready");
    assert!(phone.linked_unopened_counts().unwrap().is_empty());
    assert!(second.linked_contacts().unwrap().is_empty());
    assert!(peer.due_inbox_texts(now * 1000 + 3999).unwrap().is_empty());
    drop(peer);
    drop(phone);
    let peer = VaultDb::open_existing(remote.path(), b"fixture").unwrap();
    let phone = VaultDb::open_existing(mobile.path(), b"separate fixture").unwrap();
    let before = phone.linked_history_for(Some(&contact)).unwrap();
    assert!(before.messages.is_empty() && before.alias == "Bob");
    let directory = phone.linked_contacts().unwrap();
    assert_eq!(directory.len(), 1);
    assert!(directory[0].named_here && !directory[0].history_shared);
    let retry = now + 4;
    let tasks = peer.due_inbox_texts(retry * 1000).unwrap();
    let repeated = tasks
        .iter()
        .map(|p| prepare(&peer, p, retry).unwrap())
        .find(|p| p.remote == target)
        .unwrap();
    assert_eq!(repeated.wire.as_deref(), Some(wire.as_slice()));
    let again = live(step(&phone, Operation::Receive(&wire), retry).unwrap());
    assert!(again.outbound == opened.outbound && again.incoming.is_none());
    let receive = |update: &Update| {
        peer.receive_inbox_text(
            &bob,
            host,
            &[pin],
            update.outbound.as_deref().unwrap(),
            retry,
            &Envelopes,
        )
        .unwrap()
    };
    let ack = receive(&again);
    assert!(ack.message_id.is_none() && ack.wire.is_none());
    assert!(
        peer.retry_inbox_setup(&bob, a, phone_key, pin, now + 61)
            .is_err()
    );
    let first_text = live(step(&phone, Operation::Send("from phone"), retry).unwrap());
    drop(phone);
    let phone = VaultDb::open_existing(mobile.path(), b"separate fixture").unwrap();
    let hints = phone.inbox_routers(retry).unwrap();
    assert_eq!(hints.len(), 1);
    assert_eq!(hints[0].address, address);
    assert_eq!(hints[0].relay, pin);
    assert_eq!(hints[0].contact, contact);
    assert!(!hints[0].shared_route);
    assert!(phone.inbox_routers(retry - 1).unwrap().is_empty());
    assert!(
        phone
            .inbox_routers(first_text.expires_at)
            .unwrap()
            .is_empty()
    );
    assert!(second.inbox_routers(retry).unwrap().is_empty());
    phone.forget_inbox_router(&contact).unwrap();
    assert!(phone.inbox_routers(retry).unwrap().is_empty());
    assert_eq!(
        hint(&phone, retry),
        serde_json::json!({"state":"pending","expires_at":first_text.expires_at,
            "reply_count":1,"first_unsent":false})
    );
    assert!(phone.saved_inbox(&b.to_wbg0_string(), retry - 1).is_err());
    assert_eq!(hint(&second, retry)["state"], "waiting");
    let access = |db: &VaultDb, at| {
        serde_json::to_value(db.linked_inbox_directory(at).unwrap().access).unwrap()
    };
    assert_eq!(
        access(&phone, retry),
        serde_json::json!([{"contact":contact,"established":true,"expires_at":first_text.expires_at}])
    );
    assert_eq!(access(&phone, retry - 1), serde_json::json!([]));
    assert_eq!(access(&second, retry)[0]["established"], false);
    assert_eq!(
        serde_json::to_value(phone.linked_inbox_directory(retry).unwrap().pending_replies).unwrap(),
        serde_json::json!([{"contact":contact,"expires_at":first_text.expires_at,
            "reply_count":1,"first_unsent":false}])
    );
    assert_eq!(
        serde_json::to_value(phone.pending_inbox_replies(retry).unwrap()).unwrap(),
        serde_json::json!([{"contact":b.to_wbg0_string(),"expires_at":first_text.expires_at}])
    );
    assert!(phone.pending_inbox_replies(retry - 1).unwrap().is_empty());
    assert!(second.pending_inbox_replies(retry).unwrap().is_empty());
    let resumed = live(step(&phone, Operation::Poll, retry).unwrap());
    assert!(resumed.outbound == first_text.outbound);
    let saved = receive(&first_text);
    let receipt = saved.wire.unwrap();
    assert!(receive(&resumed).message_id.is_none());
    assert!(live(step(&phone, Operation::Receive(&receipt), retry).unwrap()).delivered);
    assert!(phone.pending_inbox_replies(retry).unwrap().is_empty());
    assert_eq!(hint(&phone, retry)["state"], "ready");
    assert_eq!(hint(&phone, first_text.expires_at)["state"], "unconfigured");
    assert_eq!(hint(&phone, retry)["state"], "ready");
    assert_eq!(
        peer.get_message(&saved.message_id.unwrap())
            .unwrap()
            .unwrap()
            .body,
        "from phone"
    );
    assert_eq!(
        phone
            .linked_history_for(Some(&b.to_wbg0_string()))
            .unwrap()
            .messages
            .len(),
        1
    );

    // The tablet missed setup. An ordinary DM bypasses the outstanding
    // introduction and binds the same route, even if setup arrives late.
    assert_eq!(
        phone.linked_history_for(Some(&contact)).unwrap().alias,
        "Bob"
    );
    phone
        .name_linked_contact(&account, &key, &contact, "Bob", true, "")
        .unwrap();
    assert_eq!(
        phone.linked_history_for(Some(&contact)).unwrap().alias,
        contact
    );
    let later = retry + 4;
    let waiting = peer.due_inbox_texts(later * 1000).unwrap();
    assert_eq!(waiting.len(), 1);
    enqueue_ordinary(&peer, a, b, "dm-129-abcd1234", "regular", later);
    assert!(prepare(&peer, &waiting[0], later).is_err());
    let due = peer.due_inbox_texts(later * 1000).unwrap();
    assert_eq!(due.len(), 2);
    let regular = due
        .iter()
        .map(|p| prepare(&peer, p, later).unwrap())
        .find(|p| p.remote != target)
        .unwrap()
        .wire
        .unwrap();
    let received = live(step(&second, Operation::Receive(&regular), later).unwrap());
    assert_eq!(received.incoming.as_ref().unwrap().body, "regular");
    let late = missed.unwrap();
    assert!(step(&second, Operation::Receive(&late), later).is_err());
    let pending = live(step(&second, Operation::Send("unconfirmed"), later).unwrap());
    assert_eq!(second.pending_inbox_replies(later).unwrap().len(), 1);
    assert!(second.expired_inbox_replies(later).unwrap().is_empty());
    // The contact stored the reply, but the tablet never got its receipt.
    let stored = peer
        .receive_inbox_text(
            &bob,
            host,
            &[pin],
            pending.outbound.as_deref().unwrap(),
            later,
            &Envelopes,
        )
        .unwrap()
        .message_id
        .unwrap();
    drop(second);
    let second = VaultDb::open_existing(tablet.path(), b"separate fixture").unwrap();
    let expired =
        || serde_json::to_value(second.expired_inbox_replies(pending.expires_at).unwrap()).unwrap();
    let warning =
        serde_json::json!([{"contact":contact,"expires_at":pending.expires_at,"count":1}]);
    assert_eq!(expired(), warning);
    // A local reply that never reached a connection has no receipt to lose.
    let draft = live(step(&phone, Operation::Stage("never released"), later).unwrap());
    assert!(draft.first_unsent && draft.outbound.is_none());
    assert_eq!(hint(&phone, later)["state"], "pending");
    assert_eq!(phone.pending_inbox_replies(later).unwrap().len(), 1);
    assert!(
        phone
            .expired_inbox_replies(first_text.expires_at)
            .unwrap()
            .is_empty()
    );
    assert!(
        second
            .pending_inbox_replies(pending.expires_at)
            .unwrap()
            .is_empty()
    );
    assert!(second.pending_inbox_replies(later).unwrap().is_empty());
    assert!(step(&second, Operation::Poll, later).is_err());

    let owner = VaultDb::open_existing(original.path(), b"fixture").unwrap();
    let refresh = || {
        let req = second.request_linked_history(unix_ms() / 1000).unwrap();
        let snapshot =
            crate::device_history::export(&owner, &alice, &tablet_key, &req, &[&contact]).unwrap();
        crate::device_history::import(&second, &snapshot).unwrap();
    };
    refresh();
    assert_eq!(expired(), warning);
    let row = peer
        .get_outbox_entry(&format!("device-sync:{stored}"))
        .unwrap()
        .unwrap();
    let crate::types::OutboxJournalTask::RoutePush {
        message: AppMessage::DeviceSync { payload },
        ..
    } = crate::service::decode_cbor_slice(&row.packet_bytes).unwrap()
    else {
        panic!()
    };
    owner
        .receive_device_sync(&alice, &payload, later, &Envelopes)
        .unwrap()
        .unwrap();
    refresh();
    assert_eq!(expired(), serde_json::json!([]));
}

#[tokio::test]
async fn linked_inbox_waits_for_delayed_setup_without_a_text() {
    let router = OverlayNode::bind_loopback(true).await.unwrap();
    let relay = RouteHop::from_peer_spec(&router.peer_spec()).unwrap();
    let host = HopKeyPair::generate().unwrap();
    let node = OverlayNode::bind(node_config(*host.secret_bytes(), &relay))
        .await
        .unwrap();
    node.connect_relay(&router.peer_spec()).await.unwrap();
    let (original, remote, mobile) = (tempdir().unwrap(), tempdir().unwrap(), tempdir().unwrap());
    let alice = IdentityKeyPair::generate().unwrap();
    let bob = IdentityKeyPair::generate().unwrap();
    let owner = vault(original.path(), &alice);
    let peer = vault(remote.path(), &bob);
    conversation_with(&owner, &alice, &bob);
    conversation_with(&peer, &bob, &alice);
    crate::device_chat::tests::primary_pair(&owner, &alice, &peer, &bob);
    let (phone, _) = opt_in(
        &owner,
        &alice,
        &peer,
        &bob,
        mobile.path(),
        relay.hop_pk,
        InboxDuration::Preview,
    );
    drop(owner);
    let inbox = ForegroundInbox::new(mobile.path(), &phone, bob.account_id(), relay.clone());
    #[cfg(feature = "android-inbox-lab")]
    let after_setup = || {
        crate::service::mobile_mail::linked::issue_batch(
            mobile.path(),
            &phone,
            &[bob.account_id()],
            &relay,
            true,
        )
    };
    #[cfg(feature = "android-inbox-lab")]
    assert!(after_setup().is_err());
    let contact = async {
        tokio::time::sleep(INBOX_CHECK + Duration::from_secs(1)).await;
        let now = unix_ms();
        let task = &peer.due_inbox_texts(now).unwrap()[0];
        let setup = peer
            .prepare_inbox_text(&bob, host.public_key(), task, now, &Envelopes)
            .unwrap();
        transmit(&node, &relay, setup.remote, setup.wire.unwrap())
            .await
            .unwrap();
        let AppMessage::DeviceText { payload } = node.recv_message().await.message else {
            panic!()
        };
        let receipt = peer
            .receive_inbox_text(
                &bob,
                host.public_key(),
                &[relay.hop_pk],
                &payload,
                unix_ms() / 1000,
                &Envelopes,
            )
            .unwrap();
        assert!(receipt.message_id.is_none());
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(19), async {
        tokio::join!(inbox.wait_for_setup(), contact)
    })
    .await
    .unwrap();
    let result = result.unwrap();
    assert!(result.established && result.reply == ReplyState::Ready);
    assert!(!result.delivered && !result.wait_interrupted);
    assert_eq!(result.received, 0);
    assert!(inbox.pending_setup().is_err());
    #[cfg(feature = "android-inbox-lab")]
    assert_eq!(after_setup().unwrap().len(), 1);
    node.shutdown();
    router.shutdown();
}

#[tokio::test]
async fn linked_inbox_interrupted_queue_keeps_verified_progress() {
    interrupted_linked_send(true).await;
}

#[tokio::test]
async fn linked_inbox_interrupted_first_reply_stays_pending() {
    interrupted_linked_send(false).await;
}

async fn interrupted_linked_send(confirm_first: bool) {
    let router = OverlayNode::bind_loopback(true).await.unwrap();
    let relay = RouteHop::from_peer_spec(&router.peer_spec()).unwrap();
    let pin = relay.hop_pk;
    let host = HopKeyPair::generate().unwrap();
    let node = OverlayNode::bind(node_config(*host.secret_bytes(), &relay))
        .await
        .unwrap();
    node.connect_relay(&router.peer_spec()).await.unwrap();
    let (original, remote, mobile) = (tempdir().unwrap(), tempdir().unwrap(), tempdir().unwrap());
    let alice = IdentityKeyPair::generate().unwrap();
    let bob = IdentityKeyPair::generate().unwrap();
    let owner = vault(original.path(), &alice);
    let peer = vault(remote.path(), &bob);
    conversation_with(&owner, &alice, &bob);
    conversation_with(&peer, &bob, &alice);
    crate::device_chat::tests::primary_pair(&owner, &alice, &peer, &bob);
    let (phone, _) = opt_in(
        &owner,
        &alice,
        &peer,
        &bob,
        mobile.path(),
        pin,
        InboxDuration::Preview,
    );
    drop(owner);
    let inbox = ForegroundInbox::new(mobile.path(), &phone, bob.account_id(), relay.clone());
    let now = unix_ms();
    let task = &peer.due_inbox_texts(now).unwrap()[0];
    let setup = peer
        .prepare_inbox_text(&bob, host.public_key(), task, now, &Envelopes)
        .unwrap();
    let accept = |wire: &[u8]| {
        peer.receive_inbox_text(
            &bob,
            host.public_key(),
            &[pin],
            wire,
            unix_ms() / 1000,
            &Envelopes,
        )
        .unwrap()
    };
    let opened = inbox
        .0
        .step(Operation::Receive(setup.wire.as_deref().unwrap()))
        .unwrap();
    accept(opened.outbound.as_deref().unwrap());
    let queued = if confirm_first {
        let first = inbox.stage("first").unwrap();
        let second = inbox.queue("second", first.queue_after.unwrap()).unwrap();
        inbox
            .queue("third", second.queue_after.unwrap())
            .unwrap()
            .queue_after
    } else {
        None
    };

    // Drop the relay after the contact stores a reply but before the
    // phone receives its receipt. Exercise both direct and queued sends.
    let contact = async {
        for index in 0..=usize::from(confirm_first) {
            let packet = node.recv_message().await;
            let AppMessage::DeviceText { payload } = packet.message else {
                panic!()
            };
            let saved = accept(&payload);
            assert!(saved.message_id.is_some());
            if confirm_first && index == 0 {
                transmit(&node, &relay, saved.remote, saved.wire.unwrap())
                    .await
                    .unwrap();
            } else {
                router.shutdown();
            }
        }
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(12), async {
        let reply = (!confirm_first).then(|| Zeroizing::new("first".to_owned()));
        tokio::join!(inbox.check(reply), contact)
    })
    .await
    .unwrap();
    let result = result.unwrap();
    assert!(result.wait_interrupted && !result.delivered);
    assert_eq!(result.confirmed_replies, usize::from(confirm_first));
    assert_eq!(result.reply_count, if confirm_first { 2 } else { 1 });
    assert!(!result.first_unsent && result.reply == ReplyState::Pending);
    let held = inbox.review_queue(None).unwrap();
    assert_ne!(held.queue_after, queued);
    let remaining: &[&str] = if confirm_first {
        &["second", "third"]
    } else {
        &["first"]
    };
    assert_eq!(
        held.reviewed_replies.as_ref().unwrap().as_slice(),
        remaining
    );
    let retry = inbox.ready(false).unwrap();
    let saved = accept(retry.outbound.as_deref().unwrap());
    assert!(saved.message_id.is_none());
    let next = inbox
        .0
        .step(Operation::ReceiveOnly(saved.wire.as_deref().unwrap()))
        .unwrap();
    assert!(next.delivered && next.outbound.is_none());
    assert_eq!(next.first_unsent, confirm_first);
    assert_eq!(next.reply_count, usize::from(confirm_first));
    node.shutdown();
}

#[tokio::test]
async fn device_inbox_stop_synced_retry_keeps_next_draft_until_explicit_release() {
    use crate::device_history::{catch_up, export, import};
    use wbg_vault::vault::device_link::chat::Handoff;
    let (original, remote, mobile) = (tempdir().unwrap(), tempdir().unwrap(), tempdir().unwrap());
    let profile = mobile.path().join("device-link");
    std::fs::create_dir(&profile).unwrap();
    let alice = IdentityKeyPair::generate().unwrap();
    let bob = IdentityKeyPair::generate().unwrap();
    let owner = vault(original.path(), &alice);
    let peer = vault(remote.path(), &bob);
    let contact = conversation_with(&owner, &alice, &bob);
    conversation_with(&peer, &bob, &alice);
    crate::device_chat::tests::primary_pair(&owner, &alice, &peer, &bob);
    let pin = HopKeyPair::generate().unwrap().public_key();
    let host = HopKeyPair::generate().unwrap().public_key();
    let (phone, key) = opt_in(
        &owner,
        &alice,
        &peer,
        &bob,
        &profile,
        pin,
        InboxDuration::Preview,
    );
    let at = unix_ms() / 1000;
    let step = |db: &VaultDb, op: Operation<'_>| {
        db.device_text(
            Endpoint::Linked,
            bob.account_id(),
            Action::Inbox(pin, op),
            at,
            &Envelopes,
        )
        .map(|result| match result {
            Outcome::Live(update) => update,
            _ => panic!(),
        })
    };
    let receive = |update: &Update| {
        peer.receive_inbox_text(
            &bob,
            host,
            &[pin],
            update.outbound.as_deref().unwrap(),
            at,
            &Envelopes,
        )
        .unwrap()
    };
    let task = &peer.due_inbox_texts(at * 1000).unwrap()[0];
    let setup = peer
        .prepare_inbox_text(&bob, host, task, at * 1000, &Envelopes)
        .unwrap();
    receive(&step(&phone, Operation::Receive(setup.wire.as_deref().unwrap())).unwrap());
    let sent = step(&phone, Operation::Send("same text")).unwrap();
    let lost = receive(&sent).wire.unwrap();
    let revision = sent.queue_after.unwrap();
    assert!(!step(&phone, Operation::ReviewQueue).unwrap().synced_retry);
    assert!(step(&phone, Operation::StopSyncedRetry(revision)).is_err());
    let copy = copies(&peer).pop().unwrap();
    owner
        .receive_device_sync(&alice, &copy, at, &Envelopes)
        .unwrap()
        .unwrap();
    let request = phone.request_linked_history(at).unwrap();
    import(
        &phone,
        &export(&owner, &alice, &key, &request, &[&contact]).unwrap(),
    )
    .unwrap();
    assert!(step(&phone, Operation::ReviewQueue).unwrap().synced_retry);
    let queued = step(&phone, Operation::Queue("same text", revision)).unwrap();
    assert!(step(&phone, Operation::StopSyncedRetry(revision)).is_err());
    assert!(
        step(
            &phone,
            Operation::RemoveQueued(0, queued.queue_after.unwrap())
        )
        .is_err()
    );
    let request = phone.request_linked_catchup(None, at).unwrap();
    import(
        &phone,
        &catch_up(&owner, &alice, &key, &request, &contact).unwrap(),
    )
    .unwrap();
    drop(phone);
    let phone = VaultDb::open_existing(&profile, b"separate fixture").unwrap();
    let review = step(&phone, Operation::ReviewQueue).unwrap();
    assert!(review.synced_retry && review.outbound.is_none());
    let stop = Operation::StopSyncedRetry(review.queue_after.unwrap());
    let held = step(&phone, stop).unwrap();
    assert!(held.first_unsent && !held.synced_retry && !held.delivered && held.outbound.is_none());
    assert_eq!(held.reply_count, 1);
    assert!(step(&phone, stop).is_err());
    assert!(step(&phone, Operation::Poll).unwrap().outbound.is_none());
    let next = step(&phone, Operation::ReleaseQueued(held.queue_after.unwrap())).unwrap();
    // An identical body cannot qualify another packet. Even the late
    // receipt for the previous reply must leave this packet intact.
    assert!(!step(&phone, Operation::ReviewQueue).unwrap().synced_retry);
    assert!(
        step(
            &phone,
            Operation::StopSyncedRetry(next.queue_after.unwrap())
        )
        .is_err()
    );
    assert!(step(&phone, Operation::Receive(&lost)).is_err());
    assert!(step(&phone, Operation::Poll).unwrap().outbound == next.outbound);
    let ack = receive(&next).wire.unwrap();
    assert!(step(&phone, Operation::Receive(&ack)).unwrap().delivered);
    assert!(phone.pending_inbox_replies(at).unwrap().is_empty());
    let history = phone.linked_history_for(Some(&contact)).unwrap();
    assert_eq!(
        history
            .messages
            .iter()
            .filter(|m| m.body == "same text")
            .count(),
        2
    );

    // Exercise the app's local-only request with an empty tail. There is no
    // router listening and no receipt has reached the phone for this reply.
    let last = step(&phone, Operation::Send("final reply")).unwrap();
    receive(&last);
    for wire in copies(&peer) {
        owner
            .receive_device_sync(&alice, &wire, at, &Envelopes)
            .unwrap();
    }
    let request = phone.request_linked_catchup(Some(&contact), at).unwrap();
    import(
        &phone,
        &catch_up(&owner, &alice, &key, &request, &contact).unwrap(),
    )
    .unwrap();
    let code = phone.request_linked_catchup(Some(&contact), at).unwrap();
    let route = wbg_vault::vault::device_link::history::feed::Route {
        relay: pin,
        owner: host,
    };
    let packet = owner
        .share_linked_history(&alice, &key, &code, (&contact, route), at, |to, bytes| {
            Envelopes.seal(to, bytes)
        })
        .unwrap();
    import(&phone, &SealedEnvelope::from_wire_bytes(packet).unwrap()).unwrap();
    phone
        .remember_history_router(&contact, "127.0.0.1:48021".parse().unwrap(), pin)
        .unwrap();
    drop(phone);
    let mut config = crate::DaemonConfig::new(mobile.path());
    config.mobile_media_controls = true;
    config.automatic_relay_discovery = false;
    let app = crate::DaemonHandle::spawn(config).await.unwrap();
    let mut body = serde_json::json!({
        "action":"review_queue_inbox", "linked":true, "device":hex::encode(key),
        "consent":true, "inbox_consent":true, "passphrase":"separate fixture",
        "account":alice.account_id().to_wbg0_string(), "contact":contact,
        "router":RouteHop::new("127.0.0.1:48021",pin).to_peer_spec()
    });
    let review = app
        .core
        .mobile_device_text(&serde_json::to_vec(&body).unwrap())
        .await
        .unwrap();
    assert_eq!(review["synced_retry"], true);
    assert_eq!(review["inbox_until"], last.expires_at);
    assert!(review.get("router_saved_until").is_none());
    let mut other = body.clone();
    other["router"] = serde_json::json!(RouteHop::new("127.0.0.1:48022", pin).to_peer_spec());
    let alternate = app
        .core
        .mobile_device_text(&serde_json::to_vec(&other).unwrap())
        .await
        .unwrap();
    assert!(alternate.get("inbox_until").is_none());
    assert_eq!(alternate["queue_after"], review["queue_after"]);
    body["action"] = serde_json::json!("stop_synced_retry_inbox");
    body["queue_after"] = review["queue_after"].clone();
    let request = serde_json::to_vec(&body).unwrap();
    let result = app.core.mobile_device_text(&request).await.unwrap();
    assert_eq!(result["retry_stopped"], true);
    assert_eq!(result["inbox_until"], last.expires_at);
    assert_eq!(result["delivered"], false);
    assert_eq!(result["pending"], false);
    assert_eq!(result["reply_count"], 0);
    assert!(app.core.mobile_device_text(&request).await.is_err());
    app.shutdown().await;
}

#[test]
fn device_inbox_later_receipt_does_not_clear_older_delivery_warnings() {
    let (original, remote, mobile) = (tempdir().unwrap(), tempdir().unwrap(), tempdir().unwrap());
    let alice = IdentityKeyPair::generate().unwrap();
    let bob = IdentityKeyPair::generate().unwrap();
    let owner = vault(original.path(), &alice);
    let peer = vault(remote.path(), &bob);
    let contact = conversation_with(&owner, &alice, &bob);
    conversation_with(&peer, &bob, &alice);
    crate::device_chat::tests::primary_pair(&owner, &alice, &peer, &bob);
    let pin = HopKeyPair::generate().unwrap().public_key();
    let host = HopKeyPair::generate().unwrap().public_key();
    let start = unix_ms() / 1000 - 2000;
    let (phone, key) =
        crate::device_history::tests::linked_at(&owner, &alice, mobile.path(), start);
    let send = |at, confirm| {
        approve_contact_inbox(
            (&owner, &alice),
            (&peer, &bob),
            &phone,
            key,
            pin,
            InboxDuration::Preview,
            at,
        );
        let step = |op| {
            let Outcome::Live(view) = phone
                .device_text(
                    Endpoint::Linked,
                    bob.account_id(),
                    Action::Inbox(pin, op),
                    at,
                    &Envelopes,
                )
                .unwrap()
            else {
                panic!()
            };
            view
        };
        let receive = |wire: &[u8]| {
            peer.receive_inbox_text(&bob, host, &[pin], wire, at, &Envelopes)
                .unwrap()
        };
        let due = peer.due_inbox_texts(at * 1000).unwrap();
        assert_eq!(due.len(), 1);
        let setup = peer
            .prepare_inbox_text(&bob, host, &due[0], at * 1000, &Envelopes)
            .unwrap();
        receive(
            step(Operation::Receive(setup.wire.as_deref().unwrap()))
                .outbound
                .as_deref()
                .unwrap(),
        );
        // Identical text in different grants must be reconciled by tag.
        let saved = receive(
            step(Operation::Send("same body"))
                .outbound
                .as_deref()
                .unwrap(),
        );
        if confirm {
            assert!(step(Operation::Receive(saved.wire.as_deref().unwrap())).delivered);
        }
        saved.message_id.unwrap()
    };
    let first = send(start, false);
    let second = send(start + 901, false);
    let now = start + 1802;
    assert_eq!(phone.expired_inbox_replies(now).unwrap()[0].count, 2);
    send(now, true);
    drop(phone);
    let phone = VaultDb::open_existing(mobile.path(), b"separate fixture").unwrap();
    assert!(phone.pending_inbox_replies(now).unwrap().is_empty());
    let warnings = || serde_json::to_value(phone.expired_inbox_replies(now).unwrap()).unwrap();
    assert_eq!(
        warnings(),
        serde_json::json!([{"contact":contact,"count":2,"expires_at":start+1801}])
    );
    let sync = |message| {
        let row = peer
            .get_outbox_entry(&format!("device-sync:{message}"))
            .unwrap()
            .unwrap();
        let crate::types::OutboxJournalTask::RoutePush {
            message: AppMessage::DeviceSync { payload },
            ..
        } = crate::service::decode_cbor_slice(&row.packet_bytes).unwrap()
        else {
            panic!()
        };
        owner
            .receive_device_sync(&alice, &payload, now, &Envelopes)
            .unwrap()
            .unwrap();
        let req = phone.request_linked_history(unix_ms() / 1000).unwrap();
        let snapshot =
            crate::device_history::export(&owner, &alice, &key, &req, &[&contact]).unwrap();
        crate::device_history::import(&phone, &snapshot).unwrap();
    };
    sync(second);
    assert_eq!(
        warnings(),
        serde_json::json!([{"contact":contact,"count":1,"expires_at":start+900}])
    );
    sync(first);
    assert_eq!(warnings(), serde_json::json!([]));
}

#[test]
fn device_initial_inbox_group_is_atomic_and_approvals_are_independent() {
    use InboxDuration::OneDay;
    use wbg_vault::vault::device_link::{
        chat::{Handoff, InboxProposal::Initial},
        history::feed::Route,
    };
    let original = tempdir().unwrap();
    let mobile = tempdir().unwrap();
    let alice = IdentityKeyPair::generate().unwrap();
    let owner = vault(original.path(), &alice);
    let (phone, key) = linked(&owner, &alice, mobile.path());
    let ids = (0..5)
        .map(|_| {
            let peer = IdentityKeyPair::generate().unwrap();
            conversation_with(&owner, &alice, &peer);
            peer.account_id()
        })
        .collect::<Vec<_>>();
    let names = ids.iter().map(|id| id.to_wbg0_string()).collect::<Vec<_>>();
    let chats = names[..4].iter().map(String::as_str).collect::<Vec<_>>();
    let pin = HopKeyPair::generate().unwrap().public_key();
    let route = Route {
        relay: pin,
        owner: HopKeyPair::generate().unwrap().public_key(),
    };
    let now = unix_ms() / 1000;
    let code = phone.request_shared_histories(now).unwrap();
    let packet = owner
        .share_linked_histories(&alice, &key, &code, (&chats, route), now, |to, data| {
            Envelopes.seal(to, data)
        })
        .unwrap();
    crate::device_history::import(&phone, &SealedEnvelope::from_wire_bytes(packet).unwrap())
        .unwrap();
    let request = |contacts: &[wbg_crypto::AccountId], relay| {
        phone.request_shared_inboxes(contacts, relay, OneDay, now)
    };
    assert!(request(&ids[..1], pin).is_err());
    assert!(request(&ids, pin).is_err());
    assert!(request(&ids[..2], [42; 32]).is_err());
    assert!(request(&[ids[0], ids[0]], pin).is_err());
    assert!(request(&[ids[0], ids[4]], pin).is_err());
    assert!(phone.linked_inbox_contacts(now).unwrap().is_empty());
    assert_eq!(request(&ids[..2], pin).unwrap(), now + 86400);
    assert!(request(&[ids[2], ids[1]], pin).is_err());
    assert_eq!(phone.linked_inbox_contacts(now).unwrap().len(), 2);
    drop(phone);
    let phone = VaultDb::open_existing(mobile.path(), b"separate fixture").unwrap();
    // A separate request on another inbox pin must stay out of the
    // receive-only group even when all three share a history router.
    phone
        .device_text(
            Endpoint::Linked,
            ids[3],
            Action::RequestInbox(
                HopKeyPair::generate().unwrap().public_key(),
                InboxDuration::Preview,
            ),
            now,
            &Envelopes,
        )
        .unwrap();
    let mut expected = names[..2].to_vec();
    expected.sort();
    let directory = phone.linked_inbox_directory(now).unwrap();
    assert_eq!(directory.access.len(), 3);
    assert_eq!(directory.setup_checks, [expected.clone()]);
    assert!(directory.receive_groups(&[]).is_empty());
    for item in &directory.access {
        let hint = serde_json::to_value(&item.setup).unwrap();
        assert_eq!(hint["shared_route"], expected.contains(&item.contact));
    }
    let retry = |id, relay, until, at| {
        phone.device_text(
            Endpoint::Linked,
            id,
            Action::RetryRequestInbox(relay, OneDay, until),
            at,
            &Envelopes,
        )
    };
    assert!(retry(ids[0], pin, now + 900, now).is_ok());
    assert!(retry(ids[0], pin, now + 901, now).is_err());
    assert!(retry(ids[0], [0; 32], now + 900, now).is_err());
    assert!(retry(ids[2], pin, now + 900, now).is_err());
    assert_eq!(phone.linked_inbox_contacts(now).unwrap().len(), 3);
    let proposal = |id| phone.route_inbox_proposal(id, pin, Initial, now, &Envelopes);
    let retry_group = |selected: &[AccountId], relay, duration, deadline, at| {
        phone.retry_shared_inboxes(selected, relay, duration, deadline, at, &Envelopes)
    };
    let by = now + 900;
    for invalid in [
        &ids[..1],
        &[ids[0], ids[0]],
        &[ids[0], ids[2]],
        &[ids[0], ids[3]],
    ] {
        assert!(retry_group(invalid, pin, OneDay, by, now + 1).is_err());
    }
    assert!(retry_group(&ids[..2], [42; 32], OneDay, by, now).is_err());
    assert!(retry_group(&ids[..2], pin, InboxDuration::Preview, by, now).is_err());
    assert!(retry_group(&ids[..2], pin, OneDay, by + 1, now).is_err());
    // A rejected selection cannot advance the first chat's watermark.
    let retries = retry_group(&ids[..2], pin, OneDay, by, now).unwrap();
    assert_eq!(retries.len(), 2);
    for (retry, &id) in retries.into_iter().zip(&ids) {
        assert_eq!(retry.contact, id);
        assert_eq!(retry.expires_at, now + 86400);
        let (hop, sealed) = proposal(id).unwrap();
        assert_eq!(retry.owner, hop);
        assert!(
            Envelopes.open(&alice, &retry.payload).unwrap()
                == Envelopes.open(&alice, &sealed).unwrap()
        );
    }
    assert_eq!(phone.linked_inbox_contacts(now).unwrap().len(), 3);
    let review = |id| {
        owner
            .review_inbox_requests(&alice, id, route, now, &Envelopes)
            .unwrap()
    };
    assert!(proposal(ids[2]).is_err());
    for &id in &ids[..2] {
        assert!(review(id).is_empty());
        let (hop, sealed) = proposal(id).unwrap();
        let message = Envelopes.open(&alice, &sealed).unwrap();
        owner
            .receive_inbox_proposal(&alice, hop, &[pin], &message, now)
            .unwrap();
        let rows = review(id);
        assert_eq!(rows.len(), 1);
        assert!(rows[0].own_device && rows[0].device == key && !rows[0].renewal);
        assert_eq!(rows[0].setup_until, now + 900);
    }
    let approve = |id| {
        owner.approve_received_proposal(
            &alice,
            &key,
            id,
            (route, OneDay, Initial, Some(now + 900)),
            now,
            &Envelopes,
        )
    };
    assert!(approve(ids[2]).is_err());
    let first = approve(ids[0]).unwrap();
    assert_eq!(review(ids[1]).len(), 1);
    assert!(first != approve(ids[1]).unwrap());
    let later = now + 30;
    let delayed = retry_group(&ids[..2], pin, OneDay, by, later).unwrap();
    assert!(delayed.iter().all(|retry| retry.expires_at == now + 86400));
    // Advancing to the approval deadline also expires the separate preview.
    assert!(retry_group(&ids[..2], pin, OneDay, by, by).is_err());
    phone.disconnect_history(&names[0]).unwrap();
    assert_eq!(
        phone.linked_inbox_directory(later).unwrap().setup_checks,
        [expected]
    );
    let after = |id| phone.route_inbox_proposal(id, pin, Initial, later, &Envelopes);
    assert!(after(ids[0]).is_err());
    assert!(after(ids[1]).is_ok());
    assert!(retry_group(&ids[..2], pin, OneDay, by, later).is_err());
    assert!(retry(ids[1], pin, now + 900, now + 900).is_err());
    assert!(
        phone
            .request_shared_inboxes(&ids[..2], pin, OneDay, later + 1)
            .is_err()
    );
    assert!(
        phone
            .route_inbox_proposal(ids[1], pin, Initial, now + 900, &Envelopes)
            .is_err()
    );
    // A filtered directory can offer a fresh chat alongside an expired
    // one. The vault must reject the entire selection until the cutoff.
    let expiry = now + 86400;
    let selected = [ids[2], ids[1]];
    let restart = |at| phone.request_shared_inboxes(&selected, pin, InboxDuration::Preview, at);
    assert!(restart(expiry - 1).is_err());
    let expired = phone.linked_inbox_directory(expiry).unwrap();
    assert!(expired.access.is_empty() && expired.setup_checks.is_empty());
    assert_eq!(restart(expiry).unwrap(), expiry + 900);
    let restarted = phone.linked_inbox_directory(expiry).unwrap();
    assert_eq!(restarted.access.len(), 2);
    let fresh_end = i64::try_from(expiry + 900).unwrap();
    assert!(restarted.access.iter().all(|entry| {
        !entry.established && !entry.share_replies && entry.expires_at == fresh_end
    }));
    let mut fresh = names[1..3].to_vec();
    fresh.sort();
    assert_eq!(restarted.setup_checks, [fresh]);
    assert!(retry(ids[1], pin, by, expiry).is_err());
}

#[test]
fn device_initial_inbox_requires_both_approvals_and_cannot_replace_a_session() {
    use InboxDuration::{OneDay, Preview};
    use wbg_vault::vault::device_link::{
        chat::{
            Handoff,
            InboxProposal::{Initial, Renewal},
        },
        history::feed::Route,
    };
    let (original, remote, mobile) = (tempdir().unwrap(), tempdir().unwrap(), tempdir().unwrap());
    let alice = IdentityKeyPair::generate().unwrap();
    let bob = IdentityKeyPair::generate().unwrap();
    let (a, b) = (alice.account_id(), bob.account_id());
    let pin = HopKeyPair::generate().unwrap().public_key();
    let route = Route {
        relay: pin,
        owner: HopKeyPair::generate().unwrap().public_key(),
    };
    let owner = vault(original.path(), &alice);
    let peer = vault(remote.path(), &bob);
    let contact = conversation_with(&owner, &alice, &bob);
    conversation_with(&peer, &bob, &alice);
    let (phone, key) = linked(&owner, &alice, mobile.path());
    let now = unix_ms() / 1000;
    let Outcome::Sealed(manual) = phone
        .device_text(
            Endpoint::Linked,
            b,
            Action::RequestInbox(pin, OneDay),
            now,
            &Envelopes,
        )
        .unwrap()
    else {
        panic!()
    };
    let send = |p, kind, t| phone.route_inbox_proposal(b, p, kind, t, &Envelopes);
    assert!(send(pin, Initial, now).is_err());
    // Sending a private request's approval needs no history grant. Receiving
    // it cannot authorize delivery, even on the correct phone and live pin.
    let from_code =
        |p, d| owner.forward_inbox_code(&alice, &key, b, (&manual, p, d), now, &Envelopes);
    assert!(from_code([42; 32], OneDay).is_err());
    assert!(from_code(pin, Preview).is_err());
    let retry = |until, t| {
        owner.forward_reviewed_inbox_code(
            &alice,
            &key,
            b,
            (&manual, pin, OneDay, Some(until)),
            t,
            &Envelopes,
        )
    };
    assert!(retry(now + 900, now).is_err());
    let (private_code, routed) = from_code(pin, OneDay).unwrap();
    assert!(retry(now + 901, now + 1).is_err());
    assert!(retry(now + 900, now + 900).is_err());
    let (repeated, _) = retry(now + 900, now + 899).unwrap();
    assert!(
        Envelopes.open(&bob, &repeated).unwrap() == Envelopes.open(&bob, &private_code).unwrap()
    );
    assert!(
        peer.receive_owner_copy_on(&bob, &routed, &[pin], now, &Envelopes)
            .is_err()
    );
    let on_phone = |p, t| peer.receive_phone_sync_on(&bob, &routed, &[p], t, &Envelopes);
    assert!(on_phone([42; 32], now).is_err());
    assert!(on_phone(pin, now + 900).is_err());
    assert!(on_phone(pin, now + 1).unwrap().is_none());
    assert!(peer.due_inbox_texts((now + 1) * 1000).unwrap().is_empty());
    let code = phone.request_linked_catchup(None, now).unwrap();
    let page = owner
        .share_linked_history(&alice, &key, &code, (&contact, route), now, |to, bytes| {
            Envelopes.seal(to, bytes)
        })
        .unwrap();
    crate::device_history::import(&phone, &SealedEnvelope::from_wire_bytes(page).unwrap()).unwrap();
    assert!(send([42; 32], Initial, now).is_err());
    assert!(send(pin, Renewal, now).is_err());
    let (hop, sealed) = send(pin, Initial, now).unwrap();
    let bytes = Envelopes.open(&alice, &sealed).unwrap();
    let approve = |duration, kind, t| {
        owner.forward_received_proposal(
            &alice,
            &key,
            b,
            (route, duration, kind, Some(now + 900)),
            t,
            &Envelopes,
        )
    };
    assert!(approve(OneDay, Initial, now).is_err());
    owner
        .receive_inbox_proposal(&alice, hop, &[pin], &bytes, now)
        .unwrap();
    assert!(approve(OneDay, Renewal, now).is_err());
    assert!(approve(Preview, Initial, now).is_err());
    let review = |r, t| {
        owner
            .review_inbox_requests(&alice, b, r, t, &Envelopes)
            .unwrap()
    };
    assert!(
        review(
            Route {
                relay: [42; 32],
                ..route
            },
            now
        )
        .is_empty()
    );
    assert!(
        review(
            Route {
                owner: [43; 32],
                ..route
            },
            now
        )
        .is_empty()
    );
    assert!(review(route, now - 1).is_empty());
    assert!(review(route, now + 900).is_empty());
    let items = review(route, now);
    assert_eq!(items.len(), 1);
    let item = &items[0];
    assert!(item.own_device && !item.renewal && item.device == key && item.duration == OneDay);
    assert_eq!(item.setup_until, now + 900);
    assert!(
        owner
            .forward_received_proposal(
                &alice,
                &key,
                b,
                (route, OneDay, Initial, Some(now + 899)),
                now,
                &Envelopes
            )
            .is_err()
    );
    let (fallback, packet) = approve(OneDay, Initial, now).unwrap();
    assert_eq!(
        Envelopes.open(&bob, &private_code).unwrap().as_slice(),
        Envelopes.open(&bob, &fallback).unwrap().as_slice()
    );
    assert!(Envelopes.open(&alice, &packet).is_err());
    let stage = |p, t| peer.receive_device_sync_on(&bob, &packet, &[p], t, &Envelopes);
    assert!(stage([42; 32], now).is_err());
    assert!(stage(pin, now + 900).is_err());
    assert!(stage(pin, now + 1).unwrap().is_none());
    assert!(stage(pin, now + 2).unwrap().is_none());
    assert!(peer.due_inbox_texts((now + 2) * 1000).unwrap().is_empty());
    drop(peer);
    let peer = VaultDb::open_existing(remote.path(), b"fixture").unwrap();
    let accept = |device, action, t| {
        peer.device_text(Endpoint::Peer(&bob, device), a, action, t, &Envelopes)
    };
    let initial = Action::AcceptRequestInbox(pin, OneDay, Some(now + 900));
    let incoming = |r, t| {
        peer.review_inbox_requests(&bob, a, r, t, &Envelopes)
            .unwrap()
    };
    assert!(incoming(route, now).is_empty());
    assert!(
        incoming(
            Route {
                relay: [42; 32],
                ..route
            },
            now + 2
        )
        .is_empty()
    );
    assert!(incoming(route, now + 900).is_empty());
    let items = incoming(route, now + 2);
    assert_eq!(items.len(), 1);
    let item = &items[0];
    assert!(!item.own_device && !item.renewal && item.device == key && item.duration == OneDay);
    assert_eq!(item.setup_until, now + 900);
    assert!(peer.due_inbox_texts((now + 2) * 1000).unwrap().is_empty());
    assert!(accept(key, initial, now).is_err());
    assert!(accept([44; 32], initial, now + 2).is_err());
    assert!(
        accept(
            key,
            Action::AcceptRequestInbox([42; 32], OneDay, None),
            now + 2
        )
        .is_err()
    );
    assert!(accept(key, Action::AcceptRequestInbox(pin, Preview, None), now + 2).is_err());
    assert!(
        accept(
            key,
            Action::AcceptRequestInbox(pin, OneDay, Some(now + 899)),
            now + 2
        )
        .is_err()
    );
    assert!(accept(key, Action::AcceptReceivedInbox(pin, OneDay, None), now + 2).is_err());
    assert!(
        accept(
            key,
            Action::AcceptMissedSetup(pin, OneDay, now + 900),
            now + 2
        )
        .is_err()
    );
    assert!(matches!(
        accept(key, initial, now + 2),
        Ok(Outcome::Accepted)
    ));
    assert!(accept(key, initial, now + 2).is_err());
    assert!(incoming(route, now + 2).is_empty());
    assert!(accept(key, Action::AcceptInbox(&fallback, pin, OneDay), now + 2).is_err());
    assert!(
        peer.receive_device_sync_on(&bob, &packet, &[pin], now + 2, &Envelopes)
            .is_err()
    );
    assert_eq!(peer.due_inbox_texts((now + 2) * 1000).unwrap().len(), 1);
    assert!(approve(OneDay, Initial, now + 900).is_err());
    assert!(send(pin, Initial, now + 900).is_err());
    let notice = owner.revoke_device_link(&alice, &key).unwrap();
    peer.revoke_peer_device_text(&bob, a, &key, &notice)
        .unwrap();
    assert!(
        peer.receive_device_sync_on(&bob, &packet, &[pin], now + 3, &Envelopes)
            .is_err()
    );
    assert!(accept(key, initial, now + 3).is_err());
    assert!(review(route, now + 3).is_empty());
}

pub(crate) fn ready_for_group_renewal(
    (owner, alice): (&VaultDb, &IdentityKeyPair),
    (peer, bob): (&VaultDb, &IdentityKeyPair),
    phone: &VaultDb,
    key: [u8; 32],
    pin: [u8; 32],
    start: u64,
) {
    conversation_with(owner, alice, bob);
    conversation_with(peer, bob, alice);
    crate::device_chat::tests::primary_pair(owner, alice, peer, bob);
    approve_contact_inbox(
        (owner, alice),
        (peer, bob),
        phone,
        key,
        pin,
        InboxDuration::Preview,
        start,
    );
    let host = HopKeyPair::generate().unwrap().public_key();
    let tasks = peer.due_inbox_texts(start * 1000).unwrap();
    let packet = peer
        .prepare_inbox_text(bob, host, &tasks[0], start * 1000, &Envelopes)
        .unwrap();
    let setup = Operation::Receive(packet.wire.as_deref().unwrap());
    phone
        .device_text(
            Endpoint::Linked,
            bob.account_id(),
            Action::Inbox(pin, setup),
            start,
            &Envelopes,
        )
        .unwrap();
}

#[test]
fn device_renewal_group_keeps_each_grant_until_its_own_confirmation() {
    use InboxDuration::OneDay;
    use wbg_vault::vault::device_link::{
        chat::{Handoff, InboxProposal::Renewal, inbox::PendingRenewal},
        history::feed::Route,
    };
    let original = tempdir().unwrap();
    let mobile = tempdir().unwrap();
    let alice = IdentityKeyPair::generate().unwrap();
    let owner = vault(original.path(), &alice);
    let (phone, key) = linked(&owner, &alice, mobile.path());
    let pin = HopKeyPair::generate().unwrap().public_key();
    let route = Route {
        relay: pin,
        owner: HopKeyPair::generate().unwrap().public_key(),
    };
    let start = unix_ms() / 1000;
    let mut ids = Vec::new();
    let mut peers = Vec::new();
    for _ in 0..3 {
        let remote = tempdir().unwrap();
        let bob = IdentityKeyPair::generate().unwrap();
        let peer = vault(remote.path(), &bob);
        ready_for_group_renewal((&owner, &alice), (&peer, &bob), &phone, key, pin, start);
        ids.push(bob.account_id());
        peers.push((peer, bob, remote));
    }
    let names = ids.iter().map(|id| id.to_wbg0_string()).collect::<Vec<_>>();
    let chats = names.iter().map(String::as_str).collect::<Vec<_>>();
    // No inbox address has been saved. A matching history pin may help
    // with renewal, but the generic directory must not expose that pin.
    let ready = phone.linked_inbox_directory(start).unwrap();
    let mut expected = chats.clone();
    expected.sort_unstable();
    assert_eq!(ready.receive_groups(&[]), [expected.clone()]);
    assert!(phone.shared_renewal_groups(&ready, &[]).unwrap().is_empty());
    assert_eq!(
        ready.matching_inbox_until(&names[0], &pin),
        Some(i64::try_from(start + 900).unwrap())
    );
    assert_eq!(ready.matching_inbox_until(&names[0], &[42; 32]), None);
    assert!(
        serde_json::to_value(&ready.access)
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .all(|entry| entry.get("relay").is_none())
    );
    let address = "127.0.0.1:48021".parse().unwrap();
    for contact in &names {
        let saved = phone
            .remember_inbox_router_with_hint(contact, address, pin, start)
            .unwrap();
        assert!(!saved.shared_route);
        assert_eq!(saved.expires_at, start + 900);
    }
    let code = phone.request_shared_histories(start).unwrap();
    let packet = owner
        .share_linked_histories(&alice, &key, &code, (&chats, route), start, |to, data| {
            Envelopes.seal(to, data)
        })
        .unwrap();
    crate::device_history::import(&phone, &SealedEnvelope::from_wire_bytes(packet).unwrap())
        .unwrap();
    // Neither the history shortcut nor a stored address establishes the
    // match. The desktop, history pin and active inbox must agree.
    assert_eq!(
        phone.shared_renewal_groups(&ready, &[]).unwrap(),
        [expected.clone()]
    );
    for contact in &names {
        phone
            .remember_history_router(contact, "127.0.0.1:48021".parse().unwrap(), pin)
            .unwrap();
    }
    let now = start + 2;
    phone
        .device_text(
            Endpoint::Linked,
            ids[2],
            Action::Inbox(pin, Operation::Stage("keep")),
            now,
            &Envelopes,
        )
        .unwrap();
    // The saved history key can still be reviewed for receiving. The
    // queued reply below continues to prevent group renewal.
    let held = phone.linked_inbox_directory(now).unwrap();
    assert_eq!(
        held.matching_inbox_until(&names[2], &pin),
        Some(i64::try_from(start + 900).unwrap())
    );
    assert_eq!(held.pending_replies.len(), 1);
    assert_eq!(held.pending_replies[0].contact, names[2]);
    assert_eq!(held.receive_groups(&[]), [expected]);
    let mut selected = chats[..2].to_vec();
    selected.sort_unstable();
    assert_eq!(
        phone.shared_renewal_groups(&held, &[]).unwrap(),
        [selected.clone()]
    );
    // History-only review may suggest a matching inbox, even with a
    // draft. Checking expiry is read-only and must not advance the clock.
    let matched = |at| phone.saved_history_inbox_until(&names[2], address, pin, at);
    assert_eq!(matched(start + 900).unwrap(), None);
    assert_eq!(matched(now).unwrap(), Some(start + 900));
    assert!(matched(start - 1).is_err());
    assert_eq!(
        phone
            .saved_history_inbox_until(&names[2], "127.0.0.1:9".parse().unwrap(), pin, now)
            .unwrap(),
        None
    );
    assert_eq!(
        phone
            .saved_history_inbox_until(&names[2], address, [42; 32], now)
            .unwrap(),
        None
    );
    let renew =
        |contacts: &[AccountId], relay| phone.renew_shared_inboxes(contacts, relay, OneDay, now);
    assert!(
        phone
            .renew_missed_inboxes(&ids[..2], pin, OneDay, now, now)
            .is_err()
    );
    assert!(renew(&ids, pin).is_err());
    assert!(renew(&[ids[0], ids[0]], pin).is_err());
    assert!(renew(&ids[..2], [42; 32]).is_err());
    assert!(phone.pending_inbox_renewals(now).unwrap().is_empty());
    assert_eq!(renew(&ids[..2], pin).unwrap(), now + 86400);
    assert!(renew(&ids[..2], pin).is_err());
    drop(phone);
    let phone = VaultDb::open_existing(mobile.path(), b"separate fixture").unwrap();
    let pending = phone.pending_inbox_renewals(now).unwrap();
    assert_eq!(pending.len(), 2);
    assert!(
        phone
            .shared_renewal_groups(&held, &pending)
            .unwrap()
            .is_empty()
    );
    assert_eq!(PendingRenewal::confirmation_groups(&pending), [selected]);
    assert!(
        serde_json::to_value(&pending)
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .all(|entry| entry.get("batch").is_none())
    );
    assert!(
        phone
            .linked_inbox_directory(now)
            .unwrap()
            .receive_groups(&pending)
            .is_empty()
    );
    assert_eq!(
        phone
            .saved_history_inbox_until(&names[0], address, pin, now)
            .unwrap(),
        None
    );
    let requested_at = now;
    let by = requested_at + 900;
    let now = requested_at + 30;
    let retry = |selected: &[AccountId], relay, duration, deadline, at| {
        phone.retry_shared_renewals(selected, relay, duration, deadline, at, &Envelopes)
    };
    assert!(retry(&ids[..1], pin, OneDay, by, now).is_err());
    assert!(retry(&ids[..2], [42; 32], OneDay, by, now).is_err());
    assert!(retry(&ids[..2], pin, InboxDuration::Preview, by, now).is_err());
    assert!(retry(&ids[..2], pin, OneDay, by + 1, now).is_err());
    assert!(retry(&[ids[0], ids[0]], pin, OneDay, by, now).is_err());
    assert!(retry(&[ids[0], ids[2]], pin, OneDay, by, now + 1).is_err());
    let retries = retry(&ids[..2], pin, OneDay, by, now).unwrap();
    assert_eq!(retries.len(), 2);
    assert!(
        serde_json::to_value(&pending).unwrap()
            == serde_json::to_value(phone.pending_inbox_renewals(now).unwrap()).unwrap()
    );
    assert_eq!(
        phone.pending_inbox_replies(now).unwrap()[0].contact,
        names[2]
    );
    assert!(
        phone
            .route_inbox_proposal(ids[2], pin, Renewal, now, &Envelopes)
            .is_err()
    );
    for (&id, retry) in ids.iter().zip(retries) {
        let (hop, sealed) = phone
            .route_inbox_proposal(id, pin, Renewal, now, &Envelopes)
            .unwrap();
        let message = Envelopes.open(&alice, &sealed).unwrap();
        assert!(retry.contact == id && retry.owner == hop);
        assert_eq!(retry.expires_at, requested_at + 86400);
        assert!(Envelopes.open(&alice, &retry.payload).unwrap() == message);
        owner
            .receive_inbox_proposal(&alice, hop, &[pin], &message, now)
            .unwrap();
        let rows = owner
            .review_inbox_requests(&alice, id, route, now, &Envelopes)
            .unwrap();
        assert!(rows.len() == 1 && rows[0].renewal && rows[0].device == key);
        let Outcome::Live(poll) = phone
            .device_text(
                Endpoint::Linked,
                id,
                Action::Inbox(pin, Operation::Poll),
                now,
                &Envelopes,
            )
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(poll.expires_at, start + 900);
    }
    let grant = owner
        .approve_received_proposal(
            &alice,
            &key,
            ids[1],
            (route, OneDay, Renewal, Some(by)),
            now,
            &Envelopes,
        )
        .unwrap();
    // The latest owner approval can overlap a short grant. The contact
    // has yet to accept it and the other two chats still expire as before.
    let approvals = owner.owner_inbox_approvals(&key, now).unwrap().approvals;
    assert_eq!(approvals.len(), 3);
    assert_eq!(approvals[2].contact, names[1]);
    assert_eq!(
        u64::try_from(approvals[2].expires_at).unwrap(),
        requested_at + 86_400
    );
    let remaining = owner
        .owner_inbox_approvals(&key, start + 900)
        .unwrap()
        .approvals;
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].contact, names[1]);
    let (peer, bob, _) = &peers[1];
    let Outcome::Sealed(proof) = peer
        .device_text(
            Endpoint::Peer(bob, key),
            alice.account_id(),
            Action::ReplaceInbox(&grant, pin, OneDay),
            now,
            &Envelopes,
        )
        .unwrap()
    else {
        panic!()
    };
    let finish = |id| {
        phone.device_text(
            Endpoint::Linked,
            id,
            Action::FinishInbox(&proof, pin),
            now,
            &Envelopes,
        )
    };
    assert!(finish(ids[0]).is_err());
    finish(ids[1]).unwrap();
    drop(phone);
    let phone = VaultDb::open_existing(mobile.path(), b"separate fixture").unwrap();
    let renewed = serde_json::to_value(phone.saved_inbox(&names[1], now).unwrap()).unwrap();
    assert_eq!(
        renewed,
        serde_json::json!({"state":"waiting","expires_at":requested_at + 86400,
            "setup":{"kind":"renewed","shared_route":true}})
    );
    let directory = phone.linked_inbox_directory(now).unwrap();
    let session = directory
        .access
        .iter()
        .find(|row| row.contact == names[1])
        .unwrap();
    assert!(!session.established);
    assert_eq!(
        serde_json::to_value(session).unwrap()["setup"],
        renewed["setup"]
    );
    assert!(
        phone
            .retry_shared_renewals(&ids[..2], pin, OneDay, by, now, &Envelopes)
            .is_err()
    );
    let remaining = phone.pending_inbox_renewals(now).unwrap();
    assert_eq!(remaining.len(), 1);
    assert!(PendingRenewal::confirmation_groups(&remaining).is_empty());
    assert_eq!(remaining[0].contact, names[0]);
    let linked_routes = phone.history_routers().unwrap();
    assert_eq!(linked_routes.len(), 3);
    for hint in linked_routes {
        assert_eq!(
            hint.confirmation_until,
            (hint.contact == names[0]).then_some(remaining[0].expires_at)
        );
    }
    // The renewed session lost its old hint. Moving a different chat's
    // history must leave its inbox usable but exclude it from quick renewal.
    let save = |contact: &str| {
        phone
            .remember_inbox_router_with_hint(contact, address, pin, now)
            .unwrap()
    };
    assert!(save(&names[2]).shared_route);
    let hints = phone.inbox_routers(now).unwrap();
    assert_eq!(hints.len(), 2);
    assert!(
        hints
            .iter()
            .all(|h| h.shared_route && h.contact != names[1])
    );
    let other = Route {
        relay: HopKeyPair::generate().unwrap().public_key(),
        ..route
    };
    for contact in [&names[2], &names[1]] {
        let request = phone.request_linked_catchup(Some(contact), now).unwrap();
        let update = owner
            .share_linked_history(&alice, &key, &request, (contact, other), now, |to, data| {
                Envelopes.seal(to, data)
            })
            .unwrap();
        let envelope = SealedEnvelope::from_wire_bytes(update).unwrap();
        phone
            .import_linked_history(now, |secret| Ok(envelope.open_with_x25519(secret).unwrap()))
            .unwrap();
    }
    let hints = phone.inbox_routers(now).unwrap();
    assert_eq!(hints.len(), 2);
    assert!(
        hints
            .iter()
            .any(|h| h.contact == names[0] && h.shared_route)
    );
    assert!(
        hints
            .iter()
            .any(|h| h.contact == names[2] && !h.shared_route)
    );
    assert!(!save(&names[2]).shared_route);
    assert!(save(&names[0]).shared_route);
    assert_eq!(
        phone
            .saved_history_inbox_until(&names[2], address, pin, now)
            .unwrap(),
        None
    );
    let moved = serde_json::to_value(phone.saved_inbox(&names[1], now).unwrap()).unwrap();
    let directory = phone.linked_inbox_directory(now).unwrap();
    assert_eq!(directory.matching_inbox_until(&names[1], &pin), None);
    assert_eq!(
        directory.matching_inbox_until(&names[2], &other.relay),
        None
    );
    assert_eq!(
        moved["setup"],
        serde_json::json!({"kind":"renewed","shared_route":false})
    );
    assert_eq!(moved["expires_at"], renewed["expires_at"]);
    // The pending renewal and unestablished successor leave one ready
    // inbox. Another ready chat on a different pin must stay separate.
    let remote = tempdir().unwrap();
    let bob = IdentityKeyPair::generate().unwrap();
    let peer = vault(remote.path(), &bob);
    ready_for_group_renewal(
        (&owner, &alice),
        (&peer, &bob),
        &phone,
        key,
        other.relay,
        now,
    );
    let directory = phone.linked_inbox_directory(now).unwrap();
    assert!(
        directory
            .matching_inbox_until(&bob.account_id().to_wbg0_string(), &other.relay)
            .is_some()
    );
    assert!(directory.receive_groups(&remaining).is_empty());
    // The first request still has two seconds for approval after the
    // original preview ends. A retry must not restart either clock.
    let resend = |relay, at| {
        phone.device_text(
            Endpoint::Linked,
            ids[0],
            Action::RetryRenewalInbox(relay, OneDay, by),
            at,
            &Envelopes,
        )
    };
    assert!(resend(other.relay, start + 900).is_err());
    assert!(matches!(resend(pin, by - 1).unwrap(), Outcome::Sealed(_)));
    assert!(phone.inbox_routers(by - 1).unwrap().is_empty());
    assert!(resend(pin, by).is_err());
    let reminders = phone.pending_inbox_renewals(by).unwrap();
    assert_eq!(reminders.len(), 1);
    assert_eq!(reminders[0].expires_at, remaining[0].expires_at);
    assert_eq!(reminders[0].setup.as_ref().unwrap().approve_by, by as i64);
    let expired = phone.pending_inbox_renewals(requested_at + 86400).unwrap();
    assert!(expired.is_empty());
}

#[test]
fn device_renewal_request_needs_the_shared_route_and_explicit_approval() {
    use InboxDuration::{OneDay, Preview};
    use wbg_vault::vault::device_link::chat::InboxProposal;
    use wbg_vault::vault::device_link::{chat::Handoff, history::feed::Route};
    let (original, remote, mobile) = (tempdir().unwrap(), tempdir().unwrap(), tempdir().unwrap());
    let alice = IdentityKeyPair::generate().unwrap();
    let bob = IdentityKeyPair::generate().unwrap();
    let b = bob.account_id();
    let pin = HopKeyPair::generate().unwrap().public_key();
    let route = Route {
        relay: pin,
        owner: HopKeyPair::generate().unwrap().public_key(),
    };
    let owner = vault(original.path(), &alice);
    let peer = vault(remote.path(), &bob);
    let contact = conversation_with(&owner, &alice, &bob);
    conversation_with(&peer, &bob, &alice);
    let (phone, key) = opt_in(&owner, &alice, &peer, &bob, mobile.path(), pin, Preview);
    let start = unix_ms() / 1000;
    let now = start + 2;
    let Outcome::Sealed(manual) = phone
        .device_text(
            Endpoint::Linked,
            b,
            Action::RenewInbox(pin, OneDay),
            now,
            &Envelopes,
        )
        .unwrap()
    else {
        panic!()
    };
    let send = |p, t| phone.route_inbox_proposal(b, p, InboxProposal::Renewal, t, &Envelopes);
    assert!(send(pin, now).is_err());
    let code = phone.request_linked_catchup(None, start).unwrap();
    let page = owner
        .share_linked_history(
            &alice,
            &key,
            &code,
            (&contact, route),
            start,
            |to, bytes| Envelopes.seal(to, bytes),
        )
        .unwrap();
    crate::device_history::import(&phone, &SealedEnvelope::from_wire_bytes(page).unwrap()).unwrap();
    assert!(send([42; 32], now).is_err());
    let (hop, sealed) = send(pin, now).unwrap();
    assert_eq!(hop, route.owner);
    assert!(Envelopes.open(&bob, &sealed).is_err());
    let bytes = Envelopes.open(&alice, &sealed).unwrap();
    let receive =
        |msg: &[u8], owner_hop, p, t| owner.receive_inbox_proposal(&alice, owner_hop, &[p], msg, t);
    let approve = |device, contact, r, d, t| {
        owner.approve_received_proposal(
            &alice,
            &device,
            contact,
            (r, d, InboxProposal::Renewal, None),
            t,
            &Envelopes,
        )
    };
    let mut bad = bytes.to_vec();
    *bad.last_mut().unwrap() ^= 1;
    assert!(receive(&bad, hop, pin, now).is_err());
    assert!(receive(&bytes, [42; 32], pin, now).is_err());
    assert!(receive(&bytes, hop, [42; 32], now).is_err());
    assert!(receive(&bytes, hop, pin, now - 1).is_err());
    assert!(approve(key, b, route, OneDay, now).is_err());
    receive(&bytes, hop, pin, now).unwrap();
    receive(&bytes, hop, pin, now + 1).unwrap();
    let review = |t| {
        owner
            .review_inbox_requests(&alice, b, route, t, &Envelopes)
            .unwrap()
    };
    let items = review(now + 1);
    assert_eq!(items.len(), 1);
    assert!(items[0].own_device && items[0].renewal && items[0].duration == OneDay);
    assert!(approve(key, b, route, Preview, now).is_err());
    assert!(approve([44; 32], b, route, OneDay, now).is_err());
    assert!(approve(key, alice.account_id(), route, OneDay, now).is_err());
    assert!(
        approve(
            key,
            b,
            Route {
                relay: [43; 32],
                ..route
            },
            OneDay,
            now
        )
        .is_err()
    );
    let grant = approve(key, b, route, OneDay, now + 1).unwrap();
    let via_code = owner
        .authorize_inbox_text(&alice, &key, b, (&manual, pin, OneDay), now + 1, &Envelopes)
        .unwrap();
    assert!(Envelopes.open(&bob, &grant).unwrap() == Envelopes.open(&bob, &via_code).unwrap());
    let (fallback, packet) = owner
        .forward_received_proposal(
            &alice,
            &key,
            b,
            (route, OneDay, InboxProposal::Renewal, Some(now + 900)),
            now + 1,
            &Envelopes,
        )
        .unwrap();
    assert!(Envelopes.open(&bob, &fallback).unwrap() == Envelopes.open(&bob, &grant).unwrap());
    assert!(Envelopes.open(&alice, &packet).is_err());
    let (_, renewal) = owner
        .forward_inbox_code(&alice, &key, b, (&manual, pin, OneDay), now + 1, &Envelopes)
        .unwrap();
    assert!(
        peer.receive_owner_copy_on(&bob, &renewal, &[pin], now + 1, &Envelopes)
            .is_err()
    );
    assert!(
        peer.receive_phone_sync_on(&bob, &renewal, &[], now + 1, &Envelopes)
            .is_err()
    );
    assert!(
        peer.receive_phone_sync_on(&bob, &renewal, &[pin], now + 1, &Envelopes)
            .unwrap()
            .is_none()
    );
    let stage = |wire: &[u8], p, t| peer.receive_device_sync_on(&bob, wire, &[p], t, &Envelopes);
    let mut damaged = packet.clone();
    *damaged.last_mut().unwrap() ^= 1;
    assert!(stage(&damaged, pin, now + 1).is_err());
    assert!(stage(&packet, [42; 32], now + 1).is_err());
    assert!(stage(&packet, pin, now + 900).is_err());
    assert!(stage(&packet, pin, now + 1).unwrap().is_none());
    assert!(stage(&packet, pin, now + 2).unwrap().is_none());
    // Delivery alone leaves the old inbox in place, with no confirmation.
    let items = peer
        .review_inbox_requests(&bob, alice.account_id(), route, now + 2, &Envelopes)
        .unwrap();
    assert_eq!(items.len(), 1);
    assert!(!items[0].own_device && items[0].renewal && items[0].duration == OneDay);
    assert_eq!(peer.due_inbox_texts((now + 2) * 1000).unwrap().len(), 1);
    drop(peer);
    let peer = VaultDb::open_existing(remote.path(), b"fixture").unwrap();
    let accept = |device, p, duration, t| {
        peer.device_text(
            Endpoint::Peer(&bob, device),
            alice.account_id(),
            Action::AcceptReceivedInbox(p, duration, None),
            t,
            &Envelopes,
        )
    };
    assert!(accept(key, pin, OneDay, now + 1).is_err());
    assert!(
        peer.device_text(
            Endpoint::Peer(&bob, key),
            alice.account_id(),
            Action::AcceptReceivedInbox(pin, OneDay, Some(now + 899)),
            now + 2,
            &Envelopes
        )
        .is_err()
    );
    assert!(accept([44; 32], pin, OneDay, now + 2).is_err());
    assert!(accept(key, [42; 32], OneDay, now + 2).is_err());
    assert!(accept(key, pin, Preview, now + 2).is_err());
    let Outcome::Sealed(confirmation) = accept(key, pin, OneDay, now + 2).unwrap() else {
        panic!()
    };
    assert!(accept(key, pin, OneDay, now + 2).is_err());
    assert!(
        peer.receive_device_sync_on(&bob, &packet, &[pin], now + 2, &Envelopes)
            .is_err()
    );
    assert_eq!(peer.due_inbox_texts((now + 2) * 1000).unwrap().len(), 2);
    phone
        .device_text(
            Endpoint::Linked,
            b,
            Action::FinishInbox(&confirmation, pin),
            now + 2,
            &Envelopes,
        )
        .unwrap();
    assert!(approve(key, b, route, OneDay, now + 900).is_err());
    assert!(receive(&bytes, hop, pin, now + 900).is_err());
    let propose = |duration, t| {
        phone
            .device_text(
                Endpoint::Linked,
                b,
                Action::RenewInbox(pin, duration),
                t,
                &Envelopes,
            )
            .unwrap();
        let (_, sealed) = send(pin, t).unwrap();
        let request = Envelopes.open(&alice, &sealed).unwrap();
        receive(&request, hop, pin, t).unwrap();
        let (_, packet) = owner
            .forward_received_proposal(
                &alice,
                &key,
                b,
                (route, duration, InboxProposal::Renewal, None),
                t,
                &Envelopes,
            )
            .unwrap();
        assert!(
            peer.receive_device_sync_on(&bob, &packet, &[pin], t, &Envelopes)
                .unwrap()
                .is_none()
        );
        (request, packet)
    };
    // The current inbox lasts a day. A waiting proposal expires separately
    // after 15 minutes, even if the clock later moves back.
    let later = now + 901;
    propose(Preview, later);
    assert!(accept(key, pin, Preview, later + 900).is_err());
    assert!(accept(key, pin, Preview, later + 1).is_err());
    let next = later + 901;
    let (request, pending) = propose(OneDay, next);
    owner.stop_history_sharing(&alice, &key, &contact).unwrap();
    assert!(review(next).is_empty());
    assert!(receive(&request, hop, pin, next).is_err());
    assert!(approve(key, b, route, OneDay, next).is_err());
    phone.disconnect_history(&contact).unwrap();
    assert!(send(pin, next).is_err());
    let notice = owner.revoke_device_link(&alice, &key).unwrap();
    peer.revoke_peer_device_text(&bob, alice.account_id(), &key, &notice)
        .unwrap();
    assert!(accept(key, pin, OneDay, next).is_err());
    assert!(
        peer.receive_device_sync_on(&bob, &pending, &[pin], next, &Envelopes)
            .is_err()
    );
}

#[test]
fn device_inbox_renewal_keeps_only_reviewed_unexpired_unsent_replies() {
    use InboxDuration::{OneDay, Preview};
    for expired in [false, true] {
        let (original, remote, mobile) =
            (tempdir().unwrap(), tempdir().unwrap(), tempdir().unwrap());
        let alice = IdentityKeyPair::generate().unwrap();
        let bob = IdentityKeyPair::generate().unwrap();
        let pin = HopKeyPair::generate().unwrap().public_key();
        let host = HopKeyPair::generate().unwrap().public_key();
        let owner = vault(original.path(), &alice);
        let peer = vault(remote.path(), &bob);
        conversation_with(&owner, &alice, &bob);
        conversation_with(&peer, &bob, &alice);
        crate::device_chat::tests::primary_pair(&owner, &alice, &peer, &bob);
        let (phone, key) = opt_in(&owner, &alice, &peer, &bob, mobile.path(), pin, Preview);
        let b = bob.account_id();
        let now = unix_ms() / 1000 + 2;
        let act = |db: &VaultDb, op, at| db.device_text(Endpoint::Linked, b, op, at, &Envelopes);
        let live = |db: &VaultDb, op, at| {
            let Outcome::Live(update) = act(db, Action::Inbox(pin, op), at).unwrap() else {
                panic!()
            };
            update
        };
        let receive = |update: &Update, at| {
            peer.receive_inbox_text(
                &bob,
                host,
                &[pin],
                update.outbound.as_deref().unwrap(),
                at,
                &Envelopes,
            )
            .unwrap()
        };
        let setup = |db: &VaultDb, at: u64| {
            let tasks = peer.due_inbox_texts(at * 1000).unwrap();
            let packet = peer
                .prepare_inbox_text(&bob, host, &tasks[0], at * 1000, &Envelopes)
                .unwrap();
            let Outcome::Live(ready) = db
                .device_text(
                    Endpoint::Linked,
                    b,
                    Action::Inbox(pin, Operation::ReceiveOnly(packet.wire.as_deref().unwrap())),
                    at,
                    &Envelopes,
                )
                .unwrap()
            else {
                panic!()
            };
            assert!(receive(&ready, at).message_id.is_none());
        };
        setup(&phone, now);
        let head = live(&phone, Operation::Stage("first"), now);
        let old = live(
            &phone,
            Operation::Queue("second", head.queue_after.unwrap()),
            now,
        )
        .queue_after
        .unwrap();
        let after = live(&phone, Operation::EditQueued(0, old, "edited"), now)
            .queue_after
            .unwrap();
        let renew = |revision| Action::RenewQueuedInbox(pin, OneDay, revision);
        assert!(act(&phone, Action::RenewInbox(pin, OneDay), now).is_err());
        assert!(act(&phone, renew(old), now).is_err());
        let Outcome::Sealed(request) = act(&phone, renew(after), now).unwrap() else {
            panic!()
        };
        assert!(act(&phone, renew(after), now).is_err());
        assert!(
            act(
                &phone,
                Action::Inbox(pin, Operation::ReleaseQueued(after)),
                now
            )
            .is_err()
        );
        let paused = live(&phone, Operation::Poll, now);
        assert!(paused.renewing && paused.outbound.is_none());
        let grant = owner
            .authorize_inbox_text(&alice, &key, b, (&request, pin, OneDay), now, &Envelopes)
            .unwrap();
        let Outcome::Sealed(proof) = peer
            .device_text(
                Endpoint::Peer(&bob, key),
                alice.account_id(),
                Action::ReplaceInbox(&grant, pin, OneDay),
                now,
                &Envelopes,
            )
            .unwrap()
        else {
            panic!()
        };
        drop(phone);
        let phone = VaultDb::open_existing(mobile.path(), b"separate fixture").unwrap();
        let at = if expired { head.expires_at } else { now + 1 };
        let finish = Action::FinishInbox(&proof, pin);
        act(&phone, finish, at).unwrap();
        assert!(act(&phone, finish, at).is_err());
        let poll = live(&phone, Operation::Poll, at);
        assert!(poll.remote.is_none() && poll.outbound.is_none());
        assert_eq!(poll.expires_at, now + 86400);
        if expired {
            assert_eq!(poll.reply_count, 0);
            continue;
        }
        let review = live(&phone, Operation::ReviewQueue, at);
        assert_eq!(
            review.reviewed_replies.as_ref().unwrap().as_slice(),
            ["edited", "second"]
        );
        let fresh = review.queue_after.unwrap();
        assert_ne!(fresh, after);
        let release = |r| Action::Inbox(pin, Operation::ReleaseQueued(r));
        assert!(act(&phone, release(fresh), at).is_err());
        let other = IdentityKeyPair::generate().unwrap().account_id();
        phone
            .device_text(
                Endpoint::Linked,
                other,
                Action::RequestInbox(pin, Preview),
                at,
                &Envelopes,
            )
            .unwrap();
        drop(phone);
        let phone = VaultDb::open_existing(mobile.path(), b"separate fixture").unwrap();
        let contact = b.to_wbg0_string();
        let saved = || serde_json::to_value(phone.saved_inbox(&contact, at).unwrap()).unwrap();
        assert_eq!(
            saved(),
            serde_json::json!({"state":"pending","expires_at":poll.expires_at,
            "reply_count":2,"first_unsent":true,"setup":{"kind":"renewed","shared_route":false}})
        );
        let directory = phone.linked_inbox_directory(at).unwrap();
        assert_eq!(
            directory.setup_checks,
            [vec![other.to_wbg0_string(), contact.clone()]]
        );
        assert_eq!(directory.pending_replies[0].contact, contact);
        assert!(directory.pending_replies[0].first_unsent);
        assert_eq!(directory.pending_replies[0].reply_count, 2);
        setup(&phone, at);
        assert_eq!(
            saved(),
            serde_json::json!({"state":"pending","expires_at":poll.expires_at,
                "reply_count":2,"first_unsent":true})
        );
        assert!(
            phone
                .linked_inbox_directory(at)
                .unwrap()
                .setup_checks
                .is_empty()
        );
        let held = live(&phone, Operation::Poll, at);
        assert!(held.remote.is_some() && held.first_unsent && held.outbound.is_none());
        assert_eq!(held.reply_count, 2);
        assert_eq!(held.queue_after, Some(fresh));
        assert!(act(&phone, release(after), at).is_err());
        let mut reply = live(&phone, Operation::ReleaseQueued(fresh), at);
        assert!(act(&phone, renew(reply.queue_after.unwrap()), at + 1).is_err());
        for expected in ["edited", "second"] {
            let saved = receive(&reply, at);
            assert!(receive(&reply, at).message_id.is_none());
            assert_eq!(
                peer.get_message(&saved.message_id.unwrap())
                    .unwrap()
                    .unwrap()
                    .body,
                expected
            );
            let receipt = saved.wire.as_deref().unwrap();
            let Outcome::Live(next) = phone
                .device_text(
                    Endpoint::Linked,
                    b,
                    Action::Inbox(pin, Operation::ReceiveOnly(receipt)),
                    at,
                    &Envelopes,
                )
                .unwrap()
            else {
                panic!()
            };
            assert!(next.delivered && next.outbound.is_none());
            reply = if expected == "edited" {
                // A delayed receipt may commit the earlier text but must
                // leave the following draft editable until explicit release.
                assert!(next.first_unsent && next.reply_count == 1);
                assert!(act(&phone, release(fresh), at).is_err());
                let poll = live(&phone, Operation::Poll, at);
                assert!(poll.outbound.is_none() && poll.first_unsent);
                let revision = next.queue_after.unwrap();
                let edit = live(&phone, Operation::EditQueued(0, revision, "second"), at);
                live(
                    &phone,
                    Operation::ReleaseQueued(edit.queue_after.unwrap()),
                    at,
                )
            } else {
                next
            };
        }
        assert!(reply.delivered && reply.outbound.is_none() && reply.reply_count == 0);
    }
}

#[test]
fn device_inbox_renewal_drains_old_queue_then_switches_once_on_proof() {
    use InboxDuration::{OneDay, OneDayWithReplies, Preview, PreviewWithReplies};
    renew_inbox_after_draining(Preview, OneDay);
    renew_inbox_after_draining(Preview, OneDayWithReplies);
    renew_inbox_after_draining(PreviewWithReplies, OneDay);
}

fn renew_inbox_after_draining(initial: InboxDuration, successor: InboxDuration) {
    use InboxDuration::{OneDayWithReplies, Preview, PreviewWithReplies};
    use wbg_vault::vault::device_link::chat::inbox::{InboxSignal, SignalStatus};
    let pin = HopKeyPair::generate().unwrap().public_key();
    let host = HopKeyPair::generate().unwrap().public_key();
    let original = tempdir().unwrap();
    let remote = tempdir().unwrap();
    let mobile = tempdir().unwrap();
    let alice = IdentityKeyPair::generate().unwrap();
    let bob = IdentityKeyPair::generate().unwrap();
    let a = alice.account_id();
    let b = bob.account_id();
    let owner = vault(original.path(), &alice);
    let peer = vault(remote.path(), &bob);
    conversation_with(&owner, &alice, &bob);
    conversation_with(&peer, &bob, &alice);
    crate::device_chat::tests::primary_pair(&owner, &alice, &peer, &bob);
    let (phone, key) = opt_in(&owner, &alice, &peer, &bob, mobile.path(), pin, initial);
    let now = unix_ms() / 1000 + 2;
    let linked_action = |op, time| phone.device_text(Endpoint::Linked, b, op, time, &Envelopes);
    let sealed = |result: Outcome| {
        let Outcome::Sealed(bytes) = result else {
            panic!()
        };
        bytes
    };
    assert!(linked_action(Action::RenewInbox([42; 32], successor), now).is_err());
    let draft = sealed(linked_action(Action::RenewInbox(pin, successor), now).unwrap());
    assert!(linked_action(Action::RenewInbox(pin, Preview), now).is_err());
    let grant = owner
        .authorize_inbox_text(&alice, &key, b, (&draft, pin, successor), now, &Envelopes)
        .unwrap();
    let replace = |time| {
        peer.device_text(
            Endpoint::Peer(&bob, key),
            a,
            Action::ReplaceInbox(&grant, pin, successor),
            time,
            &Envelopes,
        )
    };
    enqueue_ordinary(&peer, a, b, "dm-123-abcd1234", "old queue", now);
    assert!(replace(now).is_err());
    let next = |time: u64| {
        let tasks = peer.due_inbox_texts(time * 1000).unwrap();
        assert_eq!(tasks.len(), 1);
        peer.prepare_inbox_text(&bob, host, &tasks[0], time * 1000, &Envelopes)
            .unwrap()
            .wire
            .unwrap()
    };
    let old = next(now);
    let Outcome::Live(first) =
        linked_action(Action::Inbox(pin, Operation::Receive(&old)), now).unwrap()
    else {
        panic!()
    };
    assert!(first.renewing);
    assert_eq!(first.share_replies, initial == PreviewWithReplies);
    assert!(linked_action(Action::Inbox(pin, Operation::Send("paused")), now).is_err());
    peer.receive_inbox_text(
        &bob,
        host,
        &[pin],
        first.outbound.as_deref().unwrap(),
        now,
        &Envelopes,
    )
    .unwrap();
    assert!(
        peer.device_text(
            Endpoint::Peer(&bob, key),
            a,
            Action::ReplaceInbox(&grant, pin, Preview),
            now,
            &Envelopes
        )
        .is_err()
    );
    let receipt = sealed(replace(now).unwrap());
    // Code-only acceptance queues only the setup frame. Explicit delivery
    // adds a separate sealed confirmation, never a text or a ratchet step.
    assert_eq!(peer.due_inbox_texts(now * 1000).unwrap().len(), 1);
    assert!(
        peer.retry_inbox_confirmation(&bob, a, key, pin, now + 61)
            .is_err()
    );
    let routed = sealed(
        peer.device_text(
            Endpoint::Peer(&bob, key),
            a,
            Action::DeliverInbox(&grant, pin, successor),
            now,
            &Envelopes,
        )
        .unwrap(),
    );
    assert!(phone.inbox_renewal_tunnel(b, [45; 32], now).is_err());
    assert!(phone.inbox_renewal_tunnel(a, pin, now).is_err());
    let secret = phone.inbox_renewal_tunnel(b, pin, now).unwrap();
    assert!(*secret != *first.tunnel_secret);
    let target = HopKeyPair::from_secret_bytes(*secret).public_key();
    let due = peer.due_inbox_texts(now * 1000).unwrap();
    assert_eq!(due.len(), 2);
    let sent = peer
        .prepare_inbox_text(&bob, host, &due[0], now * 1000, &Envelopes)
        .unwrap();
    assert!(sent.remote == target && sent.wire.as_deref() == Some(routed.as_slice()));
    let status = |db: &VaultDb, at| {
        db.review_inbox_signal(&bob, a, key, pin, InboxSignal::Confirmation, at)
            .unwrap()
    };
    assert!(
        matches!(status(&peer, now + 59), Some(SignalStatus::Waiting { until }) if until == now + 60)
    );
    assert!(
        peer.review_inbox_signal(&bob, a, key, pin, InboxSignal::Setup, now + 59)
            .unwrap()
            .is_none()
    );
    assert!(sent.message_id.is_none());
    assert!(
        peer.prepare_inbox_text(&bob, host, &due[0], now * 1000 + 3999, &Envelopes)
            .is_err()
    );
    let resent = peer
        .prepare_inbox_text(&bob, host, &due[0], now * 1000 + 4000, &Envelopes)
        .unwrap();
    assert!(resent.wire == sent.wire);
    assert!(
        peer.prepare_inbox_text(&bob, host, &due[0], (now + 60) * 1000, &Envelopes)
            .is_err()
    );
    assert!(peer.due_inbox_texts((now + 60) * 1000).unwrap().is_empty());
    assert!(peer.due_inbox_texts((now + 59) * 1000).unwrap().is_empty());
    // A missed renewal can restart both signals while no text is waiting.
    assert!(status(&peer, now + 59).is_none());
    assert!(
        matches!(status(&peer, now + 60), Some(SignalStatus::Retry(item)) if item.review.confirmation)
    );
    let review = |at| peer.review_inbox_retries(&bob, a, pin, at).unwrap();
    assert!(review(now + 59).is_empty());
    assert!(
        peer.review_inbox_retries(&bob, a, host, now + 61)
            .unwrap()
            .is_empty()
    );
    let choices = review(now + 61);
    assert_eq!(choices.len(), 1);
    assert_eq!(choices[0].device, key);
    assert_eq!(choices[0].expires_at, now + 86400);
    let selected = choices[0].review;
    assert!(selected.confirmation);
    let mut changed = selected;
    changed.issued -= 1;
    let retry_review = |at, item| peer.retry_reviewed_inbox(&bob, a, key, pin, at, item);
    assert!(retry_review(now + 61, changed).is_err());
    assert_eq!(retry_review(now + 61, selected).unwrap(), now + 121);
    assert!(review(now + 61).is_empty());
    assert!(retry_review(now + 122, selected).is_err());
    assert_eq!(review(now + 122)[0].review.attempt_until, now + 121);
    assert_eq!(peer.due_inbox_texts((now + 61) * 1000).unwrap().len(), 2);
    assert!(peer.due_inbox_texts((now + 121) * 1000).unwrap().is_empty());
    drop(phone);
    let phone = VaultDb::open_existing(mobile.path(), b"separate fixture").unwrap();
    let after = now + 901;
    // The old inbox has expired. Its replacement is still finishable, but
    // must never appear among the contacts eligible for a live poll.
    assert!(phone.linked_inbox_contacts(after).unwrap().is_empty());
    assert!(*phone.inbox_renewal_tunnel(b, pin, after).unwrap() == *secret);
    assert!(phone.inbox_renewal_tunnel(b, pin, after - 1).is_err());
    assert_eq!(
        serde_json::to_value(phone.pending_inbox_renewals(after).unwrap()).unwrap(),
        serde_json::json!([{"contact":b.to_wbg0_string(),"expires_at":now + 86400,
            "setup":{"approve_by":now+900,"duration":successor,
                "needs_reapproval":false}}])
    );
    enqueue_ordinary(&peer, a, b, "dm-124-abcd1234", "new queue", after);
    let wire = next(after);
    let recovered = sealed(replace(after).unwrap());
    // With the original off and a text already sealed, the restarted
    // contact retries only the original routed proof. No grant code needed.
    drop(owner);
    drop(peer);
    let peer = VaultDb::open_existing(remote.path(), b"fixture").unwrap();
    let confirm = |at| peer.retry_inbox_confirmation(&bob, a, key, pin, at);
    assert!(confirm(after - 1).is_err());
    assert!(confirm(now + 86400).is_err());
    assert!(
        peer.retry_inbox_confirmation(&bob, a, key, host, after)
            .is_err()
    );
    assert!(
        peer.retry_inbox_confirmation(&bob, a, host, pin, after)
            .is_err()
    );
    assert!(peer.retry_inbox_setup(&bob, a, key, pin, after).is_err());
    assert_eq!(confirm(after).unwrap(), after + 60);
    assert!(
        matches!(status(&peer, after + 1), Some(SignalStatus::Waiting { until }) if until == after + 60)
    );
    assert!(confirm(after).is_err());
    let due = peer.due_inbox_texts(after * 1000).unwrap();
    assert_eq!(due.len(), 1);
    let proof = peer
        .prepare_inbox_text(&bob, host, &due[0], after * 1000, &Envelopes)
        .unwrap();
    assert_eq!(proof.wire.as_deref(), Some(routed.as_slice()));
    assert_eq!(proof.remote, target);
    let step = |op| phone.device_text(Endpoint::Linked, b, op, after, &Envelopes);
    assert!(step(Action::Inbox(pin, Operation::Poll)).is_err());
    assert!(step(Action::FinishInbox(&wire, pin)).is_err());
    let mut corrupted = routed.clone();
    corrupted[0] ^= 1;
    assert!(step(Action::FinishInbox(&corrupted, pin)).is_err());
    assert!(step(Action::FinishInbox(&grant, pin)).is_err());
    assert!(step(Action::FinishInbox(&receipt, [45; 32])).is_err());
    step(Action::FinishInbox(proof.wire.as_deref().unwrap(), pin)).unwrap();
    assert!(step(Action::FinishInbox(&recovered, pin)).is_err());
    assert!(phone.inbox_renewal_tunnel(b, pin, after).is_err());
    assert!(step(Action::FinishInbox(&routed, pin)).is_err());
    assert!(phone.pending_inbox_renewals(after).unwrap().is_empty());
    assert_eq!(
        phone.linked_inbox_contacts(after).unwrap(),
        [b.to_wbg0_string()]
    );
    assert!(step(Action::FinishInbox(&receipt, pin)).is_err());
    assert!(step(Action::Inbox(pin, Operation::Receive(&old))).is_err());
    let Outcome::Live(second) = step(Action::Inbox(pin, Operation::Receive(&wire))).unwrap() else {
        panic!()
    };
    assert_eq!(second.expires_at, now + 86400);
    assert!(!second.renewing);
    assert_eq!(second.share_replies, successor == OneDayWithReplies);
    assert_eq!(
        phone.linked_inbox_directory(after).unwrap().access[0].share_replies,
        second.share_replies
    );
    assert_eq!(
        peer.inbox_destinations(&bob, a, after).unwrap()[0].share_replies,
        second.share_replies
    );
    assert!(*second.tunnel_secret != *first.tunnel_secret);
    assert_eq!(second.incoming.as_ref().unwrap().body, "new queue");
    peer.receive_inbox_text(
        &bob,
        host,
        &[pin],
        second.outbound.as_deref().unwrap(),
        after,
        &Envelopes,
    )
    .unwrap();
    assert!(peer.due_inbox_texts((after + 5) * 1000).unwrap().is_empty());
    assert!(confirm(after + 61).is_err());
    assert!(status(&peer, after + 61).is_none());
    assert!(
        peer.review_inbox_retries(&bob, a, pin, after + 61)
            .unwrap()
            .is_empty()
    );
    step(Action::Inbox(pin, Operation::Send("pending"))).unwrap();
    assert!(step(Action::RenewInbox(pin, successor)).is_err());
    let Outcome::Live(retry) = step(Action::Inbox(pin, Operation::Poll)).unwrap() else {
        panic!()
    };
    assert!(retry.outbound.is_some());
}

#[test]
fn device_routed_missed_setup_requires_review_before_starting_delivery() {
    check_missed_setup(false);
}

#[test]
fn device_missed_setup_group_is_atomic_and_keeps_independent_approvals() {
    check_missed_setup(true);
}

fn check_missed_setup(grouped: bool) {
    use InboxDuration::{OneDay, Preview};
    use wbg_vault::vault::device_link::{
        chat::{Handoff, InboxProposal::Renewal},
        history::feed::Route,
    };
    let (original, remote, mobile) = (tempdir().unwrap(), tempdir().unwrap(), tempdir().unwrap());
    let alice = IdentityKeyPair::generate().unwrap();
    let bob = IdentityKeyPair::generate().unwrap();
    let (a, b) = (alice.account_id(), bob.account_id());
    let owner = vault(original.path(), &alice);
    let peer = vault(remote.path(), &bob);
    let contact = conversation_with(&owner, &alice, &bob);
    conversation_with(&peer, &bob, &alice);
    crate::device_chat::tests::primary_pair(&owner, &alice, &peer, &bob);
    let (phone, key) = linked(&owner, &alice, mobile.path());
    let pin = HopKeyPair::generate().unwrap().public_key();
    let route = Route {
        relay: pin,
        owner: HopKeyPair::generate().unwrap().public_key(),
    };
    let start = unix_ms() / 1000;
    // Neither desktop saw the original request. Do not pass a private code.
    let now = start + 900;
    let until = now + 900;
    if grouped {
        let other = IdentityKeyPair::generate().unwrap();
        let second = conversation_with(&owner, &alice, &other);
        let later = IdentityKeyPair::generate().unwrap();
        let third = conversation_with(&owner, &alice, &later);
        let chats = [contact.as_str(), &second, &third];
        let code = phone.request_shared_histories(start).unwrap();
        let page = owner
            .share_linked_histories(&alice, &key, &code, (&chats, route), start, |to, bytes| {
                Envelopes.seal(to, bytes)
            })
            .unwrap();
        crate::device_history::import(&phone, &SealedEnvelope::from_wire_bytes(page).unwrap())
            .unwrap();
        let ids = [b, other.account_id()];
        phone
            .request_shared_inboxes(&ids, pin, OneDay, start)
            .unwrap();
        phone
            .device_text(
                Endpoint::Linked,
                later.account_id(),
                Action::RequestInbox(pin, OneDay),
                start + 1,
                &Envelopes,
            )
            .unwrap();
        let recover = |contacts: &[AccountId], relay, by, at| {
            phone.renew_missed_inboxes(contacts, relay, OneDay, by, at)
        };
        assert!(recover(&ids, pin, now, now - 1).is_err());
        assert!(recover(&ids, pin, now - 1, now).is_err());
        assert!(recover(&ids, [42; 32], now, now).is_err());
        assert!(recover(&[b, b], pin, now, now).is_err());
        assert!(recover(&[b, later.account_id()], pin, now, now).is_err());
        assert!(phone.renew_shared_inboxes(&ids, pin, OneDay, now).is_err());
        assert!(
            phone
                .prepare_private_renewals(&ids, pin, OneDay, Some(now), now, &Envelopes)
                .is_err()
        );
        assert!(phone.pending_inbox_renewals(now).unwrap().is_empty());
        assert_eq!(recover(&ids, pin, now, now).unwrap(), now + 86400);
        assert!(recover(&ids, pin, now, now).is_err());
        assert!(phone.linked_inbox_directory(now).unwrap().access.iter()
            .any(|entry| entry.contact == contact && entry.expires_at == (start + 86400) as i64));
    } else {
        let code = phone.request_linked_catchup(None, start).unwrap();
        let page = owner
            .share_linked_history(
                &alice,
                &key,
                &code,
                (&contact, route),
                start,
                |to, bytes| Envelopes.seal(to, bytes),
            )
            .unwrap();
        crate::device_history::import(&phone, &SealedEnvelope::from_wire_bytes(page).unwrap())
            .unwrap();
        let step = |action, time| phone.device_text(Endpoint::Linked, b, action, time, &Envelopes);
        step(Action::RequestInbox(pin, OneDay), start).unwrap();
        step(Action::RenewInbox(pin, OneDay), now).unwrap();
    }
    drop(phone);
    let phone = VaultDb::open_existing(mobile.path(), b"separate fixture").unwrap();
    let step = |action, time| phone.device_text(Endpoint::Linked, b, action, time, &Envelopes);
    assert_eq!(
        phone.pending_inbox_renewals(now).unwrap().len(),
        if grouped { 2 } else { 1 }
    );
    let (hop, sealed) = phone
        .route_inbox_proposal(b, pin, Renewal, now, &Envelopes)
        .unwrap();
    owner
        .receive_inbox_proposal(
            &alice,
            hop,
            &[pin],
            &Envelopes.open(&alice, &sealed).unwrap(),
            now,
        )
        .unwrap();
    let (_, packet) = owner
        .forward_received_proposal(
            &alice,
            &key,
            b,
            (route, OneDay, Renewal, Some(until)),
            now,
            &Envelopes,
        )
        .unwrap();
    drop(owner);
    let stage = |p, t| peer.receive_device_sync_on(&bob, &packet, &[p], t, &Envelopes);
    assert!(stage([42; 32], now).is_err());
    assert!(stage(pin, until).is_err());
    assert!(stage(pin, now).unwrap().is_none());
    assert!(stage(pin, now + 1).unwrap().is_none());
    drop(peer);
    let peer = VaultDb::open_existing(remote.path(), b"fixture").unwrap();
    let review = || {
        peer.review_inbox_requests(&bob, a, route, now + 2, &Envelopes)
            .unwrap()
    };
    let offers = review();
    assert_eq!(offers.len(), 1);
    assert!(offers[0].start_after_missed_setup && offers[0].renewal && !offers[0].own_device);
    assert_eq!(offers[0].setup_until, until);
    let accept =
        |action| peer.device_text(Endpoint::Peer(&bob, key), a, action, now + 2, &Envelopes);
    assert!(accept(Action::AcceptRequestInbox(pin, OneDay, Some(until))).is_err());
    assert!(accept(Action::AcceptReceivedInbox(pin, OneDay, Some(until))).is_err());
    assert!(accept(Action::AcceptMissedSetup(pin, OneDay, until - 1)).is_err());
    assert!(accept(Action::AcceptMissedSetup(pin, Preview, until)).is_err());
    assert!(accept(Action::AcceptMissedSetup([42; 32], OneDay, until)).is_err());
    let at = (now + 2) * 1000;
    assert!(peer.due_inbox_texts(at).unwrap().is_empty());
    let start_delivery = Action::AcceptMissedSetup(pin, OneDay, until);
    assert!(matches!(accept(start_delivery), Ok(Outcome::Sealed(_))));
    assert!(review().is_empty());
    assert!(accept(start_delivery).is_err());
    assert!(
        peer.receive_device_sync_on(&bob, &packet, &[pin], now + 2, &Envelopes)
            .is_err()
    );
    let due = peer.due_inbox_texts(at).unwrap();
    assert_eq!(due.len(), 2);
    let host = HopKeyPair::generate().unwrap().public_key();
    let packet = |task| {
        peer.prepare_inbox_text(&bob, host, task, at, &Envelopes)
            .unwrap()
            .wire
            .unwrap()
    };
    let proof = packet(&due[0]);
    step(Action::FinishInbox(&proof, pin), now + 2).unwrap();
    let setup = packet(&due[1]);
    let live = |op| {
        let Outcome::Live(update) = step(Action::Inbox(pin, op), now + 2).unwrap() else {
            panic!()
        };
        update
    };
    let receive = |wire: &[u8]| {
        peer.receive_inbox_text(&bob, host, &[pin], wire, now + 2, &Envelopes)
            .unwrap()
    };
    let ready = live(Operation::ReceiveOnly(&setup));
    receive(ready.outbound.as_deref().unwrap());
    let directory = phone.linked_inbox_directory(now + 2).unwrap();
    let mut ready_contacts = directory.access.iter().filter(|entry| entry.established);
    assert!(
        ready_contacts
            .next()
            .is_some_and(|entry| entry.contact == contact)
    );
    assert!(ready_contacts.next().is_none());
    let reply = live(Operation::Send("after missed setup"));
    let wire = reply.outbound.as_deref().unwrap();
    let saved = receive(wire);
    assert!(saved.message_id.is_some());
    assert!(receive(wire).message_id.is_none());
    assert!(live(Operation::Receive(saved.wire.as_deref().unwrap())).delivered);
    assert!(phone.pending_inbox_replies(now + 2).unwrap().is_empty());
    let pending = phone.pending_inbox_renewals(now + 2).unwrap();
    assert_eq!(pending.len(), usize::from(grouped));
    assert!(pending.iter().all(|item| item.contact != contact));
}

#[test]
fn device_inbox_stale_setup_can_be_replaced_without_reviving_an_old_code() {
    use InboxDuration::OneDay;
    let (original, remote, mobile) = (tempdir().unwrap(), tempdir().unwrap(), tempdir().unwrap());
    let alice = IdentityKeyPair::generate().unwrap();
    let bob = IdentityKeyPair::generate().unwrap();
    let owner = vault(original.path(), &alice);
    let peer = vault(remote.path(), &bob);
    conversation_with(&owner, &alice, &bob);
    conversation_with(&peer, &bob, &alice);
    let (phone, key) = linked(&owner, &alice, mobile.path());
    let pin = HopKeyPair::generate().unwrap().public_key();
    let now = unix_ms() / 1000;
    let step = |action, time| {
        phone.device_text(Endpoint::Linked, bob.account_id(), action, time, &Envelopes)
    };
    let approval = |action, time| {
        let Outcome::Sealed(code) = step(action, time).unwrap() else {
            panic!()
        };
        owner
            .authorize_inbox_text(
                &alice,
                &key,
                bob.account_id(),
                (&code, pin, OneDay),
                time,
                &Envelopes,
            )
            .unwrap()
    };
    let accept = |action, time| {
        peer.device_text(
            Endpoint::Peer(&bob, key),
            alice.account_id(),
            action,
            time,
            &Envelopes,
        )
    };
    let first = approval(Action::RequestInbox(pin, OneDay), now);
    assert!(accept(Action::AcceptInbox(&first, pin, OneDay), now + 900).is_err());
    let stale = approval(Action::RenewInbox(pin, OneDay), now + 900);
    let retry = Action::RetryRenewalInbox(pin, OneDay, now + 1800);
    assert!(
        step(
            Action::RetryRenewalInbox(pin, OneDay, now + 1799),
            now + 901
        )
        .is_err()
    );
    assert!(
        step(
            Action::RetryRenewalInbox(pin, InboxDuration::Preview, now + 1800),
            now + 901
        )
        .is_err()
    );
    assert!(matches!(
        step(retry, now + 1799).unwrap(),
        Outcome::Sealed(_)
    ));
    assert!(step(Action::CancelInbox(pin), now + 1799).is_err());
    assert!(step(retry, now + 1800).is_err());
    step(Action::CancelInbox(pin), now + 1800).unwrap();
    assert!(step(retry, now + 1800).is_err());
    assert!(phone.pending_inbox_renewals(now + 1800).unwrap().is_empty());
    assert!(accept(Action::ReplaceInbox(&stale, pin, OneDay), now + 1800).is_err());
    let fresh = approval(Action::RenewInbox(pin, OneDay), now + 1800);
    assert!(step(retry, now + 1800).is_err());
    let replacement = phone.pending_inbox_renewals(now + 1800).unwrap();
    assert_eq!(
        replacement[0].setup.as_ref().unwrap().approve_by,
        i64::try_from(now + 2700).unwrap()
    );
    assert!(accept(Action::AcceptInbox(&fresh, pin, OneDay), now + 1800).is_err());
    let Outcome::Sealed(confirm) =
        accept(Action::ReplaceInbox(&fresh, pin, OneDay), now + 1800).unwrap()
    else {
        panic!()
    };
    step(Action::FinishInbox(&confirm, pin), now + 1801).unwrap();
    let Outcome::Live(update) = step(Action::Inbox(pin, Operation::Poll), now + 1801).unwrap()
    else {
        panic!()
    };
    assert_eq!(update.expires_at, now + 1800 + 86_400);
    let draft = approval(Action::RenewInbox(pin, OneDay), now + 1802);
    let Outcome::Sealed(in_flight) =
        accept(Action::DeliverInbox(&draft, pin, OneDay), now + 1802).unwrap()
    else {
        panic!()
    };
    let queued = peer.due_inbox_texts((now + 1802) * 1000).unwrap();
    assert_eq!(queued.len(), 2);
    let notice = owner.revoke_device_link(&alice, &key).unwrap();
    peer.revoke_peer_device_text(&bob, alice.account_id(), &key, &notice)
        .unwrap();
    assert!(
        peer.due_inbox_texts((now + 1803) * 1000)
            .unwrap()
            .is_empty()
    );
    assert!(
        peer.prepare_inbox_text(&bob, [3; 32], &queued[0], (now + 1803) * 1000, &Envelopes)
            .is_err()
    );
    assert!(accept(Action::DeliverInbox(&draft, pin, OneDay), now + 1803).is_err());
    assert!(accept(Action::ReplaceInbox(&draft, pin, OneDay), now + 1803).is_err());
    assert!(accept(Action::ReplaceInbox(&fresh, pin, OneDay), now + 1803).is_err());
    phone.apply_device_revocation(&notice).unwrap();
    drop(phone);
    let phone = VaultDb::open_existing(mobile.path(), b"separate fixture").unwrap();
    assert!(phone.pending_inbox_renewals(now + 1804).is_err());
    assert!(
        phone
            .inbox_renewal_tunnel(bob.account_id(), pin, now + 1804)
            .is_err()
    );
    assert!(
        phone
            .device_text(
                Endpoint::Linked,
                bob.account_id(),
                Action::FinishInbox(&in_flight, pin),
                now + 1804,
                &Envelopes
            )
            .is_err()
    );
    assert!(
        phone
            .device_text(
                Endpoint::Linked,
                bob.account_id(),
                Action::Inbox(pin, Operation::Poll),
                now + 1804,
                &Envelopes
            )
            .is_err()
    );
}

#[test]
fn device_inbox_day_needs_matching_consent_and_expires_at_request_deadline() {
    check_day_grant(
        InboxDuration::OneDayWithReplies,
        InboxDuration::OneDay,
        899,
        86_400,
    );
    check_day_grant(
        InboxDuration::OneDay,
        InboxDuration::DayWithSetup,
        899,
        86_400,
    );
}

#[test]
fn device_inbox_full_day_after_setup_needs_separate_consent() {
    check_day_grant(
        InboxDuration::DayWithSetupAndReplies,
        InboxDuration::DayWithSetup,
        897,
        87_300,
    );
    check_day_grant(
        InboxDuration::DayWithSetup,
        InboxDuration::OneDay,
        897,
        87_300,
    );
}

fn check_day_grant(day: InboxDuration, mismatch: InboxDuration, setup: u64, lifetime: u64) {
    use InboxDuration::Preview;
    let pin = HopKeyPair::generate().unwrap().public_key();
    let host = HopKeyPair::generate().unwrap().public_key();
    let original = tempdir().unwrap();
    let remote = tempdir().unwrap();
    let mobile = tempdir().unwrap();
    let alice = IdentityKeyPair::generate().unwrap();
    let bob = IdentityKeyPair::generate().unwrap();
    let a = alice.account_id();
    let b = bob.account_id();
    let owner = vault(original.path(), &alice);
    let peer = vault(remote.path(), &bob);
    conversation_with(&owner, &alice, &bob);
    conversation_with(&peer, &bob, &alice);
    crate::device_chat::tests::primary_pair(&owner, &alice, &peer, &bob);
    let (phone, key) = linked(&owner, &alice, mobile.path());
    let now = unix_ms() / 1000;
    let request = |duration, time| {
        phone.device_text(
            Endpoint::Linked,
            b,
            Action::RequestInbox(pin, duration),
            time,
            &Envelopes,
        )
    };
    let Outcome::Sealed(req) = request(day, now).unwrap() else {
        panic!()
    };
    assert!(request(Preview, now).is_err());
    assert!(request(mismatch, now).is_err());
    assert!(request(day, now + 900).is_err());
    let approve = |duration, time| {
        owner.authorize_inbox_text(&alice, &key, b, (&req, pin, duration), time, &Envelopes)
    };
    assert!(approve(Preview, now).is_err());
    assert!(approve(mismatch, now).is_err());
    assert!(approve(day, now + 900).is_err());
    let marker = original.path().join("device-links.local");
    let aside = original.path().join("held-marker");
    std::fs::rename(&marker, &aside).unwrap();
    assert!(approve(day, now).is_err());
    std::fs::rename(&aside, &marker).unwrap();
    let accepted = now + setup;
    assert!(
        owner
            .owner_inbox_approvals(&key, now)
            .unwrap()
            .approvals
            .is_empty()
    );
    let grant = approve(day, accepted - 1).unwrap();
    // The original knows its own approval before the contact accepts.
    // The deadline starts with the request and does not slide on review.
    let review = owner.owner_inbox_approvals(&key, accepted - 1).unwrap();
    assert!(!review.paused);
    assert_eq!(review.approvals.len(), 1);
    assert_eq!(review.approvals[0].contact, b.to_wbg0_string());
    assert_eq!(
        u64::try_from(review.approvals[0].expires_at).unwrap(),
        now + lifetime
    );
    assert!(
        owner
            .owner_inbox_approvals(&key, now - 1)
            .unwrap()
            .approvals
            .is_empty()
    );
    assert!(
        owner
            .owner_inbox_approvals(&key, now + lifetime)
            .unwrap()
            .approvals
            .is_empty()
    );
    std::fs::rename(&marker, &aside).unwrap();
    let paused = owner.owner_inbox_approvals(&key, accepted).unwrap();
    assert!(paused.paused && paused.approvals.len() == 1);
    std::fs::rename(&aside, &marker).unwrap();
    let accept = |duration, time| {
        peer.device_text(
            Endpoint::Peer(&bob, key),
            a,
            Action::AcceptInbox(&grant, pin, duration),
            time,
            &Envelopes,
        )
    };
    assert!(accept(Preview, accepted).is_err());
    assert!(accept(mismatch, accepted).is_err());
    assert!(accept(day, now + 900).is_err());
    accept(day, accepted).unwrap();
    // The first-send signal stops one minute after acceptance, even
    // though the inbox itself remains usable for the rest of the day.
    let opening = peer.due_inbox_texts(accepted * 1000).unwrap();
    assert_eq!(opening.len(), 1);
    let missed = peer
        .prepare_inbox_text(&bob, host, &opening[0], accepted * 1000, &Envelopes)
        .unwrap()
        .wire
        .unwrap();
    assert_eq!(
        peer.due_inbox_texts((accepted + 59) * 1000).unwrap().len(),
        1
    );
    assert!(
        peer.prepare_inbox_text(&bob, host, &opening[0], (accepted + 60) * 1000, &Envelopes)
            .is_err()
    );
    assert!(
        peer.due_inbox_texts((accepted + 60) * 1000)
            .unwrap()
            .is_empty()
    );
    assert!(
        peer.due_inbox_texts((accepted + 59) * 1000)
            .unwrap()
            .is_empty()
    );
    drop(peer);
    drop(phone);
    drop(owner);

    // The contact's first ordinary DM can arrive long after setup, with the owner off.
    let peer = VaultDb::open_existing(remote.path(), b"fixture").unwrap();
    let phone = VaultDb::open_existing(mobile.path(), b"separate fixture").unwrap();
    let expiry = now + lifetime;
    let late = expiry - 2;
    if matches!(
        day,
        InboxDuration::DayWithSetup | InboxDuration::DayWithSetupAndReplies
    ) {
        assert!(late > accepted + 86_400);
        let retry = |at| peer.retry_inbox_setup(&bob, a, key, pin, at);
        assert!(retry(accepted + 59).is_err());
        assert!(peer.retry_inbox_setup(&bob, a, key, host, late).is_err());
        assert!(peer.retry_inbox_setup(&bob, a, host, pin, late).is_err());
        assert!(peer.retry_inbox_setup(&alice, a, key, pin, late).is_err());
        assert!(retry(expiry).is_err());
        assert_eq!(retry(late).unwrap(), expiry);
        assert!(retry(late).is_err());
        let due = peer.due_inbox_texts(late * 1000).unwrap();
        assert_eq!(due.len(), 1);
        let resent = peer
            .prepare_inbox_text(&bob, host, &due[0], late * 1000, &Envelopes)
            .unwrap();
        assert_eq!(resent.wire.as_deref(), Some(missed.as_slice()));
        let Outcome::Live(setup) = phone
            .device_text(
                Endpoint::Linked,
                b,
                Action::Inbox(pin, Operation::Receive(&missed)),
                late,
                &Envelopes,
            )
            .unwrap()
        else {
            panic!()
        };
        assert!(setup.incoming.is_none() && setup.remote == Some(host));
        assert_eq!(setup.expires_at, expiry);
        peer.receive_inbox_text(
            &bob,
            host,
            &[pin],
            setup.outbound.as_deref().unwrap(),
            late,
            &Envelopes,
        )
        .unwrap();
    }
    enqueue_ordinary(&peer, a, b, "dm-123-abcd1234", "before expiry", late);
    assert!(peer.retry_inbox_setup(&bob, a, key, pin, late).is_err());
    let tasks = peer.due_inbox_texts(late * 1000).unwrap();
    assert_eq!(tasks.len(), 1);
    let wire = peer
        .prepare_inbox_text(&bob, host, &tasks[0], late * 1000, &Envelopes)
        .unwrap()
        .wire
        .unwrap();
    let step = |op, time| {
        phone.device_text(
            Endpoint::Linked,
            b,
            Action::Inbox(pin, op),
            time,
            &Envelopes,
        )
    };
    let Outcome::Live(first) = step(Operation::Receive(&wire), late).unwrap() else {
        panic!()
    };
    assert_eq!(first.expires_at, expiry);
    assert_eq!(
        first.share_replies,
        matches!(
            day,
            InboxDuration::OneDayWithReplies | InboxDuration::DayWithSetupAndReplies
        )
    );
    assert_eq!(first.incoming.as_ref().unwrap().body, "before expiry");
    assert!(step(Operation::Poll, late - 1).is_err());
    let receive = |update: &Update| {
        peer.receive_inbox_text(
            &bob,
            host,
            &[pin],
            update.outbound.as_deref().unwrap(),
            late + 1,
            &Envelopes,
        )
        .unwrap()
    };
    receive(&first);
    let Outcome::Live(reply) = step(Operation::Send("late reply"), late).unwrap() else {
        panic!()
    };
    let saved = receive(&reply);
    assert!(receive(&reply).message_id.is_none());
    let receipt = saved.wire.unwrap();
    step(Operation::Receive(&receipt), late + 1).unwrap();
    assert!(step(Operation::Poll, expiry).is_err());
    assert!(step(Operation::Poll, expiry - 1).is_err());
    assert!(peer.due_inbox_texts(expiry * 1000).unwrap().is_empty());
    assert!(
        peer.device_text(
            Endpoint::Peer(&bob, key),
            a,
            Action::AcceptInbox(&grant, pin, day),
            expiry,
            &Envelopes
        )
        .is_err()
    );

    let owner = VaultDb::open_existing(original.path(), b"fixture").unwrap();
    let row = peer
        .list_outbox_entries()
        .unwrap()
        .into_iter()
        .find(|r| r.entry_id.starts_with("device-sync:"))
        .unwrap();
    let crate::types::OutboxJournalTask::RoutePush {
        message: AppMessage::DeviceSync { payload },
        ..
    } = crate::service::decode_cbor_slice(&row.packet_bytes).unwrap()
    else {
        panic!()
    };
    owner
        .receive_device_sync(&alice, &payload, expiry + 10, &Envelopes)
        .unwrap()
        .unwrap();
    assert_eq!(
        owner
            .get_message(&saved.message_id.unwrap())
            .unwrap()
            .unwrap()
            .body,
        "late reply"
    );
    let Outcome::Sealed(next) = phone
        .device_text(
            Endpoint::Linked,
            b,
            Action::RequestInbox(pin, Preview),
            expiry + 11,
            &Envelopes,
        )
        .unwrap()
    else {
        panic!()
    };
    let grant = owner
        .authorize_inbox_text(
            &alice,
            &key,
            b,
            (&next, pin, Preview),
            expiry + 11,
            &Envelopes,
        )
        .unwrap();
    let revoked = owner.revoke_device_link(&alice, &key).unwrap();
    peer.revoke_peer_device_text(&bob, a, &key, &revoked)
        .unwrap();
    assert!(
        peer.device_text(
            Endpoint::Peer(&bob, key),
            a,
            Action::AcceptInbox(&grant, pin, Preview),
            expiry + 11,
            &Envelopes
        )
        .is_err()
    );
    assert!(step(Operation::Poll, expiry + 911).is_err());
}

#[cfg(feature = "android-inbox-lab")]
fn sealed_inbox_frame(
    router: &HopKeyPair,
    relay: &RouteHop,
    hop: [u8; 32],
    wire: &[u8],
) -> SealedEnvelope {
    let path = route(relay, hop).unwrap();
    let packet = OverlayPacket::Message {
        return_route: None,
        message: AppMessage::DeviceText {
            payload: wire.to_vec(),
        },
    }
    .to_bytes()
    .unwrap();
    let (_, outer) = build_private_route_envelope(None, &path, &packet).unwrap();
    let PeelOutcome::Forward { envelope, .. } =
        peel_onion_layer(router.secret_bytes(), &outer).unwrap()
    else {
        panic!()
    };
    envelope
}

#[test]
fn device_inbox_independent_grants_retry_and_offline_reply() {
    use wbg_vault::{OutboxEntry, ReceiptState};
    let router = HopKeyPair::generate().unwrap();
    let host = HopKeyPair::generate().unwrap();
    let pin = router.public_key();
    let relay = RouteHop::new("127.0.0.1:48572", pin);
    let (original, remote, mobile, tablet) = (
        tempdir().unwrap(),
        tempdir().unwrap(),
        tempdir().unwrap(),
        tempdir().unwrap(),
    );
    let alice = IdentityKeyPair::generate().unwrap();
    let bob = IdentityKeyPair::generate().unwrap();
    let a = alice.account_id().to_wbg0_string();
    let b = bob.account_id().to_wbg0_string();
    let owner = vault(original.path(), &alice);
    let peer = vault(remote.path(), &bob);
    conversation_with(&owner, &alice, &bob);
    conversation_with(&peer, &bob, &alice);
    crate::device_chat::tests::primary_pair(&owner, &alice, &peer, &bob);
    let (phone_db, key) = opt_in(
        &owner,
        &alice,
        &peer,
        &bob,
        mobile.path(),
        pin,
        InboxDuration::Preview,
    );
    let (tablet_db, other) = opt_in(
        &owner,
        &alice,
        &peer,
        &bob,
        tablet.path(),
        pin,
        InboxDuration::OneDay,
    );
    let review_at = unix_ms() / 1000;
    let approvals = |device| {
        owner
            .owner_inbox_approvals(device, review_at)
            .unwrap()
            .approvals
    };
    let short = approvals(&key);
    let long = approvals(&other);
    assert_eq!((short.len(), long.len()), (1, 1));
    assert!(short[0].contact == b && long[0].contact == b);
    assert!(long[0].expires_at > short[0].expires_at);
    let chat = owner
        .owner_chat_inbox_approvals(bob.account_id(), review_at)
        .unwrap();
    assert_eq!(chat.len(), 2);
    for (row, device, expected) in [(&chat[0], key, &short[0]), (&chat[1], other, &long[0])] {
        assert!(row.device == device && !row.paused);
        let approval = row.approval.as_ref().unwrap();
        assert!(approval.contact == b && approval.expires_at == expected.expires_at);
    }
    let later = owner
        .owner_chat_access(bob.account_id(), short[0].expires_at.try_into().unwrap())
        .unwrap();
    assert!(later[0].approval.is_none() && later[1].approval.is_some());
    assert!(
        later
            .iter()
            .all(|row| !row.history.as_ref().unwrap().shared)
    );
    let unrelated = IdentityKeyPair::generate().unwrap();
    let empty = owner
        .owner_chat_inbox_approvals(unrelated.account_id(), review_at)
        .unwrap();
    assert!(empty.len() == 2 && empty.iter().all(|row| row.approval.is_none()));
    assert!(owner.owner_inbox_approvals(&[0; 32], review_at).is_err());
    drop(owner);
    let phone = Live {
        dir: mobile.path(),
        db: &phone_db,
        endpoint: Endpoint::Linked,
        contact: bob.account_id(),
        relay: relay.clone(),
        save: true,
        inbox: true,
    };
    let second = Live {
        dir: tablet.path(),
        db: &tablet_db,
        endpoint: Endpoint::Linked,
        contact: bob.account_id(),
        relay: relay.clone(),
        save: true,
        inbox: true,
    };
    let target = phone.step(Operation::Poll).unwrap();
    let phone_hop = HopKeyPair::from_secret_bytes(*target.tunnel_secret).public_key();
    #[cfg(feature = "android-inbox-lab")]
    let replay_copy = |wire: &[u8]| {
        let envelope = sealed_inbox_frame(&router, &relay, phone_hop, wire);
        let report = crate::service::mobile_mail::linked::exercise_copy(
            mobile.path(),
            &phone_db,
            &tablet_db,
            &relay,
            &target,
            envelope.as_wire_bytes(),
        );
        assert_eq!(report.received.values().sum::<usize>(), 1);
        assert!(report.linked_replies.is_empty());
    };
    let now = unix_ms();
    let session = peer.get_dm_session(&a).unwrap().unwrap();
    let send = |db: &VaultDb, id: &str, body: &str| {
        let mut msg = db.get_message(&format!("{a}-first")).unwrap().unwrap();
        msg.message_id = id.into();
        msg.sender_id = b.clone();
        msg.body = body.into();
        msg.receipt_state = ReceiptState::QueuedLocal;
        msg.created_at_ms = now;
        let row = OutboxEntry {
            entry_id: format!("dm:{id}"),
            target_id: a.clone(),
            packet_bytes: vec![1],
            attempts: 0,
            next_retry_ms: now,
            created_at_ms: now,
        };
        db.commit_outbound_dm(&session, &msg, &row, &[10; 32])
            .unwrap();
    };
    let id = "dm-123-abcd1234";
    send(&peer, id, "ordinary text");
    let grants = peer
        .inbox_destinations(&bob, alice.account_id(), now / 1000)
        .unwrap();
    assert_eq!(grants.len(), 2);
    assert_eq!((grants[0].device, grants[0].queued), (key, 1));
    assert_eq!((grants[1].device, grants[1].queued), (other, 1));
    let stale_tablet = grants[1].revision;
    assert_eq!(grants[0].expires_at, target.expires_at);
    assert!(
        peer.inbox_destinations(&alice, bob.account_id(), now / 1000)
            .is_err()
    );
    assert!(
        peer.inbox_destinations(&bob, alice.account_id(), 1)
            .is_err()
    );
    // A local preview at either deadline must not consume the current queue.
    let later = peer
        .inbox_destinations(&bob, alice.account_id(), grants[0].expires_at)
        .unwrap();
    assert_eq!(later.len(), 1);
    assert_eq!(later[0].device, other);
    assert!(
        peer.inbox_destinations(&bob, alice.account_id(), grants[1].expires_at)
            .unwrap()
            .is_empty()
    );
    let due = peer.due_inbox_texts(now).unwrap();
    assert_eq!(due.len(), 2);
    let mut first = None;
    for task in &due {
        let output = peer
            .prepare_inbox_text(&bob, host.public_key(), task, now, &Envelopes)
            .unwrap();
        let wire = output.wire.unwrap();
        if output.remote == phone_hop {
            let path = route(&relay, output.remote).unwrap();
            let AppMessage::DeviceText { payload } = through_router(
                &path,
                &router,
                &target.tunnel_secret,
                AppMessage::DeviceText {
                    payload: wire.clone(),
                },
            ) else {
                panic!()
            };
            assert!(second.step(Operation::Receive(&payload)).is_err());
            #[cfg(feature = "android-inbox-lab")]
            replay_copy(&wire);
            let ack = phone.step(Operation::Receive(&payload)).unwrap();
            assert_eq!(ack.copy_review, cfg!(feature = "android-inbox-lab"));
            #[cfg(feature = "android-inbox-lab")]
            assert!(ack.incoming.is_none() && ack.outbound.is_some());
            #[cfg(not(feature = "android-inbox-lab"))]
            assert_eq!(ack.incoming.as_ref().unwrap().body, "ordinary text");
            first = Some(wire); // lose this receipt
        } else {
            assert!(
                second
                    .step(Operation::Receive(&wire))
                    .unwrap()
                    .incoming
                    .is_some()
            );
        }
    }
    assert!(peer.due_inbox_texts(now + 3999).unwrap().is_empty());
    drop(peer);
    let peer = VaultDb::open_existing(remote.path(), b"fixture").unwrap();
    let retry = now + 4000;
    // Retry both devices before selecting the phone's packet, regardless
    // of which grant sorts first.
    let retries: Vec<_> = peer
        .due_inbox_texts(retry)
        .unwrap()
        .into_iter()
        .map(|task| {
            peer.prepare_inbox_text(&bob, host.public_key(), &task, retry, &Envelopes)
                .unwrap()
        })
        .collect();
    assert_eq!(retries.len(), 2);
    let again = retries
        .into_iter()
        .find(|item| item.remote == phone_hop)
        .unwrap();
    assert!(again.wire == first && first.is_some());
    let duplicate = phone
        .step(Operation::Receive(first.as_deref().unwrap()))
        .unwrap();
    assert!(duplicate.incoming.is_none());
    let receive = |update: &Update| {
        assert_eq!(update.remote, Some(host.public_key()));
        let AppMessage::DeviceText { payload } = through_router(
            &route(&relay, host.public_key()).unwrap(),
            &router,
            host.secret_bytes(),
            AppMessage::DeviceText {
                payload: update.outbound.clone().unwrap(),
            },
        ) else {
            panic!()
        };
        let open = |pins: &[[u8; 32]]| {
            peer.receive_inbox_text(
                &bob,
                host.public_key(),
                pins,
                &payload,
                retry / 1000,
                &Envelopes,
            )
        };
        assert!(open(&[[42; 32]]).is_err());
        open(&[pin]).unwrap()
    };
    // Both devices have more waiting. The phone's receipt must select
    // only its own next text, even while the tablet is still on the first.
    send(&peer, "dm-701-abcd1234", "second queued text");
    send(&peer, "dm-702-abcd1234", "third queued text");
    // Only the day grant can offer a second copy before the first receipt.
    assert_eq!(peer.due_inbox_texts(retry + 1).unwrap().len(), 1);
    let mut ack = receive(&duplicate);
    assert!(ack.wire.is_none());
    assert!(
        peer.receive_inbox_text(
            &bob,
            host.public_key(),
            &[pin],
            duplicate.outbound.as_deref().unwrap(),
            retry / 1000,
            &Envelopes,
        )
        .is_err()
    );
    for expected in ["second queued text", "third queued text"] {
        let next = ack.next_text.take().unwrap();
        let prepare = || peer.prepare_inbox_text(&bob, host.public_key(), &next, retry, &Envelopes);
        let copy = prepare().unwrap();
        assert_eq!(copy.remote, phone_hop);
        // The ordinary worker may race this hint. Only one can seal it.
        assert!(prepare().is_err());
        let wire = copy.wire.unwrap();
        // A sealed copy can arrive after a receive-only check. Neither
        // issuing the ticket nor replaying the copy may seal a held draft.
        #[cfg(feature = "android-inbox-lab")]
        if expected == "second queued text" {
            let local =
                ForegroundInbox::new(mobile.path(), &phone_db, bob.account_id(), relay.clone());
            let revision = local.stage("hold for review").unwrap().queue_after.unwrap();
            let tickets = crate::service::mobile_mail::linked::issue_batch(
                mobile.path(),
                &phone_db,
                &[bob.account_id()],
                &relay,
                false,
            )
            .unwrap();
            assert_eq!(tickets.len(), 1);
            replay_copy(&wire);
            let edited = local.edit_queued(0, revision, "still held").unwrap();
            assert!(edited.first_unsent && edited.outbound.is_none());
            local
                .review_queue(Some((0, edited.queue_after.unwrap())))
                .unwrap();
        }
        let arrival = phone.step(Operation::Receive(&wire)).unwrap();
        if cfg!(feature = "android-inbox-lab") && expected == "second queued text" {
            assert!(arrival.incoming.is_none());
        } else {
            assert_eq!(arrival.incoming.as_ref().unwrap().body, expected);
        }
        let replay = phone.step(Operation::Receive(&wire)).unwrap();
        assert!(replay.incoming.is_none() && replay.outbound == arrival.outbound);
        ack = receive(&replay);
    }
    assert!(ack.next_text.is_none());
    // The tablet can retry its first and send its second, never the third.
    assert_eq!(peer.due_inbox_texts(retry + 4000).unwrap().len(), 2);
    let grants = peer
        .inbox_destinations(&bob, alice.account_id(), retry / 1000)
        .unwrap();
    assert_eq!((grants[0].queued, grants[1].queued), (0, 3));
    let stop = |device, revision| {
        peer.stop_inbox_delivery(
            &bob,
            alice.account_id(),
            device,
            revision,
            retry / 1000,
            &Envelopes,
        )
    };
    assert!(stop(&other, &stale_tablet).is_err());
    assert!(stop(&key, &grants[1].revision).is_err());
    let notice = stop(&other, &grants[1].revision).unwrap().unwrap();
    let apply = |db: &VaultDb, wire: &[u8]| {
        db.apply_inbox_stop(bob.account_id(), wire, retry / 1000, &Envelopes)
    };
    assert!(apply(&phone_db, &notice).is_err());
    let mut damaged = notice.clone();
    *damaged.last_mut().unwrap() ^= 1;
    assert!(apply(&tablet_db, &damaged).is_err());
    let pad = ForegroundInbox::new(tablet.path(), &tablet_db, bob.account_id(), relay.clone());
    let draft = pad.stage("keep my draft").unwrap();
    assert!(apply(&tablet_db, &notice).is_err());
    let review = pad.review_queue(None).unwrap();
    assert_eq!(
        review.reviewed_replies.as_ref().unwrap().as_slice(),
        ["keep my draft"]
    );
    pad.review_queue(Some((0, draft.queue_after.unwrap())))
        .unwrap();
    let unconfirmed = second.step(Operation::Send("receipt missing")).unwrap();
    let tail = pad
        .queue(
            "draft behind sealed reply",
            unconfirmed.queue_after.unwrap(),
        )
        .unwrap();
    assert!(apply(&tablet_db, &notice).is_err());
    pad.review_queue(Some((1, tail.queue_after.unwrap())))
        .unwrap();
    let deadline = apply(&tablet_db, &notice).unwrap();
    assert_eq!(deadline, grants[1].expires_at);
    assert!(apply(&tablet_db, &notice).is_err());
    assert!(pad.ready(false).is_err());
    let reopened = VaultDb::open_existing(tablet.path(), b"separate fixture").unwrap();
    let directory = reopened.linked_inbox_directory(retry / 1000).unwrap();
    assert!(directory.access.is_empty() && directory.pending_replies.is_empty());
    assert_eq!(directory.closed[0].contact, b);
    assert_eq!(
        reopened.expired_inbox_replies(retry / 1000).unwrap()[0].contact,
        b
    );
    let saved = |at| serde_json::to_value(reopened.saved_inbox(&b, at).unwrap()).unwrap();
    assert_eq!(
        saved(retry / 1000),
        serde_json::json!({"state":"closed","expires_at":deadline})
    );
    assert_eq!(saved(deadline)["state"], "unconfigured");
    assert!(stop(&other, &grants[1].revision).is_err());
    assert!(peer.due_inbox_texts(retry + 4000).unwrap().is_empty());
    let active = peer
        .inbox_destinations(&bob, alice.account_id(), retry / 1000)
        .unwrap();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].device, key);
    assert!(
        peer.get_outbox_entry(&format!("dm:{id}"))
            .unwrap()
            .is_some()
    );
    assert_eq!(
        peer.get_message(id).unwrap().unwrap().receipt_state,
        ReceiptState::QueuedLocal
    );
    // Queue with neither a router nor a runtime. Reopen before any delivery.
    let local = ForegroundInbox::new(mobile.path(), &phone_db, bob.account_id(), relay.clone());
    let first = local.stage("discard").unwrap();
    assert!(first.first_unsent && first.outbound.is_none());
    let old = first.queue_after.unwrap();
    let empty = local.review_queue(Some((0, old))).unwrap();
    assert!(empty.reviewed_replies.as_ref().unwrap().is_empty());
    assert!(!empty.first_unsent && empty.queue_after.is_none());
    assert!(local.ready(true).is_ok());
    let staged = local.stage("temporary").unwrap();
    assert!(local.review_queue(Some((0, old))).is_err());
    let pair = local.queue("draft", staged.queue_after.unwrap()).unwrap();
    let only = local
        .review_queue(Some((0, pair.queue_after.unwrap())))
        .unwrap();
    assert_eq!(
        only.reviewed_replies.as_ref().unwrap().as_slice(),
        ["draft"]
    );
    let stale = only.queue_after.unwrap();
    let edited = local.edit_queued(0, stale, "offline reply").unwrap();
    drop(phone_db);
    let phone_db = VaultDb::open_existing(mobile.path(), b"separate fixture").unwrap();
    let mobile_check =
        ForegroundInbox::new(mobile.path(), &phone_db, bob.account_id(), relay.clone());
    let phone = &mobile_check.0;
    // Counts are device-local and survive restart and receipt replays.
    assert_eq!(phone_db.linked_unopened_counts().unwrap()[&b], 3);
    assert_eq!(tablet_db.linked_unopened_counts().unwrap()[&b], 1);
    phone_db.open_linked_history_page(Some(&b), 0).unwrap();
    assert!(phone_db.linked_unopened_counts().unwrap().is_empty());
    assert_eq!(tablet_db.linked_unopened_counts().unwrap()[&b], 1);
    let resumed = mobile_check.ready(false).unwrap();
    assert!(resumed.first_unsent && resumed.outbound.is_none());
    assert_eq!(resumed.queue_after, edited.queue_after);
    assert!(phone.step(Operation::Send("overwrite")).is_err());
    assert!(phone.step(Operation::ReleaseQueued(stale)).is_err());
    let current = resumed.queue_after.unwrap();
    let reply = phone.step(Operation::ReleaseQueued(current)).unwrap();
    assert!(!reply.first_unsent && reply.outbound.is_some());
    assert!(mobile_check.edit_queued(0, current, "too late").is_err());
    assert!(mobile_check.review_queue(Some((0, current))).is_err());
    assert!(mobile_check.stage("replacement").is_err());
    let revision = reply.queue_after.unwrap();
    assert!(mobile_check.queue(" ", revision).is_err());
    assert!(mobile_check.queue(&"x".repeat(2049), revision).is_err());
    let queued = mobile_check.queue("first draft", revision).unwrap();
    assert_eq!(queued.reply_count, 2);
    assert!(queued.outbound.is_none());
    assert!(mobile_check.queue("duplicate", revision).is_err());
    assert!(queued.reviewed_replies.is_none());
    let prior = queued.queue_after.unwrap();
    let extra = mobile_check.queue("discard this", prior).unwrap();
    let summary = phone_db.linked_inbox_directory(unix_ms() / 1000).unwrap();
    assert_eq!(
        serde_json::to_value(summary.pending_replies).unwrap(),
        serde_json::json!([{"contact":b,"expires_at":extra.expires_at,
            "reply_count":3,"first_unsent":false}])
    );
    let reviewed = mobile_check.review_queue(None).unwrap();
    assert!(reviewed.outbound.is_none());
    assert_eq!(
        reviewed.reviewed_replies.as_ref().unwrap().as_slice(),
        ["offline reply", "first draft", "discard this"]
    );
    assert_eq!(reviewed.queue_after, extra.queue_after);
    let after = reviewed.queue_after.unwrap();
    for position in [0, 3, usize::MAX] {
        assert!(mobile_check.review_queue(Some((position, after))).is_err());
        assert!(
            mobile_check
                .edit_queued(position, after, "bad position")
                .is_err()
        );
    }
    assert!(mobile_check.edit_queued(1, prior, "stale").is_err());
    assert!(mobile_check.edit_queued(1, after, " ").is_err());
    assert!(
        mobile_check
            .edit_queued(1, after, &"x".repeat(2049))
            .is_err()
    );
    let edited = mobile_check.edit_queued(1, after, "follow-up").unwrap();
    assert!(edited.outbound.is_none());
    assert_eq!(
        edited.reviewed_replies.as_ref().unwrap().as_slice(),
        ["offline reply", "follow-up", "discard this"]
    );
    assert!(mobile_check.edit_queued(1, after, "stale").is_err());
    assert!(mobile_check.review_queue(Some((2, after))).is_err());
    let after = edited.queue_after.unwrap();
    assert!(mobile_check.review_queue(Some((1, prior))).is_err());
    let removed = mobile_check.review_queue(Some((2, after))).unwrap();
    assert!(removed.outbound.is_none());
    assert_eq!(
        removed.reviewed_replies.as_ref().unwrap().as_slice(),
        ["offline reply", "follow-up"]
    );
    // Returning to the same length cannot revive a consumed revision.
    assert!(mobile_check.queue("replayed", prior).is_err());
    assert!(mobile_check.review_queue(Some((1, after))).is_err());
    assert!(mobile_check.ready(true).is_err());
    assert!(mobile_check.ready(false).unwrap().outbound == reply.outbound);
    let saved = receive(&reply);
    assert!(saved.next_text.is_none());
    let reply_id = saved.message_id.unwrap();
    assert_eq!(
        peer.get_message(&reply_id).unwrap().unwrap().body,
        "offline reply"
    );
    let repeated = receive(&reply);
    assert!(repeated.message_id.is_none() && repeated.wire == saved.wire);
    let receipt = saved.wire.as_deref().unwrap();
    let next_reply = phone.step(Operation::Receive(receipt)).unwrap();
    assert!(next_reply.delivered && next_reply.outbound.is_some());
    assert_eq!(next_reply.reply_count, 1);
    assert!(
        mobile_check
            .review_queue(Some((1, removed.queue_after.unwrap())))
            .is_err()
    );
    assert!(mobile_check.queue("wrong head", revision).is_err());
    assert!(phone.step(Operation::Receive(receipt)).is_err());
    assert!(mobile_check.ready(false).unwrap().outbound == next_reply.outbound);
    let second = receive(&next_reply);
    assert!(receive(&next_reply).message_id.is_none());
    assert_eq!(
        peer.get_message(&second.message_id.unwrap())
            .unwrap()
            .unwrap()
            .body,
        "follow-up"
    );
    let done = phone
        .step(Operation::Receive(second.wire.as_deref().unwrap()))
        .unwrap();
    assert!(done.delivered && done.outbound.is_none() && done.queue_after.is_none());
    assert!(mobile_check.review_queue(None).is_err());
    assert_eq!(
        phone_db
            .linked_history_for(Some(&b))
            .unwrap()
            .messages
            .len(),
        5
    );
    assert!(mobile_check.ready(true).is_ok());
    let owner = VaultDb::open_existing(original.path(), b"fixture").unwrap();
    let row = peer
        .list_outbox_entries()
        .unwrap()
        .into_iter()
        .find(|r| r.entry_id == format!("device-sync:{reply_id}"))
        .unwrap();
    let crate::types::OutboxJournalTask::RoutePush {
        message: AppMessage::DeviceSync { payload },
        ..
    } = crate::service::decode_cbor_slice(&row.packet_bytes).unwrap()
    else {
        panic!()
    };
    owner
        .receive_device_sync(&alice, &payload, retry / 1000, &Envelopes)
        .unwrap()
        .unwrap();
    assert_eq!(
        owner.get_message(&reply_id).unwrap().unwrap().body,
        "offline reply"
    );
    let revoke = owner.revoke_device_link(&alice, &other).unwrap();
    assert!(owner.owner_inbox_approvals(&other, review_at).is_err());
    let remaining = owner
        .owner_chat_access(bob.account_id(), review_at)
        .unwrap();
    assert!(remaining.len() == 1 && remaining[0].device == key);
    assert_eq!(
        owner
            .owner_inbox_approvals(&key, review_at)
            .unwrap()
            .approvals
            .len(),
        1
    );
    peer.revoke_peer_device_text(&bob, alice.account_id(), &other, &revoke)
        .unwrap();
    let remaining = peer
        .inbox_destinations(&bob, alice.account_id(), retry / 1000)
        .unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].device, key);
    assert!(peer.due_inbox_texts(retry + 4000).unwrap().is_empty());
    let next = "dm-124-abcd1234";
    send(&peer, next, "cancel");
    assert_eq!(peer.due_inbox_texts(retry).unwrap().len(), 1);
    let reviewed = peer
        .inbox_destinations(&bob, alice.account_id(), retry / 1000)
        .unwrap()
        .remove(0);
    assert_eq!(reviewed.queued, 1);
    peer.apply_tombstone(next, &b, retry, |_, _| None).unwrap();
    assert!(peer.due_inbox_texts(retry).unwrap().is_empty());
    // The owner's signed history can win the race with an in-flight copy.
    // Even a maximum-size late text must be acknowledged without replacing an edit.
    let late = "dm-125-abcd1234";
    send(&peer, late, &"x".repeat(8192));
    // A different queued copy replaced the reviewed one at the same depth.
    assert!(stop(&key, &reviewed.revision).is_err());
    let pending = peer.due_inbox_texts(retry).unwrap().remove(0);
    let output = peer
        .prepare_inbox_text(&bob, host.public_key(), &pending, retry, &Envelopes)
        .unwrap();
    let wire = output.wire.unwrap();
    assert!(wire.len() <= 65536);
    let mut edited = owner.get_message(&format!("{b}-first")).unwrap().unwrap();
    edited.message_id = late.into();
    edited.body = "newer edit".into();
    edited.created_at_ms = now;
    edited.edited_at_ms = Some(now + 1);
    owner.put_message(&edited).unwrap();
    let req = phone_db.request_linked_history(unix_ms() / 1000).unwrap();
    let snapshot = crate::device_history::export(&owner, &alice, &key, &req, &[&b]).unwrap();
    crate::device_history::import(&phone_db, &snapshot).unwrap();
    let late_receipt = phone.step(Operation::Receive(&wire)).unwrap();
    assert!(late_receipt.incoming.is_none());
    assert!(receive(&late_receipt).wire.is_none());
    let saved = phone_db.linked_history_for(Some(&b)).unwrap();
    assert!(phone_db.linked_unopened_counts().unwrap().is_empty());
    assert_eq!(
        saved
            .messages
            .iter()
            .filter(|m| m.body == "newer edit")
            .count(),
        1
    );
    assert!(saved.messages.iter().all(|m| m.body.len() < 8192));
    // A deletion can reach the phone before an in-flight ordinary inbox copy,
    // even when the original has never exported that text.
    let gone = "dm-127-abcd1234";
    send(&peer, gone, "removed before delivery");
    let pending = peer.due_inbox_texts(retry).unwrap().remove(0);
    let delayed = peer
        .prepare_inbox_text(&bob, host.public_key(), &pending, retry, &Envelopes)
        .unwrap();
    edited.message_id = gone.into();
    edited.sender_id = b.clone();
    edited.body = "removed before delivery".into();
    edited.edited_at_ms = None;
    owner.put_message(&edited).unwrap();
    owner.apply_tombstone(gone, &b, retry, |_, _| None).unwrap();
    let request = phone_db
        .request_linked_catchup(None, unix_ms() / 1000)
        .unwrap();
    let page = crate::device_history::catch_up(&owner, &alice, &key, &request, &b).unwrap();
    crate::device_history::import(&phone_db, &page).unwrap();
    let before = phone_db.linked_unopened_counts().unwrap();
    let receipt = phone
        .step(Operation::Receive(delayed.wire.as_deref().unwrap()))
        .unwrap();
    assert!(receipt.incoming.is_none());
    assert!(receive(&receipt).wire.is_none());
    assert_eq!(phone_db.linked_unopened_counts().unwrap(), before);
    assert!(
        phone_db
            .linked_history_for(Some(&b))
            .unwrap()
            .messages
            .iter()
            .all(|m| m.body != "removed before delivery")
    );
    let mut head = mobile_check.stage("waiting").unwrap();
    for count in 2..=8 {
        head = mobile_check
            .queue("waiting too", head.queue_after.unwrap())
            .unwrap();
        assert_eq!(head.reply_count, count);
    }
    assert!(
        mobile_check
            .queue("ninth", head.queue_after.unwrap())
            .is_err()
    );
    let sealed = phone
        .step(Operation::ReleaseQueued(head.queue_after.unwrap()))
        .unwrap();
    assert!(sealed.queue_after.is_none() && sealed.outbound.is_some());
    let full = mobile_check
        .review_queue(None)
        .unwrap()
        .queue_after
        .unwrap();
    assert!(mobile_check.queue("over capacity", full).is_err());
    assert_eq!(
        mobile_check
            .review_queue(Some((7, full)))
            .unwrap()
            .reply_count,
        7
    );
    assert!(
        phone_db
            .device_text(
                Endpoint::Linked,
                bob.account_id(),
                Action::Inbox(pin, Operation::Poll),
                now / 1000 + 901,
                &Envelopes
            )
            .is_err()
    );
    assert!(mobile_check.ready(false).is_err());
    assert!(mobile_check.review_queue(None).is_err());
    send(&peer, "dm-126-abcd1234", "expired");
    assert_eq!(peer.due_inbox_texts(retry).unwrap().len(), 1);
    assert!(peer.due_inbox_texts(now + 901000).unwrap().is_empty());
    assert!(peer.due_inbox_texts(now).unwrap().is_empty());
}

#[test]
fn device_live_retries_receipts_across_restarts_and_honors_revocation() {
    let router = HopKeyPair::generate().unwrap();
    let pair = Pair::new(RouteHop::new("127.0.0.1:48572", router.public_key()));
    let (first, receipt) = {
        let (mobile, remote) = pair.open();
        let (phone, peer) = (pair.phone(&mobile), pair.peer(&remote));
        assert!(phone.step(Operation::Send("early")).is_err());
        let out = peer.step(Operation::Send("first")).unwrap();
        assert!(peer.step(Operation::Send("cannot overwrite")).is_err());
        let first = forward(
            &out,
            &router,
            &phone.step(Operation::Poll).unwrap(),
            &pair.relay,
        );
        let mut bad = first.clone();
        bad[42] ^= 1;
        assert!(phone.step(Operation::Receive(&bad)).is_err());
        let ack = phone.step(Operation::Receive(&first)).unwrap();
        assert_eq!(ack.incoming.as_ref().unwrap().body, "first");
        (first, forward(&ack, &router, &out, &pair.relay))
    };
    let (mobile, remote) = pair.open();
    let (phone, peer) = (pair.phone(&mobile), pair.peer(&remote));
    let retry = peer.step(Operation::Poll).unwrap();
    assert!(retry.outbound.as_ref().unwrap() == &first);
    let duplicate = phone.step(Operation::Receive(&first)).unwrap();
    assert!(duplicate.incoming.is_none());
    assert!(duplicate.outbound.as_ref().unwrap() == &receipt);
    let delivered = peer.step(Operation::Receive(&receipt)).unwrap();
    assert!(delivered.delivered && delivered.outbound.is_none());
    assert!(peer.step(Operation::Receive(&receipt)).is_err());
    assert!(peer.step(Operation::Poll).unwrap().outbound.is_none());
    let full = "😀".repeat(512);
    let reply = phone.step(Operation::Send(&full)).unwrap();
    let second = peer.step(Operation::Send("crossed")).unwrap();
    for (from, to, recipient, sender, expected) in [
        (&reply, &second, &peer, &phone, full.as_str()),
        (&second, &reply, &phone, &peer, "crossed"),
    ] {
        let wire = forward(from, &router, to, &pair.relay);
        let ack = recipient.step(Operation::Receive(&wire)).unwrap();
        assert_eq!(ack.incoming.as_ref().unwrap().body, expected);
        let proof = forward(&ack, &router, from, &pair.relay);
        assert!(sender.step(Operation::Receive(&proof)).unwrap().delivered);
    }
    let now = unix_ms() / 1000;
    let Outcome::Messages(saved) = mobile
        .device_text(
            Endpoint::Linked,
            pair.bob.account_id(),
            Action::Show,
            now,
            &Envelopes,
        )
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(saved.len(), 3);
    let owner = VaultDb::open_existing(pair.original.path(), b"fixture").unwrap();
    let notice = owner.revoke_device_link(&pair.alice, &pair.key).unwrap();
    remote
        .revoke_peer_device_text(&pair.bob, pair.alice.account_id(), &pair.key, &notice)
        .unwrap();
    assert!(peer.step(Operation::Poll).is_err());
    assert!(
        mobile
            .device_text(
                Endpoint::Linked,
                pair.bob.account_id(),
                Action::Live(pair.relay.hop_pk, Operation::Poll),
                now + 901,
                &Envelopes
            )
            .is_err()
    );
    assert!(phone.step(Operation::Poll).is_err());
}

#[test]
fn device_live_obeys_relay_policy() {
    let root = tempdir().unwrap();
    let dir = root.path();
    let spec = RouteHop::new("127.0.0.1:48572", [31; 32]).to_peer_spec();
    assert!(pin(dir, &spec).is_ok());
    for address in ["localhost", "127.0.0.2", "8.8.8.8", "0.0.0.0"] {
        assert!(pin(dir, &spec.replace("127.0.0.1", address)).is_err());
    }
    assert!(pin(dir, "127.0.0.1:48572").is_err());
    let set = |mode, strict| {
        config::write_atomic_0600(
            &dir.join(config::NETWORK_PREFERENCES_FILENAME),
            &serde_json::to_vec(&serde_json::json!({"mode":mode,"strict":strict})).unwrap(),
        )
        .unwrap()
    };
    set("relay_only", false);
    assert!(pin(dir, &spec).is_err());
    config::append_saved_relay(dir, &spec).unwrap();
    assert!(pin(dir, &spec).is_ok());
    set("offline", false);
    assert!(pin(dir, &spec).is_err());
    set("automatic", true);
    assert!(pin(dir, &spec).is_err());
    set("automatic", false);
    config::save_router_blocks(dir, std::slice::from_ref(&spec)).unwrap();
    assert!(pin(dir, &spec).is_err());
    config::save_router_blocks(dir, &[]).unwrap();
    assert!(pin(dir, &spec).is_ok());
    config::write_atomic_0600(&dir.join(crate::mesh_access::REQUIRED), b"1").unwrap();
    assert!(pin(dir, &spec).is_err());
}

fn saved_pair() -> Pair {
    Pair::with_consent(
        RouteHop::new(
            "127.0.0.1:48572",
            HopKeyPair::generate().unwrap().public_key(),
        ),
        true,
    )
}

fn exchange_text(sender: &Live<'_>, recipient: &Live<'_>, body: &str) {
    let first = sender.step(Operation::Send(body)).unwrap();
    let wire = first.outbound.as_deref().unwrap();
    let update = recipient.step(Operation::Receive(wire)).unwrap();
    assert_eq!(update.incoming.as_ref().unwrap().body, body);
    let duplicate = recipient.step(Operation::Receive(wire)).unwrap();
    assert!(duplicate.incoming.is_none() && duplicate.outbound == update.outbound);
    assert!(
        sender
            .step(Operation::Receive(duplicate.outbound.as_deref().unwrap()))
            .unwrap()
            .delivered
    );
}

fn copies(db: &VaultDb) -> Vec<Vec<u8>> {
    db.list_outbox_entries()
        .unwrap()
        .iter()
        .map(|row| {
            let crate::types::OutboxJournalTask::RoutePush {
                message: AppMessage::DeviceSync { payload },
                peer_id: Some(target),
                route_bytes,
                tunnel_only: true,
            } = crate::service::decode_cbor_slice(&row.packet_bytes).unwrap()
            else {
                panic!()
            };
            assert!(route_bytes.is_empty() && target == row.target_id);
            assert!(
                db.device_sync_relay(&row.entry_id, &target)
                    .unwrap()
                    .is_some()
            );
            payload
        })
        .collect()
}

#[test]
fn linked_replies_reach_only_opted_in_siblings_with_original_closed() {
    use InboxDuration::{Preview, PreviewWithReplies};
    reply_windows(
        [
            (PreviewWithReplies, 900),
            (PreviewWithReplies, 900),
            (Preview, 900),
        ],
        0,
    );
}

#[test]
fn linked_replies_use_each_devices_own_day_deadline() {
    use InboxDuration::{DayWithSetup, DayWithSetupAndReplies, OneDayWithReplies};
    let day = (OneDayWithReplies, 86_400);
    let extended = (DayWithSetupAndReplies, 87_300);
    let ordinary = (DayWithSetup, 87_300);
    // Both directions across unequal windows, then beyond the ordinary day.
    reply_windows([day, extended, ordinary], 86_380);
    reply_windows([extended, day, ordinary], 86_380);
    reply_windows([extended, extended, ordinary], 86_600);
}

fn reply_windows(windows: [(InboxDuration, u64); 3], delay: u64) {
    use crate::device_history::{catch_up, export, import};
    use wbg_vault::vault::device_link::chat::inbox::ReplyMatch;
    let (original, remote) = (tempdir().unwrap(), tempdir().unwrap());
    let dirs = [
        tempdir().unwrap(),
        tempdir().unwrap(),
        tempdir().unwrap(),
        tempdir().unwrap(),
    ];
    let alice = IdentityKeyPair::generate().unwrap();
    let bob = IdentityKeyPair::generate().unwrap();
    let owner = vault(original.path(), &alice);
    let peer = vault(remote.path(), &bob);
    let contact = conversation_with(&owner, &alice, &bob);
    conversation_with(&peer, &bob, &alice);
    crate::device_chat::tests::primary_pair(&owner, &alice, &peer, &bob);
    let router = HopKeyPair::generate().unwrap();
    let pin = router.public_key();
    let other = HopKeyPair::generate().unwrap().public_key();
    let host = HopKeyPair::generate().unwrap().public_key();
    let devices = dirs
        .each_ref()
        .map(|dir| linked(&owner, &alice, dir.path()));
    let at = unix_ms() / 1000;
    let mut routes = Vec::new();
    let step = |db: &VaultDb, route, op: Operation<'_>, now| {
        let Outcome::Live(view) = db
            .device_text(
                Endpoint::Linked,
                bob.account_id(),
                Action::Inbox(route, op),
                now,
                &Envelopes,
            )
            .unwrap()
        else {
            panic!()
        };
        view
    };
    for (i, (db, key)) in devices.iter().enumerate() {
        let request = db.request_linked_history(at).unwrap();
        import(
            db,
            &export(&owner, &alice, key, &request, &[&contact]).unwrap(),
        )
        .unwrap();
        let route = if i == 3 { other } else { pin };
        let (duration, lifetime) = windows[i % windows.len()];
        approve_contact_inbox(
            (&owner, &alice),
            (&peer, &bob),
            db,
            *key,
            route,
            duration,
            at,
        );
        let poll = step(db, route, Operation::Poll, at);
        let sharing = i != 2;
        assert_eq!(poll.expires_at, at + lifetime);
        assert_eq!(poll.share_replies, sharing);
        // All presets have the same request window, including a full day
        // of delivery. A local approval must not extend the retry window.
        let active = owner.owner_inbox_approvals(key, at + 899).unwrap();
        let row = serde_json::to_value(&active.approvals[0]).unwrap();
        assert_eq!(row["retry_until"], at + 900);
        if lifetime > 900 {
            let later = owner.owner_inbox_approvals(key, at + 900).unwrap();
            let row = serde_json::to_value(&later.approvals[0]).unwrap();
            assert!(row.get("retry_until").is_none());
            assert_eq!(row["expires_at"], at + lifetime);
        }
        let review = owner.owner_inbox_approvals(key, at + lifetime - 1).unwrap();
        assert_eq!(review.approvals.len(), 1);
        assert!(review.approvals[0].previous_list.is_none());
        assert_eq!(
            review.approvals[0].reply_sharing_until,
            sharing.then_some((at + lifetime) as i64)
        );
        assert!(
            owner
                .owner_inbox_approvals(key, at + lifetime)
                .unwrap()
                .approvals
                .is_empty()
        );
        let saved = serde_json::to_value(db.saved_inbox(&contact, at).unwrap()).unwrap();
        assert_eq!(saved.get("share_replies").is_some(), sharing);
        assert_eq!(
            db.linked_inbox_directory(at).unwrap().access[0].share_replies,
            sharing
        );
        routes.push((
            HopKeyPair::from_secret_bytes(*poll.tunnel_secret).public_key(),
            route,
        ));
    }
    let destinations = peer
        .inbox_destinations(&bob, alice.account_id(), at)
        .unwrap();
    assert_eq!(destinations.len(), 4);
    for item in destinations {
        assert_eq!(item.share_replies, item.device != devices[2].1);
        let peers = item.reply_peers;
        if !item.share_replies {
            assert!(peers.is_empty());
            continue;
        }
        assert_eq!(peers.len(), 2);
        assert!(!peers.contains_key(&item.device) && !peers.contains_key(&devices[2].1));
        for (other, comparison) in peers {
            let expected = if item.device == devices[3].1 || other == devices[3].1 {
                ReplyMatch::DifferentRouter
            } else {
                ReplyMatch::Compatible {
                    until: at + windows[0].1.min(windows[1].1),
                }
            };
            assert_eq!(comparison, expected);
        }
    }
    drop(owner);
    let receive = |update: &Update, now| {
        peer.receive_inbox_text(
            &bob,
            host,
            &[pin, other],
            update.outbound.as_deref().unwrap(),
            now,
            &Envelopes,
        )
        .unwrap()
    };
    let setup = peer.due_inbox_texts(at * 1000).unwrap();
    assert_eq!(setup.len(), 4);
    for task in setup {
        let signal = peer
            .prepare_inbox_text(&bob, host, &task, at * 1000, &Envelopes)
            .unwrap();
        let i = routes
            .iter()
            .position(|(hop, _)| *hop == signal.remote)
            .unwrap();
        let ack = step(
            &devices[i].0,
            routes[i].1,
            Operation::Receive(signal.wire.as_deref().unwrap()),
            at,
        );
        receive(&ack, at);
    }
    let [
        (phone, key),
        (tablet, tablet_key),
        (legacy, legacy_key),
        (elsewhere, elsewhere_key),
    ] = devices;
    let started = at;
    let deadline = started + windows[0].1.min(windows[1].1);
    let at = started + delay;
    let text = "x".repeat(2048);
    let send = step(&phone, pin, Operation::Send(&text), at);
    let saved = receive(&send, at);
    assert!(receive(&send, at).message_id.is_none());
    assert!(
        step(
            &phone,
            pin,
            Operation::Receive(saved.wire.as_deref().unwrap()),
            at
        )
        .delivered
    );
    let pending = peer.due_inbox_texts(at * 1000).unwrap();
    assert_eq!(pending.len(), 1);
    let packet = peer
        .prepare_inbox_text(&bob, host, &pending[0], at * 1000, &Envelopes)
        .unwrap();
    assert_eq!(packet.remote, routes[1].0);
    let wire = packet.wire.unwrap();
    assert!(wire.len() <= 16384);
    let held = step(&tablet, pin, Operation::Stage("stay here"), at);
    // Only the real-time case can use a background ticket. The other
    // cases advance the vault clock independently of the wall clock.
    let copied = cfg!(feature = "android-inbox-lab") && delay == 0;
    #[cfg(feature = "android-inbox-lab")]
    if copied {
        let relay = RouteHop::new("127.0.0.1:48572", pin);
        // After the contact's receipt the sending phone can resume sealed
        // checks for just this conversation without another foreground pull.
        let tickets = crate::service::mobile_mail::linked::issue_batch(
            dirs[0].path(),
            &phone,
            &[bob.account_id()],
            &relay,
            false,
        )
        .unwrap();
        assert_eq!(tickets.len(), 1);
        let frame = sealed_inbox_frame(&router, &relay, routes[1].0, &wire);
        let report = crate::service::mobile_mail::linked::exercise_copy(
            dirs[1].path(),
            &tablet,
            &phone,
            &relay,
            &held,
            frame.as_wire_bytes(),
        );
        assert!(report.received.is_empty());
        assert_eq!(report.linked_replies, [(contact.clone(), 1)].into());
    }
    // Sealed replay records the actual time. The original fixture second
    // may now be in the past, which the vault correctly rejects as rollback.
    let at = if copied { at.max(unix_ms() / 1000) } else { at };
    let pull = |db: &VaultDb, now| step(db, pin, Operation::ReceiveOnly(&wire), now);
    let ack = pull(&tablet, at);
    assert_eq!(ack.linked_reply, !copied);
    assert_eq!(ack.copy_review, copied);
    assert!(ack.incoming.is_none() && !ack.delivered && ack.queue_after == held.queue_after);
    let count = |db: &VaultDb| {
        db.linked_history_for(Some(&contact))
            .unwrap()
            .messages
            .iter()
            .filter(|m| m.outgoing && m.body == text)
            .count()
    };
    assert_eq!(
        [
            count(&phone),
            count(&tablet),
            count(&legacy),
            count(&elsewhere)
        ],
        [1, 1, 0, 0]
    );
    assert!(tablet.linked_unopened_counts().unwrap().is_empty());
    assert!(phone.linked_unseen_reply_counts().unwrap().is_empty());
    drop(tablet);
    let tablet = VaultDb::open_existing(dirs[1].path(), b"separate fixture").unwrap();
    assert!(!pull(&tablet, at).linked_reply);
    assert_eq!(tablet.linked_unseen_reply_counts().unwrap()[&contact], 1);
    let quiet = AccountId([73; 32]).to_wbg0_string();
    assert!(
        tablet
            .open_only_linked_reply_in(&quiet, &[&contact, &quiet])
            .is_err()
    );
    assert!(
        tablet
            .open_only_linked_reply_in(&contact, &[&quiet, &quiet])
            .is_err()
    );
    let first = if delay == 0 {
        tablet.open_only_linked_reply_chat(&contact).unwrap()
    } else if delay > 86_400 {
        tablet.open_only_activity_chat(&contact).unwrap()
    } else {
        tablet
            .open_only_linked_reply_in(&contact, &[&quiet, &contact])
            .unwrap()
    };
    let position = first.first_linked_reply.unwrap();
    assert_eq!(first.other_device_positions, [position]);
    assert_eq!(first.history.messages[position].body, text);
    assert!(first.new_positions.is_empty());
    assert!(tablet.open_linked_reply_page(&contact).is_err());
    assert!(tablet.open_only_linked_reply_chat(&contact).is_err());
    assert!(
        tablet
            .open_only_linked_reply_in(&contact, &[&quiet, &contact])
            .is_err()
    );
    let verified_replies = |db: &VaultDb| {
        let page = db.open_saved_page(Some(&contact), Some(0)).unwrap();
        assert!(page.new_positions.is_empty());
        let public = serde_json::to_value(&page.history).unwrap();
        assert!(public.get("other_device_positions").is_none());
        page.other_device_positions
            .iter()
            .map(|&i| {
                let message = &page.history.messages[i];
                assert!(message.outgoing && public["messages"][i].get("tag").is_none());
                message.body.clone()
            })
            .collect::<Vec<_>>()
    };
    assert!(verified_replies(&phone).is_empty());
    assert_eq!(verified_replies(&tablet), [text.as_str()]);
    drop(tablet);
    let tablet = VaultDb::open_existing(dirs[1].path(), b"separate fixture").unwrap();
    let directory = tablet.linked_inbox_directory(at + 4).unwrap();
    assert!(directory.access[0].share_replies && directory.access[0].established);
    let saved = serde_json::to_value(tablet.saved_inbox(&contact, at + 4).unwrap()).unwrap();
    assert_eq!(saved["state"], "pending");
    assert_eq!(saved["share_replies"], true);
    let retry = peer
        .prepare_inbox_text(&bob, host, &pending[0], (at + 4) * 1000, &Envelopes)
        .unwrap();
    assert!(retry.wire.as_ref() == Some(&wire));
    let repeated = pull(&tablet, at + 4);
    assert!(!repeated.linked_reply);
    assert!(repeated.outbound == ack.outbound);
    assert!(tablet.linked_unseen_reply_counts().unwrap().is_empty());
    assert_eq!(verified_replies(&tablet), [text.as_str()]);
    receive(&repeated, at + 4);
    assert!(peer.due_inbox_texts((at + 8) * 1000).unwrap().is_empty());
    assert_eq!(count(&tablet), 1);
    // Deliver a second copy, then remove it on the original before that
    // computer ever exports a page containing either of the replies.
    let erase = step(
        &phone,
        pin,
        Operation::Send("remove before catch-up"),
        at + 4,
    );
    let saved = receive(&erase, at + 4);
    step(
        &phone,
        pin,
        Operation::Receive(saved.wire.as_deref().unwrap()),
        at + 4,
    );
    let due = peer.due_inbox_texts((at + 4) * 1000).unwrap();
    assert_eq!(due.len(), 1);
    let delivery = peer
        .prepare_inbox_text(&bob, host, &due[0], (at + 4) * 1000, &Envelopes)
        .unwrap();
    let receive_copy = || {
        let opened = step(
            &tablet,
            pin,
            Operation::ReceiveOnly(delivery.wire.as_deref().unwrap()),
            at + 4,
        );
        receive(&opened, at + 4);
        opened.linked_reply
    };
    let visible = || {
        tablet
            .linked_history_for(Some(&contact))
            .unwrap()
            .messages
            .iter()
            .any(|m| m.outgoing && m.body == "remove before catch-up")
    };
    let history_first = windows[0].1 == 87_300 && windows[1].1 == 87_300;
    if !history_first {
        assert!(receive_copy());
        assert!(visible());
        assert_eq!(tablet.linked_unseen_reply_counts().unwrap()[&contact], 1);
    }
    let owner = VaultDb::open_existing(original.path(), b"fixture").unwrap();
    for wire in copies(&peer) {
        owner
            .receive_device_sync(&alice, &wire, at + 4, &Envelopes)
            .unwrap()
            .unwrap();
    }
    if history_first {
        // A recent snapshot may win the race. Only the first text has an
        // independent proof at import. The later proof adds no second row.
        let request = tablet.request_linked_history(started).unwrap();
        let displayed = crate::device_history::import_for_display(
            &tablet,
            &export(&owner, &alice, &tablet_key, &request, &[&contact]).unwrap(),
        )
        .unwrap();
        assert_eq!(displayed.other_device_positions.len(), 1);
        assert!(visible());
        assert_eq!(verified_replies(&tablet), [text.as_str()]);
        assert!(!receive_copy());
        assert!(tablet.linked_unseen_reply_counts().unwrap().is_empty());
    }
    assert_eq!(
        verified_replies(&tablet),
        [text.as_str(), "remove before catch-up"]
    );
    if history_first {
        // The original can edit a message without changing its tag. The
        // sending device never signed this replacement text.
        assert!(
            owner
                .edit_message(
                    saved.message_id.as_deref().unwrap(),
                    &alice.account_id().to_wbg0_string(),
                    "changed on original",
                    (at + 4) * 1000 + 1,
                )
                .unwrap()
        );
        let request = tablet.request_linked_history(started).unwrap();
        let edited = crate::device_history::import_for_display(
            &tablet,
            &export(&owner, &alice, &tablet_key, &request, &[&contact]).unwrap(),
        )
        .unwrap();
        assert!(
            edited.update.histories[0]
                .messages
                .iter()
                .any(|m| m.body == "changed on original")
        );
        assert_eq!(verified_replies(&tablet), [text.as_str()]);
    }
    owner
        .apply_tombstone(
            saved.message_id.as_deref().unwrap(),
            &alice.account_id().to_wbg0_string(),
            (at + 4) * 1000 + 2,
            |_, _| None,
        )
        .unwrap();
    let request = tablet.request_linked_catchup(None, started).unwrap();
    import(
        &tablet,
        &catch_up(&owner, &alice, &tablet_key, &request, &contact).unwrap(),
    )
    .unwrap();
    assert_eq!(count(&tablet), 1);
    assert!(!visible());
    assert_eq!(verified_replies(&tablet), [text.as_str()]);
    assert_eq!(
        step(&tablet, pin, Operation::Poll, at + 4).queue_after,
        held.queue_after
    );
    let revoked = step(&phone, pin, Operation::Send("withdrawn"), at + 5);
    receive(&revoked, at + 5);
    let due = peer.due_inbox_texts((at + 5) * 1000).unwrap();
    assert_eq!(due.len(), 1);
    assert!(
        peer.prepare_inbox_text(&bob, host, &due[0], deadline * 1000, &Envelopes)
            .is_err()
    );
    let in_flight = peer
        .prepare_inbox_text(&bob, host, &due[0], (at + 5) * 1000, &Envelopes)
        .unwrap();
    if windows[0].1 < windows[1].1 {
        let active = peer
            .inbox_destinations(&bob, alice.account_id(), deadline)
            .unwrap();
        assert_eq!(active.len(), 2);
        assert!(active.iter().all(|row| row.reply_peers.is_empty()));
        let ignored = step(
            &tablet,
            pin,
            Operation::ReceiveOnly(in_flight.wire.as_deref().unwrap()),
            deadline,
        );
        assert!(!ignored.linked_reply && ignored.incoming.is_none() && ignored.outbound.is_some());
        assert_eq!(ignored.queue_after, held.queue_after);
        assert!(peer.due_inbox_texts(deadline * 1000).unwrap().is_empty());
        assert!(
            tablet
                .linked_history_for(Some(&contact))
                .unwrap()
                .messages
                .iter()
                .all(|row| row.body != "withdrawn")
        );
        return;
    }
    let outstanding = step(
        &elsewhere,
        other,
        Operation::Send("sent before change"),
        at + 5,
    );
    let delayed = receive(&outstanding, at + 5);
    step(
        &elsewhere,
        other,
        Operation::Queue("held follow-up", outstanding.queue_after.unwrap()),
        at + 5,
    );
    let notice = owner.revoke_device_link(&alice, &key).unwrap();
    // The linked devices learn about the revocation before the contact does.
    let review = |device, now| owner.owner_inbox_approvals(device, now).unwrap().approvals;
    let before = review(&tablet_key, at + 5);
    assert!(before[0].retry_until.is_none());
    let prior = before[0].previous_list.as_ref().unwrap();
    assert_eq!(prior.until, (started + windows[1].1) as i64);
    assert!(prior.current_until.is_none());
    assert!(review(&legacy_key, at + 5)[0].previous_list.is_none());
    for (db, device) in [
        (&tablet, tablet_key),
        (&legacy, legacy_key),
        (&elsewhere, elsewhere_key),
    ] {
        let before = db.linked_device_list_version().unwrap();
        let request = db.request_linked_history(started).unwrap();
        import(db, &export(&owner, &alice, &device, &request, &[]).unwrap()).unwrap();
        assert!(before != db.linked_device_list_version().unwrap());
    }
    let stale = step(&elsewhere, other, Operation::Poll, at + 6);
    assert!(stale.needs_reapproval && stale.outbound.is_none() && stale.reply_count == 2);
    let receipt = step(
        &elsewhere,
        other,
        Operation::Receive(delayed.wire.as_deref().unwrap()),
        at + 6,
    );
    assert!(receipt.delivered && receipt.first_unsent && receipt.outbound.is_none());
    assert_eq!(receipt.reply_count, 1);
    let cleared = step(
        &elsewhere,
        other,
        Operation::RemoveQueued(0, receipt.queue_after.unwrap()),
        at + 6,
    );
    assert_eq!(cleared.reply_count, 0);
    for op in [Operation::Send("new text"), Operation::Stage("new draft")] {
        assert!(
            elsewhere
                .device_text(
                    Endpoint::Linked,
                    bob.account_id(),
                    Action::Inbox(other, op),
                    at + 6,
                    &Envelopes
                )
                .is_err()
        );
    }
    assert!(!step(&legacy, pin, Operation::Poll, at + 6).needs_reapproval);
    assert!(
        step(&legacy, pin, Operation::Send("ordinary"), at + 6)
            .outbound
            .is_some()
    );
    let ignored = step(
        &tablet,
        pin,
        Operation::ReceiveOnly(in_flight.wire.as_deref().unwrap()),
        at + 6,
    );
    assert!(!ignored.linked_reply && ignored.incoming.is_none() && ignored.outbound.is_some());
    assert_eq!(ignored.queue_after, held.queue_after);
    assert!(
        tablet
            .linked_history_for(Some(&contact))
            .unwrap()
            .messages
            .iter()
            .all(|row| row.body != "withdrawn")
    );
    assert!(ignored.needs_reapproval);
    let renew_at = at + 10;
    let old_queue = held.queue_after.unwrap();
    assert!(
        tablet
            .device_text(
                Endpoint::Linked,
                bob.account_id(),
                Action::Inbox(pin, Operation::ReleaseQueued(old_queue)),
                renew_at,
                &Envelopes
            )
            .is_err()
    );
    let status = serde_json::to_value(tablet.saved_inbox(&contact, renew_at).unwrap()).unwrap();
    assert_eq!(status["needs_reapproval"], true);
    assert!(tablet.linked_inbox_directory(renew_at).unwrap().access[0].needs_reapproval);
    peer.revoke_peer_device_text(&bob, alice.account_id(), &key, &notice)
        .unwrap();
    assert!(
        peer.prepare_inbox_text(&bob, host, &due[0], (at + 10) * 1000, &Envelopes)
            .is_err()
    );
    assert!(peer.due_inbox_texts((at + 10) * 1000).unwrap().is_empty());
    let duration = windows[1].0;
    let on_tablet = |action| {
        tablet
            .device_text(
                Endpoint::Linked,
                bob.account_id(),
                action,
                renew_at,
                &Envelopes,
            )
            .unwrap()
    };
    let Outcome::Sealed(request) = on_tablet(Action::RenewQueuedInbox(pin, duration, old_queue))
    else {
        panic!()
    };
    let grant = owner
        .authorize_inbox_text(
            &alice,
            &tablet_key,
            bob.account_id(),
            (&request, pin, duration),
            renew_at,
            &Envelopes,
        )
        .unwrap();
    let Outcome::Sealed(proof) = peer
        .device_text(
            Endpoint::Peer(&bob, tablet_key),
            alice.account_id(),
            Action::ReplaceInbox(&grant, pin, duration),
            renew_at,
            &Envelopes,
        )
        .unwrap()
    else {
        panic!()
    };
    on_tablet(Action::FinishInbox(&proof, pin));
    let after = review(&tablet_key, renew_at);
    assert_eq!(after[0].retry_until, Some((renew_at + 900) as i64));
    let overlapping = after[0].previous_list.as_ref().unwrap();
    assert_eq!(overlapping.until, prior.until);
    assert_eq!(
        overlapping.current_until,
        Some((renew_at + windows[1].1) as i64)
    );
    assert!(
        review(&tablet_key, started + windows[1].1)[0]
            .previous_list
            .is_none()
    );
    let reviewed = peer
        .inbox_destinations(&bob, alice.account_id(), renew_at)
        .unwrap();
    let renewed_row = reviewed
        .iter()
        .find(|row| row.device == tablet_key)
        .unwrap();
    assert_eq!(renewed_row.reply_peers.len(), 1);
    assert_eq!(
        renewed_row.reply_peers[&elsewhere_key],
        ReplyMatch::DifferentRouterAndList
    );
    let renewed = step(&tablet, pin, Operation::ReviewQueue, renew_at);
    assert!(!renewed.needs_reapproval && renewed.first_unsent && renewed.outbound.is_none());
    assert_eq!(renewed.reviewed_replies.unwrap().as_slice(), ["stay here"]);
    assert_ne!(renewed.queue_after, Some(old_queue));
    let setup = peer.due_inbox_texts(renew_at * 1000).unwrap();
    assert_eq!(setup.len(), 1);
    let signal = peer
        .prepare_inbox_text(&bob, host, &setup[0], renew_at * 1000, &Envelopes)
        .unwrap();
    let ready = step(
        &tablet,
        pin,
        Operation::ReceiveOnly(signal.wire.as_deref().unwrap()),
        renew_at,
    );
    assert!(
        ready.first_unsent
            && !ready.needs_reapproval
            && receive(&ready, renew_at).message_id.is_none()
    );
    let send = step(
        &tablet,
        pin,
        Operation::ReleaseQueued(ready.queue_after.unwrap()),
        renew_at,
    );
    let delivered = receive(&send, renew_at);
    assert!(delivered.message_id.is_some());
    let confirmed = step(
        &tablet,
        pin,
        Operation::Receive(delivered.wire.as_deref().unwrap()),
        renew_at,
    );
    assert!(confirmed.delivered && confirmed.reply_count == 0);
}

#[test]
fn linked_siblings_converge_after_same_tick_replies_and_replayed_copies() {
    sibling_replies(0, 0);
}

#[test]
fn linked_siblings_keep_subsecond_send_order_after_reversed_delivery() {
    sibling_replies(125, 999);
}

fn sibling_replies(phone_ms: u64, tablet_ms: u64) {
    use crate::device_history::{catch_up, export, import_for_display};
    let original = tempdir().unwrap();
    let remote = tempdir().unwrap();
    let mobile = tempdir().unwrap();
    let tablet = tempdir().unwrap();
    let alice = IdentityKeyPair::generate().unwrap();
    let bob = IdentityKeyPair::generate().unwrap();
    let owner = vault(original.path(), &alice);
    let peer = vault(remote.path(), &bob);
    let contact = conversation_with(&owner, &alice, &bob);
    conversation_with(&peer, &bob, &alice);
    crate::device_chat::tests::primary_pair(&owner, &alice, &peer, &bob);
    let pin = HopKeyPair::generate().unwrap().public_key();
    let host = HopKeyPair::generate().unwrap().public_key();
    let enroll = |dir| {
        opt_in(
            &owner,
            &alice,
            &peer,
            &bob,
            dir,
            pin,
            InboxDuration::Preview,
        )
    };
    let (phone, first) = enroll(mobile.path());
    let (pad, second) = enroll(tablet.path());
    drop(owner);

    let at = unix_ms() / 1000;
    let step_at = |db: &VaultDb, op: Operation<'_>, millis| {
        let action = Action::Inbox(pin, op);
        let time = Duration::from_millis(at * 1000 + millis);
        let Outcome::Live(update) = db
            .device_text_at(Endpoint::Linked, bob.account_id(), action, time, &Envelopes)
            .unwrap()
        else {
            panic!()
        };
        update
    };
    let step = |db: &VaultDb, op: Operation<'_>| step_at(db, op, 0);
    let receive = |update: &Update| {
        peer.receive_inbox_text(
            &bob,
            host,
            &[pin],
            update.outbound.as_deref().unwrap(),
            at,
            &Envelopes,
        )
        .unwrap()
    };
    let target =
        HopKeyPair::from_secret_bytes(*step(&phone, Operation::Poll).tunnel_secret).public_key();
    for task in peer.due_inbox_texts(at * 1000).unwrap() {
        let setup = peer
            .prepare_inbox_text(&bob, host, &task, at * 1000, &Envelopes)
            .unwrap();
        let db = if setup.remote == target { &phone } else { &pad };
        let ack = step(db, Operation::Receive(setup.wire.as_deref().unwrap()));
        receive(&ack);
    }
    // Both devices send before either gets a receipt. Retry both packets.
    let one = step_at(&phone, Operation::Send("from phone"), phone_ms);
    let two = if phone_ms == tablet_ms {
        step_at(&pad, Operation::Send("from tablet"), tablet_ms)
    } else {
        let draft = step(&pad, Operation::Stage("from tablet"));
        step_at(
            &pad,
            Operation::ReleaseQueued(draft.queue_after.unwrap()),
            tablet_ms,
        )
    };
    for (db, update) in [(&pad, &two), (&phone, &one)] {
        let saved = receive(update);
        assert!(saved.message_id.is_some() && receive(update).message_id.is_none());
        assert!(step(db, Operation::Receive(saved.wire.as_deref().unwrap())).delivered);
    }
    let queued = copies(&peer);
    assert_eq!(queued.len(), 2);
    // A route update for another account must leave both retries asleep.
    let retries = peer.due_outbox_entries(at * 1000).unwrap();
    assert_eq!(retries.len(), 2);
    for row in &retries {
        peer.mark_outbox_attempt(&row.entry_id, (at + 30) * 1000)
            .unwrap()
            .unwrap();
    }
    assert!(
        !peer
            .wake_dm_outbox(&bob.account_id().to_wbg0_string())
            .unwrap()
    );
    assert!(peer.due_outbox_entries(at * 1000).unwrap().is_empty());
    assert!(
        peer.wake_dm_outbox(&alice.account_id().to_wbg0_string())
            .unwrap()
    );
    let ready = peer.due_outbox_entries(at * 1000).unwrap();
    assert_eq!(ready.len(), retries.len());
    for (row, before) in ready.iter().zip(&retries) {
        assert_eq!(row.entry_id, before.entry_id);
        assert_eq!(row.attempts, before.attempts + 1);
        assert!(row.packet_bytes == before.packet_bytes);
    }
    let owner = VaultDb::open_existing(original.path(), b"fixture").unwrap();
    let mut sent = Vec::new();
    let mut partial = None;
    for wire in queued.iter().rev() {
        let apply = || {
            owner
                .receive_device_sync(&alice, wire, at, &Envelopes)
                .unwrap()
                .unwrap()
        };
        let id = apply().message_id.unwrap();
        let row = owner.get_message(&id).unwrap().unwrap();
        assert!(apply().message_id.is_none());
        if sent.is_empty() {
            // The other device already holds its own reply, which the
            // original has not received. The first refresh must show both.
            let (db, key) = if row.body == "from phone" {
                (&pad, second)
            } else {
                (&phone, first)
            };
            let request = db.request_linked_history(at).unwrap();
            let copy = export(&owner, &alice, &key, &request, &[&contact]).unwrap();
            partial = import_for_display(db, &copy)
                .unwrap()
                .update
                .histories
                .pop();
        }
        sent.push((
            row.created_at_ms,
            *blake3::hash(id.as_bytes()).as_bytes(),
            row.body.clone(),
        ));
    }
    sent.sort();
    assert_eq!(sent[0].0, at * 1000 + phone_ms);
    assert_eq!(sent[1].0, at * 1000 + tablet_ms);
    for (db, id) in [(&peer, alice.account_id()), (&owner, bob.account_id())] {
        let messages = db.list_dm_messages(&id.to_wbg0_string()).unwrap();
        let mut replies: Vec<_> = messages
            .iter()
            .filter(|row| row.message_id.starts_with("dm-device-"))
            .map(|row| crate::service::DaemonCore::build_message_view(db, row).unwrap())
            .collect();
        assert_eq!(replies.len(), 2);
        if phone_ms != tablet_ms {
            assert_eq!(replies[0].body, "from phone");
            assert_eq!(replies[1].body, "from tablet");
        }
        replies.sort_by_key(|row| (row.created_at_ms, row.dm_tie_order.clone()));
        for (view, (_, tag, text)) in replies.iter().zip(&sent) {
            assert_eq!(view.dm_tie_order, Some(hex::encode(&tag[..8])));
            assert_eq!(&view.body, text);
        }
    }
    let check = |history: &wbg_vault::vault::device_link::history::History| {
        assert_eq!(history.messages.len(), 4);
        for (row, (_, _, text)) in history.messages[2..].iter().zip(&sent) {
            assert!(row.outgoing && row.body == *text);
            assert!(serde_json::to_value(row).unwrap().get("tag").is_none());
        }
    };
    check(&partial.unwrap());
    let request = phone.request_linked_history(at).unwrap();
    let copy = export(&owner, &alice, &first, &request, &[&contact]).unwrap();
    check(&import_for_display(&phone, &copy).unwrap().update.histories[0]);
    let request = pad.request_linked_catchup(None, at).unwrap();
    let copy = catch_up(&owner, &alice, &second, &request, &contact).unwrap();
    check(&import_for_display(&pad, &copy).unwrap().update.histories[0]);
    drop((phone, pad));
    for dir in [mobile.path(), tablet.path()] {
        let db = VaultDb::open_existing(dir, b"separate fixture").unwrap();
        check(&db.linked_history_for(Some(&contact)).unwrap());
        assert!(db.pending_inbox_replies(at).unwrap().is_empty());
    }
}

#[test]
fn saved_texts_page_past_a_recent_copy_without_a_history_grant() {
    use crate::device_history::{export, import_for_display};
    let pair = saved_pair();
    let contact = pair.bob.account_id().to_wbg0_string();
    {
        let (mobile, remote) = pair.open();
        let owner = VaultDb::open_existing(pair.original.path(), b"fixture").unwrap();
        let mut row = owner
            .get_message(&format!("{contact}-first"))
            .unwrap()
            .unwrap();
        // The fixture starts with two eligible texts. Fill the recent copy
        // and receive texts on either side of import with the original closed.
        for n in 0..48 {
            row.message_id = format!("saved-{n}");
            row.created_at_ms = 10 + n;
            row.body = format!("copy {n}");
            assert!(owner.put_message(&row).unwrap());
        }
        let request = mobile.request_linked_history(unix_ms() / 1000).unwrap();
        let copy = export(&owner, &pair.alice, &pair.key, &request, &[&contact]).unwrap();
        drop(owner);
        exchange_text(&pair.peer(&remote), &pair.phone(&mobile), "new arrival");
        // A delayed transfer must show the local arrival immediately,
        // including the older-page control, without granting a second import.
        let display = import_for_display(&mobile, &copy).unwrap();
        assert_eq!(display.new_positions, [49]);
        let first = &display.update.histories[0];
        assert!(first.older && first.catch_up.is_none());
        assert_eq!(first.messages.len(), 50);
        assert_eq!(first.messages[49].body, "new arrival");
        assert!(import_for_display(&mobile, &copy).is_err());
        exchange_text(&pair.peer(&remote), &pair.phone(&mobile), "after refresh");
    }
    let mobile = VaultDb::open_existing(pair.mobile.path(), b"separate fixture").unwrap();
    assert!(!mobile.history_sync_configured(&contact).unwrap());
    let page = |offset| mobile.linked_history_page(Some(&contact), offset).unwrap();
    let recent = page(0);
    assert!(recent.older && recent.catch_up.is_none());
    assert_eq!(recent.messages.len(), 50);
    assert_eq!(recent.messages[0].body, "copy 0");
    assert_eq!(recent.messages[48].body, "new arrival");
    assert_eq!(recent.messages[49].body, "after refresh");
    let older = page(50);
    assert!(!older.older && older.catch_up.is_none());
    assert_eq!(older.messages.len(), 2);
    assert_eq!(older.messages[0].body, "incoming fixture");
    assert_eq!(older.messages[1].body, "outgoing fixture");
    // A non-display read, failed lookup or opening page two does not
    // consume page one's reminder. Never return the storage tags.
    assert_eq!(mobile.linked_unopened_counts().unwrap()[&contact], 1);
    let open = |offset| mobile.open_linked_history_page(Some(&contact), offset);
    assert!(open(100).is_err());
    open(50).unwrap();
    assert_eq!(mobile.linked_unopened_counts().unwrap()[&contact], 1);
    let latest = mobile.open_last_saved_chat().unwrap();
    assert_eq!(latest.offset, 0);
    assert_eq!(latest.new_positions, [49]);
    let page = serde_json::to_value(open(0).unwrap()).unwrap();
    for row in page["messages"].as_array().unwrap() {
        assert!(row.get("tag").is_none());
    }
    assert!(mobile.linked_unopened_counts().unwrap().is_empty());
    drop(mobile);
    {
        let (mobile, remote) = pair.open();
        exchange_text(&pair.peer(&remote), &pair.phone(&mobile), "new 0");
        // The first new text moves into the owner's signed recent copy
        // while the other 50 remain in the live index. Neither copy has
        // been displayed. Find it again after restart without duplicates.
        let owner = VaultDb::open_existing(pair.original.path(), b"fixture").unwrap();
        let now = unix_ms() / 1000;
        for wire in copies(&remote) {
            owner
                .receive_device_sync(&pair.alice, &wire, now, &Envelopes)
                .unwrap();
        }
        let request = mobile.request_linked_history(now).unwrap();
        let copy = export(&owner, &pair.alice, &pair.key, &request, &[&contact]).unwrap();
        let imported = crate::device_history::import(&mobile, &copy).unwrap();
        assert_eq!(imported.histories[0].messages.last().unwrap().body, "new 0");
        drop(owner);
        for n in 1..51 {
            exchange_text(
                &pair.peer(&remote),
                &pair.phone(&mobile),
                &format!("new {n}"),
            );
        }
    }
    let mobile = VaultDb::open_existing(pair.mobile.path(), b"separate fixture").unwrap();
    let jump = || mobile.open_saved_page(Some(&contact), None);
    assert!(mobile.open_saved_page(None, None).is_err());
    assert_eq!(mobile.linked_unopened_counts().unwrap()[&contact], 51);
    let first = mobile.open_only_unread_chat(&contact).unwrap();
    assert_eq!(first.offset, 50);
    assert_eq!(first.new_positions, [49]);
    assert_eq!(first.history.messages[49].body, "new 0");
    assert_eq!(mobile.linked_unopened_counts().unwrap()[&contact], 50);
    let last = jump().unwrap();
    assert_eq!(last.offset, 0);
    assert_eq!(last.new_positions, (0..50).collect::<Vec<_>>());
    assert_eq!(last.history.messages[0].body, "new 1");
    assert_eq!(last.history.messages[49].body, "new 50");
    assert!(jump().is_err());
    assert!(mobile.linked_unopened_counts().unwrap().is_empty());
}

#[test]
fn device_sync_commits_saved_chat_on_both_accounts_once_without_changing_the_primary_ratchet() {
    use crate::device_history::{catch_up, export, import};
    use wbg_vault::vault::device_link::chat::Handoff;
    let pair = saved_pair();
    let a = pair.alice.account_id().to_wbg0_string();
    let b = pair.bob.account_id().to_wbg0_string();
    let now = unix_ms() / 1000;
    {
        let (mobile, remote) = pair.open();
        let (phone, peer) = (pair.phone(&mobile), pair.peer(&remote));
        let session = remote.get_dm_session(&a).unwrap().unwrap();
        exchange_text(&peer, &phone, "example text");
        exchange_text(&phone, &peer, "reply");
        exchange_text(&peer, &phone, "example text");
        assert_eq!(remote.list_dm_messages(&a).unwrap().len(), 8);
        assert!(
            remote
                .get_dm_session(&a)
                .unwrap()
                .unwrap()
                .ratchet_state_bytes
                == session.ratchet_state_bytes
        );
        assert_eq!(
            mobile.linked_history_for(Some(&b)).unwrap().messages.len(),
            3
        );
    }
    let (mobile, remote) = pair.open();
    let owner = VaultDb::open_existing(pair.original.path(), b"fixture").unwrap();
    let before = owner.get_dm_session(&b).unwrap().unwrap();
    let queued = copies(&remote);
    assert_eq!(queued.len(), 3);
    let open = |wire: &[u8]| owner.receive_device_sync(&pair.alice, wire, now + 1000, &Envelopes);
    let marker = pair.original.path().join("device-links.local");
    let aside = pair.original.path().join("held-marker");
    std::fs::rename(&marker, &aside).unwrap();
    assert!(open(&queued[0]).is_err());
    std::fs::rename(&aside, &marker).unwrap();
    // Journal ties are ordered by random IDs, independently of send order.
    let mut forged = queued
        .iter()
        .map(|packet| Envelopes.open(&pair.alice, packet).unwrap())
        .find(|bytes| bytes.windows(12).any(|part| part == b"example text"))
        .unwrap();
    let start = forged
        .windows(12)
        .position(|bytes| bytes == b"example text")
        .unwrap();
    forged[start] ^= 1;
    let tampered = Envelopes
        .seal(&pair.alice.x25519_public_bytes(), &forged)
        .unwrap();
    assert!(open(&tampered).is_err());
    let mobile_copy = |wire: &[u8], pins: &[[u8; 32]]| {
        owner.receive_owner_copy_on(&pair.alice, wire, pins, now + 1000, &Envelopes)
    };
    let pins = [pair.relay.hop_pk];
    assert!(mobile_copy(&queued[0], &[]).is_err());
    assert!(mobile_copy(&queued[0], &[[0; 32]]).is_err());
    assert!(mobile_copy(&tampered, &pins).is_err());
    assert_eq!(owner.list_dm_messages(&b).unwrap().len(), 5);
    for wire in queued.iter().rev() {
        let applied = mobile_copy(wire, &pins).unwrap().unwrap();
        assert_eq!(applied.contact, b);
        assert_eq!(applied.relay, pair.relay.hop_pk);
        let id = applied.message_id.unwrap();
        let mine = owner.get_message(&id).unwrap().unwrap();
        let other = remote.get_message(&id).unwrap().unwrap();
        assert!(
            mine.sender_id == other.sender_id
                && mine.body == other.body
                && mine.scope_id == b
                && other.scope_id == a
        );
        assert_eq!(mine.sender_id == a, mine.body == "reply");
        // The peer sees the same ID. Only the original can label its
        // own outgoing copy, never a contact's text or a tombstone.
        let origin = |db, message| {
            let view = crate::service::DaemonCore::build_message_view(db, message).unwrap();
            serde_json::to_value(view).unwrap()["sent_from_linked_device"].as_bool()
        };
        assert_eq!(origin(&owner, &mine), (mine.sender_id == a).then_some(true));
        assert_eq!(origin(&remote, &other), None);
        let mut hidden = mine.clone();
        hidden.deleted = true;
        assert_eq!(origin(&owner, &hidden), None);
        let duplicate = open(wire).unwrap().unwrap();
        assert!(duplicate.message_id.is_none());
        let ack =
            |packet: &[u8]| remote.receive_device_sync(&pair.bob, packet, now + 1001, &Envelopes);
        // Phone only mode cannot serve a peer. In Router only mode a
        // receipt consumes just its matching entry on the original pin.
        assert!(
            remote
                .receive_owner_copy_on(
                    &pair.bob,
                    receipt(&duplicate.reply),
                    &pins,
                    now + 1001,
                    &Envelopes
                )
                .is_err()
        );
        let phone_ack = |active: &[[u8; 32]]| {
            remote.receive_phone_sync_on(
                &pair.bob,
                receipt(&duplicate.reply),
                active,
                now + 1001,
                &Envelopes,
            )
        };
        assert!(phone_ack(&[]).is_err());
        assert!(phone_ack(&[[0; 32]]).is_err());
        assert!(phone_ack(&pins).unwrap().is_none());
        assert!(phone_ack(&pins).is_err());
        assert!(ack(receipt(&applied.reply)).is_err());
    }
    assert!(copies(&remote).is_empty());
    let timeline = owner.list_dm_messages(&b).unwrap();
    assert_eq!(timeline.len(), 8);
    for row in &timeline {
        assert_eq!(
            owner.sent_from_linked_device(row).unwrap(),
            row.body == "reply"
        );
    }
    let mut exchanged = timeline
        .iter()
        .filter(|m| m.message_id.starts_with("dm-device-"))
        .collect::<Vec<_>>();
    exchanged.sort_by_key(|m| m.created_at_ms);
    assert!(
        exchanged
            .windows(2)
            .all(|pair| pair[0].created_at_ms < pair[1].created_at_ms)
    );
    assert_eq!(exchanged[1].body, "reply");
    assert!(
        owner
            .get_dm_session(&b)
            .unwrap()
            .unwrap()
            .ratchet_state_bytes
            == before.ratchet_state_bytes
    );
    let request = mobile.request_linked_history(now).unwrap();
    import(
        &mobile,
        &export(&owner, &pair.alice, &pair.key, &request, &[&b]).unwrap(),
    )
    .unwrap();
    let check = || {
        let rows = mobile.linked_history_for(Some(&b)).unwrap();
        assert_eq!(rows.messages.len(), 5);
        assert_eq!(
            rows.messages
                .iter()
                .filter(|t| !t.outgoing && t.body == "example text")
                .count(),
            2
        );
        assert_eq!(
            rows.messages
                .iter()
                .filter(|t| t.outgoing && t.body == "reply")
                .count(),
            1
        );
    };
    check();
    assert_eq!(mobile.linked_unopened_counts().unwrap()[&b], 2);
    let request = mobile.request_linked_catchup(None, now).unwrap();
    import(
        &mobile,
        &catch_up(&owner, &pair.alice, &pair.key, &request, &b).unwrap(),
    )
    .unwrap();
    check();
    assert_eq!(mobile.linked_unopened_counts().unwrap()[&b], 2);
    let record = owner
        .list_dm_messages(&b)
        .unwrap()
        .into_iter()
        .find(|m| m.body == "reply")
        .unwrap();
    owner
        .apply_tombstone(&record.message_id, &a, unix_ms(), |_, _| None)
        .unwrap();
    for wire in &queued {
        assert!(open(wire).unwrap().unwrap().message_id.is_none());
    }
    let deleted = owner.get_message(&record.message_id).unwrap().unwrap();
    assert!(deleted.deleted && deleted.body.is_empty());
    // Signed deletions retire matching local reminders, even when the
    // incoming texts have identical bodies and the chat was never opened.
    for (index, remaining) in [(0, 1), (2, 0)] {
        owner
            .apply_tombstone(&exchanged[index].message_id, &b, unix_ms(), |_, _| None)
            .unwrap();
        let request = mobile.request_linked_catchup(Some(&b), now).unwrap();
        import(
            &mobile,
            &catch_up(&owner, &pair.alice, &pair.key, &request, &b).unwrap(),
        )
        .unwrap();
        let counts = mobile.linked_unopened_counts().unwrap();
        assert_eq!(counts.get(&b).copied().unwrap_or_default(), remaining);
    }
    mobile.forget_linked_history(&b).unwrap();
    assert!(mobile.linked_unopened_counts().unwrap().is_empty());
    assert!(mobile.linked_history_for(Some(&b)).is_err());
}

#[test]
fn device_sync_delayed_receipt_cannot_restore_a_caught_up_deletion() {
    for synced_first in [true, false] {
        check_delayed_receipt_after_deletion(synced_first);
    }
}

fn check_delayed_receipt_after_deletion(synced_first: bool) {
    use crate::device_history::{catch_up, import};
    let pair = saved_pair();
    let (mobile, remote) = pair.open();
    let (phone, peer) = (pair.phone(&mobile), pair.peer(&remote));
    exchange_text(&peer, &phone, "ready");
    let sent = phone.step(Operation::Send("withdrawn")).unwrap();
    let received = peer
        .step(Operation::Receive(sent.outbound.as_deref().unwrap()))
        .unwrap();
    let owner = VaultDb::open_existing(pair.original.path(), b"fixture").unwrap();
    let now = unix_ms() / 1000;
    let a = pair.alice.account_id().to_wbg0_string();
    let b = pair.bob.account_id().to_wbg0_string();
    for wire in copies(&remote) {
        owner
            .receive_device_sync(&pair.alice, &wire, now, &Envelopes)
            .unwrap()
            .unwrap();
    }
    let refresh = |prior| {
        let request = mobile.request_linked_catchup(prior, now).unwrap();
        let reply = catch_up(&owner, &pair.alice, &pair.key, &request, &b).unwrap();
        import(&mobile, &reply).unwrap();
    };
    let count = || {
        mobile
            .linked_history_for(Some(&b))
            .unwrap()
            .messages
            .iter()
            .filter(|m| m.body == "withdrawn")
            .count()
    };
    if synced_first {
        refresh(None);
        assert_eq!(count(), 1);
    }
    let incoming = owner
        .list_dm_messages(&b)
        .unwrap()
        .into_iter()
        .find(|m| m.body == "ready")
        .unwrap()
        .message_id
        .clone();
    assert_eq!(mobile.linked_unopened_counts().unwrap()[&b], 1);
    owner
        .apply_tombstone(&incoming, &b, unix_ms(), |_, _| None)
        .unwrap();
    let id = owner
        .list_dm_messages(&b)
        .unwrap()
        .into_iter()
        .find(|m| m.body == "withdrawn")
        .unwrap()
        .message_id
        .clone();
    owner
        .apply_tombstone(&id, &a, unix_ms(), |_, _| None)
        .unwrap();
    refresh(synced_first.then_some(b.as_str()));
    assert_eq!(count(), 0);
    assert!(
        phone
            .step(Operation::Receive(received.outbound.as_deref().unwrap()))
            .unwrap()
            .delivered
    );
    assert_eq!(count(), 0);
    assert!(mobile.linked_unopened_counts().unwrap().is_empty());
    assert!(
        mobile
            .linked_history_for(Some(&b))
            .unwrap()
            .messages
            .iter()
            .all(|m| m.body != "ready")
    );
    assert!(matches!(
        mobile.device_text(
            Endpoint::Linked,
            pair.bob.account_id(),
            Action::Show,
            unix_ms() / 1000,
            &Envelopes
        ),
        Ok(Outcome::SavedHistory)
    ));
    mobile.forget_linked_history(&b).unwrap();
    assert!(phone.step(Operation::Poll).is_err());
}

#[test]
fn device_notice_recovery_needs_a_matching_signed_withdrawal_after_rollback() {
    use wbg_vault::vault::device_link::chat::Handoff;
    let pair = saved_pair();
    {
        // The first incoming text finishes setup on the phone. Back up a
        // working session that can send without contacting the owner.
        let (mobile, remote) = pair.open();
        exchange_text(&pair.peer(&remote), &pair.phone(&mobile), "ready");
    }
    let backup = tempdir().unwrap();
    let linked_backup = tempdir().unwrap();
    for (from, to) in [(&pair.original, &backup), (&pair.mobile, &linked_backup)] {
        for name in ["vault.db", "vault.salt"] {
            std::fs::copy(from.path().join(name), to.path().join(name)).unwrap();
        }
    }
    let open = |dir: &TempDir| VaultDb::open_existing(dir.path(), b"fixture").unwrap();
    let (alice, bob, key) = (&pair.alice, &pair.bob, &pair.key);
    let pin = pair.relay.hop_pk;
    let t = unix_ms() / 1000;
    let owner = open(&pair.original);
    let peer = open(&pair.remote);
    let signed = owner.revoke_device_link(alice, key).unwrap();
    owner
        .prepare_device_notices(alice, t * 1000, &Envelopes)
        .unwrap();
    let notice = copies(&owner).pop().unwrap();
    let ack = peer
        .receive_device_sync(bob, &notice, t, &Envelopes)
        .unwrap()
        .unwrap();
    owner
        .receive_device_sync(alice, receipt(&ack.reply), t, &Envelopes)
        .unwrap();
    drop((owner, peer));

    let owner = open(&backup);
    let peer = open(&pair.remote);
    assert_eq!(owner.paused_device_approvals().unwrap(), [*key]);
    // This complete backup has never seen the notice. The contact must
    // reject the old device independently, before any manual block or recall.
    let old_phone = VaultDb::open_existing(linked_backup.path(), b"separate fixture").unwrap();
    let stale = pair
        .phone(&old_phone)
        .step(Operation::Send("stale"))
        .unwrap();
    let recipient = pair.peer(&peer);
    assert!(
        recipient
            .step(Operation::Receive(stale.outbound.as_deref().unwrap()))
            .is_err()
    );
    assert!(recipient.step(Operation::Send("private")).is_err());
    assert!(
        peer.list_dm_messages(&alice.account_id().to_wbg0_string())
            .unwrap()
            .iter()
            .all(|row| row.body != "stale")
    );
    let recall = |id, relay, when| {
        owner.recall_device_notice(alice, id, bob.account_id(), relay, when, &Envelopes)
    };
    assert!(recall(&[0; 32], pin, t).is_err());
    assert!(recall(key, [0; 32], t).is_err());
    assert!(
        owner
            .recall_device_notice(bob, key, alice.account_id(), pin, t, &Envelopes)
            .is_err()
    );
    let request = recall(key, pin, t).unwrap();
    let answer = |wire: &[u8], when| peer.receive_device_sync(bob, wire, when, &Envelopes);
    assert!(answer(&request, t + 31).is_err());
    let corrupt = |identity: &IdentityKeyPair, wire: &[u8]| {
        let mut body = Envelopes.open(identity, wire).unwrap();
        *body.last_mut().unwrap() ^= 1;
        Envelopes
            .seal(&identity.x25519_public_bytes(), &body)
            .unwrap()
    };
    assert!(answer(&corrupt(bob, &request), t).is_err());
    let proof = answer(&request, t).unwrap().unwrap();
    assert!(answer(&request, t).unwrap().is_none());
    let wire = receipt(&proof.reply);
    assert!(Envelopes.open(bob, wire).is_err());
    let apply = |wire: &[u8], when| owner.receive_device_sync(alice, wire, when, &Envelopes);
    assert!(apply(&corrupt(alice, wire), t).is_err());
    assert!(apply(wire, t + 7).is_err());
    assert_eq!(owner.device_approvals().unwrap(), [*key]);
    let retry = recall(key, pin, t + 8).unwrap();
    let proof = answer(&retry, t + 8).unwrap().unwrap();
    let wire = receipt(&proof.reply);
    // Blocking erases the return copy. Unblocking cannot resurrect it.
    let subsequent = recall(key, pin, t + 9).unwrap();
    let account = alice.account_id().to_wbg0_string();
    peer.set_dm_blocked(&account, true).unwrap();
    assert!(answer(&subsequent, t + 9).is_err());
    peer.set_dm_blocked(&account, false).unwrap();
    assert!(answer(&subsequent, t + 9).unwrap().is_none());
    // The signed record already in hand remains valid for this approval.
    assert!(apply(wire, t + 8).is_err());
    assert!(apply(wire, t + 9).unwrap().is_none());
    assert!(apply(wire, t + 9).is_err());
    assert!(recall(key, pin, t + 9).is_err());
    drop(owner);
    let owner = open(&backup);
    assert!(owner.device_approvals().unwrap().is_empty());
    assert!(owner.paused_device_approvals().unwrap().is_empty());
    assert_eq!(owner.device_revocation_notice(alice, key).unwrap(), signed);
    assert_eq!(
        owner
            .prepare_device_notices(alice, (t + 9) * 1000, &Envelopes)
            .unwrap(),
        1
    );
    let request = old_phone.request_linked_history(t + 9).unwrap();
    assert!(crate::device_history::export(&owner, alice, key, &request, &[]).is_err());
    old_phone.apply_device_revocation(&signed).unwrap();
    assert!(old_phone.request_linked_history(t + 10).is_err());
}

#[test]
fn device_notice_survives_restart_and_receipt_loss_and_cancels_only_pending_copies() {
    use wbg_vault::vault::device_link::chat::Handoff;
    let pair = saved_pair();
    let (mobile, remote) = pair.open();
    exchange_text(&pair.peer(&remote), &pair.phone(&mobile), "already read");
    assert_eq!(copies(&remote).len(), 1);
    let open_owner = || VaultDb::open_existing(pair.original.path(), b"fixture").unwrap();
    let now = unix_ms();
    let owner = open_owner();
    let pending = |db: &VaultDb| db.pending_device_notice_contacts().unwrap();
    assert!(pending(&owner).is_empty());
    assert_eq!(
        owner
            .prepare_device_notices(&pair.alice, now, &Envelopes)
            .unwrap(),
        0
    );
    owner.revoke_device_link(&pair.alice, &pair.key).unwrap();
    drop(owner);
    let owner = open_owner();
    assert_eq!(pending(&owner)[&pair.key], 1);
    assert!(
        owner
            .prepare_device_notices(&pair.bob, now, &Envelopes)
            .is_err()
    );
    assert_eq!(
        owner
            .prepare_device_notices(&pair.alice, now, &Envelopes)
            .unwrap(),
        1
    );
    let wire = copies(&owner).pop().unwrap();
    let contact = pair.bob.account_id().to_wbg0_string();
    let notice = owner
        .list_outbox_entries()
        .unwrap()
        .into_iter()
        .find(|row| row.entry_id.starts_with("device-notice:"))
        .unwrap();
    assert!(
        owner
            .remember_verified_dm_route(&contact, 8, b"current")
            .unwrap()
    );
    let delayed = owner
        .mark_outbox_attempt(&notice.entry_id, now + 120_000)
        .unwrap()
        .unwrap();
    let other = conversation_with(&owner, &pair.alice, &IdentityKeyPair::generate().unwrap());
    for (target, seq) in [(&contact, 7), (&contact, 8), (&other, 9)] {
        assert!(
            !owner
                .remember_verified_dm_route(target, seq, b"other")
                .unwrap()
        );
    }
    let due = || {
        owner
            .due_outbox_entries(now)
            .unwrap()
            .into_iter()
            .find(|row| row.entry_id == notice.entry_id)
    };
    assert!(due().is_none());
    assert!(owner.wake_dm_outbox(&contact).unwrap());
    let retry = due().unwrap();
    assert_eq!(retry.attempts, delayed.attempts);
    assert!(retry.packet_bytes == notice.packet_bytes);
    assert_eq!(pending(&owner)[&pair.key], 1);
    let mut forged = Envelopes.open(&pair.bob, &wire).unwrap();
    *forged.last_mut().unwrap() ^= 1;
    let fake = Envelopes
        .seal(&pair.bob.x25519_public_bytes(), &forged)
        .unwrap();
    assert!(
        remote
            .receive_device_sync(&pair.bob, &fake, now / 1000, &Envelopes)
            .is_err()
    );
    assert!(pair.peer(&remote).step(Operation::Poll).is_ok());
    assert_eq!(copies(&remote).len(), 1);
    for pins in [&[][..], &[[0; 32]][..]] {
        assert!(
            remote
                .receive_phone_sync_on(&pair.bob, &wire, pins, now / 1000, &Envelopes)
                .is_err()
        );
        assert!(pair.peer(&remote).step(Operation::Poll).is_ok());
    }
    let receive = |db: &VaultDb| {
        db.receive_phone_sync_on(
            &pair.bob,
            &wire,
            &[pair.relay.hop_pk],
            now / 1000,
            &Envelopes,
        )
        .unwrap()
        .unwrap()
    };
    let first = receive(&remote);
    assert!(first.message_id.is_none());
    assert_eq!(first.relay, pair.relay.hop_pk);
    assert_eq!(first.contact, pair.alice.account_id().to_wbg0_string());
    assert!(copies(&remote).is_empty());
    assert!(
        remote
            .list_dm_messages(&first.contact)
            .unwrap()
            .iter()
            .any(|row| row.body == "already read")
    );
    drop((remote, owner));
    let owner = open_owner();
    assert_eq!(
        owner
            .prepare_device_notices(&pair.alice, now, &Envelopes)
            .unwrap(),
        0
    );
    assert_eq!(copies(&owner), vec![wire.clone()]);
    assert_eq!(pending(&owner)[&pair.key], 1);
    assert_eq!(
        owner.pending_notice_recipients(&pair.key, None).unwrap(),
        (vec![contact.clone()], false)
    );
    let remote = VaultDb::open_existing(pair.remote.path(), b"fixture").unwrap();
    assert!(pair.peer(&remote).step(Operation::Poll).is_err());
    let second = receive(&remote);
    let acknowledge = |pins: &[[u8; 32]]| {
        owner.receive_owner_copy_on(
            &pair.alice,
            receipt(&second.reply),
            pins,
            now / 1000,
            &Envelopes,
        )
    };
    for pins in [&[][..], &[[0; 32]][..]] {
        assert!(acknowledge(pins).is_err());
        assert_eq!(pending(&owner)[&pair.key], 1);
    }
    assert!(acknowledge(&[pair.relay.hop_pk]).unwrap().is_none());
    assert!(acknowledge(&[pair.relay.hop_pk]).is_err());
    assert!(
        owner
            .receive_device_sync(&pair.alice, receipt(&first.reply), now / 1000, &Envelopes)
            .is_err()
    );
    assert_eq!(pending(&owner)[&pair.key], 0);
    assert_eq!(
        owner.pending_notice_recipients(&pair.key, None).unwrap(),
        (vec![], false)
    );
    assert!(copies(&owner).is_empty());
    assert_eq!(
        owner
            .prepare_device_notices(&pair.alice, now, &Envelopes)
            .unwrap(),
        0
    );
}

#[test]
fn device_notice_active_chat_checks_only_its_own_device_through_the_pinned_tunnel() {
    use crate::service::device_sync::pending_notice;
    use wbg_vault::vault::device_link::chat::Handoff;
    let router = HopKeyPair::generate().unwrap();
    let inbox = HopKeyPair::generate().unwrap();
    let pair = Pair::with_consent(RouteHop::new("127.0.0.1:48572", router.public_key()), true);
    let (mobile, remote) = pair.open();
    let (phone, peer) = (pair.phone(&mobile), pair.peer(&remote));
    let owner = VaultDb::open_existing(pair.original.path(), b"fixture").unwrap();
    let (alice, bob, pin) = (
        pair.alice.account_id(),
        pair.bob.account_id(),
        pair.relay.hop_pk,
    );
    let now = unix_ms() / 1000;
    let check = |when| remote.device_notice_check(peer.endpoint, alice, pin, when, &Envelopes);
    let open = |wire: &[u8], when| owner.receive_device_sync(&pair.alice, wire, when, &Envelopes);
    assert!(peer.owner_route().is_err());
    let mut record = remote
        .get_contact(&alice.to_wbg0_string())
        .unwrap()
        .unwrap();
    let wrong = RouteHop::new(
        "127.0.0.1:48573",
        HopKeyPair::generate().unwrap().public_key(),
    );
    record.route_blob = route(&wrong, inbox.public_key())
        .unwrap()
        .to_bytes()
        .unwrap();
    remote.upsert_contact(&record).unwrap();
    assert!(peer.owner_route().is_err());
    record.route_blob = route(&pair.relay, inbox.public_key())
        .unwrap()
        .to_bytes()
        .unwrap();
    remote.upsert_contact(&record).unwrap();
    assert!(phone.owner_route().is_err());
    assert!(
        remote
            .device_notice_check(peer.endpoint, alice, wrong.hop_pk, now, &Envelopes)
            .is_err()
    );
    assert!(
        remote
            .device_notice_check(phone.endpoint, alice, pin, now, &Envelopes)
            .is_err()
    );
    assert!(check(now + 900).is_err());
    assert!(open(&check(now).unwrap(), now).unwrap().is_none());
    exchange_text(&peer, &phone, "kept in local history");
    let text = remote.list_outbox_entries().unwrap().pop().unwrap();
    assert!(
        pending_notice(&remote, &text.entry_id, &text.target_id, pin)
            .unwrap()
            .is_none()
    );
    let update = peer.step(Operation::Poll).unwrap();
    owner.revoke_device_link(&pair.alice, &pair.key).unwrap();
    owner
        .prepare_device_notices(&pair.alice, now * 1000, &Envelopes)
        .unwrap();
    let to_owner = |payload| {
        let AppMessage::DeviceSync { payload } = through_router(
            &peer.owner_route().unwrap(),
            &router,
            inbox.secret_bytes(),
            AppMessage::DeviceSync { payload },
        ) else {
            panic!()
        };
        payload
    };
    let query = to_owner(check(now + 1).unwrap());
    assert!(open(&query, now + 32).is_err());
    let mut forged = Envelopes.open(&pair.alice, &query).unwrap();
    *forged.last_mut().unwrap() ^= 1;
    let bad = Envelopes
        .seal(&pair.alice.x25519_public_bytes(), &forged)
        .unwrap();
    assert!(open(&bad, now + 1).is_err());
    let answer = open(&query, now + 1).unwrap().unwrap();
    assert!(open(&query, now + 1).unwrap().is_none());
    assert_eq!(answer.contact, bob.to_wbg0_string());
    assert_eq!(answer.relay, pin);
    let Reply::PendingNotice { entry, hop } = answer.reply else {
        panic!()
    };
    assert_eq!(
        hop,
        HopKeyPair::from_secret_bytes(*update.tunnel_secret).public_key()
    );
    assert!(
        pending_notice(&owner, &entry, &answer.contact, wrong.hop_pk)
            .unwrap()
            .is_none()
    );
    let payload = pending_notice(&owner, &entry, &answer.contact, pin)
        .unwrap()
        .unwrap();
    let AppMessage::DeviceSync { payload } = through_router(
        &route(&pair.relay, hop).unwrap(),
        &router,
        &update.tunnel_secret,
        AppMessage::DeviceSync { payload },
    ) else {
        panic!()
    };
    let accept = |endpoint, contact, relay| {
        remote.receive_live_device_notice(endpoint, contact, relay, &payload, &Envelopes)
    };
    assert!(accept(peer.endpoint, bob, pin).is_err());
    assert!(accept(Endpoint::Peer(&pair.bob, [77; 32]), alice, pin).is_err());
    assert!(accept(peer.endpoint, alice, wrong.hop_pk).is_err());
    assert!(accept(phone.endpoint, alice, pin).is_err());
    assert!(peer.step(Operation::Poll).is_ok());
    let ack = accept(peer.endpoint, alice, pin).unwrap();
    assert!(peer.step(Operation::Send("late")).is_err());
    assert!(check(now + 2).is_err());
    assert!(copies(&remote).is_empty());
    assert_eq!(copies(&owner).len(), 1);
    assert!(open(&to_owner(ack), now + 2).unwrap().is_none());
    assert!(copies(&owner).is_empty());
    assert!(
        pending_notice(&owner, &entry, &answer.contact, pin)
            .unwrap()
            .is_none()
    );
    drop(remote);
    let remote = VaultDb::open_existing(pair.remote.path(), b"fixture").unwrap();
    assert!(pair.peer(&remote).step(Operation::Poll).is_err());
}

#[tokio::test]
async fn pending_notice_review_is_scoped_to_the_unlocked_owner_and_revoked_key() {
    use crate::{CreateAccountRequest, DaemonConfig, DaemonHandle};
    use serde_json::json;
    let original = tempdir().unwrap();
    let mobile = tempdir().unwrap();
    let mut config = DaemonConfig::new(original.path());
    config.automatic_relay_discovery = false;
    let owner = DaemonHandle::spawn(config).await.unwrap();
    owner
        .core
        .create_account(CreateAccountRequest {
            alias: "Alice".into(),
            passphrase: "original fixture only".into(),
            home_domain: None,
        })
        .await
        .unwrap();
    let (account, key, contact) = {
        let guard = owner.core.unlocked.lock().await;
        let rt = guard.as_ref().unwrap();
        let bob = IdentityKeyPair::generate().unwrap();
        let contact = conversation_with(&rt.vault, &rt.identity, &bob);
        let (phone, key) = linked(&rt.vault, &rt.identity, mobile.path());
        let now = unix_ms() / 1000;
        let pin = [7; 32];
        let Outcome::Sealed(request) = phone
            .device_text(
                Endpoint::Linked,
                bob.account_id(),
                Action::RequestLive(pin),
                now,
                &Envelopes,
            )
            .unwrap()
        else {
            panic!()
        };
        rt.vault
            .authorize_text_request(
                &rt.identity,
                &key,
                bob.account_id(),
                (&request, Some(pin)),
                now,
                &Envelopes,
            )
            .unwrap();
        (rt.identity.account_id().to_wbg0_string(), key, contact)
    };
    let review = |id: &str| {
        owner.core.device_link(
            serde_json::from_value(json!({
                "action":"pending_notices", "account":id, "device":hex::encode(key)
            }))
            .unwrap(),
            None,
        )
    };
    assert!(review(&account).await.is_err());
    {
        let guard = owner.core.unlocked.lock().await;
        let rt = guard.as_ref().unwrap();
        rt.vault.revoke_device_link(&rt.identity, &key).unwrap();
    }
    assert!(review(&contact).await.is_err());
    assert_eq!(
        review(&account).await.unwrap(),
        json!({
            "account":account, "device":hex::encode(key), "contacts":[contact], "more":false
        })
    );
    owner.core.lock_account().await;
    assert!(review(&account).await.is_err());
    owner.shutdown().await;
}

#[test]
fn device_notice_precedes_a_temporary_grant_and_blocking_stops_retries() {
    let relay = RouteHop::new(
        "127.0.0.1:48572",
        HopKeyPair::generate().unwrap().public_key(),
    );
    let (pair, grant) = Pair::grant(relay, false);
    let owner = VaultDb::open_existing(pair.original.path(), b"fixture").unwrap();
    let (_, remote) = pair.open();
    let now = unix_ms();
    owner.revoke_device_link(&pair.alice, &pair.key).unwrap();
    assert_eq!(
        owner
            .prepare_device_notices(&pair.alice, now, &Envelopes)
            .unwrap(),
        1
    );
    let wire = copies(&owner).pop().unwrap();
    assert!(
        remote
            .receive_device_sync(&pair.bob, &wire, now / 1000, &Envelopes)
            .unwrap()
            .is_some()
    );
    assert!(
        remote
            .device_text(
                Endpoint::Peer(&pair.bob, pair.key),
                pair.alice.account_id(),
                Action::AcceptLive(&grant, pair.relay.hop_pk),
                now / 1000,
                &Envelopes
            )
            .is_err()
    );
    let contact = pair.bob.account_id().to_wbg0_string();
    owner.set_dm_blocked(&contact, true).unwrap();
    owner.set_dm_blocked(&contact, false).unwrap();
    assert!(copies(&owner).is_empty());
    assert_eq!(
        owner.pending_device_notice_contacts().unwrap()[&pair.key],
        0
    );
    assert_eq!(
        owner
            .prepare_device_notices(&pair.alice, now, &Envelopes)
            .unwrap(),
        0
    );
}

#[test]
fn device_sync_withdrawal_prevents_late_copies_and_cancels_pending_delivery() {
    let pair = saved_pair();
    let (mobile, remote) = pair.open();
    let (phone, peer) = (pair.phone(&mobile), pair.peer(&remote));
    exchange_text(&peer, &phone, "pending");
    let owner = VaultDb::open_existing(pair.original.path(), b"fixture").unwrap();
    let packet = copies(&remote).pop().unwrap();
    let notice = owner.revoke_device_link(&pair.alice, &pair.key).unwrap();
    assert!(
        owner
            .receive_device_sync(&pair.alice, &packet, unix_ms() / 1000, &Envelopes)
            .is_err()
    );
    remote
        .revoke_peer_device_text(&pair.bob, pair.alice.account_id(), &pair.key, &notice)
        .unwrap();
    assert!(copies(&remote).is_empty());
    mobile.apply_device_revocation(&notice).unwrap();
    assert!(mobile.linked_contacts().is_err());
}

#[test]
fn device_sync_blocks_and_deletions_cancel_the_queued_copy() {
    let pair = saved_pair();
    let (mobile, remote) = pair.open();
    let (phone, peer) = (pair.phone(&mobile), pair.peer(&remote));
    let a = pair.alice.account_id().to_wbg0_string();
    let b = pair.bob.account_id().to_wbg0_string();
    exchange_text(&peer, &phone, "remove before handoff");
    let msg = remote
        .list_dm_messages(&a)
        .unwrap()
        .into_iter()
        .find(|row| row.body == "remove before handoff")
        .unwrap();
    remote
        .apply_tombstone(&msg.message_id, &b, unix_ms(), |_, _| None)
        .unwrap();
    assert!(copies(&remote).is_empty());
    exchange_text(&phone, &peer, "blocked copy");
    let owner = VaultDb::open_existing(pair.original.path(), b"fixture").unwrap();
    let wire = copies(&remote).pop().unwrap();
    owner.set_dm_blocked(&b, true).unwrap();
    owner.set_dm_blocked(&b, false).unwrap();
    assert!(
        owner
            .receive_device_sync(&pair.alice, &wire, unix_ms() / 1000, &Envelopes)
            .is_err()
    );
    remote.set_dm_blocked(&a, true).unwrap();
    assert!(copies(&remote).is_empty());
}

#[tokio::test]
async fn linked_tunnel_loopback_tcp_automatic_history_after_unlock() {
    use crate::{CreateAccountRequest, DaemonConfig, DaemonHandle, PassphraseRequest, device_feed};
    use std::os::unix::fs::DirBuilderExt;
    use wbg_vault::vault::device_link::{chat::Handoff, history::feed::Route};
    let original = tempdir().unwrap();
    let mobile = tempdir().unwrap();
    let target = mobile.path().join("device-link");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&target)
        .unwrap();
    let router = OverlayNode::bind_loopback(true).await.unwrap();
    let spec = router.peer_spec();
    let mut config = DaemonConfig::new(original.path());
    config.automatic_relay_discovery = false;
    let owner = DaemonHandle::spawn(config).await.unwrap();
    owner.overlay().connect_relay(&spec).await.unwrap();
    owner
        .core
        .create_account(CreateAccountRequest {
            alias: "Alice".into(),
            passphrase: "original fixture only".into(),
            home_domain: None,
        })
        .await
        .unwrap();
    let pins = Route {
        relay: router.hop_public_key(),
        owner: owner.overlay().hop_public_key(),
    };
    let (contact, device, account) = {
        let guard = owner.core.unlocked.lock().await;
        let alice = guard.as_ref().unwrap();
        let db = &alice.vault;
        let contact = conversation_with(db, &alice.identity, &IdentityKeyPair::generate().unwrap());
        let (phone, key) = linked(db, &alice.identity, &target);
        let now = unix_ms() / 1000;
        let request = phone.request_linked_catchup(None, now).unwrap();
        let first = db
            .share_linked_history(
                &alice.identity,
                &key,
                &request,
                (&contact, pins),
                now,
                |to, data| Envelopes.seal(to, data),
            )
            .unwrap();
        crate::device_history::import(&phone, &SealedEnvelope::from_wire_bytes(first).unwrap())
            .unwrap();
        drop(phone);
        let mut row = db
            .get_message(&format!("{contact}-first"))
            .unwrap()
            .unwrap();
        row.message_id = "after-first-page".into();
        row.body = "while the phone was offline".into();
        row.created_at_ms = 123;
        assert!(db.put_message(&row).unwrap());
        (contact, key, alice.identity.account_id().to_wbg0_string())
    };
    owner.core.lock_account().await;
    owner
        .core
        .unlock_account(PassphraseRequest {
            passphrase: "original fixture only".into(),
        })
        .await
        .unwrap();
    let dir = mobile.path().to_owned();
    tokio::time::timeout(
        Duration::from_secs(20),
        tokio::task::spawn_blocking(move || {
            let (_tx, rx) = tokio::sync::oneshot::channel();
            device_feed::run(&dir, b"separate fixture", &spec, true, rx, |_| {})
        }),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    let phone = VaultDb::open_existing(&target, b"separate fixture").unwrap();
    assert_eq!(
        phone
            .linked_history_for(Some(&contact))
            .unwrap()
            .messages
            .iter()
            .filter(|m| m.body == "while the phone was offline")
            .count(),
        1
    );
    drop(phone);
    // Hand off the same saved checkpoint from the terminal to the private
    // phone gateway. Fourteen full pages with 600 ms between them cannot
    // finish in a normal seven-second check, even on a loopback router.
    {
        let guard = owner.core.unlocked.lock().await;
        let db = &guard.as_ref().unwrap().vault;
        let mut row = db.get_message("after-first-page").unwrap().unwrap();
        for i in 0..14 {
            row.message_id = format!("phone-page-{i}");
            row.created_at_ms = 130 + i;
            row.body = format!("{i:02}{}", "\n".repeat(8190));
            assert!(db.put_message(&row).unwrap());
        }
        db.edit_message("after-first-page", &contact, "edited during catch-up", 140)
            .unwrap();
    }
    let mut config = DaemonConfig::new(mobile.path());
    config.mobile_media_controls = true;
    config.automatic_relay_discovery = false;
    let app = DaemonHandle::spawn(config).await.unwrap();
    let body = serde_json::to_vec(&serde_json::json!({
        "action":"sync_history","linked":true,"consent":true,"history_consent":true,
        "account":account,"device":hex::encode(device),"passphrase":"separate fixture",
        "contact":contact,"router":router.peer_spec()
    }))
    .unwrap();
    let mut extended: serde_json::Value = serde_json::from_slice(&body).unwrap();
    extended["extended_sync"] = serde_json::json!(true);
    let first = app
        .core
        .mobile_device_text(&serde_json::to_vec(&extended).unwrap())
        .await
        .unwrap();
    assert_eq!(first["sync"], "current");
    let rows = first["messages"].as_array().unwrap();
    assert_eq!(
        rows.iter()
            .filter(|r| r["body"].as_str().unwrap().len() == 8192)
            .count(),
        14
    );
    assert_eq!(
        rows.iter()
            .filter(|r| r["body"] == "edited during catch-up")
            .count(),
        1
    );
    assert!(
        rows.iter()
            .all(|r| r["body"] != "while the phone was offline")
    );
    {
        let guard = owner.core.unlocked.lock().await;
        guard
            .as_ref()
            .unwrap()
            .vault
            .apply_tombstone("phone-page-0", &contact, 141, |_, _| None)
            .unwrap();
    }
    let again = app.core.mobile_device_text(&body).await.unwrap();
    assert_eq!(again["sync"], "current");
    let current = again["messages"].as_array().unwrap();
    assert_eq!(current.len() + 1, rows.len());
    assert_eq!(
        current
            .iter()
            .filter(|r| r["body"].as_str().unwrap().len() == 8192)
            .count(),
        13
    );
    // A history-only refresh must never pull an unselected chat, even when
    // it is authorized on the same router. No contact has an inbox grant.
    let (second, skipped) = {
        let phone = VaultDb::open_existing(&target, b"separate fixture").unwrap();
        let guard = owner.core.unlocked.lock().await;
        let alice = guard.as_ref().unwrap();
        let db = &alice.vault;
        let peer = || conversation_with(db, &alice.identity, &IdentityKeyPair::generate().unwrap());
        let (second, skipped) = (peer(), peer());
        let now = unix_ms() / 1000;
        let code = phone.request_shared_histories(now).unwrap();
        let first = db
            .share_linked_histories(
                &alice.identity,
                &device,
                &code,
                (&[&second, &skipped], pins),
                now,
                |to, data| Envelopes.seal(to, data),
            )
            .unwrap();
        crate::device_history::import(&phone, &SealedEnvelope::from_wire_bytes(first).unwrap())
            .unwrap();
        for (n, id) in [&contact, &second, &skipped].into_iter().enumerate() {
            let mut row = db.get_message(&format!("{id}-first")).unwrap().unwrap();
            row.message_id = format!("selected-{n}");
            row.body = format!("new text {n}");
            row.created_at_ms = 150;
            assert!(db.put_message(&row).unwrap());
        }
        (second, skipped)
    };
    let mut batch: serde_json::Value = serde_json::from_slice(&body).unwrap();
    batch["additional"] = serde_json::json!([second]);
    batch["remember_router"] = serde_json::json!(true);
    let selected = serde_json::to_vec(&batch).unwrap();
    batch["router"] = serde_json::json!(RouteHop::new("127.0.0.1:48021", [47; 32]).to_peer_spec());
    assert!(
        app.core
            .mobile_device_text(&serde_json::to_vec(&batch).unwrap())
            .await
            .is_err()
    );
    let result = app.core.mobile_device_text(&selected).await.unwrap();
    assert_eq!(
        result["histories"],
        serde_json::json!([
            {"contact":contact,"sync":"current","history_router_saved":true},
            {"contact":second,"sync":"current","history_router_saved":true}
        ])
    );
    assert_eq!(result["contacts"].as_array().unwrap().len(), 2);
    assert!(result.get("messages").is_none());
    // No text changed. A single pull must still refresh the selected
    // label without importing or disclosing another authorized rename.
    let rename = |id: &str, name: &str| crate::types::ContactNameRequest {
        account_id: account.clone(),
        contact_id: id.to_owned(),
        expected: "Pilot".into(),
        name: name.to_owned(),
        reset: false,
    };
    let mut wrong_account = rename(&contact, "Wrong account");
    wrong_account.account_id = second.clone();
    assert!(
        owner
            .core
            .set_contact_display_name(wrong_account)
            .await
            .is_err()
    );
    for (id, alias) in [(&contact, "Updated pilot"), (&second, "Other pilot")] {
        let view = owner
            .core
            .set_contact_display_name(rename(id, alias))
            .await
            .unwrap();
        assert_eq!(view.alias, "Pilot");
        assert_eq!(view.display_name.as_deref(), Some(alias));
        assert!(view.verified);
    }
    assert!(
        owner
            .core
            .set_contact_display_name(rename(&contact, "Outdated"))
            .await
            .is_err()
    );
    let renamed = app.core.mobile_device_text(&body).await.unwrap();
    assert_eq!(renamed["sync"], "current");
    assert_eq!(
        renamed["contacts"],
        serde_json::json!([{"contact":contact,"alias":"Updated pilot","history_shared":true}])
    );
    assert_eq!(
        renamed["messages"].as_array().unwrap().len(),
        current.len() + 1
    );
    let resumed = app
        .core
        .resume_inboxes(br#"{"passphrase":"separate fixture"}"#, None)
        .await
        .unwrap();
    let hints = resumed["history_routers"].as_array().unwrap();
    assert_eq!(hints.len(), 2);
    let directory = resumed["contacts"].as_array().unwrap();
    for (id, alias) in [
        (&contact, "Updated pilot"),
        (&second, "Pilot"),
        (&skipped, "Pilot"),
    ] {
        assert!(
            directory
                .iter()
                .any(|item| item["contact"] == *id && item["alias"] == alias)
        );
    }
    for id in [&contact, &second] {
        assert!(
            hints
                .iter()
                .any(|h| h["contact"] == *id && h["router"] == router.peer_spec())
        );
    }
    assert!(resumed["inbox_routers"].as_array().unwrap().is_empty());
    let mut reset = rename(&contact, "");
    reset.expected = "Updated pilot".into();
    reset.reset = true;
    let view = owner.core.set_contact_display_name(reset).await.unwrap();
    assert_eq!(view.alias, "Pilot");
    assert!(view.display_name.is_none());
    let restored = app.core.mobile_device_text(&body).await.unwrap();
    assert_eq!(restored["contacts"][0]["alias"], "Pilot");
    assert_eq!(restored["messages"], renamed["messages"]);
    {
        let phone = VaultDb::open_existing(&target, b"separate fixture").unwrap();
        for (n, id) in [&contact, &second, &skipped].into_iter().enumerate() {
            let copy = phone.linked_history_for(Some(id)).unwrap();
            let updates: Vec<_> = copy
                .messages
                .iter()
                .filter(|m| m.body.starts_with("new text "))
                .collect();
            if n == 2 {
                assert!(updates.is_empty());
            } else {
                assert_eq!(updates.len(), 1);
                assert_eq!(updates[0].body, format!("new text {n}"));
            }
        }
    }
    // The first signed page is already current. A delayed change must
    // arrive in this same request, without waiting out the entire window.
    extended["wait_for_changes"] = serde_json::json!(true);
    let waiting = serde_json::to_vec(&extended).unwrap();
    let late = async {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let guard = owner.core.unlocked.lock().await;
        let db = &guard.as_ref().unwrap().vault;
        let mut row = db.get_message("selected-0").unwrap().unwrap();
        row.message_id = "late-copy".into();
        row.body = "late text".into();
        row.created_at_ms = 160;
        assert!(db.put_message(&row).unwrap());
    };
    let (received, ()) = tokio::time::timeout(Duration::from_secs(15), async {
        tokio::join!(app.core.mobile_device_text(&waiting), late)
    })
    .await
    .unwrap();
    let received = received.unwrap();
    assert_eq!(received["sync"], "current");
    let messages = received["messages"].as_array().unwrap();
    assert_eq!(messages.len(), current.len() + 2);
    assert_eq!(
        messages.iter().filter(|m| m["body"] == "late text").count(),
        1
    );
    // A successful write on a route is not a receipt. Check the owner's
    // actual review list for each contact, including the unselected one.
    let setup = serde_json::to_vec(&serde_json::json!({
        "action":"send_request_inbox","linked":true,"consent":true,"inbox_consent":true,
        "account":account,"device":hex::encode(device),"passphrase":"separate fixture",
        "contact":contact,"additional":[second],"router":router.peer_spec(),"inbox_duration":"one_day"
    })).unwrap();
    let sent = app.core.mobile_device_text(&setup).await.unwrap();
    let requests = sent["requests"].as_array().unwrap();
    assert_eq!(requests.len(), 2);
    assert!(sent.get("messages").is_none() && sent.get("code").is_none());
    for (row, id) in requests.iter().zip([&contact, &second]) {
        assert!(row["contact"] == *id && row["sent"] == true && row["expires_at"].is_u64());
        assert!(row.get("code").is_none());
    }
    // Repeat the same two requests through the mobile service. The desktop
    // must still have a single decision for each selected contact.
    let mut retry: serde_json::Value = serde_json::from_slice(&setup).unwrap();
    retry["reviewed_until"] = requests[0]["inbox"]["setup"]["approve_by"].clone();
    assert!(retry["reviewed_until"].is_u64());
    let resent = app
        .core
        .mobile_device_text(&serde_json::to_vec(&retry).unwrap())
        .await
        .unwrap();
    assert!(resent["requests"] == sent["requests"]);
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            {
                let guard = owner.core.unlocked.lock().await;
                let alice = guard.as_ref().unwrap();
                let review = |id: &str| {
                    alice
                        .vault
                        .review_inbox_requests(
                            &alice.identity,
                            AccountId::from_wbg0_string(id).unwrap(),
                            pins,
                            unix_ms() / 1000,
                            &Envelopes,
                        )
                        .unwrap()
                };
                assert!(review(&skipped).is_empty());
                if [&contact, &second].iter().all(|id| {
                    let rows = review(id);
                    rows.len() == 1
                        && rows[0].device == device
                        && rows[0].own_device
                        && !rows[0].renewal
                        && rows[0].duration == InboxDuration::OneDay
                }) {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    app.shutdown().await;
    owner.shutdown().await;
    router.shutdown();
}

#[tokio::test]
async fn linked_tunnel_loopback_tcp_group_renewal() {
    use crate::{CreateAccountRequest, DaemonConfig, DaemonHandle};
    use serde_json::json;
    use wbg_vault::vault::device_link::{
        chat::{Handoff, InboxProposal::Renewal},
        history::feed::Route,
    };
    let root = tempdir().unwrap();
    let relay = OverlayNode::bind_loopback(true).await.unwrap();
    let start = async |name: &str| {
        let mut config = DaemonConfig::new(root.path().join(name));
        config.automatic_relay_discovery = false;
        config.sync_interval = Duration::from_millis(250);
        let node = DaemonHandle::spawn(config).await.unwrap();
        node.overlay()
            .connect_relay(&relay.peer_spec())
            .await
            .unwrap();
        node.core
            .create_account(CreateAccountRequest {
                alias: name.into(),
                passphrase: "local fixture only".into(),
                home_domain: None,
            })
            .await
            .unwrap();
        node
    };
    let owner = start("original").await;
    let peer = start("accepting").await;
    let route = Route {
        relay: relay.hop_public_key(),
        owner: owner.overlay().hop_public_key(),
    };
    let mobile = root.path().join("phone");
    let target = mobile.join("device-link");
    std::fs::create_dir_all(&target).unwrap();
    let (account, key, first, second, draft_until) = {
        let left = owner.core.unlocked.lock().await;
        let right = peer.core.unlocked.lock().await;
        let (alice, bob) = (left.as_ref().unwrap(), right.as_ref().unwrap());
        let at = unix_ms() / 1000 - 10;
        let (phone, key) =
            crate::device_history::tests::linked_at(&alice.vault, &alice.identity, &target, at);
        let waiting = IdentityKeyPair::generate().unwrap();
        let dir = tempdir().unwrap();
        let offline = vault(dir.path(), &waiting);
        for contact in [(&offline, &waiting), (bob.vault.as_ref(), &bob.identity)] {
            ready_for_group_renewal(
                (&alice.vault, &alice.identity),
                contact,
                &phone,
                key,
                route.relay,
                at,
            );
        }
        let first = waiting.account_id().to_wbg0_string();
        let second = bob.account_id.to_wbg0_string();
        let code = phone.request_shared_histories(at).unwrap();
        let packet = alice
            .vault
            .share_linked_histories(
                &alice.identity,
                &key,
                &code,
                (&[&first, &second], route),
                at,
                |to, data| Envelopes.seal(to, data),
            )
            .unwrap();
        crate::device_history::import(&phone, &SealedEnvelope::from_wire_bytes(packet).unwrap())
            .unwrap();
        // A local queue review must match the selected contact's saved
        // history address, not a different chat using the same key.
        for (id, port) in [(&first, 48020), (&second, 48021)] {
            phone
                .remember_history_router(
                    id,
                    format!("127.0.0.1:{port}").parse().unwrap(),
                    route.relay,
                )
                .unwrap();
        }
        phone
            .device_text(
                Endpoint::Linked,
                bob.account_id,
                Action::Inbox(route.relay, Operation::Stage("keep offline")),
                at,
                &Envelopes,
            )
            .unwrap();
        (alice.account_id, key, first, second, at + 900)
    };
    let mut config = DaemonConfig::new(mobile);
    config.mobile_media_controls = true;
    config.automatic_relay_discovery = false;
    let app = DaemonHandle::spawn(config).await.unwrap();
    let mut review = json!({"action":"review_queue_inbox","linked":true,
        "account":account.to_wbg0_string(),"device":hex::encode(key),"passphrase":"separate fixture",
        "consent":true,"inbox_consent":true,"contact":second,"router":"","reviewed_until":draft_until});
    let page = app
        .core
        .mobile_device_text(&serde_json::to_vec(&review).unwrap())
        .await
        .unwrap();
    assert_eq!(page["inbox_until"], draft_until);
    assert_eq!(
        page["matching_history_router"],
        wbg_overlay::RouteHop::new("127.0.0.1:48021", route.relay).to_peer_spec()
    );
    assert_eq!(page["reviewed_replies"], json!(["keep offline"]));
    review["action"] = json!("remove_queued_inbox");
    review["queue_after"] = page["queue_after"].clone();
    review["remove_position"] = json!(0);
    let empty = app
        .core
        .mobile_device_text(&serde_json::to_vec(&review).unwrap())
        .await
        .unwrap();
    assert_eq!(empty["pending"], false);
    assert!(empty.get("matching_history_router").is_none());
    let mut body = json!({"action":"send_renewal_inbox","linked":true,
        "account":account.to_wbg0_string(),"device":hex::encode(key),"passphrase":"separate fixture",
        "consent":true,"inbox_consent":true,"contact":first,"additional":[second],
        "router":relay.peer_spec(),"inbox_duration":"one_day"});
    let sent = app
        .core
        .mobile_device_text(&serde_json::to_vec(&body).unwrap())
        .await
        .unwrap();
    let rows = sent["requests"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert!(
        rows.iter()
            .all(|row| row["sent"] == true && row.get("code").is_none())
    );
    // Both requests must reach the owner. Only the second gets approval.
    for row in rows {
        assert_eq!(
            row["setup"]["approve_by"].as_u64().unwrap() + 85500,
            row["expires_at"]
        );
    }
    let mut repeat = body.clone();
    repeat["reviewed_until"] = rows[0]["setup"]["approve_by"].clone();
    let retried = app
        .core
        .mobile_device_text(&serde_json::to_vec(&repeat).unwrap())
        .await
        .unwrap();
    assert!(retried["requests"] == sent["requests"]);
    let generic =
        json!({"action":"resume","include_contacts":true,"passphrase":"separate fixture"});
    let directory = app
        .core
        .device_link(serde_json::from_value(generic).unwrap(), None)
        .await
        .unwrap();
    assert_eq!(directory["renewals"].as_array().unwrap().len(), 2);
    assert!(directory.get("confirmation_groups").is_none());
    let private = app
        .core
        .resume_inboxes(br#"{"passphrase":"separate fixture"}"#, None)
        .await
        .unwrap();
    let mut selected = [&first, &second];
    selected.sort_unstable();
    assert_eq!(private["confirmation_groups"], json!([selected]));
    assert_eq!(private["renewals"], directory["renewals"]);
    let accepted = AccountId::from_wbg0_string(&second).unwrap();
    let ids = [AccountId::from_wbg0_string(&first).unwrap(), accepted];
    let grant = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            {
                let guard = owner.core.unlocked.lock().await;
                let alice = guard.as_ref().unwrap();
                let now = unix_ms() / 1000;
                if ids.iter().all(|id| {
                    let reviews = alice
                        .vault
                        .review_inbox_requests(&alice.identity, *id, route, now, &Envelopes)
                        .unwrap();
                    reviews.len() == 1 && reviews[0].renewal && reviews[0].device == key
                }) {
                    break alice
                        .vault
                        .approve_received_proposal(
                            &alice.identity,
                            &key,
                            accepted,
                            (route, InboxDuration::OneDay, Renewal, None),
                            now,
                            &Envelopes,
                        )
                        .unwrap();
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    owner.core.lock_account().await;
    {
        let guard = peer.core.unlocked.lock().await;
        let bob = guard.as_ref().unwrap();
        bob.vault
            .device_text(
                Endpoint::Peer(&bob.identity, key),
                account,
                Action::DeliverInbox(&grant, route.relay, InboxDuration::OneDay),
                unix_ms() / 1000,
                &Envelopes,
            )
            .unwrap();
    }
    body["action"] = json!("fetch_inbox");
    body["receive_after_renewal"] = json!(true);
    body["remember_router"] = json!(true);
    body.as_object_mut().unwrap().remove("inbox_duration");
    let fetch = async |body: &serde_json::Value| {
        app.core
            .mobile_device_text(&serde_json::to_vec(body).unwrap())
            .await
    };
    let mut wrong = body.clone();
    wrong["router"] = json!(RouteHop::new("127.0.0.1:9", [42; 32]).to_peer_spec());
    assert!(fetch(&wrong).await.is_err());
    let result = fetch(&body).await.unwrap();
    assert_eq!(
        result["confirmations"],
        json!([
            {"contact":first,"accepted":false},
            {"contact":second,"accepted":true,"inbox":{"state":"ready","expires_at":rows[1]["expires_at"]},
             "received":0,"router_saved_until":rows[1]["expires_at"],"shared_route":true}
        ])
    );
    assert!(result.get("messages").is_none());
    let resumed = app
        .core
        .resume_inboxes(br#"{"passphrase":"separate fixture"}"#, None)
        .await
        .unwrap();
    assert_eq!(resumed["renewals"].as_array().unwrap().len(), 1);
    assert_eq!(resumed["renewals"][0]["contact"], first);
    assert!(resumed.get("confirmation_groups").is_none());
    assert_eq!(resumed["inbox_routers"].as_array().unwrap().len(), 1);
    assert_eq!(resumed["inbox_routers"][0]["contact"], second);
    assert_eq!(resumed["inbox_routers"][0]["shared_route"], true);
    app.shutdown().await;
    peer.shutdown().await;
    owner.shutdown().await;
    relay.shutdown();
}

#[tokio::test]
async fn linked_tunnel_loopback_tcp_account_return() {
    account_tunnels(Scenario::Saved).await;
}

#[tokio::test]
async fn linked_tunnel_loopback_tcp_revoke_during_chat() {
    account_tunnels(Scenario::Revoke).await;
}

#[tokio::test]
async fn linked_tunnel_loopback_tcp_regular_dm_with_original_locked() {
    account_tunnels(Scenario::Inbox).await;
}

#[tokio::test]
async fn linked_tunnel_loopback_tcp_phone_checks_and_replies() {
    account_tunnels(Scenario::Phone).await;
}

enum Scenario {
    Saved,
    Revoke,
    Inbox,
    Phone,
}

async fn account_tunnels(scenario: Scenario) {
    use crate::{CreateAccountRequest, DaemonConfig, DaemonHandle, PassphraseRequest};
    let dir = tempdir().unwrap();
    // Serve the route directory as well as forwarding tunnel traffic.
    let mut config = DaemonConfig::new(dir.path().join("relay"));
    config.relay_enabled = true;
    config.automatic_relay_discovery = false;
    let relay = DaemonHandle::spawn(config).await.unwrap();
    let router = RouteHop::from_peer_spec(&relay.peer_spec()).unwrap();
    let pin = router.hop_pk;
    let contact_router = router.to_peer_spec();
    let start = |name: &str| {
        let mut config = DaemonConfig::new(dir.path().join(name));
        config.mobile_media_controls = matches!(scenario, Scenario::Inbox);
        if name == "peer" && config.mobile_media_controls {
            let root = dir.path().join(name);
            std::fs::create_dir_all(&root).unwrap();
            crate::config::write_atomic_0600(
                &root.join(crate::config::NETWORK_PREFERENCES_FILENAME),
                br#"{"mode":"relay_only","strict":false}"#,
            )
            .unwrap();
            crate::config::save_connected_relay(&root, &contact_router).unwrap();
        }
        config.sync_interval = Duration::from_millis(250);
        config.automatic_relay_discovery = false;
        DaemonHandle::spawn(config)
    };
    let owner = start("original").await.unwrap();
    let peer = start("peer").await.unwrap();
    for (node, name) in [(&owner, "Alice"), (&peer, "Bob")] {
        node.overlay()
            .connect_relay(&relay.peer_spec())
            .await
            .unwrap();
        node.core
            .create_account(CreateAccountRequest {
                alias: name.into(),
                passphrase: "local fixture only".into(),
                home_domain: None,
            })
            .await
            .unwrap();
    }
    let mobile = tempdir().unwrap();
    let tablet_dir = tempdir().unwrap();
    let mut sibling = None;
    let now = unix_ms() / 1000;
    let (phone, key, a, b) = {
        let left = owner.core.unlocked.lock().await;
        let right = peer.core.unlocked.lock().await;
        let (alice, bob) = (left.as_ref().unwrap(), right.as_ref().unwrap());
        for (me, them) in [(alice, bob), (bob, alice)] {
            let id = conversation_with(&me.vault, &me.identity, &them.identity);
            let mut contact = me.vault.get_contact(&id).unwrap().unwrap();
            contact.route_blob = them.private_route.to_bytes().unwrap();
            me.vault.upsert_contact(&contact).unwrap();
        }
        crate::device_chat::tests::primary_pair(
            &alice.vault,
            &alice.identity,
            &bob.vault,
            &bob.identity,
        );
        let (phone, key) = if matches!(scenario, Scenario::Inbox | Scenario::Phone) {
            let path = if matches!(scenario, Scenario::Phone) {
                let path = mobile.path().join("device-link");
                std::fs::create_dir(&path).unwrap();
                path
            } else {
                mobile.path().to_owned()
            };
            if cfg!(target_os = "linux") && matches!(scenario, Scenario::Phone) {
                // Age only the fixture approvals. Both one-minute signals
                // have already stopped before live TCP delivery starts.
                let (phone, key) = crate::device_history::tests::linked_at(
                    &alice.vault,
                    &alice.identity,
                    &path,
                    now - 120,
                );
                let duration = InboxDuration::Preview;
                approve_contact_inbox(
                    (&alice.vault, &alice.identity),
                    (&bob.vault, &bob.identity),
                    &phone,
                    key,
                    pin,
                    duration,
                    now - 120,
                );
                let at = now - 90;
                let Outcome::Sealed(request) = phone
                    .device_text(
                        Endpoint::Linked,
                        bob.account_id,
                        Action::RenewInbox(pin, duration),
                        at,
                        &Envelopes,
                    )
                    .unwrap()
                else {
                    panic!()
                };
                let grant = alice
                    .vault
                    .authorize_inbox_text(
                        &alice.identity,
                        &key,
                        bob.account_id,
                        (&request, pin, duration),
                        at,
                        &Envelopes,
                    )
                    .unwrap();
                bob.vault
                    .device_text(
                        Endpoint::Peer(&bob.identity, key),
                        alice.account_id,
                        Action::DeliverInbox(&grant, pin, duration),
                        at,
                        &Envelopes,
                    )
                    .unwrap();
                assert!(bob.vault.due_inbox_texts(now * 1000).unwrap().is_empty());
                (phone, key)
            } else if matches!(scenario, Scenario::Inbox) {
                let (tablet, tablet_key) = linked(&alice.vault, &alice.identity, tablet_dir.path());
                let shared = InboxDuration::PreviewWithReplies;
                let enrolled = linked(&alice.vault, &alice.identity, &path);
                // Both authorizations must name the same device list.
                let at = unix_ms() / 1000;
                let request = tablet.request_linked_history(at).unwrap();
                let roster = crate::device_history::export(
                    &alice.vault,
                    &alice.identity,
                    &tablet_key,
                    &request,
                    &[],
                )
                .unwrap();
                crate::device_history::import(&tablet, &roster).unwrap();
                approve_contact_inbox(
                    (&alice.vault, &alice.identity),
                    (&bob.vault, &bob.identity),
                    &tablet,
                    tablet_key,
                    pin,
                    shared,
                    at,
                );
                sibling = Some(tablet);
                enrolled
            } else {
                opt_in(
                    &alice.vault,
                    &alice.identity,
                    &bob.vault,
                    &bob.identity,
                    &path,
                    pin,
                    InboxDuration::Preview,
                )
            }
        } else {
            let (phone, key) = linked(&alice.vault, &alice.identity, mobile.path());
            let Outcome::Sealed(request) = phone
                .device_text(
                    Endpoint::Linked,
                    bob.account_id,
                    Action::RequestSync(pin),
                    now,
                    &Envelopes,
                )
                .unwrap()
            else {
                panic!()
            };
            let grant = alice
                .vault
                .authorize_synced_text(
                    &alice.identity,
                    &key,
                    bob.account_id,
                    (&request, pin),
                    now,
                    &Envelopes,
                )
                .unwrap();
            bob.vault
                .device_text(
                    Endpoint::Peer(&bob.identity, key),
                    alice.account_id,
                    Action::AcceptSync(&grant, pin),
                    now,
                    &Envelopes,
                )
                .unwrap();
            (phone, key)
        };
        (phone, key, alice.account_id, bob.account_id)
    };
    if matches!(scenario, Scenario::Inbox) {
        // The Android owner and the contact independently authorize the
        // linked terminal. The owner locks before the first ordinary DM.
        let duration = InboxDuration::PreviewWithReplies;
        let Outcome::Sealed(request) = phone
            .device_text(
                Endpoint::Linked,
                b,
                Action::RequestInbox(pin, duration),
                unix_ms() / 1000,
                &Envelopes,
            )
            .unwrap()
        else {
            panic!("expected an encrypted inbox request")
        };
        let packet = SealedEnvelope::from_wire_bytes(request).unwrap();
        let body = serde_json::json!({
            "action":"approve_inbox", "linked":false, "consent":true, "inbox_consent":true,
            "account":a.to_wbg0_string(), "device":hex::encode(key), "contact":b.to_wbg0_string(),
            "passphrase":"local fixture only", "input":crate::device_chat::to_code(&packet).unwrap(),
            "router":router.to_peer_spec(), "inbox_duration":duration
        });
        assert_eq!(
            owner.core.mobile_device_text_mode().await,
            Some("phone_owner")
        );
        for (field, wrong) in [
            (
                "router",
                serde_json::json!(RouteHop::new("192.168.0.2:19410", pin).to_peer_spec()),
            ),
            ("passphrase", serde_json::json!("incorrect fixture")),
            ("inbox_duration", serde_json::json!("preview")),
            ("inbox_consent", serde_json::json!(false)),
            ("device", serde_json::json!(hex::encode([0; 32]))),
        ] {
            let mut rejected = body.clone();
            rejected[field] = wrong;
            assert!(
                owner
                    .core
                    .mobile_device_text(&serde_json::to_vec(&rejected).unwrap())
                    .await
                    .is_err()
            );
        }
        let result = owner
            .core
            .mobile_device_text(&serde_json::to_vec(&body).unwrap())
            .await
            .unwrap();
        let grant = crate::device_chat::from_code(result["code"].as_str().unwrap()).unwrap();
        // These are the owner's local authorizations, even before Bob accepts.
        // Neither review takes a router address or returns a sealed request.
        let mut review = serde_json::json!({
            "action":"review_approvals_inbox", "linked":false, "consent":true, "inbox_consent":true,
            "account":a.to_wbg0_string(), "device":hex::encode(key), "contact":"",
            "passphrase":"local fixture only"
        });
        for (field, wrong) in [
            ("passphrase", serde_json::json!("incorrect fixture")),
            ("account", serde_json::json!(b.to_wbg0_string())),
            ("device", serde_json::json!(hex::encode([0; 32]))),
            ("router", serde_json::json!(router.to_peer_spec())),
        ] {
            let mut rejected = review.clone();
            rejected[field] = wrong;
            assert!(
                owner
                    .core
                    .mobile_device_text(&serde_json::to_vec(&rejected).unwrap())
                    .await
                    .is_err()
            );
        }
        let by_device = owner
            .core
            .mobile_device_text(&serde_json::to_vec(&review).unwrap())
            .await
            .unwrap();
        assert_eq!(by_device["device"], hex::encode(key));
        assert_eq!(by_device["approvals"].as_array().unwrap().len(), 1);
        let permission = &by_device["approvals"][0];
        assert_eq!(permission["contact"], b.to_wbg0_string());
        assert!(permission["expires_at"].is_number());
        assert_eq!(permission["reply_sharing_until"], permission["expires_at"]);
        assert!(by_device.get("code").is_none());
        review["action"] = serde_json::json!("review_chat_approvals_inbox");
        review["contact"] = serde_json::json!(b.to_wbg0_string());
        review["device"] = serde_json::json!("");
        review["history_consent"] = serde_json::json!(true);
        let by_chat = owner
            .core
            .mobile_device_text(&serde_json::to_vec(&review).unwrap())
            .await
            .unwrap();
        let devices = by_chat["devices"].as_array().unwrap();
        assert_eq!(devices.len(), 2);
        let reviewed = devices
            .iter()
            .find(|item| item["device"] == by_device["device"])
            .unwrap();
        assert_eq!(&reviewed["approval"], permission);
        assert_eq!(reviewed["history"]["shared"], false);
        assert!(by_chat.get("code").is_none());
        let mut accept = body.clone();
        accept["action"] = serde_json::json!("accept_inbox");
        accept["account"] = serde_json::json!(b.to_wbg0_string());
        accept["contact"] = serde_json::json!(a.to_wbg0_string());
        accept["input"] = serde_json::json!(crate::device_chat::to_code(&grant).unwrap());
        for (field, wrong) in [
            (
                "router",
                serde_json::json!(RouteHop::new("127.0.0.1:9", pin).to_peer_spec()),
            ),
            ("inbox_duration", serde_json::json!("preview")),
            ("inbox_consent", serde_json::json!(false)),
            ("device", serde_json::json!(hex::encode([0; 32]))),
            ("passphrase", serde_json::json!("wrong fixture")),
        ] {
            let mut rejected = accept.clone();
            rejected[field] = wrong;
            assert!(
                peer.core
                    .mobile_device_text(&serde_json::to_vec(&rejected).unwrap())
                    .await
                    .is_err()
            );
        }
        peer.core
            .mobile_device_text(&serde_json::to_vec(&accept).unwrap())
            .await
            .unwrap();
    }
    if matches!(scenario, Scenario::Revoke) {
        // The actual terminal holds the profile lease. No ordinary inbox
        // can receive the owner's withdrawal on behalf of this peer.
        peer.shutdown().await;
        let profile = dir.path().join("peer");
        let spec = relay.peer_spec();
        let (input, lines) = mpsc::channel(1);
        let (report, mut events) = mpsc::unbounded_channel();
        let terminal = tokio::task::spawn_blocking(move || {
            run(
                &profile,
                b"local fixture only",
                a,
                Some(key),
                Mode::Saved(&spec),
                lines,
                |event| match event {
                    Event::Connected => {
                        let _ = report.send("connected");
                    }
                    Event::Revoked => {
                        let _ = report.send("revoked");
                    }
                    _ => {}
                },
            )
        });
        tokio::time::timeout(Duration::from_secs(30), async {
            assert_eq!(events.recv().await, Some("connected"));
            let vault = {
                let guard = owner.core.unlocked.lock().await;
                let alice = guard.as_ref().unwrap();
                alice
                    .vault
                    .revoke_device_link(&alice.identity, &key)
                    .unwrap();
                std::sync::Arc::clone(&alice.vault)
            };
            assert_eq!(events.recv().await, Some("revoked"));
            terminal.await.unwrap().unwrap();
            while vault
                .list_outbox_entries()
                .unwrap()
                .iter()
                .any(|entry| entry.entry_id.starts_with("device-notice:"))
            {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("active contact missed a revocation or the original missed its receipt");
        drop(input);
        owner.shutdown().await;
        relay.shutdown().await;
        return;
    }
    owner.core.lock_account().await;
    if matches!(scenario, Scenario::Phone) {
        drop(phone);
        let mut config = DaemonConfig::new(mobile.path());
        config.mobile_media_controls = true;
        config.automatic_relay_discovery = false;
        let app = DaemonHandle::spawn(config.clone()).await.unwrap();
        let body = |action: &str, input: &str| {
            serde_json::to_vec(&serde_json::json!({
            "action":action,"linked":true,"device":hex::encode(key),"consent":true,"inbox_consent":true,
            "account":a.to_wbg0_string(),"contact":b.to_wbg0_string(),"passphrase":"separate fixture",
            "router":if action=="forget_router_inbox" {String::new()} else {router.to_peer_spec()},
            "input":input,"remember_router":matches!(action, "check_inbox" | "reply_inbox"),
        })).unwrap()
        };
        #[cfg(target_os = "linux")]
        {
            let generation = *peer.core.subscribe_vault_locks().borrow();
            let retry = serde_json::to_vec(&serde_json::json!({
                "action":"retry_confirmation_inbox","linked":false,"device":hex::encode(key),
                "account":b.to_wbg0_string(),"contact":a.to_wbg0_string(),"router":router.to_peer_spec(),
                "consent":true,"inbox_consent":true,"passphrase":"local fixture only"
            }))
            .unwrap();
            let queued = peer.core.desktop_inbox(&retry, generation).await.unwrap();
            assert!(queued["setup_until"].as_u64().unwrap() > unix_ms() / 1000);
            let confirmation = app
                .core
                .mobile_device_text(&body("fetch_inbox", ""))
                .await
                .unwrap();
            assert_eq!(confirmation["accepted"], true);
            assert_eq!(confirmation["inbox"]["expires_at"], now - 90 + 900);
        }
        let opening = app
            .core
            .mobile_device_text(&body("check_inbox", ""))
            .await
            .unwrap();
        assert_eq!(opening["can_reply"], true);
        assert!(opening["router_saved_until"].is_u64());
        assert_eq!(opening["shared_route"], false);
        let directory = app
            .core
            .resume_inboxes(br#"{"passphrase":"separate fixture"}"#, None)
            .await
            .unwrap();
        assert_eq!(directory["inbox_routers"][0]["contact"], b.to_wbg0_string());
        assert_eq!(
            directory["inbox_routers"][0]["router"],
            router.to_peer_spec()
        );
        let ordinary = serde_json::from_value(serde_json::json!({"action":"resume","passphrase":"separate fixture","include_contacts":true})).unwrap();
        assert!(
            app.core
                .device_link(ordinary, None)
                .await
                .unwrap()
                .get("inbox_routers")
                .is_none()
        );
        assert_eq!(opening["messages"], serde_json::json!([]));
        assert_eq!(opening["received"], 0);
        assert_eq!(opening["delivered"], false);
        let forgotten = app
            .core
            .mobile_device_text(&body("forget_router_inbox", ""))
            .await
            .unwrap();
        assert_eq!(forgotten["router_forgotten"], true);
        // A receipt should finish the send before the seven-second check
        // deadline, even though the original account is still locked.
        let started = tokio::time::timeout(
            Duration::from_secs(6),
            app.core
                .mobile_device_text(&body("reply_inbox", "started on phone")),
        )
        .await
        .expect("confirmed reply waited for the inbox deadline")
        .unwrap();
        assert_eq!(started["delivered"], true);
        assert_eq!(started["router_saved_until"], opening["expires_at"]);
        assert_eq!(started["shared_route"], false);
        assert_eq!(started["pending"], false);
        assert_eq!(started["messages"][0]["body"], "started on phone");
        assert_eq!(started["contacts"].as_array().unwrap().len(), 1);
        assert_eq!(started["contacts"][0]["contact"], b.to_wbg0_string());
        assert!(started["contacts"][0].get("history_shared").is_none());
        // Work from an active grant without supplying an address. A stale
        // deadline or queue revision must not affect the current draft.
        let local = |action, input| {
            let mut req: serde_json::Value = serde_json::from_slice(&body(action, input)).unwrap();
            req["router"] = serde_json::json!("");
            req["reviewed_until"] = opening["expires_at"].clone();
            req
        };
        let mut stale = local("stage_inbox", "wrong grant");
        stale["reviewed_until"] = serde_json::json!(opening["expires_at"].as_u64().unwrap() + 1);
        assert!(
            app.core
                .mobile_device_text(&serde_json::to_vec(&stale).unwrap())
                .await
                .is_err()
        );
        let save = serde_json::to_vec(&local("stage_inbox", "original draft")).unwrap();
        let draft = app.core.mobile_device_text(&save).await.unwrap();
        assert_eq!(draft["first_unsent"], true);
        assert!(app.core.mobile_device_text(&save).await.is_err());
        let show = serde_json::to_vec(&local("review_queue_inbox", "")).unwrap();
        let review = app.core.mobile_device_text(&show).await.unwrap();
        assert_eq!(
            review["reviewed_replies"],
            serde_json::json!(["original draft"])
        );
        let mut edit = local("edit_queued_inbox", "hold this draft");
        edit["edit_position"] = serde_json::json!(0);
        edit["queue_after"] = review["queue_after"].clone();
        let edit = serde_json::to_vec(&edit).unwrap();
        let draft = app.core.mobile_device_text(&edit).await.unwrap();
        assert_eq!(
            draft["reviewed_replies"],
            serde_json::json!(["hold this draft"])
        );
        assert!(app.core.mobile_device_text(&edit).await.is_err());
        let mut append = local("queue_inbox", "another draft");
        append["queue_after"] = draft["queue_after"].clone();
        let pair = app
            .core
            .mobile_device_text(&serde_json::to_vec(&append).unwrap())
            .await
            .unwrap();
        assert_eq!(pair["reply_count"], 2);
        assert_eq!(pair["messages"], serde_json::json!([]));
        assert!(pair.get("contacts").is_none());
        let mut remove = local("remove_queued_inbox", "");
        remove["remove_position"] = serde_json::json!(1);
        remove["queue_after"] = pair["queue_after"].clone();
        let draft = app
            .core
            .mobile_device_text(&serde_json::to_vec(&remove).unwrap())
            .await
            .unwrap();
        assert_eq!(
            draft["reviewed_replies"],
            serde_json::json!(["hold this draft"])
        );
        // The contact sends after a normal check would have stopped.
        // Keep the original locked and never release the phone's draft.
        let mut wait: serde_json::Value =
            serde_json::from_slice(&body("receive_inbox", "")).unwrap();
        wait["wait_for_text"] = serde_json::json!(true);
        // A live router with a different key is a hard failure, even
        // though the request still contains the approved pin.
        let wrong = OverlayNode::bind_loopback(true).await.unwrap();
        let pinned = |addr| RouteHop::new(addr, pin).to_peer_spec();
        wait["router"] = serde_json::json!(pinned(wrong.listen_addr_string()));
        let rejected = tokio::time::timeout(
            Duration::from_secs(3),
            app.core
                .mobile_device_text(&serde_json::to_vec(&wait).unwrap()),
        )
        .await
        .expect("wait retried a different router key");
        wrong.shutdown();
        assert!(matches!(
            rejected,
            Err(DaemonError::Overlay(
                OverlayError::BootstrapVerificationFailed
            ))
        ));
        // Interrupt the first handshake. The next attempt on that same
        // loopback address reaches the real pinned router.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        wait["router"] = serde_json::json!(pinned(listener.local_addr().unwrap().to_string()));
        let wait = serde_json::to_vec(&wait).unwrap();
        let reconnect = async {
            drop(listener.accept().await.unwrap());
            let (mut phone, _) = listener.accept().await.unwrap();
            let mut upstream = tokio::net::TcpStream::connect(&router.addr).await.unwrap();
            let _ = tokio::io::copy_bidirectional(&mut phone, &mut upstream).await;
        };
        let late = async {
            tokio::time::sleep(Duration::from_secs(9)).await;
            let request = serde_json::from_value(serde_json::json!({"body":"first"})).unwrap();
            peer.core
                .send_dm(&a.to_wbg0_string(), request)
                .await
                .unwrap();
        };
        let (first, (), ()) = tokio::time::timeout(Duration::from_secs(25), async {
            tokio::join!(app.core.mobile_device_text(&wait), late, reconnect)
        })
        .await
        .expect("wait did not reconnect and finish after the burst");
        let first = first.unwrap();
        assert!(first.get("wait_interrupted").is_none());
        assert_eq!(first["received"], 1);
        assert_eq!(first["messages"][1]["body"], "first");
        assert_eq!(first["first_unsent"], true);
        assert_eq!(first["pending"], true);
        assert!(first["queue_after"] == draft["queue_after"]);
        let mut discard = local("remove_queued_inbox", "");
        discard["remove_position"] = serde_json::json!(0);
        discard["queue_after"] = draft["queue_after"].clone();
        let removed = app
            .core
            .mobile_device_text(&serde_json::to_vec(&discard).unwrap())
            .await
            .unwrap();
        assert_eq!(removed["can_reply"], true);
        // A silent router never completes the handshake. Only the approved
        // key may queue a reply, and a second submit cannot replace it.
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let offline = |key| {
            let mut request: serde_json::Value =
                serde_json::from_slice(&body("reply_inbox", "return")).unwrap();
            let hop = RouteHop::new(silent.local_addr().unwrap().to_string(), key);
            request["router"] = serde_json::json!(hop.to_peer_spec());
            request["wait_after_reply"] = serde_json::json!(true);
            serde_json::to_vec(&request).unwrap()
        };
        assert!(
            app.core
                .mobile_device_text(&offline([47; 32]))
                .await
                .is_err()
        );
        let saved = tokio::time::timeout(
            Duration::from_secs(12),
            app.core.mobile_device_text(&offline(pin)),
        )
        .await
        .expect("a missing receipt must not extend the send")
        .unwrap();
        assert_eq!(saved["queued_offline"], true);
        // Reopening below must still return the actual router, never the
        // silent address tried with the same key.
        assert!(saved.get("router_saved_until").is_none());
        assert!(saved.get("shared_route").is_none());
        assert_eq!(saved["pending"], true);
        assert_eq!(saved["delivered"], false);
        assert_eq!(saved["can_reply"], false);
        assert_eq!(saved["messages"].as_array().unwrap().len(), 2);
        assert_eq!(saved["reply_count"], 1);
        let mut append: serde_json::Value =
            serde_json::from_slice(&body("queue_inbox", "one more")).unwrap();
        append["queue_after"] = saved["queue_after"].clone();
        let append = serde_json::to_vec(&append).unwrap();
        let queued = app.core.mobile_device_text(&append).await.unwrap();
        assert_eq!(queued["queued_locally"], true);
        assert_eq!(queued["reply_count"], 2);
        assert_eq!(queued["messages"].as_array().unwrap().len(), 2);
        assert!(app.core.mobile_device_text(&append).await.is_err());
        let mut last: serde_json::Value =
            serde_json::from_slice(&body("queue_inbox", "original draft")).unwrap();
        last["queue_after"] = queued["queue_after"].clone();
        let staged = app
            .core
            .mobile_device_text(&serde_json::to_vec(&last).unwrap())
            .await
            .unwrap();
        let mut edit: serde_json::Value =
            serde_json::from_slice(&body("edit_queued_inbox", "last")).unwrap();
        edit["queue_after"] = staged["queue_after"].clone();
        edit["edit_position"] = serde_json::json!(2);
        let edit = serde_json::to_vec(&edit).unwrap();
        let saved_edit = app.core.mobile_device_text(&edit).await.unwrap();
        assert_eq!(saved_edit["edited"], true);
        assert_eq!(
            saved_edit["reviewed_replies"],
            serde_json::json!(["return", "one more", "last"])
        );
        assert!(saved_edit.get("messages").is_none());
        assert_ne!(staged["queue_after"], saved_edit["queue_after"]);
        assert!(
            app.core
                .mobile_device_text(&body("reply_inbox", "replacement"))
                .await
                .is_err()
        );
        app.shutdown().await;
        drop(silent);

        let app = DaemonHandle::spawn(config).await.unwrap();
        let resumed = app
            .core
            .resume_inboxes(br#"{"passphrase":"separate fixture"}"#, None)
            .await
            .unwrap();
        let pending = resumed["pending_replies"].as_array().unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0]["contact"], b.to_wbg0_string());
        assert!(pending[0].get("body").is_none());
        assert!(pending[0].get("reviewed_replies").is_none());
        assert!(app.core.mobile_device_text(&edit).await.is_err());
        let review = app
            .core
            .mobile_device_text(&body("review_queue_inbox", ""))
            .await
            .unwrap();
        assert_eq!(
            review["reviewed_replies"],
            serde_json::json!(["return", "one more", "last"])
        );
        assert!(review.get("messages").is_none());
        let reviewed_send = |queue: &serde_json::Value| {
            let mut check: serde_json::Value =
                serde_json::from_slice(&body("check_inbox", "")).unwrap();
            check["remember_router"] = serde_json::json!(false);
            check["queue_after"] = queue["queue_after"].clone();
            check["wait_after_reply"] = serde_json::json!(true);
            serde_json::to_vec(&check).unwrap()
        };
        // Editing without changing the count invalidates the old review.
        let stale = reviewed_send(&staged);
        assert!(app.core.mobile_device_text(&stale).await.is_err());
        let mut remove: serde_json::Value =
            serde_json::from_slice(&body("remove_queued_inbox", "")).unwrap();
        remove["queue_after"] = review["queue_after"].clone();
        remove["remove_position"] = serde_json::json!(1);
        let remove = serde_json::to_vec(&remove).unwrap();
        let remaining = app.core.mobile_device_text(&remove).await.unwrap();
        assert_eq!(remaining["removed"], true);
        assert_eq!(
            remaining["reviewed_replies"],
            serde_json::json!(["return", "last"])
        );
        assert!(app.core.mobile_device_text(&remove).await.is_err());
        assert_eq!(resumed["inbox_routers"][0]["router"], router.to_peer_spec());
        // Removing a follow-up also invalidates approval for the sealed head.
        let stale = reviewed_send(&review);
        assert!(app.core.mobile_device_text(&stale).await.is_err());
        // Even a sealed retry from an earlier connection stays put.
        let held = app
            .core
            .mobile_device_text(&body("receive_inbox", ""))
            .await
            .unwrap();
        assert_eq!(held["pending"], true);
        assert_eq!(held["delivered"], false);
        assert!(held["queue_after"] == remaining["queue_after"]);
        assert!(
            !peer
                .core
                .unlocked
                .lock()
                .await
                .as_ref()
                .unwrap()
                .vault
                .list_dm_messages(&a.to_wbg0_string())
                .unwrap()
                .iter()
                .any(|row| matches!(row.body.as_str(), "return" | "last" | "hold this draft"))
        );
        // The reviewed retry must finish both sends before switching to
        // receive only. Answer after the ordinary check would have ended.
        let answer_after_delay = async |body: &'static str| {
            tokio::time::sleep(Duration::from_secs(9)).await;
            let request = serde_json::from_value(serde_json::json!({"body":body})).unwrap();
            peer.core
                .send_dm(&a.to_wbg0_string(), request)
                .await
                .unwrap();
        };
        let reviewed = reviewed_send(&remaining);
        let (reply, ()) = tokio::join!(
            tokio::time::timeout(
                Duration::from_secs(25),
                app.core.mobile_device_text(&reviewed)
            ),
            answer_after_delay("queue answer")
        );
        let reply = reply
            .expect("did not finish after the queue answer")
            .unwrap();
        assert_eq!(reply["received"], 1);
        assert_eq!(reply["messages"][4]["body"], "queue answer");
        assert_eq!(reply["delivered"], true);
        assert_eq!(reply["confirmed_replies"], 2);
        assert_eq!(reply["pending"], false);
        assert!(reply.get("router_saved_until").is_none());
        assert!(app.core.mobile_device_text(&reviewed).await.is_err());
        assert_eq!(reply["messages"][2]["body"], "return");
        assert_eq!(reply["messages"][3]["body"], "last");
        assert!(reply.get("queue_after").is_none());
        // One consent covers this send and a bounded listen on the same
        // tunnel. The contact answers after the ordinary send window.
        let mut follow: serde_json::Value =
            serde_json::from_slice(&body("reply_inbox", "one question")).unwrap();
        follow["wait_after_reply"] = serde_json::json!(true);
        let follow = serde_json::to_vec(&follow).unwrap();
        let (result, ()) = tokio::join!(
            tokio::time::timeout(
                Duration::from_secs(25),
                app.core.mobile_device_text(&follow)
            ),
            answer_after_delay("late answer")
        );
        let result = result.expect("did not finish after the answer").unwrap();
        assert_eq!(result["delivered"], true);
        assert_eq!(result["pending"], false);
        assert_eq!(result["received"], 1);
        assert_eq!(result["messages"].as_array().unwrap().len(), 7);
        assert_eq!(result["messages"][5]["body"], "one question");
        assert_eq!(result["messages"][6]["body"], "late answer");
        app.shutdown().await;
    } else if matches!(scenario, Scenario::Inbox) {
        // Queue a burst before the linked device connects. The original
        // stays locked until the whole burst and the reply are committed.
        for body in ["first", "second", "third"] {
            let request = serde_json::from_value(serde_json::json!({"body":body})).unwrap();
            peer.core
                .send_dm(&a.to_wbg0_string(), request)
                .await
                .unwrap();
        }
        let linked = Live {
            inbox: true,
            save: true,
            dir: mobile.path(),
            db: &phone,
            contact: b,
            endpoint: Endpoint::Linked,
            relay: router,
        };
        let secret = *linked.step(Operation::Poll).unwrap().tunnel_secret;
        let node = OverlayNode::bind(node_config(secret, &linked.relay))
            .await
            .unwrap();
        let (input, lines) = mpsc::channel(1);
        let (report, mut events) = mpsc::unbounded_channel();
        let terminal = linked.exchange(&node, SessionInput::Terminal(lines), |event| {
            let state = match event {
                Event::Connected => "ready",
                Event::Incoming("first") => "first",
                Event::Incoming("second") => "second",
                Event::Incoming("third") => "third",
                Event::Delivered => "delivered",
                Event::Queued | Event::InboxReady => return,
                _ => panic!("unexpected terminal event"),
            };
            report.send(state).unwrap();
        });
        let regular = async {
            assert_eq!(events.recv().await, Some("ready"));
            for expected in ["first", "second", "third"] {
                assert_eq!(events.recv().await, Some(expected));
            }
            input.send(Zeroizing::new("return".into())).await.unwrap();
            assert_eq!(events.recv().await, Some("delivered"));
            drop(input);
        };
        tokio::time::timeout(Duration::from_secs(20), async {
            let (result, ()) = tokio::join!(terminal, regular);
            result.unwrap();
        })
        .await
        .expect("regular inbox did not complete the exchange");
        node.shutdown();
        // Connect the tablet only after the phone has disconnected. The
        // contact still has no receipt from the locked original desktop.
        let tablet = sibling.take().unwrap();
        let check = ForegroundInbox::new(tablet_dir.path(), &tablet, b, linked.relay.clone())
            .receive_only(false)
            .await
            .unwrap();
        assert_eq!(check.received, 3);
        assert_eq!(check.linked_replies, 1);
        assert!(!check.delivered);
        let id = b.to_wbg0_string();
        let saved = tablet.linked_history_for(Some(&id)).unwrap();
        assert_eq!(saved.messages.len(), 4);
        assert_eq!(
            saved
                .messages
                .iter()
                .filter(|row| row.outgoing && row.body == "return")
                .count(),
            1
        );
        assert_eq!(tablet.linked_unopened_counts().unwrap().get(&id), Some(&3));
    } else {
        let right = peer.core.unlocked.lock().await;
        let bob = right.as_ref().unwrap();
        let linked = Live {
            inbox: false,
            dir: mobile.path(),
            db: &phone,
            contact: b,
            endpoint: Endpoint::Linked,
            relay: router.clone(),
            save: true,
        };
        let regular = Live {
            inbox: false,
            dir: dir.path(),
            db: &bob.vault,
            contact: a,
            endpoint: Endpoint::Peer(&bob.identity, key),
            relay: router,
            save: true,
        };
        exchange_text(&regular, &linked, "first");
        exchange_text(&linked, &regular, "return");
        let copies: Vec<_> = bob
            .vault
            .list_outbox_entries()
            .unwrap()
            .into_iter()
            .filter(|e| e.entry_id.starts_with("device-sync:"))
            .collect();
        assert_eq!(copies.len(), 2);
        // Neither copy can come due on a normal tick during this test.
        for entry in copies {
            bob.vault
                .mark_outbox_attempt(&entry.entry_id, unix_ms() + 120_000)
                .unwrap()
                .unwrap();
        }
    }
    owner
        .core
        .unlock_account(PassphraseRequest {
            passphrase: "local fixture only".into(),
        })
        .await
        .unwrap();
    let peer = if matches!(scenario, Scenario::Saved) {
        peer.shutdown().await;
        let restarted = start("peer").await.unwrap();
        restarted
            .overlay()
            .connect_relay(&relay.peer_spec())
            .await
            .unwrap();
        restarted
            .core
            .unlock_account(PassphraseRequest {
                passphrase: "local fixture only".into(),
            })
            .await
            .unwrap();
        restarted
    } else {
        peer
    };
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let pending = peer
                .core
                .unlocked
                .lock()
                .await
                .as_ref()
                .unwrap()
                .vault
                .list_outbox_entries()
                .unwrap()
                .iter()
                .any(|row| {
                    row.entry_id.starts_with("device-sync:")
                        || (matches!(scenario, Scenario::Inbox | Scenario::Phone)
                            && row.entry_id.starts_with("dm:"))
                });
            if !pending {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("missing durable account receipts");
    let rows = owner
        .core
        .unlocked
        .lock()
        .await
        .as_ref()
        .unwrap()
        .vault
        .list_dm_messages(&b.to_wbg0_string())
        .unwrap();
    assert_eq!(
        rows.iter()
            .filter(|r| r.body == "first" && r.sender_id == b.to_wbg0_string())
            .count(),
        1
    );
    assert_eq!(
        rows.iter()
            .filter(|r| r.body == "return" && r.sender_id == a.to_wbg0_string())
            .count(),
        1
    );
    if matches!(scenario, Scenario::Inbox) {
        for body in ["second", "third"] {
            assert_eq!(
                rows.iter()
                    .filter(|r| r.body == body && r.sender_id == b.to_wbg0_string())
                    .count(),
                1
            );
        }
    }
    if matches!(scenario, Scenario::Phone) {
        for (text, sender) in [("queue answer", b), ("one question", a), ("late answer", b)] {
            assert_eq!(
                rows.iter()
                    .filter(|r| r.body == text && r.sender_id == sender.to_wbg0_string())
                    .count(),
                1
            );
        }
        assert!(!rows.iter().any(|r| matches!(
            r.body.as_str(),
            "one more" | "original draft" | "hold this draft"
        )));
        assert_eq!(
            rows.iter()
                .filter(|r| r.body == "last" && r.sender_id == a.to_wbg0_string())
                .count(),
            1
        );
        assert_eq!(
            rows.iter()
                .filter(|r| r.body == "started on phone" && r.sender_id == a.to_wbg0_string())
                .count(),
            1
        );
    }
    // The peer is locked when the owner revokes. The durable queue must
    // survive failed delivery and clear only after the peer commits the ban.
    peer.core.lock_account().await;
    let original = {
        let guard = owner.core.unlocked.lock().await;
        let alice = guard.as_ref().unwrap();
        alice
            .vault
            .revoke_device_link(&alice.identity, &key)
            .unwrap();
        if matches!(scenario, Scenario::Saved) {
            // Hold the notice beyond the timeout before any send can reach
            // the locked peer. A fresh directory route should release it.
            alice
                .vault
                .prepare_device_notices(&alice.identity, unix_ms(), &Envelopes)
                .unwrap();
            let notice = alice
                .vault
                .list_outbox_entries()
                .unwrap()
                .into_iter()
                .find(|row| row.entry_id.starts_with("device-notice:"))
                .unwrap();
            alice
                .vault
                .mark_outbox_attempt(&notice.entry_id, unix_ms() + 120_000)
                .unwrap()
                .unwrap();
        }
        std::sync::Arc::clone(&alice.vault)
    };
    let pending_notice = || {
        original
            .list_outbox_entries()
            .unwrap()
            .iter()
            .any(|row| row.entry_id.starts_with("device-notice:") && row.attempts > 0)
    };
    tokio::time::timeout(Duration::from_secs(15), async {
        while !pending_notice() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        peer.core
            .unlock_account(PassphraseRequest {
                passphrase: "local fixture only".into(),
            })
            .await
            .unwrap();
        if matches!(scenario, Scenario::Saved) {
            peer.core
                .publish_verified_dm_routes(Some(&a.to_wbg0_string()))
                .await
                .unwrap();
            let route = owner
                .core
                .refresh_verified_dm_route(&b.to_wbg0_string())
                .await
                .unwrap();
            assert_eq!(route.hops[0].hop_pk, pin);
        }
        while pending_notice() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("missing device revocation or receipt");
    {
        let guard = peer.core.unlocked.lock().await;
        let bob = guard.as_ref().unwrap();
        assert!(
            bob.vault
                .device_text(
                    Endpoint::Peer(&bob.identity, key),
                    a,
                    Action::Show,
                    unix_ms() / 1000,
                    &Envelopes,
                )
                .is_err()
        );
    }
    owner.shutdown().await;
    peer.shutdown().await;
    relay.shutdown().await;
}

#[tokio::test]
async fn linked_tunnel_loopback_tcp() {
    let router = OverlayNode::bind_loopback(true).await.unwrap();
    let pair = Pair::new(RouteHop::from_peer_spec(&router.peer_spec()).unwrap());
    let (mobile, remote) = pair.open();
    let (phone, peer) = (pair.phone(&mobile), pair.peer(&remote));
    let bind = |session: &Live<'_>| {
        node_config(
            *session.step(Operation::Poll).unwrap().tunnel_secret,
            &session.relay,
        )
    };
    let left = OverlayNode::bind(bind(&phone)).await.unwrap();
    let right = OverlayNode::bind(bind(&peer)).await.unwrap();
    let (left_tx, left_rx) = mpsc::channel(1);
    let (right_tx, right_rx) = mpsc::channel(1);
    let (done, mut finished) = mpsc::channel(2);
    right_tx
        .try_send(Zeroizing::new("first".to_owned()))
        .unwrap();
    let receive = phone.exchange(
        &left,
        SessionInput::Terminal(left_rx),
        |event| match event {
            Event::Incoming("first") => left_tx
                .try_send(Zeroizing::new("reply".to_owned()))
                .unwrap(),
            Event::Delivered => done.try_send("phone").unwrap(),
            _ => {}
        },
    );
    let send = peer.exchange(
        &right,
        SessionInput::Terminal(right_rx),
        |event| match event {
            Event::Incoming(text) => assert_eq!(text, "reply"),
            Event::Delivered => done.try_send("peer").unwrap(),
            _ => {}
        },
    );
    tokio::select! {
        r=receive=>panic!("receiver stopped {r:?}"),
        r=send=>panic!("sender stopped {r:?}"),
        _=tokio::time::sleep(Duration::from_secs(15))=>panic!("missing receipt"),
        ()=async{let first=finished.recv().await.unwrap(); assert_ne!(first,finished.recv().await.unwrap());}=>{}
    }
    left.shutdown();
    right.shutdown();
    router.shutdown();
}
