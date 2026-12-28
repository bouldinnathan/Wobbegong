//! The background worker saves only original transport ciphertext. Only the
//! foreground app opens individual envelopes after a successful vault unlock.
use std::{fs, io::Read, path::Path};
use wbg_overlay::{AppMessage, OverlayPacket, PeelOutcome, mailbox_copy_frames, peel_onion_layer};

use super::{DaemonCore, during_vault_session, network::mobile_mailbox_inputs, unix_ms};
use crate::{DaemonError, Result, config};

const FILE: &str = "mobile-mailbox.pending";
const HEADER: &[u8] = b"wbg.mobile-mailbox.v1\n";
const TARGET_LEN: usize = 64;
const MAX_AGE_MS: u64 = 8 * 60 * 60 * 1000;
const MAX_BYTES: usize = HEADER.len() + 8 + TARGET_LEN + wbg_overlay::MAX_MAILBOX_COPY_BYTES;

fn read_snapshot(path: &Path) -> Option<Vec<u8>> {
    read_slot(path).ok().flatten()
}

fn read_slot(path: &Path) -> std::io::Result<Option<Vec<u8>>> {
    let file = match config::open_private_local_file(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let mut bytes = Vec::new();
    file.take(MAX_BYTES as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_BYTES {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    Ok(Some(bytes))
}

fn current_frames<'a>(bytes: &'a [u8], target: &str, now: u64) -> Option<&'a [u8]> {
    let bytes = bytes.strip_prefix(HEADER)?;
    let (time, rest) = bytes.split_at_checked(8)?;
    let saved = u64::from_be_bytes(time.try_into().ok()?);
    if now.checked_sub(saved)? >= MAX_AGE_MS || target.len() != TARGET_LEN {
        return None;
    }
    rest.strip_prefix(target.as_bytes())
        .filter(|frames| !frames.is_empty())
}

#[test]
fn mobile_copy_refuses_stale_future_and_switched_targets() {
    let target = "1".repeat(TARGET_LEN);
    let saved = [HEADER, &100_u64.to_be_bytes(), target.as_bytes(), b"frames"].concat();
    assert_eq!(current_frames(&saved, &target, 100), Some(&b"frames"[..]));
    assert!(current_frames(&saved, &target, 99).is_none());
    assert!(current_frames(&saved, &target, 100 + MAX_AGE_MS).is_none());
    assert!(current_frames(&saved, &"2".repeat(TARGET_LEN), 101).is_none());
    assert!(mailbox_copy_frames(b"frames").is_err());
}

/// Result of one approved background copy attempt. No sender information,
/// message count or claim about the contents of a sealed batch is exposed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MobileMailboxResult {
    /// The router reported no waiting envelopes.
    Empty,
    /// Mail is waiting, but no complete envelope fitted in this response.
    Waiting,
    /// A current batch is on disk, possibly saved by an earlier check.
    Copied,
}

/// Copy sealed frames without unlocking the account, registering a tunnel,
/// acknowledging deliveries or refreshing the router's retention clock.
/// The caller must obtain separate permission for this mode.
///
/// # Errors
/// Refuses an active profile, a changed target or an incomplete exchange.
/// No error permits fallback to a different route or normal collection.
pub async fn copy_mobile_mailbox<S, F>(
    dir: &Path,
    approved_target: &str,
    connect: impl FnOnce(std::net::SocketAddr) -> F,
) -> Result<MobileMailboxResult>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    F: std::future::Future<Output = std::io::Result<S>>,
{
    let _lease = config::lock_vault_copy(dir)?;
    let (device, router, target) = mobile_mailbox_inputs(dir)?;
    if approved_target != target {
        return Err(DaemonError::ConsentRequired);
    }
    let (waiting, frames) = wbg_overlay::node::copy_mailbox_via(&router, &device, connect).await?;
    if !frames.is_empty() && mobile_mailbox_inputs(dir)?.2 != target {
        return Err(DaemonError::ConsentRequired);
    }
    save_copy(&dir.join(FILE), &target, unix_ms(), waiting, frames)
}

fn snapshot_header(target: &str, now: u64) -> Vec<u8> {
    [HEADER, &now.to_be_bytes(), target.as_bytes()].concat()
}

fn save_copy(
    path: &Path,
    target: &str,
    now: u64,
    waiting: bool,
    frames: Vec<u8>,
) -> Result<MobileMailboxResult> {
    if !frames.is_empty() {
        let previous = read_snapshot(path);
        if previous
            .as_deref()
            .and_then(|saved| current_frames(saved, target, now))
            != Some(frames.as_slice())
        {
            let mut bytes = snapshot_header(target, now);
            bytes.extend_from_slice(&frames);
            config::write_atomic_0600(path, &bytes)?;
        }
        return Ok(MobileMailboxResult::Copied);
    }
    Ok(if waiting {
        MobileMailboxResult::Waiting
    } else {
        MobileMailboxResult::Empty
    })
}

// A linked mailbox has its own per-grant tunnel. The temporary launcher
// pipe carries its transport secret, never a passphrase or ratchet key.
// A copy is one non-consuming read. The regular tunnel still owns receipts.
#[cfg(feature = "android-inbox-lab")]
pub(crate) mod linked {
    use super::*;
    use crate::device_chat::Envelopes;
    use std::collections::BTreeMap;
    use wbg_crypto::AccountId;
    use wbg_overlay::{HopKeyPair, RouteHop};
    use wbg_vault::{
        VaultDb,
        vault::device_link::chat::{
            Action, Endpoint, Outcome,
            live::{Operation, Update},
        },
    };
    use zeroize::Zeroizing;

    const LINKED_FILE: &str = "linked-mailbox.pending";
    // Fixed names put a hard bound on storage across restarts and rotations.
    // Neither a contact ID nor a transport key is a file name.
    const SLOTS: [&str; 4] = [
        LINKED_FILE,
        "linked-mailbox-2.pending",
        "linked-mailbox-3.pending",
        "linked-mailbox-4.pending",
    ];

    pub(crate) fn issue_batch(
        dir: &Path,
        db: &VaultDb,
        contacts: &[AccountId],
        router: &RouteHop,
        after_setup: bool,
    ) -> Result<Vec<Zeroizing<[u8; 48]>>> {
        if contacts.is_empty() || contacts.len() > SLOTS.len() {
            return Err(DaemonError::ConsentRequired);
        }
        let now = unix_ms();
        let mut tickets = Vec::with_capacity(contacts.len());
        for (i, contact) in contacts.iter().enumerate() {
            if contacts[..i].contains(contact) {
                return Err(DaemonError::ConsentRequired);
            }
            let grant = crate::device_live::ForegroundInbox::new(dir, db, *contact, router.clone())
                .ready(false)?;
            // A setup wait can finish normally without a contact accepting.
            // Recheck every selected grant before handing any ticket to Android.
            if after_setup && (grant.remote.is_none() || grant.needs_reapproval) {
                return Err(DaemonError::ConsentRequired);
            }
            tickets.push(issue_linked_ticket(&grant, now)?);
        }
        Ok(tickets)
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn exercise_copy(
        dir: &Path,
        phone: &VaultDb,
        other: &VaultDb,
        router: &RouteHop,
        grant: &Update,
        frame: &[u8],
    ) -> Replay {
        let now = unix_ms();
        let ticket = issue_linked_ticket(grant, now).unwrap();
        assert!(device(&ticket, now - 1).is_err());
        assert!(device(&ticket, grant.expires_at * 1000).is_err());
        assert!(issue_linked_ticket(grant, grant.expires_at * 1000).is_err());
        let hop = device(&ticket, now).unwrap();
        let target = target(&hop, router);
        let path = dir.join(LINKED_FILE);
        let stage = || {
            let saved = save_linked_copy(dir, &target, now, true, frame).unwrap();
            assert_eq!(saved, MobileMailboxResult::Copied);
            assert_eq!(
                save_linked_copy(dir, &target, now, false, &[]).unwrap(),
                MobileMailboxResult::Copied
            );
            let raw = read_snapshot(&path).unwrap();
            assert_eq!(
                current_frames(&raw, &target, now).unwrap().len(),
                frame.len()
            );
            assert!(!raw.windows(32).any(|w| w == &ticket[16..]));
        };
        let no_arrivals = |report: Replay| {
            assert!(!report.unavailable);
            assert!(report.received.is_empty() && report.linked_replies.is_empty());
        };
        stage();
        no_arrivals(replay(dir, other, router));
        stage();
        let wrong = RouteHop::new("127.0.0.1:1", router.hop_pk);
        no_arrivals(replay(dir, phone, &wrong));
        stage();
        let report = replay(dir, phone, router);
        assert!(!report.unavailable);
        assert!(!path.exists());
        stage();
        no_arrivals(replay(dir, phone, router));
        report
    }

    pub(crate) fn issue_linked_ticket(grant: &Update, now: u64) -> Result<Zeroizing<[u8; 48]>> {
        let end = grant
            .expires_at
            .saturating_mul(1000)
            .min(now.saturating_add(MAX_AGE_MS));
        if grant.renewing || end <= now || grant.tunnel_secret.as_ref() == &[0; 32] {
            return Err(DaemonError::ConsentRequired);
        }
        let mut ticket = Zeroizing::new([0; 48]);
        ticket[..8].copy_from_slice(&now.to_be_bytes());
        ticket[8..16].copy_from_slice(&end.to_be_bytes());
        ticket[16..].copy_from_slice(grant.tunnel_secret.as_ref());
        Ok(ticket)
    }

    fn device(ticket: &[u8; 48], now: u64) -> Result<HopKeyPair> {
        let start = u64::from_be_bytes(ticket[..8].try_into().unwrap());
        let end = u64::from_be_bytes(ticket[8..16].try_into().unwrap());
        if now < start || now >= end || end - start > MAX_AGE_MS || ticket[16..] == [0; 32] {
            return Err(DaemonError::ConsentRequired);
        }
        Ok(HopKeyPair::from_secret_bytes(
            ticket[16..].try_into().unwrap(),
        ))
    }

    fn target(device: &HopKeyPair, router: &RouteHop) -> String {
        let mut hash = blake3::Hasher::new();
        hash.update(b"wbg-linked-mailbox-v1\0");
        hash.update(&device.public_key());
        hash.update(router.to_peer_spec().as_bytes());
        hash.finalize().to_hex().to_string()
    }

    /// Copy one sealed batch over the approved Android Wi-Fi socket. The
    /// address and router identity come solely from the emulator build.
    ///
    /// # Errors
    /// Refuses a running engine, expired permission, changed mode or pin.
    pub async fn copy_linked_mailbox<S, F>(
        dir: &Path,
        ticket: &[u8; 48],
        connect: impl FnOnce(std::net::SocketAddr) -> F,
    ) -> Result<MobileMailboxResult>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
        F: std::future::Future<Output = std::io::Result<S>>,
    {
        copy_on_route(
            dir,
            ticket,
            super::super::network::linked_mail_router,
            connect,
        )
        .await
    }

    pub(crate) async fn copy_on_route<S, F>(
        dir: &Path,
        ticket: &[u8; 48],
        policy: impl Fn(&Path) -> Result<RouteHop>,
        connect: impl FnOnce(std::net::SocketAddr) -> F,
    ) -> Result<MobileMailboxResult>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
        F: std::future::Future<Output = std::io::Result<S>>,
    {
        let _lease = config::lock_vault_copy(dir)?;
        let router = policy(dir)?;
        if config::DaemonConfig::new(dir).vault_status() != crate::VaultStatus::Missing
            || !fs::symlink_metadata(dir.join("device-link")).is_ok_and(|m| m.is_dir())
        {
            return Err(DaemonError::ConsentRequired);
        }
        let hop = device(ticket, unix_ms())?;
        let (waiting, frames) = wbg_overlay::node::copy_mailbox_via(&router, &hop, connect).await?;
        let now = unix_ms();
        device(ticket, now)?;
        let current = policy(dir)?;
        if current.to_peer_spec() != router.to_peer_spec() {
            return Err(DaemonError::ConsentRequired);
        }
        save_linked_copy(dir, &target(&hop, &router), now, waiting, &frames)
    }

    // The profile lease covers the whole read/merge/write. A router can lose
    // part of its queue between checks. Keep the original timestamp and order
    // so retries neither evict earlier mail nor refresh its offline lifetime.
    fn save_linked_copy(
        dir: &Path,
        target: &str,
        now: u64,
        waiting: bool,
        frames: &[u8],
    ) -> Result<MobileMailboxResult> {
        let mut slot = None;
        let mut bytes = snapshot_header(target, now);
        let mut saved = Vec::new();
        for name in SLOTS {
            let path = dir.join(name);
            match read_slot(&path) {
                Ok(Some(previous)) => {
                    let Some(raw) = current_frames(&previous, target, now) else {
                        continue;
                    };
                    if let Ok(batch) = mailbox_copy_frames(raw) {
                        saved = batch;
                        bytes = previous;
                    }
                    slot = Some(path);
                    break;
                }
                Ok(None) if slot.is_none() => slot = Some(path),
                _ => {}
            }
        }
        let original_len = bytes.len();
        for frame in mailbox_copy_frames(frames)? {
            if saved.contains(&frame) {
                continue;
            }
            let wire = frame.as_wire_bytes();
            if saved.len() == wbg_overlay::MAX_MAILBOX_COPY_FRAMES
                || bytes.len() + wire.len() > MAX_BYTES
            {
                break;
            }
            bytes.extend_from_slice(wire);
            saved.push(frame);
        }
        if saved.is_empty() {
            return Ok(if waiting {
                MobileMailboxResult::Waiting
            } else {
                MobileMailboxResult::Empty
            });
        }
        let path = slot.ok_or(DaemonError::LocalRequestBusy)?;
        if bytes.len() != original_len {
            config::write_atomic_0600(&path, &bytes)?;
        }
        Ok(MobileMailboxResult::Copied)
    }

    #[test]
    fn linked_checks_keep_distinct_mail_until_the_first_copy_expires() {
        use MobileMailboxResult::{Copied, Empty, Waiting};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(LINKED_FILE);
        let target = "a".repeat(TARGET_LEN);
        let check = |now, waiting, frames: &[u8]| {
            save_linked_copy(dir.path(), &target, now, waiting, frames).unwrap()
        };
        let hop = HopKeyPair::generate().unwrap();
        let seal =
            |n| wbg_overlay::SealedEnvelope::seal_to_x25519(&hop.public_key(), &[n]).unwrap();
        let (a, b, c) = (seal(1), seal(2), seal(3));
        let (a, b, c) = (a.as_wire_bytes(), b.as_wire_bytes(), c.as_wire_bytes());
        assert_eq!(check(100, false, &[]), Empty);
        assert_eq!(check(100, true, &[]), Waiting);
        assert!(!path.exists());
        assert_eq!(check(100, true, &[a, b].concat()), Copied);
        assert_eq!(check(200, true, &[b, c, c].concat()), Copied);
        assert_eq!(check(300, true, &[c, a].concat()), Copied);
        assert_eq!(check(400, false, &[]), Copied);
        assert_eq!(check(500, true, &[]), Copied);
        let other = "b".repeat(TARGET_LEN);
        assert_eq!(
            save_linked_copy(dir.path(), &other, 500, false, &[]).unwrap(),
            Empty
        );
        let expected = [snapshot_header(&target, 100).as_slice(), a, b, c].concat();
        assert_eq!(fs::read(&path).unwrap(), expected);
        assert_eq!(check(100 + MAX_AGE_MS, false, &[]), Empty);
        config::write_atomic_0600(&path, &expected[..expected.len() - 1]).unwrap();
        assert_eq!(check(600, false, &[]), Empty);
        assert_eq!(check(700, true, b), Copied);
        assert_eq!(
            fs::read(path).unwrap(),
            [snapshot_header(&target, 700).as_slice(), b].concat()
        );
    }

    #[test]
    fn linked_checks_keep_the_first_frames_at_both_storage_limits() {
        let hop = HopKeyPair::generate().unwrap();
        let target = "a".repeat(TARGET_LEN);
        for (bucket, count) in [(0, wbg_overlay::MAX_MAILBOX_COPY_FRAMES), (3, 1)] {
            let dir = tempfile::tempdir().unwrap();
            let mut expected = snapshot_header(&target, 100);
            for n in 0..=count {
                let frame = wbg_overlay::SealedEnvelope::seal_to_x25519_in_bucket(
                    &hop.public_key(),
                    b"test",
                    bucket,
                )
                .unwrap();
                let wire = frame.as_wire_bytes();
                if n < count {
                    expected.extend_from_slice(wire);
                }
                let result =
                    save_linked_copy(dir.path(), &target, 100 + n as u64, true, wire).unwrap();
                assert_eq!(result, MobileMailboxResult::Copied);
            }
            assert_eq!(fs::read(dir.path().join(LINKED_FILE)).unwrap(), expected);
        }
    }

    #[derive(Default)]
    pub(crate) struct Replay {
        pub received: BTreeMap<String, usize>,
        pub linked_replies: BTreeMap<String, usize>,
        pub unavailable: bool,
    }

    // The application has already reopened the confirmed profile. Never
    // use a contact, address, path or action supplied by the snapshot.
    pub(crate) fn replay(dir: &Path, db: &VaultDb, router: &RouteHop) -> Replay {
        let mut result = Replay::default();
        for name in SLOTS {
            // Each authenticated frame commits independently. Preserve its
            // count even if another frame or slot encounters a storage error.
            if replay_one(&dir.join(name), db, router, &mut result).is_err() {
                result.unavailable = true;
            }
        }
        result
    }

    fn replay_one(path: &Path, db: &VaultDb, router: &RouteHop, report: &mut Replay) -> Result<()> {
        let Some(bytes) = read_slot(path)? else {
            return Ok(());
        };
        let now = unix_ms();
        let mut lookup_error = None;
        for contact in db.linked_inbox_contacts(now / 1000)? {
            let Ok(id) = AccountId::from_wbg0_string(&contact) else {
                continue;
            };
            let grant = match db.device_text(
                Endpoint::Linked,
                id,
                Action::Inbox(router.hop_pk, Operation::Poll),
                now / 1000,
                &Envelopes,
            ) {
                Ok(Outcome::Live(grant)) => grant,
                Ok(_) | Err(wbg_vault::VaultError::InvalidInput(_)) => continue,
                Err(error) => {
                    // This grant might own a different slot. Keep looking
                    // for an authorized match before deferring the copy.
                    lookup_error = Some(error);
                    continue;
                }
            };
            let hop = HopKeyPair::from_secret_bytes(*grant.tunnel_secret);
            let Some(raw) = current_frames(&bytes, &target(&hop, router), now) else {
                continue;
            };
            lookup_error = None;
            let Ok(frames) = mailbox_copy_frames(raw) else {
                break;
            };
            for frame in frames {
                let Ok(PeelOutcome::DeliverLocal {
                    route_id: Some(_),
                    payload,
                }) = peel_onion_layer(hop.secret_bytes(), &frame)
                else {
                    continue;
                };
                let Ok(OverlayPacket::Message {
                    return_route: None,
                    message: AppMessage::DeviceText { payload },
                }) = OverlayPacket::from_bytes(&payload)
                else {
                    continue;
                };
                if payload.len() > 65536 {
                    continue;
                }
                // Recheck authorization and commit through the normal ratchet.
                // Network retries can return the saved receipt without saving another text.
                match db.device_text(
                    Endpoint::Linked,
                    id,
                    Action::Inbox(router.hop_pk, Operation::ImportCopy(&payload)),
                    unix_ms() / 1000,
                    &Envelopes,
                ) {
                    Ok(Outcome::Live(update)) if update.incoming.is_some() => {
                        *report.received.entry(contact.clone()).or_default() += 1;
                    }
                    // The vault sets this only for a newly saved, verified
                    // outgoing copy. It is never an unread incoming text.
                    Ok(Outcome::Live(update)) if update.linked_reply => {
                        *report.linked_replies.entry(contact.clone()).or_default() += 1;
                    }
                    Err(
                        wbg_vault::VaultError::InvalidInput(_) | wbg_vault::VaultError::Crypto(_),
                    ) => continue,
                    Err(error) => return Err(error.into()),
                    _ => continue,
                }
            }
            break;
        }
        if let Some(error) = lookup_error {
            return Err(error.into());
        }
        let _ = fs::remove_file(path);
        Ok(())
    }
}

#[cfg(feature = "android-inbox-lab")]
pub use linked::copy_linked_mailbox;
#[cfg(feature = "android-inbox-lab")]
pub(crate) use linked::replay;

impl DaemonCore {
    /// Replay only DMs and receipts through their normal authenticated handlers.
    /// A saved packet cannot forward traffic, invoke an RPC or satisfy a call.
    pub(super) async fn replay_mobile_mail(&self) {
        let path = self.config.data_dir.join(FILE);
        let Ok(mut session) = self.vault_session().await else {
            return;
        };
        let Some(bytes) = read_snapshot(&path) else {
            return;
        };
        let replay = async {
            let Ok((device, _, target)) = mobile_mailbox_inputs(&self.config.data_dir) else {
                return Ok(());
            };
            if device.public_key() != self.overlay.hop_public_key() {
                return Ok(());
            }
            let Some(raw) = current_frames(&bytes, &target, unix_ms()) else {
                return Ok(());
            };
            let Ok(frames) = mailbox_copy_frames(raw) else {
                return Ok(());
            };
            for frame in frames {
                let Ok(PeelOutcome::DeliverLocal { payload, .. }) =
                    peel_onion_layer(device.secret_bytes(), &frame)
                else {
                    continue;
                };
                let Ok(OverlayPacket::Message { message, .. }) =
                    OverlayPacket::from_bytes(&payload)
                else {
                    continue;
                };
                if matches!(
                    message,
                    AppMessage::DmRatchetFrame { .. } | AppMessage::DmReceiptAck { .. }
                ) && let Err(DaemonError::DiskFull) =
                    self.process_unlocked_app_message(message).await
                {
                    // Invalid messages must not prevent later mail from opening.
                    // A full vault, however, can be retried without a router.
                    return Err(DaemonError::DiskFull);
                }
            }
            Ok(())
        };
        // Leave the original bytes and deadline intact on relock or disk full.
        // Normal duplicate handling covers already committed messages on retry.
        match during_vault_session(&mut session, replay).await {
            Ok(()) => {
                let _ = fs::remove_file(path);
            }
            Err(DaemonError::DiskFull) => {
                {
                    let mut guard = self.unlocked.lock().await;
                    let Some(rt) = guard.as_mut() else {
                        return;
                    };
                    if super::require_vault_session(&session).is_err() {
                        return;
                    }
                    rt.mobile_mail_disk_full = true;
                }
                self.emit_peer_status().await;
            }
            Err(_) => {}
        }
    }
}
