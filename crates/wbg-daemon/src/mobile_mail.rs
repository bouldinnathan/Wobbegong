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
    let file = config::open_private_local_file(path).ok()?;
    let mut bytes = Vec::new();
    file.take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() <= MAX_BYTES).then_some(bytes)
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
    if !frames.is_empty() {
        let path = dir.join(FILE);
        let now = unix_ms();
        if mobile_mailbox_inputs(dir)?.2 != target {
            return Err(DaemonError::ConsentRequired);
        }
        let previous = read_snapshot(&path);
        if previous
            .as_deref()
            .and_then(|saved| current_frames(saved, &target, now))
            != Some(frames.as_slice())
        {
            let mut bytes = Vec::with_capacity(HEADER.len() + 8 + TARGET_LEN + frames.len());
            bytes.extend_from_slice(HEADER);
            bytes.extend_from_slice(&now.to_be_bytes());
            bytes.extend_from_slice(target.as_bytes());
            bytes.extend_from_slice(&frames);
            config::write_atomic_0600(&path, &bytes)?;
        }
        return Ok(MobileMailboxResult::Copied);
    }
    Ok(if waiting {
        MobileMailboxResult::Waiting
    } else {
        MobileMailboxResult::Empty
    })
}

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
