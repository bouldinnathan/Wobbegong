//! Continuous read-only catch-up on an explicitly selected test router.
//! A linked profile neither publishes its address nor holds an account key.
use crate::{DaemonError, Result, device_chat::Envelopes, device_live, service::unix_ms};
#[cfg(target_os = "linux")]
use crate::{config, service::device_relay};
use std::{path::Path, time::Duration};
use wbg_overlay::{AppMessage, HopKeyPair, OverlayNode, RouteHop, SafetyRoute, SealedEnvelope};
#[cfg(target_os = "linux")]
use wbg_vault::vault::device_link::history::feed::Route;
use wbg_vault::{
    VaultDb, VaultError,
    vault::device_link::{chat::Handoff, history::feed::Subscription},
};

/// Grant one verified conversation to a linked profile on a pinned router.
/// The encrypted first page carries the approval to the requesting device.
///
/// # Errors
/// Rejects disallowed profiles, absent original hop keys, incorrect
/// passphrases, mismatched devices and invalid history requests.
#[cfg(target_os = "linux")]
pub fn share(
    dir: &Path,
    pass: &[u8],
    device: &[u8; 32],
    request: &str,
    contact: &str,
    spec: &str,
    write: impl FnOnce(&SealedEnvelope) -> std::result::Result<(), &'static str>,
) -> Result<()> {
    let relay = device_relay(dir, spec)?.hop_pk;
    config::with_personal_device_vault(dir, pass, |db, identity| {
        let owner = config::DaemonConfig::new(dir)
            .existing_hop_public_key()?
            .ok_or(DaemonError::InvalidHopKey)?;
        db.share_linked_history(
            identity,
            device,
            request,
            (contact, Route { relay, owner }),
            unix_ms() / 1000,
            |recipient, bytes| {
                let sealed = SealedEnvelope::seal_to_x25519(recipient, bytes)
                    .map_err(|_| VaultError::InvalidInput("history page too large".into()))?;
                // Roll back the grant as well as its checkpoint if writing
                // the one-time handoff fails.
                write(&sealed).map_err(|e| VaultError::InvalidInput(e.into()))?;
                Ok(sealed.into_wire_bytes())
            },
        )?;
        Ok(())
    })
}

/// End a grant on the original without requiring a live router.
///
/// # Errors
/// Rejects a wrong vault, passphrase or unknown device/contact pair.
#[cfg(target_os = "linux")]
pub fn stop(dir: &Path, pass: &[u8], device: &[u8; 32], contact: &str) -> Result<()> {
    config::with_personal_device_vault(dir, pass, |db, identity| {
        Ok(db.stop_history_sharing(identity, device, contact)?)
    })
}

/// Non-sensitive progress for the private terminal.
#[cfg(target_os = "linux")]
pub enum Event {
    /// A page and authenticated roster were committed.
    Saved {
        /// Current device list revision.
        revision: u64,
        /// The same conversation still has pending changes.
        more: bool,
    },
    /// A round could not reach every authorized conversation.
    Waiting,
    /// All requested conversations responded.
    Current,
    /// The account owner signed a permanent withdrawal for this device.
    Revoked,
}

struct Receiver<'a> {
    dir: &'a Path,
    db: &'a VaultDb,
    relay: RouteHop,
    node: OverlayNode,
    policy: fn(&Path, &str) -> Result<RouteHop>,
}

impl Drop for Receiver<'_> {
    fn drop(&mut self) {
        self.node.shutdown();
    }
}

/// Bound foreground work to a single approved contact. The original can be
/// offline. Every completed page is durable even if the next one times out.
#[derive(serde::Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Progress {
    Revoked,
    Unconfigured,
    Waiting,
    More,
    Current,
}

/// Use the conversation's existing route for a single sealed proposal.
/// A successful write is not evidence of receipt or approval.
pub(crate) async fn send_inbox_proposal(
    dir: &Path,
    db: &VaultDb,
    relay: RouteHop,
    contact: wbg_crypto::AccountId,
    kind: wbg_vault::vault::device_link::chat::InboxProposal,
    policy: fn(&Path, &str) -> Result<RouteHop>,
) -> Result<()> {
    let spec = relay.to_peer_spec();
    policy(dir, &spec)?;
    let (owner, payload) =
        db.route_inbox_proposal(contact, relay.hop_pk, kind, unix_ms() / 1000, &Envelopes)?;
    send_sealed_proposal(dir, db, relay, owner, payload, policy).await
}

pub(crate) async fn send_sealed_proposal(
    dir: &Path,
    db: &VaultDb,
    relay: RouteHop,
    owner: [u8; 32],
    payload: Vec<u8>,
    policy: fn(&Path, &str) -> Result<RouteHop>,
) -> Result<()> {
    let spec = relay.to_peer_spec();
    policy(dir, &spec)?;
    let path = device_live::route(&relay, owner)?;
    let key = HopKeyPair::generate()?;
    let node = OverlayNode::bind(device_live::node_config(*key.secret_bytes(), &relay)).await?;
    let sender = Receiver {
        dir,
        db,
        relay,
        node,
        policy,
    };
    policy(dir, &spec)?;
    sender.node.connect_relay(&spec).await?;
    if !sender.node.has_live_relay_tunnel(&sender.relay).await {
        return Err(DaemonError::RelayTunnelRequired);
    }
    policy(dir, &spec)?;
    sender
        .node
        .send_message_route(
            Some(&SafetyRoute::empty()),
            &path,
            AppMessage::DeviceHistory { payload },
        )
        .await?;
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ForegroundMode {
    Quick,
    CatchUp,
    WaitForChanges,
}

struct Page {
    #[cfg(target_os = "linux")]
    revision: u64,
    more: bool,
    advanced: bool,
}

pub(crate) async fn foreground(
    dir: &Path,
    db: &VaultDb,
    relay: RouteHop,
    contact: &str,
    mode: ForegroundMode,
    policy: fn(&Path, &str) -> Result<RouteHop>,
) -> Result<Progress> {
    policy(dir, &relay.to_peer_spec())?;
    let Some(sub) = db
        .history_subscriptions(relay.hop_pk)?
        .into_iter()
        .find(|s| s.contact() == contact)
    else {
        return Ok(Progress::Unconfigured);
    };
    let key = HopKeyPair::generate()?;
    let node = OverlayNode::bind(device_live::node_config(*key.secret_bytes(), &relay)).await?;
    let receiver = Receiver {
        dir,
        db,
        relay,
        node,
        policy,
    };
    let mut progress = Progress::Waiting;
    let check = Duration::from_secs(7);
    let budget = match mode {
        ForegroundMode::Quick => check,
        ForegroundMode::CatchUp | ForegroundMode::WaitForChanges => Duration::from_secs(30),
    };
    let wait = mode == ForegroundMode::WaitForChanges;
    let work = async {
        loop {
            let pause = match tokio::time::timeout(check, receiver.page(&sub)).await {
                Ok(Ok(None)) => {
                    progress = Progress::Revoked;
                    break;
                }
                Ok(Ok(Some(page))) if !page.more => {
                    let caught_up = progress == Progress::More || page.advanced;
                    progress = Progress::Current;
                    if !wait || caught_up {
                        break;
                    }
                    // A signed but unchanged page can precede a late reply
                    // from another device. Only an explicit wait polls again.
                    Duration::from_secs(4)
                }
                Ok(Ok(Some(_))) => {
                    progress = Progress::More;
                    Duration::from_millis(600)
                }
                Err(_) if wait => Duration::from_millis(600),
                _ => break,
            };
            tokio::time::sleep(pause).await;
        }
    };
    let _ = tokio::time::timeout(budget, work).await;
    Ok(progress)
}

impl Receiver<'_> {
    async fn page(&self, sub: &Subscription) -> Result<Option<Page>> {
        let spec = self.relay.to_peer_spec();
        (self.policy)(self.dir, &spec)?;
        if !self.node.has_live_relay_tunnel(&self.relay).await {
            self.node.connect_relay(&spec).await?;
        }
        if !self.node.has_live_relay_tunnel(&self.relay).await {
            return Err(DaemonError::RelayTunnelRequired);
        }
        (self.policy)(self.dir, &spec)?;
        let path = device_live::route(&self.relay, sub.owner_hop())?;
        let (mut pending, payload) = self.db.pull_history(
            sub,
            self.node.hop_public_key(),
            unix_ms() / 1000,
            |recipient, bytes| Envelopes.seal(recipient, bytes),
        )?;
        let send = |payload| async {
            self.node
                .send_message_route(
                    Some(&SafetyRoute::empty()),
                    &path,
                    AppMessage::DeviceHistory { payload },
                )
                .await
        };
        send(payload.clone()).await?;
        // A slightly slower original rejects a future issue second. Retry
        // once inside the existing page deadline with the same sealed pull.
        // A previously answered request remains spent on the original.
        let mut retry = Some(payload);
        let delay = tokio::time::sleep(Duration::from_secs(2));
        tokio::pin!(delay);
        loop {
            let packet = tokio::select! {
                packet = self.node.recv_message() => packet,
                () = &mut delay, if retry.is_some() => {
                    if !self.node.has_live_relay_tunnel(&self.relay).await {
                        return Err(DaemonError::RelayTunnelRequired);
                    }
                    (self.policy)(self.dir, &spec)?;
                    self.db.check_history_retry(&pending, unix_ms() / 1000)?;
                    if let Some(wire) = retry.take() {
                        send(wire).await?;
                    }
                    continue;
                }
            };
            if packet.return_route.is_some() || packet.route_id.is_none() {
                continue;
            }
            let AppMessage::DeviceHistory { payload } = packet.message else {
                continue;
            };
            if payload.len() > 16384 {
                continue;
            }
            let Ok(sealed) = SealedEnvelope::from_wire_bytes(payload) else {
                continue;
            };
            (self.policy)(self.dir, &spec)?;
            // Another page's delayed response must not consume this key.
            if let Ok(update) =
                self.db
                    .accept_history_pull(&mut pending, unix_ms() / 1000, |secret| {
                        sealed.open_with_x25519(secret).map_err(|_| {
                            VaultError::InvalidInput("invalid history response".into())
                        })
                    })
            {
                return Ok(update.map(|update| Page {
                    #[cfg(target_os = "linux")]
                    revision: update.roster.revision,
                    more: update.histories[0].catch_up == Some(true),
                    advanced: pending.advanced(),
                }));
            }
        }
    }

    #[cfg(target_os = "linux")]
    async fn watch(&self, once: bool, mut report: impl FnMut(Event)) -> Result<()> {
        loop {
            let subs = self.db.history_subscriptions(self.relay.hop_pk)?;
            if subs.is_empty() {
                return Err(DaemonError::InvalidVault);
            }
            let mut remaining: Vec<_> = subs.iter().collect();
            let mut missed = false;
            while !remaining.is_empty() {
                let mut next = vec![];
                for sub in remaining {
                    device_relay(self.dir, &self.relay.to_peer_spec())?;
                    match tokio::time::timeout(Duration::from_secs(8), self.page(sub)).await {
                        Ok(Ok(None)) => {
                            report(Event::Revoked);
                            return Ok(());
                        }
                        Ok(Ok(Some(page))) => {
                            report(Event::Saved {
                                revision: page.revision,
                                more: page.more,
                            });
                            if page.more {
                                next.push(sub);
                            }
                        }
                        _ => {
                            missed = true;
                        }
                    }
                }
                remaining = next;
                if !remaining.is_empty() {
                    tokio::time::sleep(Duration::from_millis(600)).await;
                }
            }
            report(if missed {
                Event::Waiting
            } else {
                Event::Current
            });
            if once {
                return if missed {
                    Err(DaemonError::RequestTimeout)
                } else {
                    Ok(())
                };
            }
            tokio::time::sleep(Duration::from_secs(15)).await;
        }
    }
}

/// Run automatic catch-up until stopped, or finish one complete pass.
/// A restart always resumes from the last atomically stored page.
///
/// # Errors
/// Rejects unavailable tunnels, forbidden networks, wrong profiles,
/// unavailable grants and partial single-pass delivery.
#[cfg(target_os = "linux")]
pub fn run(
    dir: &Path,
    pass: &[u8],
    spec: &str,
    once: bool,
    stop: tokio::sync::oneshot::Receiver<()>,
    report: impl FnMut(Event),
) -> Result<()> {
    let relay = device_relay(dir, spec)?;
    let db = config::open_device_link(&dir.join("device-link"), pass)?;
    let _lease = config::lock_link_profile(dir)?;
    if db.history_subscriptions(relay.hop_pk)?.is_empty() {
        return Err(DaemonError::InvalidVault);
    }
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let key = HopKeyPair::generate()?;
            let node =
                OverlayNode::bind(device_live::node_config(*key.secret_bytes(), &relay)).await?;
            let receiver = Receiver {
                dir,
                db: &db,
                relay,
                node,
                policy: device_relay,
            };
            tokio::select! {
                done=receiver.watch(once,report)=>done,
                _=stop, if !once=>Ok(()),
            }
        })
}
