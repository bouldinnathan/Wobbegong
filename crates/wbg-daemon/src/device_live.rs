//! Opt-in device test sessions on a dedicated TCP tunnel. The contact may
//! check for a withdrawal through the original's verified router route.
//! The terminal never opens a regular inbox or discovers new contacts.
use crate::{
    DaemonError, Result, config,
    device_chat::Envelopes,
    dm_route,
    service::{device_relay, unix_ms},
};
use std::{path::Path, time::Duration};
#[cfg(target_os = "linux")]
use tokio::sync::mpsc;
use wbg_crypto::AccountId;
use wbg_overlay::{
    AppMessage, HopKeyPair, OverlayConfig, OverlayError, OverlayNode, PrivateRoute, RouteHop,
    SealedEnvelope, format_tunnel_addr,
};
use wbg_vault::{
    VaultDb,
    vault::device_link::chat::{
        Action, Endpoint, Outcome,
        live::{Operation, Update},
    },
};
use zeroize::Zeroizing;

#[cfg(all(test, target_os = "linux"))]
#[path = "device_live_tests.rs"]
pub(crate) mod tests;

/// Check an independently provided router before any live request or grant.
///
/// # Errors
/// Refuses unpinned endpoints and restricted profiles.
pub fn pin(dir: &Path, spec: &str) -> Result<[u8; 32]> {
    Ok(device_relay(dir, spec)?.hop_pk)
}

pub(crate) fn route(relay: &RouteHop, remote: [u8; 32]) -> Result<PrivateRoute> {
    let end = RouteHop::new(format_tunnel_addr(&remote), remote);
    let path = PrivateRoute::with_relays(vec![relay.clone()], end)?;
    if !dm_route::is_relay_tunnel_route(&path, !config::is_loopback_peer_spec(&relay.addr)) {
        return Err(DaemonError::RemoteTransportDisabled);
    }
    Ok(path)
}

pub(crate) fn node_config(secret: [u8; 32], relay: &RouteHop) -> OverlayConfig {
    OverlayConfig {
        hop_keypair: Some(HopKeyPair::from_secret_bytes(secret)),
        private_router_directory: true,
        loopback_only: config::is_loopback_peer_spec(&relay.addr),
        ..OverlayConfig::default()
    }
}

async fn transmit(
    node: &OverlayNode,
    relay: &RouteHop,
    remote: [u8; 32],
    wire: Vec<u8>,
) -> Result<()> {
    if !node.has_live_relay_tunnel(relay).await || wire.len() > 65536 {
        return Err(DaemonError::RemoteTransportDisabled);
    }
    let payload = SealedEnvelope::from_wire_bytes(wire)?.into_wire_bytes();
    node.send_message_route(
        None,
        &route(relay, remote)?,
        AppMessage::DeviceText { payload },
    )
    .await?;
    Ok(())
}

/// For an authenticated private terminal only. Text is untrusted user input.
pub enum Event<'a> {
    /// Listening on the approved router.
    Connected,
    /// The linked inbox has authenticated the contact's route.
    InboxReady,
    /// The approved membership changed and the device must renew to send.
    InboxPaused,
    /// The session is not ready or a previous text is outstanding.
    Busy,
    /// A text was persisted before attempting delivery.
    Queued,
    /// The other vault committed the text.
    Delivered,
    /// A verified withdrawal was persisted before leaving the session.
    Revoked,
    /// The peer could not send a check on the approved route.
    CheckUnavailable,
    /// The other endpoint submitted a new text.
    Incoming(&'a str),
    /// A new outgoing copy from another approved device on this account.
    LinkedReply,
}

const INBOX_CHECK: Duration = Duration::from_secs(7);
const INBOX_WAIT: Duration = Duration::from_secs(30);

fn retryable_connection(error: &OverlayError) -> bool {
    use std::io::ErrorKind;
    matches!(
        error,
        OverlayError::FrameInterrupted
            | OverlayError::TransportTimeout
            | OverlayError::TcpConnect(
                ErrorKind::ConnectionRefused
                    | ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::TimedOut
                    | ErrorKind::HostUnreachable
                    | ErrorKind::NetworkUnreachable
                    | ErrorKind::NetworkDown
                    | ErrorKind::Interrupted
            )
    )
}

enum SessionInput {
    #[cfg(target_os = "linux")]
    Terminal(mpsc::Receiver<Zeroizing<String>>),
    CheckInbox,
    WaitForSetup,
    ReceiveOnly {
        wait_for_text: bool,
    },
    SendReply {
        wait_after_reply: bool,
    },
}

impl SessionInput {
    fn receive_only(&self) -> bool {
        matches!(self, Self::ReceiveOnly { .. } | Self::WaitForSetup)
    }

    fn extended_wait(&self) -> bool {
        matches!(
            self,
            Self::WaitForSetup
                | Self::ReceiveOnly {
                    wait_for_text: true
                }
        )
    }

    async fn recv(&mut self) -> Option<Zeroizing<String>> {
        match self {
            #[cfg(target_os = "linux")]
            Self::Terminal(lines) => lines.recv().await,
            Self::CheckInbox
            | Self::WaitForSetup
            | Self::ReceiveOnly { .. }
            | Self::SendReply { .. } => std::future::pending().await,
        }
    }
}

struct Live<'a> {
    save: bool,
    inbox: bool,
    dir: &'a Path,
    db: &'a VaultDb,
    endpoint: Endpoint<'a>,
    contact: AccountId,
    relay: RouteHop,
}

impl Live<'_> {
    fn owner_route(&self) -> Result<PrivateRoute> {
        if !matches!(self.endpoint, Endpoint::Peer(..)) {
            return Err(DaemonError::RemoteTransportDisabled);
        }
        device_relay(self.dir, &self.relay.to_peer_spec())?;
        let contact = self
            .db
            .get_contact(&self.contact.to_wbg0_string())?
            .filter(|row| row.verified)
            .ok_or(DaemonError::RemoteTransportDisabled)?;
        let stored = PrivateRoute::from_bytes(&contact.route_blob)?;
        if !dm_route::is_relay_tunnel_route(
            &stored,
            !config::is_loopback_peer_spec(&self.relay.addr),
        ) || stored.hops[0] != self.relay
        {
            return Err(DaemonError::RemoteTransportDisabled);
        }
        // A fresh route ID keeps the regular inbox route out of the wire.
        route(&self.relay, stored.target_pk)
    }

    // Loss of the original desktop must not stall the independently
    // authorized text session. Never dial a new route to check a grant.
    async fn contact_owner(&self, node: &OverlayNode, receipt: Option<Vec<u8>>) -> Result<()> {
        let path = self.owner_route()?;
        if !node.has_live_relay_tunnel(&self.relay).await {
            return Err(DaemonError::RemoteTransportDisabled);
        }
        let payload = match receipt {
            Some(sealed) => sealed,
            None => self.db.device_notice_check(
                self.endpoint,
                self.contact,
                self.relay.hop_pk,
                unix_ms() / 1000,
                &Envelopes,
            )?,
        };
        tokio::time::timeout(
            Duration::from_secs(2),
            node.send_message_route(
                Some(&wbg_overlay::SafetyRoute::empty()),
                &path,
                AppMessage::DeviceSync { payload },
            ),
        )
        .await
        .map_err(|_| DaemonError::RemoteTransportDisabled)??;
        Ok(())
    }

    fn step(&self, op: Operation<'_>) -> Result<Box<Update>> {
        let result = self.db.device_text_at(
            self.endpoint,
            self.contact,
            if self.inbox {
                Action::Inbox(self.relay.hop_pk, op)
            } else if self.save {
                Action::Sync(self.relay.hop_pk, op)
            } else {
                Action::Live(self.relay.hop_pk, op)
            },
            Duration::from_millis(unix_ms()),
            &Envelopes,
        )?;
        let Outcome::Live(update) = result else {
            return Err(DaemonError::InvalidVault);
        };
        Ok(update)
    }

    async fn exchange(
        &self,
        node: &OverlayNode,
        mut input: SessionInput,
        mut report: impl FnMut(Event<'_>),
    ) -> Result<()> {
        let mut timer = tokio::time::interval(Duration::from_secs(4));
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut checks = tokio::time::interval(Duration::from_secs(12));
        checks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let spec = self.relay.to_peer_spec();
        let mut connected = false;
        let mut inbox_ready = false;
        let mut warned = false;
        let receive_only = input.receive_only();
        let waiting = input.extended_wait();
        let setup_wait = matches!(input, SessionInput::WaitForSetup);
        let started = tokio::time::Instant::now();
        let mut quiet_until = started + INBOX_WAIT;
        loop {
            // Check local policy even on retries and before sending a receipt.
            let mut result = tokio::select! {
                _ = tokio::time::sleep_until(quiet_until), if waiting => return Ok(()),
                _ = checks.tick(), if connected && matches!(self.endpoint, Endpoint::Peer(..)) => {
                    if self.contact_owner(node, None).await.is_err() && !warned {
                        report(Event::CheckUnavailable);
                        warned = true;
                    }
                    continue;
                }
                _ = timer.tick() => {
                    device_relay(self.dir, &spec)?;
                    let update = self.step(Operation::Poll)?;
                    let ready = if node.has_live_relay_tunnel(&self.relay).await {
                        update
                    } else {
                        if let Err(error) = node.connect_relay(&spec).await {
                            // Only an explicit receive wait may retry. Re-enter
                            // through the policy and grant checks on the next
                            // tick without extending either deadline.
                            if waiting && retryable_connection(&error) {
                                timer.reset();
                                continue;
                            }
                            return Err(error.into());
                        }
                        if !node.has_live_relay_tunnel(&self.relay).await {
                            return Err(DaemonError::RemoteTransportDisabled);
                        }
                        // The grant may have expired during connection setup.
                        let resumed = self.step(Operation::Poll)?;
                        report(Event::Connected);
                        if resumed.needs_reapproval {
                            report(Event::InboxPaused);
                        } else if resumed.first_unsent || resumed.outbound.is_some() {
                            report(Event::Queued);
                        }
                        connected = true;
                        resumed
                    };
                    // A poll may return a sealed reply from a previous attempt.
                    // Neither that retry nor the first release is authorized here.
                    if receive_only {
                        continue;
                    }
                    if ready.first_unsent && !ready.renewing && !ready.needs_reapproval && ready.remote.is_some() {
                        device_relay(self.dir, &spec)?;
                        let revision = ready.queue_after.ok_or(DaemonError::InvalidVault)?;
                        self.step(Operation::ReleaseQueued(revision))?
                    } else {
                        ready
                    }
                }
                line = input.recv(), if connected => {
                    let Some(line) = line else { return Ok(()) };
                    device_relay(self.dir, &spec)?;
                    let update = self.step(Operation::Poll)?;
                    if update.needs_reapproval {
                        report(Event::InboxPaused);
                        continue;
                    }
                    if update.renewing || update.remote.is_none() || update.first_unsent || update.outbound.is_some()
                        || line.trim().is_empty() || line.len() > 2048
                    {
                        report(Event::Busy);
                        continue;
                    }
                    let update = self.step(Operation::Send(&line))?;
                    report(Event::Queued);
                    update
                }
                packet = node.recv_message() => {
                    if packet.return_route.is_some() || packet.route_id.is_none() {
                        continue;
                    }
                    device_relay(self.dir, &spec)?;
                    let payload = match packet.message {
                        AppMessage::DeviceSync { payload } => {
                            let Ok(receipt) = self.db.receive_live_device_notice(
                                self.endpoint, self.contact, self.relay.hop_pk, &payload, &Envelopes,
                            ) else { continue; };
                            report(Event::Revoked);
                            let _ = self.contact_owner(node, Some(receipt)).await;
                            return Ok(());
                        }
                        AppMessage::DeviceText { payload } if payload.len() <= 65536 => payload,
                        _ => continue,
                    };
                    let receive = if receive_only {
                        Operation::ReceiveOnly(&payload)
                    } else {
                        Operation::Receive(&payload)
                    };
                    let Ok(result) = self.step(receive) else {
                        continue;
                    };
                    result
                }
            };
            if self.inbox
                && !inbox_ready
                && !result.renewing
                && !result.needs_reapproval
                && result.remote.is_some()
            {
                inbox_ready = true;
                if setup_wait {
                    // Send the verified setup receipt below and allow one
                    // retry interval for a first text racing that receipt.
                    quiet_until =
                        quiet_until.min(tokio::time::Instant::now() + Duration::from_secs(4));
                }
                // A setup receipt is outbound too. Check the persisted
                // session before announcing that a new text can be queued.
                if result.incoming.is_none()
                    && !result.delivered
                    && !result.first_unsent
                    && self.step(Operation::Poll)?.outbound.is_none()
                {
                    report(Event::InboxReady);
                }
            }
            if waiting && !setup_wait && (result.incoming.is_some() || result.linked_reply) {
                // Finish the burst after a quiet retry interval. Setup,
                // receipts and replays do not end a wait for new texts.
                quiet_until = (started + INBOX_CHECK)
                    .max(tokio::time::Instant::now() + Duration::from_secs(4));
            }
            if let Some(text) = &result.incoming {
                report(Event::Incoming(&text.body));
            }
            if result.linked_reply {
                report(Event::LinkedReply);
            }
            if result.delivered {
                report(Event::Delivered);
                // Only the vault's authenticated receipt ends a send. A check
                // may also retry a reply but must keep draining incoming texts.
                if matches!(input, SessionInput::SendReply { .. })
                    && result.reply_count == 0
                    && result.outbound.is_none()
                {
                    return Ok(());
                }
            }
            if let (Some(remote), Some(wire)) = (result.remote, result.outbound.take()) {
                device_relay(self.dir, &spec)?;
                // No success indication from a carrier counts as delivery.
                // A lost receipt is regenerated from the encrypted vault on retry.
                let _ = transmit(node, &self.relay, remote, wire).await;
            }
        }
    }
}

// An authenticated UI request holds the profile lease for one foreground
// check. Dropping the request must stop even a partially connected tunnel.
struct ForegroundTunnel(OverlayNode);

impl Drop for ForegroundTunnel {
    fn drop(&mut self) {
        self.0.shutdown();
    }
}

/// Validate the draft now, but open its tunnel only when polled. A group
/// can therefore reject a stale selection before connecting to any relay.
pub(crate) fn prepare_renewal_check<'a>(
    dir: &'a Path,
    db: &'a VaultDb,
    contact: AccountId,
    relay: &'a RouteHop,
    policy: fn(&Path, &str) -> Result<RouteHop>,
) -> Result<impl Future<Output = Result<bool>> + 'a> {
    let spec = relay.to_peer_spec();
    policy(dir, &spec)?;
    let secret = db.inbox_renewal_tunnel(contact, relay.hop_pk, unix_ms() / 1000)?;
    let listen = async move {
        let tunnel = ForegroundTunnel(OverlayNode::bind(node_config(*secret, relay)).await?);
        let node = &tunnel.0;
        policy(dir, &spec)?;
        node.connect_relay(&spec).await?;
        if !node.has_live_relay_tunnel(relay).await {
            return Err(DaemonError::RelayTunnelRequired);
        }
        // Texts and setup frames can race the confirmation. Their normal
        // queues retry them after cutover. Bound work on unrelated packets.
        for _ in 0..16 {
            let packet = node.recv_message().await;
            if packet.return_route.is_some() || packet.route_id.is_none() {
                continue;
            }
            let AppMessage::DeviceText { payload } = packet.message else {
                continue;
            };
            if payload.len() > 65536 {
                continue;
            }
            policy(dir, &spec)?;
            if let Ok(Outcome::Accepted) = db.device_text(
                Endpoint::Linked,
                contact,
                Action::FinishInbox(&payload, relay.hop_pk),
                unix_ms() / 1000,
                &Envelopes,
            ) {
                return Ok(true);
            }
        }
        Ok(false)
    };
    Ok(async move {
        tokio::time::timeout(Duration::from_secs(7), listen)
            .await
            .unwrap_or(Ok(false))
    })
}

pub(crate) struct ForegroundInbox<'a>(Live<'a>);

#[derive(PartialEq, Eq)]
pub(crate) enum ReplyState {
    Waiting,
    Ready,
    Pending,
    QueuedOffline,
    Renewing,
}

pub(crate) struct CheckResult {
    pub share_replies: bool,
    pub needs_reapproval: bool,
    pub reply: ReplyState,
    pub reply_count: usize,
    pub first_unsent: bool,
    pub established: bool,
    pub expires_at: u64,
    /// Verified receipts in this check, even if later replies still need one.
    pub confirmed_replies: usize,
    pub delivered: bool,
    pub wait_interrupted: bool,
    pub received: usize,
    pub linked_replies: usize,
}

impl<'a> ForegroundInbox<'a> {
    pub(crate) fn new(dir: &'a Path, db: &'a VaultDb, contact: AccountId, relay: RouteHop) -> Self {
        Self(Live {
            dir,
            db,
            contact,
            relay,
            endpoint: Endpoint::Linked,
            save: true,
            inbox: true,
        })
    }

    // Fail closed before binding a socket. A second reply cannot overwrite
    // a queued text, including after a failed request or process restart.
    pub(crate) fn ready(&self, replying: bool) -> Result<Box<Update>> {
        let update = self.0.step(Operation::Poll)?;
        if replying
            && (update.renewing
                || update.needs_reapproval
                || update.remote.is_none()
                || update.first_unsent
                || update.outbound.is_some())
        {
            return Err(DaemonError::InvalidInput(
                "check the linked inbox before replying".into(),
            ));
        }
        Ok(update)
    }

    fn prepare(&self, operation: Operation<'_>) -> Result<Box<Update>> {
        self.ready(true)?;
        device_relay(self.0.dir, &self.0.relay.to_peer_spec())?;
        self.0.step(operation)
    }

    pub(crate) fn stage(&self, text: &str) -> Result<Box<Update>> {
        self.prepare(Operation::Stage(text))
    }

    pub(crate) fn queue(&self, text: &str, after: [u8; 32]) -> Result<Box<Update>> {
        self.0.step(Operation::Queue(text, after))
    }

    pub(crate) fn edit_queued(
        &self,
        position: usize,
        after: [u8; 32],
        text: &str,
    ) -> Result<Box<Update>> {
        self.0.step(Operation::EditQueued(position, after, text))
    }

    pub(crate) fn stop_synced_retry(&self, after: [u8; 32]) -> Result<Box<Update>> {
        self.0.step(Operation::StopSyncedRetry(after))
    }

    pub(crate) fn review_queue(&self, remove: Option<(usize, [u8; 32])>) -> Result<Box<Update>> {
        self.0.step(match remove {
            None => Operation::ReviewQueue,
            Some((position, revision)) => Operation::RemoveQueued(position, revision),
        })
    }

    pub(crate) async fn check(&self, reply: Option<Zeroizing<String>>) -> Result<CheckResult> {
        match reply {
            Some(text) => self.send_reply(text, false).await,
            None => {
                self.listen(self.ready(false)?, SessionInput::CheckInbox)
                    .await
            }
        }
    }

    pub(crate) async fn send_reply(
        &self,
        text: Zeroizing<String>,
        wait_after_reply: bool,
    ) -> Result<CheckResult> {
        let initial = self.prepare(Operation::Send(&text))?;
        drop(text);
        self.listen(initial, SessionInput::SendReply { wait_after_reply })
            .await
    }

    // The caller verified the queue revision under the account lease.
    // Resume the existing queue without staging another copy of its head.
    pub(crate) async fn send_reviewed_and_wait(&self) -> Result<CheckResult> {
        self.listen(
            self.ready(false)?,
            SessionInput::SendReply {
                wait_after_reply: true,
            },
        )
        .await
    }

    pub(crate) async fn receive_only(&self, wait_for_text: bool) -> Result<CheckResult> {
        self.listen(
            self.ready(false)?,
            SessionInput::ReceiveOnly { wait_for_text },
        )
        .await
    }

    pub(crate) fn pending_setup(&self) -> Result<Box<Update>> {
        let initial = self.ready(false)?;
        if initial.remote.is_some() || initial.renewing || initial.needs_reapproval {
            return Err(DaemonError::InvalidInput("inbox setup changed".into()));
        }
        Ok(initial)
    }

    pub(crate) async fn wait_for_setup(&self) -> Result<CheckResult> {
        self.listen(self.pending_setup()?, SessionInput::WaitForSetup)
            .await
    }

    async fn listen(&self, initial: Box<Update>, input: SessionInput) -> Result<CheckResult> {
        let replying = matches!(input, SessionInput::SendReply { .. });
        let follow_up = matches!(
            input,
            SessionInput::SendReply {
                wait_after_reply: true
            }
        );
        let receive_only = input.receive_only();
        let waiting = input.extended_wait();
        let budget = if waiting { INBOX_WAIT } else { INBOX_CHECK };
        let mut connected = false;
        let mut confirmed_replies = 0;
        let mut received = 0;
        let mut linked_replies = 0;
        let mut wait_interrupted = false;
        let deadline = tokio::time::Instant::now() + INBOX_WAIT;
        let mut active = None;
        let exchange = async {
            let tunnel = active.insert(ForegroundTunnel(
                OverlayNode::bind(node_config(*initial.tunnel_secret, &self.0.relay)).await?,
            ));
            self.0
                .exchange(&tunnel.0, input, |event| match event {
                    Event::Connected => connected = true,
                    Event::Delivered => confirmed_replies += 1,
                    Event::Incoming(_) => received += 1,
                    Event::LinkedReply => linked_replies += 1,
                    _ => {}
                })
                .await
        };
        // Allow a full four-second retry interval. The terminal loop uses
        // the same receipt, replay and network checks for both platforms.
        let result = match (tokio::time::timeout(budget, exchange).await, &active) {
            (Ok(Ok(())), Some(tunnel)) if follow_up && confirmed_replies != 0 => {
                // The authenticated receipt ended the normal send. Reuse
                // its tunnel only for receiving, within one total budget.
                let listen = self.0.exchange(
                    &tunnel.0,
                    SessionInput::ReceiveOnly {
                        wait_for_text: true,
                    },
                    |event| match event {
                        Event::Incoming(_) => received += 1,
                        Event::LinkedReply => linked_replies += 1,
                        _ => {}
                    },
                );
                match tokio::time::timeout_at(deadline, listen).await {
                    Ok(Err(DaemonError::Overlay(_) | DaemonError::RemoteTransportDisabled)) => {
                        // Losing the connection cannot undo a verified receipt.
                        wait_interrupted = true;
                        Ok(())
                    }
                    Ok(result) => result,
                    Err(_) => Ok(()),
                }
            }
            (Ok(Err(error)), _) => Err(error),
            _ => Ok(()),
        };
        // A successful bind earlier in the wait is not proof that the
        // final reconnect completed. Keep any verified texts and receipts.
        let delivered = confirmed_replies != 0;
        let disconnected = match &active {
            Some(tunnel) if connected => !tunnel.0.has_live_relay_tunnel(&self.0.relay).await,
            _ => false,
        };
        drop(active);
        let end = self.ready(false)?;
        // A paused sealed reply stays pending even though Poll withholds its wire.
        let pending = end.reply_count != 0;
        if !receive_only
            && !connected
            && !delivered
            && !end.renewing
            && !end.needs_reapproval
            && pending
            && end.outbound == initial.outbound
            && matches!(
                result,
                Ok(()) | Err(DaemonError::Overlay(_) | DaemonError::RemoteTransportDisabled)
            )
        {
            device_relay(self.0.dir, &self.0.relay.to_peer_spec())?;
            return Ok(CheckResult {
                share_replies: end.share_replies,
                needs_reapproval: end.needs_reapproval,
                reply: ReplyState::QueuedOffline,
                reply_count: end.reply_count,
                first_unsent: end.first_unsent,
                established: end.remote.is_some(),
                expires_at: end.expires_at,
                confirmed_replies: 0,
                delivered: false,
                wait_interrupted: false,
                received,
                linked_replies,
            });
        }
        // A contact can have stored even the first reply before the relay
        // drops. Only preserve a send in progress for a transport failure.
        // An unsent draft alone is no evidence of a delivery attempt.
        let awaiting_receipt = !receive_only
            && pending
            && !end.first_unsent
            && !end.renewing
            && !end.needs_reapproval
            && end.outbound.is_some();
        match result {
            Err(DaemonError::Overlay(error))
                if connected && (delivered || awaiting_receipt) && retryable_connection(&error) =>
            {
                wait_interrupted = true;
            }
            other => other?,
        }
        if disconnected
            && (waiting
                || awaiting_receipt
                || (!replying && initial.copy_review)
                || (delivered && (!replying || follow_up)))
        {
            wait_interrupted = true;
        }
        if wait_interrupted && (delivered || awaiting_receipt) {
            device_relay(self.0.dir, &self.0.relay.to_peer_spec())?;
        }
        if !connected || (replying && !pending && !delivered) {
            return Err(DaemonError::RemoteTransportDisabled);
        }
        // Reading a saved page and polling locally never finish a review.
        // Only a completed inbox check under the profile lease does. This
        // does not assert receipt delivery or remove any retry packets.
        if !replying
            && initial.copy_review
            && end.copy_review
            && !disconnected
            && !wait_interrupted
            && !end.renewing
            && !end.needs_reapproval
        {
            self.0
                .step(Operation::FinishCopyReview(initial.expires_at))?;
        }
        Ok(CheckResult {
            share_replies: end.share_replies,
            needs_reapproval: end.needs_reapproval,
            established: end.remote.is_some(),
            reply_count: end.reply_count,
            first_unsent: end.first_unsent,
            reply: if end.renewing {
                ReplyState::Renewing
            } else if pending {
                ReplyState::Pending
            } else if end.remote.is_some() && !end.needs_reapproval {
                ReplyState::Ready
            } else {
                ReplyState::Waiting
            },
            expires_at: end.expires_at,
            confirmed_replies,
            delivered: delivered && !pending,
            wait_interrupted,
            received,
            linked_replies,
        })
    }
}

/// Storage choice made by all three parties when creating the grant.
#[derive(Clone, Copy)]
pub enum Mode<'a> {
    /// Temporary exchange on the selected router.
    Temporary(&'a str),
    /// Persist and synchronize delivered texts on the selected router.
    Saved(&'a str),
    /// Receive new regular texts and reply from a linked profile.
    Inbox(&'a str),
}

/// Run one stopped-profile preview until the input closes or the grant expires.
/// The selected device belongs to the remote owner when acting as the peer.
///
/// # Errors
/// Refuses a wrong pin, unavailable tunnel, disallowed profile or invalid grant.
#[cfg(target_os = "linux")]
pub fn run(
    dir: &Path,
    pass: &[u8],
    contact: AccountId,
    device: Option<[u8; 32]>,
    mode: Mode<'_>,
    input: mpsc::Receiver<Zeroizing<String>>,
    report: impl FnMut(Event<'_>),
) -> Result<()> {
    let (spec, save, inbox) = match mode {
        Mode::Temporary(spec) => (spec, false, false),
        Mode::Saved(spec) => (spec, true, false),
        Mode::Inbox(spec) if device.is_none() => (spec, true, true),
        Mode::Inbox(_) => return Err(DaemonError::RemoteTransportDisabled),
    };
    let relay = device_relay(dir, spec)?;
    let start = |db: &VaultDb, endpoint: Endpoint<'_>| {
        let session = Live {
            save,
            inbox,
            dir,
            db,
            endpoint,
            contact,
            relay,
        };
        let initial = session.step(Operation::Poll)?;
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let node =
                    OverlayNode::bind(node_config(*initial.tunnel_secret, &session.relay)).await?;
                let result = session
                    .exchange(&node, SessionInput::Terminal(input), report)
                    .await;
                node.shutdown();
                result
            })
    };
    if let Some(key) = device {
        config::with_personal_device_vault(dir, pass, |db, identity| {
            start(db, Endpoint::Peer(identity, key))
        })
    } else {
        let db = config::open_device_link(&dir.join("device-link"), pass)?;
        let _lease = config::lock_link_profile(dir)?;
        start(&db, Endpoint::Linked)
    }
}
