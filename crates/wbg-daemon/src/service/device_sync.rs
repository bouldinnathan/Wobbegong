//! Deliver saved texts and withdrawals only through an approved router.
//! The sender retains ciphertext until the destination vault proves receipt.
use super::{
    AppMessage, DaemonCore, OUTBOX_PUSH_RETRY_MS, OutboxEntry, PrivateRoute, Result, VaultDb,
    dm_retry_delay_ms, unix_ms,
};
use crate::{device_chat::Envelopes, device_live, dm_route, types::OutboxJournalTask};
use serde_json::json;
use std::sync::Arc;
use wbg_vault::vault::device_link::{
    chat::{
        Handoff,
        inbox::{Delivery, INBOX_BATCH_LIMIT},
        sync::Reply,
    },
    history::feed::Request,
};

enum Destination<'a> {
    VerifiedAccount,
    #[cfg(target_os = "linux")]
    InboxApproval([u8; 32], u64),
    Inbox(&'a str),
    ActiveChat(&'a str, [u8; 32]),
}

// Only a queued withdrawal may use a signed ephemeral return hop. Keep
// account copies and general journal tasks out of the live terminal.
pub(crate) fn pending_notice(
    vault: &VaultDb,
    id: &str,
    peer: &str,
    pin: [u8; 32],
) -> Result<Option<Vec<u8>>> {
    if !id.starts_with("device-notice:") || vault.device_sync_relay(id, peer)? != Some(pin) {
        return Ok(None);
    }
    let Some(row) = vault.get_outbox_entry(id)?.filter(|r| r.target_id == peer) else {
        return Ok(None);
    };
    let OutboxJournalTask::RoutePush {
        message: AppMessage::DeviceSync { payload },
        peer_id: Some(target),
        route_bytes,
        tunnel_only: true,
    } = super::decode_cbor_slice(&row.packet_bytes)?
    else {
        return Ok(None);
    };
    Ok((target == peer && route_bytes.is_empty() && payload.len() <= 65536).then_some(payload))
}

impl DaemonCore {
    async fn inbox_routers(&self) -> Vec<super::RouteHop> {
        let mut pins = Vec::new();
        if self.managed_mesh() || self.network.offline() || self.network.strict() {
            return pins;
        }
        for router in self.client_routers().await {
            if super::device_relay(&self.config.data_dir, &router.to_peer_spec()).is_ok()
                && self.overlay.has_live_relay_tunnel(&router).await
            {
                pins.push(router);
            }
        }
        pins
    }

    async fn send_inbox(&self, router: &super::RouteHop, delivery: Delivery) -> Result<()> {
        let Some(payload) = delivery.wire else {
            return Ok(());
        };
        if router.hop_pk != delivery.relay || payload.len() > 65536 {
            return Ok(());
        }
        let path = device_live::route(router, delivery.remote)?;
        self.overlay
            .send_message_route(
                Some(&wbg_overlay::SafetyRoute::empty()),
                &path,
                AppMessage::DeviceText { payload },
            )
            .await?;
        Ok(())
    }

    pub(super) async fn flush_device_inboxes(&self, vault: &Arc<VaultDb>) -> Result<()> {
        let now = unix_ms();
        let mut due = vault.due_inbox_texts(now)?;
        if due.is_empty() {
            return Ok(());
        }
        let routers = self.inbox_routers().await;
        if routers.is_empty() {
            return Ok(());
        }
        // A disconnected router never advances its retry clock. If it
        // occupies a slot in a full batch, look beyond that batch for
        // other devices without consuming or rescheduling offline copies.
        if due.len() == INBOX_BATCH_LIMIT
            && due
                .iter()
                .any(|p| !routers.iter().any(|r| r.hop_pk == p.relay))
        {
            let pins = routers.iter().map(|r| r.hop_pk).collect::<Vec<_>>();
            due = vault.due_inbox_texts_on(now, &pins)?;
        }
        for pending in due {
            let Some(router) = routers.iter().find(|r| r.hop_pk == pending.relay) else {
                continue;
            };
            let delivery = {
                let guard = self.unlocked.lock().await;
                let Some(rt) = guard.as_ref().filter(|rt| Arc::ptr_eq(&rt.vault, vault)) else {
                    return Ok(());
                };
                vault.prepare_inbox_text(
                    &rt.identity,
                    self.overlay.hop_public_key(),
                    &pending,
                    unix_ms(),
                    &Envelopes,
                )
            };
            // A missing tunnel or stale grant must not stall another device.
            if let Ok(copy) = delivery {
                let _ = self.send_inbox(router, copy).await;
            }
        }
        Ok(())
    }

    pub(super) async fn accept_inbox_text(&self, payload: &[u8]) -> Result<()> {
        if payload.len() > 16384 {
            return Ok(());
        }
        let routers = self.inbox_routers().await;
        if routers.is_empty() {
            return Ok(());
        }
        let pins = routers.iter().map(|r| r.hop_pk).collect::<Vec<_>>();
        let delivery = {
            let guard = self.unlocked.lock().await;
            let Some(rt) = guard.as_ref() else {
                return Ok(());
            };
            let delivery = rt.vault.receive_inbox_text(
                &rt.identity,
                self.overlay.hop_public_key(),
                &pins,
                payload,
                unix_ms() / 1000,
                &Envelopes,
            )?;
            if let Some(id) = &delivery.message_id
                && let Some(record) = rt.vault.get_message(id)?
            {
                let view = Self::build_message_view(&rt.vault, &record)?;
                self.emit_event(
                    "dm_message",
                    json!({"contact_id":delivery.contact,"message":view}),
                );
            }
            if let Some(next) = &delivery.next_text {
                // Keep the same unlocked profile. The receipt is already
                // committed, so a failed send can use the normal retry path.
                rt.vault.prepare_inbox_text(
                    &rt.identity,
                    self.overlay.hop_public_key(),
                    next,
                    unix_ms(),
                    &Envelopes,
                )?
            } else {
                delivery
            }
        };
        // Only an incoming reply adds a return copy for the original.
        if delivery.message_id.is_some() {
            self.outbox_notify.notify_one();
        }
        if let Some(router) = routers.iter().find(|r| r.hop_pk == delivery.relay) {
            self.send_inbox(router, delivery).await?;
        }
        Ok(())
    }

    pub(super) async fn answer_device_history(&self, payload: &[u8]) -> Result<()> {
        if self.managed_mesh()
            || self.network.offline()
            || self.network.strict()
            || payload.len() > 4096
        {
            return Ok(());
        }
        let (vault, bytes) = {
            let guard = self.unlocked.lock().await;
            let Some(rt) = guard.as_ref() else {
                return Ok(());
            };
            (
                Arc::clone(&rt.vault),
                Envelopes.open(&rt.identity, payload)?,
            )
        };
        let owner = self.overlay.hop_public_key();
        if bytes.starts_with(wbg_vault::vault::device_link::chat::ROUTED_REQUEST) {
            let pins = self
                .inbox_routers()
                .await
                .into_iter()
                .map(|r| r.hop_pk)
                .collect::<Vec<_>>();
            let guard = self.unlocked.lock().await;
            if let Some(rt) = guard.as_ref().filter(|rt| Arc::ptr_eq(&rt.vault, &vault)) {
                vault.receive_inbox_proposal(
                    &rt.identity,
                    owner,
                    &pins,
                    &bytes,
                    unix_ms() / 1000,
                )?;
            }
            return Ok(());
        }
        let request = Request::parse(&bytes, owner)?;
        // An incoming request cannot add a router, choose a direct address,
        // or trigger discovery. The signed grant must name this active pin.
        let Some(router) = self
            .client_routers()
            .await
            .into_iter()
            .find(|r| r.hop_pk == request.relay())
        else {
            return Ok(());
        };
        if !self.overlay.has_live_relay_tunnel(&router).await
            || super::device_relay(&self.config.data_dir, &router.to_peer_spec()).is_err()
        {
            return Ok(());
        }
        let wire = {
            let guard = self.unlocked.lock().await;
            let Some(rt) = guard.as_ref().filter(|rt| Arc::ptr_eq(&rt.vault, &vault)) else {
                return Ok(());
            };
            vault.answer_history_pull(
                &rt.identity,
                &request,
                unix_ms() / 1000,
                |recipient, bytes| Envelopes.seal(recipient, bytes),
            )?
        };
        let path = device_live::route(&router, request.hop())?;
        self.overlay
            .send_message_route(
                Some(&wbg_overlay::SafetyRoute::empty()),
                &path,
                AppMessage::DeviceHistory { payload: wire },
            )
            .await?;
        Ok(())
    }

    async fn send_device_copy(
        &self,
        vault: &Arc<VaultDb>,
        peer: &str,
        pin: [u8; 32],
        destination: Destination<'_>,
        payload: Vec<u8>,
    ) -> Result<bool> {
        if self.managed_mesh()
            || self.network.offline()
            || self.network.strict()
            || payload.len() > 65536
        {
            return Ok(false);
        }
        let Some(contact) = vault.get_contact(peer)?.filter(|c| c.verified) else {
            return Ok(false);
        };
        let Ok(stored) = PrivateRoute::from_bytes(&contact.route_blob) else {
            return Ok(false);
        };
        let route = self
            .preferred_dm_route(peer, &stored, vault)
            .await?
            .unwrap_or(stored);
        if !dm_route::is_relay_tunnel_route(&route, self.config.allows_remote_overlay()) {
            return Ok(false);
        }
        let router = &route.hops[0];
        if router.hop_pk != pin
            || !self.overlay.has_live_relay_tunnel(router).await
            || !self.client_routers().await.contains(router)
            || super::device_relay(&self.config.data_dir, &router.to_peer_spec()).is_err()
        {
            return Ok(false);
        }
        {
            let guard = self.unlocked.lock().await;
            let Some(rt) = guard.as_ref().filter(|rt| Arc::ptr_eq(&rt.vault, vault)) else {
                return Ok(false);
            };
            if !rt.authorized_dm_contact(peer)?.verified {
                return Ok(false);
            }
            #[cfg(target_os = "linux")]
            if let Destination::InboxApproval(device, generation) = destination
                && (*self.vault_lock_generation.borrow() != generation
                    || *self.shutdown_tx.borrow()
                    || !vault.device_approvals()?.contains(&device))
            {
                return Ok(false);
            }
            if let Destination::Inbox(id) | Destination::ActiveChat(id, _) = destination
                && vault.device_sync_relay(id, peer)? != Some(pin)
            {
                return Ok(false);
            }
        }
        let route = match destination {
            Destination::ActiveChat(_, hop) => device_live::route(router, hop)?,
            _ => route,
        };
        // The outer envelope is rebuilt on each retry. No direct address,
        // alternative router, or account return path is sent with the copy.
        self.overlay
            .send_message_route(
                Some(&wbg_overlay::SafetyRoute::empty()),
                &route,
                AppMessage::DeviceSync { payload },
            )
            .await?;
        Ok(true)
    }

    #[cfg(target_os = "linux")]
    pub(super) async fn send_inbox_approval(
        &self,
        vault: &Arc<VaultDb>,
        contact: &str,
        pin: [u8; 32],
        device: [u8; 32],
        generation: u64,
        payload: Vec<u8>,
    ) -> bool {
        matches!(
            tokio::time::timeout(
                std::time::Duration::from_secs(7),
                self.send_device_copy(
                    vault,
                    contact,
                    pin,
                    Destination::InboxApproval(device, generation),
                    payload
                ),
            )
            .await,
            Ok(Ok(true))
        )
    }

    // The network callback needs the unlocked account lock to apply the
    // signed withdrawal. Never retain that lock while awaiting the peer.
    pub(super) async fn check_missed_revocation(
        &self,
        vault: &Arc<VaultDb>,
        contact: &str,
        pin: [u8; 32],
        payload: Vec<u8>,
        device: [u8; 32],
        generation: u64,
    ) -> Result<bool> {
        use tokio::time::{Duration, Instant, sleep, timeout_at};
        let deadline = Instant::now() + Duration::from_secs(7);
        let send =
            self.send_device_copy(vault, contact, pin, Destination::VerifiedAccount, payload);
        if let Ok(result) = timeout_at(deadline, send).await {
            result?;
        }
        loop {
            {
                let guard = self.unlocked.lock().await;
                let rt = guard
                    .as_ref()
                    .filter(|rt| Arc::ptr_eq(&rt.vault, vault))
                    .ok_or(super::DaemonError::VaultLocked)?;
                if *self.vault_lock_generation.borrow() != generation || *self.shutdown_tx.borrow()
                {
                    return Err(super::DaemonError::VaultLocked);
                }
                if !vault.device_approvals()?.contains(&device) {
                    vault.device_revocation_notice(&rt.identity, &device)?;
                    self.outbox_notify.notify_one();
                    return Ok(true);
                }
            }
            if Instant::now() >= deadline {
                return Ok(false);
            }
            sleep(Duration::from_millis(200)).await;
        }
    }

    pub(super) async fn flush_device_copy(
        &self,
        vault: &Arc<VaultDb>,
        entry: &OutboxEntry,
        payload: Vec<u8>,
    ) -> Result<()> {
        let id = &entry.entry_id;
        let Some(pin) = vault.device_sync_relay(id, &entry.target_id)? else {
            vault.ack_outbox_entry(id)?;
            return Ok(());
        };
        let delay = dm_retry_delay_ms(entry.attempts, OUTBOX_PUSH_RETRY_MS);
        vault.mark_outbox_attempt(id, unix_ms().saturating_add(delay))?;
        // A failed connection must not block ordinary DMs to this contact.
        let _ = self
            .send_device_copy(
                vault,
                &entry.target_id,
                pin,
                Destination::Inbox(id),
                payload,
            )
            .await;
        Ok(())
    }

    pub(super) async fn accept_device_copy(&self, payload: &[u8]) -> Result<()> {
        if self.managed_mesh() || self.network.offline() || self.network.strict() {
            return Ok(());
        }
        let pins = self
            .inbox_routers()
            .await
            .into_iter()
            .map(|r| r.hop_pk)
            .collect::<Vec<_>>();
        let (vault, copy) = {
            let guard = self.unlocked.lock().await;
            let Some(rt) = guard.as_ref() else {
                return Ok(());
            };
            let Some(copy) = rt.vault.receive_device_sync_on(
                &rt.identity,
                payload,
                &pins,
                unix_ms() / 1000,
                &Envelopes,
            )?
            else {
                return Ok(());
            };
            if let Some(id) = &copy.message_id
                && let Some(record) = rt.vault.get_message(id)?
            {
                let view = Self::build_message_view(&rt.vault, &record)?;
                self.emit_event(
                    "dm_message",
                    json!({"contact_id":copy.contact,"message":view}),
                );
            }
            (Arc::clone(&rt.vault), copy)
        };
        match copy.reply {
            Reply::Receipt(payload) => self
                .send_device_copy(
                    &vault,
                    &copy.contact,
                    copy.relay,
                    Destination::VerifiedAccount,
                    payload,
                )
                .await
                .map(|_| ()),
            Reply::PendingNotice { entry, hop } => {
                let Some(payload) = pending_notice(&vault, &entry, &copy.contact, copy.relay)?
                else {
                    return Ok(());
                };
                self.send_device_copy(
                    &vault,
                    &copy.contact,
                    copy.relay,
                    Destination::ActiveChat(&entry, hop),
                    payload,
                )
                .await
                .map(|_| ())
            }
        }
    }
}
