//! Pair-scoped relay route updates for verified DM contacts.

use std::sync::{Arc, Weak};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use futures_util::{StreamExt, stream::FuturesUnordered};
use serde::{Deserialize, Serialize};
use wbg_crypto::{AccountId, IdentityDescriptor, IdentityKeyPair};
use wbg_dht::{DhtSchema, RecordCapability, SignedSubkey};
use wbg_overlay::{AppCall, AppMessage, AppReply, PrivateRoute, RouteHop, format_tunnel_addr};
use wbg_vault::{ContactRecord, OutboxEntry, VaultDb};
use zeroize::Zeroizing;

use crate::config::is_loopback_peer_spec;
use crate::error::{DaemonError, Result};
use crate::service::{
    DaemonCore, OUTBOX_PUSH_RETRY_MS, UnlockedRuntime, decode_cbor_slice, dm_retry_delay_ms,
    encode_cbor_vec, unix_ms,
};

const ROUTE_SLOT: u16 = 0;
const ROUTE_IO_TIMEOUT: Duration = Duration::from_secs(2);
const ROUTE_RELAY_LIMIT: usize = 4;
const ROUTE_LIFETIME_MS: u64 = 24 * 60 * 60 * 1000;
const CLOCK_SKEW_MS: u64 = 5 * 60 * 1000;
const SIGNED_CONTEXT: &[u8] = b"wbg.v1.dm-route.identity-signature\0";

#[derive(Serialize, Deserialize)]
struct RouteAnnouncement {
    route_bytes: Vec<u8>,
    signature: Vec<u8>,
    #[serde(default)]
    validity: Option<RouteValidity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    alternates: Option<AlternateRelays>,
}

#[derive(Serialize, Deserialize)]
struct AlternateRelays {
    keys: Vec<[u8; 32]>,
    signature: Vec<u8>,
}

struct VerifiedRoutes {
    primary: PrivateRoute,
    alternates: Vec<[u8; 32]>,
}

#[derive(Serialize, Deserialize)]
struct RouteValidity {
    expires_ms: u64,
    signature: Vec<u8>,
}

// Preserve the v1 DHT proof for existing readers. Bind the lifetime to that
// exact signature, which already covers the pair, sequence and route bytes.
fn validity_input(signature: &[u8], expires_ms: u64) -> Vec<u8> {
    [
        b"wbg.v1.dm-route.valid-until\0".as_slice(),
        signature,
        &expires_ms.to_be_bytes(),
    ]
    .concat()
}

// Sign the ordered fallback keys separately so existing clients can still
// verify the primary. Endpoints always come from the sender's own pins.
fn alternates_input(signature: &[u8], expires_ms: u64, keys: &[[u8; 32]]) -> Vec<u8> {
    [
        b"wbg.v1.dm-route.alternates\0".as_slice(),
        signature,
        &expires_ms.to_be_bytes(),
        keys.as_flattened(),
    ]
    .concat()
}

fn route_keys(
    identity: &IdentityKeyPair,
    peer: &IdentityDescriptor,
    author: AccountId,
    recipient: AccountId,
) -> Result<(RecordCapability, SigningKey)> {
    let dh = identity.diffie_hellman(&peer.x25519_pk)?;
    let ids = [author.to_bytes(), recipient.to_bytes()].concat();
    let derive = |domain: &[u8]| {
        let mut hasher = blake3::Hasher::new_keyed(&dh);
        hasher.update(domain);
        hasher.update(&ids);
        Zeroizing::new(*hasher.finalize().as_bytes())
    };
    let signing_key = SigningKey::from_bytes(&derive(b"wbg.v1.dm-route.dht-writer\0"));
    let encryption_key = derive(b"wbg.v1.dm-route.dht-encryption\0");
    let capability = RecordCapability::from_deterministic_seed(
        signing_key.verifying_key().to_bytes(),
        DhtSchema::SingleOwner { subkey_count: 1 },
        &encryption_key,
    )?;
    Ok((capability, signing_key))
}

fn verified_descriptor(contact: &ContactRecord) -> Option<IdentityDescriptor> {
    let peer = IdentityDescriptor::from_bytes(&contact.descriptor_cbor).ok()?;
    (contact.verified && peer.account_id().to_wbg0_string() == contact.contact_id).then_some(peer)
}

fn signature_input(cap: &RecordCapability, seq: u64, route: &[u8]) -> Vec<u8> {
    [
        SIGNED_CONTEXT,
        cap.record_id.as_bytes(),
        &seq.to_be_bytes(),
        route,
    ]
    .concat()
}

fn seal_route(
    cap: &RecordCapability,
    writer: &SigningKey,
    author: &IdentityKeyPair,
    seq: u64,
    route_bytes: Vec<u8>,
    keys: &[[u8; 32]],
) -> Result<SignedSubkey> {
    let signature = author
        .sign(&signature_input(cap, seq, &route_bytes))
        .to_vec();
    let expires_ms = unix_ms().saturating_add(ROUTE_LIFETIME_MS);
    let validity = RouteValidity {
        expires_ms,
        signature: author
            .sign(&validity_input(&signature, expires_ms))
            .to_vec(),
    };
    let plaintext = Zeroizing::new(encode_cbor_vec(&RouteAnnouncement {
        alternates: (!keys.is_empty()).then(|| AlternateRelays {
            keys: keys.to_vec(),
            signature: author
                .sign(&alternates_input(&signature, expires_ms, keys))
                .to_vec(),
        }),
        route_bytes,
        signature,
        validity: Some(validity),
    })?);
    Ok(cap.seal_subkey(ROUTE_SLOT, seq, writer, &plaintext)?)
}

#[cfg(test)]
fn open_route(
    cap: &RecordCapability,
    author: &IdentityDescriptor,
    entry: &SignedSubkey,
    allow_remote: bool,
) -> Option<PrivateRoute> {
    Some(open_route_at(cap, author, entry, allow_remote, unix_ms(), false)?.primary)
}

fn open_route_at(
    cap: &RecordCapability,
    author: &IdentityDescriptor,
    entry: &SignedSubkey,
    allow_remote: bool,
    now: u64,
    require_expiry: bool,
) -> Option<VerifiedRoutes> {
    if entry.subkey != ROUTE_SLOT {
        return None;
    }
    let plaintext = Zeroizing::new(cap.open_subkey(entry).ok()?);
    let announced: RouteAnnouncement = decode_cbor_slice(&plaintext).ok()?;
    if let Some(validity) = &announced.validity {
        if validity.expires_ms <= now
            || validity.expires_ms > now.saturating_add(ROUTE_LIFETIME_MS + CLOCK_SKEW_MS)
        {
            return None;
        }
        author
            .verify_message(
                &validity_input(&announced.signature, validity.expires_ms),
                validity.signature.as_slice().try_into().ok()?,
            )
            .ok()?;
    } else if require_expiry {
        return None;
    }
    // Both endpoints know the outer DHT keys. The inner signature is what
    // authenticates which contact published this route, slot and sequence.
    author
        .verify_message(
            &signature_input(cap, entry.seq, &announced.route_bytes),
            announced.signature.as_slice().try_into().ok()?,
        )
        .ok()?;
    let primary = PrivateRoute::from_bytes(&announced.route_bytes).ok()?;
    if !is_relay_tunnel_route(&primary, allow_remote) {
        return None;
    }
    let alternates = if let Some(extra) = announced.alternates {
        let expires = announced.validity?.expires_ms;
        if !(1..ROUTE_RELAY_LIMIT).contains(&extra.keys.len())
            || extra.keys.iter().enumerate().any(|(i, key)| {
                primary.hops.iter().any(|hop| hop.hop_pk == *key) || extra.keys[..i].contains(key)
            })
        {
            return None;
        }
        author
            .verify_message(
                &alternates_input(&announced.signature, expires, &extra.keys),
                extra.signature.as_slice().try_into().ok()?,
            )
            .ok()?;
        extra.keys
    } else {
        Vec::new()
    };
    Some(VerifiedRoutes {
        primary,
        alternates,
    })
}

pub(crate) fn is_relay_tunnel_route(route: &PrivateRoute, allow_remote: bool) -> bool {
    let [relay, terminal] = route.hops.as_slice() else {
        return false;
    };
    let relay_allowed = if allow_remote {
        crate::config::is_pinned_remote_peer_spec(&relay.to_peer_spec())
            && !relay.addr.contains('#')
    } else {
        is_loopback_peer_spec(&relay.addr)
    };
    relay_allowed
        && relay.hop_pk != route.target_pk
        && terminal.hop_pk == route.target_pk
        && terminal.addr == format_tunnel_addr(&route.target_pk)
}

fn cached_verified_dm_routes(
    rt: &UnlockedRuntime,
    peer_id: &str,
    allow_remote: bool,
) -> Option<VerifiedRoutes> {
    let contact = rt.vault.get_contact(peer_id).ok()??;
    let peer = verified_descriptor(&contact)?;
    let (seq, bytes) = rt.vault.verified_dm_route(peer_id).ok()??;
    let entry = SignedSubkey::from_cbor_bytes(&bytes).ok()?;
    if seq == 0 || seq != entry.seq {
        return None;
    }
    let (cap, _) = route_keys(&rt.identity, &peer, peer.account_id(), rt.account_id).ok()?;
    // A legacy record has no lifetime. Only a fresh directory lookup may use
    // one, never an old local cache in preference to the contact's own route.
    open_route_at(&cap, &peer, &entry, allow_remote, unix_ms(), true)
        .filter(|routes| rt.check_mesh_route(peer_id, &routes.primary).is_ok())
}

fn update_destination(
    rt: &UnlockedRuntime,
    contact: &ContactRecord,
    allow_remote: bool,
) -> Option<PrivateRoute> {
    let local = rt.private_route.hops.first()?;
    cached_verified_dm_routes(rt, &contact.contact_id, allow_remote)
        .map(|routes| routes.primary)
        .or_else(|| PrivateRoute::from_bytes(&contact.route_blob).ok())
        .filter(|route| rt.check_mesh_route(&contact.contact_id, route).is_ok())
        .filter(|route| {
            is_relay_tunnel_route(route, allow_remote) && route.hops[0].hop_pk != local.hop_pk
        })
}

fn current_update_destination(
    rt: &UnlockedRuntime,
    contact: &ContactRecord,
    message: &AppMessage,
    allow_remote: bool,
) -> Option<PrivateRoute> {
    let AppMessage::DmRouteUpdate {
        sender_id,
        signed_record,
    } = message
    else {
        return None;
    };
    if *sender_id != rt.account_id.to_bytes() || signed_record.len() > 8192 {
        return None;
    }
    let peer = verified_descriptor(contact)?;
    let (cap, _) = route_keys(&rt.identity, &peer, rt.account_id, peer.account_id()).ok()?;
    let entry = SignedSubkey::from_cbor_bytes(signed_record).ok()?;
    let advertised = open_route_at(&cap, &rt.descriptor, &entry, allow_remote, unix_ms(), true)?;
    if advertised.primary != rt.private_route {
        return None;
    }
    update_destination(rt, contact, allow_remote)
}

struct PublishedRoute {
    peer_id: String,
    owner_pk: [u8; 32],
    entry: SignedSubkey,
}

impl PublishedRoute {
    async fn send(
        &self,
        core: &DaemonCore,
        relay: &RouteHop,
        session: &Weak<VaultDb>,
    ) -> Result<()> {
        let register = AppCall::DhtRegister {
            owner_pk: self.owner_pk,
            schema_cbor: DhtSchema::SingleOwner { subkey_count: 1 }.to_canonical_cbor()?,
        };
        let _ = core.overlay.call_direct(relay, register).await?;
        core.ensure_route_session(session, &self.peer_id).await?;
        let update = AppCall::DhtPut {
            record_id: self.entry.record_id.to_bytes(),
            subkey: ROUTE_SLOT,
            seq: self.entry.seq,
            signed_subkey_cbor: self.entry.to_cbor_bytes()?,
        };
        let _ = core.overlay.call_direct(relay, update).await?;
        Ok(())
    }
}

impl DaemonCore {
    pub(crate) async fn live_dm_relay_keys(&self, relays: &[RouteHop]) -> Vec<[u8; 32]> {
        if !self.dm_alternates_allowed() {
            return Vec::new();
        }
        let Ok(pins) = crate::config::read_saved_relays(&self.config.data_dir) else {
            return Vec::new();
        };
        let mut keys = Vec::new();
        for relay in relays {
            if !keys.contains(&relay.hop_pk)
                && self.is_explicitly_pinned_remote_relay(&relay.to_peer_spec(), &pins)
                && self.overlay.has_live_relay_tunnel(relay).await
            {
                keys.push(relay.hop_pk);
            }
        }
        keys
    }

    pub(crate) async fn verified_dm_alternates(
        &self,
        vault: &VaultDb,
        peer_id: &str,
        dest: &PrivateRoute,
    ) -> Vec<[u8; 32]> {
        if !self.dm_alternates_allowed() {
            return Vec::new();
        }
        let guard = self.unlocked.lock().await;
        guard
            .as_ref()
            .filter(|rt| {
                std::ptr::eq(rt.vault.as_ref(), vault) && rt.ensure_dm_allowed(peer_id).is_ok()
            })
            .and_then(|rt| {
                cached_verified_dm_routes(rt, peer_id, self.config.allows_remote_overlay())
            })
            .filter(|routes| routes.primary == *dest)
            .map(|routes| routes.alternates)
            .unwrap_or_default()
    }

    async fn reachable_dm_routes(&self, relays: &[RouteHop], routes: &VerifiedRoutes) -> bool {
        relays.contains(&routes.primary.hops[0])
            || (!routes.alternates.is_empty()
                && self
                    .live_dm_relay_keys(relays)
                    .await
                    .iter()
                    .any(|key| routes.alternates.contains(key)))
            || self.reachable_dm_entry(relays, &routes.primary).await
    }

    pub(crate) async fn publish_verified_dm_routes(&self, peer_id: Option<&str>) -> Result<()> {
        let mut relays = self.client_routers().await;
        if relays.is_empty() {
            return Ok(());
        }
        let mut alternates = self.live_dm_relay_keys(&relays).await;
        let (updates, session) = {
            let guard = self.unlocked.lock().await;
            let Some(rt) = guard.as_ref() else {
                return Ok(());
            };
            if !is_relay_tunnel_route(&rt.private_route, self.config.allows_remote_overlay()) {
                return Ok(());
            }
            let first_hop = &rt.private_route.hops[0];
            if !relays.contains(first_hop) {
                return Ok(());
            }
            relays.sort_by_key(|relay| relay != first_hop);
            relays.truncate(ROUTE_RELAY_LIMIT);
            alternates.retain(|key| *key != first_hop.hop_pk && *key != rt.private_route.target_pk);
            alternates.truncate(ROUTE_RELAY_LIMIT - 1);
            let contacts = match peer_id {
                Some(id) => rt.vault.get_contact(id)?.into_iter().collect(),
                None => rt.vault.list_contacts()?,
            };
            let mut updates = Vec::new();
            let route_bytes = rt.private_route.to_bytes()?;
            for contact in &contacts {
                if rt.vault.dm_blocked(&contact.contact_id)?
                    || rt.check_mesh_contact(contact).is_err()
                {
                    continue;
                }
                let Some(peer) = verified_descriptor(contact) else {
                    continue;
                };
                let Ok((cap, writer)) =
                    route_keys(&rt.identity, &peer, rt.account_id, peer.account_id())
                else {
                    continue;
                };
                let seq = rt.vault.next_local_seq()?;
                let entry = seal_route(
                    &cap,
                    &writer,
                    &rt.identity,
                    seq,
                    route_bytes.clone(),
                    &alternates,
                )?;
                // Separate routers need not share a DHT. Send the encrypted
                // record only to this contact over an approved forwarding path.
                // Replace the last unsent announcement while holding the
                // session lock that assigned its sequence. A slower earlier
                // publication must never overwrite a later primary switch.
                if self.relay_forwarding_allowed()
                    && let Some(route) =
                        update_destination(rt, &contact, self.config.allows_remote_overlay())
                {
                    let pending = self.route_push_outbox_entry(
                        format!("route:{}", contact.contact_id),
                        Some(contact.contact_id.clone()),
                        Some(&route),
                        AppMessage::DmRouteUpdate {
                            sender_id: rt.account_id.to_bytes(),
                            signed_record: entry.to_cbor_bytes()?,
                        },
                        0,
                    )?;
                    rt.vault.enqueue_outbox(&pending)?;
                    self.outbox_notify.notify_one();
                }
                updates.push(PublishedRoute {
                    peer_id: contact.contact_id.clone(),
                    owner_pk: cap.owner_pk,
                    entry,
                });
            }
            (updates, Arc::downgrade(&rt.vault))
        };
        for update in &updates {
            match self.ensure_route_session(&session, &update.peer_id).await {
                Ok(()) => {}
                Err(DaemonError::DmContactBlocked) => continue,
                Err(DaemonError::VaultLocked) => break,
                Err(err) => return Err(err),
            }
            let mut jobs = FuturesUnordered::new();
            for relay in &relays {
                jobs.push(tokio::time::timeout(
                    ROUTE_IO_TIMEOUT,
                    update.send(self, relay, &session),
                ));
            }
            while jobs.next().await.is_some() {}
        }
        Ok(())
    }

    async fn ensure_route_session(&self, session: &Weak<VaultDb>, peer_id: &str) -> Result<()> {
        self.unlocked
            .lock()
            .await
            .as_ref()
            .filter(|rt| session.ptr_eq(&Arc::downgrade(&rt.vault)))
            .ok_or(DaemonError::VaultLocked)?
            .ensure_dm_allowed(peer_id)
    }

    pub(crate) async fn flush_dm_route_update(
        &self,
        vault: &Arc<VaultDb>,
        pending: &OutboxEntry,
        message: AppMessage,
    ) -> Result<()> {
        let still_pending = || -> Result<bool> {
            Ok(vault
                .get_outbox_entry(&pending.entry_id)?
                .is_some_and(|current| current.packet_bytes == pending.packet_bytes))
        };
        let route = {
            let guard = self.unlocked.lock().await;
            let Some(rt) = guard.as_ref().filter(|rt| Arc::ptr_eq(&rt.vault, vault)) else {
                return Ok(());
            };
            if !still_pending()? {
                return Ok(());
            }
            if vault.dm_blocked(&pending.target_id)? {
                vault.ack_outbox_entry(&pending.entry_id)?;
                return Ok(());
            }
            // Resolve again in case the recipient also moved during the outage.
            // Neither a saved journal entry nor an old route constitutes consent.
            let route = vault
                .get_contact(&pending.target_id)?
                .filter(|_| self.relay_forwarding_allowed())
                .and_then(|contact| {
                    current_update_destination(
                        rt,
                        &contact,
                        &message,
                        self.config.allows_remote_overlay(),
                    )
                });
            let Some(route) = route else {
                vault.ack_outbox_entry(&pending.entry_id)?;
                return Ok(());
            };
            route
        };
        let sent = matches!(
            tokio::time::timeout(
                ROUTE_IO_TIMEOUT,
                self.send_route_message_report_for(
                    &route,
                    message,
                    Some((vault, &pending.target_id))
                ),
            )
            .await,
            Ok(Ok(_))
        );
        {
            // A rebind may have replaced this packet during the send. Only
            // remove or reschedule the exact announcement that was attempted.
            let guard = self.unlocked.lock().await;
            if !guard
                .as_ref()
                .is_some_and(|rt| Arc::ptr_eq(&rt.vault, vault))
                || !still_pending()?
            {
                return Ok(());
            }
            if sent || vault.dm_blocked(&pending.target_id)? {
                vault.ack_outbox_entry(&pending.entry_id)?;
                return Ok(());
            }
            let delay = dm_retry_delay_ms(pending.attempts, OUTBOX_PUSH_RETRY_MS);
            vault.mark_outbox_attempt(&pending.entry_id, unix_ms().saturating_add(delay))?;
        }
        self.watch_dm_path(&pending.target_id, &route).await;
        Ok(())
    }

    pub(crate) async fn receive_dm_route(&self, sender_id: [u8; 32], bytes: &[u8]) -> Option<bool> {
        if bytes.len() > 8192 {
            return None;
        }
        let peer_id = AccountId(sender_id).to_wbg0_string();
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref()?;
        rt.ensure_dm_allowed(&peer_id).ok()?;
        let peer = verified_descriptor(&rt.vault.get_contact(&peer_id).ok()??)?;
        let entry = SignedSubkey::from_cbor_bytes(bytes).ok()?;
        let previous = rt.vault.verified_dm_route(&peer_id).ok()?;
        if entry.seq == 0
            || entry.seq > i64::MAX as u64
            || previous.is_some_and(|(seq, _)| entry.seq <= seq)
        {
            return None;
        }
        let (cap, _) = route_keys(&rt.identity, &peer, peer.account_id(), rt.account_id).ok()?;
        let route = open_route_at(
            &cap,
            &peer,
            &entry,
            self.config.allows_remote_overlay(),
            unix_ms(),
            true,
        )?;
        rt.check_mesh_route(&peer_id, &route.primary).ok()?;
        rt.vault
            .remember_verified_dm_route(&peer_id, entry.seq, bytes)
            .ok()
    }

    async fn reachable_dm_entry(&self, relays: &[RouteHop], route: &PrivateRoute) -> bool {
        let Some(entry) = route.hops.first() else {
            return false;
        };
        if relays.contains(entry) {
            return true;
        }
        // Asking an already connected router about an authenticated next
        // hop does not open a connection to that hop or enable discovery.
        if !self.relay_forwarding_allowed() {
            return false;
        }
        let session_route = is_relay_tunnel_route(route, self.config.allows_remote_overlay());
        for local in relays.iter().take(ROUTE_RELAY_LIMIT) {
            if self
                .forwarding_hop(local, entry, session_route)
                .await
                .is_some()
            {
                return true;
            }
        }
        self.approved_dm_transit(relays, route).await.is_some()
    }

    pub(crate) async fn send_dm_frame(
        &self,
        peer_id: &str,
        stored: &PrivateRoute,
        frame: AppMessage,
        vault: &Arc<VaultDb>,
    ) -> Result<()> {
        self.send_dm_frame_report(peer_id, stored, frame, vault)
            .await
            .map(|_| ())
    }

    pub(crate) async fn send_dm_frame_report(
        &self,
        peer_id: &str,
        stored: &PrivateRoute,
        frame: AppMessage,
        vault: &Arc<VaultDb>,
    ) -> Result<bool> {
        let replacement = self.preferred_dm_route(peer_id, stored, vault).await?;
        self.send_route_message_report_for(
            replacement.as_ref().unwrap_or(stored),
            frame,
            Some((vault, peer_id)),
        )
        .await
    }

    pub(crate) async fn preferred_dm_route(
        &self,
        peer_id: &str,
        stored: &PrivateRoute,
        vault: &VaultDb,
    ) -> Result<Option<PrivateRoute>> {
        if !self.mesh_route_allowed(peer_id, stored) {
            return Err(wbg_overlay::OverlayError::MeshAccessDenied.into());
        }
        let relays = self.client_routers().await;
        let allow_remote = self.config.allows_remote_overlay();
        let (session, cached) = {
            let guard = self.unlocked.lock().await;
            let rt = guard
                .as_ref()
                .filter(|rt| std::ptr::eq(rt.vault.as_ref(), vault))
                .ok_or(DaemonError::VaultLocked)?;
            rt.ensure_dm_allowed(peer_id)?;
            (
                Arc::downgrade(&rt.vault),
                cached_verified_dm_routes(rt, peer_id, allow_remote),
            )
        };
        let replacement = match cached {
            Some(routes) if self.reachable_dm_routes(&relays, &routes).await => {
                Some(routes.primary)
            }
            // Only query the configured routers for a newer verified route.
            // Never probe an old direct address while Router only is active.
            None if self.require_private_tunnel(stored).is_err() => {
                self.refresh_verified_dm_route(peer_id).await
            }
            // A working primary alone doesn't advertise the contact's
            // backups. Learn them on first use when we have a second tunnel.
            None if !is_relay_tunnel_route(stored, allow_remote)
                || ((!self.dm_alternates_allowed() || relays.len() < 2)
                    && self.reachable_dm_entry(&relays, stored).await) =>
            {
                None
            }
            _ => self.refresh_verified_dm_route(peer_id).await,
        };
        self.ensure_route_session(&session, peer_id).await?;
        Ok(replacement)
    }

    pub(crate) async fn refresh_verified_dm_route(&self, peer_id: &str) -> Option<PrivateRoute> {
        let (cap, peer, session) = {
            let guard = self.unlocked.lock().await;
            let rt = guard.as_ref()?;
            rt.ensure_dm_allowed(peer_id).ok()?;
            rt.check_mesh_account(peer_id).ok()?;
            let peer = verified_descriptor(&rt.vault.get_contact(peer_id).ok()??)?;
            let (cap, _) =
                route_keys(&rt.identity, &peer, peer.account_id(), rt.account_id).ok()?;
            (cap, peer, Arc::downgrade(&rt.vault))
        };
        let request = AppCall::DhtGet {
            record_id: cap.record_id.to_bytes(),
            subkey: ROUTE_SLOT,
        };
        let relays = self.client_routers().await;
        self.ensure_route_session(&session, peer_id).await.ok()?;
        let mut queries = FuturesUnordered::new();
        for relay in relays.iter().take(ROUTE_RELAY_LIMIT) {
            queries.push(tokio::time::timeout(
                ROUTE_IO_TIMEOUT,
                self.overlay.call_direct(relay, request.clone()),
            ));
        }
        let mut replies = Vec::new();
        while let Some(reply) = queries.next().await {
            if let Ok(Ok(AppReply::DhtGetResult {
                signed_subkey_cbor: Some(bytes),
                ..
            })) = reply
            {
                replies.push(bytes);
            }
        }

        let route = {
            let guard = self.unlocked.lock().await;
            let rt = guard.as_ref()?;
            if !session.ptr_eq(&Arc::downgrade(&rt.vault))
                || rt.ensure_dm_allowed(peer_id).is_err()
                || verified_descriptor(&rt.vault.get_contact(peer_id).ok()??)? != peer
            {
                return None;
            }
            let cache = rt.vault.verified_dm_route(peer_id).ok()?;
            let cache_seq = cache.as_ref().map_or(0, |(seq, _)| *seq);
            let candidates = replies
                .iter()
                .map(|bytes| (bytes, false))
                .chain(cache.iter().map(|(_, bytes)| (bytes, true)));
            let allow_remote = self.config.allows_remote_overlay();
            let (seq, route, cbor) = candidates
                .filter_map(|(bytes, from_cache)| {
                    let entry = SignedSubkey::from_cbor_bytes(bytes).ok()?;
                    if entry.seq == 0 || entry.seq < cache_seq || entry.seq > i64::MAX as u64 {
                        return None;
                    }
                    Some((
                        entry.seq,
                        open_route_at(&cap, &peer, &entry, allow_remote, unix_ms(), from_cache)?,
                        bytes,
                    ))
                })
                .filter(|(_, route, _)| rt.check_mesh_route(peer_id, &route.primary).is_ok())
                .max_by_key(|(seq, _, _)| *seq)?;
            if seq > cache_seq
                && rt
                    .vault
                    .remember_verified_dm_route(peer_id, seq, cbor)
                    .ok()?
            {
                self.outbox_notify.notify_one();
            }
            route
        };
        let relay = &route.primary.hops[0];
        let connected = self.client_routers().await;
        self.ensure_route_session(&session, peer_id).await.ok()?;
        if !self.reachable_dm_routes(&connected, &route).await {
            self.ensure_route_session(&session, peer_id).await.ok()?;
            if !self.connect_verified_route_relay(relay).await {
                return None;
            }
        }
        self.ensure_route_session(&session, peer_id).await.ok()?;
        Some(route.primary)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_standbys_preserve_the_primary_and_reject_reordered_keys() {
        let alice = IdentityKeyPair::from_seed(&[1; 32]);
        let bob = IdentityKeyPair::from_seed(&[2; 32]);
        let (cap, writer) = route_keys(
            &alice,
            &bob.descriptor(),
            alice.account_id(),
            bob.account_id(),
        )
        .unwrap();
        let primary = PrivateRoute::with_relays(
            vec![RouteHop::new("127.0.0.1:3030", [3; 32])],
            RouteHop::new(format_tunnel_addr(&[4; 32]), [4; 32]),
        )
        .unwrap();
        let keys = [[5; 32], [6; 32], [7; 32]];
        let record =
            seal_route(&cap, &writer, &alice, 7, primary.to_bytes().unwrap(), &keys).unwrap();
        let descriptor = alice.descriptor();
        let now = unix_ms();
        let routes = open_route_at(&cap, &descriptor, &record, false, now, true).unwrap();
        assert_eq!(routes.primary, primary);
        assert_eq!(routes.alternates, keys);
        assert!(
            open_route_at(
                &cap,
                &descriptor,
                &record,
                false,
                now + ROUTE_LIFETIME_MS,
                true
            )
            .is_none()
        );

        // A v1 reader ignores the new field and can still verify the original proof.
        #[derive(Deserialize)]
        struct PrimaryOnly {
            route_bytes: Vec<u8>,
            signature: Vec<u8>,
        }
        let bytes = cap.open_subkey(&record).unwrap();
        let old: PrimaryOnly = decode_cbor_slice(&bytes).unwrap();
        descriptor
            .verify_message(
                &signature_input(&cap, 7, &old.route_bytes),
                old.signature.as_slice().try_into().unwrap(),
            )
            .unwrap();
        let mut changed: RouteAnnouncement = decode_cbor_slice(&bytes).unwrap();
        changed.alternates.as_mut().unwrap().keys.swap(0, 1);
        let reordered = cap
            .seal_subkey(ROUTE_SLOT, 7, &writer, &encode_cbor_vec(&changed).unwrap())
            .unwrap();
        assert!(open_route(&cap, &descriptor, &reordered, false).is_none());
    }

    #[test]
    fn verified_dm_route_requires_the_author_even_with_the_pair_keys() {
        let alice = IdentityKeyPair::from_seed(&[1; 32]);
        let bob = IdentityKeyPair::from_seed(&[2; 32]);
        let alice_id = alice.account_id();
        let bob_id = bob.account_id();
        let (outgoing, writer) = route_keys(&alice, &bob.descriptor(), alice_id, bob_id).unwrap();
        let (incoming, _) = route_keys(&bob, &alice.descriptor(), alice_id, bob_id).unwrap();
        let (reverse, _) = route_keys(&bob, &alice.descriptor(), bob_id, alice_id).unwrap();
        assert_eq!(outgoing.record_id, incoming.record_id);
        assert_ne!(outgoing.record_id, reverse.record_id);
        assert_ne!(
            writer.verifying_key().to_bytes(),
            alice.ed25519_public_bytes()
        );
        let route = PrivateRoute::with_relays(
            vec![RouteHop::new("127.0.0.1:3030", [3; 32])],
            RouteHop::new(format_tunnel_addr(&[4; 32]), [4; 32]),
        )
        .unwrap();

        let record = seal_route(
            &outgoing,
            &writer,
            &alice,
            4,
            route.to_bytes().unwrap(),
            &[],
        )
        .unwrap();
        assert_eq!(
            open_route(&incoming, &alice.descriptor(), &record, false),
            Some(route.clone())
        );
        assert!(open_route(&reverse, &alice.descriptor(), &record, false).is_none());
        let now = unix_ms();
        assert!(open_route_at(&incoming, &alice.descriptor(), &record, false, now, true).is_some());
        assert!(
            open_route_at(
                &incoming,
                &alice.descriptor(),
                &record,
                false,
                now + ROUTE_LIFETIME_MS,
                true
            )
            .is_none()
        );
        let mut announcement: RouteAnnouncement =
            decode_cbor_slice(&incoming.open_subkey(&record).unwrap()).unwrap();
        announcement.validity.as_mut().unwrap().expires_ms -= 1000;
        let tampered = outgoing
            .seal_subkey(
                ROUTE_SLOT,
                4,
                &writer,
                &encode_cbor_vec(&announcement).unwrap(),
            )
            .unwrap();
        assert!(open_route(&incoming, &alice.descriptor(), &tampered, false).is_none());
        announcement.validity = None;
        let legacy = outgoing
            .seal_subkey(
                ROUTE_SLOT,
                4,
                &writer,
                &encode_cbor_vec(&announcement).unwrap(),
            )
            .unwrap();
        assert!(open_route(&incoming, &alice.descriptor(), &legacy, false).is_some());
        assert!(open_route_at(&incoming, &alice.descriptor(), &legacy, false, now, true).is_none());

        let wrong_author =
            seal_route(&outgoing, &writer, &bob, 5, route.to_bytes().unwrap(), &[]).unwrap();
        assert!(open_route(&incoming, &alice.descriptor(), &wrong_author, false).is_none());
        let opened = incoming.open_subkey(&record).unwrap();
        let wrong_seq = outgoing
            .seal_subkey(ROUTE_SLOT, 6, &writer, &opened)
            .unwrap();
        assert!(open_route(&incoming, &alice.descriptor(), &wrong_seq, false).is_none());
    }
}
