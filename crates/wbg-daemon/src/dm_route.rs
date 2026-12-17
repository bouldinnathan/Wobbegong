//! Pair-scoped relay route updates for verified DM contacts.

use std::sync::{Arc, Weak};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use futures_util::{StreamExt, stream::FuturesUnordered};
use serde::{Deserialize, Serialize};
use wbg_crypto::{AccountId, IdentityDescriptor, IdentityKeyPair};
use wbg_dht::{DhtSchema, RecordCapability, SignedSubkey};
use wbg_overlay::{
    AppCall, AppMessage, AppReply, PrivateRoute, RouteHop, format_tunnel_addr, parse_peer_spec,
};
use wbg_vault::{ContactRecord, VaultDb};
use zeroize::Zeroizing;

use crate::config::is_loopback_peer_spec;
use crate::error::{DaemonError, Result};
use crate::service::{DaemonCore, UnlockedRuntime, decode_cbor_slice, encode_cbor_vec};

const ROUTE_SLOT: u16 = 0;
const ROUTE_IO_TIMEOUT: Duration = Duration::from_secs(2);
const ROUTE_RELAY_LIMIT: usize = 4;
const SIGNED_CONTEXT: &[u8] = b"wbg.v1.dm-route.identity-signature\0";

#[derive(Serialize, Deserialize)]
struct RouteAnnouncement {
    route_bytes: Vec<u8>,
    signature: Vec<u8>,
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
) -> Result<SignedSubkey> {
    let signature = author
        .sign(&signature_input(cap, seq, &route_bytes))
        .to_vec();
    let plaintext = Zeroizing::new(encode_cbor_vec(&RouteAnnouncement {
        route_bytes,
        signature,
    })?);
    Ok(cap.seal_subkey(ROUTE_SLOT, seq, writer, &plaintext)?)
}

fn open_route(
    cap: &RecordCapability,
    author: &IdentityDescriptor,
    entry: &SignedSubkey,
    allow_remote: bool,
) -> Option<PrivateRoute> {
    if entry.subkey != ROUTE_SLOT {
        return None;
    }
    let plaintext = Zeroizing::new(cap.open_subkey(entry).ok()?);
    let announced: RouteAnnouncement = decode_cbor_slice(&plaintext).ok()?;
    // Both endpoints know the outer DHT keys. The inner signature is what
    // authenticates which contact published this route, slot and sequence.
    author
        .verify_message(
            &signature_input(cap, entry.seq, &announced.route_bytes),
            announced.signature.as_slice().try_into().ok()?,
        )
        .ok()?;
    let route = PrivateRoute::from_bytes(&announced.route_bytes).ok()?;
    is_relay_tunnel_route(&route, allow_remote).then_some(route)
}

fn is_relay_tunnel_route(route: &PrivateRoute, allow_remote: bool) -> bool {
    let [relay, terminal] = route.hops.as_slice() else {
        return false;
    };
    let relay_allowed = if allow_remote {
        parse_peer_spec(&relay.addr).is_ok_and(|(addr, pin)| addr == relay.addr && pin.is_none())
    } else {
        is_loopback_peer_spec(&relay.addr)
    };
    relay_allowed
        && relay.hop_pk != route.target_pk
        && terminal.hop_pk == route.target_pk
        && terminal.addr == format_tunnel_addr(&route.target_pk)
}

fn cached_verified_dm_route(
    rt: &UnlockedRuntime,
    peer_id: &str,
    allow_remote: bool,
) -> Option<PrivateRoute> {
    let contact = rt.vault.get_contact(peer_id).ok()??;
    let peer = verified_descriptor(&contact)?;
    let (seq, bytes) = rt.vault.verified_dm_route(peer_id).ok()??;
    let entry = SignedSubkey::from_cbor_bytes(&bytes).ok()?;
    if seq == 0 || seq != entry.seq {
        return None;
    }
    let (cap, _) = route_keys(&rt.identity, &peer, peer.account_id(), rt.account_id).ok()?;
    open_route(&cap, &peer, &entry, allow_remote)
}

struct PublishedRoute {
    owner_pk: [u8; 32],
    entry: SignedSubkey,
}

impl PublishedRoute {
    async fn send(&self, core: &DaemonCore, relay: &RouteHop) -> Result<()> {
        let register = AppCall::DhtRegister {
            owner_pk: self.owner_pk,
            schema_cbor: DhtSchema::SingleOwner { subkey_count: 1 }.to_canonical_cbor()?,
        };
        let _ = core.overlay.call_direct(relay, register).await?;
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
    pub(crate) async fn publish_verified_dm_routes(&self, peer_id: Option<&str>) -> Result<()> {
        let mut relays = self.overlay.relay_peers().await;
        if relays.is_empty() {
            return Ok(());
        }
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
            let contacts = match peer_id {
                Some(id) => rt.vault.get_contact(id)?.into_iter().collect(),
                None => rt.vault.list_contacts()?,
            };
            let mut updates = Vec::new();
            let route_bytes = rt.private_route.to_bytes()?;
            for contact in &contacts {
                let Some(peer) = verified_descriptor(contact) else {
                    continue;
                };
                let Ok((cap, writer)) =
                    route_keys(&rt.identity, &peer, rt.account_id, peer.account_id())
                else {
                    continue;
                };
                let seq = rt.vault.next_local_seq()?;
                let entry = seal_route(&cap, &writer, &rt.identity, seq, route_bytes.clone())?;
                updates.push(PublishedRoute {
                    owner_pk: cap.owner_pk,
                    entry,
                });
            }
            (updates, Arc::downgrade(&rt.vault))
        };
        for update in &updates {
            if !self.current_route_vault(&session).await {
                break;
            }
            let mut jobs = FuturesUnordered::new();
            for relay in &relays {
                jobs.push(tokio::time::timeout(
                    ROUTE_IO_TIMEOUT,
                    update.send(self, relay),
                ));
            }
            while jobs.next().await.is_some() {}
        }
        Ok(())
    }

    async fn current_route_vault(&self, session: &Weak<VaultDb>) -> bool {
        self.unlocked
            .lock()
            .await
            .as_ref()
            .is_some_and(|rt| session.ptr_eq(&Arc::downgrade(&rt.vault)))
    }

    pub(crate) async fn send_dm_frame(
        &self,
        peer_id: &str,
        stored: &PrivateRoute,
        frame: AppMessage,
        vault: &Arc<VaultDb>,
    ) -> Result<()> {
        let session = Arc::downgrade(vault);
        let relays = self.overlay.relay_peers().await;
        let allow_remote = self.config.allows_remote_overlay();
        let replacement =
            if is_relay_tunnel_route(stored, allow_remote) && !relays.contains(&stored.hops[0]) {
                let cached = {
                    let guard = self.unlocked.lock().await;
                    let rt = guard
                        .as_ref()
                        .filter(|rt| Arc::ptr_eq(&rt.vault, vault))
                        .ok_or(DaemonError::VaultLocked)?;
                    cached_verified_dm_route(rt, peer_id, allow_remote)
                        .filter(|route| relays.contains(&route.hops[0]))
                };
                match cached {
                    Some(route) => Some(route),
                    None => self.refresh_verified_dm_route(peer_id).await,
                }
            } else {
                None
            };
        if !self.current_route_vault(&session).await {
            return Err(DaemonError::VaultLocked);
        }
        self.send_route_message(replacement.as_ref().unwrap_or(stored), frame)
            .await
    }

    pub(crate) async fn refresh_verified_dm_route(&self, peer_id: &str) -> Option<PrivateRoute> {
        let (cap, peer, session) = {
            let guard = self.unlocked.lock().await;
            let rt = guard.as_ref()?;
            let peer = verified_descriptor(&rt.vault.get_contact(peer_id).ok()??)?;
            let (cap, _) =
                route_keys(&rt.identity, &peer, peer.account_id(), rt.account_id).ok()?;
            (cap, peer, Arc::downgrade(&rt.vault))
        };
        let request = AppCall::DhtGet {
            record_id: cap.record_id.to_bytes(),
            subkey: ROUTE_SLOT,
        };
        let relays = self.overlay.relay_peers().await;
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
                || verified_descriptor(&rt.vault.get_contact(peer_id).ok()??)? != peer
            {
                return None;
            }
            let cache = rt.vault.verified_dm_route(peer_id).ok()?;
            let cache_seq = cache.as_ref().map_or(0, |(seq, _)| *seq);
            let candidates = replies.iter().chain(cache.iter().map(|(_, bytes)| bytes));
            let allow_remote = self.config.allows_remote_overlay();
            let (seq, route, cbor) = candidates
                .filter_map(|bytes| {
                    let entry = SignedSubkey::from_cbor_bytes(bytes).ok()?;
                    if entry.seq == 0 || entry.seq < cache_seq || entry.seq > i64::MAX as u64 {
                        return None;
                    }
                    Some((
                        entry.seq,
                        open_route(&cap, &peer, &entry, allow_remote)?,
                        bytes,
                    ))
                })
                .max_by_key(|(seq, _, _)| *seq)?;
            if seq > cache_seq {
                rt.vault
                    .remember_verified_dm_route(peer_id, seq, cbor)
                    .ok()?;
            }
            route
        };
        let relay = &route.hops[0];
        if !self.overlay.relay_peers().await.contains(relay)
            && !self.connect_verified_route_relay(relay).await
        {
            return None;
        }
        self.current_route_vault(&session).await.then_some(route)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

        let record = seal_route(&outgoing, &writer, &alice, 4, route.to_bytes().unwrap()).unwrap();
        assert_eq!(
            open_route(&incoming, &alice.descriptor(), &record, false),
            Some(route.clone())
        );
        assert!(open_route(&reverse, &alice.descriptor(), &record, false).is_none());

        let wrong_author =
            seal_route(&outgoing, &writer, &bob, 5, route.to_bytes().unwrap()).unwrap();
        assert!(open_route(&incoming, &alice.descriptor(), &wrong_author, false).is_none());
        let opened = incoming.open_subkey(&record).unwrap();
        let wrong_seq = outgoing
            .seal_subkey(ROUTE_SLOT, 6, &writer, &opened)
            .unwrap();
        assert!(open_route(&incoming, &alice.descriptor(), &wrong_seq, false).is_none());
    }
}
