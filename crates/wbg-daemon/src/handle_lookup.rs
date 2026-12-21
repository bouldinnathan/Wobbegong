//! Resolve an exact public handle only at its approved directory. The
//! encrypted vault remembers the writer and sequence, never a fallback answer.

use super::*;

const HANDLE_LIFETIME_MS: u64 = 24 * 60 * 60 * 1_000;
const HANDLE_CLOCK_SKEW_MS: u64 = 5 * 60 * 1_000;

fn handle_is_current(updated_at_ms: u64, now_ms: u64) -> bool {
    updated_at_ms <= now_ms.saturating_add(HANDLE_CLOCK_SKEW_MS)
        && updated_at_ms.saturating_add(HANDLE_LIFETIME_MS) > now_ms
}

fn unavailable() -> DaemonError {
    DaemonError::NotFound("public handle".into())
}

impl DaemonCore {
    // A key supplied in the handle may narrow existing approval. It cannot
    // grant a remote router permission to receive a directory lookup.
    async fn handle_lookup_relay(&self, dial_addr: &str, connect_local: bool) -> Result<RouteHop> {
        if self.network.offline() || self.config.private_router_directory {
            return Err(DaemonError::RemoteTransportDisabled);
        }
        let _pins = self.relay_pins.read().await;
        let saved = read_saved_relays(&self.config.data_dir)?;
        let (addr, supplied) = parse_peer_spec(dial_addr)?;
        let endpoint = relay_pin_address(&addr);
        let mut approved = None;
        for pin in saved.iter().chain(&self.config.bootstrap_relays) {
            if let Some((_, address, key)) = crate::config::saved_relay_spec(pin)
                && address == endpoint
            {
                if supplied.is_some_and(|k| k != key) || approved.is_some_and(|k| k != key) {
                    return Err(DaemonError::RelayKeyMismatch);
                }
                approved = Some(key);
            }
        }
        let local = is_loopback_peer_spec(dial_addr);
        if approved.is_none()
            && (!local
                || self.network.saved_only()
                || self.network.relay_only()
                || self.overlay.mesh_restricted())
        {
            return Err(DaemonError::RemoteTransportDisabled);
        }
        let key = approved.or(supplied);
        let spec = key.map_or_else(
            || addr.clone(),
            |pk| RouteHop::new(&addr, pk).to_peer_spec(),
        );
        if !self.config.peer_spec_allowed(&spec) {
            return Err(DaemonError::RemoteTransportDisabled);
        }
        crate::mesh_access::check(&self.overlay, key.as_ref())?;
        if let Some(hop) = self
            .client_routers()
            .await
            .into_iter()
            .find(|hop| relay_pin_address(&hop.addr) == endpoint)
        {
            if key.is_some_and(|pk| pk != hop.hop_pk) {
                return Err(DaemonError::RelayKeyMismatch);
            }
            return Ok(hop);
        }
        // A user-typed numeric loopback directory is also used for local
        // development. Do not run general peer discovery to resolve a name.
        if local && connect_local && !self.network.relay_only() {
            let peer = self
                .connect_with_saved_relay_key(&spec, Some(true), RelayChoice::Lookup)
                .await?;
            return Ok(peer.to_route_hop());
        }
        Err(unavailable())
    }

    async fn live_handle_entry(
        &self,
        dial_addr: &str,
        cap: &RecordCapability,
    ) -> Result<SignedSubkey> {
        let (addr, key) = parse_peer_spec(dial_addr)?;
        if addr == self.overlay.listen_addr_string() {
            // Only an actual directory may answer locally. A client's cache
            // must never substitute for the online directory.
            if self.relay_dht.is_none() || key.is_some_and(|k| k != self.overlay.hop_public_key()) {
                return Err(unavailable());
            }
            self.expire_relay_directory()?;
            return self
                .dht
                .get_subkey(cap.record_id, HANDLE_DIRECTORY_SUBKEY)
                .ok_or_else(unavailable);
        }
        let peer = self.handle_lookup_relay(dial_addr, true).await?;
        let request = AppCall::DhtGet {
            record_id: cap.record_id.to_bytes(),
            subkey: HANDLE_DIRECTORY_SUBKEY,
        };
        let AppReply::DhtGetResult {
            record_id,
            subkey: HANDLE_DIRECTORY_SUBKEY,
            signed_subkey_cbor: Some(bytes),
            descriptor_cbor,
        } = self.overlay.call_direct(&peer, request).await?
        else {
            return Err(unavailable());
        };
        // Do not hold the pin lock across the RPC. A disconnect, key change
        // or withdrawn approval while waiting must invalidate this answer.
        if record_id != cap.record_id.to_bytes()
            || self.handle_lookup_relay(dial_addr, false).await? != peer
        {
            return Err(unavailable());
        }
        if let Some(descriptor) = descriptor_cbor {
            let (owner, schema): ([u8; 32], DhtSchema) = decode_cbor_slice(&descriptor)?;
            if owner != cap.owner_pk || schema != cap.schema {
                return Err(unavailable());
            }
        }
        Ok(SignedSubkey::from_cbor_bytes(&bytes)?)
    }

    pub(super) async fn lookup_handle_card(
        &self,
        canonical_address: &str,
        dial_addr: &str,
        session: &mut watch::Receiver<()>,
    ) -> Result<(
        HandleDirectoryCard,
        IdentityDescriptor,
        PreKeyBundle,
        PrivateRoute,
    )> {
        let cap = derive_handle_lookup_capability(canonical_address)?;
        let entry = during_vault_session(session, self.live_handle_entry(dial_addr, &cap)).await?;
        if entry.record_id != cap.record_id || entry.subkey != HANDLE_DIRECTORY_SUBKEY {
            return Err(unavailable());
        }
        // The capability authenticates the entire signed slot, including the
        // bundle and hints. The inner signature binds the handle, identity,
        // route (empty for withdrawal) and timestamp to that same writer.
        let card: HandleDirectoryCard = decode_cbor_slice(&cap.open_subkey(&entry)?)?;
        let identity = IdentityDescriptor::from_bytes(&card.descriptor_bytes)?;
        if card.canonical_address != canonical_address || entry.writer_pk != identity.ed25519_pk {
            return Err(unavailable());
        }
        let transcript = handle_claim_signing_transcript(
            canonical_address,
            &card.descriptor_bytes,
            &card.route_bytes,
            card.updated_at_ms,
        );
        identity.verify_message(
            &transcript,
            card.claim_sig
                .as_slice()
                .try_into()
                .map_err(|_| unavailable())?,
        )?;
        let target = if card.route_bytes.is_empty()
            && card.prekey_bundle_bytes.is_empty()
            && card.relay_hints.is_empty()
        {
            None
        } else {
            let bundle = PreKeyBundle::from_bytes(&card.prekey_bundle_bytes)?;
            if bundle.identity != identity || bundle.one_time_prekey.is_some() {
                return Err(unavailable());
            }
            Some((bundle, PrivateRoute::from_bytes(&card.route_bytes)?))
        };
        let guard = self.unlocked.lock().await;
        require_vault_session(session)?;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        if !handle_is_current(card.updated_at_ms, unix_ms()) {
            return Err(unavailable());
        }
        // Serialize competing lookups with the unlocked runtime. Remember a
        // withdrawal before returning "not found" so older cards stay retired.
        remember_handle(&rt.vault, &cap, &entry)?;
        let (bundle, route) = target.ok_or_else(unavailable)?;
        Ok((card, identity, bundle, route))
    }
}

fn remember_handle(vault: &VaultDb, cap: &RecordCapability, entry: &SignedSubkey) -> Result<()> {
    let id = hex::encode(cap.record_id.as_bytes());
    if let Some(row) = vault.get_dht_subkey(&id, HANDLE_DIRECTORY_SUBKEY)? {
        let previous = SignedSubkey::from_cbor_bytes(&row.signed_subkey_cbor)?;
        if previous.record_id != cap.record_id
            || previous.subkey != HANDLE_DIRECTORY_SUBKEY
            || previous.seq != row.seq
            || entry.seq < previous.seq
            || (entry.seq == previous.seq && entry != &previous)
        {
            return Err(unavailable());
        }
        cap.schema
            .verify_writer_with_existing(
                &cap.owner_pk,
                entry.subkey,
                &entry.writer_pk,
                Some(&previous.writer_pk),
            )
            .map_err(|_| unavailable())?;
        if entry.seq == previous.seq {
            return Ok(());
        }
    }
    vault.put_dht_record(&id, &cap.owner_pk, &cap.schema.to_canonical_cbor()?)?;
    vault.put_dht_subkey(&id, entry.subkey, entry.seq, &entry.to_cbor_bytes()?)?;
    Ok(())
}

#[test]
fn public_handle_expiry_and_clock_skew_boundaries() {
    let now = 1_800_000_000_000;
    assert!(!handle_is_current(now - 86_400_000, now));
    assert!(handle_is_current(now - 86_400_000 + 1, now));
    assert!(handle_is_current(now + 300_000, now));
    assert!(!handle_is_current(now + 300_001, now));
}
