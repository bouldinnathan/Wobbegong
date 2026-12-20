//! Publish a handle only to the selected, verified router for its domain.
//! Personal directory material and invitations use independent records.
use super::*;

struct HandleWrite {
    id: [u8; 32],
    registration: AppCall,
    update: AppCall,
}

impl UnlockedRuntime {
    fn make_handle_write(
        &self,
        address: &str,
        peer: &RouteHop,
        withdraw: bool,
    ) -> Result<HandleWrite> {
        let cap = derive_handle_lookup_capability(address)?;
        let key = hex::encode(cap.record_id.as_bytes());
        let previous = self.vault.get_dht_subkey(&key, HANDLE_DIRECTORY_SUBKEY)?;
        if let Some(row) = &previous {
            let old = SignedSubkey::from_cbor_bytes(&row.signed_subkey_cbor)?;
            if old.writer_pk != self.descriptor.ed25519_pk || old.record_id != cap.record_id {
                return Err(DaemonError::Conflict(
                    "handle belongs to another account".into(),
                ));
            }
        }
        let descriptor_bytes = self.descriptor.to_bytes()?;
        let peer_spec = peer.to_peer_spec();
        let mut card = HandleDirectoryCard {
            canonical_address: address.to_owned(),
            alias: String::new(),
            descriptor_bytes,
            prekey_bundle_bytes: Vec::new(),
            route_bytes: Vec::new(),
            relay_hints: Vec::new(),
            updated_at_ms: unix_ms(),
            claim_sig: Vec::new(),
        };
        // An empty route and prekey form a withdrawal. Even legacy clients
        // cannot create a contact from this record. Never give it an alias
        // or a hint that could be used to reconnect.
        if !withdraw {
            let record = self
                .vault
                .latest_signed_prekey()?
                .ok_or_else(|| DaemonError::InvalidInput("missing signed prekey".into()))?;
            let spk = reconstruct_signed_prekey(&record)?;
            card.alias.clone_from(&self.alias);
            card.prekey_bundle_bytes =
                PreKeyBundle::new(self.descriptor.clone(), &spk, None).to_bytes()?;
            card.route_bytes = self.private_route.to_bytes()?;
            card.relay_hints.push(peer_spec.clone());
        }
        let transcript = handle_claim_signing_transcript(
            address,
            &card.descriptor_bytes,
            &card.route_bytes,
            card.updated_at_ms,
        );
        card.claim_sig = self.identity.sign(&transcript).to_vec();
        let secret = self.identity.to_secret_bytes();
        let signing_key =
            SigningKey::from_bytes(secret.first_chunk::<32>().expect("64-byte identity"));
        let seq = card
            .updated_at_ms
            .max(self.vault.next_local_seq()?)
            .max(previous.map_or(1, |row| row.seq.saturating_add(1)));
        let entry = cap.seal_subkey(
            HANDLE_DIRECTORY_SUBKEY,
            seq,
            &signing_key,
            &encode_cbor_vec(&card)?,
        )?;
        let schema_cbor = cap.schema.to_canonical_cbor()?;
        let signed_subkey_cbor = entry.to_cbor_bytes()?;
        // Persist the exact target and sequence before any possible write.
        // Do not add the public card to the client’s served DHT.
        if !withdraw {
            self.vault.remember_handle_target(address, &peer_spec)?;
        }
        self.vault
            .put_dht_record(&key, &cap.owner_pk, &schema_cbor)?;
        self.vault
            .put_dht_subkey(&key, entry.subkey, seq, &signed_subkey_cbor)?;
        let id = cap.record_id.to_bytes();
        Ok(HandleWrite {
            id,
            registration: AppCall::DhtRegister {
                owner_pk: cap.owner_pk,
                schema_cbor,
            },
            update: AppCall::DhtPut {
                record_id: id,
                subkey: entry.subkey,
                seq,
                signed_subkey_cbor,
            },
        })
    }
}

impl DaemonCore {
    pub(crate) async fn public_handle_control(
        &self,
        action: Option<&str>,
        generation: Option<u64>,
    ) -> Result<serde_json::Value> {
        let session = self.vault_session().await?;
        let launch = self.config.publish_public_handles;
        if let Some(command) = action {
            if command == "publish" && launch && self.home_domain.lock().await.is_none() {
                return Err(DaemonError::Conflict(
                    "choose a home relay before publishing".into(),
                ));
            }
            {
                let guard = self.unlocked.lock().await;
                require_vault_session(&session)?;
                if generation.is_some_and(|g| g != *self.vault_lock_generation.borrow()) {
                    return Err(DaemonError::VaultLocked);
                }
                let vault = &guard.as_ref().ok_or(DaemonError::VaultLocked)?.vault;
                match command {
                    "withdraw" => vault.set_handles_withdrawn(true)?,
                    "publish" if launch => vault.set_handles_withdrawn(false)?,
                    "publish" => {
                        return Err(DaemonError::Forbidden("public handles disabled".into()));
                    }
                    "retry" if vault.handles_withdrawn()? => {}
                    "retry" => {
                        return Err(DaemonError::Conflict("no withdrawal in progress".into()));
                    }
                    _ => return Err(DaemonError::InvalidInput("invalid handle action".into())),
                }
                // Interrupt a publication stalled between registration and put.
                self.handle_changes.send_replace(());
            }
            // Local withdrawal is durable even if a router is offline or slow.
            // Remaining targets are retried after reconnect or an explicit retry.
            let _ =
                tokio::time::timeout(Duration::from_secs(4), self.publish_local_handle_claims())
                    .await;
        }
        let home_selected = self.home_domain.lock().await.is_some();
        let guard = self.unlocked.lock().await;
        require_vault_session(&session)?;
        if generation.is_some_and(|g| g != *self.vault_lock_generation.borrow()) {
            return Err(DaemonError::VaultLocked);
        }
        let vault = &guard.as_ref().ok_or(DaemonError::VaultLocked)?.vault;
        let withdrawn = vault.handles_withdrawn()?;
        let targets = vault.handle_targets()?.len();
        Ok(
            json!({"launch_enabled":launch,"home_selected":home_selected,"withdrawn":withdrawn,
            "publishing":launch && home_selected && !withdrawn,
            "tracked_destinations":targets,"pending_withdrawals":if withdrawn { targets } else { 0 }}),
        )
    }

    pub(crate) async fn publish_local_handle_claims(&self) -> Result<()> {
        if self.managed_mesh() || self.config.relay_enabled || self.network.offline() {
            return Ok(());
        }
        let _serial = self.handle_publish_lock.lock().await;
        let mut changes = self.handle_changes.subscribe();
        let session = self.vault_session().await?;
        let mut cancel = session.clone();
        tokio::select! {
            biased;
            _ = changes.changed() => Ok(()),
            result = during_vault_session(&mut cancel, self.write_current_handles(&session)) => result,
        }
    }

    async fn write_current_handles(&self, session: &watch::Receiver<()>) -> Result<()> {
        let peers = self.client_routers().await;
        if peers.is_empty() {
            return Ok(());
        }
        let home = self.home_domain.lock().await.clone();
        let primary = self
            .primary_relay_from(&self.overlay.available_peers().await)
            .await;
        let (withdraw, targets) = {
            let guard = self.unlocked.lock().await;
            require_vault_session(session)?;
            let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
            if rt.vault.handles_withdrawn()? {
                (true, rt.vault.handle_targets()?)
            } else {
                if !self.config.publish_public_handles {
                    return Ok(());
                }
                let Some(peer) = peers.iter().find(|hop| Some(&hop.addr) == primary.as_ref())
                else {
                    return Ok(());
                };
                let (_, domain) = normalize_relay_endpoint(&peer.addr)?;
                if home.as_deref() != Some(domain.as_str())
                    || rt.private_route.hops.first() != Some(peer)
                {
                    return Ok(());
                }
                self.require_private_tunnel(&rt.private_route)?;
                (
                    false,
                    vec![(
                        format_canonical_handle(&rt.alias, &domain),
                        peer.to_peer_spec(),
                    )],
                )
            }
        };
        for (address, spec) in targets {
            let Some(peer) = peers.iter().find(|p| p.to_peer_spec() == spec) else {
                continue;
            };
            if !self.approved_handle_peer(peer).await? {
                continue;
            }
            let write = {
                let guard = self.unlocked.lock().await;
                require_vault_session(session)?;
                let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
                if rt.vault.handles_withdrawn()? != withdraw
                    || (!withdraw && rt.private_route.hops.first() != Some(peer))
                {
                    return Ok(());
                }
                rt.make_handle_write(&address, peer, withdraw)?
            };
            let result = self.overlay.call_direct(peer, write.registration).await;
            if !matches!(result, Ok(AppReply::DhtRegistered{record_id, error:None}) if record_id == write.id)
                || !self.approved_handle_peer(peer).await?
            {
                continue;
            }
            {
                let guard = self.unlocked.lock().await;
                require_vault_session(session)?;
                let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
                if rt.vault.handles_withdrawn()? != withdraw
                    || (!withdraw && rt.private_route.hops.first() != Some(peer))
                {
                    return Ok(());
                }
            }
            let reply = self.overlay.call_direct(peer, write.update).await;
            if withdraw
                && matches!(
                    reply,
                    Ok(AppReply::DhtPutAck {
                        accepted: true,
                        error: None
                    })
                )
            {
                let guard = self.unlocked.lock().await;
                require_vault_session(session)?;
                let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
                if rt.vault.handles_withdrawn()? {
                    rt.vault.forget_handle_target(&address, &spec)?;
                }
            }
        }
        Ok(())
    }

    async fn approved_handle_peer(&self, peer: &RouteHop) -> Result<bool> {
        let _pins = self.relay_pins.read().await;
        let saved = read_saved_relays(&self.config.data_dir)?;
        Ok(
            self.is_explicitly_pinned_remote_relay(&peer.to_peer_spec(), &saved)
                && self.overlay.mesh_router_allowed(&peer.hop_pk)
                && self.overlay.has_live_relay_tunnel(peer).await,
        )
    }
}
