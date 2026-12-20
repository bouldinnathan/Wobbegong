//! Explicit rotation of one saved client pin. Ordinary connections never opt in.
use super::*;
use crate::config::replace_saved_relay;
use crate::relay_trust::fingerprint;

impl DaemonCore {
    // Call under relay_pins. Always probe the stored address, never an address
    // supplied separately by a review dialog or a command-line caller.
    fn replacement_source(&self, old_spec: &str) -> Result<RouteHop> {
        if self.config.relay_enabled
            || self.config.overlay_interface.is_some()
            || self.network.offline()
            || !self.config.peer_spec_allowed(old_spec)
        {
            return Err(DaemonError::RemoteTransportDisabled);
        }
        let saved = read_saved_relays(&self.config.data_dir)?;
        let old = RouteHop::from_peer_spec(old_spec).map_err(|_| DaemonError::RelayKeyMismatch)?;
        if saved_relay_at(&saved, &old.addr) != Some(old_spec) {
            return Err(DaemonError::RelayKeyMismatch);
        }
        if !self.overlay.mesh_router_allowed(&old.hop_pk) {
            return Err(OverlayError::MeshAccessDenied.into());
        }
        let endpoint = relay_pin_address(&old.addr);
        for configured in &self.config.bootstrap_relays {
            let (spec, _) = normalize_relay_endpoint(configured)?;
            let (address, _) = parse_peer_spec(&spec)?;
            if relay_pin_address(&address) == endpoint {
                return Err(DaemonError::Forbidden(
                    "change the configured bootstrap router separately".into(),
                ));
            }
        }
        Ok(old)
    }

    async fn replacement_candidate(&self, old: &RouteHop, key: [u8; 32]) -> Result<String> {
        if old.hop_pk == key {
            return Err(DaemonError::Conflict(
                "the saved router key has not changed".into(),
            ));
        }
        if !self.overlay.mesh_router_allowed(&old.hop_pk) || !self.overlay.mesh_router_allowed(&key)
        {
            return Err(OverlayError::MeshAccessDenied.into());
        }
        // Tunnels are keyed by identity. Reusing another live router's key
        // here would evict it even when it belongs to a different address.
        let endpoint = relay_pin_address(&old.addr);
        if key == self.overlay.hop_public_key()
            || self.overlay.peers().await.iter().any(|peer| {
                peer.relay_capable
                    && (peer.hop_x25519_pk == key
                        || (relay_pin_address(&peer.addr) == endpoint
                            && peer.hop_x25519_pk != old.hop_pk))
            })
        {
            return Err(DaemonError::RelayKeyMismatch);
        }
        Ok(RouteHop::new(&old.addr, key).to_peer_spec())
    }

    pub(crate) async fn review_replacement(&self, old_spec: &str) -> Result<serde_json::Value> {
        let mut session = self.vault_session().await?;
        let review = during_vault_session(&mut session, async {
            let _pins = self.relay_pins.read().await;
            let old = self.replacement_source(old_spec)?;
            let key = if self.managed_mesh() {
                wbg_overlay::node::preview_managed_relay_key(&old.addr).await
            } else {
                wbg_overlay::node::preview_relay_key(&old.addr).await
            }
            .map_err(DaemonError::RelaySetup)?;
            let proposed = self.replacement_candidate(&old, key).await?;
            Ok(json!({
                "peer_spec": old_spec, "replacement_spec": proposed,
                "old_fingerprint": fingerprint(&old.hop_pk), "new_fingerprint": fingerprint(&key),
            }))
        })
        .await?;
        require_vault_session(&session)?;
        Ok(review)
    }

    pub(crate) async fn replace_relay(
        &self,
        old_spec: &str,
        replacement_spec: &str,
    ) -> Result<StatusResponse> {
        let session = self.vault_session().await?;
        {
            let _pins = self.relay_pins.write().await;
            require_vault_session(&session)?;
            let old = self.replacement_source(old_spec)?;
            let new = RouteHop::from_peer_spec(replacement_spec)
                .map_err(|_| DaemonError::RelayKeyMismatch)?;
            if relay_pin_address(&new.addr) != relay_pin_address(&old.addr) {
                return Err(DaemonError::RelayKeyMismatch);
            }
            let proposed = self.replacement_candidate(&old, new.hop_pk).await?;
            // A fresh authenticated bind proves the reviewed key. The overlay
            // runs this callback after reserving a slot, before retiring the
            // old tunnel, with no await between persistence and installation.
            self.overlay
                .select_peer_checked(&proposed, true, |entry| -> Result<()> {
                    let _transition = self
                        .account_transition
                        .try_lock()
                        .map_err(|_| DaemonError::LocalRequestBusy)?;
                    require_vault_session(&session)?;
                    if entry.hop_x25519_pk != new.hop_pk {
                        return Err(DaemonError::RelayKeyMismatch);
                    }
                    if !self.overlay.mesh_router_allowed(&old.hop_pk)
                        || !self.overlay.mesh_router_allowed(&new.hop_pk)
                    {
                        return Err(OverlayError::MeshAccessDenied.into());
                    }
                    replace_saved_relay(&self.config.data_dir, old_spec, &proposed)
                })
                .await
                .map_err(|err| match err {
                    DaemonError::Overlay(
                        OverlayError::BootstrapVerificationFailed
                        | OverlayError::AuthenticationFailed,
                    ) => DaemonError::RelayKeyMismatch,
                    other => other.during_relay_setup(),
                })?;
        }
        // The commit has succeeded. Keep an unrelated live primary and refresh
        // the route even if the primary's address stayed the same. The bind
        // watcher also handles publication and waking the existing outbox.
        let _ = self.reconcile_primary_relay(None, true).await;
        self.emit_peer_status().await;
        Ok(self.status().await)
    }
}
