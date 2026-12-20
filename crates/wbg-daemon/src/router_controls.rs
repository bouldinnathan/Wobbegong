//! Connection controls and media placement are independent. Only the
//! saved list can supply a new connection target.
use super::*;
use crate::config::{
    blocked_routers, media_denied_routers, save_media_denied_routers, save_router_blocks,
    saved_relay_spec,
};
use std::path::Path;

#[derive(Clone, Default)]
pub(super) struct RouterControls {
    pub(super) paused: BTreeMap<[u8; 32], String>,
    pub(super) blocked: BTreeMap<[u8; 32], String>,
    pub(super) media_denied: BTreeMap<[u8; 32], String>,
}

impl RouterControls {
    pub(super) fn load(dir: &Path) -> Result<Self> {
        let mut controls = Self::default();
        for raw in blocked_routers(dir)? {
            let (spec, _, key) =
                saved_relay_spec(&raw).ok_or(DaemonError::SavedRelayPinsUnavailable)?;
            controls.blocked.insert(key, spec);
        }
        for raw in media_denied_routers(dir)? {
            let (spec, _, key) =
                saved_relay_spec(&raw).ok_or(DaemonError::SavedRelayPinsUnavailable)?;
            // Keep one unambiguous row for lifting the restriction offline.
            if controls.media_denied.insert(key, spec).is_some() {
                return Err(DaemonError::SavedRelayPinsUnavailable);
            }
        }
        Ok(controls)
    }

    pub(super) fn keys(&self) -> Vec<[u8; 32]> {
        self.paused
            .keys()
            .chain(self.blocked.keys())
            .copied()
            .collect()
    }

    fn edit(&mut self, action: &str, spec: String, key: [u8; 32]) -> Result<()> {
        match action {
            "disconnect" if !self.blocked.contains_key(&key) => {
                if self.paused.len() >= 64 && !self.paused.contains_key(&key) {
                    return Err(DaemonError::RelayPinsFull);
                }
                self.paused.insert(key, spec);
            }
            "block" => {
                self.paused.remove(&key);
                self.blocked.insert(key, spec);
            }
            "resume" if self.paused.get(&key) == Some(&spec) => {
                self.paused.remove(&key);
            }
            "unblock" if self.blocked.get(&key) == Some(&spec) => {
                self.blocked.remove(&key);
            }
            "deny-media" => {
                self.media_denied.entry(key).or_insert(spec);
            }
            "allow-media" if self.media_denied.get(&key) == Some(&spec) => {
                self.media_denied.remove(&key);
            }
            _ => return Err(DaemonError::Conflict("router selection changed".into())),
        }
        Ok(())
    }
}

impl DaemonCore {
    pub(crate) async fn change_router_access(
        &self,
        action: &str,
        request: RelayPinRequest,
    ) -> Result<StatusResponse> {
        if self.config.relay_enabled {
            return Err(DaemonError::Forbidden("client settings only".into()));
        }
        let session = self.vault_session().await?;
        let (spec, _, key) = saved_relay_spec(&request.peer_spec)
            .ok_or_else(|| DaemonError::InvalidInput("select a verified router".into()))?;
        let media_only = matches!(action, "deny-media" | "allow-media");
        {
            let _pins = self.relay_pins.write().await;
            let mut next = self
                .router_controls
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            if matches!(action, "disconnect" | "block" | "deny-media") {
                let peers = if media_only {
                    self.overlay.available_peers().await
                } else {
                    self.overlay.peers().await
                };
                let live = peers
                    .iter()
                    .any(|peer| peer.relay_capable && peer.to_route_hop().to_peer_spec() == spec);
                // Reject stale rows. Never turn a caller-provided address into
                // an approval, or apply a previous key's action to a new peer.
                let known = live
                    || (media_only && next.blocked.get(&key) == Some(&spec))
                    || (matches!(action, "block" | "deny-media")
                        && (next.paused.get(&key) == Some(&spec)
                            || read_saved_relays(&self.config.data_dir)?.contains(&spec)));
                if !known || key == self.overlay.hop_public_key() {
                    return Err(DaemonError::RelayKeyMismatch);
                }
            }
            next.edit(action, spec, key)?;
            let keys = next.keys();
            {
                let _vault = self.unlocked.lock().await;
                require_vault_session(&session)?;
                let mut current = self
                    .router_controls
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if media_only || matches!(action, "block" | "unblock") {
                    let on_disk = RouterControls::load(&self.config.data_dir)?;
                    if media_only {
                        if on_disk.media_denied != current.media_denied {
                            return Err(DaemonError::Conflict(
                                "router media permissions changed on disk".into(),
                            ));
                        }
                        let specs: Vec<_> = next.media_denied.values().cloned().collect();
                        save_media_denied_routers(&self.config.data_dir, &specs)?;
                    } else if on_disk.blocked != current.blocked {
                        return Err(DaemonError::Conflict(
                            "router blocks changed on disk".into(),
                        ));
                    } else {
                        let specs: Vec<_> = next.blocked.values().cloned().collect();
                        save_router_blocks(&self.config.data_dir, &specs)?;
                    }
                }
                *current = next;
            }
            if !media_only {
                self.overlay.set_excluded_keys(keys).await;
            }
        }
        if !media_only {
            if self.reconcile_primary_relay(None, false).await? {
                self.schedule_directory_publication(false);
            }
            self.network.wake.notify_one();
            self.outbox_notify.notify_one();
            self.sync_notify.notify_one();
        }
        self.emit_peer_status().await;
        Ok(self.status().await)
    }
}
