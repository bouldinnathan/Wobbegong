//! A saved approval, a process-local pause and a persistent deny are
//! independent. Only the saved list can supply a new connection target.
use super::*;
use crate::config::{blocked_routers, save_router_blocks, saved_relay_spec};
use std::path::Path;

#[derive(Clone, Default)]
pub(super) struct RouterControls {
    pub(super) paused: BTreeMap<[u8; 32], String>,
    pub(super) blocked: BTreeMap<[u8; 32], String>,
}

impl RouterControls {
    pub(super) fn load(dir: &Path) -> Result<Self> {
        let mut controls = Self::default();
        for raw in blocked_routers(dir)? {
            let (spec, _, key) =
                saved_relay_spec(&raw).ok_or(DaemonError::SavedRelayPinsUnavailable)?;
            controls.blocked.insert(key, spec);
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
        {
            let _pins = self.relay_pins.write().await;
            let mut next = self
                .router_controls
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            if matches!(action, "disconnect" | "block") {
                let live =
                    self.overlay.peers().await.iter().any(|peer| {
                        peer.relay_capable && peer.to_route_hop().to_peer_spec() == spec
                    });
                // Reject stale rows. Never turn a caller-provided address into
                // an approval, or apply a previous key's action to a new peer.
                let known = live
                    || (action == "block"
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
                if matches!(action, "block" | "unblock") {
                    let on_disk = RouterControls::load(&self.config.data_dir)?;
                    if on_disk.blocked
                        != self
                            .router_controls
                            .read()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .blocked
                    {
                        return Err(DaemonError::Conflict(
                            "router blocks changed on disk".into(),
                        ));
                    }
                    let specs: Vec<_> = next.blocked.values().cloned().collect();
                    save_router_blocks(&self.config.data_dir, &specs)?;
                }
                *self
                    .router_controls
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = next;
            }
            self.overlay.set_excluded_keys(keys).await;
        }
        if self.reconcile_primary_relay(None, false).await? {
            self.schedule_directory_publication(false);
        }
        self.network.wake.notify_one();
        self.outbox_notify.notify_one();
        self.sync_notify.notify_one();
        self.emit_peer_status().await;
        Ok(self.status().await)
    }
}
