//! Local routing preferences and best-effort router selection. LAN replies
//! are UI suggestions only. Only independently authorized pins can be dialed.
use std::io::{self, Read};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use futures_util::{StreamExt, stream::FuturesUnordered};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{Mutex, Notify, watch};
use tokio::task::JoinHandle;
use wbg_overlay::RouteHop;

use super::{DaemonCore, RelayRetries, during_vault_session, require_vault_session};
use crate::config::{open_local_setting_for_read, read_saved_relays, write_atomic_0600};
use crate::router_directory::{self, Directory};
use crate::{DaemonConfig, DaemonError, Result, lan_discovery};

const SETTINGS: &str = "network-preferences.json";
const MAX_SETTINGS: u64 = 512;
const SCAN_INTERVAL: Duration = Duration::from_secs(45);
const MIN_SCAN_INTERVAL: Duration = Duration::from_secs(5);
const RECHECK: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Mode {
    #[default]
    Automatic,
    SavedOnly,
    Offline,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Preferences {
    mode: Mode,
    strict: bool,
}

fn read_preferences(dir: &Path) -> Result<Preferences> {
    let file = match open_local_setting_for_read(&dir.join(SETTINGS), MAX_SETTINGS) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Preferences::default()),
        Err(error) => return Err(error.into()),
    };
    let mut data = Vec::new();
    file.take(MAX_SETTINGS + 1).read_to_end(&mut data)?;
    if data.len() as u64 > MAX_SETTINGS {
        return Err(DaemonError::Io);
    }
    Ok(serde_json::from_slice(&data)?)
}

pub(super) struct NetworkState {
    active: Preferences,
    pub(super) degraded: AtomicBool,
    pub(super) wake: Notify,
    scan_requested: AtomicBool,
    nearby: Mutex<Vec<String>>,
}

impl NetworkState {
    pub(super) fn load(config: &mut DaemonConfig) -> Self {
        // A damaged setting must never silently restore discovery or fallback.
        let active = if config.relay_enabled {
            Preferences::default()
        } else {
            read_preferences(&config.data_dir).unwrap_or(Preferences {
                mode: Mode::Offline,
                strict: true,
            })
        };
        if active.mode != Mode::Automatic {
            config.automatic_relay_discovery = false;
        }
        if active.mode == Mode::Offline {
            config.bootstrap_relays.clear();
            config.reconnect_saved_relays = false;
            config.allow_pinned_remote_relays = false;
            config.listen_addr = ([127, 0, 0, 1], 0).into();
            config.overlay_interface = None;
            config.publish_public_handles = false;
        }
        Self {
            active,
            degraded: AtomicBool::new(false),
            wake: Notify::new(),
            scan_requested: AtomicBool::new(false),
            nearby: Mutex::new(Vec::new()),
        }
    }

    pub(super) fn offline(&self) -> bool {
        self.active.mode == Mode::Offline
    }

    pub(super) fn saved_only(&self) -> bool {
        self.active.mode == Mode::SavedOnly
    }

    pub(super) fn strict(&self) -> bool {
        self.active.strict
    }
}

impl DaemonCore {
    pub(super) fn discovery_allowed(&self) -> bool {
        self.config.automatic_relay_discovery
            && self.config.reconnect_saved_relays
            && self.config.allow_pinned_remote_relays
            && !self.config.relay_enabled
            && self.config.overlay_interface.is_none()
    }

    // A manual network takes priority, even when all of its routers are down.
    // Never add a recommendation to an existing private configuration.
    fn recommendations(&self) -> Directory {
        if self.discovery_allowed()
            && self.config.bootstrap_relays.is_empty()
            && read_saved_relays(&self.config.data_dir).is_ok_and(|pins| pins.is_empty())
        {
            return router_directory::load(&self.config.data_dir);
        }
        Directory {
            status: "disabled",
            pins: Vec::new(),
        }
    }

    pub(crate) async fn network_status(&self) -> Result<Value> {
        let session = self.vault_session().await?;
        let saved = read_preferences(&self.config.data_dir);
        let prefs = saved.as_ref().unwrap_or(&self.network.active);
        let relays = self.overlay.relay_peers().await;
        let directory = self.recommendations();
        let lan_enabled =
            self.discovery_allowed() && relays.is_empty() && directory.status != "disabled";
        let nearby = if lan_enabled {
            self.network.nearby.lock().await.clone()
        } else {
            Vec::new()
        };
        require_vault_session(&session)?;
        Ok(json!({
            "mode": prefs.mode, "strict": prefs.strict,
            "active_mode": self.network.active.mode, "active_strict": self.network.active.strict,
            "restart_required": *prefs != self.network.active,
            "settings_unavailable": saved.is_err(),
            "discovery_enabled": self.config.automatic_relay_discovery,
            "lan_enabled": lan_enabled,
            "nearby": nearby,
            "recommendations": directory.pins.len(),
            "directory_status": directory.status,
            "single_relay": relays.len() == 1 || self.network.degraded.load(Ordering::Relaxed),
        }))
    }

    pub(crate) async fn save_network_preferences(&self, prefs: Preferences) -> Result<Value> {
        if self.config.relay_enabled {
            return Err(DaemonError::Forbidden("client settings only".into()));
        }
        {
            let unlocked = self.unlocked.lock().await;
            unlocked.as_ref().ok_or(DaemonError::VaultLocked)?;
            write_atomic_0600(
                &self.config.data_dir.join(SETTINGS),
                &serde_json::to_vec(&prefs)?,
            )?;
        }
        self.network_status().await
    }

    pub(crate) async fn request_network_scan(&self) -> Result<Value> {
        let status = self.network_status().await?;
        if status["lan_enabled"] == true {
            self.network.scan_requested.store(true, Ordering::Relaxed);
            self.network.wake.notify_one();
        }
        Ok(status)
    }

    // An unavailable UDP interface or a slow directory peer must not delay
    // startup, a manual connection, saved relay retries or the outbox.
    pub(super) fn spawn_network_worker(
        core: Arc<Self>,
        mut stop: watch::Receiver<bool>,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            let mut last_scan = None;
            let mut previous = Vec::new();
            let mut retries = RelayRetries::default();
            let mut cursor = 0;
            loop {
                tokio::select! {
                    _ = stop.changed() => break,
                    () = core.network.wake.notified() => {},
                    () = tokio::time::sleep(RECHECK) => {},
                }
                tokio::select! {
                    biased;
                    _ = stop.changed() => break,
                    () = async {
                        let directory = core.recommendations();
                        for pin in &previous {
                            if !directory.pins.contains(pin)
                                && let Ok(hop) = RouteHop::from_peer_spec(pin)
                            {
                                core.overlay.retire_discovered_relay(&hop).await;
                            }
                        }
                        previous = directory.pins;
                        let Ok(mut session) = core.vault_session().await else {
                            core.network.nearby.lock().await.clear();
                            last_scan = None;
                            return;
                        };
                        if directory.status == "disabled" {
                            core.network.nearby.lock().await.clear();
                            return;
                        }
                        let requested = core.network.scan_requested.swap(false, Ordering::Relaxed);
                        let pause = if requested { MIN_SCAN_INTERVAL } else { SCAN_INTERVAL };
                        let scan = async {
                            if !core.overlay.relay_peers().await.is_empty() {
                                core.network.nearby.lock().await.clear();
                            } else if requested || previous.is_empty() {
                                if last_scan.is_none_or(|at: Instant| at.elapsed() >= pause) {
                                    last_scan = Some(Instant::now());
                                    let hints = lan_discovery::discover().await;
                                    *core.network.nearby.lock().await = hints;
                                } else if requested {
                                    // Keep a retry when an interface comes up just after a probe.
                                    core.network.scan_requested.store(true, Ordering::Relaxed);
                                }
                            }
                        };
                        let valid = session.clone();
                        let _ = during_vault_session(&mut session, async {
                            tokio::join!(scan, core.try_recommendations(&previous, &valid, &mut retries, &mut cursor));
                            Ok(())
                        }).await;
                    } => {},
                }
            }
        })
    }

    async fn try_recommendations(
        &self,
        pins: &[String],
        session: &watch::Receiver<()>,
        retries: &mut RelayRetries,
        cursor: &mut usize,
    ) {
        retries.retain(pins.iter().map(String::as_str));
        if pins.is_empty() {
            return;
        }
        let known = self.overlay.peers().await;
        let slots = 2_usize.saturating_sub(known.iter().filter(|p| p.relay_capable).count());
        if slots == 0 {
            return;
        }
        let candidates: Vec<_> = pins
            .iter()
            .cycle()
            .skip(*cursor % pins.len())
            .take(pins.len())
            .filter(|pin| {
                retries.ready(pin)
                    && RouteHop::from_peer_spec(pin).is_ok_and(|hop| {
                        hop.hop_pk != self.overlay.hop_public_key()
                            && !known
                                .iter()
                                .any(|p| p.addr == hop.addr || p.hop_x25519_pk == hop.hop_pk)
                    })
            })
            .take(slots)
            .collect();
        *cursor = (*cursor + candidates.len()) % pins.len();
        let mut attempts = FuturesUnordered::new();
        for pin in candidates {
            attempts.push(async move {
                let _guard = self.relay_pins.read().await;
                let check = || {
                    require_vault_session(session)?;
                    if !self.config.peer_spec_allowed(pin)
                        || !self.recommendations().pins.contains(pin)
                    {
                        return Err(DaemonError::RemoteTransportDisabled);
                    }
                    Ok(())
                };
                let result = if check().is_ok() {
                    self.overlay
                        .connect_discovered_relay_checked(pin, |_| check())
                        .await
                        .is_ok()
                } else {
                    false
                };
                (pin, result)
            });
        }
        while let Some((pin, connected)) = attempts.next().await {
            retries.record(pin.clone(), connected);
            if connected {
                let _ = self.reconcile_primary_relay(None, false).await;
                self.outbox_notify.notify_one();
                self.sync_notify.notify_one();
                self.emit_peer_status().await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::router_directory::install_test_directory;
    use crate::{AcceptInviteRequest, CreateAccountRequest, DaemonHandle, SelectServerRequest};
    use wbg_overlay::{AppMessage, PrivateRoute};

    fn client(dir: &Path) -> DaemonConfig {
        let mut cfg = DaemonConfig::new(dir);
        cfg.allow_pinned_remote_relays = true;
        cfg.reconnect_saved_relays = true;
        cfg
    }

    async fn router(dir: &Path) -> DaemonHandle {
        let mut cfg = DaemonConfig::new(dir);
        cfg.relay_enabled = true;
        DaemonHandle::spawn(cfg).await.unwrap()
    }

    async fn create(node: &DaemonHandle, name: &str) -> String {
        node.core
            .create_account(CreateAccountRequest {
                alias: name.into(),
                passphrase: "local fixture only".into(),
                home_domain: None,
            })
            .await
            .unwrap()
            .account
            .account_id
    }

    async fn wait_for_relay(node: &DaemonHandle, expected: &str) {
        tokio::time::timeout(Duration::from_secs(4), async {
            loop {
                let peers = node.overlay().relay_peers().await;
                if peers.len() == 1 && peers[0].to_peer_spec() == expected {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("only the authorized router should be live");
    }

    #[tokio::test]
    async fn automatic_clients_exchange_encrypted_text_and_follow_directory_changes() {
        let root = tempfile::tempdir().unwrap();
        let relay = router(&root.path().join("first")).await;
        let second = router(&root.path().join("second")).await;
        let wrong = RouteHop::new(second.listen_addr_string(), [5; 32]).to_peer_spec();
        let alice_dir = root.path().join("alice");
        let bob_dir = root.path().join("bob");
        for dir in [&alice_dir, &bob_dir] {
            install_test_directory(dir, &[wrong.clone(), relay.peer_spec()]);
        }
        let alice = DaemonHandle::spawn(client(&alice_dir)).await.unwrap();
        let bob = DaemonHandle::spawn(client(&bob_dir)).await.unwrap();
        assert!(alice.core.network_status().await.is_err());
        assert!(alice.overlay().peers().await.is_empty());
        let alice_id = create(&alice, "Alice").await;
        let bob_id = create(&bob, "Bob").await;
        wait_for_relay(&alice, &relay.peer_spec()).await;
        wait_for_relay(&bob, &relay.peer_spec()).await;
        let status = alice.core.network_status().await.unwrap();
        assert_eq!(status["single_relay"], true);
        assert_eq!(status["directory_status"], "ready");
        let invite = alice.core.create_invite().await.unwrap();
        bob.core
            .accept_invite(AcceptInviteRequest {
                invite_code: invite.invite_code.clone(),
                alias: None,
            })
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(6), async {
            while alice
                .core
                .list_contacts()
                .await
                .unwrap()
                .contacts
                .is_empty()
            {
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
            for (from, to, author, recipient, body) in [
                (&alice, &bob, &alice_id, &bob_id, "hello"),
                (&bob, &alice, &bob_id, &alice_id, "received"),
            ] {
                let message = serde_json::from_value(json!({"body": body})).unwrap();
                from.core.send_dm(recipient, message).await.unwrap();
                loop {
                    let messages = to.core.list_dm_messages(author).await.unwrap().messages;
                    if messages
                        .iter()
                        .any(|m| m.sender_id == *author && m.body == body)
                    {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(30)).await;
                }
            }
        })
        .await
        .expect("two-way encrypted text");
        assert!(read_saved_relays(&alice_dir).unwrap().is_empty());
        install_test_directory(&alice_dir, &[second.peer_spec()]);
        alice.core.network.wake.notify_one();
        wait_for_relay(&alice, &second.peer_spec()).await;
        alice.shutdown().await;
        bob.shutdown().await;
        second.shutdown().await;
        relay.shutdown().await;
    }

    #[tokio::test]
    async fn preferences_survive_restart_and_strict_refuses_single_relay_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = client(dir.path());
        cfg.automatic_relay_discovery = false;
        let first = DaemonHandle::spawn(cfg).await.unwrap();
        create(&first, "Local").await;
        let status = first
            .core
            .save_network_preferences(Preferences {
                mode: Mode::SavedOnly,
                strict: true,
            })
            .await
            .unwrap();
        assert_eq!(status["restart_required"], true);
        first.shutdown().await;
        let second = DaemonHandle::spawn(client(dir.path())).await.unwrap();
        assert!(second.core.network.saved_only());
        assert!(!second.core.discovery_allowed());
        let relay = router(&dir.path().join("router")).await;
        let pin = relay.peer_spec();
        second
            .core
            .connect_relay_hints(std::slice::from_ref(&pin))
            .await;
        assert!(second.overlay().peers().await.is_empty());
        second
            .core
            .select_server(SelectServerRequest {
                domain: pin.clone(),
            })
            .await
            .unwrap();
        let route = PrivateRoute::with_relays(
            vec![RouteHop::from_peer_spec(&pin).unwrap()],
            RouteHop::new("127.0.0.1:1", [7; 32]),
        )
        .unwrap();
        let message = AppMessage::InviteHandshake {
            record_id: [8; 32],
            payload: vec![1],
        };
        assert!(matches!(
            second.core.send_route_message(&route, message).await,
            Err(DaemonError::Overlay(wbg_overlay::OverlayError::Transport(
                "a second forwarding relay is required"
            )))
        ));
        second.shutdown().await;
        for data in [
            br#"{"mode":"offline","strict":false}"#.as_slice(),
            b"invalid",
        ] {
            write_atomic_0600(&dir.path().join(SETTINGS), data).unwrap();
            let mut cfg = client(dir.path());
            cfg.bootstrap_relays.push(pin.clone());
            let offline = DaemonHandle::spawn(cfg).await.unwrap();
            assert!(offline.core.status().await.offline_launch);
            assert!(!offline.core.status().await.relay_preview_enabled);
            assert!(
                offline
                    .core
                    .select_server(SelectServerRequest {
                        domain: pin.clone()
                    })
                    .await
                    .is_err()
            );
            assert!(offline.overlay().peers().await.is_empty());
            offline.shutdown().await;
        }
        relay.shutdown().await;
    }
}
