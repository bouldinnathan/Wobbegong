//! Confirm one pseudonymous controller per router on both terminals.
use super::*;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::Value;
use wbg_overlay::packet::{RouterAction, RouterRequest, RouterResponse};

#[path = "router_traffic.rs"]
mod traffic;

const PREFIX: &str = "wbclaim1-";
const LIFETIME: Duration = Duration::from_secs(300);
const CHALLENGE_LIFETIME: Duration = Duration::from_secs(30);
type Key = [u8; 32];

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "lowercase", deny_unknown_fields)]
pub(crate) enum LinkCommand {
    Start,
    Cancel,
    Approve {
        code: String,
    },
    Revoke,
    #[serde(rename = "share-traffic")]
    ShareTraffic,
    #[serde(rename = "stop-sharing")]
    StopSharing,
    Link {
        invitation: String,
    },
    List,
    Label {
        id: String,
        label: String,
    },
    Status {
        id: Option<String>,
    },
    Traffic {
        id: String,
    },
    #[serde(rename = "verify-copy")]
    VerifyCopy {
        id: String,
        message_id: String,
        attachment_index: usize,
        user_consented: bool,
    },
    Pause {
        id: String,
    },
    Resume {
        id: String,
    },
    Unlink {
        id: String,
    },
    Forget {
        id: String,
    },
}

struct Offer {
    until: Instant,
    token: Zeroizing<Key>,
    candidate: Option<Key>,
}

pub(super) struct RouterOwner {
    started: Instant,
    traffic: traffic::History,
    offer: Option<Offer>,
    controller: Option<Key>,
    challenge: Option<(Key, Instant)>,
}

impl RouterOwner {
    pub(super) fn load(store: &BlockStore, router: bool) -> Result<Self> {
        Ok(Self {
            started: Instant::now(),
            traffic: traffic::History::default(),
            controller: if router {
                store.router_controller()?
            } else {
                None
            },
            offer: None,
            challenge: None,
        })
    }

    fn expire(&mut self) {
        let now = Instant::now();
        if self.offer.as_ref().is_some_and(|o| now >= o.until) {
            self.offer = None;
        }
        if self.challenge.is_some_and(|(_, until)| now >= until) {
            self.challenge = None;
        }
    }
}

fn forbidden() -> DaemonError {
    DaemonError::Forbidden("router link request refused".into())
}

fn invalid() -> DaemonError {
    DaemonError::InvalidInput("invalid router link request".into())
}

fn random_key() -> Result<Key> {
    let mut key = [0; 32];
    getrandom::getrandom(&mut key).map_err(|_| DaemonError::Io)?;
    Ok(key)
}

fn node_id(router: &Key) -> String {
    format!("router-{}", hex::encode(&router[..8]))
}

fn account_link(vault: &VaultDb, id: &str) -> Result<(Key, Key, bool)> {
    let mut matching = vault
        .router_links()?
        .into_iter()
        .filter(|(key, _, _)| node_id(key) == id);
    let link = matching
        .next()
        .ok_or_else(|| DaemonError::NotFound("linked router".into()))?;
    if matching.next().is_some() {
        return Err(invalid());
    }
    Ok(link)
}

fn proof(
    router: &Key,
    controller: &Key,
    nonce: &Key,
    action: Option<RouterAction>,
) -> Zeroizing<Vec<u8>> {
    let tag = match action {
        None => 0,
        Some(RouterAction::Status) => 1,
        Some(RouterAction::Pause) => 2,
        Some(RouterAction::Resume) => 3,
        Some(RouterAction::Unlink) => 4,
        Some(RouterAction::Traffic) => 5,
    };
    Zeroizing::new(
        [
            b"wbg-router-control-v1\0".as_slice(),
            router,
            controller,
            nonce,
            &[tag],
        ]
        .concat(),
    )
}

fn valid_signature(key: &Key, message: &[u8], signature: &[u8]) -> bool {
    let (Ok(key), Ok(sig)) = (
        VerifyingKey::from_bytes(key),
        Signature::from_slice(signature),
    ) else {
        return false;
    };
    key.verify_strict(message, &sig).is_ok()
}

fn comparison(router: &Key, controller: &Key, token: &Key) -> String {
    let hash = blake3::hash(&proof(router, controller, token, None));
    let mut digits = [0; 4];
    digits.copy_from_slice(&hash.as_bytes()[..4]);
    format!("{:08}", u32::from_be_bytes(digits) % 100_000_000)
}

impl DaemonCore {
    fn locked_owner(&self) -> Result<std::sync::MutexGuard<'_, RouterOwner>> {
        if !self.config.relay_enabled {
            return Err(forbidden());
        }
        let mut owner = self.node_owner.lock().map_err(|_| DaemonError::Io)?;
        owner.expire();
        Ok(owner)
    }

    // Lock order for changes is owner, replica admission, blockstore. No
    // network wait or operator input occurs with these locks held.
    fn remove_controller(&self, owner: &mut RouterOwner) -> Result<()> {
        let key = owner.controller.ok_or_else(forbidden)?;
        let mut staging = self.replica_staging.lock().map_err(|_| DaemonError::Io)?;
        self.blockstore.unclaim_router(key)?;
        staging.set_controller_paused(false);
        drop(staging);
        owner.traffic.change_owner(self, true);
        owner.controller = None;
        owner.challenge = None;
        owner.offer = None;
        Ok(())
    }

    pub(crate) fn router_claim(&self, command: LinkCommand) -> Result<Value> {
        let mut owner = self.locked_owner()?;
        let router = self.overlay.hop_public_key();
        let state = match command {
            LinkCommand::Status { id: None } => match (&owner.controller, &owner.offer) {
                (Some(_), _) => "linked",
                (None, Some(o)) if o.candidate.is_some() => "pending",
                (None, Some(_)) => "offered",
                (None, None) => "unclaimed",
            },
            LinkCommand::Revoke => {
                self.remove_controller(&mut owner)?;
                "unclaimed"
            }
            LinkCommand::ShareTraffic => {
                owner.controller.ok_or_else(forbidden)?;
                owner.traffic.start_sharing(self)?;
                // A challenge from before consent cannot authorize this window.
                owner.challenge = None;
                return Ok(
                    json!({"state":"sharing","sharing_seconds_left":traffic::SHARE_SECONDS}),
                );
            }
            LinkCommand::StopSharing => {
                owner.traffic.stop_sharing();
                return Ok(json!({"state":"private","sharing_seconds_left":0}));
            }
            _ if owner.controller.is_some() => {
                return Err(DaemonError::Conflict("router is already linked".into()));
            }
            LinkCommand::Start => {
                let token = Zeroizing::new(random_key()?);
                let bytes = Zeroizing::new([router.as_slice(), token.as_slice()].concat());
                let invitation = format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(bytes.as_slice()));
                owner.offer = Some(Offer {
                    until: Instant::now() + LIFETIME,
                    token,
                    candidate: None,
                });
                return Ok(
                    json!({"state":"offered", "invitation": invitation, "expires_in_seconds":LIFETIME.as_secs()}),
                );
            }
            LinkCommand::Approve { code } => {
                // One local comparison attempt. A mismatch requires a fresh invitation.
                let offer = owner.offer.take().ok_or_else(forbidden)?;
                let controller = offer.candidate.ok_or_else(forbidden)?;
                let expected = comparison(&router, &controller, &offer.token);
                if !bool::from(expected.as_bytes().ct_eq(code.as_bytes())) {
                    return Err(forbidden());
                }
                self.blockstore.claim_router(controller)?;
                owner.traffic.change_owner(self, false);
                owner.controller = Some(controller);
                "linked"
            }
            LinkCommand::Cancel => {
                owner.offer = None;
                "unclaimed"
            }
            _ => return Err(invalid()),
        };
        Ok(json!({"state":state}))
    }

    pub(super) fn handle_router_control(&self, request: RouterRequest) -> RouterResponse {
        // Never reveal which authorization check failed or whether a different
        // controller owns this router.
        self.apply_router_control(request)
            .unwrap_or(RouterResponse::Denied)
    }

    fn apply_router_control(&self, request: RouterRequest) -> Result<RouterResponse> {
        let mut owner = self.locked_owner()?;
        let router = self.overlay.hop_public_key();
        match request {
            RouterRequest::Claim {
                token,
                controller,
                signature,
            } => {
                if owner.controller.is_some() {
                    return Err(forbidden());
                }
                let offer = owner.offer.as_mut().ok_or_else(forbidden)?;
                if offer.candidate.is_some()
                    || !bool::from(offer.token[..].ct_eq(&token))
                    || !valid_signature(
                        &controller,
                        &proof(&router, &controller, &token, None),
                        &signature,
                    )
                {
                    return Err(forbidden());
                }
                offer.candidate = Some(controller);
                Ok(RouterResponse::Pending)
            }

            RouterRequest::Challenge { controller } => {
                if owner
                    .offer
                    .as_ref()
                    .is_some_and(|o| o.candidate == Some(controller))
                {
                    return Ok(RouterResponse::Pending);
                }
                if owner.controller != Some(controller) {
                    return Err(forbidden());
                }
                // Repeated requests cannot invalidate a legitimate request
                // already in flight or extend a challenge's lifetime.
                let challenge = match owner.challenge {
                    Some((key, _)) => key,
                    None => {
                        let key = random_key()?;
                        owner.challenge = Some((key, Instant::now() + CHALLENGE_LIFETIME));
                        key
                    }
                };
                Ok(RouterResponse::Challenge { challenge })
            }
            RouterRequest::Authorize {
                controller,
                challenge,
                action,
                signature,
            } => {
                if owner.controller != Some(controller)
                    || owner.challenge.map(|c| c.0) != Some(challenge)
                    || !valid_signature(
                        &controller,
                        &proof(&router, &controller, &challenge, Some(action)),
                        &signature,
                    )
                {
                    return Err(forbidden());
                }
                owner.challenge = None;
                if action == RouterAction::Unlink {
                    self.remove_controller(&mut owner)?;
                    return Ok(RouterResponse::Unlinked);
                }
                if action == RouterAction::Traffic {
                    return owner.traffic.shared_report(self);
                }
                let mut staging = self.replica_staging.lock().map_err(|_| DaemonError::Io)?;
                if matches!(action, RouterAction::Pause | RouterAction::Resume) {
                    let paused = action == RouterAction::Pause;
                    self.blockstore
                        .set_router_controller_paused(controller, paused)?;
                    staging.set_controller_paused(paused);
                }
                Ok(RouterResponse::Status {
                    uploads_paused: staging.uploads_paused(),
                    draining: self.overlay.router_draining(),
                    uptime_seconds: owner.started.elapsed().as_secs(),
                })
            }
        }
    }

    async fn linked_router(&self, key: Key) -> Result<RouteHop> {
        let saved = read_saved_relays(&self.config.data_dir)?;
        for peer in self.overlay.relay_peers().await {
            if peer.hop_pk == key
                && self.is_explicitly_pinned_remote_relay(&peer.to_peer_spec(), &saved)
                && self.overlay.has_live_relay_tunnel(&peer).await
            {
                return Ok(peer);
            }
        }
        Err(DaemonError::RelayTunnelRequired)
    }

    async fn call_controller(&self, router: Key, request: RouterRequest) -> Result<RouterResponse> {
        let peer = self.linked_router(router).await?;
        let reply = self
            .overlay
            .call_direct(&peer, AppCall::RouterControl { request })
            .await?;
        if self.linked_router(router).await? != peer {
            return Err(DaemonError::RelayTunnelRequired);
        }
        match reply {
            AppReply::RouterControl { response } => Ok(response),
            _ => Err(forbidden()),
        }
    }

    async fn with_link_vault<T>(
        &self,
        session: &watch::Receiver<()>,
        apply: impl FnOnce(&VaultDb) -> Result<T>,
    ) -> Result<T> {
        let guard = self.unlocked.lock().await;
        require_vault_session(session)?;
        let runtime = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        apply(&runtime.vault)
    }

    async fn request_link(
        &self,
        session: &watch::Receiver<()>,
        invitation: String,
    ) -> Result<Value> {
        let input = Zeroizing::new(invitation);
        let encoded = input
            .strip_prefix(PREFIX)
            .filter(|s| s.len() == 86)
            .ok_or_else(invalid)?;
        let bytes = Zeroizing::new(URL_SAFE_NO_PAD.decode(encoded).map_err(|_| invalid())?);
        if bytes.len() != 64 {
            return Err(invalid());
        }
        let router: Key = bytes[..32].try_into().map_err(|_| invalid())?;
        let token: Zeroizing<Key> = Zeroizing::new(bytes[32..].try_into().map_err(|_| invalid())?);
        self.linked_router(router).await?;
        let (controller, signature) = self
            .with_link_vault(session, |vault| {
                let controller = vault.begin_router_link(router)?;
                let proof = proof(&router, &controller, &token, None);
                let signature = vault.sign_router_request(router, controller, &proof)?;
                Ok((controller, signature.to_vec()))
            })
            .await?;
        let reply = self
            .call_controller(
                router,
                RouterRequest::Claim {
                    token: *token,
                    controller,
                    signature,
                },
            )
            .await;
        require_vault_session(session)?;
        if !matches!(reply, Ok(RouterResponse::Pending)) {
            // No comparison code was given out, so this client cannot
            // finish this offer. Clean up the provisional signing key.
            self.with_link_vault(session, |v| Ok(v.forget_router_link(router, controller)?))
                .await?;
            reply?;
            return Err(forbidden());
        }
        Ok(
            json!({"state":"pending", "id":node_id(&router), "code":comparison(&router, &controller, &token)}),
        )
    }

    pub(crate) async fn account_node_command(&self, command: LinkCommand) -> Result<Value> {
        if self.config.relay_enabled {
            return Err(forbidden());
        }
        let _operation = self
            .node_link_operation
            .try_lock()
            .map_err(|_| DaemonError::LocalRequestBusy)?;
        let session = self.vault_session().await?;
        let mut cancellation = session.clone();
        let checking = matches!(&command, LinkCommand::VerifyCopy { .. });
        let work = self.node_command_in_vault(&session, command);
        if checking {
            // Include both controller challenges within the CLI's 60s IPC timeout.
            return tokio::time::timeout(
                Duration::from_secs(58),
                during_vault_session(&mut cancellation, work),
            )
            .await
            .map_err(|_| DaemonError::RequestTimeout)?;
        }
        during_vault_session(&mut cancellation, work).await
    }

    async fn authorized_node_action(
        &self,
        session: &watch::Receiver<()>,
        router: Key,
        controller: Key,
        action: RouterAction,
    ) -> Result<RouterResponse> {
        let challenge = match self
            .call_controller(router, RouterRequest::Challenge { controller })
            .await
        {
            Ok(RouterResponse::Pending) => return Ok(RouterResponse::Pending),
            Ok(RouterResponse::Challenge { challenge }) => challenge,
            _ => return Ok(RouterResponse::Denied),
        };
        let signature = self
            .with_link_vault(session, |v| {
                let proof = proof(&router, &controller, &challenge, Some(action));
                Ok(v.sign_router_request(router, controller, &proof)?.to_vec())
            })
            .await?;
        Ok(self
            .call_controller(
                router,
                RouterRequest::Authorize {
                    controller,
                    challenge,
                    action,
                    signature,
                },
            )
            .await
            .unwrap_or(RouterResponse::Denied))
    }

    async fn node_command_in_vault(
        &self,
        session: &watch::Receiver<()>,
        command: LinkCommand,
    ) -> Result<Value> {
        let mut check = None;
        let (id, action) = match command {
            LinkCommand::Link { invitation } => {
                return self.request_link(session, invitation).await;
            }
            LinkCommand::List => {
                let links = self
                    .with_link_vault(session, |v| Ok(v.router_link_summaries()?))
                    .await?;
                let nodes = links.into_iter().map(|(router, confirmed, label)| {
                    let mut entry = json!({"id":node_id(&router), "state":if confirmed {"linked"} else {"pending"}});
                    if let Some(label) = label {
                        entry["label"] = Value::String(label);
                    }
                    entry
                }).collect::<Vec<_>>();
                return Ok(json!({"nodes":nodes}));
            }
            LinkCommand::Label { id, label } => {
                self.with_link_vault(session, |v| {
                    let (router, controller, _) = account_link(v, &id)?;
                    Ok(v.set_router_link_label(router, controller, &label)?)
                })
                .await?;
                let state = if label.is_empty() {
                    "cleared"
                } else {
                    "labeled"
                };
                return Ok(json!({"id":id, "state":state}));
            }
            LinkCommand::Status { id: Some(id) } => (id, Some(RouterAction::Status)),
            LinkCommand::Traffic { id } => (id, Some(RouterAction::Traffic)),
            LinkCommand::VerifyCopy {
                id,
                message_id,
                attachment_index,
                user_consented,
            } => {
                if !user_consented {
                    return Err(DaemonError::ConsentRequired);
                }
                if message_id.is_empty()
                    || message_id.len() > 256
                    || message_id.chars().any(char::is_control)
                {
                    return Err(invalid());
                }
                check = Some((message_id, attachment_index));
                (id, Some(RouterAction::Traffic))
            }
            LinkCommand::Pause { id } => (id, Some(RouterAction::Pause)),
            LinkCommand::Resume { id } => (id, Some(RouterAction::Resume)),
            LinkCommand::Unlink { id } => (id, Some(RouterAction::Unlink)),
            LinkCommand::Forget { id } => (id, None),
            _ => return Err(invalid()),
        };
        let (router, controller, confirmed) = self
            .with_link_vault(session, |v| account_link(v, &id))
            .await?;
        let Some(action) = action else {
            self.with_link_vault(session, |v| Ok(v.forget_router_link(router, controller)?))
                .await?;
            return Ok(json!({"id":id,"state":"forgotten"}));
        };
        // Keep the credential after a timeout or a refusal. Only an explicit
        // local forget or a confirmed remote unlink may remove it.
        let unavailable = || json!({"id":id, "state":"unavailable"});
        let authorize = || self.authorized_node_action(session, router, controller, action);
        let mut response = authorize().await?;
        let mut retrieval = None;
        if let Some((message, index)) = check
            && let RouterResponse::Traffic {
                elapsed_seconds, ..
            } = &response
            && *elapsed_seconds < traffic::SHARE_SECONDS
        {
            // Only local IPC sees the message and attachment index. The router
            // receives ordinary traffic challenges and opaque chunk requests.
            let peer = self.linked_router(router).await?;
            let request = crate::media_repair::VerifyRelayCopyRequest {
                source_relay: peer.to_peer_spec(),
                user_consented: true,
            };
            let verified = tokio::time::timeout(
                Duration::from_secs(traffic::SHARE_SECONDS - *elapsed_seconds),
                self.verify_relay_copy(&message, index, request),
            )
            .await;
            // Discard even a successful read if sharing was cancelled or the
            // link changed. Only show the fresh, post-check traffic totals.
            let latest = authorize().await?;
            if !matches!(&latest, RouterResponse::Traffic { elapsed_seconds: now, .. }
                if *now >= *elapsed_seconds && *now < traffic::SHARE_SECONDS)
                || self.linked_router(router).await? != peer
            {
                return Ok(unavailable());
            }
            retrieval = Some(verified.map_err(|_| DaemonError::RequestTimeout)??);
            response = latest;
        }
        self.with_link_vault(session, |v| match response {
            RouterResponse::Pending => Ok(json!({"id":id,"state":"pending"})),
            RouterResponse::Status {
                uploads_paused,
                draining,
                uptime_seconds,
            } if matches!(
                action,
                RouterAction::Status | RouterAction::Pause | RouterAction::Resume
            ) =>
            {
                if !confirmed {
                    v.confirm_router_link(router, controller)?;
                }
                Ok(json!({
                    "id": id,
                    "state": "linked",
                    "uploads_paused": uploads_paused,
                    "draining": draining,
                    "uptime_seconds": uptime_seconds,
                }))
            }
            RouterResponse::Traffic {
                elapsed_seconds,
                traffic,
            } if action == RouterAction::Traffic && elapsed_seconds < traffic::SHARE_SECONDS => {
                if !confirmed {
                    v.confirm_router_link(router, controller)?;
                }
                let mut report = json!({
                    "id": id, "state": "linked", "elapsed_seconds": elapsed_seconds,
                    "traffic": traffic, "verified_for_credit": false,
                });
                if let Some(read) = retrieval {
                    report["retrieval"] = json!(read);
                }
                Ok(report)
            }
            RouterResponse::Unlinked if action == RouterAction::Unlink => {
                v.forget_router_link(router, controller)?;
                Ok(json!({"id":id, "state":"unlinked"}))
            }
            _ => Ok(unavailable()),
        })
        .await
    }
}

#[cfg(test)]
#[tokio::test]
async fn router_proofs_expire_and_authorize_only_one_specific_action() {
    use ed25519_dalek::Signer;
    let root = tempfile::tempdir().unwrap();
    let mut config = DaemonConfig::new(root.path());
    config.relay_enabled = true;
    let host = crate::DaemonHandle::spawn(config).await.unwrap();
    let core = &host.core;
    let router = core.overlay.hop_public_key();
    let signer = SigningKey::generate(&mut rand_core::OsRng);
    let controller = signer.verifying_key().to_bytes();
    let issue = |expire| {
        core.router_claim(LinkCommand::Start).unwrap();
        let mut owner = core.locked_owner().unwrap();
        let offer = owner.offer.as_mut().unwrap();
        if expire {
            offer.until = Instant::now();
        }
        let token = *offer.token;
        RouterRequest::Claim {
            token,
            controller,
            signature: signer
                .sign(&proof(&router, &controller, &token, None))
                .to_bytes()
                .to_vec(),
        }
    };
    let denied = |request| matches!(core.handle_router_control(request), RouterResponse::Denied);
    assert!(denied(issue(true)));
    let request = issue(false);
    let RouterRequest::Claim { token, .. } = &request else {
        unreachable!()
    };
    let code = comparison(&router, &controller, token);
    assert!(matches!(
        core.handle_router_control(request.clone()),
        RouterResponse::Pending
    ));
    assert!(denied(request.clone()));
    assert!(core.router_claim(LinkCommand::Approve { code }).is_ok());
    assert!(denied(request.clone()));
    let authorize = |action| {
        let RouterResponse::Challenge { challenge } =
            core.handle_router_control(RouterRequest::Challenge { controller })
        else {
            panic!("expected challenge")
        };
        RouterRequest::Authorize {
            controller,
            challenge,
            action,
            signature: signer
                .sign(&proof(&router, &controller, &challenge, Some(action)))
                .to_bytes()
                .to_vec(),
        }
    };
    let stale = authorize(RouterAction::Pause);
    core.locked_owner().unwrap().challenge.as_mut().unwrap().1 = Instant::now();
    assert!(denied(stale));
    let pause = authorize(RouterAction::Pause);
    let mut changed = pause.clone();
    if let RouterRequest::Authorize { action, .. } = &mut changed {
        *action = RouterAction::Unlink;
    }
    assert!(denied(changed));
    assert!(matches!(
        core.handle_router_control(pause.clone()),
        RouterResponse::Status {
            uploads_paused: true,
            ..
        }
    ));
    assert!(denied(pause));
    core.record_replica_commit(400);
    core.record_replica_read(250);
    let earlier = authorize(RouterAction::Traffic);
    core.router_claim(LinkCommand::ShareTraffic).unwrap();
    assert!(denied(earlier));
    core.record_replica_commit(200);
    core.record_replica_read(50);
    assert!(core.router_claim(LinkCommand::ShareTraffic).is_err());
    let read = authorize(RouterAction::Traffic);
    let mut changed = read.clone();
    if let RouterRequest::Authorize { action, .. } = &mut changed {
        *action = RouterAction::Status;
    }
    assert!(denied(changed));
    let RouterResponse::Traffic { traffic, .. } = core.handle_router_control(read.clone()) else {
        panic!("approved account should see the live window")
    };
    assert_eq!(
        (traffic.replicas_stored, traffic.replica_bytes_stored),
        (1, 200)
    );
    assert_eq!(
        (traffic.replica_chunks_read, traffic.replica_bytes_read),
        (1, 50)
    );
    assert!(denied(read));
    let expired = authorize(RouterAction::Traffic);
    core.locked_owner().unwrap().traffic.simulate_suspension();
    assert!(denied(expired));
    let pending = authorize(RouterAction::Pause);
    core.router_claim(LinkCommand::Revoke).unwrap();
    assert!(denied(pending));
    assert!(denied(request));
    assert!(!core.blockstore.router_controller_paused().unwrap());
    host.shutdown().await;
}
