//! Profile-local admission for router and endpoint hop identities.
use super::*;

/// An omitted policy preserves normal service. Restricted profiles admit
/// listed identities independently of their current addresses.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct MeshAccess(Option<Arc<HashSet<[u8; 32]>>>);

impl MeshAccess {
    /// Build the effective set with blocks taking precedence.
    pub fn restricted(allow: Vec<[u8; 32]>, block: Vec<[u8; 32]>) -> Self {
        let mut admitted: HashSet<_> = allow.into_iter().collect();
        for key in block {
            admitted.remove(&key);
        }
        Self(Some(Arc::new(admitted)))
    }

    /// Whether anonymous submissions are disabled.
    pub fn is_restricted(&self) -> bool {
        self.0.is_some()
    }

    /// Whether this peer may participate in the current profile.
    pub fn allows(&self, key: &[u8; 32]) -> bool {
        self.0.as_ref().is_none_or(|keys| keys.contains(key))
    }
}

impl NodeState {
    pub(super) fn restricted(&self) -> bool {
        self.mesh_access.borrow().is_restricted()
    }

    pub(super) fn admits(&self, key: &[u8; 32]) -> bool {
        self.mesh_access.borrow().allows(key)
    }

    pub(super) fn check_mesh(&self, key: Option<&[u8; 32]>) -> Result<()> {
        let policy = self.mesh_access.borrow();
        if policy.is_restricted() && !key.is_some_and(|k| policy.allows(k)) {
            return Err(OverlayError::MeshAccessDenied);
        }
        Ok(())
    }

    /// Verify the server before disclosing a stable client identity.
    /// Ordinary profiles retain anonymous submission streams.
    pub(super) async fn submission_stream(&self, peer: &RouteHop) -> Result<TcpStream> {
        self.check_mesh(Some(&peer.hop_pk))?;
        let mut stream = self.connect_tcp(&peer.addr).await?;
        if self.restricted() {
            let reply =
                perform_bootstrap_client_handshake_full(&mut stream, self.io_timeout).await?;
            if reply.descriptor.hop_x25519_pk != peer.hop_pk {
                return Err(OverlayError::BootstrapVerificationFailed);
            }
            self.check_mesh(Some(&peer.hop_pk))?;
            perform_client_tunnel_bind(
                &mut stream,
                &self.hop_keypair,
                &peer.hop_pk,
                reply.submission_challenge,
                false,
                self.io_timeout,
            )
            .await?;
            self.check_mesh(Some(&peer.hop_pk))?;
        }
        Ok(stream)
    }
}

impl OverlayNode {
    /// Whether this profile requires identified data streams.
    pub fn mesh_restricted(&self) -> bool {
        self.state.restricted()
    }

    /// Check an identity before considering a saved pin or signed introduction.
    pub fn mesh_allows(&self, key: &[u8; 32]) -> bool {
        self.state.admits(key)
    }

    /// Retire revoked sessions while preserving credentials and queued data.
    pub async fn set_mesh_access(&self, policy: MeshAccess) {
        let state = &self.state;
        if *state.mesh_access.borrow() == policy {
            return;
        }
        // Idle readers watch this channel, including submission streams.
        state.mesh_access.send_replace(policy);
        let retired: Vec<_> = {
            let mut peers = state.peers.write().await;
            let mut tunnels = state.outbound_tunnels.lock().await;
            peers.retain(|p| state.admits(&p.hop_x25519_pk));
            tunnels
                .extract_if(|key, _| !state.admits(key))
                .map(|(_, tunnel)| {
                    tunnel.task.abort();
                    tunnel.task
                })
                .collect()
        };
        state.tunnel_senders.lock().await.retain(|key, link| {
            if state.admits(key) {
                true
            } else {
                link.abort.abort();
                false
            }
        });
        state.gossiped_relays.write().await.clear();
        for task in retired {
            let _ = task.await;
        }
        state.tunnel_loss_tx.send_replace(());
        state.forwarding_changed.notify_waiters();
    }
}
