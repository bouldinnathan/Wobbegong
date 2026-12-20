//! Profile-local admission for router and endpoint hop identities.
use super::*;

/// An omitted policy preserves normal service. Restricted profiles admit
/// listed identities independently of their current addresses.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct MeshAccess {
    admitted: Option<Arc<HashSet<[u8; 32]>>>,
    routers: Option<Arc<HashSet<[u8; 32]>>>,
    excluded: Arc<HashSet<[u8; 32]>>,
}

impl MeshAccess {
    /// Replace local peer exclusions without changing the profile's admission
    /// mode. Removing an exclusion can never grant membership in a group.
    #[must_use]
    pub fn with_excluded(mut self, keys: Vec<[u8; 32]>) -> Self {
        self.excluded = Arc::new(keys.into_iter().collect());
        self
    }

    /// Build the effective set with blocks taking precedence.
    pub fn restricted(allow: Vec<[u8; 32]>, block: Vec<[u8; 32]>) -> Self {
        let mut admitted: HashSet<_> = allow.into_iter().collect();
        for key in block {
            admitted.remove(&key);
        }
        Self {
            admitted: Some(Arc::new(admitted)),
            routers: None,
            ..Self::default()
        }
    }

    /// Managed membership requires exactly one role per key. Blocks override both.
    pub fn managed(routers: Vec<[u8; 32]>, devices: Vec<[u8; 32]>, block: Vec<[u8; 32]>) -> Self {
        let mut routers: HashSet<_> = routers.into_iter().collect();
        let devices: HashSet<_> = devices.into_iter().collect();
        let mut admitted: HashSet<_> = routers.symmetric_difference(&devices).copied().collect();
        for key in block {
            admitted.remove(&key);
        }
        routers.retain(|key| admitted.contains(key));
        Self {
            admitted: Some(Arc::new(admitted)),
            routers: Some(Arc::new(routers)),
            ..Self::default()
        }
    }

    /// Whether anonymous submissions are disabled.
    pub fn is_restricted(&self) -> bool {
        self.admitted.is_some()
    }

    /// Whether this peer may participate in the current profile.
    pub fn allows(&self, key: &[u8; 32]) -> bool {
        !self.excluded.contains(key) && self.admitted.as_ref().is_none_or(|keys| keys.contains(key))
    }

    /// Whether connections must negotiate distinct router and device roles.
    pub fn is_managed(&self) -> bool {
        self.routers.is_some()
    }

    /// Whether this hop can offer routing and storage in this profile.
    pub fn allows_router(&self, key: &[u8; 32]) -> bool {
        self.allows(key) && self.permits_router_pin(key)
    }

    // Keep the operator's approval across a temporary local exclusion.
    // The live path is always gated by allows_router.
    pub(super) fn permits_router_pin(&self, key: &[u8; 32]) -> bool {
        self.routers
            .as_ref()
            .is_none_or(|routers| routers.contains(key))
    }

    /// Whether this hop can receive a device mailbox in this profile.
    pub fn allows_device(&self, key: &[u8; 32]) -> bool {
        self.allows(key)
            && self
                .routers
                .as_ref()
                .is_none_or(|routers| !routers.contains(key))
    }

    // Unenrolled or reversed local roles retain offline access to their vaults.
    pub(super) fn for_node(self, key: &[u8; 32], relay: bool) -> Self {
        if let (Some(admitted), Some(routers)) = (&self.admitted, &self.routers)
            && (!admitted.contains(key) || routers.contains(key) != relay)
        {
            return Self {
                excluded: self.excluded,
                ..Self::managed(Vec::new(), Vec::new(), Vec::new())
            };
        }
        self
    }

    pub(super) fn keeps_session(&self, old: &Self, key: Option<&[u8; 32]>) -> bool {
        self.is_managed() == old.is_managed()
            && key.is_none_or(|key| {
                self.allows(key)
                    && (!self.is_managed() || old.allows_router(key) == self.allows_router(key))
            })
    }
}

impl NodeState {
    pub(super) fn restricted(&self) -> bool {
        self.mesh_access.borrow().is_restricted()
    }

    pub(super) fn admits(&self, key: &[u8; 32]) -> bool {
        self.mesh_access.borrow().allows(key)
    }

    pub(super) fn managed(&self) -> bool {
        self.mesh_access.borrow().is_managed()
    }

    pub(super) fn router_allowed(&self, key: &[u8; 32]) -> bool {
        self.mesh_access.borrow().allows_router(key)
    }

    pub(super) fn device_allowed(&self, key: &[u8; 32]) -> bool {
        self.mesh_access.borrow().allows_device(key)
    }

    pub(super) fn check_router(&self, key: Option<&[u8; 32]>) -> Result<()> {
        let policy = self.mesh_access.borrow();
        if key.map_or_else(|| policy.is_restricted(), |k| !policy.allows_router(k)) {
            return Err(OverlayError::MeshAccessDenied);
        }
        Ok(())
    }

    // Recheck the negotiated mode after waiting for a bind slot or remote I/O.
    pub(super) fn check_router_session(&self, key: &[u8; 32], managed: bool) -> Result<()> {
        let policy = self.mesh_access.borrow();
        if managed != policy.is_managed() || !policy.allows_router(key) {
            return Err(OverlayError::MeshAccessDenied);
        }
        Ok(())
    }

    /// A managed message terminates at a device mailbox behind one or more
    /// authorized routers. Direct RPCs may terminate at a router.
    pub(super) fn check_route(&self, hops: &[RouteHop], packet: &OverlayPacket) -> Result<()> {
        let policy = self.mesh_access.borrow();
        if !policy.is_managed() {
            return if hops.iter().all(|hop| {
                policy.allows(&hop.hop_pk)
                    && parse_tunnel_addr(&hop.addr).is_none_or(|key| policy.allows(&key))
            }) {
                Ok(())
            } else {
                Err(OverlayError::MeshAccessDenied)
            };
        }
        let routers = if let Some((last, rest)) = hops.split_last()
            && parse_tunnel_addr(&last.addr) == Some(last.hop_pk)
            && policy.allows_device(&last.hop_pk)
            && !matches!(packet, OverlayPacket::Call { .. })
        {
            rest
        } else if matches!(packet, OverlayPacket::Message { .. }) {
            return Err(OverlayError::MeshAccessDenied);
        } else {
            hops
        };
        if routers.is_empty()
            || routers.iter().any(|hop| {
                !policy.allows_router(&hop.hop_pk) || hop.addr.starts_with(TUNNEL_ADDR_PREFIX)
            })
        {
            return Err(OverlayError::MeshAccessDenied);
        }
        Ok(())
    }

    pub(super) fn check_mesh(&self, key: Option<&[u8; 32]>) -> Result<()> {
        let policy = self.mesh_access.borrow();
        if key.map_or_else(|| policy.is_restricted(), |k| !policy.allows(k)) {
            return Err(OverlayError::MeshAccessDenied);
        }
        Ok(())
    }

    /// A device cannot claim a router announcement. A managed router must
    /// prove its role on this stream and cannot bind a device mailbox.
    pub(super) fn check_binding(
        &self,
        key: &[u8; 32],
        announcement: Option<(SocketAddr, bool)>,
    ) -> Result<()> {
        let policy = self.mesh_access.borrow();
        let permitted = match announcement {
            _ if !policy.is_managed() => policy.allows(key),
            Some((_, true)) => policy.allows_router(key),
            Some((_, false)) => false,
            None => policy.allows_device(key),
        };
        if !permitted {
            return Err(OverlayError::MeshAccessDenied);
        }
        Ok(())
    }

    /// Verify the server before disclosing a stable client identity.
    /// Ordinary profiles retain anonymous submission streams.
    pub(super) async fn submission_stream(&self, peer: &RouteHop) -> Result<TcpStream> {
        self.check_router(Some(&peer.hop_pk))?;
        let managed = self.managed();
        let mut stream = self.connect_tcp(&peer.addr).await?;
        if self.restricted() {
            let reply =
                perform_bootstrap_client_handshake_full(&mut stream, self.io_timeout, managed)
                    .await?;
            if reply.descriptor.hop_x25519_pk != peer.hop_pk {
                return Err(OverlayError::BootstrapVerificationFailed);
            }
            self.check_router_session(&peer.hop_pk, managed)?;
            perform_client_tunnel_bind(
                &mut stream,
                &self.hop_keypair,
                &peer.hop_pk,
                reply.submission_challenge,
                false,
                self.io_timeout,
            )
            .await?;
        }
        self.check_router_session(&peer.hop_pk, managed)?;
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

    /// Check a router identity before dialing, suggesting or retaining a relay.
    pub fn mesh_router_allowed(&self, key: &[u8; 32]) -> bool {
        self.state.router_allowed(key)
    }

    /// Replace only the operator policy. A roster refresh must not undo local
    /// exclusions, even when it races with a disconnect or block.
    pub async fn set_mesh_access(&self, policy: MeshAccess) {
        let policy = policy.for_node(&self.hop_public_key(), self.state.relay_enabled);
        self.update_access(|current| MeshAccess {
            excluded: Arc::clone(&current.excluded),
            ..policy
        })
        .await;
    }

    /// Replace the local peer exclusions, retaining the current operator policy.
    pub async fn set_excluded_keys(&self, keys: Vec<[u8; 32]>) {
        self.update_access(|current| current.clone().with_excluded(keys))
            .await;
    }

    async fn update_access(&self, change: impl FnOnce(&MeshAccess) -> MeshAccess) {
        let state = &self.state;
        let _update = state.mesh_update.lock().await;
        let policy = change(&state.mesh_access.borrow());
        if *state.mesh_access.borrow() == policy {
            return;
        }
        // Idle readers watch this channel, including submission streams.
        let old = state.mesh_access.send_replace(policy.clone());
        let keep_router =
            |key: &[u8; 32]| policy.keeps_session(&old, Some(key)) && policy.allows_router(key);
        let retired: Vec<_> = {
            let mut peers = state.peers.write().await;
            let mut tunnels = state.outbound_tunnels.lock().await;
            peers.retain(|p| keep_router(&p.hop_x25519_pk));
            tunnels
                .extract_if(|key, _| !keep_router(key))
                .map(|(_, tunnel)| {
                    tunnel.task.abort();
                    tunnel.task
                })
                .collect()
        };
        state.tunnel_senders.lock().await.retain(|key, link| {
            if policy.keeps_session(&old, Some(key)) {
                true
            } else {
                link.abort.abort();
                false
            }
        });
        if policy.is_managed() {
            state
                .inbound_router_pins
                .write()
                .await
                .retain(|hop| policy.permits_router_pin(&hop.hop_pk));
        }
        state
            .gossiped_relays
            .write()
            .await
            .retain(|hop| !policy.is_restricted() && policy.allows_router(&hop.hop_pk));
        for task in retired {
            let _ = task.await;
        }
        state.tunnel_loss_tx.send_replace(());
        state.forwarding_changed.notify_waiters();
    }
}
