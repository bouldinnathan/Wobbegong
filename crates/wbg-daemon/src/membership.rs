//! Account-to-device checks for managed private messaging profiles.
use super::*;
use crate::mesh_access::Members;

pub(super) fn denied() -> DaemonError {
    OverlayError::MeshAccessDenied.into()
}

fn snapshot(members: &StdRwLock<Members>) -> Members {
    members.read().unwrap_or_else(|e| e.into_inner()).clone()
}

impl DaemonCore {
    pub(crate) fn roster(&self) -> Members {
        snapshot(&self.members)
    }

    pub(crate) fn managed_mesh(&self) -> bool {
        self.roster().managed()
    }

    /// An operator can make a provisioning mistake. Keep local history
    /// available while preventing a different account from using the link.
    pub(super) async fn check_local_enrollment(&self) {
        if !self.managed_mesh() || self.config.relay_enabled {
            return;
        }
        let matches = self.unlocked.lock().await.as_ref().is_none_or(|rt| {
            self.roster()
                .allows_pair(&rt.account_id_str, &self.overlay.hop_public_key())
        });
        if !matches {
            self.overlay
                .set_mesh_access(wbg_overlay::MeshAccess::managed(
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                ))
                .await;
        }
    }

    pub(crate) fn mesh_route_allowed(&self, account: &str, route: &PrivateRoute) -> bool {
        roster_route(&self.roster(), account, route)
    }

    /// Reauthorize each attempt, including previously queued packets.
    pub(super) async fn check_managed_send(
        &self,
        dest: &PrivateRoute,
        message: &AppMessage,
    ) -> Result<()> {
        if !self.managed_mesh() {
            return Ok(());
        }
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        let roster = rt.roster();
        if !roster.allows_pair(&rt.account_id_str, &self.overlay.hop_public_key())
            || !roster.allows_device(&dest.target_pk)
            || !crate::dm_route::is_relay_tunnel_route(dest, self.config.allows_remote_overlay())
            || !roster.allows_router(&dest.hops[0].hop_pk)
        {
            return Err(denied());
        }
        match message {
            AppMessage::DmRatchetFrame {
                sender_id,
                recipient_id,
                ..
            } => {
                if *sender_id != rt.account_id.to_bytes()
                    || !roster
                        .allows_pair(&AccountId(*recipient_id).to_wbg0_string(), &dest.target_pk)
                {
                    return Err(denied());
                }
            }
            AppMessage::DmRouteUpdate { sender_id, .. }
            | AppMessage::DmReceiptAck { sender_id, .. }
                if *sender_id == rt.account_id.to_bytes() => {}
            AppMessage::InviteHandshake { .. } => {}
            _ => return Err(denied()),
        }
        Ok(())
    }
}

fn roster_route(members: &Members, account: &str, route: &PrivateRoute) -> bool {
    !members.managed()
        || (members.allows_pair(account, &route.target_pk)
            && crate::dm_route::is_relay_tunnel_route(route, true)
            && members.allows_router(&route.hops[0].hop_pk))
}

impl UnlockedRuntime {
    pub(crate) fn roster(&self) -> Members {
        snapshot(&self.members)
    }

    pub(crate) fn check_mesh_account(&self, peer: &str) -> Result<()> {
        let roster = self.roster();
        if roster.allows_pair(&self.account_id_str, &self.private_route.target_pk)
            && roster.allows_account(peer)
        {
            Ok(())
        } else {
            Err(denied())
        }
    }

    pub(crate) fn check_mesh_route(&self, peer: &str, route: &PrivateRoute) -> Result<()> {
        let roster = self.roster();
        if roster.allows_pair(&self.account_id_str, &self.private_route.target_pk)
            && roster_route(&roster, peer, route)
        {
            Ok(())
        } else {
            Err(denied())
        }
    }

    pub(crate) fn check_mesh_contact(&self, contact: &ContactRecord) -> Result<()> {
        if self.roster().managed() {
            let route = PrivateRoute::from_bytes(&contact.route_blob)?;
            self.check_mesh_route(&contact.contact_id, &route)?;
        }
        Ok(())
    }
}
