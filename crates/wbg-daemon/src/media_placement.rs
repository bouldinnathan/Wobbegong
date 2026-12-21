//! Placement for newly encrypted attachments. No part of a router choice
//! leaves this device. Existing replicas and explicit repair grants are separate.
use super::*;
use crate::types::{RelayPlacementRequest, RelayPlacementsSnapshot};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

// Compare advertised hosts locally. Different addresses do not establish
// independent storage, and we never resolve names to make this choice.
pub(super) fn advertised_host(hop: &RouteHop) -> String {
    let endpoint = relay_pin_address(&hop.addr);
    let host = endpoint
        .rsplit_once(':')
        .map_or(endpoint.as_str(), |(host, _)| host);
    host.trim_end_matches('.').to_owned()
}

// Retain the input indices so an out-of-order reply always describes
// the correct router. Keep the first eligible router and every fallback.
pub(crate) fn distinct_hosts_first(
    relays: Vec<RouteHop>,
) -> impl Iterator<Item = (usize, RouteHop)> {
    let mut hosts = BTreeSet::new();
    let (first, others): (Vec<_>, Vec<_>) = relays
        .into_iter()
        .enumerate()
        .partition(|(_, hop)| hosts.insert(advertised_host(hop)));
    first.into_iter().chain(others)
}

impl DaemonCore {
    pub(crate) async fn set_relay_placement(
        &self,
        request: RelayPlacementRequest,
    ) -> Result<RelayPlacementsSnapshot> {
        let (contact, keys) = match request {
            RelayPlacementRequest::Default { contact_id } => (contact_id, None),
            RelayPlacementRequest::Selected { contact_id, keys } => (contact_id, Some(keys)),
        };
        let session = self.vault_session().await?;
        let live = self.client_routers().await;
        let mut guard = self.unlocked.lock().await;
        require_vault_session(&session)?;
        let rt = guard.as_mut().ok_or(DaemonError::VaultLocked)?;
        if let Some(keys) = &keys {
            // An existing key can be kept while disconnected. An address
            // change never substitutes a new identity for the saved one.
            let prior = rt
                .vault
                .relay_placements()?
                .remove(&contact)
                .unwrap_or_default();
            let mut seen = BTreeSet::new();
            if keys.len() > 32
                || keys.iter().any(|key| {
                    !seen.insert(key)
                        || (!prior.contains(key)
                            && !live.iter().any(|hop| {
                                self.media_upload_allowed(hop)
                                    && URL_SAFE_NO_PAD.encode(hop.hop_pk) == *key
                            }))
                })
            {
                return Err(DaemonError::InvalidInput(
                    "choose up to 32 different connected routers that allow media uploads".into(),
                ));
            }
        }
        let placements = rt.vault.set_relay_placement(&contact, keys.as_deref())?;
        rt.relay_placements_revision += 1;
        let snapshot = RelayPlacementsSnapshot {
            revision: rt.relay_placements_revision,
            placements,
        };
        self.emit_event("relay_placements_updated", json!(&snapshot));
        Ok(snapshot)
    }
}

pub(super) struct UploadPlacement {
    vault: Weak<VaultDb>,
    revision: u64,
    audience: Option<(MessageScopeKind, String)>,
    selected: Option<Vec<String>>,
}

impl UploadPlacement {
    pub(super) fn prepare(
        rt: &UnlockedRuntime,
        scope: Option<(MessageScopeKind, &str)>,
    ) -> Result<Self> {
        let selected = match scope {
            Some((MessageScopeKind::Dm, id)) => {
                rt.authorized_dm_contact(id)?;
                rt.vault.relay_placements()?.remove(id)
            }
            Some((MessageScopeKind::Channel, id)) => {
                DaemonCore::active_channel_space(rt, id)?;
                None
            }
            // Older clients can stage without identifying the conversation.
            // Do not let that omission silently bypass a local-only choice.
            None if !rt.vault.relay_placements()?.is_empty() => Some(Vec::new()),
            None => None,
        };
        Ok(Self {
            vault: Arc::downgrade(&rt.vault),
            revision: rt.relay_placements_revision,
            audience: scope.map(|(kind, id)| (kind, id.to_owned())),
            selected,
        })
    }

    pub(super) fn bind_draft(&self, rt: &mut UnlockedRuntime, cid: [u8; 32]) {
        if let Some(audience) = &self.audience {
            rt.draft_audiences.insert(cid, audience.clone());
        }
    }

    pub(super) fn count(&self) -> Option<u8> {
        self.selected.as_ref().map(|keys| keys.len() as u8)
    }

    pub(super) fn select(&self, relays: &mut Vec<RouteHop>, limit: Option<u8>) {
        if let Some(keys) = &self.selected {
            // A saved order is an explicit choice, even on a shared host.
            let mut allowed: BTreeMap<_, _> = relays
                .drain(..)
                .map(|hop| (URL_SAFE_NO_PAD.encode(hop.hop_pk), hop))
                .collect();
            relays.extend(keys.iter().filter_map(|key| allowed.remove(key)));
        } else if limit.is_some_and(|n| n > 1 && usize::from(n) < relays.len()) {
            // Keep the eligible primary first. Prefer another advertised host
            // before a second port on the same one.
            *relays = distinct_hosts_first(std::mem::take(relays))
                .map(|(_, hop)| hop)
                .collect();
        }
        if let Some(n) = limit {
            relays.truncate(usize::from(n));
        }
    }

    // Called between chunks. Do not retain an unlocked vault across network IO.
    pub(super) async fn current(&self, core: &DaemonCore) -> bool {
        let guard = core.unlocked.lock().await;
        let Some(rt) = guard
            .as_ref()
            .filter(|rt| self.vault.ptr_eq(&Arc::downgrade(&rt.vault)))
        else {
            return false;
        };
        match &self.audience {
            Some((MessageScopeKind::Channel, id)) => {
                DaemonCore::active_channel_space(rt, id).is_ok()
            }
            Some((MessageScopeKind::Dm, id)) => {
                self.revision == rt.relay_placements_revision
                    && rt.authorized_dm_contact(id).is_ok()
            }
            None => self.revision == rt.relay_placements_revision,
        }
    }
}
