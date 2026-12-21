//! Local storage preferences. Grouping changes the order of eligible
//! routers and never adds a source or grants permission to store a copy.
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
pub(super) fn storage_order<T: std::borrow::Borrow<RouteHop>>(
    relays: impl IntoIterator<Item = T>,
    groups: &BTreeMap<String, u8>,
) -> Vec<(usize, T)> {
    let mut hosts = BTreeSet::new();
    let relays = relays.into_iter().enumerate();
    if groups.is_empty() {
        let (mut first, others): (Vec<_>, Vec<_>) =
            relays.partition(|(_, hop)| hosts.insert(advertised_host(hop.borrow())));
        first.extend(others);
        return first;
    }

    // Prefer a fresh group, then a fresh host. An unlabelled router
    // remains eligible without claiming it is independent.
    let mut candidates: Vec<_> = relays
        .map(|(index, item)| {
            let hop = item.borrow();
            let group = groups.get(&URL_SAFE_NO_PAD.encode(hop.hop_pk)).copied();
            (advertised_host(hop), group, (index, item))
        })
        .collect();
    let mut seen = BTreeSet::new();
    let mut ordered = Vec::with_capacity(candidates.len());
    while let Some((index, _)) =
        candidates
            .iter()
            .enumerate()
            .min_by_key(|(_, (host, group, _))| {
                (
                    group.is_some_and(|id| seen.contains(&id)),
                    hosts.contains(host),
                )
            })
    {
        let (host, group, item) = candidates.remove(index);
        hosts.insert(host);
        if let Some(id) = group {
            seen.insert(id);
        }
        ordered.push(item);
    }
    ordered
}

impl DaemonCore {
    pub(crate) async fn ordered_media_probes(
        &self,
        relays: Vec<RouteHop>,
    ) -> Vec<(usize, RouteHop)> {
        let guard = self.unlocked.lock().await;
        let Some(rt) = guard.as_ref() else {
            return Vec::new();
        };
        storage_order(relays, &rt.relay_read_groups)
    }

    pub(crate) async fn set_relay_placement(
        &self,
        request: RelayPlacementRequest,
    ) -> Result<RelayPlacementsSnapshot> {
        let session = self.vault_session().await?;
        let live = self.client_routers().await;
        let mut guard = self.unlocked.lock().await;
        require_vault_session(&session)?;
        let rt = guard.as_mut().ok_or(DaemonError::VaultLocked)?;
        let mut storage_groups = rt.vault.relay_storage_groups()?;
        let advisory = matches!(&request, RelayPlacementRequest::StorageGroup { .. });
        let placements = match request {
            RelayPlacementRequest::StorageGroup { key, group } => {
                // An existing label can be changed or removed while offline.
                // A label never authorizes dialling, storage or a key change.
                if !storage_groups.contains_key(&key)
                    && !live
                        .iter()
                        .any(|hop| URL_SAFE_NO_PAD.encode(hop.hop_pk) == key)
                {
                    return Err(DaemonError::InvalidInput(
                        "choose a connected router".into(),
                    ));
                }
                let placements = rt.vault.relay_placements()?;
                storage_groups = rt.vault.set_relay_storage_group(&key, group)?;
                rt.relay_read_groups.clone_from(&storage_groups);
                placements
            }
            RelayPlacementRequest::Default { contact_id } => {
                rt.vault.set_relay_placement(&contact_id, None)?
            }
            RelayPlacementRequest::Selected {
                contact_id: contact,
                keys,
            } => {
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
                        "choose up to 32 different connected routers that allow media uploads"
                            .into(),
                    ));
                }
                rt.vault.set_relay_placement(&contact, Some(&keys))?
            }
        };
        rt.relay_placements_revision += 1;
        if !advisory {
            rt.upload_policy_revision = rt.relay_placements_revision;
        }
        let snapshot = RelayPlacementsSnapshot {
            revision: rt.relay_placements_revision,
            placements,
            storage_groups,
        };
        self.emit_event("relay_placements_updated", json!(&snapshot));
        Ok(snapshot)
    }
}

pub(super) struct UploadPlacement {
    vault: Weak<VaultDb>,
    policy_revision: u64,
    audience: Option<(MessageScopeKind, String)>,
    selected: Option<Vec<String>>,
    storage_groups: BTreeMap<String, u8>,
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
            policy_revision: rt.upload_policy_revision,
            audience: scope.map(|(kind, id)| (kind, id.to_owned())),
            storage_groups: if selected.is_none() {
                rt.vault.relay_storage_groups()?
            } else {
                BTreeMap::new()
            },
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
        } else if let Some(n) = limit
            && n > 1
            && usize::from(n) < relays.len()
        {
            *relays = storage_order(std::mem::take(relays), &self.storage_groups)
                .into_iter()
                .take(usize::from(n))
                .map(|(_, hop)| hop)
                .collect();
            return;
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
                self.policy_revision == rt.upload_policy_revision
                    && rt.authorized_dm_contact(id).is_ok()
            }
            None => self.policy_revision == rt.upload_policy_revision,
        }
    }
}
