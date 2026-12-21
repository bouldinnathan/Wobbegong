//! Local storage preferences. Groups rank eligible routers by default and
//! can exclude duplicates for a DM. They never grant access to a router.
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

// Both callers already deduplicate router keys. Use first fit and reserve
// neither dimension for a rejected candidate. Unlabelled routers still
// have to use a different advertised host, even on another port.
fn separation_filter(groups: &BTreeMap<String, u8>) -> impl FnMut(&RouteHop) -> bool + '_ {
    let mut hosts = BTreeSet::new();
    let mut labels = BTreeSet::new();
    move |hop| {
        let group = groups.get(&URL_SAFE_NO_PAD.encode(hop.hop_pk));
        if group.is_some_and(|g| labels.contains(g)) || !hosts.insert(advertised_host(hop)) {
            return false;
        }
        if let Some(&group) = group {
            labels.insert(group);
        }
        true
    }
}

impl UnlockedRuntime {
    // A replacement grant is more restrictive than ordinary repair. Never
    // promote a second port or a router labelled as sharing the same storage.
    pub(crate) fn authorize_repair_standby(
        &self,
        contact: &str,
        source: &RouteHop,
        target: &RouteHop,
    ) -> Result<u64> {
        self.authorized_dm_contact(contact)?;
        let groups = self.vault.relay_storage_groups()?;
        let mut distinct = separation_filter(&groups);
        if source.hop_pk == target.hop_pk || !distinct(source) || !distinct(target) {
            return Err(DaemonError::InvalidInput(
                "Choose a standby on a different host and in a different storage group.".into(),
            ));
        }
        if self
            .vault
            .relay_placements()?
            .get(contact)
            .is_some_and(|keys| !keys.contains(&URL_SAFE_NO_PAD.encode(target.hop_pk)))
        {
            return Err(DaemonError::Forbidden(
                "Choose a standby permitted by this DM's storage settings.".into(),
            ));
        }
        Ok(self.relay_placements_revision)
    }

    pub(crate) fn standby_policy_current(&self, revision: u64) -> bool {
        self.relay_placements_revision == revision
    }

    // Report all complete copies, including older/manual destinations.
    // Use the same order as the detailed report, never network reply order.
    // First fit is a conservative count, not a maximum or proof of independence.
    pub(crate) fn separated_complete<'a>(
        &self,
        contact_id: &str,
        complete: impl Iterator<Item = &'a RouteHop>,
    ) -> Result<Option<(usize, u64)>> {
        if !self.vault.relay_separation_enabled(contact_id)? {
            return Ok(None);
        }
        let groups = self.vault.relay_storage_groups()?;
        let mut copies: Vec<_> = complete.collect();
        copies.sort_by_cached_key(|hop| hop.to_peer_spec());
        let mut admit = separation_filter(&groups);
        copies.retain(|hop| admit(hop));
        Ok(Some((copies.len(), self.relay_placements_revision)))
    }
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
        let mut separate_contacts = rt.vault.relay_separate_contacts()?;
        let advisory = matches!(&request, RelayPlacementRequest::StorageGroup { .. });
        let placements = match request {
            RelayPlacementRequest::Separate {
                contact_id,
                enabled,
                revision,
            } => {
                if revision != rt.relay_placements_revision {
                    return Err(DaemonError::Conflict(
                        "Router choices changed. Review the current settings and try again.".into(),
                    ));
                }
                let placements = rt.vault.relay_placements()?;
                separate_contacts = rt.vault.set_relay_separation(&contact_id, enabled)?;
                placements
            }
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
            separate_contacts,
        };
        self.emit_event("relay_placements_updated", json!(&snapshot));
        Ok(snapshot)
    }
}

pub(super) struct UploadPlacement {
    vault: Weak<VaultDb>,
    policy_revision: u64,
    // Relabelling or blocking and restoring a peer during network I/O
    // must not revive a previously approved separated upload.
    separate_at: Option<(u64, u64)>,
    audience: Option<(MessageScopeKind, String)>,
    selected: Option<Vec<String>>,
    storage_groups: BTreeMap<String, u8>,
}

impl UploadPlacement {
    pub(super) fn prepare(
        rt: &UnlockedRuntime,
        scope: Option<(MessageScopeKind, &str)>,
    ) -> Result<Self> {
        let mut separate = false;
        let selected = match scope {
            Some((MessageScopeKind::Dm, id)) => {
                rt.authorized_dm_contact(id)?;
                separate = rt.vault.relay_separation_enabled(id)?;
                rt.vault.relay_placements()?.remove(id)
            }
            Some((MessageScopeKind::Channel, id)) => {
                DaemonCore::active_channel_space(rt, id)?;
                None
            }
            // Older clients can stage without identifying the conversation.
            // Do not let that omission silently bypass a local-only choice.
            None if !rt.vault.relay_placements()?.is_empty()
                || !rt.vault.relay_separate_contacts()?.is_empty() =>
            {
                Some(Vec::new())
            }
            None => None,
        };
        Ok(Self {
            vault: Arc::downgrade(&rt.vault),
            policy_revision: rt.upload_policy_revision,
            separate_at: separate.then_some((rt.relay_placements_revision, rt.dm_blocks_revision)),
            audience: scope.map(|(kind, id)| (kind, id.to_owned())),
            storage_groups: if selected.is_none() || separate {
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

    pub(super) fn separate(&self) -> bool {
        self.separate_at.is_some()
    }

    pub(super) fn select(&self, relays: &mut Vec<RouteHop>, limit: Option<u8>) -> Option<usize> {
        if let Some(keys) = &self.selected {
            // Filter within the saved order. Never substitute another router.
            let mut allowed: BTreeMap<_, _> = relays
                .drain(..)
                .map(|hop| (URL_SAFE_NO_PAD.encode(hop.hop_pk), hop))
                .collect();
            relays.extend(keys.iter().filter_map(|key| allowed.remove(key)));
        } else if !self.separate()
            && let Some(n) = limit
            && n > 1
            && usize::from(n) < relays.len()
        {
            *relays = storage_order(std::mem::take(relays), &self.storage_groups)
                .into_iter()
                .take(usize::from(n))
                .map(|(_, hop)| hop)
                .collect();
            return None;
        }
        // Apply the cap after filtering, so a later eligible router in
        // the same list can still use an available attempt.
        let skipped = self.separate().then(|| {
            let before = relays.len();
            relays.retain(separation_filter(&self.storage_groups));
            before - relays.len()
        });
        if let Some(n) = limit {
            relays.truncate(usize::from(n));
        }
        skipped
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
                    && self.separate_at.is_none_or(|revisions| {
                        revisions == (rt.relay_placements_revision, rt.dm_blocks_revision)
                    })
                    && rt.authorized_dm_contact(id).is_ok()
            }
            None => self.policy_revision == rt.upload_policy_revision,
        }
    }
}
