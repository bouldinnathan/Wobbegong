//! Optional profile-local admission by public overlay hop key.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read};
use std::path::Path;
use std::sync::{Arc, RwLock};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use wbg_crypto::AccountId;
use wbg_overlay::{MeshAccess, OverlayNode};

use crate::config::open_local_setting_for_read;
use crate::{DaemonError, Result};

pub(crate) const FILE: &str = "mesh-access.json";
pub(crate) const REQUIRED: &str = "mesh-access.required";
pub(crate) const MAX_BYTES: u64 = 16 * 1024;
const MAX_KEYS: usize = 256;
type Key = [u8; 32];

#[derive(Deserialize, Serialize)]
#[serde(untagged, deny_unknown_fields)]
enum Document {
    Legacy {
        version: u8,
        allow: Vec<String>,
        #[serde(default)]
        block: Vec<String>,
    },
    Client {
        version: u8,
        mesh: String,
        routers: Vec<String>,
        members: Vec<Member>,
        #[serde(default)]
        block: Vec<String>,
    },
    Router {
        version: u8,
        mesh: String,
        routers: Vec<String>,
        devices: Vec<String>,
        #[serde(default)]
        block: Vec<String>,
    },
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Member {
    account: String,
    device: String,
}

#[derive(Default, PartialEq, Eq)]
struct Roster {
    mesh: String,
    routers: BTreeSet<Key>,
    accounts: BTreeMap<String, Key>,
    devices: BTreeSet<Key>,
}

#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct Members(Option<Arc<Roster>>);

impl Members {
    pub(crate) fn managed(&self) -> bool {
        self.0.is_some()
    }

    pub(crate) fn mesh(&self) -> Option<&str> {
        self.0.as_ref().map(|r| r.mesh.as_str())
    }

    pub(crate) fn allows_account(&self, id: &str) -> bool {
        self.0.as_ref().is_none_or(|r| r.accounts.contains_key(id))
    }

    pub(crate) fn allows_pair(&self, id: &str, key: &Key) -> bool {
        self.0
            .as_ref()
            .is_none_or(|r| r.accounts.get(id) == Some(key))
    }

    pub(crate) fn allows_device(&self, key: &Key) -> bool {
        self.0.as_ref().is_none_or(|r| r.devices.contains(key))
    }

    pub(crate) fn allows_router(&self, key: &Key) -> bool {
        self.0.as_ref().is_none_or(|r| r.routers.contains(key))
    }

    fn closed(mesh: &str) -> Self {
        Self(Some(Arc::new(Roster {
            mesh: mesh.to_owned(),
            ..Roster::default()
        })))
    }
}

#[derive(Clone, PartialEq, Eq)]
enum Role {
    Router,
    Device(Option<String>),
}

#[derive(Clone)]
pub(crate) struct Policy {
    pub(crate) access: MeshAccess,
    pub(crate) members: Members,
    mesh: Option<String>,
    local: Key,
    relay: bool,
    // Keep prior bindings through revocation and malformed replacements.
    bindings: BTreeMap<Key, Role>,
}

fn invalid() -> DaemonError {
    DaemonError::InvalidMeshAccess
}

fn key(encoded: String) -> Result<Key> {
    if encoded.len() != 43 {
        return Err(invalid());
    }
    let mut bytes = [0; 32];
    URL_SAFE_NO_PAD
        .decode_slice(encoded, &mut bytes)
        .map_err(|_| invalid())?;
    if bytes == [0; 32] || bytes[31] & 0x80 != 0 {
        return Err(invalid());
    }
    Ok(bytes)
}

fn read(path: &Path, limit: u64) -> Result<Option<Vec<u8>>> {
    let file = match open_local_setting_for_read(path, limit) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(invalid()),
    };
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| invalid())?;
    if bytes.len() as u64 > limit {
        return Err(invalid());
    }
    Ok(Some(bytes))
}

fn keys(values: Vec<String>) -> Result<Vec<Key>> {
    values.into_iter().map(key).collect()
}

fn load(dir: &Path, local: Key, relay: bool) -> Result<Policy> {
    let bytes = read(&dir.join(FILE), MAX_BYTES)?;
    parse_policy(bytes.as_deref(), local, relay)
}

fn parse_policy(bytes: Option<&[u8]>, local: Key, relay: bool) -> Result<Policy> {
    let mut policy = Policy {
        access: MeshAccess::default(),
        members: Members::default(),
        local,
        relay,
        mesh: None,
        bindings: BTreeMap::new(),
    };
    let Some(bytes) = bytes else {
        return Ok(policy);
    };
    if bytes.len() as u64 > MAX_BYTES {
        return Err(invalid());
    }
    let doc: Document = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    let (mesh, routers, devices, block) = match doc {
        Document::Legacy {
            version: 1,
            allow,
            block,
        } if allow.len() + block.len() <= MAX_KEYS => {
            policy.access = MeshAccess::restricted(keys(allow)?, keys(block)?);
            return Ok(policy);
        }
        Document::Client {
            version: 2,
            mesh,
            routers,
            members,
            block,
        } if !relay => (
            mesh,
            routers,
            members
                .into_iter()
                .map(|m| (m.device, Some(m.account)))
                .collect::<Vec<_>>(),
            block,
        ),
        Document::Router {
            version: 2,
            mesh,
            routers,
            devices,
            block,
        } if relay => (
            mesh,
            routers,
            devices.into_iter().map(|k| (k, None)).collect(),
            block,
        ),
        _ => return Err(invalid()),
    };
    if !(1..=32).contains(&mesh.len())
        || mesh.split('-').any(|part| {
            part.is_empty()
                || !part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        })
        || routers.len() + devices.len() + block.len() > MAX_KEYS
    {
        return Err(invalid());
    }
    policy.mesh = Some(mesh.clone());
    let routers = keys(routers)?;
    let block = keys(block)?;
    let mut roster = Roster {
        mesh,
        ..Roster::default()
    };
    for &router in &routers {
        if policy.bindings.insert(router, Role::Router).is_some() {
            return Err(invalid());
        }
    }
    for (encoded, id) in devices {
        let device = key(encoded)?;
        if let Some(id) = &id {
            let parsed = AccountId::from_wbg0_string(id).map_err(|_| invalid())?;
            if parsed.to_wbg0_string() != *id
                || roster.accounts.insert(id.clone(), device).is_some()
            {
                return Err(invalid());
            }
        }
        if policy.bindings.insert(device, Role::Device(id)).is_some() {
            return Err(invalid());
        }
        roster.devices.insert(device);
    }
    let enrolled = if relay {
        routers.contains(&local)
    } else {
        roster.devices.contains(&local)
    };
    if !enrolled || block.contains(&local) {
        policy.close();
        return Ok(policy);
    }
    roster.devices.retain(|k| !block.contains(k));
    roster.accounts.retain(|_, k| !block.contains(k));
    roster
        .routers
        .extend(routers.iter().filter(|k| !block.contains(k)).copied());
    policy.access = MeshAccess::managed(routers, roster.devices.iter().copied().collect(), block);
    policy.members = Members(Some(Arc::new(roster)));
    Ok(policy)
}

/// Prepare matching managed membership files without touching a profile.
/// Each member is an (account ID, public device key) pair. Only the first
/// result, for clients, contains account identifiers.
///
/// # Errors
/// Reject empty or invalid rosters and enforce both daemon document limits.
pub fn prepare_mesh_files(
    name: &str,
    routers: &[String],
    members: &[(String, String)],
) -> Result<(Vec<u8>, Vec<u8>)> {
    if routers.is_empty() || members.is_empty() || routers.len() + members.len() > MAX_KEYS {
        return Err(invalid());
    }
    let client = Document::Client {
        version: 2,
        mesh: name.to_owned(),
        routers: routers.to_vec(),
        members: members
            .iter()
            .map(|(account, device)| Member {
                account: account.clone(),
                device: device.clone(),
            })
            .collect(),
        block: Vec::new(),
    };
    let router = Document::Router {
        version: 2,
        mesh: name.to_owned(),
        routers: routers.to_vec(),
        devices: members.iter().map(|(_, device)| device.clone()).collect(),
        block: Vec::new(),
    };
    let client = serde_json::to_vec(&client).map_err(|_| invalid())?;
    let router = serde_json::to_vec(&router).map_err(|_| invalid())?;
    parse_policy(Some(&client), key(members[0].1.clone())?, false)?;
    parse_policy(Some(&router), key(routers[0].clone())?, true)?;
    Ok((client, router))
}

#[cfg(target_os = "linux")]
#[path = "mesh_setup.rs"]
mod setup;
#[cfg(target_os = "linux")]
pub use setup::{block_mesh_key, install_managed_mesh};

impl Policy {
    fn close(&mut self) {
        if let Some(mesh) = &self.mesh {
            self.access = MeshAccess::managed(Vec::new(), Vec::new(), Vec::new());
            self.members = Members::closed(mesh);
        } else {
            self.access = MeshAccess::restricted(Vec::new(), Vec::new());
        }
    }

    fn replacement(&self, dir: &Path) -> Result<Self> {
        let mut next = load(dir, self.local, self.relay)?;
        if !next.access.is_restricted() || next.mesh != self.mesh {
            return Err(invalid());
        }
        for (key, role) in &self.bindings {
            if next.bindings.entry(*key).or_insert_with(|| role.clone()) != role {
                return Err(invalid());
            }
        }
        // Bound history across repeated administrative edits.
        if next.bindings.len() > MAX_KEYS * 4 {
            return Err(invalid());
        }
        Ok(next)
    }
}

/// The marker permits upgrading v1 on restart, but never leaving a managed
/// group, changing roles or reverting to open access by replacing one file.
pub(crate) fn startup(dir: &Path, local: Key, relay: bool) -> Result<Policy> {
    let policy = load(dir, local, relay)?;
    let marker = dir.join(REQUIRED);
    let prior = read(&marker, 64)?;
    let expected = if let Some(mesh) = &policy.mesh {
        let role = if relay { "router" } else { "client" };
        format!("2 {role} {mesh}\n")
    } else if policy.access.is_restricted() {
        "1\n".to_owned()
    } else if prior.is_none() {
        return Ok(policy);
    } else {
        return Err(invalid());
    };
    if prior.as_deref() != Some(expected.as_bytes()) {
        if prior.is_some() && prior.as_deref() != Some(b"1\n") {
            return Err(invalid());
        }
        crate::config::write_atomic_0600(&marker, expected.as_bytes())?;
    }
    Ok(policy)
}

/// Only a profile that started with a valid policy runs this refresh.
/// Deleting the file cannot turn a running restricted profile into an open one.
pub(crate) async fn refresh(
    dir: &Path,
    node: &OverlayNode,
    current: &mut Policy,
    members: &RwLock<Members>,
) -> bool {
    let replacement = current.replacement(dir);
    let unavailable = replacement.is_err();
    let next = replacement.unwrap_or_else(|_| {
        let mut closed = current.clone();
        closed.close();
        closed
    });
    if next.access == current.access && next.members == current.members {
        current.bindings = next.bindings;
        return false;
    }
    // Close endpoint admission before changing transport sessions. Never
    // hold the synchronous roster lock across an await.
    if let Some(mesh) = &current.mesh {
        *members
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Members::closed(mesh);
    }
    node.set_mesh_access(next.access.clone()).await;
    *members
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = next.members.clone();
    if unavailable {
        eprintln!("Mesh connections paused. Restore a valid mesh-access.json to reconnect.");
    }
    *current = next;
    true
}

pub(crate) fn check(node: &OverlayNode, key: Option<&[u8; 32]>) -> Result<()> {
    if key.map_or_else(|| node.mesh_restricted(), |key| !node.mesh_allows(key)) {
        return Err(wbg_overlay::OverlayError::MeshAccessDenied.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::write_atomic_0600;
    use wbg_overlay::OverlayConfig;

    #[tokio::test]
    async fn restricted_mesh_reloads_fail_closed_until_repaired() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let path = dir.join(FILE);
        let write = |bytes: &[u8]| write_atomic_0600(&path, bytes).unwrap();
        let identity = wbg_overlay::HopKeyPair::generate().unwrap();
        let local = identity.public_key();
        assert!(!startup(dir, local, false).unwrap().access.is_restricted());
        for bad in [
            r#"{"version":1}"#,
            r#"{"version":2,"allow":[]}"#,
            r#"{"version":1,"allow":[],"extra":[]}"#,
            r#"{"version":1,"allow":["bad"]}"#,
        ] {
            write(bad.as_bytes());
            assert!(load(dir, local, false).is_err());
        }
        let allowed = [1; 32];
        let blocked = [2; 32];
        let a = URL_SAFE_NO_PAD.encode(allowed);
        let b = URL_SAFE_NO_PAD.encode(blocked);
        let too_many = serde_json::json!({"version": 1, "allow": vec![&a; MAX_KEYS + 1]});
        write(too_many.to_string().as_bytes());
        assert!(load(dir, local, false).is_err());
        write(format!(r#"{{"version":1,"allow":["{a}="]}}"#).as_bytes());
        assert!(load(dir, local, false).is_err());
        let valid = format!(r#"{{"version":1,"allow":["{a}","{b}"],"block":["{b}"]}}"#);
        write(valid.as_bytes());
        let mut current = startup(dir, local, false).unwrap();
        let members = RwLock::new(current.members.clone());
        let node = OverlayNode::bind(OverlayConfig {
            hop_keypair: Some(identity),
            mesh_access: current.access.clone(),
            ..OverlayConfig::default()
        })
        .await
        .unwrap();
        assert!(check(&node, None).is_err());
        assert!(node.mesh_allows(&allowed));
        assert!(!node.mesh_allows(&blocked));
        std::fs::remove_file(&path).unwrap();
        assert!(startup(dir, local, false).is_err());
        assert!(refresh(dir, &node, &mut current, &members).await);
        assert!(node.mesh_restricted() && !node.mesh_allows(&allowed));
        write(valid.as_bytes());
        assert!(startup(dir, local, false).unwrap().access.allows(&allowed));
        assert!(refresh(dir, &node, &mut current, &members).await);
        assert!(node.mesh_allows(&allowed));
        write(b"{");
        assert!(refresh(dir, &node, &mut current, &members).await);
        assert!(!node.mesh_allows(&allowed));
        write(format!(r#"{{"version":1,"allow":["{b}"]}}"#).as_bytes());
        assert!(refresh(dir, &node, &mut current, &members).await);
        assert!(node.mesh_allows(&blocked) && !node.mesh_allows(&allowed));

        let alice = AccountId([5; 32]).to_wbg0_string();
        let bob = AccountId([6; 32]).to_wbg0_string();
        let device = URL_SAFE_NO_PAD.encode(local);
        let client = serde_json::json!({
            "version": 2, "mesh": "office-a", "routers": [&a],
            "members": [{"account": &alice, "device": &device}, {"account": &bob, "device": &b}]
        });
        write(client.to_string().as_bytes());
        assert!(startup(dir, local, true).is_err());
        current = startup(dir, local, false).unwrap();
        node.set_mesh_access(current.access.clone()).await;
        *members.write().unwrap() = current.members.clone();
        assert!(current.members.allows_pair(&alice, &local));
        assert!(current.members.allows_router(&allowed) && !current.members.allows_router(&local));
        assert!(!current.members.allows_pair(&bob, &local));
        let mut replacement = client.clone();
        replacement["block"] = serde_json::json!([&b]);
        write(replacement.to_string().as_bytes());
        assert!(refresh(dir, &node, &mut current, &members).await);
        assert!(!members.read().unwrap().allows_account(&bob));
        assert!(node.mesh_allows(&allowed) && !node.mesh_allows(&blocked));
        replacement["members"][1]["account"] = AccountId([7; 32]).to_wbg0_string().into();
        write(replacement.to_string().as_bytes());
        assert!(refresh(dir, &node, &mut current, &members).await);
        assert!(!node.mesh_allows(&allowed));
        assert_eq!(members.read().unwrap().mesh(), Some("office-a"));
        write(client.to_string().as_bytes());
        assert!(refresh(dir, &node, &mut current, &members).await);
        assert!(node.mesh_allows(&blocked));
        std::fs::remove_file(&path).unwrap();
        assert!(refresh(dir, &node, &mut current, &members).await);
        assert!(current.members.managed() && !current.members.allows_device(&local));
        assert!(startup(dir, local, false).is_err());
        write(valid.as_bytes());
        assert!(startup(dir, local, false).is_err());
        let mut swapped = client;
        swapped["mesh"] = "office-b".into();
        write(swapped.to_string().as_bytes());
        assert!(startup(dir, local, false).is_err());
        let router = serde_json::json!({
            "version": 2, "mesh": "office-a", "routers": [&a], "devices": [&b]
        });
        write(router.to_string().as_bytes());
        assert!(startup(dir, allowed, true).is_err());
        let policy = load(dir, allowed, true).unwrap();
        assert!(!policy.members.allows_account(&bob) && policy.members.allows_device(&blocked));
        assert!(!load(dir, local, true).unwrap().access.allows(&blocked));
        node.shutdown();
    }
}
