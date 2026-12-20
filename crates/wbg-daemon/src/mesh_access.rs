//! Optional profile-local admission by public overlay hop key.

use std::io::{self, Read};
use std::path::Path;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;
use wbg_overlay::{MeshAccess, OverlayNode};

use crate::config::open_local_setting_for_read;
use crate::{DaemonError, Result};

const FILE: &str = "mesh-access.json";
const REQUIRED: &str = "mesh-access.required";
const MAX_BYTES: u64 = 16 * 1024;
const MAX_KEYS: usize = 256;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    version: u8,
    allow: Vec<String>,
    #[serde(default)]
    block: Vec<String>,
}

fn invalid() -> DaemonError {
    DaemonError::InvalidMeshAccess
}

fn key(encoded: String) -> Result<[u8; 32]> {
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

/// Remember that a policy has been provisioned. A missing file after a
/// reboot must not silently disable a previously restricted mesh.
pub(crate) fn startup(dir: &Path) -> Result<MeshAccess> {
    let policy = load(dir)?;
    let marker = dir.join(REQUIRED);
    if policy.is_restricted() {
        crate::config::write_atomic_0600(&marker, b"1\n")?;
    } else if !matches!(std::fs::symlink_metadata(&marker), Err(e) if e.kind() == io::ErrorKind::NotFound)
    {
        return Err(invalid());
    }
    Ok(policy)
}

fn load(dir: &Path) -> Result<MeshAccess> {
    let file = match open_local_setting_for_read(&dir.join(FILE), MAX_BYTES) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(MeshAccess::default()),
        Err(_) => return Err(invalid()),
    };
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| invalid())?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(invalid());
    }
    let doc: Document = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    if doc.version != 1 || doc.allow.len() + doc.block.len() > MAX_KEYS {
        return Err(invalid());
    }
    Ok(MeshAccess::restricted(
        doc.allow.into_iter().map(key).collect::<Result<_>>()?,
        doc.block.into_iter().map(key).collect::<Result<_>>()?,
    ))
}

/// Only a profile that started with a valid policy runs this refresh.
/// Deleting the file cannot turn a running restricted profile into an open one.
pub(crate) async fn refresh(dir: &Path, node: &OverlayNode, current: &mut MeshAccess) -> bool {
    let policy = load(dir).ok().filter(MeshAccess::is_restricted);
    let unavailable = policy.is_none();
    let next = policy.unwrap_or_else(|| MeshAccess::restricted(Vec::new(), Vec::new()));
    if next == *current {
        return false;
    }
    node.set_mesh_access(next.clone()).await;
    if unavailable {
        eprintln!("Mesh connections paused. Restore a valid mesh-access.json to reconnect.");
    }
    *current = next;
    true
}

pub(crate) fn check(node: &OverlayNode, key: Option<&[u8; 32]>) -> Result<()> {
    if node.mesh_restricted() && !key.is_some_and(|key| node.mesh_allows(key)) {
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
        assert!(!load(dir).unwrap().is_restricted());
        for bad in [
            r#"{"version":1}"#,
            r#"{"version":2,"allow":[]}"#,
            r#"{"version":1,"allow":[],"extra":[]}"#,
            r#"{"version":1,"allow":["bad"]}"#,
        ] {
            write(bad.as_bytes());
            assert!(load(dir).is_err());
        }
        let allowed = [1; 32];
        let blocked = [2; 32];
        let a = URL_SAFE_NO_PAD.encode(allowed);
        let b = URL_SAFE_NO_PAD.encode(blocked);
        let too_many = serde_json::json!({"version": 1, "allow": vec![&a; MAX_KEYS + 1]});
        write(too_many.to_string().as_bytes());
        assert!(load(dir).is_err());
        write(format!(r#"{{"version":1,"allow":["{a}="]}}"#).as_bytes());
        assert!(load(dir).is_err());
        let valid = format!(r#"{{"version":1,"allow":["{a}","{b}"],"block":["{b}"]}}"#);
        write(valid.as_bytes());
        let mut current = startup(dir).unwrap();
        let node = OverlayNode::bind(OverlayConfig {
            mesh_access: current.clone(),
            ..OverlayConfig::default()
        })
        .await
        .unwrap();
        assert!(check(&node, None).is_err());
        assert!(node.mesh_allows(&allowed));
        assert!(!node.mesh_allows(&blocked));
        std::fs::remove_file(&path).unwrap();
        assert!(startup(dir).is_err());
        assert!(refresh(dir, &node, &mut current).await);
        assert!(node.mesh_restricted() && !node.mesh_allows(&allowed));
        write(valid.as_bytes());
        assert!(startup(dir).unwrap().allows(&allowed));
        assert!(refresh(dir, &node, &mut current).await);
        assert!(node.mesh_allows(&allowed));
        write(b"{");
        assert!(refresh(dir, &node, &mut current).await);
        assert!(!node.mesh_allows(&allowed));
        write(format!(r#"{{"version":1,"allow":["{b}"]}}"#).as_bytes());
        assert!(refresh(dir, &node, &mut current).await);
        assert!(node.mesh_allows(&blocked) && !node.mesh_allows(&allowed));
        node.shutdown();
    }
}
