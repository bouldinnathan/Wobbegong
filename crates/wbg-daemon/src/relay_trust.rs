//! First-use inspection and saved pin checks. The daemon verifies the key at admission.

use std::path::Path;

use base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use wbg_overlay::{RouteHop, node::preview_relay_key, parse_peer_spec};

use crate::config::{read_saved_relays, saved_relay_at};
use crate::{DaemonConfig, DaemonError, Result, normalize_relay_endpoint};

/// Host-only onboarding follows the Linux router guide. Do not reinterpret
/// persisted relay specs or legacy handle domains that use port 8080.
pub const ROUTER_PORT: u16 = 19410;

fn setup_endpoint(raw: &str) -> Result<String> {
    let raw = raw.trim();
    // Only the address determines the port. Preserve the complete pin
    // suffix for validation, including malformed or repeated separators.
    let (address, suffix) = raw.split_at(raw.find('#').unwrap_or(raw.len()));
    let endpoint = if address.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{address}]:{ROUTER_PORT}{suffix}")
    } else if !address.contains(':') || address.ends_with(']') {
        format!("{address}:{ROUTER_PORT}{suffix}")
    } else {
        raw.to_owned()
    };
    normalize_relay_endpoint(&endpoint).map(|(spec, _)| spec)
}

#[derive(Serialize, Deserialize)]
pub struct RelayPreview {
    pub address: String,
    pub fingerprint: String,
    pub previous_fingerprint: Option<String>,
    // Never offer an admission token on a mismatch.
    pub peer_spec: Option<String>,
    pub needs_approval: bool,
}

/// Fingerprint of the relay's public hop key, shared by both ends.
pub fn fingerprint(key: &[u8; 32]) -> String {
    format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(key)))
}

fn checked_pin(
    address: &str,
    requested: Option<[u8; 32]>,
    pins: &[String],
) -> Result<Option<[u8; 32]>> {
    let Some(record) = saved_relay_at(pins, address) else {
        return Ok(requested);
    };
    let (_, key) = parse_peer_spec(record)?;
    if requested.is_some() && key.is_some() && key != requested {
        return Err(DaemonError::RelayKeyMismatch);
    }
    Ok(key.or(requested))
}

/// Resolve an invitation or a previously approved address without contacting a host.
/// The daemon still checks the returned key when it connects.
///
/// # Errors
/// Reject malformed endpoints, unreadable saved pins and conflicting keys.
pub fn connection_pin(data_dir: &Path, raw: &str) -> Result<Option<String>> {
    let spec = setup_endpoint(raw)?;
    let (address, requested) = parse_peer_spec(&spec)?;
    let saved = read_saved_relays(data_dir)?;
    Ok(checked_pin(&address, requested, &saved)?
        .map(|key| RouteHop::new(address, key).to_peer_spec()))
}

/// Inspect the proof using a fresh ephemeral key. The caller must obtain
/// consent before passing the returned pin to the normal connect operation.
///
/// # Errors
/// Reject malformed endpoints, unreadable trust records and disabled remote
/// access before making a network request.
pub async fn preview(raw: &str, config: Option<&DaemonConfig>) -> Result<RelayPreview> {
    preview_with_access(raw, config, None, false).await
}

pub(crate) async fn preview_with_access(
    raw: &str,
    config: Option<&DaemonConfig>,
    node: Option<&wbg_overlay::OverlayNode>,
    managed: bool,
) -> Result<RelayPreview> {
    let spec = setup_endpoint(raw)?;
    let (address, requested) = parse_peer_spec(&spec)?;
    let candidate = |key| RouteHop::new(&address, key).to_peer_spec();
    if address.len() > 300
        || address
            .parse()
            .is_ok_and(|addr| !wbg_overlay::node::is_relay_advertise_addr(addr))
    {
        return Err(DaemonError::InvalidInput("invalid relay host".into()));
    }
    let mut expected = requested;
    if let Some(cfg) = config {
        if !cfg.allow_pinned_remote_relays || cfg.relay_enabled || cfg.overlay_interface.is_some() {
            return Err(DaemonError::RemoteTransportDisabled);
        }
        let saved = read_saved_relays(&cfg.data_dir)?;
        for pins in [&saved, &cfg.bootstrap_relays] {
            expected = checked_pin(&address, expected, pins)?;
        }
    }
    // Preview normally opens an independent proof-only connection. With a
    // restricted mesh even that probe requires a previously authorized key.
    if let Some(node) = node {
        crate::mesh_access::check(node, expected.as_ref())?;
        if expected.is_some_and(|key| !node.mesh_router_allowed(&key)) {
            return Err(wbg_overlay::OverlayError::MeshAccessDenied.into());
        }
    }
    let key = if managed {
        if !expected.is_some_and(|key| node.is_some_and(|n| n.mesh_router_allowed(&key))) {
            return Err(wbg_overlay::OverlayError::MeshAccessDenied.into());
        }
        wbg_overlay::node::preview_managed_relay_key(&address).await
    } else {
        preview_relay_key(&address).await
    }
    .map_err(DaemonError::RelaySetup)?;
    if node.is_some_and(|node| !node.mesh_router_allowed(&key)) {
        return Err(wbg_overlay::OverlayError::MeshAccessDenied.into());
    }
    let mismatch = expected.is_some_and(|stored| stored != key);
    Ok(RelayPreview {
        peer_spec: (!mismatch).then(|| candidate(key)),
        fingerprint: fingerprint(&key),
        previous_fingerprint: expected.as_ref().map(fingerprint),
        address,
        needs_approval: expected.is_none(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn relay_preview_distinguishes_timeout_from_unverifiable_reply() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let serve = tokio::spawn(async move {
            let (mut bad, _) = listener.accept().await.unwrap();
            let mut hello = [0; 4];
            bad.read_exact(&mut hello).await.unwrap();
            bad.write_all(&9_u32.to_be_bytes()).await.unwrap();
            let (mut silent, _) = listener.accept().await.unwrap();
            silent.read_exact(&mut hello).await.unwrap();
            std::future::pending::<()>().await;
        });
        let failure = || async {
            match preview(&address, None).await {
                Err(error) => error.http_status().2,
                Ok(_) => panic!("an unverified peer must never supply a pin"),
            }
        };
        let bad_reply = failure().await;
        let timeout = failure().await;
        serve.abort();
        assert_eq!(
            (bad_reply, timeout),
            ("relay_verification_failed", "relay_timeout")
        );
    }

    #[test]
    fn host_only_uses_router_port_without_rewriting_older_ports() {
        assert_eq!(
            setup_endpoint("Relay.Example").unwrap(),
            "relay.example:19410"
        );
        assert_eq!(setup_endpoint("10.0.0.5").unwrap(), "10.0.0.5:19410");
        assert_eq!(setup_endpoint("::1").unwrap(), "[::1]:19410");
        assert_eq!(setup_endpoint("[::1]:8080").unwrap(), "[::1]:8080");
        let tmp = tempfile::tempdir().unwrap();
        for (host, expected) in [
            ("Relay.Example", "relay.example:19410"),
            ("10.0.0.5", "10.0.0.5:19410"),
            ("::1", "[::1]:19410"),
            ("[::1]", "[::1]:19410"),
            ("[::1]:8080", "[::1]:8080"),
        ] {
            let pinned = RouteHop::new(host, [7; 32]).to_peer_spec();
            assert_eq!(
                connection_pin(tmp.path(), &pinned).unwrap().unwrap(),
                RouteHop::new(expected, [7; 32]).to_peer_spec()
            );
        }
        assert!(setup_endpoint("relay.example#").is_err());
        assert!(setup_endpoint("relay.example#bad#extra").is_err());
        assert!(setup_endpoint("example.org:0").is_err());
        assert!(setup_endpoint("https://example.org").is_err());
    }
}
