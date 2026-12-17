//! Configured private revocation targets and durable queueing shared by both entry points.

use crate::{
    format::{self, ConfiguredRole},
    workflow::{Result, open_recovered, open_source, parse_hex},
};
use std::{io::Read, net::SocketAddr, os::unix::fs::MetadataExt, path::Path};
use wobbegong_carrier_api::OpaqueRouteHandle;
use wobbegong_carrier_quic::private_path::PeerCredentials;
use wobbegong_secure_endpoint::integration_evidence::{
    MAX_REVOCATION_PATHS_PER_DEVICE, MAX_REVOCATION_RETRY_PATHS, NativeFirstDeviceSessionV1,
    NativePrivateRevocationPathV1, NativeRecoveredDeviceSessionV1,
};
use wobbegong_secure_identity::{DeviceId, IdentityRoot};
use wobbegong_secure_repository_linux::NativeRepositoryConfig;
use zeroize::Zeroizing;

const CONFIG_HEADER: &str = "wobbegong.private-revocation-path.v1";
const INDEX_HEADER: &str = "wobbegong.private-revocation-paths.v1";
const MAX_PATH_CONFIG_BYTES: u64 = 2048;
const MAX_INDEX_BYTES: u64 = 64 * 1024;
pub(crate) const PATH_ERROR: &str = "Could not open the configured private QUIC path.";
const INDEX_ERROR: &str = "Could not open the private QUIC path index.";

pub(crate) fn read_path(path: &Path) -> Result<NativePrivateRevocationPathV1> {
    parse_path(path, &read_regular(path, MAX_PATH_CONFIG_BYTES, false)?)
}

fn parse_path(path: &Path, bytes: &[u8]) -> Result<NativePrivateRevocationPathV1> {
    let directory = path.parent().ok_or(PATH_ERROR)?;
    if bytes.len() as u64 > MAX_PATH_CONFIG_BYTES {
        return Err(PATH_ERROR);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| PATH_ERROR)?;
    let lines: Vec<_> = text.lines().collect();
    let [
        CONFIG_HEADER,
        local,
        peer,
        account,
        device,
        inbound,
        outbound,
    ] = lines.as_slice()
    else {
        return Err(PATH_ERROR);
    };
    let local = address(local, "local=")?;
    let peer = address(peer, "peer=")?;
    let account =
        IdentityRoot::from_bytes(field(account, "contact_key=")?).map_err(|_| PATH_ERROR)?;
    let device = DeviceId::from_bytes(field(device, "contact_device=")?);
    let inbound = OpaqueRouteHandle::from_opaque_bytes(field(inbound, "inbound_route=")?)
        .map_err(|_| PATH_ERROR)?;
    let outbound = OpaqueRouteHandle::from_opaque_bytes(field(outbound, "outbound_route=")?)
        .map_err(|_| PATH_ERROR)?;
    let read = |name| read_regular(&directory.join(name), 4096, false);
    let tls = PeerCredentials::new(
        read("own.der")?,
        Zeroizing::new(read_regular(&directory.join("own-key.der"), 4096, true)?),
        read("peer-ca.der")?,
        read("peer.der")?,
    )
    .map_err(|_| PATH_ERROR)?;
    NativePrivateRevocationPathV1::new(local, peer, account, device, inbound, outbound, tls)
        .map_err(|_| PATH_ERROR)
}

pub(crate) fn read_retry_paths(path: &Path) -> Result<(Vec<NativePrivateRevocationPathV1>, bool)> {
    let bytes = read_regular(path, MAX_INDEX_BYTES, false)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| INDEX_ERROR)?;
    let mut lines = text.lines();
    match lines.next() {
        Some(CONFIG_HEADER) => Ok((vec![parse_path(path, &bytes)?], false)),
        Some(INDEX_HEADER) => {
            let mut paths = Vec::new();
            for line in lines {
                if paths.len() == MAX_REVOCATION_RETRY_PATHS {
                    return Err(INDEX_ERROR);
                }
                let candidate = line.strip_prefix("path=").ok_or(INDEX_ERROR)?;
                let candidate = format::absolute_path(candidate).map_err(|_| INDEX_ERROR)?;
                let path = read_path(&candidate)?;
                if paths
                    .iter()
                    .any(|other: &NativePrivateRevocationPathV1| other.scope() == path.scope())
                    || paths
                        .iter()
                        .filter(|other| other.scope().target() == path.scope().target())
                        .count()
                        >= MAX_REVOCATION_PATHS_PER_DEVICE
                {
                    return Err(INDEX_ERROR);
                }
                paths.push(path);
            }
            if paths.is_empty() {
                return Err(INDEX_ERROR);
            }
            Ok((paths, true))
        }
        _ => Err(INDEX_ERROR),
    }
}

fn address(line: &str, prefix: &str) -> Result<SocketAddr> {
    line.strip_prefix(prefix)
        .ok_or(PATH_ERROR)?
        .parse()
        .map_err(|_| PATH_ERROR)
}

fn field(line: &str, prefix: &str) -> Result<[u8; 32]> {
    parse_hex(line.strip_prefix(prefix).ok_or(PATH_ERROR)?)
}

fn read_regular(path: &Path, maximum: u64, secret: bool) -> Result<Vec<u8>> {
    let file = format::open_regular(path).map_err(|_| PATH_ERROR)?;
    let metadata = file.metadata().map_err(|_| PATH_ERROR)?;
    let forbidden = if secret { 0o077 } else { 0o022 };
    if metadata.uid() != rustix::process::getuid().as_raw()
        || metadata.mode() & forbidden != 0
        || metadata.nlink() != 1
    {
        return Err(PATH_ERROR);
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(maximum + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| PATH_ERROR)?;
    if bytes.is_empty() || bytes.len() as u64 > maximum {
        return Err(PATH_ERROR);
    }
    Ok(std::mem::take(&mut *bytes))
}

pub(crate) enum Opened {
    First(NativeFirstDeviceSessionV1),
    Recovered(NativeRecoveredDeviceSessionV1),
}

impl Opened {
    pub(crate) async fn open(
        profile: NativeRepositoryConfig,
        role: ConfiguredRole,
    ) -> Result<Self> {
        match role {
            ConfiguredRole::FirstDevice => open_source(profile).await.map(Self::First),
            ConfiguredRole::RecoveredDevice => open_recovered(profile).await.map(Self::Recovered),
        }
    }

    async fn queue_notice(
        &mut self,
        contact: IdentityRoot,
        device: DeviceId,
        lost: DeviceId,
    ) -> Result<()> {
        match self {
            Self::First(session) => session
                .seal_contact_revocation_notice_v2(contact, device, lost)
                .await
                .map_err(|_| ()),
            Self::Recovered(session) => session
                .seal_contact_revocation_notice_v2(contact, device, lost)
                .await
                .map_err(|_| ()),
        }
        .map(|_| ())
        .map_err(|_| "Could not queue a revocation for this verified contact device.")
    }

    pub(crate) fn lock(&mut self) {
        match self {
            Self::First(session) => session.lock(),
            Self::Recovered(session) => session.lock(),
        }
    }
}

pub(crate) struct QueueTargets(Vec<(IdentityRoot, DeviceId)>);

pub(crate) struct QueueReport {
    saved: usize,
    pub(crate) unconfirmed: usize,
}

impl QueueReport {
    pub(crate) fn message(&self) -> String {
        format!(
            "Private notices queued for {}/{} configured devices.",
            self.saved,
            self.saved + self.unconfirmed
        )
    }
}

impl QueueTargets {
    pub(crate) fn read(config: &Path) -> Result<Self> {
        let (paths, _) = read_retry_paths(config)?;
        let mut targets = Vec::new();
        for path in paths {
            let target = path.scope().target();
            if !targets.contains(&target) {
                targets.push(target);
            }
        }
        Ok(Self(targets))
    }

    pub(crate) async fn queue(
        self,
        profile: NativeRepositoryConfig,
        role: ConfiguredRole,
        lost: DeviceId,
    ) -> Result<QueueReport> {
        let mut owner = Opened::open(profile.clone(), role).await?;
        let mut targets = self.0.into_iter();
        let mut report = QueueReport {
            saved: 0,
            unconfirmed: 0,
        };
        while let Some((contact, device)) = targets.next() {
            if owner.queue_notice(contact, device, lost).await.is_ok() {
                report.saved += 1;
            } else {
                report.unconfirmed += 1;
                owner.lock();
                if targets.len() == 0 {
                    break;
                }
                // A rejected operation can fence the native session.
                match Opened::open(profile.clone(), role).await {
                    Ok(reopened) => owner = reopened,
                    Err(_) => {
                        report.unconfirmed += targets.len();
                        break;
                    }
                }
            }
        }
        owner.lock();
        Ok(report)
    }
}
