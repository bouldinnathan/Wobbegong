//! Explicit pinned private transport for already sealed native revocation envelopes.
use super::{ContactRevocationPathV1, REVOCATION_PATH_NOTICE_FRAMES};
use std::{
    net::SocketAddr,
    time::{SystemTime, UNIX_EPOCH},
};
use wobbegong_carrier_api::{CarrierError, OpaqueRouteHandle, SealedSubmission};
use wobbegong_carrier_quic::private_path::{
    PeerCredentials, PrivateConnection, PrivateListener, RoutePair,
};
use wobbegong_secure_identity::{DeviceId, IdentityRoot};

/// One configured private path and the contact-device scope it can carry.
/// Holds transport credentials only. Application proof belongs to the vault.
pub struct NativePrivateRevocationPathV1 {
    scope: ContactRevocationPathV1,
    bind: SocketAddr,
    peer: SocketAddr,
    routes: RoutePair,
    credentials: PeerCredentials,
}

impl NativePrivateRevocationPathV1 {
    /// Bind the endpoint scope and carrier to the same directional handles.
    /// # Errors
    /// Refuses an invalid device or directional pair. The carrier checks
    /// private addresses and authenticates the exact peer before exchanging.
    pub fn new(
        bind: SocketAddr,
        peer: SocketAddr,
        contact: IdentityRoot,
        device: DeviceId,
        inbound: OpaqueRouteHandle,
        outbound: OpaqueRouteHandle,
        credentials: PeerCredentials,
    ) -> Result<Self, CarrierError> {
        Ok(Self {
            scope: ContactRevocationPathV1::new(contact, device, inbound, outbound)
                .map_err(|_| CarrierError::InvalidRouteHandle)?,
            bind,
            peer,
            routes: RoutePair::new(outbound, inbound)?,
            credentials,
        })
    }

    /// Exact selected contact device and envelope route handles.
    #[must_use]
    pub const fn scope(&self) -> ContactRevocationPathV1 {
        self.scope
    }

    /// Open a listener on this path's configured private address.
    /// # Errors
    /// Refuses public addresses, invalid trust material or unavailable sockets.
    pub fn listen(&self) -> Result<PrivateListener, CarrierError> {
        PrivateListener::bind(
            self.bind,
            self.peer.ip(),
            self.credentials.clone(),
            self.routes,
        )
    }

    /// Exchange one exact batch of sealed notices for a sealed receipt.
    /// The caller must verify the receipt inside the original vault.
    /// # Errors
    /// Refuses an invalid batch or unavailable, expired, or unauthenticated path.
    pub async fn exchange(
        &self,
        frames: &[SealedSubmission],
    ) -> Result<SealedSubmission, CarrierError> {
        if frames.len() != REVOCATION_PATH_NOTICE_FRAMES {
            return Err(CarrierError::Malformed);
        }
        // The standing receiver can already hold the configured local port.
        let source = SocketAddr::new(self.bind.ip(), 0);
        let mut connection =
            PrivateConnection::dial(source, self.peer, &self.credentials, self.routes).await?;
        for frame in frames {
            connection.send(frame, unix_ms()?).await?;
        }
        let receipt = connection.receive(unix_ms()?).await?;
        connection.close().await;
        Ok(receipt)
    }
}

pub(super) fn unix_ms() -> Result<u64, CarrierError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| u64::try_from(elapsed.as_millis()).ok())
        .ok_or(CarrierError::InvalidExpiry)
}
