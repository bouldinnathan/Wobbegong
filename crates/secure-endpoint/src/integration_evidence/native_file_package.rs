//! Scoped native package computation, without filesystem or message authority.
use super::{
    ExpiryBucket, FilePackageError, OpenedEncryptedFilePackageV1, RecipientRoute, RouteDirection,
    RouteKem, decode_canonical_encrypted_file_package_v1, file_package,
};
use hpke::kem::Kem;
use wobbegong_secure_identity::DeviceId;
use zeroize::Zeroizing;

/// Native package evidence never enables product transport or receipt authority.
pub const PRODUCTION_NATIVE_FILE_PACKAGE_ENABLED: bool = false;

/// Bounded encrypted bytes and trusted expected public route/time, never keys.
/// Opening authenticates the container, not its sender or enclosed messages.
/// No Debug/Clone or arbitrary callback is exposed; caller copies remain theirs.
pub struct NativeFilePackageOpenRequestV1<'a> {
    bytes: &'a [u8],
    route: &'a RecipientRoute,
    current: ExpiryBucket,
    max_bytes: usize,
}
impl<'a> NativeFilePackageOpenRequestV1<'a> {
    /// Validates shape and bounds before copying into the native lifecycle queue.
    /// Trusted time/route selection belongs to the endpoint owner, not plugins.
    /// Outbound is the original endpoint-originated cryptographic direction;
    /// receiving must not rewrite it to Inbound.
    /// # Errors
    /// Refuses invalid/noncanonical packages, limits, expiry or direction.
    pub fn new(
        bytes: &'a [u8],
        route: &'a RecipientRoute,
        current: ExpiryBucket,
        max_bytes: usize,
    ) -> Result<Self, FilePackageError> {
        let package = decode_canonical_encrypted_file_package_v1(bytes, max_bytes)
            .map_err(|_| FilePackageError)?;
        if current.get() == 0
            || current >= route.expiry
            || route.direction != RouteDirection::Outbound
            || package.expiry_bucket() != route.expiry.get()
        {
            return Err(FilePackageError);
        }
        Ok(Self {
            bytes,
            route,
            current,
            max_bytes,
        })
    }
}

pub(super) struct QueuedFilePackageOpen {
    bytes: Zeroizing<Vec<u8>>,
    route: RecipientRoute,
    current: ExpiryBucket,
    max_bytes: usize,
}
impl QueuedFilePackageOpen {
    pub(super) fn copy_request(request: &NativeFilePackageOpenRequestV1<'_>) -> Self {
        Self {
            bytes: Zeroizing::new(request.bytes.to_vec()),
            route: request.route.clone(),
            current: request.current,
            max_bytes: request.max_bytes,
        }
    }
    pub(super) fn borrow(&self) -> NativeFilePackageOpenRequestV1<'_> {
        NativeFilePackageOpenRequestV1 {
            bytes: &self.bytes,
            route: &self.route,
            current: self.current,
            max_bytes: self.max_bytes,
        }
    }
}

pub(super) fn open_scoped(
    request: &NativeFilePackageOpenRequestV1<'_>,
    device: DeviceId,
    private: &<RouteKem as Kem>::PrivateKey,
) -> Result<OpenedEncryptedFilePackageV1, FilePackageError> {
    if request.route.recipient_device != device {
        return Err(FilePackageError);
    }
    file_package::open_with_private(
        request.bytes,
        request.route,
        private,
        request.current,
        request.max_bytes,
    )
}

#[cfg(feature = "native-linux-supervised-carrier-evidence")]
pub(super) fn seal_retained(
    model: &super::RepositoryContractModel,
    expected: super::StoreAnchor,
    intent: &super::OwnedCarrierIntentV1<'_>,
    keys: &super::EvidenceStorageKeys<'_>,
    owner: &super::owned_dm::OwnedSender<'_>,
    original: &super::SealedSubmission,
    now_ms: u64,
) -> Result<super::EncodedEncryptedFilePackageV1, super::EndpointError> {
    let checked = super::owned_carrier_dispatch::prepare_file_export(
        model, expected, intent, keys, owner, now_ms,
    )?;
    if checked != *original {
        return Err(super::EndpointError::AuthorizationRejected);
    }
    let route = match intent {
        // A restored operation authenticates retained carrier bytes, but does
        // not supply the full route authority required for a new file package.
        super::OwnedCarrierIntentV1::RestoredDm { .. } => {
            return Err(super::EndpointError::AuthorizationRejected);
        }
        super::OwnedCarrierIntentV1::Dm { request, .. } => request.file_export_route(&checked)?,
        super::OwnedCarrierIntentV1::IncomingAck(request) => request.file_export_route(),
    };
    let current = ExpiryBucket::new(now_ms)?;
    file_package::seal_encrypted_file_package_for_evidence_v1(
        std::slice::from_ref(&checked),
        route,
        current,
    )
    .map_err(|_| super::EndpointError::AuthorizationRejected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hpke::{Deserializable, Serializable};
    use wobbegong_carrier_api::{
        DurableOperationId, ExactCiphertext, Expiry, Lane, OpaqueRouteHandle, SealedSubmission,
    };

    fn fixture() -> (
        <RouteKem as Kem>::PrivateKey,
        RecipientRoute,
        SealedSubmission,
    ) {
        let private = <RouteKem as Kem>::PrivateKey::from_bytes(&[0x41; 32]).unwrap();
        let public = RouteKem::sk_to_pk(&private)
            .to_bytes()
            .as_slice()
            .try_into()
            .unwrap();
        let route = RecipientRoute::from_parts(
            DeviceId::from_bytes([0x42; 32]),
            public,
            1,
            RouteDirection::Outbound,
            crate::OpaqueRouteHandle::from_bytes([0x43; 32]),
            Lane::Standard,
            ExpiryBucket::new(900).unwrap(),
        )
        .unwrap();
        let carrier = wobbegong_secure_wire::encode_v1(
            &wobbegong_secure_wire::CarrierEnvelopeV1::new(
                wobbegong_secure_wire::WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
                Lane::Standard,
                900,
                [0x43; 32],
                vec![0x44; 17],
            )
            .unwrap(),
        )
        .unwrap();
        let submission = SealedSubmission::new(
            DurableOperationId::from_opaque_bytes([0x45; 32]).unwrap(),
            OpaqueRouteHandle::from_opaque_bytes([0x43; 32]).unwrap(),
            Lane::Standard,
            Expiry::from_unix_ms_bucket(900).unwrap(),
            ExactCiphertext::from_canonical_bytes(carrier.as_bytes()).unwrap(),
        )
        .unwrap();
        (private, route, submission)
    }

    #[test]
    fn typed_scoped_open_requires_device_and_key_without_private_serialization() {
        let (private, route, submission) = fixture();
        let current = ExpiryBucket::new(800).unwrap();
        let package = file_package::seal_encrypted_file_package_for_evidence_v1(
            std::slice::from_ref(&submission),
            &route,
            current,
        )
        .unwrap();
        let request = NativeFilePackageOpenRequestV1::new(
            package.as_bytes(),
            &route,
            current,
            super::super::MAX_FILE_PACKAGE_BYTES_V1,
        )
        .unwrap();
        let opened = open_scoped(&request, route.recipient_device, &private).unwrap();
        assert_eq!(opened.submissions().len(), 1);
        assert!(
            opened.submissions()[0].eq(&submission),
            "opaque candidate changed"
        );
        assert!(open_scoped(&request, DeviceId::from_bytes([0x99; 32]), &private).is_err());
        let wrong = <RouteKem as Kem>::PrivateKey::from_bytes(&[0x46; 32]).unwrap();
        assert!(open_scoped(&request, route.recipient_device, &wrong).is_err());
        // These are public synthetic keys and no native custody claim is made.
    }

    #[test]
    fn queued_ciphertext_is_an_independent_bounded_copy() {
        let (private, route, submission) = fixture();
        let current = ExpiryBucket::new(800).unwrap();
        let package = file_package::seal_encrypted_file_package_for_evidence_v1(
            &[submission],
            &route,
            current,
        )
        .unwrap();
        let mut bytes = package.as_bytes().to_vec();
        let queued = QueuedFilePackageOpen::copy_request(
            &NativeFilePackageOpenRequestV1::new(&bytes, &route, current, package.as_bytes().len())
                .unwrap(),
        );
        bytes.fill(0);
        assert!(
            queued.bytes.as_slice().eq(package.as_bytes()),
            "queued package copy changed"
        );
        assert!(open_scoped(&queued.borrow(), route.recipient_device, &private).is_ok());
    }
}
