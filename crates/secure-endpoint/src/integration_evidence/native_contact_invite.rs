//! Fixed root-owned contact invitation, never an arbitrary signer or send API.
use super::{
    EvidenceStorageKeys, FirstDeviceError, NativeFirstDeviceError, NativeFirstDeviceSessionV1,
    os_entropy, restore_custodied, restore_roles,
};
use crate::integration_evidence::{ContactInviteRequestV1, owned_dm};
use ed25519_dalek::Signer;
use wobbegong_secure_identity::{ExpiringContactInviteV1, expiring_contact_invite_statement_v1};

impl NativeFirstDeviceSessionV1 {
    /// Issues fresh random schema-6 material with signed expiry and direction.
    ///
    /// Requires explicit first-device unlock; this exposes no raw root/recovery
    /// key, supplied material, arbitrary statement or recovered-device authority.
    /// No store mutation, networking, membership or single-use guarantee occurs.
    /// The direct session does not provide OS lifecycle publication fencing;
    /// callers must not treat this as a completed GUI ceremony or send authority.
    /// Use the lifecycle controller's matching method for trusted observation,
    /// deadline and buffered-response consumption checks; shell invalidation
    /// wiring is still required for any copies already returned or rendered.
    ///
    /// # Errors
    /// Failed custody or polled cancellation fences/clears this handle. Fresh
    /// explicit unlock is required to retry; only a fully checked invite returns.
    pub async fn issue_contact_invite_v1(
        &mut self,
        request: &ContactInviteRequestV1,
    ) -> Result<ExpiringContactInviteV1, NativeFirstDeviceError> {
        #[cfg(all(test, target_os = "linux"))]
        use crate::integration_evidence::recovery_faults::{Point, checkpoint};
        let (mut repository, known_device, known_history) = self.begin_owned_operation()?;
        let result = async {
            #[cfg(all(test, target_os = "linux"))]
            checkpoint(Point::ContactInviteBegun).await;
            let expected = repository.anchor();
            let invite = repository
                .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                    let keys =
                        EvidenceStorageKeys::new(native_keys[0], native_keys[1], native_keys[2])
                            .map_err(|_| FirstDeviceError::Fenced)?;
                    let current = restore_roles(model, expected.as_store_anchor(), &keys)?;
                    owned_dm::require_continuation(
                        &known_history,
                        known_device,
                        &current.history,
                        current.roles.device,
                    )
                    .map_err(|_| FirstDeviceError::Fenced)?;
                    let mut material = [0_u8; 32];
                    os_entropy(&mut material)?;
                    if material == [0; 32] {
                        return Err(FirstDeviceError::EntropyUnavailable);
                    }
                    let root = current
                        .history
                        .current_manifest()
                        .manifest()
                        .identity_root();
                    let statement = expiring_contact_invite_statement_v1(
                        root,
                        material,
                        request.expiry_bucket().get(),
                        request.direction(),
                    )
                    .map_err(|_| FirstDeviceError::InvalidState)?;
                    ExpiringContactInviteV1::from_signed_parts(
                        root,
                        material,
                        request.expiry_bucket().get(),
                        request.direction(),
                        current.roles.root.sign(&statement).to_bytes(),
                    )
                    .map_err(|_| FirstDeviceError::InvalidState)
                })
                .await
                .map_err(NativeFirstDeviceError::Storage)?
                .map_err(NativeFirstDeviceError::Endpoint)?;
            #[cfg(all(test, target_os = "linux"))]
            checkpoint(Point::ContactInvitePrepared).await;
            let roles = restore_custodied(&mut repository).await?;
            owned_dm::require_continuation(
                &known_history,
                known_device,
                &roles.history,
                roles.roles.device,
            )
            .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
            #[cfg(all(test, target_os = "linux"))]
            checkpoint(Point::ContactInviteChecked).await;
            Ok((roles, invite))
        }
        .await;
        match result {
            Ok((roles, invite)) => {
                self.install(repository, roles);
                Ok(invite)
            }
            Err(error) => Err(self.reject(error)),
        }
    }
}
