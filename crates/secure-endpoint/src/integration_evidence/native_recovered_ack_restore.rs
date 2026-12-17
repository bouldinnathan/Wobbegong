//! Read-only native ACK restoration under original custody and work fences.
use super::{
    EvidenceStorageKeys, NativeRecoveredDeviceError, NativeRecoveredDeviceSessionV1,
    RecoveredDeviceError, RecoveredDeviceUnlockStateV1, restore_ack_custodied, restore_ack_roles,
};

impl NativeRecoveredDeviceSessionV1 {
    /// Restore exact queued ACK bytes using fresh native custody and the sealed
    /// original route, without the caller's original request or wrapping keys.
    /// No storage commit, new ACK, carrier claim or `LocalDurable` claim occurs.
    /// Time is caller-observed evidence. Direct calls do not provide lifecycle
    /// publication fencing; the lifecycle facade is still required for that.
    /// # Errors
    /// Requires explicit unlock; missing/legacy/expired/revoked/corrupt sources
    /// and polled cancellation fence this owner. Reopen before retrying.
    pub async fn restore_queued_ack_v1(
        &mut self,
        claim: crate::integration_evidence::OpaqueStateHandle,
        at: crate::ExpiryBucket,
    ) -> Result<crate::integration_evidence::OwnedIncomingAckOutcomeV1, NativeRecoveredDeviceError>
    {
        #[cfg(all(test, target_os = "linux"))]
        use crate::integration_evidence::recovery_faults::{Point, checkpoint};
        use crate::integration_evidence::{native_ack_admission, owned_dm, owned_incoming_ack};

        let (mut repository, known_device, known_history) = self.begin_owned_operation()?;
        let result = async {
            #[cfg(all(test, target_os = "linux"))]
            checkpoint(Point::IncomingAckBegun).await;
            let working = native_ack_admission::Working::begin()
                .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
            let expected = repository.anchor();
            let prepared = repository
                .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                    let keys =
                        EvidenceStorageKeys::new(native_keys[0], native_keys[1], native_keys[2])
                            .map_err(|_| RecoveredDeviceError::Fenced)?;
                    let current =
                        restore_ack_roles(model, expected.as_store_anchor(), &keys, &working)?;
                    owned_dm::require_continuation(
                        &known_history,
                        known_device,
                        &current.history,
                        current.roles.device,
                    )
                    .map_err(|_| RecoveredDeviceError::Fenced)?;
                    owned_incoming_ack::prepare_restored(
                        model,
                        expected.as_store_anchor(),
                        claim,
                        at,
                        &keys,
                        &owned_dm::OwnedSender {
                            account: &current.roles.olm,
                            authorization: &current.roles.authorization,
                            history: &current.history,
                            device: current.roles.device,
                        },
                    )
                    .map_err(|_| RecoveredDeviceError::Fenced)
                })
                .await
                .map_err(NativeRecoveredDeviceError::Storage)?
                .map_err(NativeRecoveredDeviceError::Endpoint)?;
            let mut prepared = working
                .bind_incoming(prepared)
                .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
            #[cfg(all(test, target_os = "linux"))]
            checkpoint(Point::IncomingAckPrepared).await;
            // Restoration is read-only. An unexpected transaction is an error;
            // this path never submits a storage commit, even if preparation errs.
            if prepared
                .take_transaction()
                .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?
                .is_some()
            {
                return Err(NativeRecoveredDeviceError::Endpoint(
                    RecoveredDeviceError::Fenced,
                ));
            }
            #[cfg(all(test, target_os = "linux"))]
            checkpoint(Point::IncomingAckCommitResolved).await;
            let roles = restore_ack_custodied(&mut repository, prepared.working()).await?;
            owned_dm::require_continuation(
                &known_history,
                known_device,
                &roles.history,
                roles.roles.device,
            )
            .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
            let receipt = prepared
                .finish(None)
                .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
            #[cfg(all(test, target_os = "linux"))]
            checkpoint(Point::IncomingAckChecked).await;
            Ok((roles, receipt))
        }
        .await;
        match result {
            Ok((roles, receipt)) => {
                self.repository = Some(repository);
                self.roles.unlocked = Some(roles);
                self.roles.state = RecoveredDeviceUnlockStateV1::Unlocked;
                receipt.publish().map_err(|_| {
                    self.reject(NativeRecoveredDeviceError::Endpoint(
                        RecoveredDeviceError::Fenced,
                    ))
                })
            }
            Err(error) => Err(self.reject(error)),
        }
    }
}
