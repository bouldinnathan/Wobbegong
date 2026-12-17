//! Fixed recovered-device receipt scan under fresh native custody.
use super::{
    EvidenceStorageKeys, NativeRecoveredDeviceError, NativeRecoveredDeviceSessionV1,
    RecoveredDeviceError, RecoveredDeviceUnlockStateV1, restore_projection_roles,
};
use crate::integration_evidence::{
    client_dm_commit_evidence::ClientDeliveryReceiptScanV1, native_projection_admission::Working,
    owned_dm,
};

impl NativeRecoveredDeviceSessionV1 {
    /// Advance at most sixteen receipt records under fresh native custody.
    /// Keeps the original scan snapshot; no GUI/core output or lifetime authority.
    /// # Errors
    /// Stale snapshot/custody, wrong original operation/context or corrupt evidence
    /// fences the session. Polled cancellation consumes the scan and clears roles.
    pub async fn read_delivery_receipt_page_v1(
        &mut self,
        scan: ClientDeliveryReceiptScanV1,
    ) -> Result<ClientDeliveryReceiptScanV1, NativeRecoveredDeviceError> {
        let (mut repository, known_device, known_history) = self.begin_owned_operation()?;
        let result = {
            #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
            let restriction = scan.restriction.clone();
            let future = std::pin::pin!(async {
                let working = Working::begin().map_err(|_| {
                    NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced)
                })?;
                let expected = repository.anchor();
                repository
                    .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                        let keys = EvidenceStorageKeys::new(
                            native_keys[0],
                            native_keys[1],
                            native_keys[2],
                        )
                        .map_err(|_| RecoveredDeviceError::Fenced)?;
                        let current = restore_projection_roles(
                            model,
                            expected.as_store_anchor(),
                            &keys,
                            &working,
                        )?;
                        owned_dm::require_continuation(
                            &known_history,
                            known_device,
                            &current.history,
                            current.roles.device,
                        )
                        .map_err(|_| RecoveredDeviceError::Fenced)?;
                        let owner = owned_dm::OwnedSender {
                            account: &current.roles.olm,
                            authorization: &current.roles.authorization,
                            history: &current.history,
                            device: current.roles.device,
                        };
                        let scan = scan
                            .read_page(model, expected.as_store_anchor(), &owner, &keys)
                            .map_err(|_| RecoveredDeviceError::Fenced)?;
                        let scan = working
                            .bind_delivery_receipt(scan)
                            .map_err(|_| RecoveredDeviceError::Fenced)?;
                        Ok((current, scan))
                    })
                    .await
                    .map_err(NativeRecoveredDeviceError::Storage)?
                    .map_err(NativeRecoveredDeviceError::Endpoint)
            });
            #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
            let result =
                crate::integration_evidence::client_dm_commit_evidence::guard_receipt_read(
                    restriction,
                    future,
                    || NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced),
                )
                .await;
            #[cfg(not(feature = "native-linux-core-unlock-composition-evidence"))]
            let result = future.await;
            result
        };
        match result {
            Ok((roles, scan)) => {
                self.repository = Some(repository);
                self.roles.unlocked = Some(roles);
                self.roles.state = RecoveredDeviceUnlockStateV1::Unlocked;
                scan.publish().map_err(|_| {
                    self.reject(NativeRecoveredDeviceError::Endpoint(
                        RecoveredDeviceError::Fenced,
                    ))
                })
            }
            Err(error) => Err(self.reject(error)),
        }
    }
}
