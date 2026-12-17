//! Fixed first-device receipt scan under fresh native custody.
use super::{
    EvidenceStorageKeys, FirstDeviceError, NativeFirstDeviceError, NativeFirstDeviceSessionV1,
    restore_projection_roles,
};
use crate::integration_evidence::{
    client_dm_commit_evidence::ClientDeliveryReceiptScanV1, native_projection_admission::Working,
    owned_dm,
};

impl NativeFirstDeviceSessionV1 {
    /// Advance at most sixteen receipt records under fresh native custody.
    /// Keeps the original scan snapshot; no GUI/core output or lifetime authority.
    /// # Errors
    /// Stale snapshot/custody, wrong original operation/context or corrupt evidence
    /// fences the session. Polled cancellation consumes the scan and clears roles.
    pub async fn read_delivery_receipt_page_v1(
        &mut self,
        scan: ClientDeliveryReceiptScanV1,
    ) -> Result<ClientDeliveryReceiptScanV1, NativeFirstDeviceError> {
        let (mut repository, known_device, known_history) = self.begin_owned_operation()?;
        let result = {
            #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
            let restriction = scan.restriction.clone();
            let future = std::pin::pin!(async {
                let working = Working::begin()
                    .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
                let expected = repository.anchor();
                repository
                    .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                        let keys = EvidenceStorageKeys::new(
                            native_keys[0],
                            native_keys[1],
                            native_keys[2],
                        )
                        .map_err(|_| FirstDeviceError::Fenced)?;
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
                        .map_err(|_| FirstDeviceError::Fenced)?;
                        let owner = owned_dm::OwnedSender {
                            account: &current.roles.olm,
                            authorization: &current.roles.authorization,
                            history: &current.history,
                            device: current.roles.device,
                        };
                        let scan = scan
                            .read_page(model, expected.as_store_anchor(), &owner, &keys)
                            .map_err(|_| FirstDeviceError::Fenced)?;
                        let scan = working
                            .bind_delivery_receipt(scan)
                            .map_err(|_| FirstDeviceError::Fenced)?;
                        Ok((current, scan))
                    })
                    .await
                    .map_err(NativeFirstDeviceError::Storage)?
                    .map_err(NativeFirstDeviceError::Endpoint)
            });
            #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
            let result =
                crate::integration_evidence::client_dm_commit_evidence::guard_receipt_read(
                    restriction,
                    future,
                    || NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced),
                )
                .await;
            #[cfg(not(feature = "native-linux-core-unlock-composition-evidence"))]
            let result = future.await;
            result
        };
        match result {
            Ok((roles, scan)) => {
                self.install(repository, roles);
                scan.publish().map_err(|_| {
                    self.reject(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))
                })
            }
            Err(error) => Err(self.reject(error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::integration_evidence::NativeRecoveredDeviceSessionV1;

    #[test]
    fn both_delivery_scan_futures_and_fixed_output_fit_existing_read_allowance() {
        fn size<'a, O: 'a, F: std::future::Future>(
            _: impl FnOnce(&'a mut O, ClientDeliveryReceiptScanV1) -> F,
        ) -> usize {
            size_of::<F>()
        }
        for bytes in [
            size(NativeFirstDeviceSessionV1::read_delivery_receipt_page_v1),
            size(NativeRecoveredDeviceSessionV1::read_delivery_receipt_page_v1),
        ] {
            assert!(bytes + size_of::<ClientDeliveryReceiptScanV1>() + 512 <= 32 * 1024);
        }
        assert!(
            size_of::<ClientDeliveryReceiptScanV1>() * 2
                <= crate::integration_evidence::restored_roles::projection_output_limit().unwrap()
        );
    }
}
