//! Native package-only operations; no route-key serialization or message effects.
use super::{
    EvidenceStorageKeys, FirstDeviceError, NativeFirstDeviceError, NativeFirstDeviceSessionV1,
    restore_custodied, restore_roles,
};
#[cfg(test)]
use crate::integration_evidence::recovery_faults::{Point, checkpoint};
use crate::integration_evidence::{
    NativeFilePackageOpenRequestV1, OpenedEncryptedFilePackageV1, native_file_package, owned_dm,
};

#[cfg(feature = "native-linux-supervised-carrier-evidence")]
impl NativeFirstDeviceSessionV1 {
    #[allow(clippy::too_many_lines)]
    pub(in crate::integration_evidence) async fn prepare_retained_file_package_intent_v1(
        &mut self,
        intent: &crate::integration_evidence::OwnedCarrierIntentV1<'_>,
        proxy: &mut crate::integration_evidence::ManagedCarrierProxyV1,
        now_ms: u64,
    ) -> Result<crate::integration_evidence::PreparedFileExportV1, NativeFirstDeviceError> {
        // New preparation never bypasses exact original-source/worker comparison.
        let original = self.export_retained_file_v1(intent, proxy, now_ms).await?;
        let (mut repository, known_device, known_history) =
            self.begin_owned_operation().inspect_err(|error| {
                #[cfg(test)]
                if matches!(
                    error,
                    NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced)
                ) {
                    super::diagnostic_file_prepare_fence("PACKAGE_BEGIN_OWNED");
                }
                #[cfg(not(test))]
                let _ = &error;
            })?;
        let result = async {
            #[cfg(test)]
            checkpoint(Point::PackageExportBegun).await;
            let expected = repository.anchor();
            let mut plan = repository
                .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                    let keys =
                        EvidenceStorageKeys::new(native_keys[0], native_keys[1], native_keys[2])
                            .map_err(|_| {
                                #[cfg(test)]
                                super::diagnostic_file_prepare_fence("PACKAGE_KEYS");
                                FirstDeviceError::Fenced
                            })?;
                    let current = restore_roles(model, expected.as_store_anchor(), &keys)
                        .inspect_err(|error| {
                            #[cfg(test)]
                            if *error == FirstDeviceError::Fenced {
                                super::diagnostic_file_prepare_fence("PACKAGE_RESTORE_ROLES");
                            }
                            #[cfg(not(test))]
                            let _ = &error;
                        })?;
                    owned_dm::require_continuation(
                        &known_history,
                        known_device,
                        &current.history,
                        current.roles.device,
                    )
                    .map_err(|_| {
                        #[cfg(test)]
                        super::diagnostic_file_prepare_fence("PACKAGE_HISTORY");
                        FirstDeviceError::Fenced
                    })?;
                    crate::integration_evidence::file_export_intent::prepare(
                        model,
                        expected.as_store_anchor(),
                        intent,
                        &keys,
                        &owned_dm::OwnedSender {
                            account: &current.roles.olm,
                            authorization: &current.roles.authorization,
                            history: &current.history,
                            device: current.roles.device,
                        },
                        &original,
                        now_ms,
                    )
                    .map_err(|_| {
                        #[cfg(test)]
                        super::diagnostic_file_prepare_fence("PACKAGE_INTENT_PREPARE");
                        FirstDeviceError::Fenced
                    })
                })
                .await
                .map_err(NativeFirstDeviceError::Storage)?
                .map_err(NativeFirstDeviceError::Endpoint)?;
            #[cfg(test)]
            checkpoint(Point::PackageExportPrepared).await;
            let commit = if let Some(transaction) = plan.take_transaction() {
                let committed = repository
                    .commit_transaction(expected, transaction)
                    .await
                    .map_err(NativeFirstDeviceError::Storage)?
                    .contract_commit();
                #[cfg(test)]
                checkpoint(Point::PackageExportCommitted).await;
                Some(committed)
            } else {
                None
            };
            // Neither missing reply nor cancelled custody rolls back this commit.
            repository
                .verify_secure_state(repository.anchor())
                .await
                .map_err(NativeFirstDeviceError::Storage)?;
            let roles = restore_custodied(&mut repository)
                .await
                .inspect_err(|error| {
                    #[cfg(test)]
                    if matches!(
                        error,
                        NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced)
                    ) {
                        super::diagnostic_file_prepare_fence("PACKAGE_RESTORE_CUSTODY");
                    }
                    #[cfg(not(test))]
                    let _ = &error;
                })?;
            owned_dm::require_continuation(
                &known_history,
                known_device,
                &roles.history,
                roles.roles.device,
            )
            .map_err(|_| {
                #[cfg(test)]
                super::diagnostic_file_prepare_fence("PACKAGE_FINAL_HISTORY");
                NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced)
            })?;
            let prepared = plan
                .finish(
                    commit,
                    repository
                        .contract_model()
                        .map_err(NativeFirstDeviceError::Storage)?,
                    roles.roles.device,
                    &roles.roles.authorization.verifying_key(),
                )
                .map_err(|_| {
                    #[cfg(test)]
                    super::diagnostic_file_prepare_fence("PACKAGE_FINISH");
                    NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced)
                })?;
            #[cfg(test)]
            checkpoint(Point::PackageExportChecked).await;
            Ok((roles, prepared))
        }
        .await;
        match result {
            Ok((roles, prepared)) => {
                self.install(repository, roles);
                Ok(prepared)
            }
            Err(error) => Err(self.reject(error)),
        }
    }

    pub(in crate::integration_evidence) async fn inspect_prepared_file_package_v1(
        &mut self,
        operation: wobbegong_carrier_api::DurableOperationId,
    ) -> Result<crate::integration_evidence::PreparedFileExportV1, NativeFirstDeviceError> {
        let (mut repository, known_device, known_history) = self.begin_owned_operation()?;
        let result = async {
            let expected = repository.anchor();
            let prepared = repository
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
                    crate::integration_evidence::file_export_intent::inspect(
                        model,
                        expected.as_store_anchor(),
                        operation,
                        current.roles.device,
                        &current.roles.authorization.verifying_key(),
                    )
                    .map_err(|_| FirstDeviceError::Fenced)
                })
                .await
                .map_err(NativeFirstDeviceError::Storage)?
                .map_err(NativeFirstDeviceError::Endpoint)?;
            repository
                .verify_secure_state(expected)
                .await
                .map_err(NativeFirstDeviceError::Storage)?;
            let roles = restore_custodied(&mut repository).await?;
            owned_dm::require_continuation(
                &known_history,
                known_device,
                &roles.history,
                roles.roles.device,
            )
            .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
            Ok((roles, prepared))
        }
        .await;
        match result {
            Ok((roles, prepared)) => {
                self.install(repository, roles);
                Ok(prepared)
            }
            Err(error) => Err(self.reject(error)),
        }
    }
}

impl NativeFirstDeviceSessionV1 {
    pub(in crate::integration_evidence) async fn open_file_package_v1(
        &mut self,
        request: &NativeFilePackageOpenRequestV1<'_>,
    ) -> Result<OpenedEncryptedFilePackageV1, NativeFirstDeviceError> {
        let (mut repository, known_device, known_history) = self.begin_owned_operation()?;
        let result = async {
            #[cfg(test)]
            checkpoint(Point::PackageOpenBegun).await;
            let expected = repository.anchor();
            let opened = repository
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
                    native_file_package::open_scoped(
                        request,
                        current.roles.device,
                        &current.roles.route,
                    )
                    .map_err(|_| FirstDeviceError::Fenced)
                })
                .await
                .map_err(NativeFirstDeviceError::Storage)?
                .map_err(NativeFirstDeviceError::Endpoint)?;
            #[cfg(test)]
            checkpoint(Point::PackageOpenPrepared).await;
            repository
                .verify_secure_state(expected)
                .await
                .map_err(NativeFirstDeviceError::Storage)?;
            let roles = restore_custodied(&mut repository).await?;
            owned_dm::require_continuation(
                &known_history,
                known_device,
                &roles.history,
                roles.roles.device,
            )
            .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
            #[cfg(test)]
            checkpoint(Point::PackageOpenChecked).await;
            Ok((roles, opened))
        }
        .await;
        match result {
            Ok((roles, opened)) => {
                self.install(repository, roles);
                Ok(opened)
            }
            Err(error) => Err(self.reject(error)),
        }
    }

    #[cfg(feature = "native-linux-supervised-carrier-evidence")]
    pub(in crate::integration_evidence) async fn export_retained_file_package_v1(
        &mut self,
        intent: &crate::integration_evidence::OwnedCarrierIntentV1<'_>,
        proxy: &mut crate::integration_evidence::ManagedCarrierProxyV1,
        now_ms: u64,
    ) -> Result<crate::integration_evidence::EncodedEncryptedFilePackageV1, NativeFirstDeviceError>
    {
        // Existing worker comparison is mandatory; a missing worker cannot be
        // bypassed by reencrypting an endpoint-only copy. No new dispatch occurs.
        let original = self.export_retained_file_v1(intent, proxy, now_ms).await?;
        let (mut repository, known_device, known_history) = self.begin_owned_operation()?;
        let result = async {
            #[cfg(test)]
            checkpoint(Point::PackageExportBegun).await;
            let expected = repository.anchor();
            let package = repository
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
                    native_file_package::seal_retained(
                        model,
                        expected.as_store_anchor(),
                        intent,
                        &keys,
                        &owned_dm::OwnedSender {
                            account: &current.roles.olm,
                            authorization: &current.roles.authorization,
                            history: &current.history,
                            device: current.roles.device,
                        },
                        &original,
                        now_ms,
                    )
                    .map_err(|_| FirstDeviceError::Fenced)
                })
                .await
                .map_err(NativeFirstDeviceError::Storage)?
                .map_err(NativeFirstDeviceError::Endpoint)?;
            #[cfg(test)]
            checkpoint(Point::PackageExportPrepared).await;
            repository
                .verify_secure_state(expected)
                .await
                .map_err(NativeFirstDeviceError::Storage)?;
            let roles = restore_custodied(&mut repository).await?;
            owned_dm::require_continuation(
                &known_history,
                known_device,
                &roles.history,
                roles.roles.device,
            )
            .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
            #[cfg(test)]
            checkpoint(Point::PackageExportChecked).await;
            Ok((roles, package))
        }
        .await;
        match result {
            Ok((roles, package)) => {
                self.install(repository, roles);
                Ok(package)
            }
            Err(error) => Err(self.reject(error)),
        }
    }
}
