//! Fixed custodied route retention/selection, without ordinary client authority.
use super::{
    EvidenceStorageKeys, FirstDeviceError, NativeFirstDeviceError, NativeFirstDeviceSessionV1,
    restore_route_custodied, restore_route_roles,
};
use crate::integration_evidence::{
    OwnedRouteAcceptRequestV1, OwnedRouteOutcomeV1, OwnedRouteQueryV1, owned_dm, owned_routes,
};
impl NativeFirstDeviceSessionV1 {
    /// Retain an authenticated encrypted route and monotonic floor atomically.
    /// No supplied key, store anchor, history, signer or authentication flag.
    /// Time remains caller-observed evidence; privacy and GUI admission are separate.
    /// # Errors
    /// Requires explicit unlock. Refusal/cancellation fences and clears this owner.
    /// A lost result may follow a commit: reconcile after fresh unlock, never assume
    /// rollback. Same-epoch different signed content always refuses.
    pub async fn accept_route_bundle_v1(
        &mut self,
        request: &OwnedRouteAcceptRequestV1<'_>,
    ) -> Result<OwnedRouteOutcomeV1, NativeFirstDeviceError> {
        self.route_operation(owned_routes::Operation::Accept(request))
            .await
    }
    /// Reauthenticate the exact stored route with current native custody and pins.
    /// This returns data only, without a live output/send grant or carrier probe.
    /// # Errors
    /// Missing, expired, revoked/changed context or corrupt records refuse without
    /// falling back to older epochs. Polled cancellation leaves a sticky fence.
    pub async fn select_route_bundle_v1(
        &mut self,
        query: &OwnedRouteQueryV1,
    ) -> Result<OwnedRouteOutcomeV1, NativeFirstDeviceError> {
        self.route_operation(owned_routes::Operation::Select(query))
            .await
    }
    /// Dispatch only an authenticated, already committed failover attempt.
    /// No ciphertext regeneration, caller journal claims or production grant.
    /// Time and proxy remain trusted evidence inputs; carrier evidence is not an ACK.
    /// # Errors
    /// Locked/stale/corrupt sources refuse. Cancellation after claim leaves an
    /// unresolved durable fence; reopen and timeout do not authorize takeover.
    pub async fn dispatch_route_failover_v1(
        &mut self,
        request: &crate::integration_evidence::OwnedRouteFailoverRequestV1,
        kind: wobbegong_secure_repository::CarrierCallKind,
        proxy: &mut impl crate::integration_evidence::TrustedCarrierProxyV1,
        now_ms: u64,
    ) -> Result<crate::integration_evidence::OwnedCarrierStateV1, NativeFirstDeviceError> {
        use crate::integration_evidence::{
            native_carrier_admission, owned_carrier_dispatch, owned_dm,
        };
        let (mut repository, known_device, known_history) = self.begin_owned_operation()?;
        let result = async {
            request
                .check_dispatch_time(now_ms)
                .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
            let working = native_carrier_admission::Working::begin_failover()
                .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
            let expected = repository.anchor();
            let plan = repository
                .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                    let keys =
                        EvidenceStorageKeys::new(native_keys[0], native_keys[1], native_keys[2])
                            .map_err(|_| FirstDeviceError::Fenced)?;
                    let current = super::restore_carrier_roles(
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
                    prepare_dispatch_failover(
                        model,
                        expected.as_store_anchor(),
                        request,
                        kind,
                        &keys,
                        &current,
                    )
                    .map_err(|_| FirstDeviceError::Fenced)
                })
                .await
                .map_err(NativeFirstDeviceError::Storage)?
                .map_err(NativeFirstDeviceError::Endpoint)?;
            let prepared = working
                .bind_plan(plan)
                .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
            let receipt = prepared
                .execute(&mut repository, proxy, now_ms)
                .await
                .map_err(|error| match error {
                    owned_carrier_dispatch::DispatchError::Storage(error) => {
                        NativeFirstDeviceError::Storage(error)
                    }
                    owned_carrier_dispatch::DispatchError::Refused => {
                        NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced)
                    }
                })?;
            let roles =
                super::restore_carrier_custodied(&mut repository, receipt.working()).await?;
            owned_dm::require_continuation(
                &known_history,
                known_device,
                &roles.history,
                roles.roles.device,
            )
            .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
            #[cfg(test)]
            crate::integration_evidence::recovery_faults::checkpoint(
                crate::integration_evidence::recovery_faults::Point::CarrierChecked,
            )
            .await;
            Ok((roles, receipt))
        }
        .await;
        match result {
            Ok((roles, receipt)) => {
                self.install(repository, roles);
                receipt.publish().map_err(|_| {
                    self.reject(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))
                })
            }
            Err(error) => Err(self.reject(error)),
        }
    }

    /// Commit one fresh wrapper for an authenticated original operation.
    /// No caller keys, anchors or routes; no carrier invocation or client grant.
    /// # Errors
    /// Locked, stale, revoked, expired, over-budget or unresolved state fences
    /// this owner. Cancellation can follow commit: reconcile after fresh unlock.
    pub async fn prepare_and_commit_route_failover_v1(
        &mut self,
        request: &crate::integration_evidence::OwnedRouteFailoverRequestV1,
    ) -> Result<crate::integration_evidence::OwnedRouteFailoverOutcomeV1, NativeFirstDeviceError>
    {
        #[cfg(all(test, target_os = "linux"))]
        use crate::integration_evidence::recovery_faults::{Point, checkpoint};
        let (mut repository, known_device, known_history) = self.begin_owned_operation()?;
        let result = async {
            #[cfg(all(test, target_os = "linux"))]
            checkpoint(Point::RouteBegun).await;
            let working =
                crate::integration_evidence::native_route_admission::Working::begin_failover()
                    .map_err(|_| {
                        NativeFirstDeviceError::Endpoint(FirstDeviceError::InvalidState)
                    })?;
            let expected = repository.anchor();
            let prepared = repository
                .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                    let keys =
                        EvidenceStorageKeys::new(native_keys[0], native_keys[1], native_keys[2])
                            .map_err(|_| FirstDeviceError::Fenced)?;
                    let current =
                        restore_route_roles(model, expected.as_store_anchor(), &keys, &working)?;
                    owned_dm::require_continuation(
                        &known_history,
                        known_device,
                        &current.history,
                        current.roles.device,
                    )
                    .map_err(|_| FirstDeviceError::Fenced)?;
                    prepare_failover(model, expected.as_store_anchor(), request, &keys, &current)
                        .map_err(|_| FirstDeviceError::Fenced)
                })
                .await
                .map_err(NativeFirstDeviceError::Storage)?
                .map_err(NativeFirstDeviceError::Endpoint)?;
            let mut prepared = working
                .bind(prepared)
                .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
            #[cfg(all(test, target_os = "linux"))]
            checkpoint(Point::RoutePrepared).await;
            let commit = if let Some(transaction) = prepared
                .take_transaction()
                .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?
            {
                let commit = repository
                    .commit_transaction(expected, transaction)
                    .await
                    .map_err(NativeFirstDeviceError::Storage)?
                    .contract_commit();
                #[cfg(all(test, target_os = "linux"))]
                checkpoint(Point::RouteCommitted).await;
                Some(commit)
            } else {
                None
            };
            let roles = restore_route_custodied(&mut repository, prepared.working()).await?;
            owned_dm::require_continuation(
                &known_history,
                known_device,
                &roles.history,
                roles.roles.device,
            )
            .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
            let outcome = prepared
                .finish(commit, repository.anchor().as_store_anchor())
                .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
            #[cfg(all(test, target_os = "linux"))]
            checkpoint(Point::RouteChecked).await;
            Ok((roles, outcome))
        }
        .await;
        match result {
            Ok((roles, outcome)) => {
                self.install(repository, roles);
                outcome.publish().map_err(|_| {
                    self.reject(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))
                })
            }
            Err(error) => Err(self.reject(error)),
        }
    }
    async fn route_operation(
        &mut self,
        operation: owned_routes::Operation<'_>,
    ) -> Result<OwnedRouteOutcomeV1, NativeFirstDeviceError> {
        #[cfg(all(test, target_os = "linux"))]
        use crate::integration_evidence::recovery_faults::{Point, checkpoint};
        let (mut repository, known_device, known_history) = self.begin_owned_operation()?;
        let result = async {
            #[cfg(all(test, target_os = "linux"))]
            checkpoint(Point::RouteBegun).await;
            let working = crate::integration_evidence::native_route_admission::Working::begin()
                .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::InvalidState))?;
            let expected = repository.anchor();
            let prepared = repository
                .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                    let keys =
                        EvidenceStorageKeys::new(native_keys[0], native_keys[1], native_keys[2])
                            .map_err(|_| FirstDeviceError::Fenced)?;
                    let current =
                        restore_route_roles(model, expected.as_store_anchor(), &keys, &working)?;
                    owned_dm::require_continuation(
                        &known_history,
                        known_device,
                        &current.history,
                        current.roles.device,
                    )
                    .map_err(|_| FirstDeviceError::Fenced)?;
                    owned_routes::prepare(
                        model,
                        expected.as_store_anchor(),
                        operation,
                        &keys,
                        &owned_routes::RouteOwner {
                            history: &current.history,
                            device: current.roles.device,
                            route: &current.roles.route,
                        },
                    )
                    .map_err(|_| FirstDeviceError::Fenced)
                })
                .await
                .map_err(NativeFirstDeviceError::Storage)?
                .map_err(NativeFirstDeviceError::Endpoint)?;
            let mut prepared = working
                .bind(prepared)
                .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
            #[cfg(all(test, target_os = "linux"))]
            checkpoint(Point::RoutePrepared).await;
            let commit = if let Some(transaction) = prepared
                .take_transaction()
                .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?
            {
                let commit = repository
                    .commit_transaction(expected, transaction)
                    .await
                    .map_err(NativeFirstDeviceError::Storage)?
                    .contract_commit();
                #[cfg(all(test, target_os = "linux"))]
                checkpoint(Point::RouteCommitted).await;
                Some(commit)
            } else {
                None
            };
            let roles = restore_route_custodied(&mut repository, prepared.working()).await?;
            owned_dm::require_continuation(
                &known_history,
                known_device,
                &roles.history,
                roles.roles.device,
            )
            .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
            let outcome = prepared
                .finish(commit, repository.anchor().as_store_anchor())
                .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
            #[cfg(all(test, target_os = "linux"))]
            checkpoint(Point::RouteChecked).await;
            Ok((roles, outcome))
        }
        .await;
        match result {
            Ok((roles, outcome)) => {
                self.install(repository, roles);
                outcome.publish().map_err(|_| {
                    self.reject(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))
                })
            }
            Err(error) => Err(self.reject(error)),
        }
    }
}

fn prepare_failover(
    model: &wobbegong_secure_repository::RepositoryContractModel,
    expected: wobbegong_secure_repository::StoreAnchor,
    request: &crate::integration_evidence::OwnedRouteFailoverRequestV1,
    keys: &EvidenceStorageKeys<'_>,
    current: &super::UnlockedRoles,
) -> Result<crate::integration_evidence::owned_failover::Prepared, crate::EndpointError> {
    crate::integration_evidence::owned_failover::prepare(
        model,
        expected,
        request,
        keys,
        &owned_dm::OwnedSender {
            account: &current.roles.olm,
            authorization: &current.roles.authorization,
            history: &current.history,
            device: current.roles.device,
        },
        &owned_routes::RouteOwner {
            history: &current.history,
            device: current.roles.device,
            route: &current.roles.route,
        },
    )
}

fn prepare_dispatch_failover(
    model: &wobbegong_secure_repository::RepositoryContractModel,
    expected: wobbegong_secure_repository::StoreAnchor,
    request: &crate::integration_evidence::OwnedRouteFailoverRequestV1,
    kind: wobbegong_secure_repository::CarrierCallKind,
    keys: &EvidenceStorageKeys<'_>,
    current: &super::UnlockedRoles,
) -> Result<crate::integration_evidence::owned_carrier_dispatch::Plan, crate::EndpointError> {
    crate::integration_evidence::owned_carrier_dispatch::prepare_failover(
        model,
        expected,
        request,
        kind,
        keys,
        &owned_dm::OwnedSender {
            account: &current.roles.olm,
            authorization: &current.roles.authorization,
            history: &current.history,
            device: current.roles.device,
        },
        &owned_routes::RouteOwner {
            history: &current.history,
            device: current.roles.device,
            route: &current.roles.route,
        },
    )
}
