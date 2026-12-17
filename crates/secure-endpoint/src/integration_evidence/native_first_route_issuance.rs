//! Fixed issuance under original restored roles and final custody/anchor fences.
use super::{
    EvidenceStorageKeys, FirstDeviceError, NativeFirstDeviceError, NativeFirstDeviceSessionV1,
    restore_route_custodied, restore_route_roles,
};
use crate::integration_evidence::{
    OwnedRouteIssueOutcomeV1, OwnedRouteIssueQueryV1, OwnedRouteIssueRequestV1,
    OwnedRouteIssueStatusV1, owned_dm, owned_route_issuance,
};
use owned_route_issuance::{Operation, Outcome};
impl NativeFirstDeviceSessionV1 {
    /// Issue exactly the next epoch, or return the exact retained encrypted retry.
    /// Generates its own handle and selects only actual owned unassigned prekeys.
    /// Time is evidence-only; this grants no carrier, consent or GUI authority.
    /// # Errors
    /// Locked, stale, conflicting, expired, exhausted or corrupt state refuses.
    /// Admitted failure or polled cancellation fences this owner. A lost result can follow
    /// a commit: use fresh unlock and exact retry/status to reconcile its effect.
    pub async fn issue_route_bundle_v1(
        &mut self,
        request: &OwnedRouteIssueRequestV1,
    ) -> Result<OwnedRouteIssueOutcomeV1, NativeFirstDeviceError> {
        match self
            .route_issuance_operation(Operation::Issue(request))
            .await?
        {
            Outcome::Issued(value) => Ok(*value),
            Outcome::Status(_) => Err(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced)),
        }
    }
    /// Authenticate the persisted issuer floor without returning stale ciphertext.
    /// Expiry, membership changes and bootstrap consumption do not reset epochs.
    /// # Errors
    /// Requires current custody and a valid pin; corrupt state refuses and fences.
    pub async fn route_issuance_status_v1(
        &mut self,
        query: &OwnedRouteIssueQueryV1,
    ) -> Result<OwnedRouteIssueStatusV1, NativeFirstDeviceError> {
        match self
            .route_issuance_operation(Operation::Status(query))
            .await?
        {
            Outcome::Status(value) => Ok(value),
            Outcome::Issued(_) => Err(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced)),
        }
    }
    async fn route_issuance_operation(
        &mut self,
        operation: owned_route_issuance::Operation<'_>,
    ) -> Result<Outcome, NativeFirstDeviceError> {
        #[cfg(all(test, target_os = "linux"))]
        use crate::integration_evidence::recovery_faults::{Point, checkpoint};
        let (mut repository, known_device, known_history) = self.begin_owned_operation()?;
        let result = async {
            #[cfg(all(test, target_os = "linux"))]
            checkpoint(Point::RouteIssueBegun).await;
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
                    owned_route_issuance::prepare(
                        model,
                        expected.as_store_anchor(),
                        operation,
                        &keys,
                        &owned_dm::OwnedSender {
                            history: &current.history,
                            device: current.roles.device,
                            account: &current.roles.olm,
                            authorization: &current.roles.authorization,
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
            checkpoint(Point::RouteIssuePrepared).await;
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
                checkpoint(Point::RouteIssueCommitted).await;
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
            checkpoint(Point::RouteIssueChecked).await;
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
