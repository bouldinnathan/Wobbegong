//! Exact opaque ingress check between native authentication and its atomic commit.
//! No worker disposition or reply grants endpoint authentication or ACK credit.

use super::{
    EndpointError, ManagedCarrierProxyV1, OwnedIncomingRequestV1, TrustedCarrierCallV1,
    carrier_submission,
};

pub(super) async fn exchange(
    proxy: &mut ManagedCarrierProxyV1,
    request: &OwnedIncomingRequestV1<'_>,
) -> Result<(), EndpointError> {
    let candidate = carrier_submission(request.operation, request.route, request.carrier)?;
    if !matches!(
        proxy
            .import_file_exact_v1(&candidate, request.current.get())
            .await,
        TrustedCarrierCallV1::Completed(Ok(()))
    ) {
        return Err(EndpointError::AuthorizationRejected);
    }
    #[cfg(test)]
    super::recovery_faults::checkpoint(super::recovery_faults::Point::FileImportCompared).await;
    Ok(())
}
