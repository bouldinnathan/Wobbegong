//! All receipt pages share one invocation-time lifecycle fence and deadline.
use super::{
    CatalogueRead, NativeLifecycleControllerV1, NativeLifecycleErrorV1, Response, SnapshotQuery,
};
use crate::integration_evidence::client_dm_commit_evidence::ClientDeliveryReceiptScanV1;

impl CatalogueRead {
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub(in crate::integration_evidence) fn narrow_receipt_deadline(
        &mut self,
        observed: tokio::time::Instant,
        remaining: std::time::Duration,
    ) -> Result<(), NativeLifecycleErrorV1> {
        self.check_response()?;
        self.deadline = self.deadline.min(
            observed
                .checked_add(remaining)
                .ok_or(NativeLifecycleErrorV1::Interrupted)?,
        );
        self.check_response()
    }
    pub(in crate::integration_evidence) async fn execute_delivery_receipt(
        self,
        mut scan: ClientDeliveryReceiptScanV1,
    ) -> Result<ClientDeliveryReceiptScanV1, NativeLifecycleErrorV1> {
        // A full inventory may need one final empty page. Native scan handles
        // are bounded by the repository replay cap; time and source fences still
        // apply even if an internal worker returned an unchanged cursor.
        for _ in 0..=wobbegong_secure_repository::MAX_REPLAY_CLAIMS / 16 {
            self.check_pending()?;
            #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
            let restriction = scan.restriction.clone();
            let future = std::pin::pin!(
                self.clone()
                    .execute_snapshot(SnapshotQuery::DeliveryReceipt(Box::new(scan)))
            );
            #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
            let response =
                crate::integration_evidence::client_dm_commit_evidence::guard_receipt_read(
                    restriction,
                    future,
                    || NativeLifecycleErrorV1::Interrupted,
                )
                .await?;
            #[cfg(not(feature = "native-linux-core-unlock-composition-evidence"))]
            let response = future.await?;
            scan = match response {
                Response::DeliveryReceipt(scan) => *scan,
                _ => return Err(NativeLifecycleErrorV1::Interrupted),
            };
            self.check_response()?;
            if scan.authenticated_receipt().is_some() {
                return Ok(scan);
            }
            // Cooperate between pages, without resetting the original deadline.
            tokio::task::yield_now().await;
        }
        Err(NativeLifecycleErrorV1::Interrupted)
    }
}

impl NativeLifecycleControllerV1 {
    /// Read a complete historical per-recipient receipt scan under one original
    /// invocation-time source, epoch and deadline. Page reads never renew idle
    /// activity. This grants no GUI output, aggregate delivery or live lease.
    /// The returned future does not borrow or keep the controller alive.
    /// # Errors
    /// Locked/stale custody, corrupt evidence, snapshot changes, cancellation,
    /// source/epoch loss or late buffered publication refuses the whole scan.
    pub fn read_delivery_receipt_v1(
        &self,
        scan: ClientDeliveryReceiptScanV1,
    ) -> impl std::future::Future<
        Output = Result<ClientDeliveryReceiptScanV1, NativeLifecycleErrorV1>,
    > + use<> {
        let read = CatalogueRead::new(self);
        async move { read?.execute_delivery_receipt(scan).await }
    }
}
