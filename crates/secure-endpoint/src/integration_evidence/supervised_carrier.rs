//! Trusted core-side adapter; no native key, source request or journal enters IPC.

use super::{TrustedCarrierCallV1, TrustedCarrierProxyV1};
use std::fmt::{Debug, Formatter};
use wobbegong_carrier_api::{
    CancelOutcome, CarrierError, CarrierReceipt, DurableOperationId, Reconciliation,
    SealedSubmission,
};
use wobbegong_carrier_host::{
    WorkerDeadlinesV1, WorkerReplyV1, WorkerRequestV1, WorkerRuntimeV1, WorkerStopObservationV1,
    WorkerSupervisorError, WorkerSupervisorV1,
};

/// Evidence-only native proxy owning one fixed, supervised encrypted IPC worker.
///
/// Keep this value outside every polled dispatch/start/cleanup future. Dropped
/// calls poison its IPC but retain the process owner for explicit `shutdown`.
/// Do not drop this owner on `CleanupPending`; drive its live runtime and retain
/// it for another observation. Whole-owner Drop remains best-effort termination,
/// not asynchronous cleanup, descendant quiescence or an abandoned-claim permit.
///
/// This implements the trusted native-session proxy seam. Lifecycle calls use
/// its separately managed wrapper; no GUI or production transport is enabled.
/// The fixed worker uses volatile `FileBundle` staging. No endpoint/content keys,
/// repository, journal, source request or raw worker getter is exposed.
pub struct SupervisedCarrierProxyV1 {
    worker: WorkerSupervisorV1,
}

impl Debug for SupervisedCarrierProxyV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("SupervisedCarrierProxyV1([REDACTED])")
    }
}

impl SupervisedCarrierProxyV1 {
    /// Spawns the independently authorized, staged Linux evidence runtime.
    /// Requires a live Tokio I/O/time driver and exclusive child-reaping ownership.
    /// No arbitrary executable/path/hash is admitted here; use the existing
    /// `WorkerRuntimeV1` own-build authorization and fixed namespace contract.
    /// # Errors
    /// Entropy, descriptors or process creation refuse. Keep the returned owner
    /// outside `start` so later startup failure cannot lose its cleanup handle.
    pub fn spawn(
        runtime: WorkerRuntimeV1,
        deadlines: WorkerDeadlinesV1,
    ) -> Result<Self, WorkerSupervisorError> {
        Ok(Self {
            worker: WorkerSupervisorV1::spawn(runtime, deadlines)?,
        })
    }

    /// Authenticates readiness without consuming the retained process owner.
    /// # Errors
    /// Startup failure, deadline or duplicate start is terminal. Observe cleanup;
    /// it does not authorize a journal completion or a replacement call.
    pub async fn start(&mut self) -> Result<(), WorkerSupervisorError> {
        self.worker.start().await
    }

    /// Poisons IPC and requests termination, never semantic carrier cancellation.
    pub fn abort(&mut self) {
        self.worker.abort();
    }

    /// Performs a bounded direct-child cleanup observation. Keep this owner if
    /// cleanup is pending. Neither result certifies descendants or clears a claim.
    pub async fn shutdown(&mut self) -> WorkerStopObservationV1 {
        self.worker.shutdown().await
    }

    /// Closes the fixed adapter and requires successful direct-child exit/output EOF.
    /// # Errors
    /// Failure is terminal; retain this owner and observe `shutdown`. This method
    /// provides no native journal completion or descendant-quiescence authority.
    pub async fn close(&mut self) -> Result<(), WorkerSupervisorError> {
        if matches!(
            self.worker.request(&WorkerRequestV1::Close).await,
            Ok(WorkerReplyV1::Closed)
        ) {
            Ok(())
        } else {
            self.worker.abort();
            Err(WorkerSupervisorError)
        }
    }

    /// Terminal IPC state, not invocation cessation or process quiescence.
    #[must_use]
    pub const fn is_terminal(&self) -> bool {
        self.worker.is_terminal()
    }

    /// Observed reaping of the owned direct child only, not descendant quiescence.
    #[must_use]
    pub const fn direct_child_reaped(&self) -> bool {
        self.worker.direct_child_reaped()
    }

    /// Fixed internal read-only export. Only an opaque operation ID goes to the
    /// worker; its returned five-field submission must exactly match retained
    /// endpoint-authenticated bytes. No handoff/journal receipt is synthesized.
    pub(super) async fn export_file_exact_v1(
        &mut self,
        expected: &SealedSubmission,
        now_ms: u64,
    ) -> TrustedCarrierCallV1<()> {
        let reply = self
            .worker
            .request(&WorkerRequestV1::FileExport {
                operation_ids: vec![expected.durable_operation_id()],
                now_ms,
            })
            .await;
        if let Some(result) = reply
            .as_ref()
            .ok()
            .and_then(|reply| file_exported(reply, expected))
        {
            TrustedCarrierCallV1::Completed(result)
        } else {
            self.worker.abort();
            TrustedCarrierCallV1::Unresolved
        }
    }

    /// One single-flight managed operation stages a candidate, then retrieves
    /// that exact inbound ID. Neither staging disposition authenticates it.
    pub(super) async fn import_file_exact_v1(
        &mut self,
        expected: &SealedSubmission,
        now_ms: u64,
    ) -> TrustedCarrierCallV1<()> {
        let imported = self
            .worker
            .request(&WorkerRequestV1::FileImport {
                candidates: vec![expected.clone()],
                now_ms,
            })
            .await;
        match imported.as_ref().ok().and_then(file_imported) {
            Some(Ok(())) => {}
            Some(Err(error)) => return TrustedCarrierCallV1::Completed(Err(error)),
            None => {
                self.worker.abort();
                return TrustedCarrierCallV1::Unresolved;
            }
        }
        #[cfg(test)]
        super::recovery_faults::checkpoint(super::recovery_faults::Point::FileImportStaged).await;
        let received = self
            .worker
            .request(&WorkerRequestV1::FileReceive {
                operation_ids: vec![expected.durable_operation_id()],
                now_ms,
            })
            .await;
        if let Some(result) = received
            .as_ref()
            .ok()
            .and_then(|reply| file_received(reply, expected))
        {
            TrustedCarrierCallV1::Completed(result)
        } else {
            self.worker.abort();
            TrustedCarrierCallV1::Unresolved
        }
    }

    #[cfg(all(test, feature = "native-linux-supervised-carrier-test-fixture"))]
    pub(super) fn test_reply_wait_observer(
        &self,
    ) -> wobbegong_carrier_host::WorkerReplyWaitObservationV1 {
        self.worker.test_reply_wait_observer()
    }

    #[cfg(all(test, feature = "native-linux-supervised-carrier-test-fixture"))]
    pub(super) fn test_ready_wait_observer(
        &self,
    ) -> wobbegong_carrier_host::WorkerReplyWaitObservationV1 {
        self.worker.test_ready_wait_observer()
    }

    async fn call<T>(
        &mut self,
        request: WorkerRequestV1,
        decode: fn(&WorkerReplyV1) -> Option<Result<T, CarrierError>>,
    ) -> TrustedCarrierCallV1<T> {
        let reply = self.worker.request(&request).await;
        if let Some(result) = reply.as_ref().ok().and_then(decode) {
            // Only a correlated authenticated response from the admitted fixed
            // engine reports that its local adapter invocation returned. This is
            // not a claim that all remote effects or arbitrary children stopped.
            TrustedCarrierCallV1::Completed(result)
        } else {
            self.worker.abort();
            // Even DirectChildReaped is insufficient to synthesize a completed
            // CarrierError::Ambiguous and permit a fresh reconciliation call.
            TrustedCarrierCallV1::Unresolved
        }
    }
}

fn file_exported(
    reply: &WorkerReplyV1,
    expected: &SealedSubmission,
) -> Option<Result<(), CarrierError>> {
    match reply {
        WorkerReplyV1::FileExported(items)
            if items.as_slice() == std::slice::from_ref(expected) =>
        {
            Some(Ok(()))
        }
        WorkerReplyV1::Failed(error) => Some(Err(*error)),
        _ => None,
    }
}

fn file_imported(reply: &WorkerReplyV1) -> Option<Result<(), CarrierError>> {
    match reply {
        // Both variants are volatile staging observations, never authentication.
        WorkerReplyV1::FileImported(items) if items.len() == 1 => Some(Ok(())),
        WorkerReplyV1::Failed(error) => Some(Err(*error)),
        _ => None,
    }
}

fn file_received(
    reply: &WorkerReplyV1,
    expected: &SealedSubmission,
) -> Option<Result<(), CarrierError>> {
    match reply {
        WorkerReplyV1::FileReceived(items)
            if items.as_slice() == std::slice::from_ref(expected) =>
        {
            Some(Ok(()))
        }
        WorkerReplyV1::Failed(error) => Some(Err(*error)),
        _ => None,
    }
}

fn submitted(reply: &WorkerReplyV1) -> Option<Result<CarrierReceipt, CarrierError>> {
    match reply {
        WorkerReplyV1::Submitted(value) => Some(Ok(*value)),
        WorkerReplyV1::Failed(error) => Some(Err(*error)),
        _ => None,
    }
}
fn cancelled(reply: &WorkerReplyV1) -> Option<Result<CancelOutcome, CarrierError>> {
    match reply {
        WorkerReplyV1::Cancelled(value) => Some(Ok(*value)),
        WorkerReplyV1::Failed(error) => Some(Err(*error)),
        _ => None,
    }
}
fn reconciled(reply: &WorkerReplyV1) -> Option<Result<Reconciliation, CarrierError>> {
    match reply {
        WorkerReplyV1::Reconciled(value) => Some(Ok(*value)),
        WorkerReplyV1::Failed(error) => Some(Err(*error)),
        _ => None,
    }
}

impl TrustedCarrierProxyV1 for SupervisedCarrierProxyV1 {
    async fn submit(
        &mut self,
        submission: &SealedSubmission,
        now_ms: u64,
    ) -> TrustedCarrierCallV1<CarrierReceipt> {
        self.call(
            WorkerRequestV1::Submit {
                submission: submission.clone(),
                now_ms,
            },
            submitted,
        )
        .await
    }

    async fn cancel(
        &mut self,
        operation: DurableOperationId,
    ) -> TrustedCarrierCallV1<CancelOutcome> {
        self.call(WorkerRequestV1::Cancel(operation), cancelled)
            .await
    }

    async fn reconcile(
        &mut self,
        operation: DurableOperationId,
        now_ms: u64,
    ) -> TrustedCarrierCallV1<Reconciliation> {
        self.call(
            WorkerRequestV1::Reconcile {
                operation_id: operation,
                now_ms,
            },
            reconciled,
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wobbegong_carrier_api::{CarrierEvidence, OpaqueReceiptId};

    #[test]
    fn file_export_and_import_require_exact_submission_not_only_the_operation_id() {
        use wobbegong_carrier_api::{ExactCiphertext, Expiry, Lane, OpaqueRouteHandle};
        use wobbegong_secure_wire::{CarrierEnvelopeV1, WireProfileId, encode_v1};
        let make = |op, route, expiry, payload| {
            let bytes = encode_v1(
                &CarrierEnvelopeV1::new(
                    WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
                    Lane::Standard,
                    expiry,
                    [route; 32],
                    vec![payload; 16],
                )
                .unwrap(),
            )
            .unwrap();
            SealedSubmission::new(
                DurableOperationId::from_opaque_bytes([op; 32]).unwrap(),
                OpaqueRouteHandle::from_opaque_bytes([route; 32]).unwrap(),
                Lane::Standard,
                Expiry::from_unix_ms_bucket(expiry).unwrap(),
                ExactCiphertext::from_canonical_bytes(bytes.as_bytes()).unwrap(),
            )
            .unwrap()
        };
        let expected = make(1, 2, 10_000, 3);
        assert_eq!(
            file_exported(
                &WorkerReplyV1::FileExported(vec![expected.clone()]),
                &expected
            ),
            Some(Ok(()))
        );
        assert_eq!(
            file_received(
                &WorkerReplyV1::FileReceived(vec![expected.clone()]),
                &expected
            ),
            Some(Ok(()))
        );
        for items in [
            vec![],
            vec![expected.clone(), expected.clone()],
            vec![make(9, 2, 10_000, 3)],
            vec![make(1, 9, 10_000, 3)],
            vec![make(1, 2, 11_000, 3)],
            vec![make(1, 2, 10_000, 9)],
        ] {
            assert!(
                file_exported(&WorkerReplyV1::FileExported(items.clone()), &expected).is_none()
            );
            assert!(file_received(&WorkerReplyV1::FileReceived(items), &expected).is_none());
        }
        assert!(file_exported(&WorkerReplyV1::Closed, &expected).is_none());
        assert!(file_received(&WorkerReplyV1::Closed, &expected).is_none());
        assert!(
            file_received(&WorkerReplyV1::Received(vec![expected.clone()]), &expected).is_none()
        );
        assert!(
            file_received(
                &WorkerReplyV1::FileExported(vec![expected.clone()]),
                &expected
            )
            .is_none()
        );
        assert!(
            file_exported(
                &WorkerReplyV1::FileReceived(vec![expected.clone()]),
                &expected
            )
            .is_none()
        );
        assert_eq!(
            file_exported(&WorkerReplyV1::Failed(CarrierError::Ambiguous), &expected),
            Some(Err(CarrierError::Ambiguous))
        );
        assert_eq!(
            file_received(&WorkerReplyV1::Failed(CarrierError::Ambiguous), &expected),
            Some(Err(CarrierError::Ambiguous))
        );
    }

    #[test]
    fn import_refuses_empty_dispositions_and_wrong_kind_and_preserves_errors() {
        assert!(file_imported(&WorkerReplyV1::FileImported(vec![])).is_none());
        assert!(file_imported(&WorkerReplyV1::Closed).is_none());
        assert!(file_imported(&WorkerReplyV1::FileReceived(vec![])).is_none());
        assert_eq!(
            file_imported(&WorkerReplyV1::Failed(CarrierError::Expired)),
            Some(Err(CarrierError::Expired))
        );
    }

    #[test]
    fn only_corresponding_reply_shapes_are_completed() {
        let receipt = CarrierReceipt::new(
            DurableOperationId::from_opaque_bytes([1; 32]).unwrap(),
            OpaqueReceiptId::from_opaque_bytes([2; 32]).unwrap(),
            CarrierEvidence::Accepted,
        );
        for reply in [
            WorkerReplyV1::Submitted(receipt),
            WorkerReplyV1::Cancelled(CancelOutcome::Cancelled),
            WorkerReplyV1::Reconciled(Reconciliation::Accepted(receipt)),
            WorkerReplyV1::Closed,
        ] {
            assert_eq!(
                submitted(&reply).is_some(),
                matches!(reply, WorkerReplyV1::Submitted(_))
            );
            assert_eq!(
                cancelled(&reply).is_some(),
                matches!(reply, WorkerReplyV1::Cancelled(_))
            );
            assert_eq!(
                reconciled(&reply).is_some(),
                matches!(reply, WorkerReplyV1::Reconciled(_))
            );
        }
    }

    #[test]
    fn authenticated_local_errors_remain_completed_possible_effect_results() {
        for error in [
            CarrierError::Ambiguous,
            CarrierError::Malformed,
            CarrierError::Expired,
            CarrierError::UnsupportedOperation,
            CarrierError::InvariantViolation,
        ] {
            assert_eq!(submitted(&WorkerReplyV1::Failed(error)), Some(Err(error)));
            assert_eq!(cancelled(&WorkerReplyV1::Failed(error)), Some(Err(error)));
            assert_eq!(reconciled(&WorkerReplyV1::Failed(error)), Some(Err(error)));
        }
    }
}
