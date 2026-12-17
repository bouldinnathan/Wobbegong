//! Private reuse of the checked FIFO owner with a non-GUI TLS profile.
use super::{
    ApplicationReadFenceV1, BorrowedFd, LinuxPipeDescriptorsV1, LinuxPipeOwnerV1,
    TlsChannelErrorV1, TlsLaneV1, TlsPeerMaterialV1, TlsQueueResultV1,
};
use crate::AuthenticationTlsPairV1;
use core::fmt;

/// Driven authentication transport over four uniquely owned nonblocking FIFOs.
///
/// Fresh TLS starts inside the unchanged five-second BOOTTIME pairing budget.
/// All queue, retained-input, write and callback fences of [`LinuxPipeOwnerV1`]
/// apply, with no conversion or configurable TLS profile. No credentials, PAM,
/// executable admission, original ceremony deadline or once-only result parser.
/// The enclosing process owner must check those before/after active calls and
/// after wakeups. Nothing progresses while this thread is unscheduled.
///
/// ```compile_fail,E0308
/// use wobbegong_secure_client_channel::{LinuxAuthenticationPipeOwnerV1, LinuxPipeOwnerV1};
/// fn no_gui_conversion(owner: LinuxAuthenticationPipeOwnerV1) -> LinuxPipeOwnerV1 { owner }
/// ```
pub struct LinuxAuthenticationPipeOwnerV1 {
    inner: LinuxPipeOwnerV1,
}
impl LinuxAuthenticationPipeOwnerV1 {
    /// Construct fresh broker-side transport without a listener or native access.
    /// # Errors
    /// Invalid material/context, FIFO/clock/SIGPIPE prerequisites or setup failure.
    pub fn broker(
        material: TlsPeerMaterialV1,
        attempt: [u8; 16],
        challenge: [u8; 32],
        context_sha256: [u8; 32],
        pipes: LinuxPipeDescriptorsV1,
    ) -> Result<Self, TlsChannelErrorV1> {
        LinuxPipeOwnerV1::new_with_tls(pipes, || {
            AuthenticationTlsPairV1::broker(material, attempt, challenge, context_sha256)
                .map(AuthenticationTlsPairV1::into_pipe_engine)
        })
        .map(|inner| Self { inner })
    }
    /// Construct fresh worker-side transport, retaining no external fd aliases.
    /// # Errors
    /// Same fail-closed setup and consumed-endpoint cleanup as [`Self::broker`].
    pub fn worker(
        material: TlsPeerMaterialV1,
        attempt: [u8; 16],
        challenge: [u8; 32],
        context_sha256: [u8; 32],
        pipes: LinuxPipeDescriptorsV1,
    ) -> Result<Self, TlsChannelErrorV1> {
        LinuxPipeOwnerV1::new_with_tls(pipes, || {
            AuthenticationTlsPairV1::worker(material, attempt, challenge, context_sha256)
                .map(AuthenticationTlsPairV1::into_pipe_engine)
        })
        .map(|inner| Self { inner })
    }
    /// Queue one bounded opaque control, not an authentication receipt.
    /// # Errors
    /// Invalid/expired/unpaired state closes; occupied ordinary slots backpressure.
    pub fn queue_control(&mut self, body: &[u8]) -> Result<TlsQueueResultV1, TlsChannelErrorV1> {
        self.inner.queue_control(body)
    }
    /// Queue one opaque control in the separate reserved slot; no trusted semantics.
    /// # Errors
    /// Occupied reserve or invalid/expired/unpaired state closes the whole owner.
    pub fn queue_reserved_control(
        &mut self,
        body: &[u8],
    ) -> Result<TlsQueueResultV1, TlsChannelErrorV1> {
        self.inner.queue_reserved_control(body)
    }
    /// Queue one bounded opaque data record independently of control.
    /// # Errors
    /// Invalid/expired/unpaired state closes; occupied data capacity backpressures.
    pub fn queue_data(&mut self, body: &[u8]) -> Result<TlsQueueResultV1, TlsChannelErrorV1> {
        self.inner.queue_data(body)
    }
    /// Drive one bounded nonblocking turn with control preceding data.
    /// # Errors
    /// Deadline, descriptor, EOF, TLS or clock loss permanently closes all ends.
    pub fn poll_once(&mut self) -> Result<bool, TlsChannelErrorV1> {
        self.inner.poll_once()
    }
    /// Drive and wait at most one second on the unchanged absolute deadlines.
    /// # Errors
    /// Fatal readiness/transport error or expiry permanently closes.
    pub fn wait_once(&mut self) -> Result<bool, TlsChannelErrorV1> {
        self.inner.wait_once()
    }
    /// Wait only on transport and borrowed outer wakeup; no active I/O or renewal.
    /// Revalidate the enclosing ceremony/process before doing further active work.
    /// # Errors
    /// Readiness/clock failure or existing transport expiry permanently closes.
    pub fn wait_for_activity_with_wakeup(
        &mut self,
        wakeup: BorrowedFd<'_>,
    ) -> Result<(), TlsChannelErrorV1> {
        self.inner.wait_for_activity_with_wakeup(wakeup)
    }
    /// Borrow opaque decrypted bytes within their original receive-age fence.
    /// Caller effects/copies are not erased or rolled back by this transport.
    /// # Errors
    /// Refusal/unwind, expired input or transport loss closes all owned state.
    pub fn with_application<R>(
        &mut self,
        lane: TlsLaneV1,
        callback: impl for<'a, 's> FnOnce(
            &'a [u8],
            &mut ApplicationReadFenceV1<'s>,
        ) -> Result<R, TlsChannelErrorV1>,
    ) -> Result<Option<R>, TlsChannelErrorV1> {
        self.inner.with_application(lane, callback)
    }
    /// Observe both lanes' current pairing, never human/operation admission.
    /// # Errors
    /// Expired or lost state refuses rather than returning stale success.
    pub fn is_paired(&mut self) -> Result<bool, TlsChannelErrorV1> {
        self.inner.is_paired()
    }
    /// Observe local output emptiness, not peer receipt or worker termination.
    /// # Errors
    /// Observed deadline or transport loss closes the pair.
    pub fn is_output_idle(&mut self, lane: TlsLaneV1) -> Result<bool, TlsChannelErrorV1> {
        self.inner.is_output_idle(lane)
    }
    /// Seal input and new queues after the enclosing authenticated terminal exchange.
    /// Retains original queue deadlines and the fixed bounded retirement interval.
    /// # Errors
    /// Unpaired, repeated, expired or otherwise invalid retirement entry closes.
    pub fn begin_output_retirement(&mut self) -> Result<(), TlsChannelErrorV1> {
        self.inner.begin_output_retirement()
    }
    /// Drive only previously queued output, never read or admit further input.
    /// A true result is local full writes, not peer consumption or child cleanup.
    /// # Errors
    /// Wrong mode, original expiry, failed write or descriptor/clock loss closes.
    pub fn poll_output_retirement(&mut self) -> Result<bool, TlsChannelErrorV1> {
        self.inner.poll_output_retirement()
    }
    /// Drop the pair; this neither kills/reaps a child nor generates a receipt.
    pub fn close(&mut self) {
        self.inner.close();
    }
    /// Local closure; an undriven expired owner may not have observed expiry yet.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }
}
impl fmt::Debug for LinuxAuthenticationPipeOwnerV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LinuxAuthenticationPipeOwnerV1([redacted])")
    }
}

#[cfg(all(test, feature = "tls-material-issuer-evidence"))]
#[path = "linux_authentication_tests.rs"]
mod tests;
