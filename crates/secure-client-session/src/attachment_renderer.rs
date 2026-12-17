//! Explicit attachment-owned startup; native/source admission remains outside.
use super::{ClientAttachmentErrorV1, LinuxClientAttachmentV1, Phase, RendererStartup, Result};
use crate::ProtocolQueueResultV1;

impl LinuxClientAttachmentV1 {
    /// Check the actual post-startup child on the explicitly selected desktop.
    /// Requires this attachment's encrypted Report/Accepted exchange, not the
    /// legacy caller-completed startup mode. Path equality is not compositor
    /// attestation; the caller explicitly trusts the OS and desktop.
    /// # Errors
    /// Any incomplete startup, wrong desktop or child/storage loss closes this
    /// attachment and requests stop without claiming cleanup completion.
    pub fn check_unlock_desktop(&mut self, desktop: &crate::TrustedDesktopWaylandV1) -> Result<()> {
        let result = (|| {
            self.check()?;
            if self.renderer_startup != RendererStartup::PeerAccepted
                || !matches!(self.phase, Some(Phase::Core(_)))
            {
                return Err(ClientAttachmentErrorV1);
            }
            self.child
                .check_launch_desktop(desktop)
                .map_err(|_| ClientAttachmentErrorV1)?;
            self.check()
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Select the encrypted one-use renderer suite before any bootstrap progress.
    ///
    /// Retains the SAME original attachment clock through report, checked
    /// acceptance output drainage and core construction. It cannot be combined
    /// with the legacy caller-reported deferral, and never falls back to it.
    /// The supervisor must retain this exact child and check its native source.
    /// # Errors
    /// Duplicate, legacy-deferred, progressed or uncertain state requests stop;
    /// this owner retains its child for checked cleanup.
    pub fn require_peer_renderer_startup(&mut self) -> Result<()> {
        let result = (|| {
            self.check()?;
            if self.renderer_startup != RendererStartup::Automatic
                || !matches!(self.phase, Some(Phase::New))
            {
                return Err(ClientAttachmentErrorV1);
            }
            self.renderer_startup = RendererStartup::PeerPending;
            self.check()
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Drive bounded startup and observe a report from this attachment's peer.
    ///
    /// No core/application command runs before accepted startup. This is a peer
    /// claim only, not proof of mapping, native source, private pixels or a human.
    /// Call only within the same supervisor's current source/child fences.
    /// # Errors
    /// Wrong mode, child/storage/transport loss or original expiry requests stop.
    pub fn peer_renderer_setup_received(&mut self) -> Result<bool> {
        let result = (|| {
            self.check()?;
            if !matches!(
                self.renderer_startup,
                RendererStartup::PeerPending | RendererStartup::PeerAccepted
            ) {
                return Err(ClientAttachmentErrorV1);
            }
            // This observer must not incidentally run post-startup application
            // work: the enclosing driver has its normal, separately fenced poll.
            if self.renderer_startup == RendererStartup::PeerAccepted {
                return Ok(false);
            }
            self.advance()?;
            let received = if let Some(Phase::Protocol(protocol)) = &mut self.phase {
                protocol
                    .renderer_setup_received()
                    .map_err(|_| ClientAttachmentErrorV1)?
            } else {
                false
            };
            self.check()?;
            Ok(received)
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Accept only this pending authenticated peer's startup claim, once.
    ///
    /// The supervisor must check current native-source/child ownership around
    /// this call. No caller identity, report byte or substitute completion flag
    /// is accepted. Queued is NOT completion: the normal poll must drain output
    /// and construct the core before reporting Encrypted. The original clock
    /// stays armed throughout. No GTK or fresh-human authority is established.
    /// # Errors
    /// Wrong mode, duplicate acceptance, loss or original expiry requests stop;
    /// checked cleanup stays owned even when queueing fails.
    pub fn accept_peer_renderer_setup(&mut self) -> Result<ProtocolQueueResultV1> {
        let result = (|| {
            self.check()?;
            if self.renderer_startup != RendererStartup::PeerPending {
                return Err(ClientAttachmentErrorV1);
            }
            self.advance()?;
            let queued = match &mut self.phase {
                Some(Phase::Protocol(protocol)) => protocol
                    .accept_renderer_setup()
                    .map_err(|_| ClientAttachmentErrorV1)?,
                Some(Phase::New | Phase::Offer(_) | Phase::Reply(_)) => {
                    ProtocolQueueResultV1::NotReady
                }
                _ => return Err(ClientAttachmentErrorV1),
            };
            if queued == ProtocolQueueResultV1::Queued {
                self.renderer_startup = RendererStartup::PeerAccepted;
            }
            self.check()?;
            Ok(queued)
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }
}
