//! Checked GUI-side adapter; actual surface/lifecycle authority stays outside.
use super::{GuiPeerErrorV1, LinuxGuiPeerV1, Phase, Result};
use crate::{AttachmentStorageV1, ProtocolQueueResultV1, TrustedDesktopWaylandV1};

impl LinuxGuiPeerV1 {
    /// Claim the fixed empty-environment entry with the explicit renderer suite.
    ///
    /// Call only in the dedicated peer before threads/toolkit initialization.
    /// The same once-only entry, parent, descriptor and original clock checks
    /// apply. The peer must report its own renderer setup; this call is not GTK.
    /// # Errors
    /// Any claim or mode-selection failure is terminal; never retry/downgrade.
    pub fn from_inherited_bootstrap_with_renderer_startup(
        storage: AttachmentStorageV1,
    ) -> Result<Self> {
        let mut peer = Self::from_inherited_bootstrap(storage)?;
        peer.select_renderer_startup()?;
        Ok(peer)
    }

    /// Claim explicit trusted-desktop entry and select encrypted renderer startup.
    ///
    /// Only the validated absolute `WAYLAND_DISPLAY` is permitted. The returned
    /// name is still a trusted desktop assumption, not compositor authentication.
    /// No alternate socket, inherited descriptor, credential or human is admitted.
    /// # Errors
    /// Same terminal entry/profile/parent/deadline checks; no fallback.
    pub fn from_inherited_trusted_desktop_bootstrap_with_renderer_startup(
        storage: AttachmentStorageV1,
    ) -> Result<(Self, TrustedDesktopWaylandV1)> {
        let (mut peer, desktop) = Self::from_inherited_trusted_desktop_bootstrap(storage)?;
        peer.select_renderer_startup()?;
        Ok((peer, desktop))
    }

    fn select_renderer_startup(&mut self) -> Result<()> {
        self.run(|peer| {
            if peer.renderer_startup || !matches!(peer.phase, Some(Phase::Offer)) {
                return Err(GuiPeerErrorV1);
            }
            peer.renderer_startup = true;
            Ok(())
        })
    }

    /// Require the explicit, still-unreported mode before a renderer takes ownership.
    ///
    /// Transport/bootstrap progress is allowed; an already queued report or
    /// application-ready peer is not. The renderer must own this peer exclusively
    /// through its actual surface check and report, never adopt a cached report.
    /// # Errors
    /// Legacy, already-reported, application-ready or uncertain state closes.
    pub fn require_renderer_startup_mode(&mut self) -> Result<()> {
        self.run(|peer| {
            if peer.renderer_startup
                && !peer.renderer_reported
                && !matches!(peer.phase, Some(Phase::Ready(_)))
            {
                Ok(())
            } else {
                Err(GuiPeerErrorV1)
            }
        })
    }

    /// Drive bootstrap/startup and check both encrypted suite lanes.
    ///
    /// True permits public renderer setup, not application commands. The same
    /// outer original deadline remains armed until accepted request-owner creation.
    /// Once application-ready, checked request counts also perform bounded
    /// protocol progress; this is not an I/O-free readiness peek.
    /// # Errors
    /// Wrong mode, parent/storage/transport loss or original expiry closes.
    pub fn renderer_transport_ready(&mut self) -> Result<bool> {
        self.run(|peer| {
            if !peer.renderer_startup {
                return Err(GuiPeerErrorV1);
            }
            if matches!(peer.phase, Some(Phase::Ready(_))) {
                peer.client()?.counts().map_err(|_| GuiPeerErrorV1)?;
                return Ok(true);
            }
            peer.advance()?;
            match &mut peer.phase {
                Some(Phase::Protocol(protocol)) => protocol
                    .is_renderer_transport_ready()
                    .map_err(|_| GuiPeerErrorV1),
                Some(Phase::Ready(client)) => {
                    client.counts().map_err(|_| GuiPeerErrorV1)?;
                    Ok(true)
                }
                Some(Phase::Offer | Phase::Reply(_)) => Ok(false),
                None => Err(GuiPeerErrorV1),
            }
        })
    }

    /// Report this peer's renderer setup once, after checking its actual surface.
    ///
    /// Queued is not acceptance. Continue polling the same peer until Encrypted;
    /// commands/views stay unavailable beforehand. No caller scope/payload or
    /// application sequence number enters this exchange. Backpressure retains
    /// the original attempt; no deadline is extended.
    /// # Errors
    /// Wrong mode, duplicate/progressed report or loss closes the peer.
    pub fn report_renderer_setup(&mut self) -> Result<ProtocolQueueResultV1> {
        self.run(|peer| {
            if !peer.renderer_startup || peer.renderer_reported {
                return Err(GuiPeerErrorV1);
            }
            let queued = match &mut peer.phase {
                Some(Phase::Protocol(protocol)) => {
                    protocol.report_renderer_setup().map_err(|_| GuiPeerErrorV1)
                }
                Some(Phase::Offer | Phase::Reply(_)) => Ok(ProtocolQueueResultV1::NotReady),
                _ => Err(GuiPeerErrorV1),
            }?;
            if queued == ProtocolQueueResultV1::Queued {
                peer.renderer_reported = true;
            }
            Ok(queued)
        })
    }
}
