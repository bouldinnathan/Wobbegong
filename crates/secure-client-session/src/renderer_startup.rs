//! Explicit encrypted startup suite, not a renderer or native authority provider.
use super::{
    LinuxPipeDescriptorsV1, LinuxProtocolOwnerV1, ProtocolErrorV1, ProtocolLaneV1,
    ProtocolQueueResultV1, ProtocolRoleV1, State, TlsChannelErrorV1, TlsLaneV1, TlsPeerMaterialV1,
    UntrustedProtocolHelloV1, Zeroizing,
};
use contract::renderer_startup::{
    RendererStartupKindV1 as Kind, UntrustedRendererProtocolHelloV1, UntrustedRendererStartupV1,
    decode_canonical_renderer_protocol_hello_v1, decode_canonical_renderer_startup_v1,
    encode_renderer_protocol_hello_into_v1, encode_renderer_startup_into_v1,
};

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum RendererStartup {
    AwaitingSetup,
    ReportQueued,
    ReportReceived,
    AcceptanceQueued,
    Accepted,
}
impl RendererStartup {
    pub(super) fn accepted(self) -> bool {
        self == Self::Accepted
    }
}

pub(super) fn encode_hello(
    hello: &UntrustedProtocolHelloV1<'_>,
    bytes: &mut [u8],
) -> Result<usize, ProtocolErrorV1> {
    let hello =
        UntrustedRendererProtocolHelloV1::new(hello.attachment(), hello.role(), hello.lane())
            .map_err(|_| ProtocolErrorV1)?;
    encode_renderer_protocol_hello_into_v1(&hello, bytes).map_err(|_| ProtocolErrorV1)
}
pub(super) fn check_hello(
    bytes: &[u8],
    attachment: &[u8; 16],
    role: ProtocolRoleV1,
    lane: ProtocolLaneV1,
) -> Result<(), TlsChannelErrorV1> {
    let hello =
        decode_canonical_renderer_protocol_hello_v1(bytes, 1024).map_err(|_| TlsChannelErrorV1)?;
    if hello.attachment() != attachment || hello.role() != role || hello.lane() != lane {
        return Err(TlsChannelErrorV1);
    }
    Ok(())
}

impl LinuxProtocolOwnerV1 {
    /// Adopt a fresh core transport with the explicitly selected renderer-startup suite.
    ///
    /// Both encrypted lanes must declare this separate suite. No legacy fallback
    /// exists. Its original five-second protocol deadline includes the one-use
    /// setup claim and acceptance write, not just TLS/hello completion. The outer
    /// launcher must retain its own original child/bootstrap/lifecycle deadline.
    /// This constructor does not establish those outer admission prerequisites.
    /// # Errors
    /// Same fail-closed descriptor/material/clock prerequisites as `core`.
    pub fn core_with_renderer_startup(
        material: TlsPeerMaterialV1,
        attachment: [u8; 16],
        pipes: LinuxPipeDescriptorsV1,
    ) -> Result<Self, ProtocolErrorV1> {
        Self::new_renderer(material, attachment, pipes, ProtocolRoleV1::Core)
    }

    /// Adopt the explicitly selected GUI side of the encrypted startup suite.
    ///
    /// Only transport readiness permits renderer setup; it never permits private
    /// output. The trusted renderer must check its actual surface before reporting.
    /// Application traffic remains unavailable until core acceptance is consumed.
    /// # Errors
    /// Same fail-closed prerequisites and original deadline as the core constructor.
    pub fn gui_with_renderer_startup(
        material: TlsPeerMaterialV1,
        attachment: [u8; 16],
        pipes: LinuxPipeDescriptorsV1,
    ) -> Result<Self, ProtocolErrorV1> {
        Self::new_renderer(material, attachment, pipes, ProtocolRoleV1::Gui)
    }

    fn new_renderer(
        material: TlsPeerMaterialV1,
        attachment: [u8; 16],
        pipes: LinuxPipeDescriptorsV1,
        role: ProtocolRoleV1,
    ) -> Result<Self, ProtocolErrorV1> {
        // `new` performs transport/clock checks but no protocol hello progress.
        // Select the distinct suite before the owner or any application API escapes.
        let mut owner = Self::new(material, attachment, pipes, role)?;
        owner.run(|state| {
            state.renderer = Some(RendererStartup::AwaitingSetup);
            Ok(())
        })?;
        Ok(owner)
    }

    /// Current TLS and both-lane renderer-suite completion, not application readiness.
    ///
    /// The original deadline remains armed. This permits only public renderer
    /// setup; it is not a compositor, human, private-output or native permission.
    /// # Errors
    /// Legacy mode, closed/expired or uncertain ownership closes the protocol.
    pub fn is_renderer_transport_ready(&mut self) -> Result<bool, ProtocolErrorV1> {
        self.run(|state| {
            state.renderer.ok_or(ProtocolErrorV1)?;
            Ok(state.ready)
        })
    }

    /// Queue the GUI's one-use setup claim on its own encrypted control lane.
    ///
    /// No attachment, identifier or payload is caller supplied. Queued is not
    /// acceptance: continue driving until `renderer_setup_accepted`. Call only
    /// after checking the actual owned renderer; this layer cannot inspect GTK.
    /// Backpressure/NotReady retain the original attempt and do not renew time.
    /// # Errors
    /// Wrong role/mode, duplicate report or ownership/deadline failure closes both lanes.
    pub fn report_renderer_setup(&mut self) -> Result<ProtocolQueueResultV1, ProtocolErrorV1> {
        self.run(|state| {
            state.expect_role(ProtocolRoleV1::Gui)?;
            if state.renderer != Some(RendererStartup::AwaitingSetup) {
                return Err(ProtocolErrorV1);
            }
            if !state.ready {
                return Ok(ProtocolQueueResultV1::NotReady);
            }
            let queued = state.queue_renderer(Kind::Report)?;
            if queued == ProtocolQueueResultV1::Queued {
                state.renderer = Some(RendererStartup::ReportQueued);
            }
            Ok(queued)
        })
    }

    /// Whether this core has a pending setup claim from its authenticated attachment.
    ///
    /// This is a checked observation, not transferable authority or proof about
    /// pixels/humans. It does not consume the claim or retire the startup clock.
    /// # Errors
    /// Wrong role/legacy mode or any ownership/deadline failure closes the protocol.
    pub fn renderer_setup_received(&mut self) -> Result<bool, ProtocolErrorV1> {
        self.run(|state| {
            state.expect_role(ProtocolRoleV1::Core)?;
            state.renderer.ok_or(ProtocolErrorV1)?;
            Ok(state.renderer == Some(RendererStartup::ReportReceived))
        })
    }

    /// Consume the pending claim and queue one core acceptance on the control lane.
    ///
    /// The enclosing supervised owner must perform current child/lifecycle checks
    /// around this call; they are not supplied by this lower-level protocol owner.
    /// Queued is not delivery. This protocol's clock completes only after the
    /// acceptance output drains under current checks. No native/private permit is issued.
    /// # Errors
    /// Wrong role/mode, duplicate acceptance or lost/expired state closes both lanes.
    pub fn accept_renderer_setup(&mut self) -> Result<ProtocolQueueResultV1, ProtocolErrorV1> {
        self.run(|state| {
            state.expect_role(ProtocolRoleV1::Core)?;
            match state.renderer {
                Some(RendererStartup::AwaitingSetup) => return Ok(ProtocolQueueResultV1::NotReady),
                Some(RendererStartup::ReportReceived) if state.ready => (),
                _ => return Err(ProtocolErrorV1),
            }
            let queued = state.queue_renderer(Kind::Accepted)?;
            if queued == ProtocolQueueResultV1::Queued {
                state.renderer = Some(RendererStartup::AcceptanceQueued);
            }
            Ok(queued)
        })
    }

    /// Checked local completion: core output drained, or GUI consumed acceptance.
    ///
    /// Neither side proves continued liveness of its peer or display. Keep driving
    /// the same owner and all enclosing supervision. This is not a native permit.
    /// # Errors
    /// Legacy mode or expired/closed/uncertain state closes both lanes.
    pub fn renderer_setup_accepted(&mut self) -> Result<bool, ProtocolErrorV1> {
        self.run(|state| Ok(state.renderer.ok_or(ProtocolErrorV1)?.accepted()))
    }
}

impl State {
    fn queue_renderer(&mut self, kind: Kind) -> Result<ProtocolQueueResultV1, ProtocolErrorV1> {
        let value =
            UntrustedRendererStartupV1::new(&self.attachment, kind).map_err(|_| ProtocolErrorV1)?;
        let mut bytes = Zeroizing::new([0; 128]);
        let used =
            encode_renderer_startup_into_v1(&value, &mut *bytes).map_err(|_| ProtocolErrorV1)?;
        self.queue(TlsLaneV1::Control, &bytes[..used], false)
    }

    pub(super) fn progress_renderer_startup(&mut self) -> Result<bool, ProtocolErrorV1> {
        let startup = self.renderer.ok_or(ProtocolErrorV1)?;
        if startup.accepted() {
            return Ok(false);
        }
        let mut progressed = false;
        if startup == RendererStartup::AcceptanceQueued {
            self.expect_role(ProtocolRoleV1::Core)?;
            if self
                .transport
                .is_output_idle(TlsLaneV1::Control)
                .map_err(|_| ProtocolErrorV1)?
            {
                self.clock.completed()?;
                self.renderer = Some(RendererStartup::Accepted);
                return Ok(true);
            }
        }
        let expected = match (self.role, startup) {
            (ProtocolRoleV1::Core, RendererStartup::AwaitingSetup) => Some(Kind::Report),
            (ProtocolRoleV1::Gui, RendererStartup::ReportQueued) => Some(Kind::Accepted),
            _ => None,
        };
        let attachment = &*self.attachment;
        let clock = &mut self.clock;
        let received = self
            .transport
            .with_application(TlsLaneV1::Control, |bytes, fence| {
                let value = decode_canonical_renderer_startup_v1(bytes, 1024)
                    .map_err(|_| TlsChannelErrorV1)?;
                if value.attachment() != attachment || Some(value.kind()) != expected {
                    return Err(TlsChannelErrorV1);
                }
                fence.check_current()?;
                clock.check().map_err(|_| TlsChannelErrorV1)
            })
            .map_err(|_| ProtocolErrorV1)?;
        if received.is_some() {
            self.renderer = Some(match expected {
                Some(Kind::Report) => RendererStartup::ReportReceived,
                Some(Kind::Accepted) => {
                    // A conforming core cannot consume the whole Report before
                    // this GUI has written it. Refuse premature acceptance from
                    // an authenticated but dishonest peer; it must not retire
                    // the original clock while local Report output is pending.
                    if !self
                        .transport
                        .is_output_idle(TlsLaneV1::Control)
                        .map_err(|_| ProtocolErrorV1)?
                    {
                        return Err(ProtocolErrorV1);
                    }
                    self.clock.completed()?;
                    RendererStartup::Accepted
                }
                None => return Err(ProtocolErrorV1),
            });
            progressed = true;
        }
        // Refuse data-lane application input observed while setup remains pending.
        // Once acceptance is consumed, ordinary lane order resumes unchanged.
        if !self.application_ready() {
            self.transport
                .with_application(TlsLaneV1::Data, |_, _| Err::<(), _>(TlsChannelErrorV1))
                .map_err(|_| ProtocolErrorV1)?;
        }
        Ok(progressed)
    }
}
