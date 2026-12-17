//! Fixed diagnostic trace; no renderer-selected application command or payload.
use contract::{
    command::{CommandKindV1, UntrustedCommandV1},
    response::{
        CompletionV1, ControlDispositionV1, EffectDispositionV1, LifecycleStateV1, UntrustedViewV1,
        ViewKindV1,
    },
};
use session::{
    GuiCommandQueuedV1, GuiPeerProgressV1, LinuxGuiPeerV1, PeerRequestEventV1, PeerViewEventV1,
    TerminalRetirementV1, ViewControlResultV1,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Idle,
    Sent,
    Accepted,
    Terminal,
    Consume,
    Available,
    Read,
    Retire,
    Receipt,
}

struct Trace {
    phase: Phase,
    number: u64,
}
impl Trace {
    fn new() -> Self {
        Self {
            phase: Phase::Idle,
            number: 0,
        }
    }
    fn begin(&mut self, number: u64) -> Result<(), ()> {
        if self.phase != Phase::Idle || number == 0 {
            return Err(());
        }
        self.number = number;
        self.phase = Phase::Sent;
        Ok(())
    }
    fn event(&mut self, event: PeerRequestEventV1) -> Result<bool, ()> {
        let number = self.number;
        self.phase = match (self.phase, event) {
            (
                Phase::Sent,
                PeerRequestEventV1::Accepted {
                    request_number,
                    command: CommandKindV1::ExportDiagnostics,
                },
            ) if request_number == number => Phase::Accepted,
            (
                Phase::Accepted,
                PeerRequestEventV1::Terminal {
                    request_number,
                    command: CommandKindV1::ExportDiagnostics,
                    completion: CompletionV1::Succeeded,
                    effect: EffectDispositionV1::NotApplicable,
                    refusal: None,
                },
            ) if request_number == number => Phase::Terminal,
            (
                Phase::Terminal,
                PeerRequestEventV1::View(PeerViewEventV1::Ready {
                    request_number,
                    kind: ViewKindV1::RedactedDiagnostics,
                }),
            ) if request_number == number => Phase::Consume,
            (
                Phase::Available,
                PeerRequestEventV1::View(PeerViewEventV1::Available {
                    request_number,
                    kind: ViewKindV1::RedactedDiagnostics,
                }),
            ) if request_number == number => Phase::Read,
            (
                Phase::Receipt,
                PeerRequestEventV1::RetirementReceipt {
                    disposition: ControlDispositionV1::Applied,
                    ..
                },
            ) => {
                self.number = 0;
                Phase::Idle
            }
            _ => return Err(()),
        };
        Ok(self.phase == Phase::Idle)
    }
}

pub(super) struct Diagnostics {
    peer: LinuxGuiPeerV1,
    trace: Trace,
    encrypted: bool,
    complete: bool,
}
impl Diagnostics {
    pub(super) fn new(peer: LinuxGuiPeerV1) -> Self {
        Self {
            peer,
            trace: Trace::new(),
            encrypted: false,
            complete: false,
        }
    }
    pub(super) fn close(&mut self) {
        self.peer.close();
        self.trace = Trace::new();
        self.encrypted = false;
        self.complete = false;
    }
    pub(super) fn closed(&self) -> bool {
        self.peer.is_closed()
    }
    pub(super) fn connection_live(&self) -> bool {
        self.encrypted && !self.closed()
    }
    pub(super) fn can_request(&self) -> bool {
        !self.closed() && self.encrypted && self.trace.phase == Phase::Idle
    }
    pub(super) fn label(&self) -> &'static str {
        if self.closed() {
            "Connection closed. Native actions unavailable."
        } else if !self.encrypted {
            "Connecting to encrypted core channel…"
        } else if self.trace.phase != Phase::Idle {
            "Checking encrypted diagnostics…"
        } else if self.complete {
            "Encrypted diagnostics checked. Native actions unavailable."
        } else {
            "Encrypted core channel connected. Native actions unavailable."
        }
    }
    pub(super) fn request(&mut self) -> Result<(), ()> {
        if !self.can_request() {
            return Err(());
        }
        self.complete = false;
        match self
            .peer
            .queue_command(UntrustedCommandV1::ExportDiagnostics)
            .map_err(|_| ())?
        {
            GuiCommandQueuedV1::Queued { request_number } => self.trace.begin(request_number),
            GuiCommandQueuedV1::Backpressure => Ok(()),
        }
    }
    /// One cooperative protocol step and at most four buffered events, with no
    /// deliberate wait. Bootstrap key issuance/toolkit/OS work is not preemptible.
    pub(super) fn tick(&mut self) -> Result<(), ()> {
        if self.peer.poll_once().map_err(|_| ())? != GuiPeerProgressV1::Encrypted {
            return Ok(());
        }
        self.encrypted = true;
        for _ in 0..4 {
            self.controls()?;
            let Some(event) = self.peer.with_next_event(|event| event).map_err(|_| ())? else {
                break;
            };
            if self.trace.event(event)? {
                let counts = self.peer.counts().map_err(|_| ())?;
                if counts.requests != 0 || counts.pending != 0 || counts.retirement_receipts != 0 {
                    return Err(());
                }
                self.complete = true;
            }
        }
        self.controls()
    }
    fn controls(&mut self) -> Result<(), ()> {
        let number = self.trace.number;
        match self.trace.phase {
            Phase::Consume => match self.peer.consume_view(number).map_err(|_| ())? {
                ViewControlResultV1::Queued => self.trace.phase = Phase::Available,
                ViewControlResultV1::Backpressure => (),
                ViewControlResultV1::NoView => return Err(()),
            },
            Phase::Read => {
                // No identifier, text, counter, profile or raw view is copied into GTK.
                // This exact experiment requires the core to remain unavailable.
                let valid = self
                    .peer
                    .with_peer_view(number, |view| {
                        matches!(
                            view,
                            UntrustedViewV1::RedactedDiagnostics {
                                lifecycle: LifecycleStateV1::Unavailable,
                                ..
                            }
                        )
                    })
                    .map_err(|_| ())?;
                if valid != Some(true) {
                    return Err(());
                }
                self.trace.phase = Phase::Retire;
            }
            Phase::Retire => match self.peer.acknowledge_terminal(number).map_err(|_| ())? {
                TerminalRetirementV1::Queued => self.trace.phase = Phase::Receipt,
                TerminalRetirementV1::Backpressure => (),
                TerminalRetirementV1::NoTerminal => return Err(()),
            },
            _ => (),
        }
        Ok(())
    }
}
impl Drop for Diagnostics {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
#[path = "diagnostics_tests.rs"]
mod tests;
