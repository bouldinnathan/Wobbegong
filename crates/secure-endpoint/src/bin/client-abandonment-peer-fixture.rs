//! Explicit protocol-only abandonment requester. No native, account or GUI grant.
#![forbid(unsafe_code)]
#[cfg(target_os = "linux")]
mod linux {
    use std::time::{Duration, Instant};
    use wobbegong_secure_client_contract::{
        command::{CommandKindV1, ReferenceKindV1, UntrustedCommandV1, UntrustedReferenceV1},
        response::{
            CompletionV1, ControlDispositionV1, EffectDispositionV1, UntrustedViewV1, ViewKindV1,
        },
    };
    use wobbegong_secure_client_session::{
        GuiCommandQueuedV1, GuiPeerProgressV1, LinuxGuiPeerV1, PeerRequestEventV1, PeerViewEventV1,
        ProtocolQueueResultV1, StoragePoolV1, TerminalRetirementV1, ViewControlResultV1,
    };
    use zeroize::Zeroizing;

    type Result<T> = std::result::Result<T, ()>;
    fn next(peer: &mut LinuxGuiPeerV1, end: Instant) -> Result<PeerRequestEventV1> {
        loop {
            if Instant::now() >= end {
                return Err(());
            }
            peer.poll_once().map_err(|_| ())?;
            if let Some(event) = peer.with_next_event(|event| event).map_err(|_| ())? {
                if matches!(
                    event,
                    PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
                        terminal: false,
                        ..
                    })
                ) {
                    continue;
                }
                return Ok(event);
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    fn queue(
        peer: &mut LinuxGuiPeerV1,
        end: Instant,
        number: u64,
        command: UntrustedCommandV1<'_>,
    ) -> Result<()> {
        let expected = command.kind();
        if peer.queue_command(command).map_err(|_| ())?
            != (GuiCommandQueuedV1::Queued {
                request_number: number,
            })
        {
            return Err(());
        }
        if !matches!(next(peer, end)?, PeerRequestEventV1::Accepted { request_number, command } if request_number == number && command == expected)
        {
            return Err(());
        }
        Ok(())
    }
    fn view(
        peer: &mut LinuxGuiPeerV1,
        end: Instant,
        number: u64,
        command: CommandKindV1,
        kind: ViewKindV1,
    ) -> Result<()> {
        let mut terminal = false;
        let mut ready = false;
        while !(terminal && ready) {
            match next(peer, end)? {
                PeerRequestEventV1::Terminal {
                    request_number,
                    command: actual,
                    completion: CompletionV1::Succeeded,
                    effect: EffectDispositionV1::NotApplicable,
                    refusal: None,
                } if request_number == number && actual == command && !terminal => terminal = true,
                PeerRequestEventV1::View(PeerViewEventV1::Ready {
                    request_number,
                    kind: actual,
                }) if request_number == number && actual == kind && !ready => ready = true,
                _ => return Err(()),
            }
        }
        if peer.consume_view(number).map_err(|_| ())? != ViewControlResultV1::Queued {
            return Err(());
        }
        if !matches!(next(peer, end)?, PeerRequestEventV1::View(PeerViewEventV1::Available { request_number, kind: actual }) if request_number == number && actual == kind)
        {
            return Err(());
        }
        Ok(())
    }
    fn ack(peer: &mut LinuxGuiPeerV1, end: Instant, number: u64) -> Result<()> {
        if peer.acknowledge_terminal(number).map_err(|_| ())? != TerminalRetirementV1::Queued {
            return Err(());
        }
        if !matches!(
            next(peer, end)?,
            PeerRequestEventV1::RetirementReceipt {
                disposition: ControlDispositionV1::Applied,
                ..
            }
        ) {
            return Err(());
        }
        Ok(())
    }
    fn reference(kind: ReferenceKindV1, name: &[u8; 16]) -> Result<UntrustedReferenceV1<'_>> {
        UntrustedReferenceV1::new(kind, name).map_err(|_| ())
    }
    #[allow(clippy::too_many_lines)] // One fixed, sequential test-only protocol transcript.
    pub(super) fn run() -> Result<()> {
        // This process starts before the core admits its bounded request. Keep
        // the fixture alive for that original ceiling and setup; the core's
        // request/native deadlines are independent and are never extended here.
        let end = Instant::now() + Duration::from_secs(40);
        let mut pool = StoragePoolV1::new().map_err(|_| ())?;
        let (mut peer, _desktop) =
            LinuxGuiPeerV1::from_inherited_trusted_desktop_bootstrap_with_renderer_startup(
                pool.attach().map_err(|_| ())?,
            )
            .map_err(|_| ())?;
        let mut reported = false;
        while peer.poll_once().map_err(|_| ())? != GuiPeerProgressV1::Encrypted {
            if !reported && peer.renderer_transport_ready().map_err(|_| ())? {
                if peer.report_renderer_setup().map_err(|_| ())? != ProtocolQueueResultV1::Queued {
                    return Err(());
                }
                reported = true;
            }
            if Instant::now() >= end {
                return Err(());
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        queue(&mut peer, end, 1, UntrustedCommandV1::ListProfiles)?;
        view(
            &mut peer,
            end,
            1,
            CommandKindV1::ListProfiles,
            ViewKindV1::ProfileList,
        )?;
        let name = Zeroizing::new(
            peer.with_peer_view(1, |view| {
                let UntrustedViewV1::ProfileList { entries } = view else {
                    return None;
                };
                Some(*entries.get(0)?.profile.opaque())
            })
            .map_err(|_| ())?
            .flatten()
            .ok_or(())?,
        );
        ack(&mut peer, end, 1)?;
        queue(
            &mut peer,
            end,
            2,
            UntrustedCommandV1::SelectProfile {
                profile: reference(ReferenceKindV1::Profile, &name)?,
            },
        )?;
        view(
            &mut peer,
            end,
            2,
            CommandKindV1::SelectProfile,
            ViewKindV1::Lifecycle,
        )?;
        ack(&mut peer, end, 2)?;
        queue(&mut peer, end, 3, UntrustedCommandV1::Unlock)?;
        view(
            &mut peer,
            end,
            3,
            CommandKindV1::Unlock,
            ViewKindV1::Lifecycle,
        )?;
        ack(&mut peer, end, 3)?;
        queue(
            &mut peer,
            end,
            4,
            UntrustedCommandV1::ListContactOperations { cursor: None },
        )?;
        view(
            &mut peer,
            end,
            4,
            CommandKindV1::ListContactOperations,
            ViewKindV1::ContactOperationList,
        )?;
        let operation = Zeroizing::new(peer.with_peer_view(4, |view| {
        let UntrustedViewV1::ContactOperationList { entries, .. } = view else { return None; };
        (0..entries.len()).find_map(|i| { let entry = entries.get(i)?;
            (entry.phase == wobbegong_secure_client_contract::response::ContactOperationPhaseV1::Prepared).then(|| *entry.operation.opaque()) })
    }).map_err(|_| ())?.flatten().ok_or(())?);
        ack(&mut peer, end, 4)?;
        queue(
            &mut peer,
            end,
            5,
            UntrustedCommandV1::PrepareContactAbandonment {
                operation: reference(ReferenceKindV1::ContactOperation, &operation)?,
            },
        )?;
        view(
            &mut peer,
            end,
            5,
            CommandKindV1::PrepareContactAbandonment,
            ViewKindV1::ContactAbandonmentPreview,
        )?;
        let intent = Zeroizing::new(
            peer.with_peer_view(5, |view| {
                let UntrustedViewV1::ContactAbandonmentPreview { intent, .. } = view else {
                    return None;
                };
                Some(*intent.opaque())
            })
            .map_err(|_| ())?
            .flatten()
            .ok_or(())?,
        );
        queue(
            &mut peer,
            end,
            6,
            UntrustedCommandV1::AbandonContactOperation {
                intent: reference(ReferenceKindV1::Intent, &intent)?,
            },
        )?;
        // Authentication alone cannot produce a successful operation terminal.
        let mut retirement_seen = false;
        loop {
            if Instant::now() >= end {
                return Err(());
            }
            peer.poll_once().map_err(|_| ())?;
            if let Some(event) = peer.with_next_event(|event| event).map_err(|_| ())? {
                if !retirement_seen
                    && matches!(
                        event,
                        PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
                            terminal: false,
                            ..
                        })
                    )
                {
                    retirement_seen = true;
                } else {
                    return Err(());
                }
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

#[cfg(target_os = "linux")]
fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    std::process::exit(
        if matches!(std::panic::catch_unwind(linux::run), Ok(Ok(()))) {
            0
        } else {
            71
        },
    );
}

#[cfg(not(target_os = "linux"))]
fn main() {
    std::process::exit(78);
}
