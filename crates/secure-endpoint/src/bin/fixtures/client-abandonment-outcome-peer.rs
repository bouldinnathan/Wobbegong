//! Shared exact test-only transcript; no application provider or production entry.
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
pub(super) fn queue(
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
pub(super) fn view(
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
pub(super) fn ack(peer: &mut LinuxGuiPeerV1, end: Instant, number: u64) -> Result<()> {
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
pub(super) fn reference(
    kind: ReferenceKindV1,
    name: &[u8; 16],
) -> Result<UntrustedReferenceV1<'_>> {
    UntrustedReferenceV1::new(kind, name).map_err(|_| ())
}
fn exact(peer: &mut LinuxGuiPeerV1, end: Instant) -> Result<PeerRequestEventV1> {
    loop {
        if Instant::now() >= end {
            return Err(());
        }
        peer.poll_once().map_err(|_| ())?;
        if let Some(event) = peer.with_next_event(|event| event).map_err(|_| ())? {
            return Ok(event);
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}
fn release(
    peer: &mut LinuxGuiPeerV1,
    end: Instant,
    kind: ReferenceKindV1,
    name: &[u8; 16],
    expected: ControlDispositionV1,
) -> Result<()> {
    if peer
        .release_resource(&reference(kind, name)?)
        .map_err(|_| ())?
        != ProtocolQueueResultV1::Queued
    {
        return Err(());
    }
    let mut receipt = false;
    let mut invalidation = expected != ControlDispositionV1::Applied;
    while !receipt || !invalidation {
        match exact(peer, end)? {
            PeerRequestEventV1::ResourceReleaseReceipt { disposition, .. }
                if !receipt && disposition == expected =>
            {
                receipt = true;
            }
            PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
                terminal: false, ..
            }) if !invalidation => invalidation = true,
            _ => return Err(()),
        }
    }
    Ok(())
}
#[allow(clippy::too_many_lines)] // Exact final transcript; every record is required.
pub(super) fn outcome(
    peer: &mut LinuxGuiPeerV1,
    end: Instant,
    number: u64,
    old_operation: &[u8; 16],
    intent: &[u8; 16],
) -> Result<()> {
    if !matches!(
        exact(peer, end)?,
        PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
            terminal: false,
            ..
        })
    ) {
        return Err(());
    }
    if !matches!(
        exact(peer, end)?,
        PeerRequestEventV1::Terminal {
            request_number,
            command: CommandKindV1::AbandonContactOperation,
            completion: CompletionV1::Succeeded,
            effect: EffectDispositionV1::Committed,
            refusal: None,
        } if request_number == number
    ) {
        return Err(());
    }
    if !matches!(
        exact(peer, end)?,
        PeerRequestEventV1::View(PeerViewEventV1::Ready {
            request_number,
            kind: ViewKindV1::ContactAbandonmentOutcome,
        }) if request_number == number
    ) {
        return Err(());
    }
    if peer.consume_view(number).map_err(|_| ())? != ViewControlResultV1::Queued {
        return Err(());
    }
    if !matches!(
        exact(peer, end)?,
        PeerRequestEventV1::View(PeerViewEventV1::Available {
            request_number,
            kind: ViewKindV1::ContactAbandonmentOutcome,
        }) if request_number == number
    ) {
        return Err(());
    }
    let name = Zeroizing::new(
        peer.with_peer_view(number, |view| {
            let UntrustedViewV1::ContactAbandonmentOutcome { operation } = view else {
                return None;
            };
            (operation.kind() == ReferenceKindV1::ContactOperation
                && operation.opaque() != old_operation
                && operation.opaque() != intent)
                .then(|| *operation.opaque())
        })
        .map_err(|_| ())?
        .flatten()
        .ok_or(())?,
    );
    release(
        peer,
        end,
        ReferenceKindV1::ContactOperation,
        old_operation,
        ControlDispositionV1::NoCurrentTarget,
    )?;
    release(
        peer,
        end,
        ReferenceKindV1::Intent,
        intent,
        ControlDispositionV1::NoCurrentTarget,
    )?;
    ack(peer, end, number)?;
    release(
        peer,
        end,
        ReferenceKindV1::ContactOperation,
        &name,
        ControlDispositionV1::Applied,
    )?;
    release(
        peer,
        end,
        ReferenceKindV1::ContactOperation,
        &name,
        ControlDispositionV1::NoCurrentTarget,
    )?;
    ack(peer, end, number - 1)?;
    Ok(())
}
fn operation(peer: &mut LinuxGuiPeerV1, end: Instant, first: u64) -> Result<()> {
    queue(
        peer,
        end,
        first,
        UntrustedCommandV1::ListContactOperations { cursor: None },
    )?;
    view(
        peer,
        end,
        first,
        CommandKindV1::ListContactOperations,
        ViewKindV1::ContactOperationList,
    )?;
    let operation = Zeroizing::new(peer.with_peer_view(first, |view| {
    let UntrustedViewV1::ContactOperationList { entries, .. } = view else { return None; };
    (0..entries.len()).find_map(|i| { let entry = entries.get(i)?;
        (entry.phase == wobbegong_secure_client_contract::response::ContactOperationPhaseV1::Prepared).then(|| *entry.operation.opaque()) })
}).map_err(|_| ())?.flatten().ok_or(())?);
    ack(peer, end, first)?;
    queue(
        peer,
        end,
        first + 1,
        UntrustedCommandV1::PrepareContactAbandonment {
            operation: reference(ReferenceKindV1::ContactOperation, &operation)?,
        },
    )?;
    view(
        peer,
        end,
        first + 1,
        CommandKindV1::PrepareContactAbandonment,
        ViewKindV1::ContactAbandonmentPreview,
    )?;
    let intent = Zeroizing::new(
        peer.with_peer_view(first + 1, |view| {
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
        peer,
        end,
        first + 2,
        UntrustedCommandV1::AbandonContactOperation {
            intent: reference(ReferenceKindV1::Intent, &intent)?,
        },
    )?;
    outcome(peer, end, first + 2, &operation, &intent)?;
    Ok(())
}
pub(super) fn idle(peer: &mut LinuxGuiPeerV1, end: Instant, duration: Duration) -> Result<()> {
    let until = Instant::now() + duration;
    while Instant::now() < until {
        if Instant::now() >= end {
            return Err(());
        }
        peer.poll_once().map_err(|_| ())?;
        if peer
            .with_next_event(|event| event)
            .map_err(|_| ())?
            .is_some()
        {
            return Err(());
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    Ok(())
}
#[allow(clippy::too_many_lines)] // One fixed, sequential test-only protocol transcript.
pub(super) fn run(repeat: bool) -> Result<(LinuxGuiPeerV1, StoragePoolV1)> {
    // This process starts before the core admits its bounded request. Keep
    // the fixture alive for that original ceiling and setup; the core's
    // request/native deadlines are independent and are never extended here.
    let end = Instant::now() + Duration::from_secs(if repeat { 100 } else { 40 });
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
    operation(&mut peer, end, 4)?;
    if repeat {
        // The first real debit precedes its complete transcript. Keep the same
        // peer alive while the protected counter's unmodified cooldown elapses.
        idle(&mut peer, end, Duration::from_secs(31))?;
        operation(&mut peer, end, 7)?;
        // Leave the same live child available for the parent's consuming finish.
        idle(&mut peer, end, Duration::from_secs(2))?;
    }
    // Keep transport and storage owned until the process commits exit zero.
    // Dropping them on return would expose EOF while the direct child is
    // still running, before its parent can observe the successful exit.
    Ok((peer, pool))
}
