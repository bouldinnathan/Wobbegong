//! Required-feature own-build renderer-side protocol fixture, not an actual GUI.
#![forbid(unsafe_code)]

#[cfg(all(target_os = "linux", feature = "linux-gui-peer-tests"))]
#[expect(
    clippy::too_many_lines,
    reason = "Keep the fixed fixture's only zero-exit path adjacent to every required protocol assertion"
)]
fn run() -> Result<(), ()> {
    use contract::{
        command::{CommandKindV1, UntrustedCommandV1},
        response::{
            CompletionV1, ControlDispositionV1, EffectDispositionV1, LifecycleStateV1, RefusalV1,
            UntrustedViewV1, ViewKindV1,
        },
    };
    use rustix::process::{
        Signal, getpid, getppid, kill_process, parent_process_death_signal,
        set_parent_process_death_signal,
    };
    use std::time::{Duration, Instant};
    use wobbegong_secure_client_session::{
        GuiCommandQueuedV1, GuiPeerProgressV1, LinuxGuiPeerV1, PeerRequestEventV1, PeerViewEventV1,
        StoragePoolV1, TerminalRetirementV1, ViewControlResultV1,
    };

    let began = Instant::now();
    let live = || -> Result<(), ()> {
        if began.elapsed() < Duration::from_secs(12) {
            Ok(())
        } else {
            Err(())
        }
    };
    let mut pool = StoragePoolV1::new().map_err(|_| ())?;
    let mut peer =
        LinuxGuiPeerV1::from_inherited_bootstrap(pool.attach().map_err(|_| ())?).map_err(|_| ())?;
    // Fixed test-only rendezvous below must not leave a stopped orphan if the
    // exact parent thread dies. Recheck parentage across arming; peer polling
    // still owns all normal parent/entry validation before either rendezvous.
    let parent = getppid().ok_or(())?;
    set_parent_process_death_signal(Some(Signal::KILL)).map_err(|_| ())?;
    if getppid() != Some(parent)
        || parent_process_death_signal().map_err(|_| ())? != Some(Signal::KILL)
    {
        return Err(());
    }
    while peer.poll_once().map_err(|_| ())? != GuiPeerProgressV1::Encrypted {
        live()?;
        std::thread::sleep(Duration::from_millis(1));
    }
    let next = |peer: &mut LinuxGuiPeerV1| -> Result<PeerRequestEventV1, ()> {
        loop {
            live()?;
            peer.poll_once().map_err(|_| ())?;
            if let Some(value) = peer.with_next_event(|event| event).map_err(|_| ())? {
                return Ok(value);
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    };
    for number in 1..=3 {
        if peer
            .queue_command(UntrustedCommandV1::ExportDiagnostics)
            .map_err(|_| ())?
            != (GuiCommandQueuedV1::Queued {
                request_number: number,
            })
        {
            return Err(());
        }
        if !matches!(next(&mut peer)?, PeerRequestEventV1::Accepted {
            request_number, command: CommandKindV1::ExportDiagnostics } if request_number == number)
        {
            return Err(());
        }
        if !matches!(next(&mut peer)?, PeerRequestEventV1::Terminal {
            request_number, command: CommandKindV1::ExportDiagnostics,
            completion: CompletionV1::Succeeded, effect: EffectDispositionV1::NotApplicable, refusal: None,
        } if request_number == number)
        {
            return Err(());
        }
        if !matches!(next(&mut peer)?, PeerRequestEventV1::View(PeerViewEventV1::Ready {
            request_number, kind: ViewKindV1::RedactedDiagnostics } ) if request_number == number)
        {
            return Err(());
        }
        if peer.consume_view(number).map_err(|_| ())? != ViewControlResultV1::Queued {
            return Err(());
        }
        if !matches!(next(&mut peer)?, PeerRequestEventV1::View(PeerViewEventV1::Available {
            request_number, kind: ViewKindV1::RedactedDiagnostics }) if request_number == number)
        {
            return Err(());
        }
        if peer
            .with_peer_view(number, |view| {
                matches!(
                    view,
                    UntrustedViewV1::RedactedDiagnostics {
                        profiles: 0,
                        pending: 1,
                        retained_requests: 1,
                        views: 1,
                        subscriptions: 0,
                        resource_references: 1,
                        lifecycle: LifecycleStateV1::Unavailable,
                    }
                )
            })
            .map_err(|_| ())?
            != Some(true)
        {
            return Err(());
        }
        if peer.acknowledge_terminal(number).map_err(|_| ())? != TerminalRetirementV1::Queued {
            return Err(());
        }
        if !matches!(
            next(&mut peer)?,
            PeerRequestEventV1::RetirementReceipt {
                disposition: ControlDispositionV1::Applied,
                ..
            }
        ) {
            return Err(());
        }
        if peer.counts().map_err(|_| ())?.requests != 0 {
            return Err(());
        }
    }
    if peer
        .queue_command(UntrustedCommandV1::Unlock)
        .map_err(|_| ())?
        != (GuiCommandQueuedV1::Queued { request_number: 4 })
    {
        return Err(());
    }
    if !matches!(
        next(&mut peer)?,
        PeerRequestEventV1::Rejected {
            request_number: 4,
            command: CommandKindV1::Unlock,
            refusal: RefusalV1::Unavailable,
        }
    ) {
        return Err(());
    }
    // This first stop follows every encrypted request/view/Unlock-refusal
    // assertion while IPC remains live. The test owner can now finish driving
    // protocol work before local closure; this is never a runtime permit.
    kill_process(getpid(), Signal::STOP).map_err(|_| ())?;
    peer.close();
    if !peer.is_closed()
        || peer.poll_once().is_ok()
        || peer.counts().is_ok()
        || peer
            .queue_command(UntrustedCommandV1::ExportDiagnostics)
            .is_ok()
        || peer.with_next_event(|_| ()).is_ok()
        || peer.consume_view(1).is_ok()
        || peer.release_view(1).is_ok()
        || peer.acknowledge_terminal(1).is_ok()
        || peer.with_peer_view(1, |_| ()).is_ok()
        || peer.consume_observation(1).is_ok()
        || peer.with_observation(1, |_| ()).is_ok()
        || peer.stop_observation(1).is_ok()
    {
        return Err(());
    }
    // Second entry cannot reclaim this process, even after all local state closes.
    if LinuxGuiPeerV1::from_inherited_bootstrap(pool.attach().map_err(|_| ())?).is_ok() {
        return Err(());
    }
    // A second distinct stop holds the exact closed-but-not-exited ordering.
    // Positive tests resume and require exit zero. The EOF control instead
    // requires the unchanged parent to refuse and kill/reap this live child.
    kill_process(getpid(), Signal::STOP).map_err(|_| ())?;
    Ok(())
}

fn main() {
    #[cfg(all(target_os = "linux", feature = "linux-gui-peer-tests"))]
    std::process::exit(if run().is_ok() { 0 } else { 71 });
    #[cfg(not(all(target_os = "linux", feature = "linux-gui-peer-tests")))]
    std::process::exit(78);
}
