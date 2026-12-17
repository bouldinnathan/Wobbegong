//! Own-build encrypted renderer-startup peer fixture; never a GUI authority.
#![forbid(unsafe_code)]

#[cfg(all(
    target_os = "linux",
    feature = "linux-gui-peer-tests",
    feature = "linux-renderer-startup-evidence"
))]
#[expect(
    clippy::too_many_lines,
    reason = "Keep the fixed entry, TLS startup and exact diagnostic receipt sequence under one fixture deadline and peer owner"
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
        GuiCommandQueuedV1, LinuxGuiPeerV1, PeerRequestEventV1, PeerViewEventV1,
        ProtocolQueueResultV1, StoragePoolV1, TerminalRetirementV1, ViewControlResultV1,
    };

    let began = Instant::now();
    let live = || {
        (began.elapsed() < Duration::from_secs(12))
            .then_some(())
            .ok_or(())
    };
    // Fixed test-only entry delay separates the parent's original attachment
    // clock from this later GUI/protocol clock. Never copied into a launcher.
    std::thread::sleep(Duration::from_secs(1));
    let mut pool = StoragePoolV1::new().map_err(|_| ())?;
    let mut peer = LinuxGuiPeerV1::from_inherited_bootstrap_with_renderer_startup(
        pool.attach().map_err(|_| ())?,
    )
    .map_err(|_| ())?;
    // The fixed test rendezvous must not leave a stopped orphan if its owning
    // parent thread dies. Normal peer entry/polling still validates parentage.
    let parent = getppid().ok_or(())?;
    set_parent_process_death_signal(Some(Signal::KILL)).map_err(|_| ())?;
    if getppid() != Some(parent)
        || parent_process_death_signal().map_err(|_| ())? != Some(Signal::KILL)
    {
        return Err(());
    }
    while !peer.renderer_transport_ready().map_err(|_| ())? {
        live()?;
        std::thread::sleep(Duration::from_millis(1));
    }
    if peer.poll_once().map_err(|_| ())?
        != wobbegong_secure_client_session::GuiPeerProgressV1::Starting
    {
        return Err(());
    }
    peer.require_renderer_startup_mode().map_err(|_| ())?;
    if peer.report_renderer_setup().map_err(|_| ())? != ProtocolQueueResultV1::Queued {
        return Err(());
    }
    while peer.poll_once().map_err(|_| ())?
        != wobbegong_secure_client_session::GuiPeerProgressV1::Encrypted
    {
        live()?;
        std::thread::sleep(Duration::from_millis(1));
    }
    let next = |peer: &mut LinuxGuiPeerV1| -> Result<PeerRequestEventV1, ()> {
        loop {
            live()?;
            peer.poll_once().map_err(|_| ())?;
            if let Some(event) = peer.with_next_event(|event| event).map_err(|_| ())? {
                return Ok(event);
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
            completion: CompletionV1::Succeeded, effect: EffectDispositionV1::NotApplicable,
            refusal: None } if request_number == number)
        {
            return Err(());
        }
        if !matches!(next(&mut peer)?, PeerRequestEventV1::View(PeerViewEventV1::Ready {
            request_number, kind: ViewKindV1::RedactedDiagnostics }) if request_number == number)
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
                        lifecycle: LifecycleStateV1::Unavailable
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
            refusal: RefusalV1::Unavailable
        }
    ) {
        return Err(());
    }
    // Every encrypted assertion and retirement receipt precedes this stop,
    // while IPC is still live. Only the fixed test driver resumes this child.
    kill_process(getpid(), Signal::STOP).map_err(|_| ())?;
    peer.close();
    if !peer.is_closed() || peer.poll_once().is_ok() || peer.counts().is_ok() {
        return Err(());
    }
    // Hold channel EOF separately from process exit. Positive tests resume and
    // require actual exit zero; the negative control must still kill and reap.
    kill_process(getpid(), Signal::STOP).map_err(|_| ())?;
    Ok(())
}

fn main() {
    #[cfg(all(
        target_os = "linux",
        feature = "linux-gui-peer-tests",
        feature = "linux-renderer-startup-evidence"
    ))]
    std::process::exit(if run().is_ok() { 0 } else { 71 });
    #[cfg(not(all(
        target_os = "linux",
        feature = "linux-gui-peer-tests",
        feature = "linux-renderer-startup-evidence"
    )))]
    std::process::exit(78);
}
