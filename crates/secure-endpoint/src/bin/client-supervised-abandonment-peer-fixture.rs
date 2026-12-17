//! Exact test-only initial Unlock and fresh abandonment transcript.
#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
#[allow(dead_code)] // Reuse the checked transcript helpers, not their other entry points.
#[path = "fixtures/client-abandonment-outcome-peer.rs"]
mod protocol;

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_lines)] // A single fixed protocol transcript, never a runtime provider.
fn run() -> Result<(), ()> {
    use protocol::{ack, idle, outcome, queue, reference, view};
    use std::time::{Duration, Instant};
    use wobbegong_secure_client_contract::{
        command::{CommandKindV1, ReferenceKindV1, UntrustedCommandV1},
        response::{ContactOperationPhaseV1, UntrustedViewV1, ViewKindV1},
    };
    use wobbegong_secure_client_session::{
        GuiPeerProgressV1, LinuxGuiPeerV1, ProtocolQueueResultV1, StoragePoolV1,
    };
    use zeroize::Zeroizing;
    let case = std::fs::read_to_string("/native-case").map_err(|_| ())?;
    if !matches!(
        case.as_str(),
        "native-unlock-abandonment"
            | "native-unlock-abandonment-cooldown"
            | "native-unlock-recovered-abandonment"
            | "native-unlock-recovered-abandonment-cooldown"
            | "native-unlock-recovered-abandonment-before-write"
            | "native-unlock-recovered-abandonment-after-write"
    ) {
        return Err(());
    }
    let end = Instant::now() + Duration::from_secs(100);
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
    std::fs::write("/native-peer-step", b"unlocked-acknowledged\n").map_err(|_| ())?;
    while std::fs::read("/prompt-release").map_err(|_| ())? != b"begin-abandonment\n" {
        idle(&mut peer, end, Duration::from_millis(1))?;
    }
    if !case.ends_with("-cooldown") {
        // The first actual debit precedes Unlock completion. No new operation
        // has been admitted while this original protected cooldown elapses.
        idle(&mut peer, end, Duration::from_secs(31))?;
    }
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
    let operation = Zeroizing::new(
        peer.with_peer_view(4, |view| {
            let UntrustedViewV1::ContactOperationList { entries, cursor } = view else {
                return None;
            };
            if entries.len() != 1 || cursor.is_some() {
                return None;
            }
            let entry = entries.get(0)?;
            (entry.phase == ContactOperationPhaseV1::Prepared).then(|| *entry.operation.opaque())
        })
        .map_err(|_| ())?
        .flatten()
        .ok_or(())?,
    );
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
    std::fs::write("/native-peer-step", b"abandonment-requested\n").map_err(|_| ())?;
    queue(
        &mut peer,
        end,
        6,
        UntrustedCommandV1::AbandonContactOperation {
            intent: reference(ReferenceKindV1::Intent, &intent)?,
        },
    )?;
    outcome(&mut peer, end, 6, &operation, &intent)?;
    std::fs::write("/native-peer-step", b"abandonment-complete\n").map_err(|_| ())?;
    // Hold the actual peer for the supervisor's explicit cancellation/cleanup.
    // The fixed full outcome transcript above is required before this marker.
    loop {
        idle(&mut peer, end, Duration::from_millis(1))?;
    }
}

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    #[cfg(target_os = "linux")]
    let code = match std::panic::catch_unwind(run) {
        Ok(Ok(())) => 0,
        _ => 71,
    };
    #[cfg(not(target_os = "linux"))]
    let code = 78;
    std::process::exit(code);
}
