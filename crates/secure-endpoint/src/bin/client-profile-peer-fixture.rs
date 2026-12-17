//! Fixed own-build profile client fixture; never a native authority or GUI.
#![forbid(unsafe_code)]

#[cfg(all(
    target_os = "linux",
    feature = "native-linux-core-profile-attachment-tests"
))]
mod fixture {
    #[cfg(all(
        feature = "native-linux-core-unlock-composition-evidence",
        feature = "native-linux-core-credential-composition-tests"
    ))]
    mod content {
        include!("fixtures/client-content-peer.rs");
    }
    use std::time::{Duration, Instant};
    use wobbegong_secure_client_contract::{
        command::{CommandKindV1, ReferenceKindV1, UntrustedCommandV1, UntrustedReferenceV1},
        response::{
            CleanupStateV1, CompletionV1, ControlDispositionV1, EffectDispositionV1,
            LifecycleStateV1, RefusalV1, UntrustedViewV1, ViewKindV1,
        },
    };
    use wobbegong_secure_client_session::{
        GuiCommandQueuedV1, GuiPeerProgressV1, LinuxGuiPeerV1, PeerRequestEventV1, PeerViewEventV1,
        StoragePoolV1, TerminalRetirementV1, ViewControlResultV1,
    };

    fn next(peer: &mut LinuxGuiPeerV1, began: Instant) -> Result<PeerRequestEventV1, ()> {
        loop {
            if began.elapsed() >= Duration::from_secs(25) {
                return Err(());
            }
            peer.poll_once().map_err(|_| ())?;
            if let Some(event) = peer.with_next_event(|event| event).map_err(|_| ())? {
                return Ok(event);
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn acknowledge(peer: &mut LinuxGuiPeerV1, began: Instant, number: u64) -> Result<(), ()> {
        if peer.acknowledge_terminal(number).map_err(|_| ())? != TerminalRetirementV1::Queued {
            return Err(());
        }
        if !matches!(
            next(peer, began)?,
            PeerRequestEventV1::RetirementReceipt {
                disposition: ControlDispositionV1::Applied,
                ..
            }
        ) {
            return Err(());
        }
        Ok(())
    }

    fn list(peer: &mut LinuxGuiPeerV1, began: Instant, number: u64) -> Result<[[u8; 16]; 2], ()> {
        if peer
            .queue_command(UntrustedCommandV1::ListProfiles)
            .map_err(|_| ())?
            != (GuiCommandQueuedV1::Queued {
                request_number: number,
            })
        {
            return Err(());
        }
        if !matches!(next(peer, began)?, PeerRequestEventV1::Accepted {
            request_number, command: CommandKindV1::ListProfiles } if request_number == number)
        {
            return Err(());
        }
        if !matches!(next(peer, began)?, PeerRequestEventV1::Terminal {
            request_number, command: CommandKindV1::ListProfiles,
            completion: CompletionV1::Succeeded, effect: EffectDispositionV1::NotApplicable,
            refusal: None,
        } if request_number == number)
        {
            return Err(());
        }
        if !matches!(next(peer, began)?, PeerRequestEventV1::View(PeerViewEventV1::Ready {
            request_number, kind: ViewKindV1::ProfileList,
        }) if request_number == number)
        {
            return Err(());
        }
        if peer.consume_view(number).map_err(|_| ())? != ViewControlResultV1::Queued {
            return Err(());
        }
        if !matches!(next(peer, began)?, PeerRequestEventV1::View(PeerViewEventV1::Available {
            request_number, kind: ViewKindV1::ProfileList,
        }) if request_number == number)
        {
            return Err(());
        }
        let names = peer
            .with_peer_view(number, |view| {
                let UntrustedViewV1::ProfileList { entries } = view else {
                    return None;
                };
                if entries.len() != 2 {
                    return None;
                }
                let first = entries.get(0)?;
                let second = entries.get(1)?;
                if first.ordinal != 1 || second.ordinal != 2 {
                    return None;
                }
                Some([*first.profile.opaque(), *second.profile.opaque()])
            })
            .map_err(|_| ())?
            .flatten()
            .ok_or(())?;
        if names[0] == names[1] {
            return Err(());
        }
        acknowledge(peer, began, number)?;
        Ok(names)
    }

    fn select(
        peer: &mut LinuxGuiPeerV1,
        began: Instant,
        number: u64,
        name: &[u8; 16],
    ) -> Result<(), ()> {
        let profile = UntrustedReferenceV1::new(ReferenceKindV1::Profile, name).map_err(|_| ())?;
        if peer
            .queue_command(UntrustedCommandV1::SelectProfile { profile })
            .map_err(|_| ())?
            != (GuiCommandQueuedV1::Queued {
                request_number: number,
            })
        {
            return Err(());
        }
        loop {
            match next(peer, began)? {
                PeerRequestEventV1::Accepted {
                    request_number,
                    command: CommandKindV1::SelectProfile,
                } if request_number == number => break,
                // Control and data are independently ordered. A prior view's
                // invalidation can arrive ahead of the data-channel Accepted.
                PeerRequestEventV1::View(PeerViewEventV1::Invalidated { .. }) => (),
                _ => return Err(()),
            }
        }
        let mut terminal = false;
        let mut ready = false;
        while !(terminal && ready) {
            match next(peer, began)? {
                PeerRequestEventV1::View(PeerViewEventV1::Invalidated { .. }) => {}
                PeerRequestEventV1::Terminal {
                    request_number,
                    command: CommandKindV1::SelectProfile,
                    completion: CompletionV1::Succeeded,
                    effect: EffectDispositionV1::NotApplicable,
                    refusal: None,
                } if request_number == number => terminal = true,
                PeerRequestEventV1::View(PeerViewEventV1::Ready {
                    request_number,
                    kind: ViewKindV1::Lifecycle,
                }) if request_number == number => ready = true,
                _ => return Err(()),
            }
        }
        if peer.consume_view(number).map_err(|_| ())? != ViewControlResultV1::Queued {
            return Err(());
        }
        if !matches!(next(peer, began)?, PeerRequestEventV1::View(PeerViewEventV1::Available {
            request_number, kind: ViewKindV1::Lifecycle,
        }) if request_number == number)
        {
            return Err(());
        }
        if peer
            .with_peer_view(number, |view| {
                matches!(
                    view,
                    UntrustedViewV1::Lifecycle {
                        state: LifecycleStateV1::Locked
                    }
                )
            })
            .map_err(|_| ())?
            != Some(true)
        {
            return Err(());
        }
        acknowledge(peer, began, number)
    }

    fn rejected(
        peer: &mut LinuxGuiPeerV1,
        began: Instant,
        number: u64,
        command: UntrustedCommandV1<'_>,
        kind: CommandKindV1,
    ) -> Result<(), ()> {
        if peer.queue_command(command).map_err(|_| ())?
            != (GuiCommandQueuedV1::Queued {
                request_number: number,
            })
        {
            return Err(());
        }
        if !matches!(next(peer, began)?, PeerRequestEventV1::Rejected {
            request_number, command, refusal: RefusalV1::Unavailable,
        } if request_number == number && command == kind)
        {
            return Err(());
        }
        Ok(())
    }

    fn detach(peer: &mut LinuxGuiPeerV1, began: Instant, number: u64) -> Result<(), ()> {
        if peer
            .queue_command(UntrustedCommandV1::Detach)
            .map_err(|_| ())?
            != (GuiCommandQueuedV1::Queued {
                request_number: number,
            })
        {
            return Err(());
        }
        let mut invalidated = false;
        let mut accepted = false;
        let mut terminal = false;
        let mut ready = false;
        while !(accepted && invalidated && terminal && ready) {
            match next(peer, began)? {
                PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
                    state: LifecycleStateV1::Unavailable,
                    terminal: false,
                    ..
                }) if !invalidated => invalidated = true,
                PeerRequestEventV1::Terminal {
                    request_number,
                    command: CommandKindV1::Detach,
                    completion: CompletionV1::Succeeded,
                    effect: EffectDispositionV1::NotApplicable,
                    refusal: None,
                } if accepted && !terminal && request_number == number => terminal = true,
                PeerRequestEventV1::View(PeerViewEventV1::Ready {
                    request_number,
                    kind: ViewKindV1::Detached,
                }) if terminal && !ready && request_number == number => ready = true,
                PeerRequestEventV1::Accepted {
                    request_number,
                    command: CommandKindV1::Detach,
                } if !accepted && request_number == number => accepted = true,
                _ => return Err(()),
            }
        }
        if peer.consume_view(number).map_err(|_| ())? != ViewControlResultV1::Queued {
            return Err(());
        }
        if !matches!(next(peer, began)?, PeerRequestEventV1::View(PeerViewEventV1::Available {
            request_number, kind: ViewKindV1::Detached,
        }) if request_number == number)
        {
            return Err(());
        }
        if peer
            .with_peer_view(number, |view| {
                matches!(
                    view,
                    UntrustedViewV1::Detached {
                        cleanup: CleanupStateV1::Unacknowledged
                    }
                )
            })
            .map_err(|_| ())?
            != Some(true)
        {
            return Err(());
        }
        // Refuse further commands while the detach terminal is still retained;
        // its final ACK seals input, so no response is expected after that ACK.
        rejected(
            peer,
            began,
            number.checked_add(1).ok_or(())?,
            UntrustedCommandV1::ListProfiles,
            CommandKindV1::ListProfiles,
        )?;
        acknowledge(peer, began, number)
    }

    #[cfg(feature = "native-linux-core-credential-composition-tests")]
    fn unavailable_unlock(
        peer: &mut LinuxGuiPeerV1,
        began: Instant,
        number: u64,
    ) -> Result<(), ()> {
        if !matches!(next(peer, began)?, PeerRequestEventV1::Terminal {
            request_number, command: CommandKindV1::Unlock,
            completion: CompletionV1::Refused,
            effect: EffectDispositionV1::NotApplicable,
            refusal: Some(RefusalV1::Unavailable),
        } if request_number == number)
        {
            return Err(());
        }
        acknowledge(peer, began, number)
    }

    // A separate test-only binary uses the same exact profile protocol helpers.
    // No caller argument/environment value changes either fixture's script.
    #[cfg(feature = "native-linux-core-unlock-context-tests")]
    pub(super) fn run_unlock_context() -> Result<(), ()> {
        let began = Instant::now();
        let mut pool = StoragePoolV1::new().map_err(|_| ())?;
        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        let composition = std::fs::read_to_string("/native-case")
            .is_ok_and(|case| case.starts_with("native-unlock"));
        // Counter mode has its own fixed strict launch profile. This protocol
        // fixture does not open the selected display or claim GUI acceptance.
        #[cfg(all(
            feature = "native-linux-core-attempt-composition-evidence",
            not(feature = "native-linux-core-unlock-composition-evidence")
        ))]
        let (mut peer, _desktop) = LinuxGuiPeerV1::from_inherited_trusted_desktop_bootstrap(
            pool.attach().map_err(|_| ())?,
        )
        .map_err(|_| ())?;
        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        let (mut peer, _desktop) = if composition {
            LinuxGuiPeerV1::from_inherited_trusted_desktop_bootstrap_with_renderer_startup(
                pool.attach().map_err(|_| ())?,
            )
        } else {
            LinuxGuiPeerV1::from_inherited_trusted_desktop_bootstrap(pool.attach().map_err(|_| ())?)
        }
        .map_err(|_| ())?;
        #[cfg(not(feature = "native-linux-core-attempt-composition-evidence"))]
        let mut peer = LinuxGuiPeerV1::from_inherited_bootstrap(pool.attach().map_err(|_| ())?)
            .map_err(|_| ())?;
        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        let mut reported = false;
        while peer.poll_once().map_err(|_| ())? != GuiPeerProgressV1::Encrypted {
            #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
            if composition && !reported && peer.renderer_transport_ready().map_err(|_| ())? {
                // Deliberately a protocol fixture claim, not GTK/pixel evidence.
                if peer.report_renderer_setup().map_err(|_| ())?
                    != wobbegong_secure_client_session::ProtocolQueueResultV1::Queued
                {
                    return Err(());
                }
                reported = true;
            }
            if began.elapsed() >= Duration::from_secs(25) {
                return Err(());
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        let profiles = list(&mut peer, began, 1)?;
        select(&mut peer, began, 2, &profiles[0])?;
        if peer
            .queue_command(UntrustedCommandV1::Unlock)
            .map_err(|_| ())?
            != (GuiCommandQueuedV1::Queued { request_number: 3 })
        {
            return Err(());
        }
        if !matches!(
            next(&mut peer, began)?,
            PeerRequestEventV1::Accepted {
                request_number: 3,
                command: CommandKindV1::Unlock,
            }
        ) {
            return Err(());
        }
        #[cfg(feature = "native-linux-core-credential-composition-tests")]
        if std::path::Path::new("/native-case").exists() {
            // Only the owned synthetic composition root has this witness. The
            // ordinary held peer still expects no terminal result before loss.
            if std::fs::read("/synthetic-gtk-authentication-root").map_err(|_| ())?
                != b"wobbegong-owned-gtk-authentication-v1\n"
            {
                return Err(());
            }
            #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
            if composition {
                return joined_unlock_flow(&mut peer, began);
            }
            unavailable_unlock(&mut peer, began, 3)?;
            // A second real request must not reuse the check or spawn a second
            // transaction. The parent observes both terminal/ACK exchanges.
            if peer
                .queue_command(UntrustedCommandV1::Unlock)
                .map_err(|_| ())?
                != (GuiCommandQueuedV1::Queued { request_number: 4 })
            {
                return Err(());
            }
            if !matches!(
                next(&mut peer, began)?,
                PeerRequestEventV1::Accepted {
                    request_number: 4,
                    command: CommandKindV1::Unlock,
                }
            ) {
                return Err(());
            }
            unavailable_unlock(&mut peer, began, 4)?;
            std::fs::write("/native-peer-step", b"unavailable-acknowledged\n").map_err(|_| ())?;
        }
        // No password, authentication success or private view is expected. The
        // exact parent ends this still-live child in the cancellation fixtures.
        hold_peer(&mut peer, began)
    }

    #[cfg(all(
        feature = "native-linux-core-unlock-composition-evidence",
        feature = "native-linux-core-credential-composition-tests"
    ))]
    fn joined_unlock_flow(peer: &mut LinuxGuiPeerV1, began: Instant) -> Result<(), ()> {
        unlocked_view(peer, began, 3, false)?;
        std::fs::write("/native-peer-step", b"unlocked-view-ack\n").map_err(|_| ())?;
        if peer
            .queue_command(UntrustedCommandV1::ObserveLifecycle)
            .map_err(|_| ())?
            != (GuiCommandQueuedV1::Queued { request_number: 4 })
        {
            return Err(());
        }
        std::fs::write("/native-peer-step", b"observation-queued\n").map_err(|_| ())?;
        if !matches!(
            next(peer, began)?,
            PeerRequestEventV1::Accepted {
                request_number: 4,
                command: CommandKindV1::ObserveLifecycle
            }
        ) {
            return Err(());
        }
        std::fs::write("/native-peer-step", b"unlocked-observation-accepted\n").map_err(|_| ())?;
        unlocked_view(peer, began, 4, true)?;
        std::fs::write("/native-peer-step", b"unlocked-observation-ack\n").map_err(|_| ())?;
        if peer
            .queue_command(UntrustedCommandV1::Unlock)
            .map_err(|_| ())?
            != (GuiCommandQueuedV1::Queued { request_number: 5 })
        {
            return Err(());
        }
        if !matches!(
            next(peer, began)?,
            PeerRequestEventV1::Rejected {
                request_number: 5,
                command: CommandKindV1::Unlock,
                refusal: RefusalV1::Busy
            }
        ) {
            return Err(());
        }
        std::fs::write("/native-peer-step", b"unlocked-acknowledged\n").map_err(|_| ())?;
        let case = std::fs::read_to_string("/native-case").map_err(|_| ())?;
        if content::is_case(&case) {
            return content::run(peer, began, &case);
        }
        hold_peer(peer, began)
    }

    #[cfg(all(
        feature = "native-linux-core-unlock-composition-evidence",
        feature = "native-linux-core-credential-composition-tests"
    ))]
    fn unlocked_view(
        peer: &mut LinuxGuiPeerV1,
        began: Instant,
        number: u64,
        subscription: bool,
    ) -> Result<(), ()> {
        let command = if subscription {
            CommandKindV1::ObserveLifecycle
        } else {
            CommandKindV1::Unlock
        };
        let kind = if subscription {
            ViewKindV1::LifecycleSubscription
        } else {
            ViewKindV1::Lifecycle
        };
        let mut terminal = false;
        let mut ready = false;
        while !(terminal && ready) {
            match next(peer, began)? {
                PeerRequestEventV1::View(PeerViewEventV1::Invalidated { .. }) => (),
                PeerRequestEventV1::Terminal {
                    request_number,
                    command: actual,
                    completion: CompletionV1::Succeeded,
                    refusal: None,
                    ..
                } if request_number == number && actual == command => terminal = true,
                PeerRequestEventV1::View(PeerViewEventV1::Ready {
                    request_number,
                    kind: actual,
                }) if request_number == number && actual == kind => ready = true,
                _ => return Err(()),
            }
        }
        if peer.consume_view(number).map_err(|_| ())? != ViewControlResultV1::Queued {
            return Err(());
        }
        let installed = next(peer, began)?;
        let expected = if subscription {
            matches!(installed, PeerRequestEventV1::Observation(wobbegong_secure_client_session::PeerObservationEventV1::Installed {
                installation_request_number, state: LifecycleStateV1::Unlocked }) if installation_request_number == number)
        } else {
            matches!(installed, PeerRequestEventV1::View(PeerViewEventV1::Available {
                request_number, kind: ViewKindV1::Lifecycle }) if request_number == number)
        };
        if !expected {
            return Err(());
        }
        if peer
            .with_peer_view(number, |view| {
                matches!(
                    (view, subscription),
                    (
                        UntrustedViewV1::Lifecycle {
                            state: LifecycleStateV1::Unlocked
                        },
                        false
                    ) | (
                        UntrustedViewV1::LifecycleSubscription {
                            state: LifecycleStateV1::Unlocked,
                            ..
                        },
                        true
                    )
                )
            })
            .map_err(|_| ())?
            != Some(true)
        {
            return Err(());
        }
        acknowledge(peer, began, number)
    }

    #[cfg(feature = "native-linux-core-unlock-context-tests")]
    fn hold_peer(peer: &mut LinuxGuiPeerV1, began: Instant) -> Result<(), ()> {
        loop {
            if began.elapsed() >= Duration::from_secs(25) {
                return Err(());
            }
            peer.poll_once().map_err(|_| ())?;
            if peer.with_next_event(|_| ()).map_err(|_| ())?.is_some() {
                return Err(());
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    pub(super) fn run() -> Result<(), ()> {
        let began = Instant::now();
        let live = || {
            if began.elapsed() < Duration::from_secs(25) {
                Ok(())
            } else {
                Err(())
            }
        };
        let mut pool = StoragePoolV1::new().map_err(|_| ())?;
        let mut peer = LinuxGuiPeerV1::from_inherited_bootstrap(pool.attach().map_err(|_| ())?)
            .map_err(|_| ())?;
        while peer.poll_once().map_err(|_| ())? != GuiPeerProgressV1::Encrypted {
            live()?;
            std::thread::sleep(Duration::from_millis(1));
        }
        let first = list(&mut peer, began, 1)?;
        select(&mut peer, began, 2, &first[0])?;
        let second = list(&mut peer, began, 3)?;
        if second.iter().any(|name| first.contains(name)) {
            return Err(());
        }
        select(&mut peer, began, 4, &second[1])?;
        rejected(
            &mut peer,
            began,
            5,
            UntrustedCommandV1::Unlock,
            CommandKindV1::Unlock,
        )?;
        detach(&mut peer, began, 6)?;

        live()?;
        // The parent continues its bounded output-only epilogue after our exact
        // terminal receipt. Exercise local close before ordinary successful exit.
        peer.close();
        Ok(())
    }
}

#[cfg(all(
    target_os = "linux",
    feature = "native-linux-core-unlock-context-tests"
))]
#[allow(dead_code)] // Used by the separately named unlock-context fixture binary.
pub(crate) fn run_unlock_context_fixture() -> Result<(), ()> {
    fixture::run_unlock_context()
}

fn main() {
    #[cfg(all(
        target_os = "linux",
        feature = "native-linux-core-profile-attachment-tests"
    ))]
    std::process::exit(if fixture::run().is_ok() { 0 } else { 71 });
    #[cfg(not(all(
        target_os = "linux",
        feature = "native-linux-core-profile-attachment-tests"
    )))]
    std::process::exit(78);
}
