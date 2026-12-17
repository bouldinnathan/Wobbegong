//! Fixed own-build observation client; not a GUI or native authority.
#![forbid(unsafe_code)]

#[cfg(all(
    target_os = "linux",
    feature = "native-linux-core-profile-attachment-tests"
))]
mod fixture {
    use std::time::{Duration, Instant};
    use wobbegong_secure_client_contract::{
        command::{CommandKindV1, ReferenceKindV1, UntrustedCommandV1, UntrustedReferenceV1},
        response::{
            CleanupStateV1, CompletionV1, ControlDispositionV1, EffectDispositionV1,
            LifecycleStateV1, ObservationEndReasonV1, UntrustedViewV1, ViewKindV1,
        },
    };
    use wobbegong_secure_client_session::{
        GuiCommandQueuedV1, GuiPeerProgressV1, LinuxGuiPeerV1, PeerObservationEventV1,
        PeerRequestEventV1, PeerViewEventV1, StoragePoolV1, TerminalRetirementV1,
        ViewControlResultV1,
    };

    struct Peer {
        owner: LinuxGuiPeerV1,
        began: Instant,
        control: u64,
    }
    impl Peer {
        fn next(&mut self) -> Result<PeerRequestEventV1, ()> {
            loop {
                if self.began.elapsed() >= Duration::from_secs(25) {
                    return Err(());
                }
                self.owner.poll_once().map_err(|_| ())?;
                if let Some(event) = self.owner.with_next_event(|event| event).map_err(|_| ())? {
                    return Ok(event);
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        fn queue(&mut self, number: u64, command: UntrustedCommandV1<'_>) -> Result<(), ()> {
            if self.owner.queue_command(command).map_err(|_| ())?
                != (GuiCommandQueuedV1::Queued {
                    request_number: number,
                })
            {
                return Err(());
            }
            Ok(())
        }
        fn result(
            &mut self,
            number: u64,
            command: CommandKindV1,
            kind: ViewKindV1,
        ) -> Result<(), ()> {
            if !matches!(self.next()?, PeerRequestEventV1::Accepted {
                request_number, command: actual,
            } if request_number == number && actual == command)
            {
                return Err(());
            }
            if !matches!(self.next()?, PeerRequestEventV1::Terminal {
                request_number, command: actual, completion: CompletionV1::Succeeded,
                effect: EffectDispositionV1::NotApplicable, refusal: None,
            } if request_number == number && actual == command)
            {
                return Err(());
            }
            if !matches!(self.next()?, PeerRequestEventV1::View(PeerViewEventV1::Ready {
                request_number, kind: actual,
            }) if request_number == number && actual == kind)
            {
                return Err(());
            }
            Ok(())
        }
        fn consume(&mut self, number: u64) -> Result<(), ()> {
            if self.owner.consume_view(number).map_err(|_| ())? != ViewControlResultV1::Queued {
                return Err(());
            }
            self.control += 1;
            Ok(())
        }
        fn acknowledge(&mut self, number: u64) -> Result<(), ()> {
            if self.owner.acknowledge_terminal(number).map_err(|_| ())?
                != TerminalRetirementV1::Queued
            {
                return Err(());
            }
            if !matches!(self.next()?, PeerRequestEventV1::RetirementReceipt {
                control_number, disposition: ControlDispositionV1::Applied,
            } if control_number == self.control)
            {
                return Err(());
            }
            self.control += 1;
            if self.owner.acknowledge_terminal(number).map_err(|_| ())?
                != TerminalRetirementV1::NoTerminal
            {
                return Err(());
            }
            Ok(())
        }
        fn select_first(&mut self) -> Result<(), ()> {
            self.queue(1, UntrustedCommandV1::ListProfiles)?;
            self.result(1, CommandKindV1::ListProfiles, ViewKindV1::ProfileList)?;
            self.consume(1)?;
            if !matches!(
                self.next()?,
                PeerRequestEventV1::View(PeerViewEventV1::Available {
                    request_number: 1,
                    kind: ViewKindV1::ProfileList,
                })
            ) {
                return Err(());
            }
            let name = self
                .owner
                .with_peer_view(1, |view| {
                    let UntrustedViewV1::ProfileList { entries } = view else {
                        return None;
                    };
                    if entries.len() != 2 {
                        return None;
                    }
                    let first = entries.get(0)?;
                    let second = entries.get(1)?;
                    if first.ordinal != 1
                        || second.ordinal != 2
                        || first.profile.opaque() == second.profile.opaque()
                    {
                        return None;
                    }
                    Some(*first.profile.opaque())
                })
                .map_err(|_| ())?
                .flatten()
                .ok_or(())?;
            self.acknowledge(1)?;
            let profile =
                UntrustedReferenceV1::new(ReferenceKindV1::Profile, &name).map_err(|_| ())?;
            self.queue(2, UntrustedCommandV1::SelectProfile { profile })?;
            // Selection invalidates the former registry projection as Unavailable.
            let mut accepted = false;
            let mut terminal = false;
            let mut ready = false;
            let mut invalidated = false;
            while !(accepted && terminal && ready && invalidated) {
                match self.next()? {
                    PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
                        state: LifecycleStateV1::Unavailable,
                        terminal: false,
                        ..
                    }) if !invalidated => invalidated = true,
                    PeerRequestEventV1::Accepted {
                        request_number: 2,
                        command: CommandKindV1::SelectProfile,
                    } if !accepted => accepted = true,
                    PeerRequestEventV1::Terminal {
                        request_number: 2,
                        command: CommandKindV1::SelectProfile,
                        completion: CompletionV1::Succeeded,
                        effect: EffectDispositionV1::NotApplicable,
                        refusal: None,
                    } if accepted && !terminal => terminal = true,
                    PeerRequestEventV1::View(PeerViewEventV1::Ready {
                        request_number: 2,
                        kind: ViewKindV1::Lifecycle,
                    }) if terminal && !ready => ready = true,
                    _ => return Err(()),
                }
            }
            // The install below checks the actual fixed peer snapshot; selection
            // itself is only a terminal claim, never native authorization.
            self.acknowledge(2)
        }
        fn install(&mut self) -> Result<(), ()> {
            self.queue(3, UntrustedCommandV1::ObserveLifecycle)?;
            self.result(
                3,
                CommandKindV1::ObserveLifecycle,
                ViewKindV1::LifecycleSubscription,
            )?;
            self.consume(3)?;
            if !matches!(
                self.next()?,
                PeerRequestEventV1::Observation(PeerObservationEventV1::Installed {
                    installation_request_number: 3,
                    state: LifecycleStateV1::Locked,
                })
            ) {
                return Err(());
            }
            if self
                .owner
                .with_peer_view(3, |view| {
                    matches!(
                        view,
                        UntrustedViewV1::LifecycleSubscription {
                            state: LifecycleStateV1::Locked,
                            ..
                        }
                    )
                })
                .map_err(|_| ())?
                != Some(true)
            {
                return Err(());
            }
            self.acknowledge(3)?;
            if self
                .owner
                .with_peer_view(3, |_| ())
                .map_err(|_| ())?
                .is_some()
                || self
                    .owner
                    .with_observation(3, |_| ())
                    .map_err(|_| ())?
                    .is_some()
            {
                return Err(());
            }
            Ok(())
        }
        fn passive_window(&mut self) -> Result<(), ()> {
            let began = Instant::now();
            // A bounded scheduling opportunity for the parent's lock-revocation
            // control, not a long-duration idle acceptance claim.
            while began.elapsed() < Duration::from_millis(500) {
                if self.began.elapsed() >= Duration::from_secs(25) {
                    return Err(());
                }
                self.owner.poll_once().map_err(|_| ())?;
                if self
                    .owner
                    .with_next_event(|event| event)
                    .map_err(|_| ())?
                    .is_some()
                    || self.owner.consume_observation(3).map_err(|_| ())?
                        != ViewControlResultV1::NoView
                    || self
                        .owner
                        .with_observation(3, |_| ())
                        .map_err(|_| ())?
                        .is_some()
                {
                    return Err(());
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            Ok(())
        }
        fn stop(&mut self) -> Result<(), ()> {
            if self.owner.stop_observation(3).map_err(|_| ())? != ViewControlResultV1::Queued {
                return Err(());
            }
            self.control += 1;
            if self
                .owner
                .with_observation(3, |_| ())
                .map_err(|_| ())?
                .is_some()
            {
                return Err(());
            }
            if !matches!(
                self.next()?,
                PeerRequestEventV1::Observation(PeerObservationEventV1::Ended {
                    installation_request_number: 3,
                    sequence: 2,
                    reason: ObservationEndReasonV1::Stopped,
                })
            ) {
                return Err(());
            }
            if self.owner.stop_observation(3).map_err(|_| ())? != ViewControlResultV1::NoView
                || self.owner.consume_observation(3).map_err(|_| ())? != ViewControlResultV1::NoView
                || self
                    .owner
                    .with_observation(3, |_| ())
                    .map_err(|_| ())?
                    .is_some()
            {
                return Err(());
            }
            Ok(())
        }
        fn detach(&mut self) -> Result<(), ()> {
            self.queue(4, UntrustedCommandV1::Detach)?;
            let mut invalidated = false;
            let mut accepted = false;
            let mut terminal = false;
            let mut ready = false;
            while !(invalidated && accepted && terminal && ready) {
                match self.next()? {
                    PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
                        state: LifecycleStateV1::Unavailable,
                        terminal: false,
                        ..
                    }) if !invalidated => invalidated = true,
                    PeerRequestEventV1::Accepted {
                        request_number: 4,
                        command: CommandKindV1::Detach,
                    } if !accepted => accepted = true,
                    PeerRequestEventV1::Terminal {
                        request_number: 4,
                        command: CommandKindV1::Detach,
                        completion: CompletionV1::Succeeded,
                        effect: EffectDispositionV1::NotApplicable,
                        refusal: None,
                    } if accepted && !terminal => terminal = true,
                    PeerRequestEventV1::View(PeerViewEventV1::Ready {
                        request_number: 4,
                        kind: ViewKindV1::Detached,
                    }) if terminal && !ready => ready = true,
                    _ => return Err(()),
                }
            }
            self.consume(4)?;
            if !matches!(
                self.next()?,
                PeerRequestEventV1::View(PeerViewEventV1::Available {
                    request_number: 4,
                    kind: ViewKindV1::Detached,
                })
            ) || self
                .owner
                .with_peer_view(4, |view| {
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
            self.acknowledge(4)
        }
    }
    pub(super) fn run() -> Result<(), u8> {
        let began = Instant::now();
        let mut pool = StoragePoolV1::new().map_err(|_| 71)?;
        let mut owner = LinuxGuiPeerV1::from_inherited_bootstrap(pool.attach().map_err(|_| 71)?)
            .map_err(|_| 71)?;
        while owner.poll_once().map_err(|_| 71)? != GuiPeerProgressV1::Encrypted {
            if began.elapsed() >= Duration::from_secs(25) {
                return Err(71);
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        let mut peer = Peer {
            owner,
            began,
            control: 1,
        };
        // Fixed phase-only failure codes disclose no references or child output.
        // Exit directly on a failed assertion, before ordinary owner Drop can
        // race the supervising parent's pipe-loss cleanup. The kernel closes
        // this test child's descriptors; parent cleanup remains mandatory.
        peer.select_first()
            .unwrap_or_else(|()| std::process::exit(72));
        peer.install().unwrap_or_else(|()| std::process::exit(73));
        peer.passive_window()
            .unwrap_or_else(|()| std::process::exit(74));
        peer.stop().unwrap_or_else(|()| std::process::exit(75));
        peer.detach().unwrap_or_else(|()| std::process::exit(76));
        peer.owner.close();
        Ok(())
    }
}

fn main() {
    #[cfg(all(
        target_os = "linux",
        feature = "native-linux-core-profile-attachment-tests"
    ))]
    std::process::exit(fixture::run().map_or_else(i32::from, |()| 0));
    #[cfg(not(all(
        target_os = "linux",
        feature = "native-linux-core-profile-attachment-tests"
    )))]
    std::process::exit(78);
}
