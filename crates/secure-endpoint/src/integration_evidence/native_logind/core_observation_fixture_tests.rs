//! Actual selected native subscriptions over the encrypted core/client pair.
//! These private-login1 fixtures confer no display, human or production authority.

use super::*;
use wobbegong_secure_client_contract::response::ObservationEndReasonV1;
use wobbegong_secure_client_session::PeerObservationEventV1;

async fn acknowledge_exact<F>(
    driver: &mut Pin<Box<F>>,
    client: &mut LinuxRequestClientV1,
    request_number: u64,
    next_control: &mut u64,
) where
    F: Future<Output = Result<Infallible, NativeCoreProfileErrorV1>>,
{
    assert_eq!(
        client.acknowledge_terminal(request_number),
        Ok(TerminalRetirementV1::Queued)
    );
    assert!(matches!(
        next_event(driver, client).await,
        PeerRequestEventV1::RetirementReceipt {
            control_number,
            disposition: ControlDispositionV1::Applied,
        } if control_number == *next_control
    ));
    *next_control += 1;
    assert_eq!(
        client.acknowledge_terminal(request_number),
        Ok(TerminalRetirementV1::NoTerminal)
    );
}

async fn begin_install<F>(driver: &mut Pin<Box<F>>, client: &mut LinuxRequestClientV1, number: u64)
where
    F: Future<Output = Result<Infallible, NativeCoreProfileErrorV1>>,
{
    queue(
        driver,
        client,
        &request(number, UntrustedCommandV1::ObserveLifecycle),
    )
    .await;
    assert!(matches!(
        next_event(driver, client).await,
        PeerRequestEventV1::Accepted {
            request_number,
            command: CommandKindV1::ObserveLifecycle,
        } if request_number == number
    ));
    assert!(matches!(
        next_event(driver, client).await,
        PeerRequestEventV1::Terminal {
            request_number,
            command: CommandKindV1::ObserveLifecycle,
            completion: CompletionV1::Succeeded,
            effect: EffectDispositionV1::NotApplicable,
            refusal: None,
        } if request_number == number
    ));
    assert!(matches!(
        next_event(driver, client).await,
        PeerRequestEventV1::View(PeerViewEventV1::Ready {
            request_number,
            kind: ViewKindV1::LifecycleSubscription,
        }) if request_number == number
    ));
}

async fn install<F>(
    driver: &mut Pin<Box<F>>,
    client: &mut LinuxRequestClientV1,
    number: u64,
    next_control: &mut u64,
) where
    F: Future<Output = Result<Infallible, NativeCoreProfileErrorV1>>,
{
    begin_install(driver, client, number).await;
    assert_eq!(client.consume_view(number), Ok(ViewControlResultV1::Queued));
    *next_control += 1;
    assert!(matches!(
        next_event(driver, client).await,
        PeerRequestEventV1::Observation(PeerObservationEventV1::Installed {
            installation_request_number,
            state: LifecycleStateV1::Locked,
        }) if installation_request_number == number
    ));
    assert_eq!(
        client.with_peer_view(number, |view| matches!(
            view,
            UntrustedViewV1::LifecycleSubscription {
                state: LifecycleStateV1::Locked,
                ..
            }
        )),
        Ok(Some(true))
    );
    acknowledge_exact(driver, client, number, next_control).await;
    // The install result is retired, not the separately retained subscription.
    assert_eq!(client.with_peer_view(number, |_| ()), Ok(None));
    assert_eq!(client.with_observation(number, |_| ()), Ok(None));
}

async fn refused_observation<F>(
    driver: &mut Pin<Box<F>>,
    client: &mut LinuxRequestClientV1,
    number: u64,
    expected_refusal: RefusalV1,
    next_control: &mut u64,
) where
    F: Future<Output = Result<Infallible, NativeCoreProfileErrorV1>>,
{
    queue(
        driver,
        client,
        &request(number, UntrustedCommandV1::ObserveLifecycle),
    )
    .await;
    assert!(matches!(
        next_event(driver, client).await,
        PeerRequestEventV1::Accepted {
            request_number,
            command: CommandKindV1::ObserveLifecycle,
        } if request_number == number
    ));
    assert!(matches!(
        next_event(driver, client).await,
        PeerRequestEventV1::Terminal {
            request_number,
            command: CommandKindV1::ObserveLifecycle,
            completion: CompletionV1::Refused,
            effect: EffectDispositionV1::NotApplicable,
            refusal: Some(refusal),
        } if request_number == number && refusal == expected_refusal
    ));
    assert_eq!(client.consume_view(number), Ok(ViewControlResultV1::NoView));
    assert_eq!(
        client.consume_observation(number),
        Ok(ViewControlResultV1::NoView)
    );
    acknowledge_exact(driver, client, number, next_control).await;
}

async fn stop<F>(
    driver: &mut Pin<Box<F>>,
    client: &mut LinuxRequestClientV1,
    number: u64,
    last_sequence: u64,
    next_control: &mut u64,
) where
    F: Future<Output = Result<Infallible, NativeCoreProfileErrorV1>>,
{
    assert_eq!(
        client.stop_observation(number),
        Ok(ViewControlResultV1::Queued)
    );
    *next_control += 1;
    // Stop is completed by the exact stream end, never an Applied stop receipt.
    assert!(matches!(
        next_event(driver, client).await,
        PeerRequestEventV1::Observation(PeerObservationEventV1::Ended {
            installation_request_number,
            sequence,
            reason: ObservationEndReasonV1::Stopped,
        }) if installation_request_number == number && sequence > last_sequence
    ));
    assert_eq!(
        client.stop_observation(number),
        Ok(ViewControlResultV1::NoView)
    );
    assert_eq!(
        client.consume_observation(number),
        Ok(ViewControlResultV1::NoView)
    );
    assert_eq!(client.with_observation(number, |_| ()), Ok(None));
}

#[tokio::test(flavor = "current_thread")]
async fn private_bus_unselected_observation_refuses_without_starting_native_source() {
    if !opted_in() {
        return;
    }
    let _serial = PROFILE_TEST.lock().unwrap();
    let local = LocalSet::new();
    local
        .run_until(Box::pin(async {
            let files = Files::new();
            let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
            let bus = PrivateBus::start().await;
            let (service, data, uid) = service(&bus).await;
            let (core_protocol, client_protocol) = ready_protocols();
            let mut pool = StoragePoolV1::new().unwrap();
            let owner = NativeCoreProfilesV1::fixture(
                core_protocol,
                pool.attach().unwrap(),
                registry.attach().unwrap(),
                bus.connect().await,
                uid,
            )
            .unwrap();
            let mut client =
                LinuxRequestClientV1::new(client_protocol, pool.attach().unwrap()).unwrap();
            let mut driver = Box::pin(owner.run(&local, Duration::from_secs(10)));
            let mut next_control = 1;
            refused_observation(
                &mut driver,
                &mut client,
                1,
                RefusalV1::Unavailable,
                &mut next_control,
            )
            .await;
            assert_eq!(data.count(), 0);
            // A refused observation has neither installed a stream nor closed the core.
            assert_eq!(profile_list(&mut driver, &mut client, 2).await.len(), 1);
            next_control += 1;
            acknowledge_exact(&mut driver, &mut client, 2, &mut next_control).await;
            assert_eq!(data.count(), 0);
            drop(driver);
            closed_client(&mut client).await;
            client.close();
            drop(service);
        }))
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn private_bus_observation_survives_install_ack_and_delivers_same_state_then_stops() {
    if !opted_in() {
        return;
    }
    let _serial = PROFILE_TEST.lock().unwrap();
    let local = LocalSet::new();
    local
        .run_until(Box::pin(async {
            let files = Files::new();
            let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
            let bus = PrivateBus::start().await;
            let (service, data, uid) = service(&bus).await;
            let (core_protocol, client_protocol) = ready_protocols();
            let mut pool = StoragePoolV1::new().unwrap();
            let owner = NativeCoreProfilesV1::fixture(
                core_protocol,
                pool.attach().unwrap(),
                registry.attach().unwrap(),
                bus.connect().await,
                uid,
            )
            .unwrap();
            let mut client =
                LinuxRequestClientV1::new(client_protocol, pool.attach().unwrap()).unwrap();
            let mut driver = Box::pin(owner.run(&local, Duration::from_secs(10)));
            let names = profile_list(&mut driver, &mut client, 1).await;
            let mut next_control = 2;
            acknowledge_exact(&mut driver, &mut client, 1, &mut next_control).await;
            selected(&mut driver, &mut client, 2, &names[0].1).await;
            next_control += 2;
            wait_until(|| data.count() == 1).await;
            install(&mut driver, &mut client, 3, &mut next_control).await;

            // The installed payload occupies sequence one; every later view
            // must be independently correlated beyond that initial capture.
            let mut last_sequence = 1;
            for _ in 0..2 {
                // An actual login1 notification publishes Locked again. It does
                // not grant unlock, and must not be suppressed by state equality.
                data.locked.store(true, Ordering::SeqCst);
                service
                    .emit_signal(None::<&str>, FIXTURE_PATH, SESSION, "Lock", &())
                    .await
                    .unwrap();
                assert!(matches!(
                    next_event(&mut driver, &mut client).await,
                    PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
                        state: LifecycleStateV1::Locked,
                        terminal: false,
                        ..
                    })
                ));
                assert_eq!(client.with_observation(3, |_| ()), Ok(None));
                let sequence = match next_event(&mut driver, &mut client).await {
                    PeerRequestEventV1::Observation(PeerObservationEventV1::Ready {
                        installation_request_number: 3,
                        sequence,
                    }) if sequence > last_sequence => sequence,
                    _ => panic!("missing exact later native observation"),
                };
                assert_eq!(
                    client.consume_observation(3),
                    Ok(ViewControlResultV1::Queued)
                );
                next_control += 1;
                assert!(matches!(
                    next_event(&mut driver, &mut client).await,
                    PeerRequestEventV1::Observation(PeerObservationEventV1::Available {
                        installation_request_number: 3,
                        sequence: delivered,
                    }) if delivered == sequence
                ));
                assert_eq!(
                    client.with_observation(3, |view| matches!(
                        view,
                        UntrustedViewV1::LifecycleObservation {
                            state: LifecycleStateV1::Locked,
                            terminal: false,
                        }
                    )),
                    Ok(Some(true))
                );
                last_sequence = sequence;
            }
            stop(
                &mut driver,
                &mut client,
                3,
                last_sequence,
                &mut next_control,
            )
            .await;
            // This exact unrelated request also catches a spurious trailing stop
            // receipt: no event is ignored between Ended and its Accepted.
            assert_eq!(profile_list(&mut driver, &mut client, 4).await.len(), 1);
            next_control += 1;
            acknowledge_exact(&mut driver, &mut client, 4, &mut next_control).await;
            assert!(!data.released(0), "passive stop retired the selected owner");
            drop(driver);
            closed_client(&mut client).await;
            client.close();
            wait_until(|| data.released(0)).await;
            drop(service);
        }))
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn private_bus_two_native_observations_bound_capacity_and_stop_releases_one_slot() {
    if !opted_in() {
        return;
    }
    let _serial = PROFILE_TEST.lock().unwrap();
    let local = LocalSet::new();
    local
        .run_until(Box::pin(async {
            let files = Files::new();
            let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
            let bus = PrivateBus::start().await;
            let (service, data, uid) = service(&bus).await;
            let (core_protocol, client_protocol) = ready_protocols();
            let mut pool = StoragePoolV1::new().unwrap();
            let owner = NativeCoreProfilesV1::fixture(
                core_protocol,
                pool.attach().unwrap(),
                registry.attach().unwrap(),
                bus.connect().await,
                uid,
            )
            .unwrap();
            let mut client =
                LinuxRequestClientV1::new(client_protocol, pool.attach().unwrap()).unwrap();
            let mut driver = Box::pin(owner.run(&local, Duration::from_secs(10)));
            let names = profile_list(&mut driver, &mut client, 1).await;
            let mut next_control = 2;
            acknowledge_exact(&mut driver, &mut client, 1, &mut next_control).await;
            selected(&mut driver, &mut client, 2, &names[0].1).await;
            next_control += 2;
            install(&mut driver, &mut client, 3, &mut next_control).await;
            install(&mut driver, &mut client, 4, &mut next_control).await;
            refused_observation(
                &mut driver,
                &mut client,
                5,
                RefusalV1::Limit,
                &mut next_control,
            )
            .await;
            stop(&mut driver, &mut client, 3, 1, &mut next_control).await;
            install(&mut driver, &mut client, 6, &mut next_control).await;
            // Retiring one subscription must not retarget or silently remove the other.
            stop(&mut driver, &mut client, 4, 1, &mut next_control).await;
            stop(&mut driver, &mut client, 6, 1, &mut next_control).await;
            assert_eq!(data.count(), 1);
            assert!(!data.released(0));
            drop(driver);
            closed_client(&mut client).await;
            client.close();
            wait_until(|| data.released(0)).await;
            drop(service);
        }))
        .await;
}

async fn change_profile<F>(
    driver: &mut Pin<Box<F>>,
    client: &mut LinuxRequestClientV1,
    profile: Option<&[u8; 16]>,
    next_control: &mut u64,
) where
    F: Future<Output = Result<Infallible, NativeCoreProfileErrorV1>>,
{
    let (command, kind, view_kind) = match profile {
        Some(token) => (
            UntrustedCommandV1::SelectProfile {
                profile: UntrustedReferenceV1::new(ReferenceKindV1::Profile, token).unwrap(),
            },
            CommandKindV1::SelectProfile,
            ViewKindV1::Lifecycle,
        ),
        None => (
            UntrustedCommandV1::Detach,
            CommandKindV1::Detach,
            ViewKindV1::Detached,
        ),
    };
    queue(driver, client, &request(5, command)).await;
    timeout(Duration::from_secs(8), async {
        let (mut accepted, mut invalidated, mut terminal, mut ready, mut ended) =
            (false, false, false, false, false);
        while !(accepted && invalidated && terminal && ready && ended) {
            match next_event(driver, client).await {
                PeerRequestEventV1::Accepted {
                    request_number: 5,
                    command,
                } if command == kind && !accepted => accepted = true,
                PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
                    state: LifecycleStateV1::Unavailable,
                    terminal: false,
                    ..
                }) if !invalidated => invalidated = true,
                PeerRequestEventV1::Terminal {
                    request_number: 5,
                    command,
                    completion: CompletionV1::Succeeded,
                    effect: EffectDispositionV1::NotApplicable,
                    refusal: None,
                } if command == kind && accepted && !terminal => terminal = true,
                PeerRequestEventV1::View(PeerViewEventV1::Ready {
                    request_number: 5,
                    kind: received_kind,
                }) if received_kind == view_kind && terminal && !ready => ready = true,
                PeerRequestEventV1::Observation(PeerObservationEventV1::Ended {
                    installation_request_number: 3,
                    sequence,
                    reason: ObservationEndReasonV1::ProfileChanged,
                }) if sequence > 1 && !ended => ended = true,
                _ => panic!("unexpected event while retiring exact old profile observation"),
            }
        }
    })
    .await
    .expect("profile observation retirement deadline");
    assert_eq!(client.with_observation(3, |_| ()), Ok(None));
    assert_eq!(client.stop_observation(3), Ok(ViewControlResultV1::NoView));
    assert_eq!(client.consume_view(5), Ok(ViewControlResultV1::Queued));
    *next_control += 1;
    assert!(matches!(
        next_event(driver, client).await,
        PeerRequestEventV1::View(PeerViewEventV1::Available {
            request_number: 5,
            kind: received_kind,
        }) if received_kind == view_kind
    ));
    assert_eq!(
        client.with_peer_view(5, |view| match profile {
            Some(_) => matches!(
                view,
                UntrustedViewV1::Lifecycle {
                    state: LifecycleStateV1::Locked
                }
            ),
            None => matches!(
                view,
                UntrustedViewV1::Detached {
                    cleanup: CleanupStateV1::Unacknowledged
                }
            ),
        }),
        Ok(Some(true))
    );
    acknowledge_exact(driver, client, 5, next_control).await;
}

#[tokio::test(flavor = "current_thread")]
async fn private_bus_ack_without_install_consume_releases_native_observer_capacity() {
    if !opted_in() {
        return;
    }
    let _serial = PROFILE_TEST.lock().unwrap();
    let local = LocalSet::new();
    local
        .run_until(Box::pin(async {
            let files = Files::new();
            let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
            let bus = PrivateBus::start().await;
            let (service, data, uid) = service(&bus).await;
            let (core_protocol, client_protocol) = ready_protocols();
            let mut pool = StoragePoolV1::new().unwrap();
            let owner = NativeCoreProfilesV1::fixture(
                core_protocol,
                pool.attach().unwrap(),
                registry.attach().unwrap(),
                bus.connect().await,
                uid,
            )
            .unwrap();
            let mut client =
                LinuxRequestClientV1::new(client_protocol, pool.attach().unwrap()).unwrap();
            let mut driver = Box::pin(owner.run(&local, Duration::from_secs(10)));
            let names = profile_list(&mut driver, &mut client, 1).await;
            let mut next_control = 2;
            acknowledge_exact(&mut driver, &mut client, 1, &mut next_control).await;
            selected(&mut driver, &mut client, 2, &names[0].1).await;
            next_control += 2;
            begin_install(&mut driver, &mut client, 3).await;
            acknowledge_exact(&mut driver, &mut client, 3, &mut next_control).await;
            assert_eq!(client.consume_view(3), Ok(ViewControlResultV1::NoView));
            assert_eq!(
                client.consume_observation(3),
                Ok(ViewControlResultV1::NoView)
            );
            // Both actual native slots must now be available; a retained abandoned
            // subscription would make the second installation refuse capacity.
            install(&mut driver, &mut client, 4, &mut next_control).await;
            install(&mut driver, &mut client, 5, &mut next_control).await;
            stop(&mut driver, &mut client, 4, 1, &mut next_control).await;
            stop(&mut driver, &mut client, 5, 1, &mut next_control).await;
            assert_eq!(data.count(), 1);
            assert!(!data.released(0));
            drop(driver);
            closed_client(&mut client).await;
            client.close();
            wait_until(|| data.released(0)).await;
            drop(service);
        }))
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn private_bus_observation_ends_on_switch_or_detach_without_retaining_old_selection() {
    if !opted_in() {
        return;
    }
    let _serial = PROFILE_TEST.lock().unwrap();
    let local = LocalSet::new();
    local
        .run_until(Box::pin(async {
            for detach in [false, true] {
                let files = Files::new();
                let registry = registry(
                    &files,
                    &[
                        (0, "one.db", ProfileSlotIntentV1::OpenExisting),
                        (1, "two.db", ProfileSlotIntentV1::OpenExisting),
                    ],
                );
                let bus = PrivateBus::start().await;
                let (service, data, uid) = service(&bus).await;
                let (core_protocol, client_protocol) = ready_protocols();
                let mut pool = StoragePoolV1::new().unwrap();
                let owner = NativeCoreProfilesV1::fixture(
                    core_protocol,
                    pool.attach().unwrap(),
                    registry.attach().unwrap(),
                    bus.connect().await,
                    uid,
                )
                .unwrap();
                let mut client =
                    LinuxRequestClientV1::new(client_protocol, pool.attach().unwrap()).unwrap();
                let mut driver = Box::pin(owner.run(&local, Duration::from_secs(10)));
                let names = profile_list(&mut driver, &mut client, 1).await;
                let mut next_control = 2;
                acknowledge_exact(&mut driver, &mut client, 1, &mut next_control).await;
                selected(&mut driver, &mut client, 2, &names[0].1).await;
                next_control += 2;
                install(&mut driver, &mut client, 3, &mut next_control).await;
                let refreshed = profile_list(&mut driver, &mut client, 4).await;
                next_control += 1;
                acknowledge_exact(&mut driver, &mut client, 4, &mut next_control).await;
                data.require_prior_inhibitors_released
                    .store(true, Ordering::SeqCst);
                change_profile(
                    &mut driver,
                    &mut client,
                    (!detach).then_some(&refreshed[1].1),
                    &mut next_control,
                )
                .await;
                assert!(data.released(0), "completion preceded old source release");
                if detach {
                    assert_eq!(data.count(), 1);
                    let mut competitor = registry.attach().unwrap();
                    assert_eq!(
                        competitor.select(ProfileSlotV1::One).unwrap().slot(),
                        ProfileSlotV1::One
                    );
                    competitor.deselect().unwrap();
                } else {
                    assert_eq!(data.count(), 2);
                    assert!(!data.released(1));
                    // The replacement may install a new stream; the old identity
                    // remains ended even though native state is Locked again.
                    install(&mut driver, &mut client, 6, &mut next_control).await;
                    assert_eq!(client.stop_observation(3), Ok(ViewControlResultV1::NoView));
                    stop(&mut driver, &mut client, 6, 1, &mut next_control).await;
                }
                drop(driver);
                closed_client(&mut client).await;
                client.close();
                if !detach {
                    wait_until(|| data.released(1)).await;
                }
                drop(service);
            }
        }))
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn private_bus_source_loss_closes_core_with_installed_observation_and_releases_source() {
    if !opted_in() {
        return;
    }
    let _serial = PROFILE_TEST.lock().unwrap();
    let local = LocalSet::new();
    local
        .run_until(Box::pin(async {
            let files = Files::new();
            let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
            let bus = PrivateBus::start().await;
            let (service, data, uid) = service(&bus).await;
            let (core_protocol, client_protocol) = ready_protocols();
            let mut pool = StoragePoolV1::new().unwrap();
            let owner = NativeCoreProfilesV1::fixture(
                core_protocol,
                pool.attach().unwrap(),
                registry.attach().unwrap(),
                bus.connect().await,
                uid,
            )
            .unwrap();
            let mut client =
                LinuxRequestClientV1::new(client_protocol, pool.attach().unwrap()).unwrap();
            let mut driver = Box::pin(owner.run(&local, Duration::from_secs(10)));
            let names = profile_list(&mut driver, &mut client, 1).await;
            let mut next_control = 2;
            acknowledge_exact(&mut driver, &mut client, 1, &mut next_control).await;
            selected(&mut driver, &mut client, 2, &names[0].1).await;
            next_control += 2;
            install(&mut driver, &mut client, 3, &mut next_control).await;
            service.release_name(SERVICE).await.unwrap();
            assert_eq!(
                timeout(Duration::from_secs(5), driver.as_mut())
                    .await
                    .unwrap(),
                Err(NativeCoreProfileErrorV1)
            );
            drop(driver);
            closed_client(&mut client).await;
            assert!(client.with_observation(3, |_| ()).is_err());
            client.close();
            wait_until(|| data.released(0)).await;
            let mut competitor = registry.attach().unwrap();
            wait_until(|| match competitor.select(ProfileSlotV1::One) {
                Ok(selection) => selection.slot() == ProfileSlotV1::One,
                Err(ProfileRegistryErrorV1::Busy) => false,
                Err(
                    ProfileRegistryErrorV1::Unavailable
                    | ProfileRegistryErrorV1::InvalidSlot
                    | ProfileRegistryErrorV1::Limit,
                ) => panic!("registry failed after exact observation/source cleanup"),
            })
            .await;
            competitor.deselect().unwrap();
            drop(service);
        }))
        .await;
}
