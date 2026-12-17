//! Real private-login1 selection driven through encrypted core/client pipes.
//! The fixture supplies no store, keyring, GUI admission, or production authority.
#![allow(clippy::await_holding_lock)]

#[path = "core_observation_fixture_tests.rs"]
mod core_observation_tests;

use super::*;
use core::{convert::Infallible, future::Future, pin::Pin};
use rustix::{
    fd::OwnedFd,
    pipe::{PipeFlags, pipe_with},
};
use tokio::{task::LocalSet, time::Duration};
use wobbegong_secure_client_channel::{IssuedTlsMaterialV1, LinuxPipeDescriptorsV1};
use wobbegong_secure_client_contract::{
    command::{
        CommandKindV1, ReferenceKindV1, UntrustedCommandV1, UntrustedReferenceV1,
        UntrustedRequestV1,
    },
    response::{
        CleanupStateV1, CompletionV1, ControlDispositionV1, EffectDispositionV1, LifecycleStateV1,
        RefusalV1, UntrustedViewV1, ViewKindV1,
    },
};
use wobbegong_secure_client_session::{
    LinuxProtocolOwnerV1, LinuxRequestClientV1, PeerRequestEventV1, PeerViewEventV1,
    ProtocolQueueResultV1, StoragePoolV1, TerminalRetirementV1, ViewControlResultV1,
};
use wobbegong_secure_repository_linux::{
    ProfileRegistryErrorV1, ProfileSlotIntentV1, ProfileSlotV1,
};

use super::super::super::profiles::tests::{Files, PROFILE_TEST, registry};
use super::super::super::{NativeCoreProfileErrorV1, NativeCoreProfilesV1};

const ATTACHMENT: [u8; 16] = [0xc7; 16];

#[test]
fn core_profile_running_drop_closes_protocol_before_pending_future_destruction() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for detach in [false, true] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let (core_protocol, client_protocol) = ready_protocols();
        let mut pool = StoragePoolV1::new().unwrap();
        let owner = NativeCoreProfilesV1::new(
            core_protocol,
            pool.attach().unwrap(),
            registry.attach().unwrap(),
        )
        .unwrap();
        let mut client =
            LinuxRequestClientV1::new(client_protocol, pool.attach().unwrap()).unwrap();
        assert!(client.poll_once().is_ok());
        assert!(owner.pending_drop_order_fixture(&mut client, detach));
        assert!(client.is_closed());
    }
}

fn pipe() -> (OwnedFd, OwnedFd) {
    pipe_with(PipeFlags::NONBLOCK | PipeFlags::CLOEXEC).unwrap()
}

fn protocols() -> (LinuxProtocolOwnerV1, LinuxProtocolOwnerV1) {
    let (core_material, gui_material, _) = IssuedTlsMaterialV1::new().unwrap().into_parts();
    let (ci, go) = pipe();
    let (gi, co) = pipe();
    let (di, gdo) = pipe();
    let (gdi, d_o) = pipe();
    (
        LinuxProtocolOwnerV1::core(
            core_material,
            ATTACHMENT,
            LinuxPipeDescriptorsV1::new(ci, co, di, d_o).unwrap(),
        )
        .unwrap(),
        LinuxProtocolOwnerV1::gui(
            gui_material,
            ATTACHMENT,
            LinuxPipeDescriptorsV1::new(gi, go, gdi, gdo).unwrap(),
        )
        .unwrap(),
    )
}

fn ready_protocols() -> (LinuxProtocolOwnerV1, LinuxProtocolOwnerV1) {
    let (mut core, mut gui) = protocols();
    let began = std::time::Instant::now();
    while !(core.is_ready().unwrap() && gui.is_ready().unwrap()) {
        assert!(
            began.elapsed() < Duration::from_secs(5),
            "TLS fixture deadline"
        );
        core.poll_once().unwrap();
        gui.poll_once().unwrap();
        std::thread::yield_now();
    }
    (core, gui)
}

fn request(number: u64, command: UntrustedCommandV1<'_>) -> UntrustedRequestV1<'_> {
    UntrustedRequestV1::new(&ATTACHMENT, number, command).unwrap()
}

async fn closed_client(client: &mut LinuxRequestClientV1) {
    timeout(Duration::from_secs(2), async {
        while client.poll_once().is_ok() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("cancelled core protocol close deadline");
}

async fn next_event<F>(
    driver: &mut Pin<Box<F>>,
    client: &mut LinuxRequestClientV1,
) -> PeerRequestEventV1
where
    F: Future<Output = Result<Infallible, NativeCoreProfileErrorV1>>,
{
    timeout(Duration::from_secs(8), async {
        loop {
            client.poll_once().unwrap();
            if let Some(event) = client.with_next_event(|event| event).unwrap() {
                return event;
            }
            tokio::select! {
                result = driver.as_mut() => match result {
                    Ok(never) => match never {},
                    Err(NativeCoreProfileErrorV1) => panic!("native core profile driver stopped"),
                },
                // The run_until main future otherwise immediately wakes itself
                // and can starve local source tasks while polling native fences.
                () = tokio::time::sleep(Duration::from_millis(1)) => (),
            }
        }
    })
    .await
    .expect("native core event deadline")
}

async fn queue<F>(
    driver: &mut Pin<Box<F>>,
    client: &mut LinuxRequestClientV1,
    value: &UntrustedRequestV1<'_>,
) where
    F: Future<Output = Result<Infallible, NativeCoreProfileErrorV1>>,
{
    timeout(Duration::from_secs(5), async {
        loop {
            match client.queue_command(value).unwrap() {
                ProtocolQueueResultV1::Queued => return,
                ProtocolQueueResultV1::Backpressure | ProtocolQueueResultV1::NotReady => {
                    client.poll_once().unwrap();
                    tokio::select! {
                        result = driver.as_mut() => match result {
                            Ok(never) => match never {},
                            Err(NativeCoreProfileErrorV1) => panic!("native core profile driver stopped"),
                        },
                        () = tokio::time::sleep(Duration::from_millis(1)) => (),
                    }
                }
            }
        }
    })
    .await
    .expect("native core command queue deadline");
}

async fn profile_list<F>(
    driver: &mut Pin<Box<F>>,
    client: &mut LinuxRequestClientV1,
    number: u64,
) -> Vec<(u8, [u8; 16])>
where
    F: Future<Output = Result<Infallible, NativeCoreProfileErrorV1>>,
{
    queue(
        driver,
        client,
        &request(number, UntrustedCommandV1::ListProfiles),
    )
    .await;
    assert!(
        matches!(next_event(driver, client).await, PeerRequestEventV1::Accepted { request_number, command: CommandKindV1::ListProfiles, .. } if request_number == number)
    );
    assert!(
        matches!(next_event(driver, client).await, PeerRequestEventV1::Terminal { request_number, command: CommandKindV1::ListProfiles, completion: CompletionV1::Succeeded, effect: EffectDispositionV1::NotApplicable, refusal: None } if request_number == number)
    );
    assert!(
        matches!(next_event(driver, client).await, PeerRequestEventV1::View(PeerViewEventV1::Ready { request_number, kind: ViewKindV1::ProfileList }) if request_number == number)
    );
    assert_eq!(client.consume_view(number), Ok(ViewControlResultV1::Queued));
    assert!(
        matches!(next_event(driver, client).await, PeerRequestEventV1::View(PeerViewEventV1::Available { request_number, kind: ViewKindV1::ProfileList }) if request_number == number)
    );
    client
        .with_peer_view(number, |view| {
            let UntrustedViewV1::ProfileList { entries } = view else {
                panic!("native core returned wrong profile view");
            };
            (0..entries.len())
                .map(|index| {
                    let entry = entries.get(index).unwrap();
                    (entry.ordinal, *entry.profile.opaque())
                })
                .collect()
        })
        .unwrap()
        .unwrap()
}

async fn acknowledge<F>(driver: &mut Pin<Box<F>>, client: &mut LinuxRequestClientV1, number: u64)
where
    F: Future<Output = Result<Infallible, NativeCoreProfileErrorV1>>,
{
    assert_eq!(
        client.acknowledge_terminal(number),
        Ok(TerminalRetirementV1::Queued)
    );
    assert!(matches!(
        next_event(driver, client).await,
        PeerRequestEventV1::RetirementReceipt {
            disposition: ControlDispositionV1::Applied,
            ..
        }
    ));
}

async fn selected<F>(
    driver: &mut Pin<Box<F>>,
    client: &mut LinuxRequestClientV1,
    number: u64,
    token: &[u8; 16],
) where
    F: Future<Output = Result<Infallible, NativeCoreProfileErrorV1>>,
{
    let profile = UntrustedReferenceV1::new(ReferenceKindV1::Profile, token).unwrap();
    queue(
        driver,
        client,
        &request(number, UntrustedCommandV1::SelectProfile { profile }),
    )
    .await;
    assert!(
        matches!(next_event(driver, client).await, PeerRequestEventV1::Accepted { request_number, command: CommandKindV1::SelectProfile, .. } if request_number == number)
    );
    selected_after_accepted(driver, client, number).await;
}

async fn selected_after_accepted<F>(
    driver: &mut Pin<Box<F>>,
    client: &mut LinuxRequestClientV1,
    number: u64,
) where
    F: Future<Output = Result<Infallible, NativeCoreProfileErrorV1>>,
{
    let mut terminal = false;
    let mut ready = false;
    while !(terminal && ready) {
        match next_event(driver, client).await {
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
            _ => panic!("unexpected native selection event"),
        }
    }
    assert_eq!(client.consume_view(number), Ok(ViewControlResultV1::Queued));
    assert!(
        matches!(next_event(driver, client).await, PeerRequestEventV1::View(PeerViewEventV1::Available { request_number, kind: ViewKindV1::Lifecycle }) if request_number == number)
    );
    assert_eq!(
        client.with_peer_view(number, |view| matches!(
            view,
            UntrustedViewV1::Lifecycle {
                state: LifecycleStateV1::Locked
            }
        )),
        Ok(Some(true))
    );
    acknowledge(driver, client, number).await;
}

#[tokio::test(flavor = "current_thread")]
async fn private_bus_core_lists_selects_and_switches_only_after_native_cleanup() {
    if !opted_in() {
        return;
    }
    let _serial = PROFILE_TEST.lock().unwrap();
    let local = LocalSet::new();
    local
        .run_until(Box::pin(async {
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

            let first = profile_list(&mut driver, &mut client, 1).await;
            acknowledge(&mut driver, &mut client, 1).await;
            selected(&mut driver, &mut client, 2, &first[0].1).await;
            wait_until(|| data.count() == 1).await;

            let second = profile_list(&mut driver, &mut client, 3).await;
            acknowledge(&mut driver, &mut client, 3).await;
            // Check EOF inside the replacement Inhibit handler itself. A raw
            // lookup counter also observes old-source periodic revalidation and
            // therefore cannot witness replacement startup ordering.
            data.require_prior_inhibitors_released
                .store(true, Ordering::SeqCst);
            selected(&mut driver, &mut client, 4, &second[1].1).await;
            wait_until(|| data.count() == 2).await;
            assert!(data.released(0));
            assert!(!data.released(1), "new native inhibitor released early");

            detached(&mut driver, &mut client, 5).await;
            assert!(
                data.released(1),
                "detach completion preceded native cleanup"
            );
            let mut competitor = registry.attach().unwrap();
            assert_eq!(
                competitor.select(ProfileSlotV1::Two).unwrap().slot(),
                ProfileSlotV1::Two
            );
            competitor.deselect().unwrap();
            assert_eq!(
                timeout(Duration::from_secs(6), &mut driver).await.unwrap(),
                Err(NativeCoreProfileErrorV1),
                "detached coordinator outlived its fixed epilogue"
            );
            drop(driver);
            closed_client(&mut client).await;
            client.close();
            drop(service);
        }))
        .await;
}

async fn detached<F>(driver: &mut Pin<Box<F>>, client: &mut LinuxRequestClientV1, number: u64)
where
    F: Future<Output = Result<Infallible, NativeCoreProfileErrorV1>>,
{
    queue(driver, client, &request(number, UntrustedCommandV1::Detach)).await;
    let (mut accepted, mut invalidated, mut terminal, mut ready) = (false, false, false, false);
    while !(accepted && invalidated && terminal && ready) {
        match next_event(driver, client).await {
            PeerRequestEventV1::Accepted {
                request_number,
                command: CommandKindV1::Detach,
                ..
            } if request_number == number && !accepted => accepted = true,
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
            } if request_number == number && accepted && !terminal => terminal = true,
            PeerRequestEventV1::View(PeerViewEventV1::Ready {
                request_number,
                kind: ViewKindV1::Detached,
            }) if request_number == number && terminal && !ready => ready = true,
            _ => panic!("unexpected native detach event"),
        }
    }
    assert_eq!(client.consume_view(number), Ok(ViewControlResultV1::Queued));
    assert!(matches!(
        next_event(driver, client).await,
        PeerRequestEventV1::View(PeerViewEventV1::Available {
            request_number,
            kind: ViewKindV1::Detached,
        }) if request_number == number
    ));
    assert_eq!(
        client.with_peer_view(number, |view| matches!(
            view,
            UntrustedViewV1::Detached {
                cleanup: CleanupStateV1::Unacknowledged
            }
        )),
        Ok(Some(true))
    );
    acknowledge(driver, client, number).await;
}

#[tokio::test(flavor = "current_thread")]
async fn private_bus_core_busy_switch_does_not_restore_prior_native_owner() {
    if !opted_in() {
        return;
    }
    let _serial = PROFILE_TEST.lock().unwrap();
    let local = LocalSet::new();
    local
        .run_until(Box::pin(async {
            let files = Files::new();
            let registry = registry(
                &files,
                &[
                    (0, "one.db", ProfileSlotIntentV1::OpenExisting),
                    (1, "two.db", ProfileSlotIntentV1::OpenExisting),
                ],
            );
            let mut competitor = registry.attach().unwrap();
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
            let first = profile_list(&mut driver, &mut client, 1).await;
            acknowledge(&mut driver, &mut client, 1).await;
            selected(&mut driver, &mut client, 2, &first[0].1).await;
            wait_until(|| data.count() == 1).await;
            competitor.select(ProfileSlotV1::Two).unwrap();
            let second = profile_list(&mut driver, &mut client, 3).await;
            acknowledge(&mut driver, &mut client, 3).await;
            let profile =
                UntrustedReferenceV1::new(ReferenceKindV1::Profile, &second[1].1).unwrap();
            queue(
                &mut driver,
                &mut client,
                &request(4, UntrustedCommandV1::SelectProfile { profile }),
            )
            .await;
            assert!(matches!(
                next_event(&mut driver, &mut client).await,
                PeerRequestEventV1::Accepted {
                    request_number: 4,
                    ..
                }
            ));
            let mut refused = false;
            while !refused {
                match next_event(&mut driver, &mut client).await {
                    PeerRequestEventV1::View(PeerViewEventV1::Invalidated { .. }) => {}
                    PeerRequestEventV1::Terminal {
                        request_number: 4,
                        completion: CompletionV1::Refused,
                        refusal: Some(RefusalV1::Busy),
                        effect: EffectDispositionV1::NotApplicable,
                        ..
                    } => refused = true,
                    _ => panic!("busy switch published unexpected event"),
                }
            }
            assert_eq!(client.consume_view(4), Ok(ViewControlResultV1::NoView));
            acknowledge(&mut driver, &mut client, 4).await;
            wait_until(|| data.released(0)).await;
            assert_eq!(data.count(), 1, "busy switch started a replacement source");
            competitor.deselect().unwrap();
            drop(driver);
            client.close();
            drop(service);
        }))
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn private_bus_core_source_failure_or_loss_refuses_driver_success() {
    if !opted_in() {
        return;
    }
    let _serial = PROFILE_TEST.lock().unwrap();
    for fault in ["startup", "loss"] {
        let local = LocalSet::new();
        local
            .run_until(Box::pin(async {
                let files = Files::new();
                let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::CreateNew)]);
                let bus = PrivateBus::start().await;
                let (service, data, uid) = service(&bus).await;
                if fault == "startup" {
                    data.refuse_inhibit.store(true, Ordering::SeqCst);
                }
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
                acknowledge(&mut driver, &mut client, 1).await;
                if fault == "loss" {
                    selected(&mut driver, &mut client, 2, &names[0].1).await;
                    wait_until(|| data.count() == 1 && !data.released(0)).await;
                    service.release_name(SERVICE).await.unwrap();
                } else {
                    let profile =
                        UntrustedReferenceV1::new(ReferenceKindV1::Profile, &names[0].1).unwrap();
                    queue(
                        &mut driver,
                        &mut client,
                        &request(2, UntrustedCommandV1::SelectProfile { profile }),
                    )
                    .await;
                    assert!(matches!(
                        next_event(&mut driver, &mut client).await,
                        PeerRequestEventV1::Accepted {
                            request_number: 2,
                            ..
                        }
                    ));
                }
                assert!(
                    timeout(Duration::from_secs(5), driver.as_mut())
                        .await
                        .unwrap()
                        .is_err()
                );
                if data.count() != 0 {
                    wait_until(|| data.released(0)).await;
                }
                client.close();
                drop(service);
            }))
            .await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn cancelling_native_core_driver_releases_source_and_selection_without_receipt() {
    if !opted_in() {
        return;
    }
    let _serial = PROFILE_TEST.lock().unwrap();
    let local = LocalSet::new();
    local
        .run_until(Box::pin(async {
            let files = Files::new();
            let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
            let mut competitor = registry.attach().unwrap();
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
            acknowledge(&mut driver, &mut client, 1).await;
            selected(&mut driver, &mut client, 2, &names[0].1).await;
            wait_until(|| data.count() == 1).await;
            drop(driver);
            assert_eq!(
                competitor.select(ProfileSlotV1::One),
                Err(ProfileRegistryErrorV1::Busy)
            );
            wait_until(|| data.released(0)).await;
            timeout(Duration::from_secs(5), async {
                loop {
                    match competitor.select(ProfileSlotV1::One) {
                        Ok(_) => break,
                        Err(ProfileRegistryErrorV1::Busy) => tokio::task::yield_now().await,
                        Err(
                            ProfileRegistryErrorV1::Unavailable
                            | ProfileRegistryErrorV1::InvalidSlot
                            | ProfileRegistryErrorV1::Limit,
                        ) => panic!("cancelled driver lost registry owner"),
                    }
                }
            })
            .await
            .unwrap();
            competitor.deselect().unwrap();
            closed_client(&mut client).await;
            client.close();
            drop(service);
        }))
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn cancelling_pending_source_startup_retains_selection_until_source_cleanup() {
    if !opted_in() {
        return;
    }
    let _serial = PROFILE_TEST.lock().unwrap();
    let local = LocalSet::new();
    local
        .run_until(Box::pin(async {
            let files = Files::new();
            let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
            let mut competitor = registry.attach().unwrap();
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
            acknowledge(&mut driver, &mut client, 1).await;

            let baseline = data.owner_lookups.load(Ordering::SeqCst);
            data.pause_owner_lookup.store(true, Ordering::SeqCst);
            let profile = UntrustedReferenceV1::new(ReferenceKindV1::Profile, &names[0].1).unwrap();
            queue(
                &mut driver,
                &mut client,
                &request(2, UntrustedCommandV1::SelectProfile { profile }),
            )
            .await;
            assert!(matches!(
                next_event(&mut driver, &mut client).await,
                PeerRequestEventV1::Accepted {
                    request_number: 2,
                    command: CommandKindV1::SelectProfile,
                    ..
                }
            ));
            timeout(Duration::from_secs(5), async {
                while data.owner_lookups.load(Ordering::SeqCst) <= baseline {
                    client.poll_once().unwrap();
                    tokio::select! {
                        result = driver.as_mut() => match result {
                            Ok(never) => match never {},
                            Err(NativeCoreProfileErrorV1) => {
                                panic!("pending startup stopped before held lookup")
                            }
                        },
                        () = tokio::task::yield_now() => (),
                    }
                }
            })
            .await
            .expect("held source startup lookup deadline");

            drop(driver);
            assert_eq!(
                competitor.select(ProfileSlotV1::One),
                Err(ProfileRegistryErrorV1::Busy)
            );
            closed_client(&mut client).await;
            assert_eq!(
                competitor.select(ProfileSlotV1::One),
                Err(ProfileRegistryErrorV1::Busy),
                "protocol closure released a still-blocked source selection"
            );
            data.pause_owner_lookup.store(false, Ordering::SeqCst);
            timeout(Duration::from_secs(5), async {
                loop {
                    match competitor.select(ProfileSlotV1::One) {
                        Ok(_) => break,
                        Err(ProfileRegistryErrorV1::Busy) => tokio::task::yield_now().await,
                        Err(
                            ProfileRegistryErrorV1::Unavailable
                            | ProfileRegistryErrorV1::InvalidSlot
                            | ProfileRegistryErrorV1::Limit,
                        ) => panic!("pending startup cleanup lost registry owner"),
                    }
                }
            })
            .await
            .expect("pending source cleanup deadline");
            competitor.deselect().unwrap();
            assert_eq!(data.count(), 0, "cancelled startup acquired an inhibitor");
            client.close();
            drop(service);
        }))
        .await;
}
