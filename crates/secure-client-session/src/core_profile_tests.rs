//! Actual encrypted-pipe tests for bounded native profile-list projection.
//! Dummy files establish only registry topology, never repository authenticity.

#[path = "core_profile_work_tests.rs"]
mod work_tests;

#[cfg(feature = "linux-core-unlock-intent-evidence")]
#[path = "core_unlock_intent_tests.rs"]
mod unlock_intent_tests;

use super::tests::{
    ATTACHMENT, acknowledge, bounded, close_and_check, fixture as ordinary_fixture, next_event,
    queue, ready_protocols,
};
use super::*;
use crate::{
    LinuxRequestClientV1, PeerRequestEventV1, PeerViewEventV1, StoragePoolV1, ViewControlResultV1,
};
use ::profiles::{
    NativeProfileRegistryV1, NativeRepositoryConfig, ProfileSlotIntentV1, ProfileSlotV1,
    SecretStoreHandle,
};
use contract::{
    command::{ReferenceKindV1, UntrustedCommandV1, UntrustedReferenceV1, UntrustedRequestV1},
    response::{
        CompletionV1, ControlDispositionV1, EffectDispositionV1, LifecycleStateV1, RefusalV1,
        UntrustedViewV1, ViewKindV1,
    },
};
use repository::RepositoryProfile;
use std::{
    array, format,
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::PathBuf,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::Duration,
    vec::Vec,
};

pub(super) static PROFILE_TEST: Mutex<()> = Mutex::new(());
static NEXT: AtomicU64 = AtomicU64::new(1);

pub(super) struct Files {
    root: PathBuf,
}

impl Files {
    fn new() -> Self {
        loop {
            let root = std::env::temp_dir().join(format!(
                "wobbegong-core-profile-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);
            match builder.create(&root) {
                Ok(()) => {
                    return Self {
                        root: root.canonicalize().unwrap(),
                    };
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("private profile fixture unavailable: {:?}", error.kind()),
            }
        }
    }

    fn file(&self, slot: usize) -> PathBuf {
        let path = self.root.join(format!("profile-{slot}.db"));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        file.write_all(b"synthetic profile bytes").unwrap();
        file.sync_all().unwrap();
        path
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        let expected = format!("wobbegong-core-profile-{}-", std::process::id());
        assert!(
            self.root
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(&expected)),
            "profile fixture cleanup target changed"
        );
        let _ = fs::remove_dir_all(&self.root);
    }
}

pub(super) fn registry(slots: &[usize]) -> (Files, NativeProfileRegistryV1) {
    let files = Files::new();
    let mut configured = array::from_fn(|_| None);
    for &slot in slots {
        let path = files.file(slot);
        let id = u8::try_from(slot + 1).unwrap();
        let config = NativeRepositoryConfig::new(
            &path,
            SecretStoreHandle::from_opaque_bytes([id; 32]).unwrap(),
            RepositoryProfile::new(1, u16::from(id)).unwrap(),
        )
        .unwrap();
        configured[slot] = Some((config, ProfileSlotIntentV1::OpenExisting));
    }
    let registry = NativeProfileRegistryV1::new(configured).unwrap();
    (files, registry)
}

fn fixture(
    registry: &NativeProfileRegistryV1,
) -> (StoragePoolV1, LinuxCoreSessionV1, LinuxRequestClientV1) {
    let mut pool = StoragePoolV1::test_isolated();
    let (core_protocol, client_protocol) = ready_protocols();
    let core = LinuxCoreSessionV1::with_profiles(
        core_protocol,
        pool.attach().unwrap(),
        registry.attach().unwrap(),
    )
    .unwrap();
    let client = LinuxRequestClientV1::new(client_protocol, pool.attach().unwrap()).unwrap();
    (pool, core, client)
}

fn request(number: u64, command: UntrustedCommandV1<'_>) -> UntrustedRequestV1<'_> {
    UntrustedRequestV1::new(&ATTACHMENT, number, command).unwrap()
}

fn ready_list(core: &mut LinuxCoreSessionV1, client: &mut LinuxRequestClientV1, number: u64) {
    queue(
        core,
        client,
        &request(number, UntrustedCommandV1::ListProfiles),
    );
    assert!(matches!(
        next_event(core, client),
        PeerRequestEventV1::Accepted {
            request_number,
            command: CommandKindV1::ListProfiles,
        } if request_number == number
    ));
    assert!(matches!(
        next_event(core, client),
        PeerRequestEventV1::Terminal {
            request_number,
            command: CommandKindV1::ListProfiles,
            completion: CompletionV1::Succeeded,
            effect: EffectDispositionV1::NotApplicable,
            refusal: None,
        } if request_number == number
    ));
    assert!(matches!(
        next_event(core, client),
        PeerRequestEventV1::View(PeerViewEventV1::Ready {
            request_number,
            kind: ViewKindV1::ProfileList,
        }) if request_number == number
    ));
}

fn consume_list(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    number: u64,
) -> Vec<(u8, [u8; 16])> {
    assert_eq!(client.consume_view(number), Ok(ViewControlResultV1::Queued));
    assert!(matches!(
        next_event(core, client),
        PeerRequestEventV1::View(PeerViewEventV1::Available {
            request_number,
            kind: ViewKindV1::ProfileList,
        }) if request_number == number
    ));
    client
        .with_peer_view(number, |view| {
            let UntrustedViewV1::ProfileList { entries } = view else {
                panic!("profile request returned wrong fixed view kind");
            };
            (0..entries.len())
                .map(|index| {
                    let entry = entries.get(index).unwrap();
                    assert_eq!(entry.profile.kind(), ReferenceKindV1::Profile);
                    assert!(entry.profile.opaque().iter().any(|byte| *byte != 0));
                    (entry.ordinal, *entry.profile.opaque())
                })
                .collect()
        })
        .unwrap()
        .unwrap()
}

fn release_profile(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    token: &[u8; 16],
    disposition: ControlDispositionV1,
    expect_invalidation: bool,
) -> Option<u64> {
    let profile = UntrustedReferenceV1::new(ReferenceKindV1::Profile, token).unwrap();
    assert_eq!(
        client.release_resource(&profile),
        Ok(ProtocolQueueResultV1::Queued)
    );
    let mut receipt = false;
    let mut generation = None;
    while !receipt || (expect_invalidation && generation.is_none()) {
        match next_event(core, client) {
            PeerRequestEventV1::ResourceReleaseReceipt {
                resource_kind: ReferenceKindV1::Profile,
                disposition: actual,
                ..
            } => {
                assert_eq!(actual, disposition);
                assert!(!receipt, "duplicate resource-release receipt");
                receipt = true;
            }
            PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
                generation: actual,
                state: LifecycleStateV1::Unavailable,
                terminal: false,
            }) if expect_invalidation => {
                assert!(
                    generation.replace(actual).is_none(),
                    "duplicate invalidation"
                );
            }
            _ => panic!("unexpected resource-release event"),
        }
    }
    generation
}

#[test]
fn empty_noncontiguous_and_all_profiles_have_exact_stable_list_entries() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for slots in [&[][..], &[0, 2][..], &[0, 1, 2, 3][..]] {
        let (_files, registry) = registry(slots);
        let (pool, mut core, mut client) = fixture(&registry);
        ready_list(&mut core, &mut client, 1);
        assert_eq!(
            core.state
                .as_ref()
                .unwrap()
                .profiles
                .as_ref()
                .unwrap()
                .reference_count(),
            0
        );
        let first = consume_list(&mut core, &mut client, 1);
        assert_eq!(first.len(), slots.len());
        assert!(
            first
                .iter()
                .map(|(ordinal, _)| usize::from(*ordinal) - 1)
                .eq(slots.iter().copied()),
            "configured profile ordinals changed"
        );
        for left in 0..first.len() {
            for right in left + 1..first.len() {
                assert!(first[left].1 != first[right].1, "profile names collided");
            }
        }
        assert_eq!(
            core.state
                .as_ref()
                .unwrap()
                .profiles
                .as_ref()
                .unwrap()
                .reference_count(),
            u16::try_from(slots.len()).unwrap()
        );
        acknowledge(&mut core, &mut client, 1);

        ready_list(&mut core, &mut client, 2);
        let second = consume_list(&mut core, &mut client, 2);
        assert!(
            first == second,
            "profile names changed within one attachment"
        );
        acknowledge(&mut core, &mut client, 2);
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn profile_names_are_distinct_across_separate_core_attachments() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1, 2, 3]);
    let mut prior = None;
    for _ in 0..2 {
        let (pool, mut core, mut client) = fixture(&registry);
        ready_list(&mut core, &mut client, 1);
        let current = consume_list(&mut core, &mut client, 1);
        if let Some(prior) = &prior {
            assert!(
                prior != &current,
                "separate attachments reused profile names"
            );
        }
        prior = Some(current);
        acknowledge(&mut core, &mut client, 1);
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn published_profile_release_invalidates_views_and_regenerates_only_that_name() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (files, registry) = registry(&[0, 1, 2, 3]);
    let before = fs::metadata(files.root.join("profile-1.db")).unwrap();
    let (pool, mut core, mut client) = fixture(&registry);

    ready_list(&mut core, &mut client, 1);
    let first = consume_list(&mut core, &mut client, 1);
    ready_list(&mut core, &mut client, 2);
    let generation = release_profile(
        &mut core,
        &mut client,
        &first[1].1,
        ControlDispositionV1::Applied,
        true,
    )
    .unwrap();
    assert!(generation > 1, "profile invalidation did not advance");
    assert_eq!(client.with_peer_view(1, |_| ()), Ok(None));
    assert_eq!(client.consume_view(2), Ok(ViewControlResultV1::NoView));
    assert_eq!(
        core.state
            .as_ref()
            .unwrap()
            .profiles
            .as_ref()
            .unwrap()
            .reference_count(),
        3
    );
    acknowledge(&mut core, &mut client, 1);
    acknowledge(&mut core, &mut client, 2);

    ready_list(&mut core, &mut client, 3);
    let second = consume_list(&mut core, &mut client, 3);
    assert_eq!(second.len(), first.len());
    for index in 0..first.len() {
        assert_eq!(second[index].0, first[index].0);
        if index == 1 {
            assert!(
                second[index].1 != first[index].1,
                "released name was reused"
            );
        } else {
            assert!(second[index].1 == first[index].1, "unreleased name changed");
        }
    }
    let after = fs::metadata(files.root.join("profile-1.db")).unwrap();
    assert_eq!(
        (
            before.dev(),
            before.ino(),
            before.len(),
            before.permissions()
        ),
        (after.dev(), after.ino(), after.len(), after.permissions())
    );
    assert!(
        fs::read(files.root.join("profile-1.db"))
            .unwrap()
            .eq(b"synthetic profile bytes")
    );
    assert_eq!(
        registry.attach().unwrap().configured_slots().unwrap(),
        [true; 4]
    );

    let profile = UntrustedReferenceV1::new(ReferenceKindV1::Profile, &second[0].1).unwrap();
    queue(
        &mut core,
        &mut client,
        &request(4, UntrustedCommandV1::SelectProfile { profile }),
    );
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::Rejected {
            request_number: 4,
            command: CommandKindV1::SelectProfile,
            refusal: RefusalV1::Unavailable,
        }
    ));
    acknowledge(&mut core, &mut client, 3);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn unpublished_foreign_replayed_and_wrong_kind_names_do_not_invalidate() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool_a, mut core_a, mut client_a) = fixture(&registry);
    let (pool_b, mut core_b, mut client_b) = fixture(&registry);

    let mut unpublished = None;
    core_a
        .state
        .as_ref()
        .unwrap()
        .profiles
        .as_ref()
        .unwrap()
        .with_view(|view| {
            let UntrustedViewV1::ProfileList { entries } = view else {
                return Err(CoreSessionErrorV1);
            };
            unpublished = Some(*entries.get(0).ok_or(CoreSessionErrorV1)?.profile.opaque());
            Ok(())
        })
        .unwrap();
    let unpublished = unpublished.unwrap();
    assert!(
        release_profile(
            &mut core_a,
            &mut client_a,
            &unpublished,
            ControlDispositionV1::NoCurrentTarget,
            false,
        )
        .is_none()
    );
    assert_eq!(core_a.state.as_ref().unwrap().generation, 1);

    ready_list(&mut core_a, &mut client_a, 1);
    let published_a = consume_list(&mut core_a, &mut client_a, 1);
    ready_list(&mut core_b, &mut client_b, 1);
    let published_b = consume_list(&mut core_b, &mut client_b, 1);
    assert!(
        published_a[0].1 != published_b[0].1,
        "foreign names collided"
    );
    assert!(
        release_profile(
            &mut core_b,
            &mut client_b,
            &published_a[0].1,
            ControlDispositionV1::NoCurrentTarget,
            false,
        )
        .is_none()
    );
    assert_eq!(core_b.state.as_ref().unwrap().generation, 1);

    let conversation =
        UntrustedReferenceV1::new(ReferenceKindV1::Conversation, &published_b[0].1).unwrap();
    assert_eq!(
        client_b.release_resource(&conversation),
        Ok(ProtocolQueueResultV1::Queued)
    );
    assert!(matches!(
        next_event(&mut core_b, &mut client_b),
        PeerRequestEventV1::ResourceReleaseReceipt {
            resource_kind: ReferenceKindV1::Conversation,
            disposition: ControlDispositionV1::NoCurrentTarget,
            ..
        }
    ));
    assert_eq!(core_b.state.as_ref().unwrap().generation, 1);

    release_profile(
        &mut core_a,
        &mut client_a,
        &published_a[0].1,
        ControlDispositionV1::Applied,
        true,
    );
    assert!(
        release_profile(
            &mut core_a,
            &mut client_a,
            &published_a[0].1,
            ControlDispositionV1::NoCurrentTarget,
            false,
        )
        .is_none()
    );
    acknowledge(&mut core_a, &mut client_a, 1);
    acknowledge(&mut core_b, &mut client_b, 1);
    close_and_check(&pool_a, &mut core_a, &mut client_a);
    close_and_check(&pool_b, &mut core_b, &mut client_b);
}

#[test]
fn exactly_three_resource_receipts_are_retained_before_backpressure() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let (pool, mut core, mut client) = fixture(&registry);
    ready_list(&mut core, &mut client, 1);
    let profiles = consume_list(&mut core, &mut client, 1);
    let profile = UntrustedReferenceV1::new(ReferenceKindV1::Profile, &profiles[0].1).unwrap();
    for _ in 0..3 {
        assert_eq!(
            client.release_resource(&profile),
            Ok(ProtocolQueueResultV1::Queued)
        );
    }
    assert_eq!(
        client.release_resource(&profile),
        Ok(ProtocolQueueResultV1::Backpressure)
    );
    assert_eq!(client.counts().unwrap().retirement_receipts, 3);

    let mut receipts = Vec::new();
    let mut invalidated = false;
    while receipts.len() != 3 || !invalidated {
        match next_event(&mut core, &mut client) {
            PeerRequestEventV1::ResourceReleaseReceipt {
                control_number,
                resource_kind: ReferenceKindV1::Profile,
                disposition,
            } => receipts.push((control_number, disposition)),
            PeerRequestEventV1::View(PeerViewEventV1::Invalidated { .. }) => {
                assert!(!invalidated, "duplicate invalidation");
                invalidated = true;
            }
            _ => panic!("unexpected bounded-release event"),
        }
    }
    assert_eq!(client.counts().unwrap().retirement_receipts, 0);
    assert_eq!(receipts[0].1, ControlDispositionV1::Applied);
    assert!(
        receipts[1..]
            .iter()
            .all(|(_, value)| *value == ControlDispositionV1::NoCurrentTarget)
    );
    assert_eq!(
        client.release_resource(&profile),
        Ok(ProtocolQueueResultV1::Queued)
    );
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::ResourceReleaseReceipt {
            control_number,
            disposition: ControlDispositionV1::NoCurrentTarget,
            ..
        } if control_number == receipts[2].0 + 1
    ));
    acknowledge(&mut core, &mut client, 1);
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn private_release_checkpoints_coalesce_deadlines_and_cancel_unqueued_delivery() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let (pool, mut core, mut client) = fixture(&registry);
    ready_list(&mut core, &mut client, 1);
    let names = consume_list(&mut core, &mut client, 1);
    ready_list(&mut core, &mut client, 2);
    // Private transition cuts isolate output reservation/coalescing; synthetic
    // control numbers here are never claimed as received or peer-correlated.
    core.run(|state| {
        let now = state.check()?;
        let token = *state.requests[state.index(2)?].as_ref().unwrap().view;
        state.consume(77, &token, now)?;
        assert!(matches!(
            state.data.as_ref().unwrap().after,
            After::Delivery(2, 77)
        ));
        state.release_resource(78, ReferenceKindV1::Profile, &names[0].1, now)?;
        assert!(state.data.is_none());
        assert!(
            state
                .requests
                .iter()
                .flatten()
                .all(|r| r.snapshot.is_none())
        );
        let deadline = state.invalidation.as_ref().unwrap().deadline;
        state.release_resource(79, ReferenceKindV1::Profile, &names[1].1, now + 1)?;
        assert_eq!(state.invalidation.as_ref().unwrap().deadline, deadline);
        assert_eq!(state.generation, 3);
        assert_eq!(state.profiles.as_ref().unwrap().reference_count(), 0);
        state
            .storage
            .with_bytes(&state.invalidation.as_ref().unwrap().bytes, |bytes| {
                let response = contract::decode_canonical_response_v1(
                    bytes,
                    contract::response::ResponseDecodeLimitsV1::default(),
                )
                .map_err(|_| StorageErrorV1::Unavailable)?;
                assert!(matches!(
                    response.record(),
                    contract::response::UntrustedResponseV1::Invalidation {
                        projection_generation: 3,
                        terminal: false,
                        ..
                    }
                ));
                Ok(())
            })
            .map_err(|_| CoreSessionErrorV1)?;
        let mut stale_receipt = false;
        for output in state.controls.iter().flatten() {
            state
                .storage
                .with_bytes(&output.bytes, |bytes| {
                    let response = contract::decode_canonical_response_v1(
                        bytes,
                        contract::response::ResponseDecodeLimitsV1::default(),
                    )
                    .map_err(|_| StorageErrorV1::Unavailable)?;
                    stale_receipt |= matches!(
                        response.record(),
                        contract::response::UntrustedResponseV1::ViewUnavailable {
                            control_number: 77,
                            refusal: RefusalV1::Stale
                        }
                    );
                    Ok(())
                })
                .map_err(|_| CoreSessionErrorV1)?;
        }
        assert!(stale_receipt);
        Ok(())
    })
    .unwrap();
    core.state
        .as_mut()
        .unwrap()
        .invalidation
        .as_mut()
        .unwrap()
        .deadline = 0;
    assert!(core.poll_once().is_err());
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn private_release_generation_or_reserve_exhaustion_closes_without_retirement() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for overflow in [false, true] {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = fixture(&registry);
        ready_list(&mut core, &mut client, 1);
        let names = consume_list(&mut core, &mut client, 1);
        let mut no_retirement = false;
        let result = core.run(|state| {
            let now = state.check()?;
            if overflow {
                state.generation = u64::MAX;
            } else {
                for number in 77..80 {
                    state.receipt(
                        number,
                        ControlKindV1::ReleaseView,
                        ControlDispositionV1::NoCurrentTarget,
                        now,
                    )?;
                }
            }
            let result = state.release_resource(80, ReferenceKindV1::Profile, &names[0].1, now);
            no_retirement = state.profiles.as_ref().unwrap().reference_count() == 1;
            result
        });
        assert!(result.is_err());
        assert!(no_retirement);
        assert!(core.is_closed());
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn release_before_terminal_publication_reports_stale_without_a_view() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for captured in [false, true] {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = fixture(&registry);
        ready_list(&mut core, &mut client, 1);
        let names = consume_list(&mut core, &mut client, 1);
        queue(
            &mut core,
            &mut client,
            &request(2, UntrustedCommandV1::ListProfiles),
        );
        bounded(|| {
            core.poll_once().unwrap();
            let state = core.state.as_ref().unwrap();
            state
                .requests
                .iter()
                .flatten()
                .any(|r| r.number == 2 && r.phase == Phase::Capture)
        });
        // Witness the actual Accepted publication cut; drive only transport
        // while receiving it, so the core has not yet performed capture.
        bounded(|| {
            core.state.as_mut().unwrap().protocol.poll_once().unwrap();
            match client.with_next_event(|event| event).unwrap() {
                Some(PeerRequestEventV1::Accepted {
                    request_number: 2, ..
                }) => true,
                None => false,
                _ => panic!("unexpected accepted-cut event"),
            }
        });
        if captured {
            core.poll_once().unwrap();
        }
        let state = core.state.as_ref().unwrap();
        let target = state.requests[state.index(2).unwrap()].as_ref().unwrap();
        assert_eq!(target.snapshot.is_some(), captured);
        let profile = UntrustedReferenceV1::new(ReferenceKindV1::Profile, &names[0].1).unwrap();
        assert_eq!(
            client.release_resource(&profile),
            Ok(ProtocolQueueResultV1::Queued)
        );
        let (mut invalidated, mut receipt, mut terminal) = (false, false, false);
        while !(invalidated && receipt && terminal) {
            match next_event(&mut core, &mut client) {
                PeerRequestEventV1::View(PeerViewEventV1::Invalidated { .. }) => invalidated = true,
                PeerRequestEventV1::ResourceReleaseReceipt {
                    disposition: ControlDispositionV1::Applied,
                    ..
                } => receipt = true,
                PeerRequestEventV1::Terminal {
                    request_number: 2,
                    completion: CompletionV1::Refused,
                    refusal: Some(RefusalV1::Stale),
                    effect: EffectDispositionV1::NotApplicable,
                    ..
                } => terminal = true,
                _ => panic!("stale capture advertised a successful view"),
            }
        }
        assert_eq!(client.consume_view(2), Ok(ViewControlResultV1::NoView));
        // A viewless refusal can be acknowledged without awaiting ViewReady.
        acknowledge(&mut core, &mut client, 2);
        acknowledge(&mut core, &mut client, 1);
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn released_or_expired_profile_view_never_authorizes_selection() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for expired in [false, true] {
        let (_files, registry) = registry(&[0]);
        let (pool, mut core, mut client) = fixture(&registry);
        ready_list(&mut core, &mut client, 1);
        let issued = consume_list(&mut core, &mut client, 1);
        let token = issued[0].1;
        acknowledge(&mut core, &mut client, 1);

        ready_list(&mut core, &mut client, 2);
        if expired {
            thread::sleep(Duration::from_millis(5_050));
            assert_eq!(client.consume_view(2), Ok(ViewControlResultV1::NoView));
            assert!(
                client
                    .with_peer_view(2, |_| panic!("expired profile view callback"))
                    .unwrap()
                    .is_none()
            );
        } else {
            assert_eq!(client.release_view(2), Ok(ViewControlResultV1::Queued));
            assert!(matches!(
                next_event(&mut core, &mut client),
                PeerRequestEventV1::View(PeerViewEventV1::Released {
                    request_number: 2,
                    ..
                })
            ));
        }
        acknowledge(&mut core, &mut client, 2);
        let profile = UntrustedReferenceV1::new(ReferenceKindV1::Profile, &token).unwrap();
        let select = request(3, UntrustedCommandV1::SelectProfile { profile });
        queue(&mut core, &mut client, &select);
        assert!(matches!(
            next_event(&mut core, &mut client),
            PeerRequestEventV1::Rejected {
                request_number: 3,
                command: CommandKindV1::SelectProfile,
                refusal: RefusalV1::Unavailable,
            }
        ));
        close_and_check(&pool, &mut core, &mut client);
    }
}

#[test]
fn idle_wait_rechecks_profile_binding_before_more_protocol_work() {
    let _serial = PROFILE_TEST
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (files, registry) = registry(&[0]);
    let path = files.root.join("profile-0.db");
    let replacement_path = files.root.join("original.db");
    let (pool, mut core, mut client) = fixture(&registry);
    let substitute = thread::spawn(move || {
        thread::sleep(Duration::from_millis(50));
        fs::rename(&path, replacement_path).unwrap();
        let mut replacement = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        replacement.write_all(b"substituted fixture bytes").unwrap();
        replacement.sync_all().unwrap();
    });

    assert!(core.wait_once().is_err());
    substitute.join().unwrap();
    assert!(core.is_closed());
    client.close();
    assert_eq!(pool.test_usage(), (0, 0));
}

#[test]
fn ordinary_core_remains_diagnostics_only_when_profile_feature_is_enabled() {
    let (pool, mut core, mut client) = ordinary_fixture();
    queue(
        &mut core,
        &mut client,
        &request(1, UntrustedCommandV1::ListProfiles),
    );
    assert!(matches!(
        next_event(&mut core, &mut client),
        PeerRequestEventV1::Rejected {
            request_number: 1,
            command: CommandKindV1::ListProfiles,
            refusal: RefusalV1::Unavailable,
        }
    ));
    close_and_check(&pool, &mut core, &mut client);
}

#[test]
fn registry_close_or_file_substitution_closes_core_and_clears_charges() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for fault in ["close-before-consume", "substitute-before-output"] {
        let (files, mut registry) = registry(&[0]);
        let path = files.root.join("profile-0.db");
        let (pool, mut core, mut client) = fixture(&registry);
        if fault == "close-before-consume" {
            ready_list(&mut core, &mut client, 1);
            registry.close();
            assert_eq!(client.consume_view(1), Ok(ViewControlResultV1::Queued));
        } else {
            queue(
                &mut core,
                &mut client,
                &request(1, UntrustedCommandV1::ListProfiles),
            );
            fs::rename(&path, files.root.join("original.db")).unwrap();
            let mut replacement = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
                .unwrap();
            replacement.write_all(b"substituted fixture bytes").unwrap();
            replacement.sync_all().unwrap();
        }
        assert!(core.poll_once().is_err());
        assert!(core.is_closed());
        client.close();
        assert_eq!(pool.test_usage(), (0, 0));
    }
}

#[test]
fn preselected_attachment_is_refused_and_its_selection_lease_is_released() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut selected = registry.attach().unwrap();
    selected.select(ProfileSlotV1::One).unwrap();
    let mut pool = StoragePoolV1::test_isolated();
    let (core_protocol, mut client_protocol) = ready_protocols();
    assert!(
        LinuxCoreSessionV1::with_profiles(core_protocol, pool.attach().unwrap(), selected,)
            .is_err()
    );
    let mut replacement = registry.attach().unwrap();
    assert!(replacement.select(ProfileSlotV1::One).is_ok());
    replacement.deselect().unwrap();
    replacement.close();
    client_protocol.close();
    bounded(|| pool.test_usage() == (0, 0));
}
