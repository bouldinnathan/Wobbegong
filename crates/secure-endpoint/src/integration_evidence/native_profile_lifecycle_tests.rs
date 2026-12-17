//! Synthetic filesystem tests for the locked-only native profile lifetime.
//! Dummy files establish registry topology only; no store or keyring is opened.
// Separate current-thread runtimes serialize the actual process-global registry.
#![allow(clippy::await_holding_lock)]

#[cfg(feature = "native-linux-core-unlock-composition-evidence")]
#[path = "native_profile_catalogue_tests.rs"]
mod request_catalogue_tests;

use super::*;

#[test]
fn configured_profile_role_constructs_only_the_explicit_custody_family() {
    for intent in [
        ProfileSlotIntentV1::CreateNew,
        ProfileSlotIntentV1::ResumeInitialization,
        ProfileSlotIntentV1::OpenExisting,
    ] {
        let first = NativeProfileRoleV1::FirstDevice.session(intent).unwrap();
        assert!(matches!(first, Session::First(_)));
        assert_eq!(first.state(), FirstDeviceUnlockStateV1::Locked);
        let recovered = NativeProfileRoleV1::RecoveredDevice.session(intent);
        if intent == ProfileSlotIntentV1::OpenExisting {
            let recovered = recovered.unwrap();
            assert!(matches!(recovered, Session::Recovered(_)));
            assert_eq!(recovered.state(), FirstDeviceUnlockStateV1::Locked);
        } else {
            assert!(matches!(
                recovered,
                Err(NativeProfileLifecycleErrorV1::Configuration)
            ));
        }
    }
}

#[cfg(feature = "native-linux-core-profile-evidence")]
#[test]
fn configured_profile_roles_refuse_missing_slots_without_legacy_fallback() {
    use NativeProfileRoleV1::{FirstDevice, RecoveredDevice};
    let slots = [
        ProfileSlotV1::One,
        ProfileSlotV1::Two,
        ProfileSlotV1::Three,
        ProfileSlotV1::Four,
    ];
    assert!(ProfileRoles::configured([None; 4]).is_err());
    for (selected, slot) in slots.into_iter().enumerate() {
        for role in [FirstDevice, RecoveredDevice] {
            let mut configured = [None; 4];
            configured[selected] = Some(role);
            let frozen = ProfileRoles::configured(configured).unwrap();
            // Changing the caller's array after configuration cannot change this owner.
            configured[selected] = None;
            assert_eq!(configured, [None; 4]);
            assert_eq!(frozen.role(slot).unwrap(), role);
            for other in slots.into_iter().filter(|other| *other != slot) {
                assert!(frozen.role(other).is_err());
            }
        }
        assert_eq!(ProfileRoles::default().role(slot).unwrap(), FirstDevice);
    }
    let mixed = ProfileRoles::configured([
        Some(RecoveredDevice),
        Some(FirstDevice),
        None,
        Some(RecoveredDevice),
    ])
    .unwrap();
    assert_eq!(mixed.role(ProfileSlotV1::One).unwrap(), RecoveredDevice);
    assert_eq!(mixed.role(ProfileSlotV1::Two).unwrap(), FirstDevice);
    assert!(mixed.role(ProfileSlotV1::Three).is_err());
    assert_eq!(mixed.role(ProfileSlotV1::Four).unwrap(), RecoveredDevice);
}

use std::{
    array,
    cell::Cell,
    fs::{self, OpenOptions},
    future::Future,
    io::Write,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    pin::Pin,
    rc::Rc,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll, Waker},
};
use tokio::task::LocalSet;
use wobbegong_secure_repository::RepositoryProfile;
use wobbegong_secure_repository_linux::{
    NativeProfileAttachmentV1, NativeProfileRegistryV1, NativeRepositoryConfig,
    ProfileSlotIntentV1, SecretStoreHandle,
};

pub(in super::super) static PROFILE_TEST: &Mutex<()> =
    &crate::integration_evidence::NATIVE_PROFILE_TEST;
static NEXT: AtomicU64 = AtomicU64::new(1);

pub(in super::super) struct Files(PathBuf);

impl Files {
    pub(in super::super) fn new() -> Self {
        loop {
            let path = std::env::temp_dir().join(format!(
                "wobbegong-native-profile-lifecycle-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);
            match builder.create(&path) {
                Ok(()) => return Self(path.canonicalize().unwrap()),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("profile fixture unavailable: {:?}", error.kind()),
            }
        }
    }
    pub(in super::super) fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
    fn file(&self, name: &str) -> PathBuf {
        let path = self.path(name);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        file.write_all(b"synthetic profile registry bytes").unwrap();
        file.sync_all().unwrap();
        path
    }
}
impl Drop for Files {
    fn drop(&mut self) {
        let prefix = format!("wobbegong-native-profile-lifecycle-{}-", std::process::id());
        assert!(
            self.0
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(&prefix)),
            "profile fixture cleanup target changed"
        );
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn config(path: &Path, id: u8) -> NativeRepositoryConfig {
    NativeRepositoryConfig::new(
        path,
        SecretStoreHandle::from_opaque_bytes([id; 32]).unwrap(),
        RepositoryProfile::new(1, u16::from(id)).unwrap(),
    )
    .unwrap()
}

pub(in super::super) fn registry(
    files: &Files,
    slots: &[(usize, &str, ProfileSlotIntentV1)],
) -> NativeProfileRegistryV1 {
    let mut values = array::from_fn(|_| None);
    for &(index, name, intent) in slots {
        let path = if intent == ProfileSlotIntentV1::OpenExisting {
            files.file(name)
        } else {
            files.path(name)
        };
        values[index] = Some((config(&path, u8::try_from(index + 1).unwrap()), intent));
    }
    NativeProfileRegistryV1::new(values).unwrap()
}

fn assert_pending<F: Future>(future: Pin<&mut F>) {
    assert!(matches!(
        future.poll(&mut Context::from_waker(Waker::noop())),
        Poll::Pending
    ));
}

async fn drive_cleanup() {
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
}

// These tests compose a real selected registry/facade with the existing manual
// catalogue reply fixture. They test response lifetime, not native custody or a
// fresh authentication. No store, installed keyring or desktop is opened here.
mod catalogue_scope_tests {
    use super::super::super::{NativeLifecycleErrorV1, reply_tests::catalogue_reads::Manual};
    use super::*;
    use crate::integration_evidence::ClientConversationListRequestV1;

    fn prepared(
        local: &LocalSet,
        registry: &NativeProfileRegistryV1,
    ) -> (NativeProfileLifecycleV1, Manual, NativeLifecycleObserverV1) {
        let (mut owner, observer) = NativeProfileLifecycleV1::prepare(
            local,
            Duration::from_secs(60),
            registry.attach().unwrap(),
            ProfileSlotV1::One,
        )
        .unwrap();
        let mut replies = Manual::new(local);
        replies.replace_io(owner.controller.as_mut().unwrap());
        (owner, replies, observer)
    }

    fn query() -> ClientConversationListRequestV1 {
        ClientConversationListRequestV1::new(1, None).unwrap()
    }

    async fn finish(
        mut owner: NativeProfileLifecycleV1,
        replies: Manual,
        local: &LocalSet,
        healthy: bool,
    ) {
        owner.begin_cleanup();
        replies.finish(local).await;
        let result = local
            .run_until(owner.wait_for_cleanup(Duration::from_secs(1)))
            .await;
        assert_eq!(result.is_ok(), healthy);
        let cleanup = owner.cleanup.as_ref().unwrap();
        assert_eq!(cleanup.controller_result, Some(true));
        assert_eq!(cleanup.source_result, Some(true));
        assert!(cleanup.controller.is_none() && cleanup.source.is_none());
        if healthy {
            let attachment = local.run_until(owner.detach()).await.unwrap();
            assert_eq!(attachment.selection().unwrap(), None);
        } else {
            drop(owner);
        }
        local.run_until(drive_cleanup()).await;
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn selected_catalogue_buffered_page_rechecks_registry_without_owner_progress() {
        let _serial = PROFILE_TEST.lock().unwrap();
        for close_registry in [false, true] {
            let files = Files::new();
            let mut registry =
                registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
            let local = LocalSet::new();
            let (owner, mut replies, _source) = prepared(&local, &registry);
            let mut read = Box::pin(
                owner
                    .controller
                    .as_ref()
                    .unwrap()
                    .list_client_conversations_v1(query()),
            );
            assert_pending(read.as_mut());
            replies.respond();
            if close_registry {
                registry.close();
            }
            let result = read.as_mut().poll(&mut Context::from_waker(Waker::noop()));
            if close_registry {
                assert!(matches!(
                    result,
                    Poll::Ready(Err(NativeLifecycleErrorV1::Interrupted))
                ));
            } else {
                assert!(matches!(result, Poll::Ready(Ok(page)) if page.conversations().is_empty()));
            }
            drop(read);
            finish(owner, replies, &local, !close_registry).await;
            assert_eq!(
                fs::read(files.path("one.db")).unwrap(),
                b"synthetic profile registry bytes"
            );
        }
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn selected_catalogue_checks_before_enqueue_and_each_pending_poll() {
        let _serial = PROFILE_TEST.lock().unwrap();
        for queued in [false, true] {
            let files = Files::new();
            let mut registry =
                registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
            let local = LocalSet::new();
            let (owner, replies, _source) = prepared(&local, &registry);
            let controller = owner.controller.as_ref().unwrap();
            let mut read = Box::pin(controller.list_client_conversations_v1(query()));
            if queued {
                assert_pending(read.as_mut());
            }
            let capacity = controller.requests.capacity();
            assert_eq!(capacity, usize::from(!queued));
            registry.close();
            assert!(matches!(
                read.as_mut().poll(&mut Context::from_waker(Waker::noop())),
                Poll::Ready(Err(NativeLifecycleErrorV1::Interrupted))
            ));
            assert_eq!(controller.requests.capacity(), capacity);
            drop(read);
            finish(owner, replies, &local, false).await;
        }
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn selected_catalogue_rejects_replaced_pinned_file_before_buffered_consumption() {
        let _serial = PROFILE_TEST.lock().unwrap();
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let (owner, mut replies, _source) = prepared(&local, &registry);
        let mut read = Box::pin(
            owner
                .controller
                .as_ref()
                .unwrap()
                .list_client_conversations_v1(query()),
        );
        assert_pending(read.as_mut());
        replies.respond();
        fs::rename(files.path("one.db"), files.path("retained-original.db")).unwrap();
        files.file("one.db"); // Equal bytes at the old pathname are not the pinned inode.
        assert!(matches!(
            read.as_mut().poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Err(NativeLifecycleErrorV1::Interrupted))
        ));
        assert!(registry.is_closed());
        drop(read);
        finish(owner, replies, &local, false).await;
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn selected_catalogue_close_cannot_be_undone_by_a_replacement_facade_signal() {
        let _serial = PROFILE_TEST.lock().unwrap();
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let (mut owner, replies, _source) = prepared(&local, &registry);
        let mut read = Box::pin(
            owner
                .controller
                .as_ref()
                .unwrap()
                .list_client_conversations_v1(query()),
        );
        drop(owner.views.take());
        // A fresh local signal is not the signal captured by this selected binding.
        owner.views = Some(ProfileViews::new());
        owner.binding.as_ref().unwrap().check().unwrap(); // Cleanup still has the exact lease.
        assert!(matches!(
            read.as_mut().poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Err(NativeLifecycleErrorV1::Interrupted))
        ));
        assert_eq!(owner.controller.as_ref().unwrap().requests.capacity(), 1);
        drop(read);
        let mut later = Box::pin(
            owner
                .controller
                .as_ref()
                .unwrap()
                .list_client_conversations_v1(query()),
        );
        assert!(matches!(
            later.as_mut().poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Err(NativeLifecycleErrorV1::Interrupted))
        ));
        drop(later);
        finish(owner, replies, &local, true).await;
    }

    #[cfg(feature = "native-linux-core-profile-evidence")]
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn selected_catalogue_actual_facade_drop_refuses_while_cleanup_retains_workers() {
        let _serial = PROFILE_TEST.lock().unwrap();
        for phase in 0..3 {
            let files = Files::new();
            let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
            let local = LocalSet::new();
            let retirement = SelectedRetirement::new();
            let (mut owner, mut replies, _source) = prepared(&local, &registry);
            owner.retirement = Some(retirement.reserve().unwrap());
            let binding = Rc::downgrade(owner.binding.as_ref().unwrap());
            let strong = binding.strong_count();
            let queue = owner.controller.as_ref().unwrap().requests.downgrade();
            let mut read = Box::pin(
                owner
                    .controller
                    .as_ref()
                    .unwrap()
                    .list_client_conversations_v1(query()),
            );
            assert_eq!(binding.strong_count(), strong);
            if phase > 0 {
                assert_pending(read.as_mut());
            }
            if phase == 2 {
                replies.respond();
            }
            drop(owner);
            assert!(
                queue.upgrade().is_some(),
                "actual cleanup still owns the native controller"
            );
            assert_eq!(binding.strong_count(), strong);
            assert!(matches!(
                read.as_mut().poll(&mut Context::from_waker(Waker::noop())),
                Poll::Ready(Err(NativeLifecycleErrorV1::Interrupted))
            ));
            let mut competitor = registry.attach().unwrap();
            assert_eq!(
                competitor.select(ProfileSlotV1::One),
                Err(ProfileRegistryErrorV1::Busy)
            );
            retirement.begin_cleanup();
            replies.finish(&local).await;
            local
                .run_until(tokio::time::timeout(
                    Duration::from_secs(1),
                    poll_fn(|cx| {
                        if retirement.poll(cx) {
                            Poll::Ready(())
                        } else {
                            Poll::Pending
                        }
                    }),
                ))
                .await
                .unwrap();
            assert!(!retirement.failed() && !retirement.late());
            assert!(binding.upgrade().is_none());
            assert!(queue.upgrade().is_none());
            // The already-refused read is still retained and cannot hold the lease.
            competitor.select(ProfileSlotV1::One).unwrap();
            competitor.deselect().unwrap();
            drop(read);
        }
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn selected_catalogue_unpolled_read_does_not_block_actual_detach() {
        let _serial = PROFILE_TEST.lock().unwrap();
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let (owner, replies, _source) = prepared(&local, &registry);
        let binding = Rc::downgrade(owner.binding.as_ref().unwrap());
        let mut read = Box::pin(
            owner
                .controller
                .as_ref()
                .unwrap()
                .list_client_conversations_v1(query()),
        );
        finish(owner, replies, &local, true).await;
        assert!(binding.upgrade().is_none());
        assert!(matches!(
            read.as_mut().poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Err(NativeLifecycleErrorV1::Interrupted))
        ));
    }

    #[test]
    fn selected_catalogue_binding_rejects_same_slot_reselection_but_preserves_noop() {
        let _serial = PROFILE_TEST.lock().unwrap();
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let mut attachment = registry.attach().unwrap();
        let selected = attachment.select(ProfileSlotV1::One).unwrap();
        let views = ProfileViews::new();
        let mut binding = Binding::new(attachment, selected, &views).unwrap();
        binding.attachment.select(ProfileSlotV1::One).unwrap();
        binding.check().unwrap();
        binding.attachment.deselect().unwrap();
        assert_eq!(
            binding.attachment.select(ProfileSlotV1::One).unwrap(),
            selected
        );
        assert!(binding.check().is_err());
        assert_eq!(
            binding.watch.observe().unwrap().selection_revision(),
            binding.selection_revision + 2
        );
    }

    #[test]
    fn selected_catalogue_scope_retains_neither_binding_nor_attachment() {
        let _serial = PROFILE_TEST.lock().unwrap();
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let mut attachment = registry.attach().unwrap();
        let selected = attachment.select(ProfileSlotV1::One).unwrap();
        let views = ProfileViews::new();
        let binding = Rc::new(Binding::new(attachment, selected, &views).unwrap());
        let scope = CatalogueScope::new(&binding);
        scope.check().unwrap();
        assert_eq!(Rc::strong_count(&binding), 1);
        drop(binding);
        assert!(scope.check().is_err());
        let mut replacement = registry.attach().unwrap();
        replacement.select(ProfileSlotV1::One).unwrap();
        assert!(scope.check().is_err());
        replacement.deselect().unwrap();
    }
}

#[cfg(feature = "native-linux-core-profile-evidence")]
mod retirement_tests {
    use super::*;

    async fn observe(retirement: &SelectedRetirement) {
        tokio::time::timeout(
            Duration::from_secs(1),
            poll_fn(|cx| {
                if retirement.poll(cx) {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            }),
        )
        .await
        .expect("bounded selected retirement joins");
    }

    #[test]
    fn native_profile_retirement_reservation_is_unique_and_stop_is_final() {
        let retirement = SelectedRetirement::new();
        assert!(!retirement.poll(&mut Context::from_waker(Waker::noop())));
        let reserved = retirement.reserve().unwrap();
        assert!(retirement.reserve().is_err());
        drop(reserved); // A refused constructor created no facade or workers.
        let reserved = retirement.reserve().unwrap();
        retirement.begin_cleanup();
        assert!(!retirement.poll(&mut Context::from_waker(Waker::noop())));
        assert!(retirement.reserve().is_err());
        drop(reserved);
        assert!(retirement.poll(&mut Context::from_waker(Waker::noop())));
        assert!(retirement.reserve().is_err());
        assert!(!retirement.failed() && !retirement.late());
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn native_profile_retirement_transfers_exact_owner_in_both_stop_orders() {
        let _serial = PROFILE_TEST.lock().unwrap();
        for stop_first in [false, true] {
            let files = Files::new();
            let registry = registry(&files, &[(0, "new.db", ProfileSlotIntentV1::CreateNew)]);
            let local = LocalSet::new();
            let retirement = SelectedRetirement::new();
            let (mut owner, _) = NativeProfileLifecycleV1::prepare(
                &local,
                Duration::from_secs(30),
                registry.attach().unwrap(),
                ProfileSlotV1::One,
            )
            .unwrap();
            owner.retirement = Some(retirement.reserve().unwrap());
            let task_id = owner
                .controller
                .as_ref()
                .unwrap()
                .task
                .as_ref()
                .unwrap()
                .id();
            let binding = Rc::downgrade(owner.binding.as_ref().unwrap());
            if stop_first {
                retirement.begin_cleanup();
                assert!(!retirement.poll(&mut Context::from_waker(Waker::noop())));
            }
            drop(owner);
            {
                let state = retirement.0.borrow();
                let pending = state.pending.as_ref().unwrap();
                assert!(!state.active && pending.retirement.is_none());
                assert!(std::ptr::eq(
                    binding.as_ptr(),
                    Rc::as_ptr(pending.binding.as_ref().unwrap())
                ));
                let retained = if stop_first {
                    pending
                        .cleanup
                        .as_ref()
                        .unwrap()
                        .controller
                        .as_ref()
                        .unwrap()
                } else {
                    pending.controller.as_ref().unwrap().task.as_ref().unwrap()
                };
                assert_eq!(retained.id(), task_id);
            }
            retirement.begin_cleanup();
            let deadline = retirement
                .0
                .borrow()
                .pending
                .as_ref()
                .unwrap()
                .cleanup
                .as_ref()
                .unwrap()
                .deadline;
            retirement.begin_cleanup();
            assert_eq!(
                retirement
                    .0
                    .borrow()
                    .pending
                    .as_ref()
                    .unwrap()
                    .cleanup
                    .as_ref()
                    .unwrap()
                    .deadline,
                deadline
            );
            assert!(!retirement.poll(&mut Context::from_waker(Waker::noop())));
            let mut competitor = registry.attach().unwrap();
            assert_eq!(
                competitor.select(ProfileSlotV1::One),
                Err(ProfileRegistryErrorV1::Busy)
            );
            local.run_until(observe(&retirement)).await;
            assert!(!retirement.failed() && !retirement.late());
            assert!(retirement.0.borrow().pending.is_none());
            assert!(binding.upgrade().is_none());
            assert!(competitor.select(ProfileSlotV1::One).is_ok());
            assert!(retirement.reserve().is_err());
        }
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn native_profile_retirement_successful_detach_allows_only_next_generation() {
        let _serial = PROFILE_TEST.lock().unwrap();
        let files = Files::new();
        let registry = registry(
            &files,
            &[
                (0, "one.db", ProfileSlotIntentV1::CreateNew),
                (1, "two.db", ProfileSlotIntentV1::CreateNew),
            ],
        );
        let retirement = SelectedRetirement::new();
        let local = LocalSet::new();
        local
            .run_until(async {
                let mut attachment = registry.attach().unwrap();
                let original = attachment.observe_lifetime().unwrap();
                for slot in [ProfileSlotV1::One, ProfileSlotV1::Two] {
                    let (mut owner, _) = NativeProfileLifecycleV1::prepare(
                        &local,
                        Duration::from_secs(30),
                        attachment,
                        slot,
                    )
                    .unwrap();
                    owner.retirement = Some(retirement.reserve().unwrap());
                    assert!(retirement.reserve().is_err());
                    attachment = owner.detach().await.unwrap();
                    assert!(original.observes_owner(&attachment).unwrap());
                    assert_eq!(attachment.selection(), Ok(None));
                    assert!(!retirement.0.borrow().active);
                    assert!(retirement.0.borrow().pending.is_none());
                }
                retirement.begin_cleanup();
                observe(&retirement).await;
                assert!(!retirement.failed() && !retirement.late());
            })
            .await;
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    #[allow(clippy::too_many_lines)] // Keep the two real joins, cancellation and original deadline in one test scope.
    async fn native_profile_retirement_keeps_partial_joins_failure_and_original_deadline() {
        let _serial = PROFILE_TEST.lock().unwrap();
        for controller_first in [false, true] {
            for mode in ["timely", "late", "failed"] {
                let files = Files::new();
                let registry = registry(&files, &[(0, "new.db", ProfileSlotIntentV1::CreateNew)]);
                let local = LocalSet::new();
                local
                    .run_until(async {
                        let retirement = SelectedRetirement::new();
                        let (mut owner, _) = NativeProfileLifecycleV1::prepare(
                            &local,
                            Duration::from_secs(30),
                            registry.attach().unwrap(),
                            ProfileSlotV1::One,
                        )
                        .unwrap();
                        owner
                            .wait_for_cleanup(Duration::from_secs(1))
                            .await
                            .unwrap();
                        // Only after joining the actual prepared task, install two
                        // owned synthetic held workers to test the private collector.
                        let (controller_release, controller_wait) = tokio::sync::oneshot::channel();
                        let (source_release, source_wait) = tokio::sync::oneshot::channel();
                        let controller = local.spawn_local(RetainedTask::new(
                            async move {
                                controller_wait.await.unwrap();
                                assert!(
                                    !(controller_first && mode == "failed"),
                                    "owned retirement controller fault"
                                );
                            },
                            Some(Rc::clone(owner.binding.as_ref().unwrap())),
                        ));
                        let source = local.spawn_local(RetainedSourceTask::new(
                            async move {
                                source_wait.await.unwrap();
                                if !controller_first && mode == "failed" {
                                    Err(super::super::super::NativeLogindErrorV1::SourceLost)
                                } else {
                                    Ok(())
                                }
                            },
                            Some(Rc::clone(owner.binding.as_ref().unwrap())),
                        ));
                        owner.cleanup = Some(selected_cleanup(Some(controller), Some(source)));
                        let deadline = owner.cleanup.as_ref().unwrap().deadline;
                        owner.retirement = Some(retirement.reserve().unwrap());
                        drop(owner);
                        retirement.begin_cleanup();
                        let remaining = if controller_first {
                            controller_release.send(()).unwrap();
                            source_release
                        } else {
                            source_release.send(()).unwrap();
                            controller_release
                        };
                        tokio::time::timeout(
                            Duration::from_secs(1),
                            poll_fn(|cx| {
                                assert!(!retirement.poll(cx));
                                let state = retirement.0.borrow();
                                let cleanup =
                                    state.pending.as_ref().unwrap().cleanup.as_ref().unwrap();
                                let first = if controller_first {
                                    cleanup.controller_result
                                } else {
                                    cleanup.source_result
                                };
                                if first.is_some() {
                                    Poll::Ready(())
                                } else {
                                    Poll::Pending
                                }
                            }),
                        )
                        .await
                        .unwrap();
                        assert_eq!(retirement.failed(), mode == "failed");
                        assert!(!retirement.late());
                        let mut cancelled = Box::pin(poll_fn(|cx| {
                            if retirement.poll(cx) {
                                Poll::Ready(())
                            } else {
                                Poll::Pending
                            }
                        }));
                        assert_pending(cancelled.as_mut());
                        drop(cancelled);
                        let mut competitor = registry.attach().unwrap();
                        assert_eq!(
                            competitor.select(ProfileSlotV1::One),
                            Err(ProfileRegistryErrorV1::Busy)
                        );
                        if mode == "late" {
                            tokio::time::advance(
                                deadline.saturating_duration_since(Instant::now()),
                            )
                            .await;
                        }
                        retirement.begin_cleanup();
                        assert_eq!(
                            retirement
                                .0
                                .borrow()
                                .pending
                                .as_ref()
                                .unwrap()
                                .cleanup
                                .as_ref()
                                .unwrap()
                                .deadline,
                            deadline
                        );
                        remaining.send(()).unwrap();
                        observe(&retirement).await;
                        assert_eq!(retirement.failed(), mode == "failed");
                        assert_eq!(retirement.late(), mode == "late");
                        assert!(retirement.0.borrow().pending.is_none());
                        assert!(competitor.select(ProfileSlotV1::One).is_ok());
                        tokio::time::advance(DETACH_LIMIT).await;
                        observe(&retirement).await;
                        assert_eq!(retirement.failed(), mode == "failed");
                        assert_eq!(retirement.late(), mode == "late");
                        assert!(retirement.reserve().is_err());
                    })
                    .await;
            }
        }
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn native_profile_retirement_retains_system_startup_before_any_os_io() {
        let _serial = PROFILE_TEST.lock().unwrap();
        for stop_first in [false, true] {
            let files = Files::new();
            let registry = registry(&files, &[(0, "new.db", ProfileSlotIntentV1::CreateNew)]);
            let local = LocalSet::new();
            let retirement = SelectedRetirement::new();
            let mut attachment = registry.attach().unwrap();
            let selected = attachment.select(ProfileSlotV1::One).unwrap();
            let mut startup = Box::pin(NativeProfileLifecycleV1::start_reserved_logind_in(
                &local,
                Duration::from_secs(30),
                attachment,
                (selected, NativeProfileRoleV1::FirstDevice),
                Some(retirement.clone()),
            ));
            assert!(!retirement.0.borrow().active);
            assert_pending(startup.as_mut());
            assert!(retirement.0.borrow().active);
            if stop_first {
                retirement.begin_cleanup();
            }
            drop(startup);
            retirement.begin_cleanup();
            {
                let state = retirement.0.borrow();
                let cleanup = state.pending.as_ref().unwrap().cleanup.as_ref().unwrap();
                assert!(cleanup.controller.is_some() && cleanup.source.is_some());
                assert!(cleanup.controller_result.is_none() && cleanup.source_result.is_none());
            }
            assert!(!retirement.poll(&mut Context::from_waker(Waker::noop())));
            let mut competitor = registry.attach().unwrap();
            assert_eq!(
                competitor.select(ProfileSlotV1::One),
                Err(ProfileRegistryErrorV1::Busy)
            );
            // Destroy the undriven LocalSet, never connecting to ambient login1.
            // Source cancellation is a failed join, not successful cleanup.
            drop(local);
            observe(&retirement).await;
            assert!(retirement.failed());
            assert!(competitor.select(ProfileSlotV1::One).is_ok());
            assert!(retirement.reserve().is_err());
        }
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn native_profile_retirement_refused_binding_still_owns_controller() {
        let _serial = PROFILE_TEST.lock().unwrap();
        let files = Files::new();
        let registry = registry(&files, &[(0, "new.db", ProfileSlotIntentV1::CreateNew)]);
        let local = LocalSet::new();
        let retirement = SelectedRetirement::new();
        let (mut owner, observer) = NativeProfileLifecycleV1::prepare(
            &local,
            Duration::from_secs(30),
            registry.attach().unwrap(),
            ProfileSlotV1::One,
        )
        .unwrap();
        owner.retirement = Some(retirement.reserve().unwrap());
        let task_id = owner
            .controller
            .as_ref()
            .unwrap()
            .task
            .as_ref()
            .unwrap()
            .id();
        assert!(
            NativeProfileLifecycleV1::bind_source(&local, owner, observer, Instant::now())
                .await
                .is_err()
        );
        {
            let state = retirement.0.borrow();
            let pending = state.pending.as_ref().unwrap();
            assert_eq!(
                pending
                    .controller
                    .as_ref()
                    .unwrap()
                    .task
                    .as_ref()
                    .unwrap()
                    .id(),
                task_id
            );
            assert!(pending.source.is_none());
        }
        retirement.begin_cleanup();
        local.run_until(observe(&retirement)).await;
        assert!(retirement.0.borrow().pending.is_none());
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_profile_wait_cleanup_fences_before_unpolled_or_invalid_wait() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for (budget, polled) in [
        (Duration::ZERO, false),
        (Duration::ZERO, true),
        (Duration::from_secs(61), true),
        (Duration::from_secs(1), false),
    ] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "new.db", ProfileSlotIntentV1::CreateNew)]);
        let local = LocalSet::new();
        local
            .run_until(async {
                let (mut owner, _) = NativeProfileLifecycleV1::prepare(
                    &local,
                    Duration::from_secs(30),
                    registry.attach().unwrap(),
                    ProfileSlotV1::One,
                )
                .unwrap();
                let mut competitor = registry.attach().unwrap();
                assert_eq!(
                    competitor.select(ProfileSlotV1::One),
                    Err(ProfileRegistryErrorV1::Busy)
                );
                let observation = owner.wait_for_cleanup(budget);
                if polled {
                    assert_eq!(
                        observation.await,
                        Err(NativeProfileLifecycleErrorV1::CleanupUnconfirmed)
                    );
                } else {
                    drop(observation);
                }
                assert_eq!(owner.state(), FirstDeviceUnlockStateV1::Unavailable);
                assert!(owner.selection().is_err());
                assert!(owner.controller.is_none());
                assert!(owner.cleanup.as_ref().unwrap().controller.is_some());
                assert_eq!(
                    competitor.select(ProfileSlotV1::One),
                    Err(ProfileRegistryErrorV1::Busy)
                );
                owner
                    .wait_for_cleanup(Duration::from_secs(1))
                    .await
                    .unwrap();
                assert_eq!(
                    competitor.select(ProfileSlotV1::One),
                    Err(ProfileRegistryErrorV1::Busy)
                );
                let returned = owner.detach().await.unwrap();
                assert_eq!(returned.selection(), Ok(None));
                assert!(competitor.select(ProfileSlotV1::One).is_ok());
                competitor.deselect().unwrap();
            })
            .await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_profile_wait_cleanup_retains_joined_result_across_repeated_waits() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "new.db", ProfileSlotIntentV1::CreateNew)]);
    let local = LocalSet::new();
    local
        .run_until(async {
            let (mut owner, _) = NativeProfileLifecycleV1::prepare(
                &local,
                Duration::from_secs(30),
                registry.attach().unwrap(),
                ProfileSlotV1::One,
            )
            .unwrap();
            let mut pending = Box::pin(owner.wait_for_cleanup(Duration::from_millis(1)));
            assert_pending(pending.as_mut());
            drop(pending);
            let deadline = owner.cleanup.as_ref().unwrap().deadline;
            assert!(owner.cleanup.as_ref().unwrap().controller.is_some());
            owner
                .wait_for_cleanup(Duration::from_secs(1))
                .await
                .unwrap();
            assert!(owner.cleanup.as_ref().unwrap().timely_success());
            assert!(owner.cleanup.as_ref().unwrap().controller.is_none());
            owner
                .wait_for_cleanup(Duration::from_secs(1))
                .await
                .unwrap();
            assert!(owner.cleanup.as_ref().unwrap().timely_success());
            assert_eq!(owner.cleanup.as_ref().unwrap().deadline, deadline);
            let returned = owner.detach().await.unwrap();
            assert_eq!(returned.selection(), Ok(None));
        })
        .await;
}

fn selected_cleanup(
    controller: Option<JoinHandle<()>>,
    source: Option<JoinHandle<std::result::Result<(), super::super::NativeLogindErrorV1>>>,
) -> SelectedCleanup {
    SelectedCleanup {
        deadline: Instant::now() + DETACH_LIMIT,
        controller,
        source,
        controller_result: None,
        source_result: None,
        finished_at: None,
        confirmed_at: None,
    }
}

async fn observe_selected_joins(cleanup: &mut SelectedCleanup) {
    tokio::time::timeout(
        Duration::from_secs(1),
        poll_fn(|cx| {
            if cleanup.poll(cx) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        }),
    )
    .await
    .expect("owned selected fixture joins are bounded");
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_profile_cleanup_keeps_partial_results_in_both_orders() {
    for controller_first in [false, true] {
        for first_fails in [false, true] {
            let local = LocalSet::new();
            local
                .run_until(async {
                    let (controller_release, controller_wait) = tokio::sync::oneshot::channel();
                    let (source_release, source_wait) = tokio::sync::oneshot::channel();
                    let controller = local.spawn_local(async move {
                        controller_wait.await.unwrap();
                        assert!(
                            !(controller_first && first_fails),
                            "owned controller fixture failure"
                        );
                    });
                    let source = local.spawn_local(async move {
                        source_wait.await.unwrap();
                        if !controller_first && first_fails {
                            Err(super::super::NativeLogindErrorV1::CleanupUnconfirmed)
                        } else {
                            Ok(())
                        }
                    });
                    let mut cleanup = selected_cleanup(Some(controller), Some(source));
                    let deadline = cleanup.deadline;
                    let remaining = if controller_first {
                        controller_release.send(()).unwrap();
                        source_release
                    } else {
                        source_release.send(()).unwrap();
                        controller_release
                    };
                    tokio::time::timeout(
                        Duration::from_secs(1),
                        poll_fn(|cx| {
                            assert!(!cleanup.poll(cx));
                            if if controller_first {
                                cleanup.controller_result.is_some()
                            } else {
                                cleanup.source_result.is_some()
                            } {
                                Poll::Ready(())
                            } else {
                                Poll::Pending
                            }
                        }),
                    )
                    .await
                    .unwrap();
                    let (first_result, pending) = if controller_first {
                        assert!(cleanup.controller.is_none());
                        (cleanup.controller_result, cleanup.source.is_some())
                    } else {
                        assert!(cleanup.source.is_none());
                        (cleanup.source_result, cleanup.controller.is_some())
                    };
                    assert_eq!(first_result, Some(!first_fails));
                    assert!(pending);
                    assert!(cleanup.finished_at.is_none());
                    let mut cancelled = Box::pin(poll_fn(|cx| {
                        if cleanup.poll(cx) {
                            Poll::Ready(())
                        } else {
                            Poll::Pending
                        }
                    }));
                    assert_pending(cancelled.as_mut());
                    drop(cancelled);
                    remaining.send(()).unwrap();
                    observe_selected_joins(&mut cleanup).await;
                    assert!(cleanup.controller.is_none() && cleanup.source.is_none());
                    assert_eq!(cleanup.timely_success(), !first_fails);
                    let finished_at = cleanup.finished_at;
                    assert!(cleanup.poll(&mut Context::from_waker(Waker::noop())));
                    assert_eq!(cleanup.finished_at, finished_at);
                    assert_eq!(cleanup.deadline, deadline);
                    assert_eq!(cleanup.timely_success(), !first_fails);
                })
                .await;
        }
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_profile_cleanup_rejects_missing_panicked_and_cancelled_sources() {
    for fault in [
        "missing-controller",
        "missing-source",
        "controller-panic",
        "source-panic",
        "source-cancel",
        "source-error",
        "controller-cancel",
    ] {
        let local = LocalSet::new();
        local
            .run_until(async {
                let controller = (fault != "missing-controller").then(|| {
                    local.spawn_local(async move {
                        assert_ne!(
                            fault, "controller-panic",
                            "owned controller fixture failure"
                        );
                        if fault == "controller-cancel" {
                            std::future::pending::<()>().await;
                        }
                    })
                });
                let source = (fault != "missing-source").then(|| {
                    local.spawn_local(async move {
                        assert_ne!(fault, "source-panic", "owned source fixture failure");
                        if fault == "source-cancel" {
                            std::future::pending::<()>().await;
                        }
                        if fault == "source-error" {
                            Err(super::super::NativeLogindErrorV1::CleanupUnconfirmed)
                        } else {
                            Ok(())
                        }
                    })
                });
                if fault == "source-cancel" {
                    source.as_ref().unwrap().abort();
                }
                if fault == "controller-cancel" {
                    controller.as_ref().unwrap().abort();
                }
                let mut cleanup = selected_cleanup(controller, source);
                observe_selected_joins(&mut cleanup).await;
                assert!(cleanup.controller.is_none() && cleanup.source.is_none());
                assert_eq!(cleanup.timely_success(), fault == "controller-cancel");
                let before = (
                    cleanup.controller_result,
                    cleanup.source_result,
                    cleanup.finished_at,
                );
                assert!(cleanup.poll(&mut Context::from_waker(Waker::noop())));
                assert_eq!(
                    (
                        cleanup.controller_result,
                        cleanup.source_result,
                        cleanup.finished_at
                    ),
                    before
                );
            })
            .await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_profile_wait_cleanup_never_renews_original_deadline() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for mode in [
        "undriven",
        "ready-unobserved",
        "binding-retained",
        "cached-success",
    ] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "new.db", ProfileSlotIntentV1::CreateNew)]);
        let local = LocalSet::new();
        let (mut owner, _) = NativeProfileLifecycleV1::prepare(
            &local,
            Duration::from_secs(30),
            registry.attach().unwrap(),
            ProfileSlotV1::One,
        )
        .unwrap();
        let mut competitor = registry.attach().unwrap();
        let retained =
            (mode == "binding-retained").then(|| Rc::clone(owner.binding.as_ref().unwrap()));
        drop(owner.wait_for_cleanup(Duration::from_secs(1)));
        let deadline = owner.cleanup.as_ref().unwrap().deadline;
        if mode == "undriven" {
            let mut cancelled = Box::pin(owner.wait_for_cleanup(Duration::from_secs(1)));
            assert_pending(cancelled.as_mut());
            drop(cancelled);
            assert_eq!(
                owner.wait_for_cleanup(Duration::from_millis(20)).await,
                Err(NativeProfileLifecycleErrorV1::CleanupUnconfirmed)
            );
            assert!(owner.cleanup.as_ref().unwrap().controller.is_some());
        } else if mode == "ready-unobserved" {
            // Run cancellation to completion without observing its join result.
            let task = owner
                .cleanup
                .as_ref()
                .unwrap()
                .controller
                .as_ref()
                .unwrap()
                .abort_handle();
            local
                .run_until(async {
                    tokio::time::timeout(Duration::from_secs(1), async {
                        while !task.is_finished() {
                            tokio::time::sleep(Duration::from_millis(1)).await;
                        }
                    })
                    .await
                    .unwrap();
                })
                .await;
            assert!(owner.cleanup.as_ref().unwrap().controller_result.is_none());
        } else {
            let result = local
                .run_until(owner.wait_for_cleanup(Duration::from_secs(1)))
                .await;
            assert_eq!(
                result,
                if mode == "cached-success" {
                    Ok(())
                } else {
                    Err(NativeProfileLifecycleErrorV1::CleanupUnconfirmed)
                }
            );
        }
        tokio::time::advance(deadline.saturating_duration_since(Instant::now())).await;
        drop(retained);
        let result = local
            .run_until(owner.wait_for_cleanup(Duration::from_secs(1)))
            .await;
        assert_eq!(
            result,
            if mode == "cached-success" {
                Ok(())
            } else {
                Err(NativeProfileLifecycleErrorV1::CleanupUnconfirmed)
            }
        );
        let cleanup = owner.cleanup.as_ref().unwrap();
        assert_eq!(cleanup.deadline, deadline);
        assert!(cleanup.controller.is_none() && cleanup.source.is_none());
        assert_eq!(
            competitor.select(ProfileSlotV1::One),
            Err(ProfileRegistryErrorV1::Busy)
        );
        // Even cached timely worker cleanup cannot release an attachment late.
        assert!(matches!(
            owner.detach().await,
            Err(NativeProfileLifecycleErrorV1::CleanupUnconfirmed)
        ));
        assert!(competitor.select(ProfileSlotV1::One).is_ok());
        competitor.deselect().unwrap();
    }
}

struct DropProbe {
    competitor: Option<NativeProfileAttachmentV1>,
    observed_busy: Rc<Cell<bool>>,
}
impl Future for DropProbe {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        Poll::Pending
    }
}
impl Drop for DropProbe {
    fn drop(&mut self) {
        self.observed_busy.set(
            self.competitor.as_mut().unwrap().select(ProfileSlotV1::One)
                == Err(ProfileRegistryErrorV1::Busy),
        );
    }
}

#[test]
fn native_profile_task_destroys_owner_future_before_releasing_binding() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for polled in [false, true] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "new.db", ProfileSlotIntentV1::CreateNew)]);
        let mut attachment = registry.attach().unwrap();
        let selected = attachment.select(ProfileSlotV1::One).unwrap();
        let views = ProfileViews::new();
        let binding = Rc::new(Binding::new(attachment, selected, &views).unwrap());
        let observed_busy = Rc::new(Cell::new(false));
        let probe = DropProbe {
            competitor: Some(registry.attach().unwrap()),
            observed_busy: Rc::clone(&observed_busy),
        };
        let mut task = Box::pin(RetainedTask::new(probe, Some(binding)));
        if polled {
            assert_pending(task.as_mut());
        }
        drop(task);
        assert!(observed_busy.get(), "binding dropped before owner future");
        let mut replacement = registry.attach().unwrap();
        assert!(replacement.select(ProfileSlotV1::One).is_ok());
        replacement.deselect().unwrap();
    }
}

#[test]
fn native_profile_source_destroys_adapter_future_before_releasing_binding() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for polled in [false, true] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "new.db", ProfileSlotIntentV1::CreateNew)]);
        let mut attachment = registry.attach().unwrap();
        let selected = attachment.select(ProfileSlotV1::One).unwrap();
        let views = ProfileViews::new();
        let binding = Rc::new(Binding::new(attachment, selected, &views).unwrap());
        let observed_busy = Rc::new(Cell::new(false));
        let probe = DropProbe {
            competitor: Some(registry.attach().unwrap()),
            observed_busy: Rc::clone(&observed_busy),
        };
        let mut task = Box::pin(RetainedSourceTask::new(probe, Some(binding)));
        if polled {
            assert_pending(task.as_mut());
        }
        drop(task);
        assert!(observed_busy.get(), "binding dropped before adapter future");
        let mut replacement = registry.attach().unwrap();
        assert!(replacement.select(ProfileSlotV1::One).is_ok());
        replacement.deselect().unwrap();
        assert!(!files.path("new.db").exists());
    }
}

#[test]
fn native_profile_source_still_polls_cleanup_after_registry_loss() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let mut registry = registry(&files, &[(0, "new.db", ProfileSlotIntentV1::CreateNew)]);
    let mut attachment = registry.attach().unwrap();
    let selected = attachment.select(ProfileSlotV1::One).unwrap();
    let views = ProfileViews::new();
    let binding = Rc::new(Binding::new(attachment, selected, &views).unwrap());
    let polls = Cell::new(0);
    let source = std::future::poll_fn(|_| {
        polls.set(polls.get() + 1);
        Poll::<std::result::Result<(), super::super::NativeLogindErrorV1>>::Pending
    });
    let mut task = Box::pin(RetainedSourceTask::new(source, Some(Rc::clone(&binding))));
    assert_pending(task.as_mut());
    assert_eq!(polls.get(), 1);
    registry.close();
    assert!(binding.check().is_err());
    assert_pending(task.as_mut());
    assert_eq!(polls.get(), 2, "source cleanup must not be short-circuited");
    drop(task);
    drop(binding);
    assert!(!files.path("new.db").exists());
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_profile_drop_retains_exact_lease_until_local_cleanup() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for driven in [false, true] {
        let files = Files::new();
        let path = files.file("profile.db");
        let before = fs::metadata(&path).unwrap();
        let registry = NativeProfileRegistryV1::new([
            Some((config(&path, 1), ProfileSlotIntentV1::OpenExisting)),
            None,
            None,
            None,
        ])
        .unwrap();
        let local = LocalSet::new();
        local
            .run_until(async {
                let (owner, observer) = NativeProfileLifecycleV1::prepare(
                    &local,
                    Duration::from_secs(30),
                    registry.attach().unwrap(),
                    ProfileSlotV1::One,
                )
                .unwrap();
                assert_eq!(owner.selection().unwrap().slot(), ProfileSlotV1::One);
                assert_eq!(
                    owner.selection().unwrap().intent(),
                    ProfileSlotIntentV1::OpenExisting
                );
                let mut competitor = registry.attach().unwrap();
                assert_eq!(
                    competitor.select(ProfileSlotV1::One),
                    Err(ProfileRegistryErrorV1::Busy)
                );
                if driven {
                    observer.observe(NativeLifecycleObservationV1::Active);
                    tokio::task::yield_now().await;
                    assert_eq!(owner.state(), FirstDeviceUnlockStateV1::Locked);
                }
                drop(owner);
                assert_eq!(
                    competitor.select(ProfileSlotV1::One),
                    Err(ProfileRegistryErrorV1::Busy)
                );
                drive_cleanup().await;
                assert!(competitor.select(ProfileSlotV1::One).is_ok());
                competitor.deselect().unwrap();
            })
            .await;
        let after = fs::metadata(&path).unwrap();
        assert_eq!((before.ino(), before.len()), (after.ino(), after.len()));
        assert!(
            fs::read(path)
                .unwrap()
                .eq(b"synthetic profile registry bytes")
        );
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_profile_detach_joins_and_returns_unselected_attachment() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "new.db", ProfileSlotIntentV1::CreateNew)]);
    let local = LocalSet::new();
    local
        .run_until(async {
            let (owner, _) = NativeProfileLifecycleV1::prepare(
                &local,
                Duration::from_secs(30),
                registry.attach().unwrap(),
                ProfileSlotV1::One,
            )
            .unwrap();
            let mut competitor = registry.attach().unwrap();
            assert_eq!(
                competitor.select(ProfileSlotV1::One),
                Err(ProfileRegistryErrorV1::Busy)
            );
            let returned = owner.detach().await.unwrap();
            assert_eq!(returned.selection(), Ok(None));
            assert!(competitor.select(ProfileSlotV1::One).is_ok());
            competitor.deselect().unwrap();
            assert_eq!(
                returned.configured_slots().unwrap(),
                [true, false, false, false]
            );
        })
        .await;
    assert!(!files.path("new.db").exists());
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_profile_cancelled_detach_keeps_lease_until_owner_cleanup() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for polled in [false, true] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "new.db", ProfileSlotIntentV1::CreateNew)]);
        let local = LocalSet::new();
        local
            .run_until(async {
                let (owner, _) = NativeProfileLifecycleV1::prepare(
                    &local,
                    Duration::from_secs(30),
                    registry.attach().unwrap(),
                    ProfileSlotV1::One,
                )
                .unwrap();
                let mut competitor = registry.attach().unwrap();
                let mut detach = Box::pin(owner.detach());
                if polled {
                    assert_pending(detach.as_mut());
                }
                drop(detach);
                assert_eq!(
                    competitor.select(ProfileSlotV1::One),
                    Err(ProfileRegistryErrorV1::Busy)
                );
                drive_cleanup().await;
                assert!(competitor.select(ProfileSlotV1::One).is_ok());
                competitor.deselect().unwrap();
            })
            .await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_profile_undriven_detach_timeout_is_cleanup_unconfirmed() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "new.db", ProfileSlotIntentV1::CreateNew)]);
    let local = LocalSet::new();
    let (owner, _) = NativeProfileLifecycleV1::prepare(
        &local,
        Duration::from_secs(30),
        registry.attach().unwrap(),
        ProfileSlotV1::One,
    )
    .unwrap();
    let mut competitor = registry.attach().unwrap();
    let mut detach = Box::pin(owner.detach());
    assert_pending(detach.as_mut());
    tokio::time::advance(DETACH_LIMIT).await;
    assert!(matches!(
        detach.await,
        Err(NativeProfileLifecycleErrorV1::CleanupUnconfirmed)
    ));
    assert_eq!(
        competitor.select(ProfileSlotV1::One),
        Err(ProfileRegistryErrorV1::Busy)
    );
    local.run_until(drive_cleanup()).await;
    assert!(competitor.select(ProfileSlotV1::One).is_ok());
    competitor.deselect().unwrap();
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_profile_configuration_refusals_do_not_leak_leases() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(
        &files,
        &[
            (0, "one.db", ProfileSlotIntentV1::CreateNew),
            (1, "two.db", ProfileSlotIntentV1::CreateNew),
        ],
    );
    let local = LocalSet::new();
    assert!(matches!(
        NativeProfileLifecycleV1::prepare(
            &local,
            Duration::ZERO,
            registry.attach().unwrap(),
            ProfileSlotV1::One
        ),
        Err(NativeProfileLifecycleErrorV1::Configuration)
    ));
    let mut selected = registry.attach().unwrap();
    selected.select(ProfileSlotV1::One).unwrap();
    assert!(matches!(
        NativeProfileLifecycleV1::prepare(
            &local,
            Duration::from_secs(30),
            selected,
            ProfileSlotV1::One
        ),
        Err(NativeProfileLifecycleErrorV1::Configuration)
    ));
    let mut holder = registry.attach().unwrap();
    holder.select(ProfileSlotV1::One).unwrap();
    assert!(matches!(
        NativeProfileLifecycleV1::prepare(
            &local,
            Duration::from_secs(30),
            registry.attach().unwrap(),
            ProfileSlotV1::One
        ),
        Err(NativeProfileLifecycleErrorV1::Busy)
    ));
    holder.deselect().unwrap();
    assert!(matches!(
        NativeProfileLifecycleV1::prepare(
            &local,
            Duration::from_secs(30),
            registry.attach().unwrap(),
            ProfileSlotV1::Four
        ),
        Err(NativeProfileLifecycleErrorV1::InvalidSlot)
    ));
    let mut replacement = registry.attach().unwrap();
    assert!(replacement.select(ProfileSlotV1::One).is_ok());
    replacement.deselect().unwrap();
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_profile_registry_or_topology_loss_is_fail_closed() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for close_registry in [false, true] {
        let files = Files::new();
        let path = files.file("profile.db");
        let before = fs::read(&path).unwrap();
        let mut registry = NativeProfileRegistryV1::new([
            Some((config(&path, 1), ProfileSlotIntentV1::OpenExisting)),
            None,
            None,
            None,
        ])
        .unwrap();
        let local = LocalSet::new();
        local
            .run_until(async {
                let (owner, observer) = NativeProfileLifecycleV1::prepare(
                    &local,
                    Duration::from_secs(30),
                    registry.attach().unwrap(),
                    ProfileSlotV1::One,
                )
                .unwrap();
                observer.observe(NativeLifecycleObservationV1::Active);
                tokio::task::yield_now().await;
                observer.lock();
                tokio::task::yield_now().await;
                assert_eq!(owner.state(), FirstDeviceUnlockStateV1::Locked);
                if close_registry {
                    registry.close();
                } else {
                    fs::rename(&path, files.path("old.db")).unwrap();
                    let mut replacement = OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(&path)
                        .unwrap();
                    replacement.write_all(&before).unwrap();
                    replacement.sync_all().unwrap();
                }
                assert!(owner.selection().is_err());
                assert_eq!(owner.state(), FirstDeviceUnlockStateV1::Unavailable);
                drop(owner);
                drive_cleanup().await;
            })
            .await;
        let preserved = if close_registry {
            fs::read(&path).unwrap()
        } else {
            fs::read(files.path("old.db")).unwrap()
        };
        assert!(preserved.eq(&before));
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_profile_observer_source_loss_does_not_masquerade_as_detach() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for explicit_loss in [false, true] {
        let files = Files::new();
        let registry = registry(
            &files,
            &[(0, "resume.db", ProfileSlotIntentV1::ResumeInitialization)],
        );
        let local = LocalSet::new();
        let (owner, observer) = NativeProfileLifecycleV1::prepare(
            &local,
            Duration::from_secs(30),
            registry.attach().unwrap(),
            ProfileSlotV1::One,
        )
        .unwrap();
        assert_eq!(
            owner.selection().unwrap().intent(),
            ProfileSlotIntentV1::ResumeInitialization
        );
        observer.observe(NativeLifecycleObservationV1::Active);
        local.run_until(drive_cleanup()).await;
        assert_eq!(owner.state(), FirstDeviceUnlockStateV1::Locked);
        if explicit_loss {
            observer.observe(NativeLifecycleObservationV1::SourceLost);
        }
        drop(observer);
        assert_eq!(
            owner.selection(),
            Err(NativeProfileLifecycleErrorV1::Unavailable)
        );
        assert_eq!(owner.state(), FirstDeviceUnlockStateV1::Unavailable);
        let mut competitor = registry.attach().unwrap();
        assert_eq!(
            competitor.select(ProfileSlotV1::One),
            Err(ProfileRegistryErrorV1::Busy)
        );
        local.run_until(drive_cleanup()).await;
        // Task destruction alone does not give away a facade's retained selection.
        assert_eq!(
            competitor.select(ProfileSlotV1::One),
            Err(ProfileRegistryErrorV1::Busy)
        );
        let returned = local.run_until(owner.detach()).await.unwrap();
        assert_eq!(returned.selection(), Ok(None));
        assert!(competitor.select(ProfileSlotV1::One).is_ok());
        assert!(!files.path("resume.db").exists());
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_profile_public_startup_cancel_and_timeout_retain_lease_before_os_io() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for expire in [false, true] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "new.db", ProfileSlotIntentV1::CreateNew)]);
        let local = LocalSet::new();
        let mut startup = Box::pin(NativeProfileLifecycleV1::start_logind_in(
            &local,
            Duration::from_secs(30),
            registry.attach().unwrap(),
            ProfileSlotV1::One,
        ));
        // Poll only the public constructor; neither spawned task nor the native
        // system-bus connection body runs in this deliberately undriven LocalSet.
        assert_pending(startup.as_mut());
        let mut competitor = registry.attach().unwrap();
        assert_eq!(
            competitor.select(ProfileSlotV1::One),
            Err(ProfileRegistryErrorV1::Busy)
        );
        if expire {
            tokio::time::advance(logind::STARTUP_LIMIT).await;
            assert!(matches!(
                startup
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop())),
                Poll::Ready(Err(NativeProfileLifecycleErrorV1::Unavailable))
            ));
        }
        drop(startup);
        assert_eq!(
            competitor.select(ProfileSlotV1::One),
            Err(ProfileRegistryErrorV1::Busy)
        );
        // Destroy both unpolled task futures; never connect to ambient login1.
        drop(local);
        assert!(competitor.select(ProfileSlotV1::One).is_ok());
        assert!(!files.path("new.db").exists());
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_profile_runtime_loss_requires_destruction_and_exclusive_retention() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for extra_retention in [false, true] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "new.db", ProfileSlotIntentV1::CreateNew)]);
        let local = LocalSet::new();
        let (owner, _observer) = NativeProfileLifecycleV1::prepare(
            &local,
            Duration::from_secs(30),
            registry.attach().unwrap(),
            ProfileSlotV1::One,
        )
        .unwrap();
        let retained = extra_retention.then(|| Rc::clone(owner.binding.as_ref().unwrap()));
        let mut competitor = registry.attach().unwrap();
        drop(local);
        assert_eq!(owner.state(), FirstDeviceUnlockStateV1::Unavailable);
        assert_eq!(
            competitor.select(ProfileSlotV1::One),
            Err(ProfileRegistryErrorV1::Busy)
        );
        if extra_retention {
            // Private internal-retention cut, not an API supplied by a renderer.
            assert!(matches!(
                owner.detach().await,
                Err(NativeProfileLifecycleErrorV1::CleanupUnconfirmed)
            ));
            assert_eq!(
                competitor.select(ProfileSlotV1::One),
                Err(ProfileRegistryErrorV1::Busy)
            );
            drop(retained);
        } else {
            let returned = owner.detach().await.unwrap();
            assert_eq!(returned.selection(), Ok(None));
        }
        assert!(competitor.select(ProfileSlotV1::One).is_ok());
    }
}
