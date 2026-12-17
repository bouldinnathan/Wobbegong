//! Unit-test executable only. Real-system admission, no synthetic event ingress.
//! The separate runner supplies a disposable private session bus/keyring/store.
//! This observes OS hints; it neither drives the desktop nor proves physical sleep.

use super::*;
use crate::integration_evidence::{FirstDeviceInitializationV1, NativeFirstDeviceSessionV1};
use std::cell::RefCell;
use std::fs;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use wobbegong_secure_repository::RepositoryProfile;
use wobbegong_secure_repository_linux::{NativeRepositoryConfig, SecretStoreHandle};

const MAX_AUDIT: usize = 4096;
const CASE_LIMIT: Duration = Duration::from_secs(600);
const CLEANUP_LIMIT: Duration = Duration::from_secs(15);
const MARKER: &[u8] = b"wobbegong-native-custody-private-v1\n";
const HANDLE: [u8; 32] = [213; 32];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum AuditKind {
    Applied(Event),
    PropertyHints {
        locked: Option<bool>,
        idle: Option<bool>,
        sleeping: Option<bool>,
    },
    Projection {
        value: Observed,
        locked: bool,
        idle: bool,
    },
    Quiesced(FirstDeviceUnlockStateV1),
    Released(bool),
    Acquired,
}

#[derive(Clone, Copy, Debug)]
struct AuditEntry {
    kind: AuditKind,
    revision: u64,
    owner_state: Option<FirstDeviceUnlockStateV1>,
    owner_revision: Option<u64>,
}

#[derive(Default)]
struct Audit {
    entries: Vec<AuditEntry>,
    overflow: bool,
    status: Option<watch::Receiver<Status>>,
    observation: Option<watch::Receiver<super::super::Observation>>,
}

thread_local! {
    // Each current-thread Tokio test owns its own recorder. Normal tests retain
    // nothing; ordinary library builds have neither this TLS nor any audit tap.
    static AUDIT: RefCell<Option<Audit>> = const { RefCell::new(None) };
}

pub(super) fn record(kind: AuditKind, revision: u64) {
    AUDIT.with_borrow_mut(|slot| {
        if let Some(audit) = slot {
            if audit.entries.len() == MAX_AUDIT {
                audit.overflow = true;
            } else {
                let owner = audit
                    .status
                    .as_ref()
                    .filter(|status| status.has_changed().is_ok())
                    .map(|status| *status.borrow());
                audit.entries.push(AuditEntry {
                    kind,
                    revision,
                    owner_state: owner.map(|owner| owner.state),
                    owner_revision: owner.map(|owner| owner.revision),
                });
            }
        }
    });
}

fn record_current(kind: AuditKind) {
    let revision = AUDIT.with_borrow(|slot| {
        slot.as_ref()
            .and_then(|audit| {
                audit
                    .observation
                    .as_ref()
                    .map(|value| value.borrow().revision)
            })
            .unwrap_or(0)
    });
    record(kind, revision);
}

pub(super) fn record_properties(
    interface: &str,
    changed: &HashMap<String, OwnedValue>,
    locked: Option<bool>,
) {
    // Caller has validated sender, path, interface, and bounded dictionary.
    // Extra test hints never alter the production parser's acceptance policy.
    let boolean = |name| {
        changed
            .get(name)
            .and_then(|value| bool::try_from(value).ok())
    };
    record_current(AuditKind::PropertyHints {
        locked: (interface == SESSION).then_some(locked).flatten(),
        idle: if interface == SESSION {
            boolean("IdleHint")
        } else {
            None
        },
        sleeping: if interface == MANAGER {
            boolean("PreparingForSleep")
        } else {
            None
        },
    });
}

struct AuditOwner {
    thread: std::thread::ThreadId,
    _not_send: std::marker::PhantomData<std::rc::Rc<()>>,
}

fn arm_revision(
    observations: &watch::Receiver<super::super::Observation>,
    status: &watch::Receiver<Status>,
) -> Option<u64> {
    if observations.has_changed().is_err() || status.has_changed().is_err() {
        return None;
    }
    let observation = *observations.borrow();
    let owner = *status.borrow();
    (observation.value == Observed::Active
        && owner.state == FirstDeviceUnlockStateV1::Unlocked
        && owner.revision == observation.revision)
        .then_some(observation.revision)
}

impl AuditOwner {
    fn start() -> Self {
        AUDIT.with_borrow_mut(|slot| {
            assert!(slot.is_none(), "desktop audit already owned");
            *slot = Some(Audit::default());
        });
        Self {
            thread: std::thread::current().id(),
            _not_send: std::marker::PhantomData,
        }
    }

    fn entries(&self) -> Vec<AuditEntry> {
        assert!(
            self.thread == std::thread::current().id(),
            "desktop audit owner mismatch"
        );
        AUDIT.with_borrow(|slot| {
            let audit = slot.as_ref().expect("desktop audit unavailable");
            assert!(!audit.overflow, "desktop audit capacity exceeded");
            audit.entries.clone()
        })
    }

    fn arm(&self, controller: &NativeLifecycleControllerV1) -> (usize, u64) {
        assert!(
            self.thread == std::thread::current().id(),
            "desktop audit owner mismatch"
        );
        // No await between the matched live acknowledgment and audit offset.
        // A coalesced pre-arm OS event must not masquerade as application idle.
        let revision = arm_revision(&controller.observations, &controller.status)
            .expect("desktop authority changed before case was armed");
        AUDIT.with_borrow_mut(|slot| {
            let audit = slot.as_mut().expect("desktop audit unavailable");
            assert!(!audit.overflow, "desktop audit capacity exceeded");
            audit.status = Some(controller.status.clone());
            audit.observation = Some(controller.observations.clone());
            (audit.entries.len(), revision)
        })
    }
}

impl Drop for AuditOwner {
    fn drop(&mut self) {
        AUDIT.with_borrow_mut(|slot| *slot = None);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Case {
    ApplicationIdle,
    SessionLock,
    OsIdle,
    SleepCycle,
}

fn case(value: &str) -> Option<Case> {
    match value {
        "application-idle" => Some(Case::ApplicationIdle),
        "session-lock" => Some(Case::SessionLock),
        "os-idle" => Some(Case::OsIdle),
        "sleep-cycle" => Some(Case::SleepCycle),
        _ => None,
    }
}

fn checked<T, E>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|_| panic!("desktop evidence operation refused"))
}

fn opted_in() {
    assert!(
        std::env::var_os("WOBBEGONG_RUN_NATIVE_DESKTOP_TEST").as_deref()
            == Some(std::ffi::OsStr::new("1")),
        "explicit disposable desktop harness required"
    );
    assert!(
        std::env::var_os("WOBBEGONG_NATIVE_CUSTODY_FIXTURE").is_none(),
        "memory fixture is not native desktop acceptance"
    );
}

fn private_root() -> PathBuf {
    opted_in();
    let path = PathBuf::from(
        std::env::var_os("WOBBEGONG_NATIVE_TEST_ROOT").expect("private desktop root required"),
    );
    let root = path.parent().expect("private desktop parent required");
    assert!(
        path.is_absolute() && path == root.join("tests"),
        "invalid private layout"
    );
    let owner = checked(fs::symlink_metadata(root)).uid();
    let status = checked(fs::read_to_string("/proc/self/status"));
    let uids: Vec<_> = status
        .lines()
        .find(|line| line.starts_with("Uid:"))
        .expect("process identity unavailable")
        .split_whitespace()
        .skip(1)
        .collect();
    assert!(
        uids.len() == 4 && uids.iter().all(|value| value.parse::<u32>() == Ok(owner)),
        "private desktop owner mismatch"
    );
    for directory in [
        root.to_path_buf(),
        path.clone(),
        root.join("runtime"),
        root.join("data"),
        root.join("config"),
        root.join("cache"),
        root.join("state"),
    ] {
        let metadata = checked(fs::symlink_metadata(&directory));
        assert!(
            metadata.is_dir()
                && metadata.uid() == owner
                && metadata.permissions().mode() & 0o777 == 0o700
                && checked(directory.canonicalize()) == directory,
            "invalid private directory"
        );
    }
    for (key, name) in [
        ("XDG_RUNTIME_DIR", "runtime"),
        ("XDG_DATA_HOME", "data"),
        ("XDG_CONFIG_HOME", "config"),
        ("XDG_CACHE_HOME", "cache"),
        ("XDG_STATE_HOME", "state"),
    ] {
        assert!(
            std::env::var_os(key).as_deref() == Some(root.join(name).as_os_str()),
            "private environment mismatch"
        );
    }
    let marker = root.join("private-marker");
    let metadata = checked(fs::symlink_metadata(&marker));
    assert!(
        metadata.is_file()
            && metadata.uid() == owner
            && metadata.nlink() == 1
            && metadata.permissions().mode() & 0o777 == 0o600
            && metadata.len() == MARKER.len() as u64,
        "invalid private marker"
    );
    assert!(
        checked(fs::read(marker)) == MARKER,
        "invalid private marker"
    );
    let socket = root.join("bus");
    let metadata = checked(fs::symlink_metadata(&socket));
    assert!(
        metadata.file_type().is_socket() && metadata.uid() == owner,
        "invalid private bus socket"
    );
    let expected = format!("unix:path={}", socket.display());
    let address = std::env::var("DBUS_SESSION_BUS_ADDRESS").expect("private bus required");
    let suffix = address
        .strip_prefix(&expected)
        .expect("ambient bus refused");
    assert!(
        suffix.is_empty()
            || suffix
                .strip_prefix(",guid=")
                .is_some_and(|guid| guid.len() == 32
                    && guid
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))),
        "invalid private bus address"
    );
    path
}

fn configuration(root: &Path) -> NativeRepositoryConfig {
    checked(NativeRepositoryConfig::new(
        root.join("desktop-identity.db"),
        checked(SecretStoreHandle::from_opaque_bytes(HANDLE)),
        checked(RepositoryProfile::new(1, 1)),
    ))
}

async fn held_by_repository(connection: &Connection) -> bool {
    let proxy = checked(zbus::fdo::DBusProxy::new(connection).await);
    let name = format!("org.wobbegong.Repository.h{}", "d5".repeat(32));
    checked(
        proxy
            .name_has_owner(checked(name.as_str().try_into()))
            .await,
    )
}

async fn released(
    controller: &NativeLifecycleControllerV1,
    connection: &Connection,
    revision: u64,
) {
    checked(
        timeout(CLEANUP_LIMIT, async {
            loop {
                let status = *controller.status.borrow();
                if status.revision >= revision
                    && status.state == FirstDeviceUnlockStateV1::Locked
                    && !held_by_repository(connection).await
                {
                    break;
                }
                assert!(
                    controller.state() != FirstDeviceUnlockStateV1::Unavailable,
                    "desktop source lost before cleanup evidence"
                );
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await,
    );
}

fn target(entries: &[AuditEntry], selected: Case) -> Option<(usize, u64)> {
    entries.iter().enumerate().find_map(|(index, entry)| {
        let matched = matches!(
            (selected, entry.kind),
            (
                Case::SessionLock,
                AuditKind::Projection {
                    value: Observed::SessionLocked,
                    locked: true,
                    ..
                },
            ) | (
                Case::OsIdle,
                AuditKind::Projection {
                    value: Observed::Idle,
                    idle: true,
                    ..
                },
            ) | (Case::SleepCycle, AuditKind::Applied(Event::Sleep(true)))
        );
        matched.then_some((index, entry.revision))
    })
}

fn causal_start(entries: &[AuditEntry], selected: Case, initial_revision: u64) -> Option<bool> {
    for entry in entries {
        let desired = matches!(
            (selected, entry.kind),
            (
                Case::SessionLock,
                AuditKind::Applied(Event::Lock)
                    | AuditKind::PropertyHints {
                        locked: Some(true),
                        ..
                    }
                    | AuditKind::Projection {
                        value: Observed::SessionLocked,
                        locked: true,
                        ..
                    }
            ) | (
                Case::OsIdle,
                AuditKind::PropertyHints {
                    idle: Some(true),
                    ..
                } | AuditKind::Projection {
                    value: Observed::Idle,
                    idle: true,
                    ..
                }
            ) | (
                Case::SleepCycle,
                AuditKind::Applied(Event::Sleep(true))
                    | AuditKind::PropertyHints {
                        sleeping: Some(true),
                        ..
                    }
                    | AuditKind::Projection {
                        value: Observed::Suspending,
                        ..
                    }
            )
        ) && !(selected == Case::OsIdle
            && matches!(
                entry.kind,
                AuditKind::PropertyHints {
                    locked: Some(true),
                    ..
                }
            ));
        if desired {
            return Some(
                entry.owner_state == Some(FirstDeviceUnlockStateV1::Unlocked)
                    && entry.owner_revision == Some(initial_revision),
            );
        }
        if matches!(
            entry.kind,
            AuditKind::Applied(_)
                | AuditKind::Quiesced(_)
                | AuditKind::Released(_)
                | AuditKind::Acquired
        ) || matches!(entry.kind, AuditKind::Projection { value, .. } if value != Observed::Active)
        {
            return Some(false);
        }
    }
    None
}

fn sleep_order(entries: &[AuditEntry]) -> bool {
    let Some(start) = entries.iter().position(|entry| {
        matches!(
            entry.kind,
            AuditKind::Applied(Event::Sleep(true))
                | AuditKind::PropertyHints {
                    sleeping: Some(true),
                    ..
                }
                | AuditKind::Projection {
                    value: Observed::Suspending,
                    ..
                }
        )
    }) else {
        return false;
    };
    let (mut preparing, mut quiesced, mut released, mut resumed, mut acquired, mut active) =
        (false, false, false, false, false, false);
    let mut prior_revision = entries[start].revision;
    for entry in &entries[start..] {
        if entry.revision < prior_revision {
            return false;
        }
        prior_revision = entry.revision;
        match entry.kind {
            AuditKind::Applied(Event::Sleep(true)) if !preparing && !resumed => preparing = true,
            AuditKind::Quiesced(FirstDeviceUnlockStateV1::Locked)
                if !quiesced && !released && !resumed =>
            {
                quiesced = true;
            }
            AuditKind::Released(true) if quiesced && !released && !resumed => released = true,
            AuditKind::Applied(Event::Sleep(false)) if preparing && released && !resumed => {
                resumed = true;
            }
            AuditKind::Acquired if resumed && !acquired => acquired = true,
            AuditKind::Projection {
                value: Observed::Active,
                ..
            } if acquired => active = true,
            AuditKind::Applied(Event::Sleep(_))
            | AuditKind::Quiesced(_)
            | AuditKind::Released(_)
            | AuditKind::Acquired
            | AuditKind::Projection {
                value: Observed::Active,
                ..
            } => return false,
            _ => (),
        }
    }
    preparing && quiesced && released && resumed && acquired && active
}

async fn same_identity(
    controller: &NativeLifecycleControllerV1,
    receipt: &FirstDeviceInitializationV1,
) {
    let manifest = checked(controller.manifest().await);
    assert!(
        manifest.identity_root() == receipt.identity_root()
            && manifest.genesis_device() == receipt.local_device(),
        "desktop identity changed"
    );
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires explicit dedicated graphical desktop harness; never drive an ambient session"]
async fn native_desktop_startup_probe() {
    opted_in();
    let local = LocalSet::new();
    checked(
        timeout(
            Duration::from_secs(30),
            local.run_until(async {
                let (controller, guard) = checked(
                    NativeLifecycleControllerV1::start_logind_in(&local, Duration::from_secs(3600))
                        .await,
                );
                assert!(
                    controller.observations.borrow().value == Observed::Active,
                    "desktop must initially be active, nonidle and unlocked"
                );
                assert!(
                    controller.state() == FirstDeviceUnlockStateV1::Locked,
                    "desktop observation granted endpoint unlock"
                );
                checked(guard.shutdown().await);
                controller.shutdown().await;
                println!("\nNATIVE_DESKTOP_STARTUP_OK");
            }),
        )
        .await,
    );
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires disposable graphical session, private native keyring and operator-driven OS event"]
#[allow(clippy::too_many_lines)] // Keep the acceptance order visible as one nonproduction test.
async fn native_desktop_custody_case() {
    let root = private_root();
    let selected =
        case(&std::env::var("WOBBEGONG_NATIVE_DESKTOP_CASE").expect("desktop case required"))
            .expect("unknown desktop case");
    let local = LocalSet::new();
    checked(
        timeout(
            CASE_LIMIT,
            local.run_until(Box::pin(async {
                let audit = AuditOwner::start();
                let idle = if selected == Case::ApplicationIdle {
                    Duration::from_secs(10)
                } else {
                    Duration::from_secs(3600)
                };
                let (controller, guard) =
                    checked(NativeLifecycleControllerV1::start_logind_in(&local, idle).await);
                assert!(
                    controller.observations.borrow().value == Observed::Active,
                    "desktop is not initially ready"
                );
                let config = configuration(&root);
                let receipt = checked(controller.create(config.clone()).await);
                same_identity(&controller, &receipt).await;
                let connection = checked(Connection::session().await);
                assert!(
                    held_by_repository(&connection).await,
                    "initial custody ownership missing"
                );
                let (offset, initial_revision) = audit.arm(&controller);
                println!("\nNATIVE_DESKTOP_CASE_READY");

                let (start, revision) = if selected == Case::ApplicationIdle {
                    loop {
                        let observation = *controller.observations.borrow();
                        assert!(
                            observation.value == Observed::Active
                                && observation.revision == initial_revision,
                            "OS event invalidated application-idle attribution"
                        );
                        if controller.status.borrow().state == FirstDeviceUnlockStateV1::Locked {
                            break;
                        }
                        sleep(Duration::from_millis(20)).await;
                    }
                    (0, initial_revision)
                } else {
                    loop {
                        assert!(
                            controller.state() != FirstDeviceUnlockStateV1::Unavailable,
                            "desktop source lost before target event"
                        );
                        let entries = audit.entries();
                        let cause = causal_start(&entries[offset..], selected, initial_revision);
                        assert!(
                            cause != Some(false),
                            "unrelated revocation preceded target event"
                        );
                        if cause == Some(true)
                            && let Some(found) = target(&entries[offset..], selected)
                        {
                            break found;
                        }
                        sleep(Duration::from_millis(20)).await;
                    }
                };
                // No manifest/unlock/observer.lock/shutdown call before these checks:
                // those operations must not manufacture the cleanup being measured.
                released(&controller, &connection, revision).await;
                println!("\nNATIVE_DESKTOP_CUSTODY_RELEASED");

                loop {
                    let entries = audit.entries();
                    let active = controller.observations.borrow().value == Observed::Active;
                    let matched = selected == Case::ApplicationIdle
                        || entries[offset + start + 1..].iter().any(|entry| {
                            matches!(
                                entry.kind,
                                AuditKind::Projection {
                                    value: Observed::Active,
                                    ..
                                }
                            )
                        });
                    if active
                        && matched
                        && (selected != Case::SleepCycle || sleep_order(&entries[offset..]))
                    {
                        break;
                    }
                    assert!(
                        controller.state() != FirstDeviceUnlockStateV1::Unavailable,
                        "desktop source lost before return to active"
                    );
                    sleep(Duration::from_millis(20)).await;
                }
                assert!(
                    controller.state() == FirstDeviceUnlockStateV1::Locked
                        && !held_by_repository(&connection).await,
                    "desktop auto-unlocked endpoint"
                );
                assert!(
                    controller
                        .request(super::super::Command::AssertCleared)
                        .await
                        .is_ok(),
                    "native owner retained private roles or repository"
                );
                println!("\nNATIVE_DESKTOP_EXPLICIT_UNLOCK_REQUIRED");
                // Deliberate test-driver API request, not automatic policy unlock or a
                // proof of a human credential prompt. The desktop owner has returned.
                checked(controller.unlock(config.clone()).await);
                same_identity(&controller, &receipt).await;
                assert!(
                    held_by_repository(&connection).await,
                    "reopened custody missing"
                );
                checked(guard.shutdown().await);
                controller.shutdown().await;
                checked(
                    timeout(CLEANUP_LIMIT, async {
                        while held_by_repository(&connection).await {
                            sleep(Duration::from_millis(20)).await;
                        }
                    })
                    .await,
                );
                let mut reopened = NativeFirstDeviceSessionV1::locked();
                checked(reopened.unlock(config).await);
                let manifest = checked(reopened.manifest().await);
                assert!(
                    manifest.identity_root() == receipt.identity_root()
                        && manifest.genesis_device() == receipt.local_device(),
                    "final identity changed"
                );
                reopened.lock();
                checked(
                    timeout(CLEANUP_LIMIT, async {
                        while held_by_repository(&connection).await {
                            sleep(Duration::from_millis(20)).await;
                        }
                    })
                    .await,
                );
                println!("\nNATIVE_DESKTOP_CASE_OK");
            })),
        )
        .await,
    );
}

#[test]
fn desktop_case_selection_is_closed() {
    for value in [
        "",
        "SESSION-LOCK",
        "session-lock\n",
        "fixture",
        "ssh",
        "suspend",
        "../sleep-cycle",
    ] {
        assert!(case(value).is_none());
    }
    for value in ["application-idle", "session-lock", "os-idle", "sleep-cycle"] {
        assert!(case(value).is_some());
    }
}

#[test]
fn desktop_audit_is_bounded_thread_local_and_released_on_drop() {
    record(AuditKind::Acquired, 0);
    assert!(AUDIT.with_borrow(Option::is_none));
    let audit = AuditOwner::start();
    record(AuditKind::Acquired, 1);
    std::thread::spawn(|| record(AuditKind::Released(false), 2))
        .join()
        .unwrap();
    assert_eq!(audit.entries().len(), 1);
    for _ in 1..=MAX_AUDIT {
        record(AuditKind::Acquired, 3);
    }
    AUDIT.with_borrow(|slot| {
        let audit = slot.as_ref().unwrap();
        assert!(audit.overflow && audit.entries.len() == MAX_AUDIT);
    });
    drop(audit);
    let next = AuditOwner::start();
    assert!(next.entries().is_empty());
}

#[test]
fn desktop_arming_requires_live_matching_unlocked_acknowledgment() {
    let (observed, observations) = watch::channel(super::super::Observation {
        revision: 8,
        value: Observed::Active,
    });
    let (owner, status) = watch::channel(Status {
        revision: 7,
        epoch: 0,
        state: FirstDeviceUnlockStateV1::Unlocked,
        idle_deadline: None,
    });
    assert_eq!(arm_revision(&observations, &status), None);
    owner.send_modify(|current| current.revision = 8);
    assert_eq!(arm_revision(&observations, &status), Some(8));
    owner.send_modify(|current| current.state = FirstDeviceUnlockStateV1::Locked);
    assert_eq!(arm_revision(&observations, &status), None);
    owner.send_modify(|current| current.state = FirstDeviceUnlockStateV1::Unlocked);
    observed.send_modify(|current| current.value = Observed::Idle);
    assert_eq!(arm_revision(&observations, &status), None);
    observed.send_modify(|current| current.value = Observed::Active);
    drop(observed);
    assert_eq!(arm_revision(&observations, &status), None);
    let (_observed, observations) = watch::channel(super::super::Observation {
        revision: 8,
        value: Observed::Active,
    });
    assert_eq!(arm_revision(&observations, &status), Some(8));
    drop(owner);
    assert_eq!(arm_revision(&observations, &status), None);
}

#[test]
fn desktop_audit_rejects_closed_owner_and_scopes_property_hints() {
    let audit = AuditOwner::start();
    let (sender, receiver) = watch::channel(Status {
        revision: 7,
        epoch: 0,
        state: FirstDeviceUnlockStateV1::Unlocked,
        idle_deadline: None,
    });
    AUDIT.with_borrow_mut(|slot| slot.as_mut().unwrap().status = Some(receiver));
    record(AuditKind::Applied(Event::Lock), 8);
    assert_eq!(audit.entries()[0].owner_revision, Some(7));
    drop(sender);
    record(AuditKind::Applied(Event::Lock), 8);
    assert_eq!(audit.entries()[1].owner_state, None);
    assert_eq!(audit.entries()[1].owner_revision, None);
    let mut changed = HashMap::from([
        ("IdleHint".to_owned(), OwnedValue::from(true)),
        ("PreparingForSleep".to_owned(), OwnedValue::from(true)),
    ]);
    record_properties(SESSION, &changed, Some(true));
    assert_eq!(
        audit.entries()[2].kind,
        AuditKind::PropertyHints {
            locked: Some(true),
            idle: Some(true),
            sleeping: None,
        }
    );
    record_properties(MANAGER, &changed, Some(true));
    assert_eq!(
        audit.entries()[3].kind,
        AuditKind::PropertyHints {
            locked: None,
            idle: None,
            sleeping: Some(true),
        }
    );
    changed.insert("IdleHint".to_owned(), OwnedValue::from(1_u32));
    record_properties(SESSION, &changed, None);
    assert_eq!(
        audit.entries()[4].kind,
        AuditKind::PropertyHints {
            locked: None,
            idle: None,
            sleeping: None,
        }
    );
    record_properties("unrelated", &changed, Some(true));
    assert_eq!(
        audit.entries()[5].kind,
        AuditKind::PropertyHints {
            locked: None,
            idle: None,
            sleeping: None,
        }
    );
}

#[test]
fn desktop_sleep_evidence_requires_ordered_confirmed_cleanup_and_reacquisition() {
    let kinds = [
        AuditKind::Applied(Event::Sleep(true)),
        AuditKind::Quiesced(FirstDeviceUnlockStateV1::Locked),
        AuditKind::Released(true),
        AuditKind::Applied(Event::Sleep(false)),
        AuditKind::Acquired,
        AuditKind::Projection {
            value: Observed::Active,
            locked: false,
            idle: false,
        },
    ];
    let entries: Vec<_> = kinds
        .iter()
        .map(|kind| AuditEntry {
            kind: *kind,
            revision: 2,
            owner_state: Some(FirstDeviceUnlockStateV1::Unlocked),
            owner_revision: Some(1),
        })
        .collect();
    assert!(sleep_order(&entries));
    for missing in 0..entries.len() {
        let mut altered = entries.clone();
        altered.remove(missing);
        assert!(!sleep_order(&altered));
    }
    for index in 1..entries.len() {
        let mut altered = entries.clone();
        altered.swap(index - 1, index);
        assert!(!sleep_order(&altered));
        let mut stale = entries.clone();
        stale[index].revision = 1;
        assert!(!sleep_order(&stale));
    }
    let mut unconfirmed = entries;
    unconfirmed[2].kind = AuditKind::Released(false);
    assert!(!sleep_order(&unconfirmed));
}

#[test]
fn desktop_causal_evidence_refuses_prior_revocation_and_stale_custody() {
    let entry = |kind| AuditEntry {
        kind,
        revision: 2,
        owner_state: Some(FirstDeviceUnlockStateV1::Unlocked),
        owner_revision: Some(1),
    };
    for (selected, cause) in [
        (Case::SessionLock, AuditKind::Applied(Event::Lock)),
        (
            Case::OsIdle,
            AuditKind::PropertyHints {
                idle: Some(true),
                locked: None,
                sleeping: None,
            },
        ),
        (Case::SleepCycle, AuditKind::Applied(Event::Sleep(true))),
    ] {
        let good = entry(cause);
        assert_eq!(causal_start(&[good], selected, 1), Some(true));
        for prior in [
            AuditKind::Applied(Event::Changed { locked: None }),
            AuditKind::Projection {
                value: Observed::SessionInactive,
                locked: false,
                idle: false,
            },
            AuditKind::Released(true),
            AuditKind::Quiesced(FirstDeviceUnlockStateV1::Locked),
        ] {
            assert_eq!(
                causal_start(&[entry(prior), good], selected, 1),
                Some(false)
            );
        }
        for state in [
            None,
            Some(FirstDeviceUnlockStateV1::Locked),
            Some(FirstDeviceUnlockStateV1::Unavailable),
        ] {
            let stale = AuditEntry {
                owner_state: state,
                ..good
            };
            assert_eq!(causal_start(&[stale], selected, 1), Some(false));
        }
        assert_eq!(causal_start(&[good], selected, 0), Some(false));
    }
    let mixed = entry(AuditKind::PropertyHints {
        idle: Some(true),
        locked: Some(true),
        sleeping: None,
    });
    assert_ne!(causal_start(&[mixed], Case::OsIdle, 1), Some(true));
}

#[test]
fn desktop_sleep_allows_proved_early_preparation_but_not_reordering_or_missing_signals() {
    let kinds = [
        AuditKind::PropertyHints {
            sleeping: Some(true),
            locked: None,
            idle: None,
        },
        AuditKind::Quiesced(FirstDeviceUnlockStateV1::Locked),
        AuditKind::Released(true),
        AuditKind::Applied(Event::Sleep(true)),
        AuditKind::Applied(Event::Sleep(false)),
        AuditKind::Acquired,
        AuditKind::Projection {
            value: Observed::Active,
            locked: false,
            idle: false,
        },
    ];
    let entries: Vec<_> = kinds
        .into_iter()
        .enumerate()
        .map(|(index, kind)| AuditEntry {
            kind,
            revision: index as u64 + 2,
            owner_state: Some(FirstDeviceUnlockStateV1::Unlocked),
            owner_revision: Some(1),
        })
        .collect();
    assert!(sleep_order(&entries));
    for index in 1..entries.len() {
        let mut backwards = entries.clone();
        backwards[index].revision = entries[index - 1].revision - 1;
        assert!(!sleep_order(&backwards));
    }
    for kind in [
        AuditKind::Acquired,
        AuditKind::Released(true),
        AuditKind::Quiesced(FirstDeviceUnlockStateV1::Unavailable),
    ] {
        let mut extra = entries.clone();
        extra.insert(1, AuditEntry { kind, ..entries[0] });
        assert!(!sleep_order(&extra));
    }
    for missing in [3, 4, 5, 6] {
        let mut omitted = entries.clone();
        omitted.remove(missing);
        assert!(!sleep_order(&omitted));
    }
}
