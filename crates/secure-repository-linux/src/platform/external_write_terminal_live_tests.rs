//! Full repository-open recovery on an explicitly owned private keyring bus.
//! The controller replaces the daemon; no desktop bus or real secrets are used.
use super::super::*;
use super::live_tests::{control_line, fixture_root};
use super::{WitnessContext, begin_qualified, load, prepare_recovery};
use std::io::Write as _;
use wobbegong_secure_repository::{OpaqueStateHandle, RepositoryMutation};

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires a fresh owned terminal-recovery private-bus controller"]
async fn terminal_writer_reopens_real_repository() {
    tokio::time::timeout(Duration::from_secs(25), run())
        .await
        .unwrap();
}

fn stage_candidate(connection: &mut Connection, root: &RootRecord) -> EvidenceAnchor {
    let profile = RepositoryProfile::new(1, 1).unwrap();
    let claim = OpaqueStateHandle::from_opaque_bytes([71; 32]).unwrap();
    let transaction = RepositoryTransaction::new_canonical(
        profile,
        root.anchor.as_store_anchor(),
        vec![RepositoryMutation::ConsumePrekey(claim)],
    )
    .unwrap();
    let mut model = empty_contract_model(profile, root.anchor).unwrap();
    let next = evidence_anchor(model.transact(transaction).unwrap().anchor());
    let snapshot = encode_snapshot_v1(&model).unwrap();
    stage_structured_snapshot(
        connection,
        profile,
        &root.anchor_key,
        root.anchor,
        next,
        anchor_mac(&root.anchor_key, profile, root.anchor).unwrap(),
        anchor_mac(&root.anchor_key, profile, next).unwrap(),
        snapshot.as_bytes(),
    )
    .unwrap();
    next
}

async fn run() {
    let directory = fixture_root();
    let path = directory.join("terminal-recovery.db");
    let profile = RepositoryProfile::new(1, 1).unwrap();
    let config =
        NativeRepositoryConfig::new(&path, SecretStoreHandle::generate().unwrap(), profile)
            .unwrap();
    let mut root = RootRecord::new_pending(&path, profile).unwrap();
    root.wrapping_keys = Some(WrappingKeys::generate(&root).unwrap());
    let (mut connection, identity) =
        prepare_creation_database(&path, profile, &root, false).unwrap();
    root.lifecycle = RootLifecycle::Ready;
    create_root(config.secret_handle(), &root).await.unwrap();
    let original_bytes = root.encode().unwrap();
    let next = stage_candidate(&mut connection, &root);
    let mut next_root = RootRecord::decode(&original_bytes).unwrap();
    next_root.anchor = next;
    let session = owner_service::encrypted().await.unwrap();
    let qualified = session.qualify().await.unwrap().unwrap();
    assert_eq!(
        qualified.writer().unique_owner,
        std::env::var("WOBBEGONG_OWNER_FIXTURE_OWNER").unwrap()
    );
    let context = WitnessContext::new(&root.anchor_key, root.path_binding, profile).unwrap();
    let pending = begin_qualified(
        &connection,
        root.fingerprint().unwrap(),
        next_root.fingerprint().unwrap(),
        &context,
        &qualified,
    )
    .unwrap();
    // Caller disappearance before the external effect: the old root survives.
    drop(pending);
    assert_eq!(
        prepare_recovery(
            &connection,
            root.fingerprint().unwrap(),
            &context,
            config.secret_handle()
        )
        .await
        .err()
        .unwrap()
        .code(),
        ErrorKind::AmbiguousCommit.code()
    );
    let record = load(&connection).unwrap().unwrap();
    assert_eq!(load_metadata(&connection).unwrap().current, next);
    drop(connection);
    println!("READY terminal-repository-persisted");
    std::io::stdout().flush().unwrap();
    let replacement = control_line(81);
    assert!(replacement.ends_with('\n'));
    assert_ne!(replacement.trim(), qualified.writer().unique_owner);
    assert!(session.validate_qualified(Some(&qualified)).await.is_err());
    let fresh = owner_service::encrypted().await.unwrap();
    let admitted = fresh.qualify().await.unwrap().unwrap();
    assert_eq!(admitted.writer().unique_owner, replacement.trim());
    // The isolated replacement starts empty. Restore only this fixture's exact
    // old root, as a surviving keyring would, before exercising production open.
    create_root(config.secret_handle(), &root).await.unwrap();
    let reopened = open_keyed_connection(&path, &root.database_key).unwrap();
    assert!(load(&reopened).unwrap().as_ref() == Some(&record));
    drop(reopened);
    let backend = Backend::open(config.clone()).await.unwrap();
    verify_recovered(&backend, &root, identity);
    require_exact_root(
        &read_root(config.secret_handle()).await.unwrap(),
        &original_bytes,
    )
    .unwrap();
    drop(backend);
    println!("PASS terminal-repository-atomic-rollback");
    std::io::stdout().flush().unwrap();
    assert_eq!(control_line(16), "done\n");
}

fn verify_recovered(backend: &Backend, root: &RootRecord, identity: FileIdentity) {
    assert_eq!(backend.anchor(), root.anchor);
    assert_eq!(
        backend.recovery_status(),
        RecoveryStatus::RolledBackUnanchoredCommit
    );
    assert_eq!(
        validate_database_file(&backend.database_path).unwrap(),
        identity
    );
    assert!(load(&backend.connection).unwrap().is_none());
    let metadata = load_metadata(&backend.connection).unwrap();
    assert_eq!(metadata.phase, 0);
    assert_eq!(metadata.current, root.anchor);
    let HistoryMode::Empty(model) = &backend.history.value else {
        panic!("unanchored candidate must be removed");
    };
    assert!(!model.has_prekey_claim(OpaqueStateHandle::from_opaque_bytes([71; 32]).unwrap()));
}

// Prepared worker protocol: test-only, isolated private bus, no credentials in
// argv/environment/files/logs. The parent closes the anonymous input pipe.
fn restart_input() -> (NativeRepositoryConfig, RootRecord, FileIdentity) {
    use std::io::Read as _;
    const HEADER: usize = 8 + 32 + 8 + 8;
    assert_eq!(std::env::var("WOBBEGONG_RESTART_WORKER_V1").unwrap(), "1");
    let directory = fixture_root();
    let mut bytes = Zeroizing::new(Vec::new());
    std::io::stdin()
        .lock()
        .take(u64::try_from(HEADER + CUSTODY_ROOT_SECRET_BYTES + 1).unwrap())
        .read_to_end(&mut bytes)
        .unwrap();
    assert_eq!(bytes.len(), HEADER + CUSTODY_ROOT_SECRET_BYTES);
    assert!(bytes.starts_with(b"WBGRST01"));
    let handle = SecretStoreHandle::from_opaque_bytes(bytes[8..40].try_into().unwrap()).unwrap();
    let identity = FileIdentity {
        device: u64::from_be_bytes(bytes[40..48].try_into().unwrap()),
        inode: u64::from_be_bytes(bytes[48..56].try_into().unwrap()),
    };
    let root = RootRecord::decode(&bytes[HEADER..]).unwrap();
    assert!(root.lifecycle == RootLifecycle::Ready && root.wrapping_keys.is_some());
    let config = NativeRepositoryConfig::new(
        directory.join("terminal-restart.db"),
        handle,
        RepositoryProfile::new(1, 1).unwrap(),
    )
    .unwrap();
    assert_eq!(
        validate_database_file(&directory.join("terminal-restart.db")).unwrap(),
        identity
    );
    (config, root, identity)
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires fresh explicitly owned client-restart private-bus controller"]
async fn restart_writer_before_dispatch_worker() {
    tokio::time::timeout(Duration::from_secs(25), async {
        let (config, root, _) = restart_input();
        require_exact_root(
            &read_root(config.secret_handle()).await.unwrap(),
            &root.encode().unwrap(),
        )
        .unwrap();
        let path = fixture_root().join("terminal-restart.db");
        let mut connection = open_keyed_connection(&path, &root.database_key).unwrap();
        let next = stage_candidate(&mut connection, &root);
        let mut next_root = RootRecord::decode(&root.encode().unwrap()).unwrap();
        next_root.anchor = next;
        let session = owner_service::encrypted().await.unwrap();
        let qualified = session.qualify().await.unwrap().unwrap();
        assert_eq!(
            qualified.writer().unique_owner,
            std::env::var("WOBBEGONG_OWNER_FIXTURE_OWNER").unwrap()
        );
        let context = WitnessContext::new(
            &root.anchor_key,
            root.path_binding,
            RepositoryProfile::new(1, 1).unwrap(),
        )
        .unwrap();
        let pending = begin_qualified(
            &connection,
            root.fingerprint().unwrap(),
            next_root.fingerprint().unwrap(),
            &context,
            &qualified,
        )
        .unwrap();
        let record = load(&connection).unwrap().unwrap();
        assert!(record.attempt.is_some() && record.witness.is_some());
        assert_eq!(load_metadata(&connection).unwrap().current, next);
        drop(pending);
        drop(connection);
        println!("READY restart-writer-persisted-before-dispatch");
        std::io::stdout().flush().unwrap();
        // Controller must SIGKILL/reap this exact child before the deadline.
        // Returning normally is never accepted as the requested crash.
        std::future::pending::<()>().await;
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires fresh explicitly owned client-restart private-bus controller"]
async fn restart_live_writer_refusal_worker() {
    tokio::time::timeout(Duration::from_secs(25), async {
        let (config, root, identity) = restart_input();
        let path = fixture_root().join("terminal-restart.db");
        let connection = open_keyed_connection(&path, &root.database_key).unwrap();
        let before = load(&connection).unwrap().unwrap();
        let candidate = load_metadata(&connection).unwrap().current;
        drop(connection);
        let failure = Backend::open(config.clone()).await.err().unwrap();
        assert_eq!(failure.code(), ErrorKind::AmbiguousCommit.code());
        let connection = open_keyed_connection(&path, &root.database_key).unwrap();
        assert!(load(&connection).unwrap().as_ref() == Some(&before));
        assert_eq!(load_metadata(&connection).unwrap().current, candidate);
        assert_eq!(validate_database_file(&path).unwrap(), identity);
        require_exact_root(
            &read_root(config.secret_handle()).await.unwrap(),
            &root.encode().unwrap(),
        )
        .unwrap();
        println!("PASS restarted-client-live-writer-refused");
        std::io::stdout().flush().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires fresh explicitly owned client-restart private-bus controller"]
async fn restart_terminal_recovery_worker() {
    tokio::time::timeout(Duration::from_secs(25), async {
        let (config, root, identity) = restart_input();
        let backend = Backend::open(config.clone()).await.unwrap();
        verify_recovered(&backend, &root, identity);
        require_exact_root(
            &read_root(config.secret_handle()).await.unwrap(),
            &root.encode().unwrap(),
        )
        .unwrap();
        drop(backend);
        println!("PASS restarted-client-terminal-atomic-rollback");
        std::io::stdout().flush().unwrap();
    })
    .await
    .unwrap();
}

struct RestartChild {
    process: std::process::Child,
    output: std::io::BufReader<std::process::ChildStdout>,
}

impl Drop for RestartChild {
    fn drop(&mut self) {
        if self.process.try_wait().ok().flatten().is_none() {
            let _ = self.process.kill();
        }
        let _ = self.process.wait();
    }
}

impl RestartChild {
    fn start(
        name: &str,
        config: &NativeRepositoryConfig,
        root: &RootRecord,
        identity: FileIdentity,
    ) -> Self {
        use std::os::unix::process::CommandExt as _;
        use std::process::{Command, Stdio};
        assert!(
            [
                "restart_writer_before_dispatch_worker",
                "restart_live_writer_refusal_worker",
                "restart_terminal_recovery_worker",
                "restart_second_reopen_worker",
                "restart_postreply_writer_worker",
                "restart_postreply_finalize_worker",
                "restart_postreply_clean_worker",
                "resolution_next_before_worker",
                "resolution_next_after_worker",
                "resolution_next_clean_worker",
                "resolution_old_before_worker",
                "resolution_old_after_worker",
                "resolution_old_clean_worker",
            ]
            .contains(&name)
        );
        let mut process = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                &format!("platform::external_write::terminal_live_tests::{name}"),
                "--ignored",
                "--nocapture",
                "--format=terse",
            ])
            .env("WOBBEGONG_RESTART_WORKER_V1", "1")
            .env(
                "WOBBEGONG_RESTART_CRASH_CUT",
                match name {
                    "restart_postreply_writer_worker" => "root-write-replied",
                    "resolution_next_before_worker" | "resolution_old_before_worker" => {
                        "resolution-before-commit"
                    }
                    "resolution_next_after_worker" | "resolution_old_after_worker" => {
                        "resolution-after-commit"
                    }
                    _ => "disabled",
                },
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .unwrap();
        let output = std::io::BufReader::new(process.stdout.take().unwrap());
        let mut child = Self { process, output };
        let process = &mut child.process;
        let stat = std::fs::read_to_string(format!("/proc/{}/stat", process.id())).unwrap();
        let fields: Vec<_> = stat
            .rsplit_once(')')
            .unwrap()
            .1
            .split_whitespace()
            .collect();
        let birth_ticks: u64 = fields[19].parse().unwrap();
        let group: u32 = fields[2].parse().unwrap();
        assert_eq!(group, process.id());
        println!(
            "CHILD restart {name} {} {birth_ticks} {group}",
            process.id()
        );
        std::io::stdout().flush().unwrap();
        assert_eq!(control_line(32), "child-observed\n");
        let mut handoff = Zeroizing::new(Vec::new());
        handoff.extend_from_slice(b"WBGRST01");
        handoff.extend_from_slice(&config.secret_handle().as_bytes());
        handoff.extend_from_slice(&identity.device.to_be_bytes());
        handoff.extend_from_slice(&identity.inode.to_be_bytes());
        handoff.extend_from_slice(&root.encode().unwrap());
        assert_eq!(handoff.len(), 56 + CUSTODY_ROOT_SECRET_BYTES);
        let mut input = child.process.stdin.take().unwrap();
        input.write_all(&handoff).unwrap();
        drop(input);
        child
    }

    fn marker(&mut self, expected: &str) {
        use std::io::{BufRead as _, Read as _};
        for _ in 0..20 {
            let mut line = String::new();
            let count = self.output.by_ref().take(513).read_line(&mut line).unwrap();
            assert!(count > 0 && count <= 512);
            if line.trim_end() == expected {
                return;
            }
        }
        panic!("required bounded restart marker absent");
    }

    fn finish(&mut self) {
        assert!(self.process.wait().unwrap().success());
        assert!(!std::path::Path::new(&format!("/proc/{}", self.process.id())).exists());
    }
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires fresh explicitly owned client-restart private-bus controller"]
async fn restart_second_reopen_worker() {
    tokio::time::timeout(Duration::from_secs(25), async {
        let (config, root, identity) = restart_input();
        let backend = Backend::open(config.clone()).await.unwrap();
        assert_eq!(backend.anchor(), root.anchor);
        assert_eq!(backend.recovery_status(), RecoveryStatus::Clean);
        assert_eq!(
            validate_database_file(&backend.database_path).unwrap(),
            identity
        );
        assert!(load(&backend.connection).unwrap().is_none());
        let metadata = load_metadata(&backend.connection).unwrap();
        assert_eq!(metadata.phase, 0);
        assert_eq!(metadata.current, root.anchor);
        let HistoryMode::Empty(model) = &backend.history.value else {
            panic!("resolved unanchored candidate reappeared");
        };
        assert!(!model.has_prekey_claim(OpaqueStateHandle::from_opaque_bytes([71; 32]).unwrap()));
        require_exact_root(
            &read_root(config.secret_handle()).await.unwrap(),
            &root.encode().unwrap(),
        )
        .unwrap();
        drop(backend);
        println!("PASS restarted-client-second-open");
        std::io::stdout().flush().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires fresh explicitly owned client-restart private-bus controller"]
async fn terminal_writer_recovery_across_client_restart() {
    use std::os::unix::process::ExitStatusExt as _;
    // External controller enforces the original65s whole fixture deadline and
    // independently accounts for every CHILD identity/group printed above.
    let directory = fixture_root();
    let path = directory.join("terminal-restart.db");
    let profile = RepositoryProfile::new(1, 1).unwrap();
    let config =
        NativeRepositoryConfig::new(&path, SecretStoreHandle::generate().unwrap(), profile)
            .unwrap();
    let mut root = RootRecord::new_pending(&path, profile).unwrap();
    root.wrapping_keys = Some(WrappingKeys::generate(&root).unwrap());
    let (connection, identity) = prepare_creation_database(&path, profile, &root, false).unwrap();
    root.lifecycle = RootLifecycle::Ready;
    create_root(config.secret_handle(), &root).await.unwrap();
    drop(connection);
    let mut writer = RestartChild::start(
        "restart_writer_before_dispatch_worker",
        &config,
        &root,
        identity,
    );
    writer.marker("READY restart-writer-persisted-before-dispatch");
    assert!(writer.process.try_wait().unwrap().is_none());
    writer.process.kill().unwrap();
    assert_eq!(writer.process.wait().unwrap().signal(), Some(9));
    assert!(!std::path::Path::new(&format!("/proc/{}", writer.process.id())).exists());
    drop(writer);
    let mut refusal = RestartChild::start(
        "restart_live_writer_refusal_worker",
        &config,
        &root,
        identity,
    );
    refusal.marker("PASS restarted-client-live-writer-refused");
    refusal.finish();
    drop(refusal);
    println!("READY restart-client-crashed-live-writer-refused");
    std::io::stdout().flush().unwrap();
    let replacement = control_line(81);
    assert!(replacement.ends_with('\n'));
    assert_ne!(
        replacement.trim(),
        std::env::var("WOBBEGONG_OWNER_FIXTURE_OWNER").unwrap()
    );
    let fresh = owner_service::encrypted().await.unwrap();
    let admitted = fresh.qualify().await.unwrap().unwrap();
    assert_eq!(admitted.writer().unique_owner, replacement.trim());
    create_root(config.secret_handle(), &root).await.unwrap();
    for (worker, marker) in [
        (
            "restart_terminal_recovery_worker",
            "PASS restarted-client-terminal-atomic-rollback",
        ),
        (
            "restart_second_reopen_worker",
            "PASS restarted-client-second-open",
        ),
    ] {
        let mut child = RestartChild::start(worker, &config, &root, identity);
        child.marker(marker);
        child.finish();
    }
    println!("PASS terminal-repository-client-restart");
    std::io::stdout().flush().unwrap();
    assert_eq!(control_line(16), "done\n");
}

// Test-only interruption of the real operation, never compiled into runtime builds.
pub(in crate::platform) fn restart_crash_cut(stage: &str) {
    if std::env::var("WOBBEGONG_RESTART_CRASH_CUT").ok().as_deref() != Some(stage) {
        return;
    }
    assert_eq!(std::env::var("WOBBEGONG_RESTART_WORKER_V1").unwrap(), "1");
    assert!(
        [
            "root-write-replied",
            "resolution-before-commit",
            "resolution-after-commit",
        ]
        .contains(&stage)
    );
    let _owned_fixture = fixture_root();
    println!("READY restart-crash-cut {stage}");
    std::io::stdout().flush().unwrap();
    // The controller must kill and reap this exact process. Expiry fails the test.
    std::thread::sleep(Duration::from_secs(10));
    panic!("restart crash controller did not interrupt the owned worker");
}

fn postreply_transaction(root: &RootRecord) -> RepositoryTransaction {
    RepositoryTransaction::new_canonical(
        RepositoryProfile::new(1, 1).unwrap(),
        root.anchor.as_store_anchor(),
        vec![RepositoryMutation::ConsumePrekey(
            OpaqueStateHandle::from_opaque_bytes([71; 32]).unwrap(),
        )],
    )
    .unwrap()
}

fn postreply_root(root: &RootRecord) -> RootRecord {
    let profile = RepositoryProfile::new(1, 1).unwrap();
    let mut model = empty_contract_model(profile, root.anchor).unwrap();
    let next = evidence_anchor(
        model
            .transact(postreply_transaction(root))
            .unwrap()
            .anchor(),
    );
    let mut expected = RootRecord::decode(&root.encode().unwrap()).unwrap();
    expected.anchor = next;
    expected
}

fn verify_postreply_recovered(
    backend: &Backend,
    expected: &RootRecord,
    identity: FileIdentity,
    status: RecoveryStatus,
) {
    assert_eq!(backend.anchor(), expected.anchor);
    assert_eq!(backend.recovery_status(), status);
    assert_eq!(
        validate_database_file(&backend.database_path).unwrap(),
        identity
    );
    assert!(load(&backend.connection).unwrap().is_none());
    let metadata = load_metadata(&backend.connection).unwrap();
    assert_eq!(metadata.phase, 0);
    assert_eq!(metadata.current, expected.anchor);
    assert!(
        backend
            .contract_model()
            .unwrap()
            .has_prekey_claim(OpaqueStateHandle::from_opaque_bytes([71; 32]).unwrap())
    );
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires fresh owned postreply restart controller"]
async fn restart_postreply_writer_worker() {
    tokio::time::timeout(Duration::from_secs(25), async {
        let (config, root, _) = restart_input();
        let mut backend = Backend::open(config).await.unwrap();
        assert_eq!(backend.anchor(), root.anchor);
        assert_eq!(backend.recovery_status(), RecoveryStatus::Clean);
        backend
            .commit_transaction(root.anchor, postreply_transaction(&root))
            .await
            .unwrap();
        panic!("postreply writer unexpectedly passed the required crash cut");
    })
    .await
    .unwrap();
}

async fn postreply_reopen(status: RecoveryStatus, marker: &str) {
    let (config, root, identity) = restart_input();
    let expected = postreply_root(&root);
    require_exact_root(
        &read_root(config.secret_handle()).await.unwrap(),
        &expected.encode().unwrap(),
    )
    .unwrap();
    let backend = Backend::open(config.clone()).await.unwrap();
    verify_postreply_recovered(&backend, &expected, identity, status);
    require_exact_root(
        &read_root(config.secret_handle()).await.unwrap(),
        &expected.encode().unwrap(),
    )
    .unwrap();
    drop(backend);
    println!("PASS {marker}");
    std::io::stdout().flush().unwrap();
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires fresh owned postreply restart controller"]
async fn restart_postreply_finalize_worker() {
    tokio::time::timeout(
        Duration::from_secs(25),
        postreply_reopen(
            RecoveryStatus::FinalizedAnchoredCommit,
            "postreply-finalized",
        ),
    )
    .await
    .unwrap();
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires fresh owned postreply restart controller"]
async fn restart_postreply_clean_worker() {
    tokio::time::timeout(
        Duration::from_secs(25),
        postreply_reopen(RecoveryStatus::Clean, "postreply-clean-reopen"),
    )
    .await
    .unwrap();
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires fresh owned postreply restart controller"]
async fn postreply_writer_recovery_across_client_restart() {
    use std::os::unix::process::ExitStatusExt as _;
    let directory = fixture_root();
    let path = directory.join("terminal-restart.db");
    let profile = RepositoryProfile::new(1, 1).unwrap();
    let config =
        NativeRepositoryConfig::new(&path, SecretStoreHandle::generate().unwrap(), profile)
            .unwrap();
    let mut root = RootRecord::new_pending(&path, profile).unwrap();
    root.wrapping_keys = Some(WrappingKeys::generate(&root).unwrap());
    let (connection, identity) = prepare_creation_database(&path, profile, &root, false).unwrap();
    root.lifecycle = RootLifecycle::Ready;
    create_root(config.secret_handle(), &root).await.unwrap();
    drop(connection);
    let mut writer =
        RestartChild::start("restart_postreply_writer_worker", &config, &root, identity);
    writer.marker("READY restart-crash-cut root-write-replied");
    assert!(writer.process.try_wait().unwrap().is_none());
    writer.process.kill().unwrap();
    assert_eq!(writer.process.wait().unwrap().signal(), Some(9));
    assert!(!std::path::Path::new(&format!("/proc/{}", writer.process.id())).exists());
    drop(writer);
    let expected = postreply_root(&root);
    require_exact_root(
        &read_root(config.secret_handle()).await.unwrap(),
        &expected.encode().unwrap(),
    )
    .unwrap();
    let connection = open_keyed_connection(&path, &root.database_key).unwrap();
    let pending = load(&connection).unwrap().unwrap();
    assert_eq!(pending.expected, root.fingerprint().unwrap());
    assert_eq!(pending.next, expected.fingerprint().unwrap());
    assert!(pending.attempt.is_some() && pending.witness.is_some());
    let metadata = load_metadata(&connection).unwrap();
    assert_eq!(metadata.phase, 1);
    assert_eq!(metadata.current, expected.anchor);
    assert_eq!(validate_database_file(&path).unwrap(), identity);
    drop(connection);
    for (worker, marker) in [
        (
            "restart_postreply_finalize_worker",
            "PASS postreply-finalized",
        ),
        (
            "restart_postreply_clean_worker",
            "PASS postreply-clean-reopen",
        ),
    ] {
        let mut child = RestartChild::start(worker, &config, &root, identity);
        child.marker(marker);
        child.finish();
    }
    println!("PASS postreply-repository-client-restart");
    std::io::stdout().flush().unwrap();
    assert_eq!(control_line(16), "done\n");
}

async fn resolution_next_crash_worker() {
    let (config, root, _) = restart_input();
    let expected = postreply_root(&root);
    require_exact_root(
        &read_root(config.secret_handle()).await.unwrap(),
        &expected.encode().unwrap(),
    )
    .unwrap();
    let connection = open_keyed_connection(&config.database_path, &root.database_key).unwrap();
    assert!(load(&connection).unwrap().is_some());
    assert_eq!(load_metadata(&connection).unwrap().phase, 1);
    drop(connection);
    let _backend = Backend::open(config).await.unwrap();
    panic!("resolution worker passed its required interruption point");
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires fresh owned resolution-crash controller"]
async fn resolution_next_before_worker() {
    tokio::time::timeout(Duration::from_secs(25), resolution_next_crash_worker())
        .await
        .unwrap();
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires fresh owned resolution-crash controller"]
async fn resolution_next_after_worker() {
    tokio::time::timeout(Duration::from_secs(25), resolution_next_crash_worker())
        .await
        .unwrap();
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires fresh owned resolution-crash controller"]
async fn resolution_next_clean_worker() {
    tokio::time::timeout(
        Duration::from_secs(25),
        postreply_reopen(RecoveryStatus::Clean, "resolution-next-clean"),
    )
    .await
    .unwrap();
}

fn kill_resolution_child(child: &mut RestartChild, marker: &str) {
    use std::os::unix::process::ExitStatusExt as _;
    child.marker(marker);
    assert!(child.process.try_wait().unwrap().is_none());
    child.process.kill().unwrap();
    assert_eq!(child.process.wait().unwrap().signal(), Some(9));
    assert!(!std::path::Path::new(&format!("/proc/{}", child.process.id())).exists());
}

async fn resolution_next_crash(after_commit: bool) {
    let path = fixture_root().join("terminal-restart.db");
    let profile = RepositoryProfile::new(1, 1).unwrap();
    let config =
        NativeRepositoryConfig::new(&path, SecretStoreHandle::generate().unwrap(), profile)
            .unwrap();
    let mut root = RootRecord::new_pending(&path, profile).unwrap();
    root.wrapping_keys = Some(WrappingKeys::generate(&root).unwrap());
    let (connection, identity) = prepare_creation_database(&path, profile, &root, false).unwrap();
    root.lifecycle = RootLifecycle::Ready;
    create_root(config.secret_handle(), &root).await.unwrap();
    drop(connection);
    let mut writer =
        RestartChild::start("restart_postreply_writer_worker", &config, &root, identity);
    kill_resolution_child(&mut writer, "READY restart-crash-cut root-write-replied");
    drop(writer);
    let expected = postreply_root(&root);
    let connection = open_keyed_connection(&path, &root.database_key).unwrap();
    let pending = load(&connection).unwrap().unwrap();
    assert_eq!(pending.expected, root.fingerprint().unwrap());
    assert_eq!(pending.next, expected.fingerprint().unwrap());
    assert!(pending.attempt.is_some() && pending.witness.is_some());
    assert_eq!(load_metadata(&connection).unwrap().phase, 1);
    drop(connection);
    let (worker, marker) = if after_commit {
        (
            "resolution_next_after_worker",
            "READY restart-crash-cut resolution-after-commit",
        )
    } else {
        (
            "resolution_next_before_worker",
            "READY restart-crash-cut resolution-before-commit",
        )
    };
    let mut recovery = RestartChild::start(worker, &config, &root, identity);
    kill_resolution_child(&mut recovery, marker);
    drop(recovery);
    let connection = open_keyed_connection(&path, &root.database_key).unwrap();
    let metadata = load_metadata(&connection).unwrap();
    assert_eq!(metadata.current, expected.anchor);
    assert_eq!(validate_database_file(&path).unwrap(), identity);
    if after_commit {
        assert!(load(&connection).unwrap().is_none());
        assert_eq!(metadata.phase, 0);
    } else {
        assert!(load(&connection).unwrap().as_ref() == Some(&pending));
        assert_eq!(metadata.phase, 1);
    }
    drop(connection);
    require_exact_root(
        &read_root(config.secret_handle()).await.unwrap(),
        &expected.encode().unwrap(),
    )
    .unwrap();
    let (worker, marker) = if after_commit {
        (
            "restart_postreply_clean_worker",
            "PASS postreply-clean-reopen",
        )
    } else {
        (
            "restart_postreply_finalize_worker",
            "PASS postreply-finalized",
        )
    };
    let mut survivor = RestartChild::start(worker, &config, &root, identity);
    survivor.marker(marker);
    survivor.finish();
    drop(survivor);
    let mut clean = RestartChild::start("resolution_next_clean_worker", &config, &root, identity);
    clean.marker("PASS resolution-next-clean");
    clean.finish();
    println!(
        "PASS resolution-next-{}",
        if after_commit { "after" } else { "before" }
    );
    std::io::stdout().flush().unwrap();
    assert_eq!(control_line(16), "done\n");
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires fresh owned resolution-crash controller"]
async fn resolution_next_before_commit() {
    resolution_next_crash(false).await;
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires fresh owned resolution-crash controller"]
async fn resolution_next_after_commit() {
    resolution_next_crash(true).await;
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires fresh explicitly owned client-restart private-bus controller"]
async fn resolution_old_clean_worker() {
    tokio::time::timeout(Duration::from_secs(25), async {
        let (config, root, identity) = restart_input();
        let backend = Backend::open(config.clone()).await.unwrap();
        assert_eq!(backend.anchor(), root.anchor);
        assert_eq!(backend.recovery_status(), RecoveryStatus::Clean);
        assert_eq!(
            validate_database_file(&backend.database_path).unwrap(),
            identity
        );
        assert!(load(&backend.connection).unwrap().is_none());
        let metadata = load_metadata(&backend.connection).unwrap();
        assert_eq!(metadata.phase, 0);
        assert_eq!(metadata.current, root.anchor);
        let HistoryMode::Empty(model) = &backend.history.value else {
            panic!("resolved unanchored candidate reappeared");
        };
        assert!(!model.has_prekey_claim(OpaqueStateHandle::from_opaque_bytes([71; 32]).unwrap()));
        require_exact_root(
            &read_root(config.secret_handle()).await.unwrap(),
            &root.encode().unwrap(),
        )
        .unwrap();
        drop(backend);
        println!("PASS resolution-old-clean");
        std::io::stdout().flush().unwrap();
    })
    .await
    .unwrap();
}

async fn prepare_old_resolution() -> (NativeRepositoryConfig, RootRecord, FileIdentity) {
    use std::os::unix::process::ExitStatusExt as _;
    // External controller enforces the original65s whole fixture deadline and
    // independently accounts for every CHILD identity/group printed above.
    let directory = fixture_root();
    let path = directory.join("terminal-restart.db");
    let profile = RepositoryProfile::new(1, 1).unwrap();
    let config =
        NativeRepositoryConfig::new(&path, SecretStoreHandle::generate().unwrap(), profile)
            .unwrap();
    let mut root = RootRecord::new_pending(&path, profile).unwrap();
    root.wrapping_keys = Some(WrappingKeys::generate(&root).unwrap());
    let (connection, identity) = prepare_creation_database(&path, profile, &root, false).unwrap();
    root.lifecycle = RootLifecycle::Ready;
    create_root(config.secret_handle(), &root).await.unwrap();
    drop(connection);
    let mut writer = RestartChild::start(
        "restart_writer_before_dispatch_worker",
        &config,
        &root,
        identity,
    );
    writer.marker("READY restart-writer-persisted-before-dispatch");
    assert!(writer.process.try_wait().unwrap().is_none());
    writer.process.kill().unwrap();
    assert_eq!(writer.process.wait().unwrap().signal(), Some(9));
    assert!(!std::path::Path::new(&format!("/proc/{}", writer.process.id())).exists());
    drop(writer);
    let mut refusal = RestartChild::start(
        "restart_live_writer_refusal_worker",
        &config,
        &root,
        identity,
    );
    refusal.marker("PASS restarted-client-live-writer-refused");
    refusal.finish();
    drop(refusal);
    println!("READY restart-client-crashed-live-writer-refused");
    std::io::stdout().flush().unwrap();
    let replacement = control_line(81);
    assert!(replacement.ends_with('\n'));
    assert_ne!(
        replacement.trim(),
        std::env::var("WOBBEGONG_OWNER_FIXTURE_OWNER").unwrap()
    );
    let fresh = owner_service::encrypted().await.unwrap();
    let admitted = fresh.qualify().await.unwrap().unwrap();
    assert_eq!(admitted.writer().unique_owner, replacement.trim());
    create_root(config.secret_handle(), &root).await.unwrap();
    (config, root, identity)
}

async fn resolution_old_crash_worker() {
    let (config, root, _) = restart_input();
    require_exact_root(
        &read_root(config.secret_handle()).await.unwrap(),
        &root.encode().unwrap(),
    )
    .unwrap();
    let connection = open_keyed_connection(&config.database_path, &root.database_key).unwrap();
    let pending = load(&connection).unwrap().unwrap();
    assert_eq!(pending.expected, root.fingerprint().unwrap());
    assert!(pending.attempt.is_some() && pending.witness.is_some());
    assert_eq!(load_metadata(&connection).unwrap().phase, 1);
    drop(connection);
    let _backend = Backend::open(config).await.unwrap();
    panic!("rollback worker passed its required interruption point");
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires fresh owned rollback-crash controller"]
async fn resolution_old_before_worker() {
    tokio::time::timeout(Duration::from_secs(25), resolution_old_crash_worker())
        .await
        .unwrap();
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires fresh owned rollback-crash controller"]
async fn resolution_old_after_worker() {
    tokio::time::timeout(Duration::from_secs(25), resolution_old_crash_worker())
        .await
        .unwrap();
}

async fn resolution_old_crash(after_commit: bool) {
    let (config, root, identity) = prepare_old_resolution().await;
    let path = fixture_root().join("terminal-restart.db");
    let connection = open_keyed_connection(&path, &root.database_key).unwrap();
    let pending = load(&connection).unwrap().unwrap();
    assert_eq!(pending.expected, root.fingerprint().unwrap());
    assert!(pending.attempt.is_some() && pending.witness.is_some());
    let original_metadata = load_metadata(&connection).unwrap();
    assert_eq!(original_metadata.phase, 1);
    drop(connection);
    let (worker, marker) = if after_commit {
        (
            "resolution_old_after_worker",
            "READY restart-crash-cut resolution-after-commit",
        )
    } else {
        (
            "resolution_old_before_worker",
            "READY restart-crash-cut resolution-before-commit",
        )
    };
    let mut recovery = RestartChild::start(worker, &config, &root, identity);
    kill_resolution_child(&mut recovery, marker);
    drop(recovery);
    let connection = open_keyed_connection(&path, &root.database_key).unwrap();
    let metadata = load_metadata(&connection).unwrap();
    assert_eq!(validate_database_file(&path).unwrap(), identity);
    if after_commit {
        assert!(load(&connection).unwrap().is_none());
        assert_eq!(metadata.phase, 0);
        assert_eq!(metadata.current, root.anchor);
    } else {
        assert!(load(&connection).unwrap().as_ref() == Some(&pending));
        assert!(metadata == original_metadata);
    }
    drop(connection);
    require_exact_root(
        &read_root(config.secret_handle()).await.unwrap(),
        &root.encode().unwrap(),
    )
    .unwrap();
    let (worker, marker) = if after_commit {
        (
            "restart_second_reopen_worker",
            "PASS restarted-client-second-open",
        )
    } else {
        (
            "restart_terminal_recovery_worker",
            "PASS restarted-client-terminal-atomic-rollback",
        )
    };
    let mut survivor = RestartChild::start(worker, &config, &root, identity);
    survivor.marker(marker);
    survivor.finish();
    drop(survivor);
    let mut clean = RestartChild::start("resolution_old_clean_worker", &config, &root, identity);
    clean.marker("PASS resolution-old-clean");
    clean.finish();
    println!(
        "PASS resolution-old-{}",
        if after_commit { "after" } else { "before" }
    );
    std::io::stdout().flush().unwrap();
    assert_eq!(control_line(16), "done\n");
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires fresh owned rollback-crash controller"]
async fn resolution_old_before_commit() {
    resolution_old_crash(false).await;
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires fresh owned rollback-crash controller"]
async fn resolution_old_after_commit() {
    resolution_old_crash(true).await;
}
