use std::env;
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use wobbegong_contributor_control::{
    ConsentAcknowledgements, ContributionMode, ContributionPolicy, ExplicitConsent, ResourceLimits,
};
use wobbegong_contributor_service::{
    ContributorService, JOB_PAYLOAD_API_AVAILABLE, MAX_EVENT_RECORDS, MAX_JOURNAL_BYTES,
    NETWORK_LISTENER_AVAILABLE, ServiceError, TornTailStatus, VALUE_PATH_AVAILABLE,
    WORKLOAD_RUNNER_AVAILABLE,
};

const LOCK_FILE: &str = "contributor-control.lock";
const JOURNAL_FILE: &str = "contributor-control.journal";
const GENESIS_STAGING_FILE: &str = "contributor-control.genesis.tmp";
const FRAME_MAGIC: &[u8; 8] = b"WOBCON01";
const FRAME_HEADER_BYTES: usize = 24;
const FRAME_TRAILER_BYTES: usize = 8;
const GIB: u64 = 1_073_741_824;

static NEXT_SCRATCH: AtomicU64 = AtomicU64::new(1);

const _: () = {
    assert!(!WORKLOAD_RUNNER_AVAILABLE);
    assert!(!JOB_PAYLOAD_API_AVAILABLE);
    assert!(!NETWORK_LISTENER_AVAILABLE);
    assert!(!VALUE_PATH_AVAILABLE);
};

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let nonce = NEXT_SCRATCH.fetch_add(1, Ordering::Relaxed);
        let path = env::temp_dir().join(format!(
            "wobbegong-contributor-external-{label}-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir(&path).expect("create scratch directory");
        Self(path)
    }

    fn state(&self) -> PathBuf {
        self.0.join("state")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            if self.0.exists() {
                let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
                let state = self.state();
                if state.exists() {
                    let _ = fs::set_permissions(&state, fs::Permissions::from_mode(0o700));
                }
            }
        }
        if self.0.starts_with(env::temp_dir()) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}

fn policy() -> ContributionPolicy {
    ContributionPolicy::new(
        1,
        ResourceLimits::new(8_000, 32 * GIB, 1_000 * GIB, 100_000_000),
        ResourceLimits::new(2_000, 8 * GIB, 100 * GIB, 20_000_000),
        ResourceLimits::new(4_000, 16 * GIB, 400 * GIB, 40_000_000),
    )
    .expect("valid test policy")
}

fn consent() -> ExplicitConsent {
    ExplicitConsent::new(1, 1, ConsentAcknowledgements::ALL).expect("valid test consent")
}

fn journal_path(state: &Path) -> PathBuf {
    state.join(JOURNAL_FILE)
}

fn lock_path(state: &Path) -> PathBuf {
    state.join(LOCK_FILE)
}

fn append(path: &Path, bytes: &[u8]) {
    let mut file = OpenOptions::new()
        .append(true)
        .open(path)
        .expect("open journal for adversarial append");
    file.write_all(bytes).expect("append adversarial bytes");
    file.sync_all().expect("sync adversarial append");
}

fn checksum(bytes: &[u8]) -> u64 {
    let mut value = 0xcbf2_9ce4_8422_2325_u64;
    for byte in bytes {
        value ^= u64::from(*byte);
        value = value.wrapping_mul(0x0100_0000_01b3);
    }
    value
}

fn frame(payload: &[u8]) -> Vec<u8> {
    let length = u64::try_from(payload.len()).expect("payload length fits u64");
    let mut bytes = Vec::with_capacity(FRAME_HEADER_BYTES + payload.len() + FRAME_TRAILER_BYTES);
    bytes.extend_from_slice(FRAME_MAGIC);
    bytes.extend_from_slice(&length.to_le_bytes());
    bytes.extend_from_slice(&(!length).to_le_bytes());
    bytes.extend_from_slice(payload);
    bytes.extend_from_slice(&checksum(payload).to_le_bytes());
    bytes
}

fn transition_payload(index: u64, tag: u8, pre_generation: u64, post_generation: u64) -> Vec<u8> {
    let mut payload = Vec::with_capacity(27);
    payload.extend_from_slice(&1_u16.to_le_bytes());
    payload.extend_from_slice(&index.to_le_bytes());
    payload.push(tag);
    payload.extend_from_slice(&pre_generation.to_le_bytes());
    payload.extend_from_slice(&post_generation.to_le_bytes());
    payload
}

fn genesis_payload(index: u64) -> Vec<u8> {
    let mut payload = Vec::with_capacity(11);
    payload.extend_from_slice(&1_u16.to_le_bytes());
    payload.extend_from_slice(&index.to_le_bytes());
    payload.push(0);
    payload
}

fn frame_end(bytes: &[u8], start: usize) -> usize {
    assert_eq!(&bytes[start..start + FRAME_MAGIC.len()], FRAME_MAGIC);
    let payload_length = u64::from_le_bytes(
        bytes[start + 8..start + 16]
            .try_into()
            .expect("frame length bytes"),
    );
    start
        + FRAME_HEADER_BYTES
        + usize::try_from(payload_length).expect("payload length fits usize")
        + FRAME_TRAILER_BYTES
}

fn rewrite_frame_checksum(bytes: &mut [u8], start: usize) {
    let end = frame_end(bytes, start);
    let payload = &bytes[start + FRAME_HEADER_BYTES..end - FRAME_TRAILER_BYTES];
    let digest = checksum(payload).to_le_bytes();
    bytes[end - FRAME_TRAILER_BYTES..end].copy_from_slice(&digest);
}

fn open_error(path: &Path) -> ServiceError {
    match ContributorService::open(path) {
        Ok(service) => {
            drop(service);
            panic!("mutation-capable open unexpectedly succeeded")
        }
        Err(error) => error,
    }
}

fn create_error(path: &Path) -> ServiceError {
    match ContributorService::create(path) {
        Ok(service) => {
            drop(service);
            panic!("create unexpectedly succeeded")
        }
        Err(error) => error,
    }
}

fn assert_corrupt_without_mutation(state: &Path) {
    let before = fs::read(journal_path(state)).expect("read adversarial journal");
    assert!(matches!(
        ContributorService::inspect(state),
        Err(ServiceError::CorruptJournal(_))
    ));
    assert_eq!(
        fs::read(journal_path(state)).expect("journal after inspect"),
        before,
        "read-only inspect changed corrupt bytes"
    );
    assert!(matches!(open_error(state), ServiceError::CorruptJournal(_)));
    assert_eq!(
        fs::read(journal_path(state)).expect("journal after failed open"),
        before,
        "failed open changed complete corruption"
    );
}

#[cfg(unix)]
fn assert_drift<T>(result: &Result<T, ServiceError>) {
    match result {
        Err(ServiceError::JournalLengthDrift { .. }) => {}
        _ => panic!("expected journal length drift"),
    }
}

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_wobbegong-contributor")
}

fn run_cli(state: &Path, arguments: &[&str]) -> Output {
    Command::new(binary())
        .arg("--state-dir")
        .arg(state)
        .args(arguments)
        .env_remove("WOBBEGONG_CONTRIBUTOR_STATE_DIR")
        .output()
        .expect("run contributor CLI")
}

fn assert_cli_success(output: &Output) -> String {
    assert!(
        output.status.success(),
        "CLI failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout.clone()).expect("CLI stdout is UTF-8")
}

fn activation_arguments() -> Vec<&'static str> {
    vec![
        "activate",
        "--expected-generation",
        "0",
        "--policy-generation",
        "1",
        "--consent-sequence",
        "1",
        "--capacity-cpu-millicores",
        "8000",
        "--capacity-memory-bytes",
        "34359738368",
        "--capacity-disk-bytes",
        "1073741824000",
        "--capacity-egress-bytes-per-second",
        "100000000",
        "--foreground-cpu-millicores",
        "2000",
        "--foreground-memory-bytes",
        "8589934592",
        "--foreground-disk-bytes",
        "107374182400",
        "--foreground-egress-bytes-per-second",
        "20000000",
        "--cap-cpu-millicores",
        "4000",
        "--cap-memory-bytes",
        "17179869184",
        "--cap-disk-bytes",
        "429496729600",
        "--cap-egress-bytes-per-second",
        "40000000",
        "--acknowledge-resource-limits",
        "--acknowledge-control-plane-only",
        "--acknowledge-no-jobs-or-network",
        "--acknowledge-no-rewards-or-value",
    ]
}

#[test]
fn lifecycle_replay_cas_and_exact_retry_contract() {
    let scratch = Scratch::new("cas");
    let state = scratch.state();
    let mut service = ContributorService::create(&state).expect("create state");

    let active = service
        .activate(0, policy(), consent())
        .expect("activate state");
    assert_eq!(active.generation(), 1);
    let after_activate = service.status().expect("activated status");

    assert_eq!(
        service
            .activate(0, policy(), consent())
            .expect("immediate exact activation retry"),
        active
    );
    assert_eq!(service.status().unwrap(), after_activate);

    let paused = service.pause(1).expect("pause state");
    assert_eq!(paused.generation(), 2);
    let after_pause = service.status().expect("paused status");
    assert_eq!(
        service.pause(1).expect("immediate exact pause retry"),
        paused
    );
    assert_eq!(service.status().unwrap(), after_pause);

    assert!(matches!(
        service.pause(u64::MAX),
        Err(ServiceError::StaleGeneration {
            expected: u64::MAX,
            actual: 2
        })
    ));
    assert_eq!(service.status().unwrap(), after_pause);

    service.resume(2).expect("resume state");
    let after_resume = service.status().expect("resumed status");
    assert!(matches!(
        service.activate(0, policy(), consent()),
        Err(ServiceError::StaleGeneration {
            expected: 0,
            actual: 3
        })
    ));
    assert_eq!(service.status().unwrap(), after_resume);
    drop(service);

    let status = ContributorService::inspect(&state).expect("replay state");
    assert_eq!(status.snapshot().mode(), ContributionMode::Active);
    assert_eq!(status.snapshot().generation(), 3);
    assert_eq!(status.event_records(), 3);
}

#[cfg(unix)]
#[test]
fn every_mutation_checks_length_drift_before_noop_or_retry() {
    let scratch = Scratch::new("drift-active");
    let state = scratch.state();
    let mut service = ContributorService::create(&state).unwrap();
    service.activate(0, policy(), consent()).unwrap();
    append(&journal_path(&state), b"W");

    assert_drift(&service.status());
    assert_drift(&service.activate(0, policy(), consent()));
    assert_drift(&service.pause(1));
    assert_drift(&service.stop());
    drop(service);

    let scratch = Scratch::new("drift-off");
    let state = scratch.state();
    let mut service = ContributorService::create(&state).unwrap();
    append(&journal_path(&state), b"W");
    assert_drift(&service.stop());
}

#[cfg(windows)]
#[test]
fn lifetime_journal_handle_prevents_external_drift() {
    let scratch = Scratch::new("exclusive-journal");
    let state = scratch.state();
    let mut service = ContributorService::create(&state).unwrap();
    service.activate(0, policy(), consent()).unwrap();
    let before_retry = service.status().unwrap();
    let journal = journal_path(&state);

    for attempt in [
        OpenOptions::new().read(true).open(&journal),
        OpenOptions::new().write(true).open(&journal),
        OpenOptions::new().append(true).open(&journal),
    ] {
        let error = attempt.expect_err("live journal must deny a second open");
        assert!(
            matches!(error.raw_os_error(), Some(32 | 33)),
            "unexpected sharing error: {error}"
        );
    }

    assert_eq!(
        service.activate(0, policy(), consent()).unwrap(),
        before_retry.snapshot()
    );
    assert_eq!(service.status().unwrap(), before_retry);

    let stopped = service.stop().unwrap();
    let after_stop = service.status().unwrap();
    assert_eq!(service.stop().unwrap(), stopped);
    assert_eq!(service.status().unwrap(), after_stop);
}

#[test]
fn inspect_preserves_each_well_formed_torn_tail_and_open_repairs_it() {
    let incomplete = frame(&transition_payload(1, 6, 0, 0));
    for cut in [1, 7, 8, 9, 23, 24, 25, incomplete.len() - 1] {
        let scratch = Scratch::new(&format!("torn-{cut}"));
        let state = scratch.state();
        let service = ContributorService::create(&state).unwrap();
        let valid_length = service.status().unwrap().journal_bytes();
        drop(service);

        append(&journal_path(&state), &incomplete[..cut]);
        let before = fs::read(journal_path(&state)).unwrap();
        let inspected = ContributorService::inspect(&state).expect("inspect torn tail");
        assert_eq!(inspected.torn_tail(), TornTailStatus::PresentUnmodified);
        assert_eq!(
            inspected.journal_bytes(),
            valid_length + u64::try_from(cut).unwrap()
        );
        assert_eq!(fs::read(journal_path(&state)).unwrap(), before);

        let repaired = ContributorService::open(&state).expect("repair torn tail");
        let status = repaired.status().unwrap();
        assert_eq!(status.torn_tail(), TornTailStatus::RepairedOnOpen);
        assert_eq!(status.journal_bytes(), valid_length);
        drop(repaired);
        assert_eq!(
            fs::metadata(journal_path(&state)).unwrap().len(),
            valid_length
        );
    }
}

#[test]
fn malformed_tail_and_incomplete_genesis_fail_without_repair() {
    let scratch = Scratch::new("bad-tail");
    let state = scratch.state();
    let service = ContributorService::create(&state).unwrap();
    drop(service);
    append(&journal_path(&state), b"WOBX");
    assert_corrupt_without_mutation(&state);

    let scratch = Scratch::new("torn-genesis");
    let state = scratch.state();
    let service = ContributorService::create(&state).unwrap();
    drop(service);
    let journal = journal_path(&state);
    let original_length = fs::metadata(&journal).unwrap().len();
    OpenOptions::new()
        .write(true)
        .open(&journal)
        .unwrap()
        .set_len(original_length - 1)
        .unwrap();
    assert_corrupt_without_mutation(&state);
    assert_eq!(fs::metadata(journal).unwrap().len(), original_length - 1);
}

#[test]
fn complete_structural_and_checksum_corruption_fails_closed() {
    let seed = Scratch::new("complete-corruption-seed");
    let seed_state = seed.state();
    let mut service = ContributorService::create(&seed_state).unwrap();
    service.activate(0, policy(), consent()).unwrap();
    drop(service);
    let original = fs::read(journal_path(&seed_state)).unwrap();
    let second = frame_end(&original, 0);
    assert_eq!(frame_end(&original, second), original.len());

    let mut variants = Vec::new();
    let mut bad_magic = original.clone();
    bad_magic[second] ^= 1;
    variants.push(bad_magic);

    let mut bad_protected_length = original.clone();
    bad_protected_length[second + 16] ^= 1;
    variants.push(bad_protected_length);

    let mut bad_payload = original.clone();
    bad_payload[second + FRAME_HEADER_BYTES] ^= 1;
    variants.push(bad_payload);

    let mut bad_checksum = original.clone();
    let final_byte = bad_checksum.len() - 1;
    bad_checksum[final_byte] ^= 1;
    variants.push(bad_checksum);

    for (index, variant) in variants.into_iter().enumerate() {
        let scratch = Scratch::new(&format!("complete-corruption-{index}"));
        let state = scratch.state();
        let service = ContributorService::create(&state).unwrap();
        drop(service);
        fs::write(journal_path(&state), variant).unwrap();
        assert_corrupt_without_mutation(&state);
    }
}

#[test]
fn valid_checksum_cannot_bypass_record_and_replay_validation() {
    let seed = Scratch::new("semantic-seed");
    let seed_state = seed.state();
    let service = ContributorService::create(&seed_state).unwrap();
    drop(service);
    let genesis = fs::read(journal_path(&seed_state)).unwrap();

    let mut cases = vec![
        [genesis.clone(), frame(&transition_payload(1, 2, 0, 1))].concat(),
        [genesis.clone(), frame(&transition_payload(1, 99, 0, 1))].concat(),
        [genesis.clone(), frame(&genesis_payload(0))].concat(),
        [genesis.clone(), frame(&transition_payload(3, 6, 0, 1))].concat(),
    ];

    let active_seed = Scratch::new("semantic-active-seed");
    let active_state = active_seed.state();
    let mut service = ContributorService::create(&active_state).unwrap();
    service.activate(0, policy(), consent()).unwrap();
    drop(service);
    let active = fs::read(journal_path(&active_state)).unwrap();
    cases.push([active.clone(), frame(&transition_payload(2, 2, 99, 100))].concat());
    cases.push([active.clone(), frame(&transition_payload(2, 2, 1, 9))].concat());

    let activation_start = frame_end(&active, 0);
    let activation_end = frame_end(&active, activation_start);
    let mut bad_acknowledgement = active;
    bad_acknowledgement[activation_end - FRAME_TRAILER_BYTES - 1] = 0b0111;
    rewrite_frame_checksum(&mut bad_acknowledgement, activation_start);
    cases.push(bad_acknowledgement);

    for (index, bytes) in cases.into_iter().enumerate() {
        let scratch = Scratch::new(&format!("semantic-corruption-{index}"));
        let state = scratch.state();
        let service = ContributorService::create(&state).unwrap();
        drop(service);
        fs::write(journal_path(&state), bytes).unwrap();
        assert_corrupt_without_mutation(&state);
    }
}

#[test]
fn oversized_journal_and_oversized_declared_frame_fail_closed() {
    let scratch = Scratch::new("quota");
    let state = scratch.state();
    let service = ContributorService::create(&state).unwrap();
    drop(service);
    let journal = journal_path(&state);
    OpenOptions::new()
        .write(true)
        .open(&journal)
        .unwrap()
        .set_len(MAX_JOURNAL_BYTES + 1)
        .unwrap();
    assert!(matches!(
        ContributorService::inspect(&state),
        Err(ServiceError::JournalQuotaExceeded)
    ));
    assert!(matches!(
        open_error(&state),
        ServiceError::JournalQuotaExceeded
    ));
    assert_eq!(fs::metadata(journal).unwrap().len(), MAX_JOURNAL_BYTES + 1);

    let scratch = Scratch::new("declared-frame-quota");
    let state = scratch.state();
    let service = ContributorService::create(&state).unwrap();
    drop(service);
    let declared = 257_u64;
    let mut header = Vec::from(FRAME_MAGIC.as_slice());
    header.extend_from_slice(&declared.to_le_bytes());
    header.extend_from_slice(&(!declared).to_le_bytes());
    append(&journal_path(&state), &header);
    assert_corrupt_without_mutation(&state);
}

#[test]
fn ordinary_limit_preserves_one_durable_stop_record() {
    let scratch = Scratch::new("stop-reserve");
    let state = scratch.state();
    let mut service = ContributorService::create(&state).unwrap();
    service.activate(0, policy(), consent()).unwrap();
    drop(service);

    let mut synthesized = Vec::new();
    for index in 2..u64::try_from(MAX_EVENT_RECORDS).unwrap() {
        let tag = if index % 2 == 0 { 2 } else { 3 };
        synthesized.extend_from_slice(&frame(&transition_payload(index, tag, index - 1, index)));
    }
    append(&journal_path(&state), &synthesized);

    let mut service = ContributorService::open(&state).expect("replay near-limit journal");
    let full_ordinary_generation = u64::try_from(MAX_EVENT_RECORDS - 1).unwrap();
    let before = service.status().unwrap();
    assert_eq!(before.event_records(), MAX_EVENT_RECORDS - 1);
    assert_eq!(before.snapshot().generation(), full_ordinary_generation);
    assert_eq!(before.snapshot().mode(), ContributionMode::Active);

    assert!(matches!(
        service.pause(full_ordinary_generation),
        Err(ServiceError::EventRecordLimitReached)
    ));
    assert_eq!(service.status().unwrap(), before);

    let stopped = service.stop().expect("reserved stop transition");
    assert_eq!(stopped.mode(), ContributionMode::Stopped);
    assert_eq!(
        stopped.generation(),
        u64::try_from(MAX_EVENT_RECORDS).unwrap()
    );
    assert_eq!(service.status().unwrap().event_records(), MAX_EVENT_RECORDS);
    let after_stop = service.status().unwrap();
    assert_eq!(service.stop().expect("idempotent terminal retry"), stopped);
    assert_eq!(service.status().unwrap(), after_stop);
    drop(service);

    let replayed = ContributorService::inspect(&state).unwrap();
    assert_eq!(replayed.snapshot(), stopped);
    assert_eq!(replayed.event_records(), MAX_EVENT_RECORDS);
}

#[test]
fn locks_missing_artifacts_and_existing_state_fail_closed() {
    let scratch = Scratch::new("lock");
    let state = scratch.state();
    let service = ContributorService::create(&state).unwrap();
    assert!(matches!(open_error(&state), ServiceError::AlreadyOpen(_)));
    assert!(matches!(
        ContributorService::inspect(&state),
        Err(ServiceError::AlreadyOpen(_))
    ));
    assert!(matches!(create_error(&state), ServiceError::AlreadyOpen(_)));
    drop(service);
    let before = fs::read(journal_path(&state)).unwrap();
    assert!(matches!(
        create_error(&state),
        ServiceError::AlreadyInitialized(_)
    ));
    assert_eq!(fs::read(journal_path(&state)).unwrap(), before);

    let scratch = Scratch::new("missing-lock");
    let state = scratch.state();
    let service = ContributorService::create(&state).unwrap();
    drop(service);
    fs::remove_file(lock_path(&state)).unwrap();
    assert!(matches!(
        ContributorService::inspect(&state),
        Err(ServiceError::MissingLock(_))
    ));

    let scratch = Scratch::new("missing-journal");
    let state = scratch.state();
    let service = ContributorService::create(&state).unwrap();
    drop(service);
    fs::remove_file(journal_path(&state)).unwrap();
    assert!(matches!(
        ContributorService::inspect(&state),
        Err(ServiceError::MissingJournal(_))
    ));
}

#[cfg(unix)]
#[test]
fn unix_permissions_symlinks_and_hardlinks_are_rejected_or_private() {
    use std::os::unix::fs::{MetadataExt, symlink};

    let scratch = Scratch::new("private");
    let state = scratch.state();
    let service = ContributorService::create(&state).unwrap();
    drop(service);
    assert_eq!(fs::metadata(&state).unwrap().mode() & 0o077, 0);
    assert_eq!(fs::metadata(lock_path(&state)).unwrap().mode() & 0o077, 0);
    assert_eq!(
        fs::metadata(journal_path(&state)).unwrap().mode() & 0o077,
        0
    );
    assert_eq!(fs::metadata(lock_path(&state)).unwrap().nlink(), 1);
    assert_eq!(fs::metadata(journal_path(&state)).unwrap().nlink(), 1);

    let alias = scratch.0.join("state-alias");
    symlink(&state, &alias).unwrap();
    assert!(matches!(
        ContributorService::inspect(&alias),
        Err(ServiceError::InvalidStateDirectory(_))
    ));

    let journal_alias = scratch.0.join("journal-alias");
    fs::hard_link(journal_path(&state), &journal_alias).unwrap();
    assert!(matches!(
        ContributorService::inspect(&state),
        Err(ServiceError::InvalidStateArtifact(_))
    ));
    fs::remove_file(journal_alias).unwrap();
    ContributorService::inspect(&state).expect("journal usable after alias removal");

    let lock_alias = scratch.0.join("lock-alias");
    fs::hard_link(lock_path(&state), &lock_alias).unwrap();
    assert!(matches!(
        ContributorService::inspect(&state),
        Err(ServiceError::InvalidStateArtifact(_))
    ));
    fs::remove_file(lock_alias).unwrap();

    let target = scratch.0.join("journal-target");
    fs::rename(journal_path(&state), &target).unwrap();
    symlink(&target, journal_path(&state)).unwrap();
    assert!(matches!(
        ContributorService::inspect(&state),
        Err(ServiceError::InvalidStateArtifact(_))
    ));
}

#[test]
fn genesis_staging_recovers_only_canonical_prefixes() {
    let seed = Scratch::new("genesis-seed");
    let seed_state = seed.state();
    let service = ContributorService::create(&seed_state).unwrap();
    drop(service);
    let genesis = fs::read(journal_path(&seed_state)).unwrap();

    for cut in [
        0,
        1,
        8,
        FRAME_HEADER_BYTES,
        genesis.len() - 1,
        genesis.len(),
    ] {
        let scratch = Scratch::new(&format!("genesis-prefix-{cut}"));
        let state = scratch.state();
        create_private_directory(&state);
        write_private_file(&state.join(GENESIS_STAGING_FILE), &genesis[..cut]);
        let service = ContributorService::create(&state).expect("recover staging prefix");
        drop(service);
        assert_eq!(fs::read(journal_path(&state)).unwrap(), genesis);
        assert!(!state.join(GENESIS_STAGING_FILE).exists());
    }

    let scratch = Scratch::new("bad-genesis-prefix");
    let state = scratch.state();
    create_private_directory(&state);
    write_private_file(&state.join(GENESIS_STAGING_FILE), b"not-a-genesis-prefix");
    assert!(matches!(
        create_error(&state),
        ServiceError::InvalidStateArtifact(_)
    ));
    assert!(!journal_path(&state).exists());
}

fn create_private_directory(path: &Path) {
    fs::create_dir(path).expect("create private state fixture");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
}

fn write_private_file(path: &Path, bytes: &[u8]) {
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).expect("create private fixture file");
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
}

#[test]
fn status_is_byte_for_byte_read_only_and_never_repairs() {
    let scratch = Scratch::new("read-only-status");
    let state = scratch.state();
    let service = ContributorService::create(&state).unwrap();
    drop(service);
    append(&journal_path(&state), b"WOBC");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&state, fs::Permissions::from_mode(0o500)).unwrap();
        fs::set_permissions(lock_path(&state), fs::Permissions::from_mode(0o400)).unwrap();
        fs::set_permissions(journal_path(&state), fs::Permissions::from_mode(0o400)).unwrap();
    }

    let lock_before = fs::read(lock_path(&state)).unwrap();
    let journal_before = fs::read(journal_path(&state)).unwrap();
    let inspected = ContributorService::inspect(&state).expect("read-only library inspect");
    assert_eq!(inspected.torn_tail(), TornTailStatus::PresentUnmodified);
    assert_eq!(fs::read(lock_path(&state)).unwrap(), lock_before);
    assert_eq!(fs::read(journal_path(&state)).unwrap(), journal_before);

    let output = run_cli(&state, &["status"]);
    let stdout = assert_cli_success(&output);
    assert!(
        stdout
            .lines()
            .any(|line| line == "torn_tail=present-unmodified")
    );
    assert_eq!(fs::read(lock_path(&state)).unwrap(), lock_before);
    assert_eq!(fs::read(journal_path(&state)).unwrap(), journal_before);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(lock_path(&state), fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(journal_path(&state), fs::Permissions::from_mode(0o600)).unwrap();
    }
    let repaired = ContributorService::open(&state).expect("explicit mutable repair");
    assert_eq!(
        repaired.status().unwrap().torn_tail(),
        TornTailStatus::RepairedOnOpen
    );
}

#[test]
fn cli_full_lifecycle_is_closed_durable_and_cas_guarded() {
    let scratch = Scratch::new("cli-lifecycle");
    let state = scratch.state();
    let init = assert_cli_success(&run_cli(&state, &["init"]));
    assert!(init.lines().any(|line| line == "mode=off"));

    let mut entries: Vec<OsString> = fs::read_dir(&state)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    entries.sort();
    assert_eq!(
        entries,
        vec![OsString::from(JOURNAL_FILE), OsString::from(LOCK_FILE)]
    );

    let active = assert_cli_success(&run_cli(&state, &activation_arguments()));
    assert!(active.lines().any(|line| line == "mode=active"));
    assert!(active.lines().any(|line| line == "controller_generation=1"));

    let after_activation = fs::read(journal_path(&state)).unwrap();
    let stale_pause_output = run_cli(&state, &["pause", "--expected-generation", "0"]);
    assert!(!stale_pause_output.status.success());
    assert_eq!(fs::read(journal_path(&state)).unwrap(), after_activation);

    let paused = assert_cli_success(&run_cli(&state, &["pause", "--expected-generation", "1"]));
    assert!(paused.lines().any(|line| line == "mode=paused"));
    let resumed = assert_cli_success(&run_cli(&state, &["resume", "--expected-generation", "2"]));
    assert!(resumed.lines().any(|line| line == "mode=active"));
    let draining = assert_cli_success(&run_cli(&state, &["drain", "--expected-generation", "3"]));
    assert!(draining.lines().any(|line| line == "mode=draining"));
    let stopped = assert_cli_success(&run_cli(
        &state,
        &["complete-drain", "--expected-generation", "4"],
    ));
    assert!(stopped.lines().any(|line| line == "mode=stopped"));
    assert!(stopped.lines().any(|line| line == "consent_active=false"));

    let before_stop_retry = fs::read(journal_path(&state)).unwrap();
    assert_cli_success(&run_cli(&state, &["stop"]));
    assert_eq!(fs::read(journal_path(&state)).unwrap(), before_stop_retry);
    let before_status = fs::read(journal_path(&state)).unwrap();
    let status = assert_cli_success(&run_cli(&state, &["status"]));
    assert!(status.lines().any(|line| line == "controller_generation=5"));
    assert_eq!(fs::read(journal_path(&state)).unwrap(), before_status);

    let entries_after: Vec<_> = fs::read_dir(&state).unwrap().collect();
    assert_eq!(
        entries_after.len(),
        2,
        "lifecycle created an extra artifact"
    );
}

#[test]
fn cli_rejects_malformed_duplicate_and_forbidden_surfaces_without_state() {
    let scratch = Scratch::new("cli-closed");
    let state = scratch.state();
    let cases: &[&[&str]] = &[
        &[],
        &["run"],
        &["submit"],
        &["listen"],
        &["serve"],
        &["daemon"],
        &["job"],
        &["execute"],
        &["wallet"],
        &["reward"],
        &["reset"],
        &["--yes", "init"],
        &["init", "extra"],
        &["stop", "--expected-generation", "0"],
        &["pause", "--expected-generation", "+1"],
        &["pause", "--expected-generation", "01"],
        &["pause", "--expected-generation", " 1"],
        &["pause", "--expected-generation", "1 "],
        &["pause", "--expected-generation", "-1"],
        &["pause", "--expected-generation", "18446744073709551616"],
        &[
            "pause",
            "--expected-generation",
            "0",
            "--expected-generation",
            "0",
        ],
    ];
    for arguments in cases {
        let output = run_cli(&state, arguments);
        assert!(!output.status.success(), "accepted {arguments:?}");
        assert!(!state.exists(), "rejected {arguments:?} created state");
    }

    let duplicate_state_directory = Command::new(binary())
        .arg("--state-dir")
        .arg(&state)
        .arg("--state-dir")
        .arg(&state)
        .arg("init")
        .output()
        .unwrap();
    assert!(!duplicate_state_directory.status.success());
    assert!(!state.exists());

    let mut missing_acknowledgement = activation_arguments();
    missing_acknowledgement.pop();
    assert!(!run_cli(&state, &missing_acknowledgement).status.success());
    assert!(!state.exists());

    let mut duplicate_option = activation_arguments();
    duplicate_option.extend(["--policy-generation", "1"]);
    assert!(!run_cli(&state, &duplicate_option).status.success());
    assert!(!state.exists());

    let mut duplicate_acknowledgement = activation_arguments();
    duplicate_acknowledgement.push("--acknowledge-resource-limits");
    assert!(!run_cli(&state, &duplicate_acknowledgement).status.success());
    assert!(!state.exists());
}

#[cfg(unix)]
#[test]
fn cli_rejects_non_utf8_command_names_without_state() {
    use std::os::unix::ffi::OsStringExt;

    let scratch = Scratch::new("cli-non-utf8");
    let state = scratch.state();
    let output = Command::new(binary())
        .arg("--state-dir")
        .arg(&state)
        .arg(OsString::from_vec(vec![0xff]))
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(!state.exists());
}

#[test]
fn help_and_explicit_state_path_need_no_ambient_state_environment() {
    let help = Command::new(binary())
        .arg("--help")
        .env_remove("WOBBEGONG_CONTRIBUTOR_STATE_DIR")
        .env_remove("HOME")
        .env_remove("XDG_STATE_HOME")
        .env_remove("LOCALAPPDATA")
        .env_remove("USERPROFILE")
        .output()
        .unwrap();
    let usage = assert_cli_success(&help);
    for command in [
        "init",
        "status",
        "activate",
        "pause",
        "resume",
        "drain",
        "complete-drain",
        "stop",
    ] {
        assert!(usage.contains(command), "help omitted {command}");
    }

    let relative_default = Command::new(binary())
        .arg("status")
        .env("WOBBEGONG_CONTRIBUTOR_STATE_DIR", "relative-state")
        .output()
        .unwrap();
    assert!(!relative_default.status.success());
    assert!(
        String::from_utf8_lossy(&relative_default.stderr).contains("must contain an absolute path")
    );

    let scratch = Scratch::new("explicit-overrides-environment");
    let state = scratch.state();
    let explicit = Command::new(binary())
        .arg("--state-dir")
        .arg(&state)
        .arg("init")
        .env("WOBBEGONG_CONTRIBUTOR_STATE_DIR", "relative-state")
        .output()
        .unwrap();
    assert_cli_success(&explicit);
    assert!(journal_path(&state).is_file());
}

#[cfg(all(unix, not(target_os = "macos")))]
#[test]
fn native_unix_default_path_branch_is_exercised_in_a_child_process() {
    let scratch = Scratch::new("unix-default");
    let xdg = scratch.0.join("xdg-state");
    let output = Command::new(binary())
        .arg("init")
        .env_remove("WOBBEGONG_CONTRIBUTOR_STATE_DIR")
        .env("XDG_STATE_HOME", &xdg)
        .env("HOME", &scratch.0)
        .output()
        .unwrap();
    assert_cli_success(&output);
    assert!(
        xdg.join("wobbegong-contributor")
            .join(JOURNAL_FILE)
            .is_file()
    );
}

#[cfg(target_os = "macos")]
#[test]
fn native_macos_default_path_branch_is_exercised_in_a_child_process() {
    let scratch = Scratch::new("macos-default");
    let output = Command::new(binary())
        .arg("init")
        .env_remove("WOBBEGONG_CONTRIBUTOR_STATE_DIR")
        .env_remove("XDG_STATE_HOME")
        .env("HOME", &scratch.0)
        .output()
        .unwrap();
    assert_cli_success(&output);
    assert!(
        scratch
            .0
            .join("Library")
            .join("Application Support")
            .join("Wobbegong Contributor")
            .join(JOURNAL_FILE)
            .is_file()
    );
}

#[cfg(windows)]
#[test]
fn native_windows_default_path_branch_is_exercised_in_a_child_process() {
    let scratch = Scratch::new("windows-default");
    let local_app_data = scratch.0.join("LocalAppData");
    let output = Command::new(binary())
        .arg("init")
        .env_remove("WOBBEGONG_CONTRIBUTOR_STATE_DIR")
        .env("LOCALAPPDATA", &local_app_data)
        .env("USERPROFILE", &scratch.0)
        .output()
        .unwrap();
    assert_cli_success(&output);
    assert!(
        local_app_data
            .join("Wobbegong Contributor")
            .join(JOURNAL_FILE)
            .is_file()
    );
}

#[test]
fn platform_specific_lock_path_and_no_follow_contracts_remain_present() {
    let manifest_root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let source = fs::read_to_string(manifest_root.join("src/lib.rs"))
        .unwrap()
        .replace("\r\n", "\n");
    for required in [
        "#[cfg(unix)]\nmod platform_fs",
        "FlockArg::LockExclusiveNonblock",
        "libc::O_NOFOLLOW",
        "metadata.nlink() != 1",
        "builder.mode(0o700)",
        ".mode(0o600)",
        "#[cfg(windows)]\nmod platform_fs",
        "FILE_FLAG_OPEN_REPARSE_POINT",
        ".share_mode(0)",
        "#[cfg(not(any(unix, windows)))]\nmod platform_lock",
        "ServiceError::UnsupportedLockPlatform",
    ] {
        assert!(
            source.contains(required),
            "missing platform contract {required:?}"
        );
    }
}

#[test]
fn production_surface_has_no_job_network_process_or_value_capability() {
    let scratch = Scratch::new("capability-gates");
    let state = scratch.state();
    let service = ContributorService::create(&state).unwrap();
    let status = service.status().unwrap();
    assert!(status.workload_safety_moratorium_active());
    assert!(status.crypto_economic_moratorium_active());
    assert!(!status.workload_execution_available());
    assert!(!status.external_job_intake_available());
    assert!(!status.network_io_available());
    assert!(!status.economic_value_available());
    drop(service);

    let manifest_root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let library = fs::read_to_string(manifest_root.join("src/lib.rs")).unwrap();
    let main = fs::read_to_string(manifest_root.join("src/main.rs")).unwrap();
    let library = library.split("#[cfg(test)]").next().unwrap();
    let main = main.split("#[cfg(test)]").next().unwrap();
    let production = format!("{library}\n{main}");
    for forbidden in [
        "std::net",
        "TcpListener",
        "TcpStream",
        "UdpSocket",
        "Command::new(",
        "process::Command",
        ".spawn(",
        "tokio::",
        "reqwest::",
        "hyper::",
        "nix::sys::socket",
        "wallet_address",
        "reward_balance",
        "job_payload:",
    ] {
        assert!(
            !production.contains(forbidden),
            "production gained forbidden surface {forbidden:?}"
        );
    }
    assert!(library.contains("#![forbid(unsafe_code)]"));
    assert!(main.contains("#![forbid(unsafe_code)]"));

    let manifest = fs::read_to_string(manifest_root.join("Cargo.toml")).unwrap();
    assert!(manifest.contains("wobbegong-contributor-control"));
    assert!(manifest.contains("features = [\"fs\"]"));
    for forbidden_dependency in [
        "tokio", "reqwest", "hyper", "axum", "warp", "tonic", "rustls", "openssl", "wasmtime",
        "bollard", "libp2p", "bitcoin", "ethers", "web3",
    ] {
        assert!(
            !manifest.contains(forbidden_dependency),
            "manifest gained forbidden dependency {forbidden_dependency}"
        );
    }
}
