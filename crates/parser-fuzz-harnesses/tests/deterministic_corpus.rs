use std::collections::BTreeSet;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use wobbegong_federation_recycling::{CommandCodecError, RecyclingCommand};
use wobbegong_parser_fuzz_harnesses::{
    fuzz_one_ledger_recovery_tip, fuzz_one_recycling_command, fuzz_one_relay_recovery_tip,
};
use wobbegong_relay_pool::{
    MAX_RELAY_RECOVERY_TIP_SNAPSHOT_BYTES, OperatorId, QualificationPolicy, RelayPoolStore,
    RelayRecoveryTip,
};
use wobbegong_resource_ledger::{
    InstallationLimits, LedgerRecoveryTip, LedgerStore, MAX_LEDGER_RECOVERY_TIP_SNAPSHOT_BYTES,
    ResourceVector,
};

const RECYCLING_VECTORS: &str =
    include_str!("../../../test-vectors/legacy-m0/federation-recycling/recycling-command-v1.json");
const RELAY_TIP_DOMAIN: &[u8] = b"wobbegong/relay-recovery-tip/v1";
const LEDGER_TIP_DOMAIN: &[u8] = b"wobbegong/resource-ledger/recovery-tip/v1";
const RECYCLING_MAX_COMMAND_BYTES: usize = 8 * 1024 * 1024;
const RECYCLING_EVIDENCE_LENGTH_OFFSET: usize = 203;
const RECYCLING_RANDOM_WORD_COUNT_OFFSET: usize = 249;
const PINNED_XORSHIFT_SEED: u64 = 0x4d59_5df4_d0f3_3173;
const PINNED_XORSHIFT_CASES: usize = 64;
const MAX_TEMP_DIRECTORY_ATTEMPTS: usize = 64;

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(1);

struct TestDirectory(Option<PathBuf>);

impl TestDirectory {
    fn new(label: &str) -> Self {
        assert!(
            !label.is_empty()
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'),
            "temporary-directory label must be nonempty ASCII alphanumeric/hyphen"
        );
        let process = std::process::id();
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos());
        for _ in 0..MAX_TEMP_DIRECTORY_ATTEMPTS {
            let sequence = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "wobbegong-parser-fuzz-{label}-{process}-{timestamp}-{sequence}"
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(Some(path)),
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
                Err(error) => panic!(
                    "create isolated parser corpus directory {}: {error}",
                    path.display()
                ),
            }
        }
        panic!(
            "could not create an isolated parser corpus directory after \
             {MAX_TEMP_DIRECTORY_ATTEMPTS} collision retries"
        );
    }

    fn path(&self) -> &Path {
        self.0
            .as_deref()
            .expect("temporary directory must remain live until cleanup")
    }

    fn cleanup(mut self) {
        let path = self
            .0
            .take()
            .expect("temporary directory must be cleaned up exactly once");
        fs::remove_dir_all(&path).unwrap_or_else(|error| {
            panic!(
                "remove isolated parser corpus directory {}: {error}",
                path.display()
            )
        });
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = fs::remove_dir_all(path);
        }
    }
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn decode_lower_hex(encoded: &str) -> Option<Vec<u8>> {
    if !encoded.len().is_multiple_of(2) {
        return None;
    }
    encoded
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| Some((hex_nibble(pair[0])? << 4) | hex_nibble(pair[1])?))
        .collect()
}

fn committed_recycling_inputs() -> Vec<Vec<u8>> {
    const MARKER: &str = "\"input_hex\": \"";
    let mut remaining = RECYCLING_VECTORS;
    let mut inputs = Vec::new();
    while let Some(marker_offset) = remaining.find(MARKER) {
        let after_marker = &remaining[marker_offset + MARKER.len()..];
        let end = after_marker
            .find('"')
            .expect("committed input_hex string must terminate");
        let encoded = &after_marker[..end];
        inputs.push(
            decode_lower_hex(encoded).expect("committed input_hex must be lowercase even hex"),
        );
        remaining = &after_marker[end + 1..];
    }
    assert_eq!(inputs.len(), 9, "expected all committed recycling cases");
    inputs
}

fn exercise_prefixes_and_single_byte_mutations(input: &[u8], harness: fn(&[u8])) {
    for prefix_length in 0..=input.len() {
        harness(&input[..prefix_length]);
    }
    for index in 0..input.len() {
        let mut mutated = input.to_vec();
        mutated[index] ^= 1;
        harness(&mutated);
    }
}

fn relay_policy() -> QualificationPolicy {
    let observers = [2, 3, 4].map(|byte| {
        OperatorId::from_digest([byte; 32]).expect("nonzero synthetic observer digest")
    });
    QualificationPolicy {
        observer_roster: BTreeSet::from(observers),
        quorum: 2,
        max_byzantine: 0,
        max_unavailable: 0,
        maximum_rtt_ms: 1,
        maximum_loss_ppm: 0,
        maximum_measurement_lifetime_ms: 1,
        maximum_time_forward_jump_ms: 1,
        maximum_offers: 1,
        maximum_reservations: 1,
    }
}

fn valid_relay_tip_bytes() -> Vec<u8> {
    let directory = TestDirectory::new("relay-tip");
    let store = RelayPoolStore::create(directory.path(), relay_policy())
        .expect("create synthetic relay store");
    let bytes = store
        .recovery_tip()
        .expect("read synthetic relay tip")
        .canonical_bytes();
    drop(store);
    directory.cleanup();
    bytes
}

fn valid_ledger_tip_bytes() -> Vec<u8> {
    let directory = TestDirectory::new("ledger-tip");
    let limits = InstallationLimits {
        capacity: ResourceVector::ZERO,
        protected_headroom: ResourceVector::ZERO,
    };
    let store =
        LedgerStore::create(directory.path(), limits).expect("create synthetic resource ledger");
    let bytes = store
        .recovery_tip()
        .expect("read synthetic ledger tip")
        .canonical_bytes();
    drop(store);
    directory.cleanup();
    bytes
}

fn recovery_tip_shape(
    domain: &[u8],
    generation: u64,
    declared_length: u64,
    payload: &[u8],
) -> Vec<u8> {
    let mut input = Vec::with_capacity(domain.len() + 16 + payload.len());
    input.extend_from_slice(domain);
    input.extend_from_slice(&generation.to_be_bytes());
    input.extend_from_slice(&declared_length.to_be_bytes());
    input.extend_from_slice(payload);
    input
}

fn exercise_recovery_tip_boundaries(
    domain: &[u8],
    maximum_snapshot_bytes: u64,
    valid: &[u8],
    harness: fn(&[u8]),
) {
    harness(&[]);
    harness(domain);
    harness(&domain[..domain.len() - 1]);

    let mut wrong_domain = domain.to_vec();
    wrong_domain[0] ^= 1;
    harness(&wrong_domain);

    for declared_length in [
        0,
        1,
        maximum_snapshot_bytes.saturating_sub(1),
        maximum_snapshot_bytes,
        maximum_snapshot_bytes + 1,
        u64::MAX,
    ] {
        harness(&recovery_tip_shape(domain, 0, declared_length, &[]));
    }

    let snapshot_length = u64::try_from(valid.len() - domain.len() - 16)
        .expect("valid synthetic tip length fits u64");
    for declared_length in [snapshot_length - 1, snapshot_length + 1] {
        let mut inconsistent = valid.to_vec();
        let length_offset = domain.len() + 8;
        inconsistent[length_offset..length_offset + 8]
            .copy_from_slice(&declared_length.to_be_bytes());
        harness(&inconsistent);
    }

    let mut generation_mismatch = valid.to_vec();
    generation_mismatch[domain.len() + 7] ^= 1;
    harness(&generation_mismatch);

    let mut trailing = valid.to_vec();
    trailing.push(0);
    harness(&trailing);
}

fn xorshift64(state: &mut u64) -> u64 {
    let mut value = *state;
    value ^= value << 13;
    value ^= value >> 7;
    value ^= value << 17;
    *state = value;
    value
}

fn pinned_xorshift_corpus() -> Vec<Vec<u8>> {
    let mut state = PINNED_XORSHIFT_SEED;
    let mut corpus = Vec::with_capacity(PINNED_XORSHIFT_CASES);
    for _ in 0..PINNED_XORSHIFT_CASES {
        let length =
            usize::try_from(xorshift64(&mut state) % 257).expect("xorshift length fits usize");
        let mut input = Vec::with_capacity(length);
        for _ in 0..length {
            input.push(
                u8::try_from(xorshift64(&mut state) & 0xff).expect("masked xorshift byte fits u8"),
            );
        }
        corpus.push(input);
    }
    corpus
}

#[test]
fn committed_recycling_vectors_prefixes_mutations_and_boundaries_are_smoke_tested() {
    let inputs = committed_recycling_inputs();
    assert!(matches!(
        RecyclingCommand::decode_canonical(&inputs[0]),
        Ok(RecyclingCommand::Reward(_))
    ));
    assert!(matches!(
        RecyclingCommand::decode_canonical(&inputs[1]),
        Ok(RecyclingCommand::Transfer(_))
    ));
    assert!(matches!(
        RecyclingCommand::decode_canonical(&inputs[2]),
        Ok(RecyclingCommand::Lock(_))
    ));
    assert!(matches!(
        RecyclingCommand::decode_canonical(&inputs[3]),
        Ok(RecyclingCommand::Release(_))
    ));
    assert!(matches!(
        RecyclingCommand::decode_canonical(&inputs[4]),
        Err(CommandCodecError::UnknownVersion(2))
    ));
    assert!(matches!(
        RecyclingCommand::decode_canonical(&inputs[5]),
        Err(CommandCodecError::UnknownKind(99))
    ));
    assert!(matches!(
        RecyclingCommand::decode_canonical(&inputs[6]),
        Err(CommandCodecError::Truncated)
    ));
    assert!(matches!(
        RecyclingCommand::decode_canonical(&inputs[7]),
        Err(CommandCodecError::TrailingBytes)
    ));
    assert!(matches!(
        RecyclingCommand::decode_canonical(&inputs[8]),
        Err(CommandCodecError::NonCanonical)
    ));

    for input in &inputs {
        fuzz_one_recycling_command(input);
        exercise_prefixes_and_single_byte_mutations(input, fuzz_one_recycling_command);
    }

    for input in [
        Vec::new(),
        vec![0],
        vec![0, 1],
        vec![0, 1, 0],
        vec![0, 2, 1],
        vec![0, 1, u8::MAX],
    ] {
        fuzz_one_recycling_command(&input);
    }

    let reward = &inputs[0];
    assert_eq!(
        &reward[RECYCLING_EVIDENCE_LENGTH_OFFSET..RECYCLING_EVIDENCE_LENGTH_OFFSET + 4],
        &1_u32.to_be_bytes(),
        "reward evidence-length mutation offset drifted"
    );
    assert_eq!(
        &reward[RECYCLING_RANDOM_WORD_COUNT_OFFSET..RECYCLING_RANDOM_WORD_COUNT_OFFSET + 4],
        &3_u32.to_be_bytes(),
        "reward random-word-count mutation offset drifted"
    );
    for length in [0_u32, 1, 65_535, 65_536, 65_537, u32::MAX] {
        let mut shaped = reward.clone();
        shaped[RECYCLING_EVIDENCE_LENGTH_OFFSET..RECYCLING_EVIDENCE_LENGTH_OFFSET + 4]
            .copy_from_slice(&length.to_be_bytes());
        fuzz_one_recycling_command(&shaped);
    }
    for count in [0_u32, 1, 524_287, 524_288, 524_289, u32::MAX] {
        let mut shaped = reward.clone();
        shaped[RECYCLING_RANDOM_WORD_COUNT_OFFSET..RECYCLING_RANDOM_WORD_COUNT_OFFSET + 4]
            .copy_from_slice(&count.to_be_bytes());
        fuzz_one_recycling_command(&shaped);
    }

    let oversized = vec![0; RECYCLING_MAX_COMMAND_BYTES + 1];
    assert!(matches!(
        RecyclingCommand::decode_canonical(&oversized),
        Err(CommandCodecError::PayloadTooLarge { actual, maximum })
            if actual == RECYCLING_MAX_COMMAND_BYTES + 1
                && maximum == RECYCLING_MAX_COMMAND_BYTES
    ));
    fuzz_one_recycling_command(&oversized);
}

#[test]
fn recovery_tip_prefixes_mutations_domains_and_lengths_are_smoke_tested() {
    let relay = valid_relay_tip_bytes();
    let ledger = valid_ledger_tip_bytes();
    assert!(
        relay.starts_with(RELAY_TIP_DOMAIN),
        "relay recovery-tip domain prefix drifted"
    );
    assert!(
        ledger.starts_with(LEDGER_TIP_DOMAIN),
        "ledger recovery-tip domain prefix drifted"
    );
    assert!(RelayRecoveryTip::from_canonical_bytes(&relay).is_ok());
    assert!(LedgerRecoveryTip::from_canonical_bytes(&ledger).is_ok());

    exercise_prefixes_and_single_byte_mutations(&relay, fuzz_one_relay_recovery_tip);
    exercise_prefixes_and_single_byte_mutations(&ledger, fuzz_one_ledger_recovery_tip);
    exercise_recovery_tip_boundaries(
        RELAY_TIP_DOMAIN,
        MAX_RELAY_RECOVERY_TIP_SNAPSHOT_BYTES,
        &relay,
        fuzz_one_relay_recovery_tip,
    );
    exercise_recovery_tip_boundaries(
        LEDGER_TIP_DOMAIN,
        MAX_LEDGER_RECOVERY_TIP_SNAPSHOT_BYTES,
        &ledger,
        fuzz_one_ledger_recovery_tip,
    );

    fuzz_one_relay_recovery_tip(&ledger);
    fuzz_one_ledger_recovery_tip(&relay);
}

#[test]
fn pinned_xorshift_byte_corpus_is_smoke_tested_by_every_entry_point() {
    let corpus = pinned_xorshift_corpus();
    assert_eq!(corpus.len(), PINNED_XORSHIFT_CASES);
    assert!(corpus.iter().map(Vec::len).sum::<usize>() > 0);
    for input in corpus {
        fuzz_one_recycling_command(&input);
        fuzz_one_relay_recovery_tip(&input);
        fuzz_one_ledger_recovery_tip(&input);
    }
}
