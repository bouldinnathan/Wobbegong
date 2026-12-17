use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use wobbegong_federation_recycling::*;

static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(1);

const fn bytes(tag: u8) -> [u8; 32] {
    [tag; 32]
}

const fn class(tag: u8) -> ResourceClassId {
    ResourceClassId::new(bytes(tag))
}

const fn position(tag: u8) -> PositionId {
    PositionId::new(bytes(tag))
}

const fn owner(tag: u8) -> OwnerCommitment {
    OwnerCommitment::new(bytes(tag))
}

const fn root(tag: u8) -> StateRoot {
    StateRoot::new(bytes(tag))
}

#[derive(Default)]
struct Hooks;

impl VerificationHooks for Hooks {
    fn verify_contribution(&self, _contribution: &ContributionBinding) -> bool {
        true
    }

    fn verify_transfer(&self, _transfer: &TaxedTransfer, _input: PositionView) -> bool {
        true
    }

    fn verify_lock(&self, _request: &LockPosition, _position: PositionView) -> bool {
        true
    }

    fn verify_release(
        &self,
        _request: &ReleasePosition,
        _lock_request: &LockPosition,
        _lock: LockReceipt,
    ) -> bool {
        true
    }

    fn verify_randomness(
        &self,
        _randomness: &PublicRandomness,
        _binding: &RandomnessBinding,
    ) -> bool {
        true
    }

    fn verify_successor(&self, _transition: &SuccessorTransition) -> bool {
        true
    }
}

fn config(supply: Units, tax_bps: u16, epoch_cap: Units) -> LedgerConfig {
    LedgerConfig {
        classes: vec![ClassGenesis {
            resource_class: class(1),
            fixed_supply: supply,
            transfer_tax_bps: tax_bps,
            max_reclaimed_units_per_epoch: epoch_cap,
        }],
        limits: Limits::default(),
    }
}

fn reward(
    state: StatePoint,
    tag: u8,
    units: Units,
    output: u8,
    beneficiary: u8,
    randomness: Option<PublicRandomness>,
    next_root: u8,
) -> RecyclingCommand {
    RecyclingCommand::Reward(ContributionReward {
        source_id: ContributionSourceId::new(bytes(tag)),
        compensation_source_id: CompensationSourceId::new(bytes(tag)),
        resource_class: class(1),
        units,
        output_position_id: position(output),
        beneficiary: owner(beneficiary),
        authorization_commitment: ContributionAuthorizationCommitment::new(bytes(tag)),
        verification_evidence: vec![tag],
        randomness,
        expected_state: state,
        next_state_root: root(next_root),
    })
}

fn randomness(tag: u8, epoch: u64, words: Vec<u64>) -> PublicRandomness {
    PublicRandomness {
        randomness_id: RandomnessId::new(bytes(tag)),
        reclamation_epoch: epoch,
        words,
        evidence: vec![tag],
    }
}

fn fixture_path(test: &str) -> PathBuf {
    let sequence = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
    let directory = std::env::temp_dir().join(format!(
        "wobbegong-recycling-{test}-{}-{sequence}",
        std::process::id()
    ));
    fs::create_dir_all(&directory).expect("create isolated journal fixture");
    directory.join("recycling.journal")
}

fn lock_path(path: &Path) -> PathBuf {
    let mut value = path.as_os_str().to_owned();
    value.push(".lock");
    PathBuf::from(value)
}

fn cleanup(path: &Path) {
    fs::remove_file(path).expect("remove journal fixture");
    fs::remove_file(lock_path(path)).expect("remove journal lock fixture");
    fs::remove_dir(path.parent().expect("fixture parent")).expect("remove fixture directory");
}

fn expect_reward(receipt: RecyclingReceipt) -> RewardReceipt {
    match receipt {
        RecyclingReceipt::Reward(receipt) => receipt,
        other => panic!("expected reward receipt, got {other:?}"),
    }
}

#[test]
fn command_codec_is_versioned_canonical_and_typed() {
    let release = RecyclingCommand::Release(ReleasePosition {
        release_id: ReleaseId::new(bytes(1)),
        lock_id: LockId::new(bytes(2)),
        authorization_evidence: vec![0xaa, 0xbb],
        expected_state: StatePoint {
            revision: 3,
            root: root(4),
        },
        next_state_root: root(5),
    });
    let encoded = release.encode_canonical().unwrap();
    let mut expected = vec![0, 1, 4];
    expected.extend_from_slice(&bytes(1));
    expected.extend_from_slice(&bytes(2));
    expected.extend_from_slice(&2_u32.to_be_bytes());
    expected.extend_from_slice(&[0xaa, 0xbb]);
    expected.extend_from_slice(&3_u64.to_be_bytes());
    expected.extend_from_slice(&bytes(4));
    expected.extend_from_slice(&bytes(5));
    assert_eq!(encoded, expected);
    assert_eq!(RecyclingCommand::decode_canonical(&encoded), Ok(release));

    let commands = [
        reward(
            StatePoint {
                revision: 0,
                root: root(1),
            },
            10,
            3,
            10,
            20,
            Some(randomness(30, 4, vec![0, 1, u64::MAX])),
            2,
        ),
        RecyclingCommand::Transfer(TaxedTransfer {
            transfer_id: TransferId::new(bytes(40)),
            purpose: TransferPurpose::DirectService(CompensationSourceId::new(bytes(41))),
            resource_class: class(1),
            input_position_id: position(10),
            output_position_id: position(11),
            beneficiary: owner(11),
            gross_units: 2,
            authorization_evidence: vec![1, 2, 3],
            expected_state: StatePoint {
                revision: 1,
                root: root(2),
            },
            next_state_root: root(3),
        }),
        RecyclingCommand::Lock(LockPosition {
            lock_id: LockId::new(bytes(50)),
            obligation_id: ObligationId::new(bytes(51)),
            purpose_commitment: ObligationPurposeCommitment::new(bytes(52)),
            terminal_epoch: 9,
            resource_class: class(1),
            position_id: position(11),
            units: 1,
            authorization_evidence: vec![4, 5],
            expected_state: StatePoint {
                revision: 2,
                root: root(3),
            },
            next_state_root: root(4),
        }),
    ];
    for command in commands {
        let bytes = command.encode_canonical().unwrap();
        assert_eq!(RecyclingCommand::decode_canonical(&bytes), Ok(command));
    }

    let mut unknown_version = encoded.clone();
    unknown_version[..2].copy_from_slice(&2_u16.to_be_bytes());
    assert_eq!(
        RecyclingCommand::decode_canonical(&unknown_version),
        Err(CommandCodecError::UnknownVersion(2))
    );
    let mut unknown_kind = encoded.clone();
    unknown_kind[2] = 99;
    assert_eq!(
        RecyclingCommand::decode_canonical(&unknown_kind),
        Err(CommandCodecError::UnknownKind(99))
    );
    assert_eq!(
        RecyclingCommand::decode_canonical(&encoded[..encoded.len() - 1]),
        Err(CommandCodecError::Truncated)
    );
    let mut trailing = encoded;
    trailing.push(0);
    assert_eq!(
        RecyclingCommand::decode_canonical(&trailing),
        Err(CommandCodecError::TrailingBytes)
    );
}

fn populate_full_rebuild_fixture(
    journal: &mut RecyclingJournal,
    hooks: &Hooks,
) -> (RecyclingCommand, RewardReceipt, StatePoint) {
    let first = reward(journal.state_point(), 10, 60, 10, 10, None, 2);
    let first_receipt = expect_reward(journal.apply(first.clone(), hooks).unwrap());
    let lock = RecyclingCommand::Lock(LockPosition {
        lock_id: LockId::new(bytes(20)),
        obligation_id: ObligationId::new(bytes(21)),
        purpose_commitment: ObligationPurposeCommitment::new(bytes(22)),
        terminal_epoch: 5,
        resource_class: class(1),
        position_id: position(10),
        units: 10,
        authorization_evidence: vec![20],
        expected_state: journal.state_point(),
        next_state_root: root(3),
    });
    journal.apply(lock, hooks).unwrap();
    let release = RecyclingCommand::Release(ReleasePosition {
        release_id: ReleaseId::new(bytes(30)),
        lock_id: LockId::new(bytes(20)),
        authorization_evidence: vec![30],
        expected_state: journal.state_point(),
        next_state_root: root(4),
    });
    journal.apply(release, hooks).unwrap();
    let transfer = RecyclingCommand::Transfer(TaxedTransfer {
        transfer_id: TransferId::new(bytes(40)),
        purpose: TransferPurpose::Ordinary,
        resource_class: class(1),
        input_position_id: position(10),
        output_position_id: position(11),
        beneficiary: owner(11),
        gross_units: 20,
        authorization_evidence: vec![40],
        expected_state: journal.state_point(),
        next_state_root: root(5),
    });
    journal.apply(transfer, hooks).unwrap();
    assert_eq!(journal.record_count(), 4);

    let bytes_before_retry = journal.journal_bytes();
    let retry = expect_reward(journal.apply(first.clone(), hooks).unwrap());
    assert_eq!(retry, first_receipt);
    assert_eq!(journal.record_count(), 4);
    assert_eq!(journal.journal_bytes(), bytes_before_retry);
    (first, first_receipt, journal.state_point())
}

fn assert_full_rebuild_balances(journal: &RecyclingJournal) {
    assert_eq!(journal.record_count(), 4);
    assert_eq!(
        journal.ledger().position(class(1), position(10)),
        Some(PositionView {
            position_id: position(10),
            owner: owner(10),
            units: 40,
            locked_units: 0,
        })
    );
    assert_eq!(
        journal.ledger().position(class(1), position(11)),
        Some(PositionView {
            position_id: position(11),
            owner: owner(11),
            units: 19,
            locked_units: 0,
        })
    );
    assert_eq!(
        journal
            .ledger()
            .class_snapshot(class(1))
            .unwrap()
            .pool_units,
        41
    );
}

fn assert_full_rebuild_replay_domains(
    journal: &mut RecyclingJournal,
    first: RecyclingCommand,
    first_receipt: &RewardReceipt,
    tip: StatePoint,
    hooks: &Hooks,
) {
    assert!(matches!(
        journal.apply(first.clone(), hooks),
        Ok(RecyclingReceipt::Reward(receipt)) if receipt == *first_receipt
    ));
    let RecyclingCommand::Reward(mut conflicting_first) = first else {
        unreachable!();
    };
    conflicting_first.units += 1;
    assert!(matches!(
        journal.apply(RecyclingCommand::Reward(conflicting_first), hooks),
        Err(JournalError::Transition(
            RecyclingError::RewardSourceConflict
        ))
    ));
    let mut reused_compensation = reward(journal.state_point(), 12, 1, 12, 12, None, 6);
    let RecyclingCommand::Reward(reused_compensation_request) = &mut reused_compensation else {
        unreachable!();
    };
    reused_compensation_request.compensation_source_id = CompensationSourceId::new(bytes(10));
    assert!(matches!(
        journal.apply(reused_compensation, hooks),
        Err(JournalError::Transition(
            RecyclingError::CompensationAlreadyUsed
        ))
    ));
    let reused_obligation = RecyclingCommand::Lock(LockPosition {
        lock_id: LockId::new(bytes(23)),
        obligation_id: ObligationId::new(bytes(21)),
        purpose_commitment: ObligationPurposeCommitment::new(bytes(23)),
        terminal_epoch: 6,
        resource_class: class(1),
        position_id: position(10),
        units: 1,
        authorization_evidence: vec![23],
        expected_state: journal.state_point(),
        next_state_root: root(6),
    });
    assert!(matches!(
        journal.apply(reused_obligation, hooks),
        Err(JournalError::Transition(
            RecyclingError::ObligationAlreadyLocked
        ))
    ));
    let reused_output = reward(journal.state_point(), 13, 1, 11, 13, None, 6);
    assert!(matches!(
        journal.apply(reused_output, hooks),
        Err(JournalError::Transition(
            RecyclingError::OutputPositionAlreadyExists
        ))
    ));
    assert_eq!(journal.state_point(), tip);
}

#[test]
fn restart_rebuilds_balances_receipts_and_permanent_replay_domains() {
    let hooks = Hooks;
    let policy = config(100, 100, 20);
    let path = fixture_path("full-rebuild");
    let mut journal = RecyclingJournal::create(&path, &policy, root(1)).unwrap();
    let (first, first_receipt, tip) = populate_full_rebuild_fixture(&mut journal, &hooks);
    drop(journal);

    let (mut journal, recovery) =
        RecyclingJournal::open(&path, &policy, root(1), Some(tip), &hooks).unwrap();
    assert_eq!(recovery.records_replayed, 4);
    assert!(!recovery.recovered_torn_final_record);
    assert_eq!(recovery.committed_state, tip);
    assert_full_rebuild_balances(&journal);
    assert!(matches!(
        RecyclingJournal::open(&path, &policy, root(1), Some(tip), &hooks),
        Err(JournalError::AlreadyOpen(_))
    ));
    let retry_bytes = journal.journal_bytes();
    assert_full_rebuild_replay_domains(&mut journal, first, &first_receipt, tip, &hooks);
    assert_eq!(journal.journal_bytes(), retry_bytes);
    drop(journal);
    cleanup(&path);
}

fn populate_epoch_fixture(journal: &mut RecyclingJournal, hooks: &Hooks) -> StatePoint {
    journal
        .apply(reward(journal.state_point(), 10, 1, 10, 10, None, 2), hooks)
        .unwrap();
    journal
        .apply(reward(journal.state_point(), 11, 1, 11, 11, None, 3), hooks)
        .unwrap();
    journal
        .apply(
            RecyclingCommand::Lock(LockPosition {
                lock_id: LockId::new(bytes(20)),
                obligation_id: ObligationId::new(bytes(20)),
                purpose_commitment: ObligationPurposeCommitment::new(bytes(20)),
                terminal_epoch: 2,
                resource_class: class(1),
                position_id: position(10),
                units: 1,
                authorization_evidence: vec![20],
                expected_state: journal.state_point(),
                next_state_root: root(4),
            }),
            hooks,
        )
        .unwrap();
    journal
        .apply(
            reward(
                journal.state_point(),
                12,
                1,
                12,
                12,
                Some(randomness(30, 1, vec![0])),
                5,
            ),
            hooks,
        )
        .unwrap();
    journal
        .apply(
            reward(
                journal.state_point(),
                13,
                1,
                13,
                13,
                Some(randomness(31, 2, vec![0])),
                6,
            ),
            hooks,
        )
        .unwrap();
    journal.state_point()
}

fn assert_epoch_replay_guards(journal: &mut RecyclingJournal, tip: StatePoint, hooks: &Hooks) {
    let snapshot = journal.ledger().class_snapshot(class(1)).unwrap();
    assert_eq!(snapshot.reclamation_epoch, Some(2));
    assert_eq!(snapshot.reclaimed_this_epoch, 1);
    assert_eq!(snapshot.locked_units, 0);
    assert!(matches!(
        journal.apply(
            RecyclingCommand::Release(ReleasePosition {
                release_id: ReleaseId::new(bytes(40)),
                lock_id: LockId::new(bytes(20)),
                authorization_evidence: vec![40],
                expected_state: journal.state_point(),
                next_state_root: root(7),
            }),
            hooks,
        ),
        Err(JournalError::Transition(
            RecyclingError::LockAlreadyReleased
        ))
    ));
    assert!(matches!(
        journal.apply(
            reward(
                journal.state_point(),
                14,
                1,
                14,
                14,
                Some(randomness(31, 2, vec![0])),
                7,
            ),
            hooks,
        ),
        Err(JournalError::Transition(
            RecyclingError::RandomnessAlreadyUsed
        ))
    ));
    assert!(matches!(
        journal.apply(
            reward(
                journal.state_point(),
                15,
                1,
                15,
                15,
                Some(randomness(32, 1, vec![0])),
                7,
            ),
            hooks,
        ),
        Err(JournalError::Transition(
            RecyclingError::ReclamationEpochRegressed
        ))
    ));
    assert!(matches!(
        journal.apply(
            reward(
                journal.state_point(),
                16,
                1,
                16,
                16,
                Some(randomness(33, 2, vec![0])),
                7,
            ),
            hooks,
        ),
        Err(JournalError::Transition(
            RecyclingError::ReclamationEpochLimit
        ))
    ));
    assert_eq!(journal.state_point(), tip);
}

#[test]
fn restart_preserves_lock_expiry_randomness_use_epoch_and_cap() {
    let hooks = Hooks;
    let policy = config(2, 100, 1);
    let path = fixture_path("epoch-rebuild");
    let mut journal = RecyclingJournal::create(&path, &policy, root(1)).unwrap();
    let tip = populate_epoch_fixture(&mut journal, &hooks);
    drop(journal);

    let (mut journal, recovery) =
        RecyclingJournal::open(&path, &policy, root(1), Some(tip), &hooks).unwrap();
    assert_eq!(recovery.records_replayed, 5);
    assert_epoch_replay_guards(&mut journal, tip, &hooks);
    drop(journal);
    cleanup(&path);
}

#[test]
fn partial_header_length_is_checked_before_any_complement_byte_arrives() {
    let hooks = Hooks;
    let policy = config(10, 100, 2);
    let path = fixture_path("partial-length");
    drop(RecyclingJournal::create(&path, &policy, root(1)).unwrap());
    let original = fs::read(&path).unwrap();
    for complement_bytes in 0..4 {
        for payload_length in [1_u32, u32::MAX] {
            let mut candidate = original.clone();
            candidate.extend_from_slice(b"WOBRCD01");
            candidate.extend_from_slice(&1_u64.to_be_bytes());
            candidate.extend_from_slice(&payload_length.to_be_bytes());
            candidate.extend_from_slice(&(!payload_length).to_be_bytes()[..complement_bytes]);
            fs::write(&path, &candidate).unwrap();
            let result = RecyclingJournal::open(&path, &policy, root(1), None, &hooks);
            if payload_length == u32::MAX {
                assert!(matches!(result, Err(JournalError::CorruptJournal(_))));
                assert_eq!(fs::read(&path).unwrap(), candidate);
            } else {
                let (_recovered, recovery) = result.expect("bounded partial header recovers");
                assert!(recovery.recovered_torn_final_record);
                assert_eq!(fs::read(&path).unwrap(), original);
            }
        }
    }
    cleanup(&path);
}

#[test]
fn only_an_incomplete_final_frame_is_recovered() {
    let hooks = Hooks;
    let policy = config(10, 100, 2);
    let path = fixture_path("torn-tail");
    let mut journal = RecyclingJournal::create(&path, &policy, root(1)).unwrap();
    journal
        .apply(
            reward(journal.state_point(), 10, 2, 10, 10, None, 2),
            &hooks,
        )
        .unwrap();
    let tip = journal.state_point();
    let valid_bytes = journal.journal_bytes();
    drop(journal);

    let mut file = OpenOptions::new().append(true).open(&path).unwrap();
    file.write_all(b"WOBRCD").unwrap();
    file.sync_all().unwrap();
    drop(file);
    assert!(fs::metadata(&path).unwrap().len() > valid_bytes);

    let (journal, recovery) =
        RecyclingJournal::open(&path, &policy, root(1), Some(tip), &hooks).unwrap();
    assert!(recovery.recovered_torn_final_record);
    assert_eq!(recovery.records_replayed, 1);
    assert_eq!(recovery.valid_journal_bytes, valid_bytes);
    assert_eq!(fs::metadata(&path).unwrap().len(), valid_bytes);
    drop(journal);

    let mut file = OpenOptions::new().append(true).open(&path).unwrap();
    file.write_all(b"BAD").unwrap();
    file.sync_all().unwrap();
    drop(file);
    assert!(matches!(
        RecyclingJournal::open(&path, &policy, root(1), Some(tip), &hooks),
        Err(JournalError::CorruptJournal(reason))
            if reason.contains("invalid partial record magic")
    ));
    cleanup(&path);
}

#[test]
fn complete_corruption_unknown_versions_and_header_truncation_fail_closed() {
    let hooks = Hooks;
    let policy = config(10, 100, 2);

    let checksum_path = fixture_path("checksum-corrupt");
    let mut journal = RecyclingJournal::create(&checksum_path, &policy, root(1)).unwrap();
    journal
        .apply(
            reward(journal.state_point(), 10, 2, 10, 10, None, 2),
            &hooks,
        )
        .unwrap();
    let tip = journal.state_point();
    drop(journal);
    let payload_offset = first_record_payload_offset(&checksum_path);
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&checksum_path)
        .unwrap();
    file.seek(SeekFrom::Start(payload_offset + 3)).unwrap();
    file.write_all(&[0xff]).unwrap();
    file.sync_all().unwrap();
    drop(file);
    assert!(matches!(
        RecyclingJournal::open(
            &checksum_path,
            &policy,
            root(1),
            Some(tip),
            &hooks
        ),
        Err(JournalError::CorruptJournal(reason)) if reason.contains("checksum mismatch")
    ));
    cleanup(&checksum_path);

    let command_version_path = fixture_path("command-version");
    let mut journal = RecyclingJournal::create(&command_version_path, &policy, root(1)).unwrap();
    journal
        .apply(
            reward(journal.state_point(), 10, 2, 10, 10, None, 2),
            &hooks,
        )
        .unwrap();
    drop(journal);
    rewrite_first_command_version(&command_version_path, 2);
    assert!(matches!(
        RecyclingJournal::open(&command_version_path, &policy, root(1), None, &hooks),
        Err(JournalError::InvalidCommand {
            source: CommandCodecError::UnknownVersion(2),
            ..
        })
    ));
    cleanup(&command_version_path);

    let journal_version_path = fixture_path("journal-version");
    let journal = RecyclingJournal::create(&journal_version_path, &policy, root(1)).unwrap();
    drop(journal);
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&journal_version_path)
        .unwrap();
    file.seek(SeekFrom::Start(8)).unwrap();
    file.write_all(&3_u16.to_be_bytes()).unwrap();
    file.sync_all().unwrap();
    drop(file);
    assert!(matches!(
        RecyclingJournal::open(&journal_version_path, &policy, root(1), None, &hooks),
        Err(JournalError::UnsupportedJournalVersion(3))
    ));
    cleanup(&journal_version_path);

    let truncated_header_path = fixture_path("truncated-header");
    let journal = RecyclingJournal::create(&truncated_header_path, &policy, root(1)).unwrap();
    drop(journal);
    let file = OpenOptions::new()
        .write(true)
        .open(&truncated_header_path)
        .unwrap();
    file.set_len(5).unwrap();
    file.sync_all().unwrap();
    drop(file);
    assert!(matches!(
        RecyclingJournal::open(
            &truncated_header_path,
            &config(10, 100, 2),
            root(1),
            None,
            &hooks
        ),
        Err(JournalError::CorruptJournal(reason)) if reason.contains("truncated genesis header")
    ));
    cleanup(&truncated_header_path);
}

#[test]
fn complete_record_length_corruption_cannot_be_reclassified_as_a_torn_tail() {
    let hooks = Hooks;
    let policy = config(10, 100, 2);
    let path = fixture_path("length-corrupt");
    let mut journal = RecyclingJournal::create(&path, &policy, root(1)).unwrap();
    journal
        .apply(
            reward(journal.state_point(), 10, 2, 10, 10, None, 2),
            &hooks,
        )
        .unwrap();
    let tip = journal.state_point();
    drop(journal);

    let original_length = fs::metadata(&path).unwrap().len();
    let record_offset = first_record_payload_offset(&path) - 24;
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    file.seek(SeekFrom::Start(record_offset + 16)).unwrap();
    let mut bytes = [0_u8; 4];
    file.read_exact(&mut bytes).unwrap();
    let corrupted_length = u32::from_be_bytes(bytes).checked_add(1).unwrap();
    file.seek(SeekFrom::Start(record_offset + 16)).unwrap();
    file.write_all(&corrupted_length.to_be_bytes()).unwrap();
    file.sync_all().unwrap();
    drop(file);

    assert!(matches!(
        RecyclingJournal::open(&path, &policy, root(1), Some(tip), &hooks),
        Err(JournalError::CorruptJournal(reason)) if reason.contains("record length check failed")
    ));
    assert_eq!(fs::metadata(&path).unwrap().len(), original_length);
    cleanup(&path);
}

#[test]
fn external_expected_tip_and_pinned_genesis_are_enforced() {
    let hooks = Hooks;
    let policy = config(10, 100, 2);
    let path = fixture_path("expected-tip");
    let mut journal = RecyclingJournal::create(&path, &policy, root(1)).unwrap();
    journal
        .apply(
            reward(journal.state_point(), 10, 2, 10, 10, None, 2),
            &hooks,
        )
        .unwrap();
    drop(journal);

    let mut file = OpenOptions::new().append(true).open(&path).unwrap();
    file.write_all(b"WOBRCD").unwrap();
    file.sync_all().unwrap();
    drop(file);
    let length_with_torn_tail = fs::metadata(&path).unwrap().len();

    assert!(matches!(
        RecyclingJournal::open(
            &path,
            &policy,
            root(1),
            Some(StatePoint {
                revision: 0,
                root: root(1)
            }),
            &hooks
        ),
        Err(JournalError::ExpectedStateMismatch { .. })
    ));
    assert_eq!(fs::metadata(&path).unwrap().len(), length_with_torn_tail);
    assert!(matches!(
        RecyclingJournal::open(&path, &policy, root(9), None, &hooks),
        Err(JournalError::GenesisMismatch)
    ));
    let mut different_policy = policy;
    different_policy.classes[0].transfer_tax_bps = 200;
    assert!(matches!(
        RecyclingJournal::open(&path, &different_policy, root(1), None, &hooks),
        Err(JournalError::ConfigurationMismatch)
    ));
    cleanup(&path);
}

fn first_record_payload_offset(path: &Path) -> u64 {
    let mut file = OpenOptions::new().read(true).open(path).unwrap();
    let mut prefix = [0_u8; 14];
    file.read_exact(&mut prefix).unwrap();
    let header_payload = u32::from_be_bytes(prefix[10..14].try_into().unwrap());
    14 + u64::from(header_payload) + 8 + 24
}

fn rewrite_first_command_version(path: &Path, version: u16) {
    let payload_offset = first_record_payload_offset(path);
    let record_offset = payload_offset - 24;
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    let mut prefix = [0_u8; 24];
    file.seek(SeekFrom::Start(record_offset)).unwrap();
    file.read_exact(&mut prefix).unwrap();
    let sequence = u64::from_be_bytes(prefix[8..16].try_into().unwrap());
    let payload_length = u32::from_be_bytes(prefix[16..20].try_into().unwrap()) as usize;
    let mut payload = vec![0_u8; payload_length];
    file.read_exact(&mut payload).unwrap();
    payload[..2].copy_from_slice(&version.to_be_bytes());
    let checksum = record_checksum(sequence, &payload);
    file.seek(SeekFrom::Start(payload_offset)).unwrap();
    file.write_all(&payload).unwrap();
    file.write_all(&checksum.to_be_bytes()).unwrap();
    file.sync_all().unwrap();
}

fn record_checksum(sequence: u64, payload: &[u8]) -> u64 {
    let mut value = 0xcbf2_9ce4_8422_2325_u64;
    for part in [
        b"record-v1".as_slice(),
        sequence.to_be_bytes().as_slice(),
        payload,
    ] {
        for byte in part {
            value ^= u64::from(*byte);
            value = value.wrapping_mul(0x0100_0000_01b3);
        }
    }
    value
}
