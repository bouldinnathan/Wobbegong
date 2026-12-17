use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use wobbegong_federation_state_store::{
    ApplyError, ApplyOutcome, CommandKey, CommandStatus, ExternalFinality, FederationStateStore,
    StoreError, StoreLimits, TransitionDisposition,
};

static NEXT_TEMP_DIRECTORY: AtomicU64 = AtomicU64::new(1);
const FRAME_MAGIC: &[u8; 8] = b"WOBFST02";
const HEADER_BYTES: usize = 24;

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new(label: &str) -> Self {
        let sequence = NEXT_TEMP_DIRECTORY.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "wobbegong-federation-state-store-{label}-{}-{sequence}",
            std::process::id()
        ));
        fs::create_dir(&path).expect("create isolated test directory");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn journal(&self) -> PathBuf {
        self.0.join("federation-state-store.journal")
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn key(last_byte: u8) -> CommandKey {
    let mut bytes = [0_u8; 32];
    bytes[31] = last_byte;
    CommandKey::new(bytes)
}

fn limits() -> StoreLimits {
    StoreLimits {
        max_command_bytes: 128,
        max_commands: 16,
        max_total_command_bytes: 512,
    }
}

#[derive(Clone, Copy, Debug)]
struct Frame {
    start: usize,
    payload_start: usize,
    payload_length: usize,
    checksum_start: usize,
}

fn journal_frames(path: &Path) -> (Vec<u8>, Vec<Frame>) {
    let bytes = fs::read(path).expect("read journal");
    let mut position = 0_usize;
    let mut frames = Vec::new();
    while position < bytes.len() {
        assert!(
            bytes.len() - position >= HEADER_BYTES,
            "test expects complete frame"
        );
        assert_eq!(&bytes[position..position + 8], FRAME_MAGIC);
        let payload_length = usize::try_from(u64::from_le_bytes(
            bytes[position + 8..position + 16]
                .try_into()
                .expect("length field"),
        ))
        .expect("test journal payload fits this platform");
        let complement = u64::from_le_bytes(
            bytes[position + 16..position + 24]
                .try_into()
                .expect("length complement"),
        );
        assert_eq!(complement, !(payload_length as u64));
        let payload_start = position + HEADER_BYTES;
        let checksum_start = payload_start + payload_length;
        assert!(checksum_start + 8 <= bytes.len());
        let expected = u64::from_le_bytes(
            bytes[checksum_start..checksum_start + 8]
                .try_into()
                .expect("checksum field"),
        );
        assert_eq!(checksum(&bytes[payload_start..checksum_start]), expected);
        frames.push(Frame {
            start: position,
            payload_start,
            payload_length,
            checksum_start,
        });
        position = checksum_start + 8;
    }
    (bytes, frames)
}

fn checksum(bytes: &[u8]) -> u64 {
    let mut value = 0xcbf2_9ce4_8422_2325_u64;
    for byte in bytes {
        value ^= u64::from(*byte);
        value = value.wrapping_mul(0x0100_0000_01b3);
    }
    value
}

fn overwrite_journal(path: &Path, bytes: &[u8]) {
    let mut journal = OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(path)
        .expect("open journal for adversarial rewrite");
    journal.write_all(bytes).expect("rewrite journal");
    journal.sync_all().expect("sync adversarial rewrite");
}

#[test]
fn intent_is_complete_before_callback_and_applied_is_complete_before_return() {
    let directory = TestDirectory::new("write-order");
    let mut store = FederationStateStore::create(directory.path(), limits()).unwrap();
    let before = fs::metadata(directory.journal()).unwrap().len();

    let outcome = store
        .apply(key(1), b"public-command/v1", |command| {
            assert_eq!(command.status(), CommandStatus::PendingApplication);
            let after_intent = fs::metadata(directory.journal()).unwrap().len();
            assert!(after_intent > before);
            let (_, frames) = journal_frames(&directory.journal());
            assert_eq!(frames.len(), 2, "initializer plus synced intent");
            Ok::<_, &'static str>("local result")
        })
        .unwrap();

    let ApplyOutcome::LocallyApplied { value, receipt } = outcome else {
        panic!("first application must execute locally");
    };
    assert_eq!(value, "local result");
    assert_eq!(receipt.intent_generation, 1);
    assert_eq!(receipt.applied_generation, 2);
    assert_eq!(
        receipt.external_finality,
        ExternalFinality::RequiresFullStateAnchorFinality
    );
    let (_, frames) = journal_frames(&directory.journal());
    assert_eq!(frames.len(), 3, "applied marker is complete before return");
    assert_eq!(store.generation(), 2);

    drop(store);
    let reopened = FederationStateStore::open_existing(directory.path(), limits()).unwrap();
    assert!(matches!(
        reopened.command(key(1)).unwrap().status(),
        CommandStatus::AppliedNotAnchorFinal {
            applied_generation: 2
        }
    ));
}

#[test]
fn exact_retry_is_idempotent_but_conflicting_payload_is_rejected() {
    let directory = TestDirectory::new("idempotency");
    let mut store = FederationStateStore::create(directory.path(), limits()).unwrap();
    store
        .apply(key(2), b"same", |_| Ok::<_, &'static str>(()))
        .unwrap();
    let length = fs::metadata(directory.journal()).unwrap().len();

    let replay = store
        .apply(key(2), b"same", |_| -> Result<(), &'static str> {
            panic!("an exact applied retry must not execute again")
        })
        .unwrap();
    assert!(matches!(replay, ApplyOutcome::ExactReplay { .. }));
    assert_eq!(store.generation(), 2);
    assert_eq!(fs::metadata(directory.journal()).unwrap().len(), length);

    assert!(matches!(
        store.apply(key(2), b"different", |_| Ok::<_, &'static str>(())),
        Err(ApplyError::Store(StoreError::ConflictingCommand(existing))) if existing == key(2)
    ));
    assert_eq!(store.generation(), 2);
}

#[test]
fn all_32_key_bytes_are_distinct_and_generations_are_monotonic() {
    let directory = TestDirectory::new("full-key");
    let mut store = FederationStateStore::create(directory.path(), limits()).unwrap();
    let mut first = [0x5a_u8; 32];
    let mut second = first;
    first[31] = 1;
    second[31] = 2;
    let first = CommandKey::new(first);
    let second = CommandKey::new(second);

    let one = store
        .apply(first, b"one", |_| Ok::<_, &'static str>(()))
        .unwrap();
    let two = store
        .apply(second, b"two", |_| Ok::<_, &'static str>(()))
        .unwrap();
    assert!(matches!(
        one,
        ApplyOutcome::LocallyApplied {
            receipt: wobbegong_federation_state_store::LocalApplyReceipt {
                intent_generation: 1,
                applied_generation: 2,
                ..
            },
            ..
        }
    ));
    assert!(matches!(
        two,
        ApplyOutcome::LocallyApplied {
            receipt: wobbegong_federation_state_store::LocalApplyReceipt {
                intent_generation: 3,
                applied_generation: 4,
                ..
            },
            ..
        }
    ));
    assert_eq!(store.snapshot().commands.len(), 2);
    assert_eq!(store.generation(), 4);
}

#[test]
fn restart_replays_both_applied_and_pending_commands() {
    let directory = TestDirectory::new("restart-replay");
    let mut store = FederationStateStore::create(directory.path(), limits()).unwrap();
    store
        .apply(key(10), b"applied", |_| Ok::<_, &'static str>(()))
        .unwrap();

    let crash = catch_unwind(AssertUnwindSafe(|| {
        let _: Result<ApplyOutcome<()>, ApplyError<&'static str>> =
            store.apply(key(11), b"pending", |_| {
                panic!("simulated crash after durable intent and during application")
            });
    }));
    assert!(crash.is_err());
    assert!(store.replay_required());
    assert_eq!(store.generation(), 3);
    drop(store);

    let mut reopened = FederationStateStore::open_existing(directory.path(), limits()).unwrap();
    assert!(reopened.replay_required());
    assert!(matches!(
        reopened.apply(key(12), b"blocked", |_| Ok::<_, &'static str>(())),
        Err(ApplyError::Store(StoreError::ReplayRequired))
    ));

    let mut seen = Vec::new();
    let report = reopened
        .replay_all(|command| {
            seen.push((command.key(), command.status()));
            Ok::<_, &'static str>(())
        })
        .unwrap();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].0, key(10));
    assert!(matches!(
        seen[0].1,
        CommandStatus::AppliedNotAnchorFinal { .. }
    ));
    assert_eq!(seen[1], (key(11), CommandStatus::PendingApplication));
    assert_eq!(report.previously_applied_replayed, 1);
    assert_eq!(report.pending_recovered, 1);
    assert_eq!(report.final_generation, 4);
    assert!(!reopened.replay_required());
    drop(reopened);

    let mut reopened = FederationStateStore::open_existing(directory.path(), limits()).unwrap();
    let mut second_replay = Vec::new();
    let report = reopened
        .replay_all(|command| {
            second_replay.push(command.key());
            assert!(matches!(
                command.status(),
                CommandStatus::AppliedNotAnchorFinal { .. }
            ));
            Ok::<_, &'static str>(())
        })
        .unwrap();
    assert_eq!(second_replay, vec![key(10), key(11)]);
    assert_eq!(report.previously_applied_replayed, 2);
    assert_eq!(report.pending_recovered, 0);
    assert_eq!(report.final_generation, 4);
}

#[test]
fn restart_replay_preserves_order_with_multiple_nontrivial_payloads() {
    let directory = TestDirectory::new("bounded-replay-order");
    let payload_limits = StoreLimits {
        max_command_bytes: 64 * 1024,
        max_commands: 8,
        max_total_command_bytes: 4 * 64 * 1024,
    };
    let mut store = FederationStateStore::create(directory.path(), payload_limits).unwrap();
    for sequence in 1..=3_u8 {
        let payload = vec![sequence; 64 * 1024];
        store
            .apply(key(sequence), &payload, |_| Ok::<_, &'static str>(()))
            .unwrap();
    }
    let pending_payload = vec![4; 64 * 1024];
    let crash = catch_unwind(AssertUnwindSafe(|| {
        let _: Result<ApplyOutcome<()>, ApplyError<&'static str>> =
            store.apply(key(4), &pending_payload, |_| {
                panic!("simulated crash with the final payload pending")
            });
    }));
    assert!(crash.is_err());
    drop(store);

    let mut reopened =
        FederationStateStore::open_existing(directory.path(), payload_limits).unwrap();
    let mut seen = Vec::new();
    let report = reopened
        .replay_all(|command| {
            let sequence = command.key().as_bytes()[31];
            assert_eq!(command.canonical_bytes(), vec![sequence; 64 * 1024]);
            seen.push(sequence);
            Ok::<_, &'static str>(())
        })
        .unwrap();
    assert_eq!(seen, vec![1, 2, 3, 4]);
    assert_eq!(report.previously_applied_replayed, 3);
    assert_eq!(report.pending_recovered, 1);
    assert!(!reopened.replay_required());
}

#[test]
fn transition_error_is_durably_rejected_and_cannot_wedge_replay() {
    let directory = TestDirectory::new("transition-error");
    let mut store = FederationStateStore::create(directory.path(), limits()).unwrap();
    assert!(matches!(
        store.apply(key(20), b"valid-but-rejected", |_| Err::<(), _>("reject")),
        Err(ApplyError::Transition("reject"))
    ));
    assert_eq!(store.generation(), 2);
    assert_eq!(
        store.command(key(20)).unwrap().status(),
        CommandStatus::Rejected {
            rejected_generation: 2
        }
    );
    assert!(store.replay_required());
    assert!(matches!(
        store.apply(key(21), b"later", |_| Ok::<_, &'static str>(())),
        Err(ApplyError::Store(StoreError::ReplayRequired))
    ));

    let report = store
        .replay_all(|_| -> Result<(), &'static str> {
            panic!("a rejected tombstone must not be replayed")
        })
        .unwrap();
    assert_eq!(report.previously_applied_replayed, 0);
    assert_eq!(report.pending_recovered, 0);
    assert_eq!(report.final_generation, 2);
    assert!(!store.replay_required());
    assert!(matches!(
        store.apply(key(20), b"valid-but-rejected", |_| {
            Ok::<_, &'static str>(())
        }),
        Err(ApplyError::Store(StoreError::CommandRejected(rejected)))
            if rejected == key(20)
    ));
    store
        .apply(key(21), b"later", |_| Ok::<_, &'static str>(()))
        .unwrap();

    drop(store);
    let mut reopened = FederationStateStore::open_existing(directory.path(), limits()).unwrap();
    let mut replayed = Vec::new();
    reopened
        .replay_all(|command| {
            replayed.push(command.key());
            Ok::<_, &'static str>(())
        })
        .unwrap();
    assert_eq!(replayed, vec![key(21)]);
}

#[test]
fn classified_indeterminate_intent_survives_restart_until_exact_recovery() {
    let directory = TestDirectory::new("classified-indeterminate");
    let mut store = FederationStateStore::create(directory.path(), limits()).unwrap();
    let first: TransitionDisposition<ApplyOutcome<()>, &'static str> = store
        .apply_classified(key(23), b"uncertain-command", |_| {
            TransitionDisposition::Indeterminate("authority unavailable")
        })
        .unwrap();
    assert_eq!(
        first,
        TransitionDisposition::Indeterminate("authority unavailable")
    );
    assert_eq!(store.generation(), 1);
    assert_eq!(
        store.command(key(23)).unwrap().status(),
        CommandStatus::PendingApplication
    );
    assert!(store.replay_required());
    assert!(matches!(
        store.apply_classified(key(24), b"blocked", |_| {
            TransitionDisposition::<(), &'static str>::Applied(())
        }),
        Err(StoreError::ReplayRequired)
    ));
    let pending_length = fs::metadata(directory.journal()).unwrap().len();
    drop(store);

    let mut reopened = FederationStateStore::open_existing(directory.path(), limits()).unwrap();
    let still_uncertain = reopened
        .replay_all_classified(|command| {
            assert_eq!(command.key(), key(23));
            assert_eq!(command.status(), CommandStatus::PendingApplication);
            TransitionDisposition::Indeterminate("still unavailable")
        })
        .unwrap();
    assert_eq!(
        still_uncertain,
        TransitionDisposition::Indeterminate("still unavailable")
    );
    assert_eq!(reopened.generation(), 1);
    assert!(reopened.replay_required());
    assert_eq!(
        reopened.command(key(23)).unwrap().status(),
        CommandStatus::PendingApplication
    );
    assert_eq!(
        fs::metadata(directory.journal()).unwrap().len(),
        pending_length
    );
    drop(reopened);

    let mut recovered = FederationStateStore::open_existing(directory.path(), limits()).unwrap();
    let completed: TransitionDisposition<_, &'static str> = recovered
        .replay_all_classified(|command| {
            assert_eq!(command.key(), key(23));
            TransitionDisposition::Applied(())
        })
        .unwrap();
    assert!(matches!(
        completed,
        TransitionDisposition::Applied(wobbegong_federation_state_store::ReplayReport {
            previously_applied_replayed: 0,
            pending_recovered: 1,
            final_generation: 2,
        })
    ));
    assert!(!recovered.replay_required());
    assert_eq!(
        recovered.command(key(23)).unwrap().status(),
        CommandStatus::AppliedNotAnchorFinal {
            applied_generation: 2
        }
    );
    let exact: TransitionDisposition<_, &'static str> = recovered
        .apply_classified(
            key(23),
            b"uncertain-command",
            |_| -> TransitionDisposition<(), &'static str> {
                panic!("an exact applied retry must not run the transition")
            },
        )
        .unwrap();
    assert!(matches!(
        exact,
        TransitionDisposition::Applied(ApplyOutcome::ExactReplay { .. })
    ));
}

#[test]
fn classified_rejection_tombstones_but_applied_rebuild_errors_never_do() {
    let rejected_directory = TestDirectory::new("classified-rejected");
    let mut rejected = FederationStateStore::create(rejected_directory.path(), limits()).unwrap();
    let disposition: TransitionDisposition<ApplyOutcome<()>, &'static str> = rejected
        .apply_classified(key(24), b"definitely-invalid", |_| {
            TransitionDisposition::Rejected("invalid")
        })
        .unwrap();
    assert_eq!(disposition, TransitionDisposition::Rejected("invalid"));
    assert!(matches!(
        rejected.command(key(24)).unwrap().status(),
        CommandStatus::Rejected {
            rejected_generation: 2
        }
    ));
    assert!(rejected.replay_required());
    let replayed: TransitionDisposition<_, &'static str> = rejected
        .replay_all_classified(|_| panic!("rejected tombstones are not replayed"))
        .unwrap();
    assert!(matches!(replayed, TransitionDisposition::Applied(_)));
    assert!(!rejected.replay_required());

    let applied_directory = TestDirectory::new("classified-applied-rebuild-error");
    let mut applied = FederationStateStore::create(applied_directory.path(), limits()).unwrap();
    let _: TransitionDisposition<ApplyOutcome<()>, &'static str> = applied
        .apply_classified(key(25), b"already-applied", |_| {
            TransitionDisposition::Applied(())
        })
        .unwrap();
    drop(applied);
    let journal_before = fs::read(applied_directory.journal()).unwrap();

    let mut reopened =
        FederationStateStore::open_existing(applied_directory.path(), limits()).unwrap();
    let uncertain = reopened
        .replay_all_classified(|command| {
            assert!(matches!(
                command.status(),
                CommandStatus::AppliedNotAnchorFinal { .. }
            ));
            TransitionDisposition::<(), _>::Indeterminate("rebuild unavailable")
        })
        .unwrap();
    assert_eq!(
        uncertain,
        TransitionDisposition::Indeterminate("rebuild unavailable")
    );
    assert_eq!(
        fs::read(applied_directory.journal()).unwrap(),
        journal_before
    );
    assert!(matches!(
        reopened.command(key(25)).unwrap().status(),
        CommandStatus::AppliedNotAnchorFinal {
            applied_generation: 2
        }
    ));
    assert!(reopened.replay_required());

    let rejected_rebuild = reopened
        .replay_all_classified(|_| TransitionDisposition::<(), _>::Rejected("rebuild mismatch"))
        .unwrap();
    assert_eq!(
        rejected_rebuild,
        TransitionDisposition::Rejected("rebuild mismatch")
    );
    assert_eq!(
        fs::read(applied_directory.journal()).unwrap(),
        journal_before
    );
    assert!(matches!(
        reopened.command(key(25)).unwrap().status(),
        CommandStatus::AppliedNotAnchorFinal {
            applied_generation: 2
        }
    ));
}

#[test]
fn checked_prevalidation_rejects_without_writing_or_consuming_quota() {
    let directory = TestDirectory::new("checked-prevalidation");
    let mut store = FederationStateStore::create(directory.path(), limits()).unwrap();
    let journal_length = fs::metadata(directory.journal()).unwrap().len();

    assert!(matches!(
        store.apply_checked(
            key(22),
            b"invalid-command",
            |_| Err::<(), _>("invalid"),
            |_| -> () { panic!("invalid input must not reach transition") },
        ),
        Err(ApplyError::Transition("invalid"))
    ));
    assert_eq!(store.generation(), 0);
    assert!(store.command(key(22)).is_none());
    assert!(!store.replay_required());
    assert_eq!(
        fs::metadata(directory.journal()).unwrap().len(),
        journal_length
    );

    let outcome = store
        .apply_checked(
            key(22),
            b"invalid-command",
            |_| Ok::<_, &'static str>(()),
            |command| {
                assert_eq!(command.status(), CommandStatus::PendingApplication);
                "accepted"
            },
        )
        .unwrap();
    assert!(matches!(
        outcome,
        ApplyOutcome::LocallyApplied {
            value: "accepted",
            ..
        }
    ));
}

#[test]
fn command_preflight_rejects_conflicts_and_quota_before_policy_work() {
    let directory = TestDirectory::new("command-preflight");
    let bounded = StoreLimits {
        max_command_bytes: 4,
        max_commands: 1,
        max_total_command_bytes: 4,
    };
    let mut store = FederationStateStore::create(directory.path(), bounded).unwrap();
    assert_eq!(store.preflight_command(key(29), b"four").unwrap(), None);
    let applied = store
        .apply_checked(key(29), b"four", |_| Ok::<_, &'static str>(()), |_| ())
        .unwrap();
    let ApplyOutcome::LocallyApplied { receipt, .. } = applied else {
        panic!("fresh command must apply");
    };
    assert_eq!(
        store.preflight_command(key(29), b"four").unwrap(),
        Some(receipt)
    );
    assert!(matches!(
        store.preflight_command(key(29), b"else"),
        Err(StoreError::ConflictingCommand(conflict)) if conflict == key(29)
    ));
    assert!(matches!(
        store.preflight_command(key(30), b"new"),
        Err(StoreError::CommandCountExhausted { maximum: 1 })
    ));
}

#[test]
fn exclusive_root_and_pinned_limits_reject_ambiguous_owners_or_reinterpretation() {
    let directory = TestDirectory::new("lock-limits");
    let first = FederationStateStore::create(directory.path(), limits()).unwrap();
    assert!(matches!(
        FederationStateStore::open_existing(directory.path(), limits()),
        Err(StoreError::AlreadyOpen(_))
    ));
    drop(first);

    let mut changed = limits();
    changed.max_command_bytes += 1;
    assert!(matches!(
        FederationStateStore::open_existing(directory.path(), changed),
        Err(StoreError::LimitsMismatch)
    ));
}

#[test]
fn command_count_per_command_and_total_byte_bounds_fail_without_mutation() {
    let directory = TestDirectory::new("bounds");
    let bounded = StoreLimits {
        max_command_bytes: 4,
        max_commands: 2,
        max_total_command_bytes: 5,
    };
    let mut store = FederationStateStore::create(directory.path(), bounded).unwrap();

    assert!(matches!(
        store.apply(key(30), b"12345", |_| Ok::<_, &'static str>(())),
        Err(ApplyError::Store(StoreError::CommandTooLarge {
            length: 5,
            maximum: 4
        }))
    ));
    assert_eq!(store.generation(), 0);

    store
        .apply(key(31), b"123", |_| Ok::<_, &'static str>(()))
        .unwrap();
    store
        .apply(key(32), b"45", |_| Ok::<_, &'static str>(()))
        .unwrap();
    assert_eq!(store.generation(), 4);
    assert!(matches!(
        store.apply(key(33), b"x", |_| Ok::<_, &'static str>(())),
        Err(ApplyError::Store(StoreError::CommandCountExhausted {
            maximum: 2
        }))
    ));
    assert_eq!(store.generation(), 4);

    let other_directory = TestDirectory::new("total-bound");
    let total_bounded = StoreLimits {
        max_command_bytes: 4,
        max_commands: 3,
        max_total_command_bytes: 5,
    };
    let mut store = FederationStateStore::create(other_directory.path(), total_bounded).unwrap();
    store
        .apply(key(34), b"1234", |_| Ok::<_, &'static str>(()))
        .unwrap();
    assert!(matches!(
        store.apply(key(35), b"xx", |_| Ok::<_, &'static str>(())),
        Err(ApplyError::Store(StoreError::TotalCommandBytesExceeded {
            maximum: 5
        }))
    ));
    assert_eq!(store.generation(), 2);
    assert_eq!(store.snapshot().commands.len(), 1);
}

#[test]
fn torn_final_frame_is_truncated_without_losing_complete_commands() {
    let directory = TestDirectory::new("torn-tail");
    let mut store = FederationStateStore::create(directory.path(), limits()).unwrap();
    store
        .apply(key(40), b"survives", |_| Ok::<_, &'static str>(()))
        .unwrap();
    drop(store);
    let complete_length = fs::metadata(directory.journal()).unwrap().len();

    let mut journal = OpenOptions::new()
        .append(true)
        .open(directory.journal())
        .unwrap();
    journal.write_all(b"WOBFST0").unwrap();
    journal.sync_all().unwrap();
    drop(journal);

    let mut reopened = FederationStateStore::open_existing(directory.path(), limits()).unwrap();
    assert_eq!(
        fs::metadata(directory.journal()).unwrap().len(),
        complete_length
    );
    assert!(reopened.command(key(40)).is_some());
    let report = reopened.replay_all(|_| Ok::<_, &'static str>(())).unwrap();
    assert_eq!(report.previously_applied_replayed, 1);
}

#[test]
fn partial_header_length_is_checked_before_any_complement_byte_arrives() {
    for complement_bytes in 0..8 {
        for payload_length in [1_u64, u64::MAX] {
            let directory = TestDirectory::new("partial-length");
            drop(FederationStateStore::create(directory.path(), limits()).unwrap());
            let original = fs::read(directory.journal()).unwrap();
            let mut candidate = original.clone();
            candidate.extend_from_slice(FRAME_MAGIC);
            candidate.extend_from_slice(&payload_length.to_le_bytes());
            candidate.extend_from_slice(&(!payload_length).to_le_bytes()[..complement_bytes]);
            overwrite_journal(&directory.journal(), &candidate);
            let result = FederationStateStore::open_existing(directory.path(), limits());
            if payload_length == u64::MAX {
                assert!(matches!(result, Err(StoreError::CorruptJournal(_))));
                assert_eq!(fs::read(directory.journal()).unwrap(), candidate);
            } else {
                let _recovered = result.expect("bounded partial header recovers");
                assert_eq!(fs::read(directory.journal()).unwrap(), original);
            }
        }
    }
}

#[test]
fn every_final_applied_record_cut_preserves_and_recovers_the_durable_intent() {
    let directory = TestDirectory::new("every-final-cut");
    let mut store = FederationStateStore::create(directory.path(), limits()).unwrap();
    store
        .apply(key(42), b"retained-intent", |_| Ok::<_, &'static str>(()))
        .unwrap();
    drop(store);
    let (bytes, frames) = journal_frames(&directory.journal());
    assert_eq!(frames.len(), 3, "initializer, intent, applied record");
    let final_start = frames[2].start;
    for cut in final_start..=bytes.len() {
        overwrite_journal(&directory.journal(), &bytes[..cut]);
        let mut reopened = FederationStateStore::open_existing(directory.path(), limits())
            .unwrap_or_else(|error| panic!("cut {cut}: {error}"));
        let complete = cut == bytes.len();
        assert_eq!(
            fs::read(directory.journal()).unwrap(),
            bytes[..if complete { bytes.len() } else { final_start }],
            "only the incomplete final frame may be discarded at cut {cut}"
        );
        let mut seen = Vec::new();
        let report = reopened
            .replay_all(|command| {
                seen.push((command.key(), command.status()));
                Ok::<_, &'static str>(())
            })
            .unwrap();
        assert_eq!(seen.len(), 1, "cut {cut}");
        assert_eq!(seen[0].0, key(42));
        assert_eq!(report.pending_recovered, u32::from(!complete));
        assert_eq!(report.previously_applied_replayed, u32::from(complete));
        if !complete {
            assert_eq!(seen[0].1, CommandStatus::PendingApplication);
        }
        drop(reopened);
        let mut recovered =
            FederationStateStore::open_existing(directory.path(), limits()).unwrap();
        let report = recovered.replay_all(|_| Ok::<_, &'static str>(())).unwrap();
        assert_eq!(report.previously_applied_replayed, 1);
        assert_eq!(report.pending_recovered, 0);
    }
}

#[test]
fn upward_length_corruption_on_last_intent_is_not_treated_as_a_torn_tail() {
    let directory = TestDirectory::new("last-intent-length-corruption");
    let mut store = FederationStateStore::create(directory.path(), limits()).unwrap();
    let crash = catch_unwind(AssertUnwindSafe(|| {
        let _: Result<ApplyOutcome<()>, ApplyError<&'static str>> =
            store.apply(key(41), b"durable-one-use-intent", |_| {
                panic!("leave the final intent pending")
            });
    }));
    assert!(crash.is_err());
    drop(store);

    let (mut bytes, frames) = journal_frames(&directory.journal());
    assert_eq!(frames.len(), 2, "initializer plus the pending intent");
    let intent = *frames.last().unwrap();
    let length_start = intent.start + 8;
    let corrupted_length = u64::try_from(intent.payload_length).unwrap() + 1;
    bytes[length_start..length_start + 8].copy_from_slice(&corrupted_length.to_le_bytes());
    // Deliberately leave the independently encoded complement unchanged.
    overwrite_journal(&directory.journal(), &bytes);

    assert!(matches!(
        FederationStateStore::open_existing(directory.path(), limits()),
        Err(StoreError::CorruptJournal(_))
    ));
    assert_eq!(
        fs::read(directory.journal()).unwrap(),
        bytes,
        "failed recovery must not truncate the durable one-use intent"
    );
}

#[test]
fn complete_checksum_corruption_in_a_non_final_frame_fails_closed() {
    let directory = TestDirectory::new("non-final-corruption");
    let mut store = FederationStateStore::create(directory.path(), limits()).unwrap();
    store
        .apply(key(50), b"first", |_| Ok::<_, &'static str>(()))
        .unwrap();
    store
        .apply(key(51), b"second", |_| Ok::<_, &'static str>(()))
        .unwrap();
    drop(store);

    let (mut bytes, frames) = journal_frames(&directory.journal());
    assert_eq!(frames.len(), 5);
    bytes[frames[1].checksum_start] ^= 0xff;
    overwrite_journal(&directory.journal(), &bytes);
    assert!(matches!(
        FederationStateStore::open_existing(directory.path(), limits()),
        Err(StoreError::CorruptJournal(_))
    ));
}

#[test]
fn checksum_valid_complete_semantic_corruption_fails_closed() {
    let directory = TestDirectory::new("semantic-corruption");
    let mut store = FederationStateStore::create(directory.path(), limits()).unwrap();
    store
        .apply(key(60), b"command", |_| Ok::<_, &'static str>(()))
        .unwrap();
    drop(store);

    let (mut bytes, frames) = journal_frames(&directory.journal());
    assert_eq!(frames.len(), 3);
    let applied = frames[2];
    assert_eq!(applied.payload_length, 51);
    let intent_generation_start = applied.checksum_start - 8;
    bytes[intent_generation_start..applied.checksum_start].copy_from_slice(&99_u64.to_le_bytes());
    let replacement_checksum = checksum(&bytes[applied.payload_start..applied.checksum_start]);
    bytes[applied.checksum_start..applied.checksum_start + 8]
        .copy_from_slice(&replacement_checksum.to_le_bytes());
    overwrite_journal(&directory.journal(), &bytes);

    assert!(matches!(
        FederationStateStore::open_existing(directory.path(), limits()),
        Err(StoreError::CorruptJournal(_))
    ));
}

#[test]
fn missing_empty_and_incomplete_initializers_never_reset_implicitly() {
    let missing = TestDirectory::new("missing-initializer");
    assert!(matches!(
        FederationStateStore::open_existing(missing.path(), limits()),
        Err(StoreError::MissingJournal(_))
    ));
    assert!(!missing.journal().exists());

    let empty = TestDirectory::new("empty-initializer");
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(empty.journal())
        .unwrap();
    assert!(matches!(
        FederationStateStore::open_existing(empty.path(), limits()),
        Err(StoreError::CorruptJournal(_))
    ));
    assert_eq!(fs::metadata(empty.journal()).unwrap().len(), 0);
    assert!(matches!(
        FederationStateStore::create(empty.path(), limits()),
        Err(StoreError::AlreadyInitialized(_))
    ));

    let directory = TestDirectory::new("torn-initializer");
    let journal_path = directory.journal();
    let mut journal = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&journal_path)
        .unwrap();
    journal.write_all(b"WOB").unwrap();
    journal.sync_all().unwrap();
    drop(journal);

    assert!(matches!(
        FederationStateStore::open_existing(directory.path(), limits()),
        Err(StoreError::CorruptJournal(_))
    ));
    assert_eq!(fs::read(&journal_path).unwrap(), b"WOB");
    assert!(matches!(
        FederationStateStore::create(directory.path(), limits()),
        Err(StoreError::AlreadyInitialized(_))
    ));

    let truncated_payload = TestDirectory::new("truncated-initializer-payload");
    let mut journal = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(truncated_payload.journal())
        .unwrap();
    journal.write_all(FRAME_MAGIC).unwrap();
    journal.write_all(&64_u64.to_le_bytes()).unwrap();
    journal.write_all(&(!64_u64).to_le_bytes()).unwrap();
    journal.write_all(b"partial").unwrap();
    journal.sync_all().unwrap();
    drop(journal);
    let truncated_before = fs::read(truncated_payload.journal()).unwrap();
    assert!(matches!(
        FederationStateStore::open_existing(truncated_payload.path(), limits()),
        Err(StoreError::CorruptJournal(_))
    ));
    assert_eq!(
        fs::read(truncated_payload.journal()).unwrap(),
        truncated_before
    );
}

#[test]
fn create_only_refuses_to_reset_a_complete_existing_store() {
    let directory = TestDirectory::new("create-only");
    let mut store = FederationStateStore::create(directory.path(), limits()).unwrap();
    store
        .apply(key(61), b"retained", |_| Ok::<_, &'static str>(()))
        .unwrap();
    let before = fs::read(directory.journal()).unwrap();
    assert!(matches!(
        FederationStateStore::create(directory.path(), limits()),
        Err(StoreError::AlreadyOpen(_))
    ));
    drop(store);
    assert!(matches!(
        FederationStateStore::create(directory.path(), limits()),
        Err(StoreError::AlreadyInitialized(_))
    ));
    assert_eq!(fs::read(directory.journal()).unwrap(), before);
    let reopened = FederationStateStore::open_existing(directory.path(), limits()).unwrap();
    assert!(reopened.command(key(61)).is_some());
}

#[test]
fn invalid_hard_limits_are_rejected_before_journal_use() {
    let directory = TestDirectory::new("invalid-limits");
    let mut invalid = limits();
    invalid.max_command_bytes = 0;
    assert!(matches!(
        FederationStateStore::create(directory.path(), invalid),
        Err(StoreError::InvalidLimits(_))
    ));
}

#[test]
fn direct_journal_read_does_not_deserialize_or_expose_application_secrets() {
    let directory = TestDirectory::new("opaque-command");
    let mut store = FederationStateStore::create(directory.path(), limits()).unwrap();
    let public_commitment_only = b"canonical/public-commitment/7";
    store
        .apply(key(70), public_commitment_only, |command| {
            assert_eq!(command.canonical_bytes(), public_commitment_only);
            Ok::<_, &'static str>(())
        })
        .unwrap();

    let mut journal = OpenOptions::new()
        .read(true)
        .open(directory.journal())
        .unwrap();
    journal.seek(SeekFrom::Start(0)).unwrap();
    let mut bytes = Vec::new();
    journal.read_to_end(&mut bytes).unwrap();
    assert!(
        bytes
            .windows(public_commitment_only.len())
            .any(|window| window == public_commitment_only),
        "the store preserves caller canonical bytes opaquely"
    );
}
