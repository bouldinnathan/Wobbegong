use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use wobbegong_resource_ledger::{
    BandwidthBps, ConcurrencySlots, Connections, CpuMillicores, DelegationId, GpuMilliDevices,
    InstallationLimits, Iops, LedgerError, LedgerRecoveryMode, LedgerRecoveryTip,
    LedgerRecoveryTipVerifier, LedgerStore, MAX_LEDGER_RECOVERY_TIP_EVIDENCE_BYTES,
    MAX_RECONCILIATION_BATCH, MilliWatts, ObservedAllocation, PacketsPerSecond, Processes,
    RamBytes, ReservationClass, ReservationRequest, ReservationStatus, ResourceKind,
    ResourceVector, StorageBytes, TimeWindow, VramBytes,
};

static NEXT_TEMP_DIRECTORY: AtomicU64 = AtomicU64::new(1);
const JOURNAL_NAME: &str = "installation-resource-ledger.journal";
const TIP_EVIDENCE: &[u8] = b"authenticated-resource-ledger-tip";

struct ExactTipVerifier;

impl LedgerRecoveryTipVerifier for ExactTipVerifier {
    fn verify_recovery_tip(
        &self,
        generation: u64,
        canonical_snapshot: &[u8],
        canonical_tip: &[u8],
        evidence: &[u8],
    ) -> bool {
        evidence == TIP_EVIDENCE
            && !canonical_snapshot.is_empty()
            && canonical_tip.ends_with(canonical_snapshot)
            && canonical_tip
                .windows(generation.to_be_bytes().len())
                .any(|window| window == generation.to_be_bytes())
    }
}

struct RejectTipVerifier;

impl LedgerRecoveryTipVerifier for RejectTipVerifier {
    fn verify_recovery_tip(
        &self,
        _generation: u64,
        _canonical_snapshot: &[u8],
        _canonical_tip: &[u8],
        _evidence: &[u8],
    ) -> bool {
        false
    }
}

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new(label: &str) -> Self {
        let sequence = NEXT_TEMP_DIRECTORY.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "wobbegong-resource-ledger-{label}-{}-{sequence}",
            std::process::id()
        ));
        fs::create_dir(&path).expect("create isolated test directory");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn journal_path(&self) -> PathBuf {
        self.0.join(JOURNAL_NAME)
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn limits() -> InstallationLimits {
    InstallationLimits {
        capacity: ResourceVector {
            storage: StorageBytes(1_000),
            ingress: BandwidthBps(100),
            egress: BandwidthBps(100),
            packet_rate: PacketsPerSecond(1_000),
            cpu: CpuMillicores(2_000),
            gpu: GpuMilliDevices(1_000),
            ram: RamBytes(10_000),
            vram: VramBytes(8_000),
            iops: Iops(100),
            power: MilliWatts(100_000),
            processes: Processes(10),
            connections: Connections(20),
            concurrency: ConcurrencySlots(10),
        },
        protected_headroom: ResourceVector {
            storage: StorageBytes(100),
            ingress: BandwidthBps(10),
            egress: BandwidthBps(20),
            packet_rate: PacketsPerSecond(100),
            cpu: CpuMillicores(500),
            gpu: GpuMilliDevices(0),
            ram: RamBytes(1_000),
            vram: VramBytes(1_000),
            iops: Iops(10),
            power: MilliWatts(10_000),
            processes: Processes(1),
            connections: Connections(2),
            concurrency: ConcurrencySlots(2),
        },
    }
}

fn window(start: u64, end: u64) -> TimeWindow {
    TimeWindow::new(start, end).expect("valid test window")
}

fn request(
    generation: u64,
    key: &str,
    class: ReservationClass,
    time: TimeWindow,
    resources: ResourceVector,
) -> ReservationRequest {
    ReservationRequest {
        expected_generation: generation,
        idempotency_key: key.into(),
        owner: format!("owner/{key}"),
        class,
        window: time,
        resources,
    }
}

fn overwrite_journal(path: &Path, bytes: &[u8]) {
    let mut journal = OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(path)
        .unwrap();
    journal.write_all(bytes).unwrap();
    journal.sync_all().unwrap();
}

/// Test setup representing a completed authoritative scan that found no
/// pre-existing host consumers. Production code must obtain this observation
/// from its host reconciler; merely opening the journal is never sufficient.
fn open_after_authoritative_empty_scan(
    directory: &TestDirectory,
    installation_limits: InstallationLimits,
) -> LedgerStore {
    let mut store = LedgerStore::create(directory.path(), installation_limits).unwrap();
    let initial = store.snapshot().unwrap();
    assert!(initial.reconciliation_required);
    store
        .reconcile_untracked(initial.generation, Vec::new())
        .unwrap();
    assert!(!store.snapshot().unwrap().reconciliation_required);
    store
}

#[test]
fn first_bootstrap_stays_closed_across_crash_until_authoritative_reconciliation() {
    let directory = TestDirectory::new("initial-reconciliation");
    let mut store = LedgerStore::create(directory.path(), limits()).unwrap();
    let initial = store.snapshot().unwrap();
    assert_eq!(initial.generation, 0);
    assert!(initial.reconciliation_required);
    assert!(matches!(
        store.reserve(request(
            initial.generation,
            "blocked-before-initial-scan",
            ReservationClass::Storage,
            window(0, 100),
            ResourceVector {
                storage: StorageBytes(1),
                ..ResourceVector::ZERO
            },
        )),
        Err(LedgerError::ReconciliationRequired)
    ));
    assert_eq!(store.snapshot().unwrap(), initial);

    // Simulate a crash before the first host scan. Reopening persists another
    // closed session marker; it must not infer an empty observation.
    drop(store);
    let mut reopened = LedgerStore::open_existing(directory.path(), limits()).unwrap();
    let closed = reopened.snapshot().unwrap();
    assert_eq!(closed.generation, 1);
    assert!(closed.reconciliation_required);

    let observed = ObservedAllocation {
        recovery_key: "pre-existing-volume".into(),
        owner: "local/reconciler".into(),
        class: ReservationClass::Recovered,
        window: window(0, 100),
        resources: ResourceVector {
            storage: StorageBytes(800),
            ..ResourceVector::ZERO
        },
    };
    reopened
        .reconcile_untracked(closed.generation, vec![observed])
        .unwrap();
    let reconciled = reopened.snapshot().unwrap();
    assert_eq!(reconciled.generation, 2);
    assert!(!reconciled.reconciliation_required);
    assert_eq!(reconciled.reservations.len(), 1);
    assert_eq!(
        reopened.available(window(0, 100)).unwrap().storage,
        StorageBytes(100)
    );
    reopened.shutdown_clean().unwrap();
}

#[test]
fn all_roles_share_one_root_and_preserve_headroom() {
    let directory = TestDirectory::new("shared-root");
    let mut store = open_after_authoritative_empty_scan(&directory, limits());
    let storage = ResourceVector {
        storage: StorageBytes(600),
        egress: BandwidthBps(10),
        cpu: CpuMillicores(200),
        ..ResourceVector::ZERO
    };
    store
        .reserve(request(
            1,
            "storage",
            ReservationClass::Storage,
            window(10, 20),
            storage,
        ))
        .unwrap();

    let relay = ResourceVector {
        egress: BandwidthBps(60),
        connections: Connections(4),
        ..ResourceVector::ZERO
    };
    store
        .reserve(request(
            2,
            "relay",
            ReservationClass::Bandwidth,
            window(10, 20),
            relay,
        ))
        .unwrap();

    let compute = ResourceVector {
        egress: BandwidthBps(11),
        cpu: CpuMillicores(300),
        ..ResourceVector::ZERO
    };
    let error = store
        .reserve(request(
            3,
            "compute",
            ReservationClass::CpuCompute,
            window(10, 20),
            compute,
        ))
        .unwrap_err();
    match error {
        LedgerError::CapacityExceeded(violation) => {
            assert_eq!(violation.resource, ResourceKind::EgressBps);
            assert_eq!(violation.already_reserved, 70);
            assert_eq!(violation.requested, 11);
            assert_eq!(violation.protected_headroom, 20);
            assert_eq!(violation.capacity, 100);
        }
        other => panic!("unexpected error: {other}"),
    }

    let available = store.available(window(10, 20)).unwrap();
    assert_eq!(available.storage, StorageBytes(300));
    assert_eq!(available.egress, BandwidthBps(10));
    assert_eq!(store.snapshot().unwrap().generation, 3);
    store.shutdown_clean().unwrap();
}

#[test]
fn half_open_windows_reuse_capacity_without_summing_disjoint_claims() {
    let directory = TestDirectory::new("windows");
    let mut test_limits = limits();
    test_limits.capacity.cpu = CpuMillicores(1_000);
    test_limits.protected_headroom.cpu = CpuMillicores(100);
    let mut store = open_after_authoritative_empty_scan(&directory, test_limits);
    let half = ResourceVector {
        cpu: CpuMillicores(500),
        ..ResourceVector::ZERO
    };
    store
        .reserve(request(
            1,
            "early",
            ReservationClass::CpuCompute,
            window(0, 5),
            half,
        ))
        .unwrap();
    store
        .reserve(request(
            2,
            "late",
            ReservationClass::CpuCompute,
            window(5, 10),
            half,
        ))
        .unwrap();

    // The two 500-millicore claims do not overlap. A 400-millicore claim
    // spanning both fits at every point despite their combined total being 1,000.
    let spanning = ResourceVector {
        cpu: CpuMillicores(400),
        ..ResourceVector::ZERO
    };
    store
        .reserve(request(
            3,
            "spanning",
            ReservationClass::Verification,
            window(0, 10),
            spanning,
        ))
        .unwrap();

    let one_more = ResourceVector {
        cpu: CpuMillicores(1),
        ..ResourceVector::ZERO
    };
    assert!(matches!(
        store.reserve(request(
            4,
            "over",
            ReservationClass::CpuCompute,
            window(4, 6),
            one_more,
        )),
        Err(LedgerError::CapacityExceeded(_))
    ));
    store.shutdown_clean().unwrap();
}

#[test]
fn packet_rate_and_concurrency_are_independent_shared_constraints() {
    let directory = TestDirectory::new("packet-concurrency");
    let mut store = open_after_authoritative_empty_scan(&directory, limits());
    store
        .reserve(request(
            1,
            "relay-packets",
            ReservationClass::Bandwidth,
            window(0, 10),
            ResourceVector {
                packet_rate: PacketsPerSecond(700),
                concurrency: ConcurrencySlots(3),
                ..ResourceVector::ZERO
            },
        ))
        .unwrap();

    let packet_error = store
        .reserve(request(
            2,
            "too-many-packets",
            ReservationClass::Media,
            window(0, 10),
            ResourceVector {
                packet_rate: PacketsPerSecond(201),
                ..ResourceVector::ZERO
            },
        ))
        .unwrap_err();
    assert!(matches!(
        packet_error,
        LedgerError::CapacityExceeded(ref violation)
            if violation.resource == ResourceKind::PacketsPerSecond
    ));

    let concurrency_error = store
        .reserve(request(
            2,
            "too-much-work",
            ReservationClass::Verification,
            window(0, 10),
            ResourceVector {
                packet_rate: PacketsPerSecond(100),
                concurrency: ConcurrencySlots(6),
                ..ResourceVector::ZERO
            },
        ))
        .unwrap_err();
    assert!(matches!(
        concurrency_error,
        LedgerError::CapacityExceeded(ref violation)
            if violation.resource == ResourceKind::ConcurrencySlots
    ));
    store.shutdown_clean().unwrap();
}

#[test]
fn idempotency_generation_cas_and_release_are_monotonic() {
    let directory = TestDirectory::new("idempotency");
    let mut store = open_after_authoritative_empty_scan(&directory, limits());
    let resources = ResourceVector {
        gpu: GpuMilliDevices(500),
        vram: VramBytes(2_000),
        ..ResourceVector::ZERO
    };
    let original_request = request(
        1,
        "gpu-job",
        ReservationClass::GpuCompute,
        window(1, 9),
        resources,
    );
    let first = store.reserve(original_request.clone()).unwrap();
    assert_eq!(store.snapshot().unwrap().generation, 2);

    // Exact retry succeeds even with its original generation and writes no frame.
    let tip_before_retry = store.recovery_tip().unwrap();
    let retry = store.reserve(original_request).unwrap();
    assert_eq!(retry.id, first.id);
    assert_eq!(store.snapshot().unwrap().generation, 2);
    assert_eq!(store.recovery_tip().unwrap(), tip_before_retry);

    let mut conflict = request(
        2,
        "gpu-job",
        ReservationClass::GpuCompute,
        window(1, 9),
        resources,
    );
    conflict.resources.gpu = GpuMilliDevices(600);
    assert!(matches!(
        store.reserve(conflict),
        Err(LedgerError::IdempotencyConflict(_))
    ));
    assert!(matches!(
        store.reserve(request(
            0,
            "stale",
            ReservationClass::GpuCompute,
            window(1, 9),
            resources,
        )),
        Err(LedgerError::StaleGeneration {
            expected: 0,
            actual: 2
        })
    ));

    let released = store.release(first.id, 2).unwrap();
    assert_eq!(released.status, ReservationStatus::Released);
    assert_eq!(released.terminal_generation, Some(3));
    let repeated = store.release(first.id, 2).unwrap();
    assert_eq!(repeated, released);
    assert_eq!(store.snapshot().unwrap().generation, 3);
    assert_eq!(
        store.available(window(1, 9)).unwrap().gpu,
        GpuMilliDevices(1_000)
    );
    store.shutdown_clean().unwrap();

    // Idempotent reserve/release retries did not append duplicate generations.
    let mut reopened = LedgerStore::open_existing(directory.path(), limits()).unwrap();
    let generation = reopened.snapshot().unwrap().generation;
    reopened
        .reconcile_untracked(generation, Vec::new())
        .unwrap();
    assert_eq!(
        reopened
            .snapshot()
            .unwrap()
            .reservations
            .get(&first.id)
            .unwrap()
            .status,
        ReservationStatus::Released
    );
    reopened.shutdown_clean().unwrap();
}

#[test]
fn delegated_projection_cannot_be_released_or_rebooked_and_survives_restart() {
    let directory = TestDirectory::new("delegated-lifecycle");
    let mut store = open_after_authoritative_empty_scan(&directory, limits());
    let resources = ResourceVector {
        cpu: CpuMillicores(1_500),
        ..ResourceVector::ZERO
    };
    let reservation = store
        .reserve(request(
            1,
            "delegated-cpu",
            ReservationClass::CpuCompute,
            window(10, 20),
            resources,
        ))
        .unwrap();
    let commitment = DelegationId::new([7; 32]).unwrap();
    let delegated = store.delegate(reservation.id, 2, commitment).unwrap();
    assert_eq!(delegated.status, ReservationStatus::Delegated);
    assert_eq!(delegated.delegation_id, Some(commitment));
    assert_eq!(delegated.delegation_claim_generation, Some(2));

    // Exact stale-generation retry returns the retained delegation, whereas a
    // different canonical projection commitment is a conflict.
    assert_eq!(
        store.delegate(reservation.id, 2, commitment).unwrap(),
        delegated
    );
    let conflicting = DelegationId::new([8; 32]).unwrap();
    assert!(matches!(
        store.delegate(reservation.id, 3, conflicting),
        Err(LedgerError::DelegationConflict(id)) if id == reservation.id
    ));
    assert!(matches!(
        store.release(reservation.id, 3),
        Err(LedgerError::ReservationDelegated(id)) if id == reservation.id
    ));
    assert!(matches!(
        store.reserve(request(
            3,
            "overlap-after-delegation",
            ReservationClass::CpuCompute,
            window(10, 20),
            resources,
        )),
        Err(LedgerError::CapacityExceeded(_))
    ));
    let snapshot = store.snapshot().unwrap();
    assert_eq!(snapshot.generation, 3);
    assert_eq!(
        snapshot
            .reservations
            .get(&reservation.id)
            .unwrap()
            .delegation_claim_generation,
        Some(2)
    );
    drop(store);

    let mut reopened = LedgerStore::open_existing(directory.path(), limits()).unwrap();
    let restart = reopened.snapshot().unwrap();
    assert!(restart.reconciliation_required);
    assert_eq!(
        restart.reservations.get(&reservation.id).unwrap().status,
        ReservationStatus::Delegated
    );
    assert!(matches!(
        reopened.release(reservation.id, restart.generation),
        Err(LedgerError::ReservationDelegated(id)) if id == reservation.id
    ));
    reopened
        .reconcile_untracked(restart.generation, Vec::new())
        .unwrap();
    let reconciled = reopened.snapshot().unwrap();
    let retained = reconciled.reservations.get(&reservation.id).unwrap();
    assert_eq!(retained.status, ReservationStatus::Delegated);
    assert_eq!(retained.delegation_id, Some(commitment));
    assert_eq!(retained.delegation_claim_generation, Some(2));
    assert_eq!(
        reopened.delegate(reservation.id, 2, commitment).unwrap(),
        retained.clone()
    );
}

#[test]
fn every_restart_reconciles_host_state_and_keeps_durable_reservations() {
    let directory = TestDirectory::new("clean-restart");
    let mut store = open_after_authoritative_empty_scan(&directory, limits());
    let reservation = store
        .reserve(request(
            1,
            "durable",
            ReservationClass::HardCapacity,
            window(100, 200),
            ResourceVector {
                storage: StorageBytes(200),
                cpu: CpuMillicores(100),
                ..ResourceVector::ZERO
            },
        ))
        .unwrap();
    store.shutdown_clean().unwrap();

    let mut store = LedgerStore::open_existing(directory.path(), limits()).unwrap();
    let snapshot = store.snapshot().unwrap();
    assert!(snapshot.reconciliation_required);
    assert_eq!(
        snapshot.reservations.get(&reservation.id).unwrap().status,
        ReservationStatus::Active
    );
    store
        .reconcile_untracked(snapshot.generation, Vec::new())
        .unwrap();
    assert!(!store.snapshot().unwrap().reconciliation_required);
    store.shutdown_clean().unwrap();
}

#[test]
fn recovered_allocations_survive_clean_and_dirty_restarts_without_duplicate_charge() {
    let directory = TestDirectory::new("recovered-restart");
    let mut store = LedgerStore::create(directory.path(), limits()).unwrap();
    let observed = ObservedAllocation {
        recovery_key: "retained-observed-consumer".into(),
        owner: "local/reconciler".into(),
        class: ReservationClass::Recovered,
        window: window(0, 100),
        resources: ResourceVector {
            storage: StorageBytes(300),
            ..ResourceVector::ZERO
        },
    };
    let generation = store.snapshot().unwrap().generation;
    let original = store
        .reconcile_untracked(generation, vec![observed.clone()])
        .unwrap();
    assert_eq!(original.len(), 1);
    let available = store.available(window(0, 100)).unwrap();
    store.shutdown_clean().unwrap();

    for _ in 0..2 {
        let mut reopened = LedgerStore::open_existing(directory.path(), limits()).unwrap();
        let snapshot = reopened.snapshot().unwrap();
        assert!(snapshot.reconciliation_required);
        assert_eq!(snapshot.reservations.len(), 1);
        assert_eq!(
            snapshot.reservations.get(&original[0].id),
            Some(&original[0])
        );
        let retained = reopened
            .reconcile_untracked(snapshot.generation, vec![observed.clone()])
            .unwrap();
        assert_eq!(retained, original);
        assert_eq!(reopened.snapshot().unwrap().reservations.len(), 1);
        assert_eq!(reopened.available(window(0, 100)).unwrap(), available);
        drop(reopened); // The second iteration recovers an unclean stop.
    }
}

#[test]
fn dirty_restart_fails_closed_until_observed_work_is_reconciled() {
    let directory = TestDirectory::new("dirty-restart");
    let mut store = open_after_authoritative_empty_scan(&directory, limits());
    store
        .reserve(request(
            1,
            "before-crash",
            ReservationClass::Storage,
            window(0, 100),
            ResourceVector {
                storage: StorageBytes(400),
                ..ResourceVector::ZERO
            },
        ))
        .unwrap();
    drop(store); // Deliberately omit shutdown_clean.

    let mut recovered = LedgerStore::open_existing(directory.path(), limits()).unwrap();
    let recovery_generation = recovered.snapshot().unwrap().generation;
    assert!(recovered.snapshot().unwrap().reconciliation_required);
    assert!(matches!(
        recovered.reserve(request(
            recovery_generation,
            "blocked",
            ReservationClass::Storage,
            window(0, 100),
            ResourceVector {
                storage: StorageBytes(1),
                ..ResourceVector::ZERO
            },
        )),
        Err(LedgerError::ReconciliationRequired)
    ));

    let observed = ObservedAllocation {
        recovery_key: "orphan-process-7".into(),
        owner: "local/reconciler".into(),
        class: ReservationClass::Recovered,
        window: window(0, 100),
        resources: ResourceVector {
            storage: StorageBytes(300),
            cpu: CpuMillicores(100),
            ..ResourceVector::ZERO
        },
    };
    let claims = recovered
        .reconcile_untracked(recovery_generation, vec![observed])
        .unwrap();
    assert_eq!(claims.len(), 1);
    assert!(!recovered.snapshot().unwrap().reconciliation_required);
    assert_eq!(
        recovered.available(window(0, 100)).unwrap().storage,
        StorageBytes(200)
    );
    recovered.shutdown_clean().unwrap();
}

#[test]
fn failed_reconciliation_is_atomic_and_keeps_admission_closed() {
    let directory = TestDirectory::new("reconcile-over-capacity");
    let mut store = open_after_authoritative_empty_scan(&directory, limits());
    store
        .reserve(request(
            1,
            "large",
            ReservationClass::Storage,
            window(0, 100),
            ResourceVector {
                storage: StorageBytes(800),
                ..ResourceVector::ZERO
            },
        ))
        .unwrap();
    drop(store);

    let mut recovered = LedgerStore::open_existing(directory.path(), limits()).unwrap();
    let generation = recovered.snapshot().unwrap().generation;
    let oversized_recovery_key = ObservedAllocation {
        recovery_key: "x".repeat(504),
        owner: "local/reconciler".into(),
        class: ReservationClass::Recovered,
        window: window(0, 100),
        resources: ResourceVector {
            storage: StorageBytes(1),
            ..ResourceVector::ZERO
        },
    };
    assert!(matches!(
        recovered.reconcile_untracked(generation, vec![oversized_recovery_key]),
        Err(LedgerError::InvalidLabel {
            label: "recovery idempotency key"
        })
    ));
    assert_eq!(recovered.snapshot().unwrap().generation, generation);

    let observed = ObservedAllocation {
        recovery_key: "too-large".into(),
        owner: "local/reconciler".into(),
        class: ReservationClass::Recovered,
        window: window(0, 100),
        resources: ResourceVector {
            storage: StorageBytes(101),
            ..ResourceVector::ZERO
        },
    };
    assert!(matches!(
        recovered.reconcile_untracked(generation, vec![observed]),
        Err(LedgerError::CapacityExceeded(_))
    ));
    let snapshot = recovered.snapshot().unwrap();
    assert_eq!(snapshot.generation, generation);
    assert!(snapshot.reconciliation_required);
    assert_eq!(snapshot.reservations.len(), 1);

    // A known-stale reservation may be released while admission is closed.
    let id = *snapshot.reservations.keys().next().unwrap();
    recovered.release(id, generation).unwrap();
    let generation = recovered.snapshot().unwrap().generation;
    recovered
        .reconcile_untracked(generation, Vec::new())
        .unwrap();
    recovered.shutdown_clean().unwrap();
}

#[test]
fn oversized_reconciliation_is_rejected_atomically() {
    let directory = TestDirectory::new("bounded-reconciliation");
    let mut store = open_after_authoritative_empty_scan(&directory, limits());
    store
        .reserve(request(
            1,
            "before-restart",
            ReservationClass::Storage,
            window(0, 100),
            ResourceVector {
                storage: StorageBytes(1),
                ..ResourceVector::ZERO
            },
        ))
        .unwrap();
    drop(store);

    let mut recovered = LedgerStore::open_existing(directory.path(), limits()).unwrap();
    let before = recovered.snapshot().unwrap();
    assert!(before.reconciliation_required);
    let observation = ObservedAllocation {
        recovery_key: "same-bounded-observation".into(),
        owner: "local/reconciler".into(),
        class: ReservationClass::Recovered,
        window: window(0, 100),
        resources: ResourceVector {
            storage: StorageBytes(1),
            ..ResourceVector::ZERO
        },
    };
    let observed = vec![observation; MAX_RECONCILIATION_BATCH + 1];

    assert!(matches!(
        recovered.reconcile_untracked(before.generation, observed),
        Err(LedgerError::ReconciliationBatchTooLarge { actual, maximum })
            if actual == MAX_RECONCILIATION_BATCH + 1
                && maximum == MAX_RECONCILIATION_BATCH
    ));
    assert_eq!(recovered.snapshot().unwrap(), before);
}

#[test]
fn a_torn_final_frame_is_discarded_but_complete_state_survives() {
    let directory = TestDirectory::new("torn-frame");
    let mut store = open_after_authoritative_empty_scan(&directory, limits());
    let reservation = store
        .reserve(request(
            1,
            "survives",
            ReservationClass::Bandwidth,
            window(0, 10),
            ResourceVector {
                egress: BandwidthBps(50),
                ..ResourceVector::ZERO
            },
        ))
        .unwrap();
    store.shutdown_clean().unwrap();

    let journal_path = directory
        .path()
        .join("installation-resource-ledger.journal");
    let mut journal = OpenOptions::new().append(true).open(journal_path).unwrap();
    let torn_payload_length = 5_u64;
    journal.write_all(b"WOBRES02").unwrap();
    journal
        .write_all(&torn_payload_length.to_le_bytes())
        .unwrap();
    journal
        .write_all(&(!torn_payload_length).to_le_bytes())
        .unwrap();
    journal.write_all(b"to").unwrap();
    journal.sync_all().unwrap();
    drop(journal);

    let store = LedgerStore::open_existing(directory.path(), limits()).unwrap();
    assert!(
        store
            .snapshot()
            .unwrap()
            .reservations
            .contains_key(&reservation.id)
    );
    assert!(store.snapshot().unwrap().reconciliation_required);
    let mut store = store;
    let generation = store.snapshot().unwrap().generation;
    store.reconcile_untracked(generation, Vec::new()).unwrap();
    store.shutdown_clean().unwrap();
}

#[test]
fn only_one_process_root_can_own_the_directory() {
    let directory = TestDirectory::new("exclusive-lock");
    let first = LedgerStore::create(directory.path(), limits()).unwrap();
    assert!(matches!(
        LedgerStore::open_existing(directory.path(), limits()),
        Err(LedgerError::AlreadyOpen(_))
    ));
    first.shutdown_clean().unwrap();
}

#[test]
fn every_real_mutation_tail_cut_recovers_only_the_complete_predecessor() {
    let directory = TestDirectory::new("mutation-tail-cuts");
    let path = directory.journal_path();
    let mut store = LedgerStore::create(directory.path(), limits()).unwrap();
    let mut records = Vec::new();
    let mut before = fs::read(&path).unwrap();
    let mut capture = |label| {
        let after = fs::read(&path).unwrap();
        assert!(after.starts_with(&before));
        assert!(after.len() > before.len());
        records.push((label, before.clone(), after.clone()));
        before = after;
    };
    store
        .reconcile_untracked(
            0,
            vec![ObservedAllocation {
                recovery_key: "observed-tail-consumer".into(),
                owner: "local/reconciler".into(),
                class: ReservationClass::Recovered,
                window: window(0, 100),
                resources: ResourceVector {
                    storage: StorageBytes(100),
                    ..ResourceVector::ZERO
                },
            }],
        )
        .unwrap();
    capture("reconciliation");
    let first = store
        .reserve(request(
            1,
            "tail-first",
            ReservationClass::Bandwidth,
            window(0, 100),
            ResourceVector {
                egress: BandwidthBps(20),
                ..ResourceVector::ZERO
            },
        ))
        .unwrap();
    capture("reserve");
    store.release(first.id, 2).unwrap();
    capture("release");
    let second = store
        .reserve(request(
            3,
            "tail-second",
            ReservationClass::Bandwidth,
            window(0, 100),
            ResourceVector {
                egress: BandwidthBps(20),
                ..ResourceVector::ZERO
            },
        ))
        .unwrap();
    capture("reserve-after-release");
    store
        .delegate(second.id, 4, DelegationId::new([42; 32]).unwrap())
        .unwrap();
    capture("delegate");
    store.shutdown_clean().unwrap();
    capture("clean-stop");
    let store = LedgerStore::open_existing(directory.path(), limits()).unwrap();
    capture("session-open");
    drop(store);

    for (label, predecessor, complete) in records {
        overwrite_journal(&path, &predecessor);
        let control = LedgerStore::open_existing(directory.path(), limits()).unwrap();
        let expected = control.recovery_tip().unwrap();
        assert!(control.snapshot().unwrap().reconciliation_required);
        drop(control);
        let control = LedgerStore::open_existing(directory.path(), limits()).unwrap();
        let expected_second = control.recovery_tip().unwrap();
        drop(control);

        for end in predecessor.len()..complete.len() {
            overwrite_journal(&path, &complete[..end]);
            let recovered = LedgerStore::open_existing(directory.path(), limits()).unwrap();
            assert_eq!(
                recovered.recovery_tip().unwrap(),
                expected,
                "{label}, cut {end}"
            );
            assert!(recovered.snapshot().unwrap().reconciliation_required);
            assert!(fs::read(&path).unwrap().starts_with(&predecessor));
            drop(recovered);
            let reopened = LedgerStore::open_existing(directory.path(), limits()).unwrap();
            assert_eq!(
                reopened.recovery_tip().unwrap(),
                expected_second,
                "{label}, second open {end}"
            );
        }

        assert_corrupted_successor_refuses(&directory, label, predecessor.len(), &complete);

        // A complete successor must survive rather than being discarded like a tear.
        overwrite_journal(&path, &complete);
        let recovered = LedgerStore::open_existing(directory.path(), limits()).unwrap();
        assert_ne!(recovered.recovery_tip().unwrap(), expected, "{label}");
        assert!(fs::read(&path).unwrap().starts_with(&complete));
    }
}

fn assert_corrupted_successor_refuses(
    directory: &TestDirectory,
    label: &str,
    predecessor_len: usize,
    complete: &[u8],
) {
    let path = directory.journal_path();
    // Corruption in a complete successor is never permission to roll back.
    for offset in predecessor_len..complete.len() {
        let mut corrupted = complete.to_vec();
        corrupted[offset] ^= 1;
        overwrite_journal(&path, &corrupted);
        assert!(
            matches!(
                LedgerStore::open_existing(directory.path(), limits()),
                Err(LedgerError::CorruptJournal(_))
            ),
            "{label}, corrupted byte {offset}"
        );
        assert_eq!(
            fs::read(&path).unwrap(),
            corrupted,
            "{label}, byte {offset}"
        );
    }
}

#[test]
fn persisted_limits_cannot_be_silently_reinterpreted() {
    let directory = TestDirectory::new("limits-mismatch");
    LedgerStore::create(directory.path(), limits())
        .unwrap()
        .shutdown_clean()
        .unwrap();
    let mut changed = limits();
    changed.capacity.cpu = CpuMillicores(3_000);
    assert!(matches!(
        LedgerStore::open_existing(directory.path(), changed),
        Err(LedgerError::LimitsMismatch)
    ));
}

#[test]
fn headroom_cannot_exceed_the_physical_capacity() {
    let directory = TestDirectory::new("invalid-headroom");
    let mut invalid = limits();
    invalid.protected_headroom.gpu = GpuMilliDevices(1_001);
    assert!(matches!(
        LedgerStore::create(directory.path(), invalid),
        Err(LedgerError::HeadroomExceedsCapacity(
            ResourceKind::GpuMilliDevices
        ))
    ));
}

#[test]
fn complete_frame_corruption_fails_closed_instead_of_rolling_back() {
    let directory = TestDirectory::new("corrupt-frame");
    LedgerStore::create(directory.path(), limits())
        .unwrap()
        .shutdown_clean()
        .unwrap();
    let journal_path = directory
        .path()
        .join("installation-resource-ledger.journal");
    let mut journal = OpenOptions::new()
        .read(true)
        .write(true)
        .open(journal_path)
        .unwrap();
    journal.seek(SeekFrom::End(-1)).unwrap();
    let mut byte = [0_u8; 1];
    journal.read_exact(&mut byte).unwrap();
    journal.seek(SeekFrom::End(-1)).unwrap();
    journal.write_all(&[byte[0] ^ 0xff]).unwrap();
    journal.sync_all().unwrap();
    drop(journal);

    assert!(matches!(
        LedgerStore::open_existing(directory.path(), limits()),
        Err(LedgerError::CorruptJournal(_))
    ));
}

#[test]
fn create_and_open_existing_never_reset_missing_or_existing_state() {
    let missing = TestDirectory::new("missing-existing");
    assert!(matches!(
        LedgerStore::open_existing(missing.path(), limits()),
        Err(LedgerError::MissingJournal(path)) if path == missing.journal_path()
    ));
    assert!(!missing.journal_path().exists());

    let initialized = TestDirectory::new("create-only");
    let store = LedgerStore::create(initialized.path(), limits()).unwrap();
    let initial_tip = store.recovery_tip().unwrap();
    let initial_bytes = fs::read(initialized.journal_path()).unwrap();
    drop(store);

    assert!(matches!(
        LedgerStore::create(initialized.path(), limits()),
        Err(LedgerError::AlreadyInitialized(path)) if path == initialized.journal_path()
    ));
    assert_eq!(fs::read(initialized.journal_path()).unwrap(), initial_bytes);

    fs::remove_file(initialized.journal_path()).unwrap();
    assert!(matches!(
        LedgerStore::open_existing(initialized.path(), limits()),
        Err(LedgerError::MissingJournal(path)) if path == initialized.journal_path()
    ));
    assert!(!initialized.journal_path().exists());
    assert_eq!(initial_tip.generation(), 0);
}

#[test]
fn empty_or_incomplete_initialization_fails_closed_and_is_never_recreated() {
    let empty = TestDirectory::new("empty-initialization");
    File::create(empty.journal_path())
        .unwrap()
        .sync_all()
        .unwrap();
    assert!(matches!(
        LedgerStore::open_existing(empty.path(), limits()),
        Err(LedgerError::CorruptJournal(reason)) if reason.contains("empty")
    ));
    assert_eq!(fs::metadata(empty.journal_path()).unwrap().len(), 0);
    assert!(matches!(
        LedgerStore::create(empty.path(), limits()),
        Err(LedgerError::AlreadyInitialized(_))
    ));

    for (index, retained_bytes) in [1_u64, 8, 15, 21].into_iter().enumerate() {
        let directory = TestDirectory::new(&format!("torn-initialization-{index}"));
        let store = LedgerStore::create(directory.path(), limits()).unwrap();
        drop(store);
        let complete_length = fs::metadata(directory.journal_path()).unwrap().len();
        assert!(retained_bytes < complete_length);
        OpenOptions::new()
            .write(true)
            .open(directory.journal_path())
            .unwrap()
            .set_len(retained_bytes)
            .unwrap();

        assert!(matches!(
            LedgerStore::open_existing(directory.path(), limits()),
            Err(LedgerError::CorruptJournal(reason))
                if reason.contains("initialization")
        ));
        assert_eq!(
            fs::metadata(directory.journal_path()).unwrap().len(),
            retained_bytes
        );
        assert!(matches!(
            LedgerStore::create(directory.path(), limits()),
            Err(LedgerError::AlreadyInitialized(_))
        ));
    }
}

#[test]
fn exact_authenticated_tip_detects_complete_prefix_rollback() {
    let directory = TestDirectory::new("authenticated-rollback");
    let mut store = LedgerStore::create(directory.path(), limits()).unwrap();
    let genesis_length = fs::metadata(directory.journal_path()).unwrap().len();
    let genesis_tip = store.recovery_tip().unwrap();
    store
        .reconcile_untracked(genesis_tip.generation(), Vec::new())
        .unwrap();
    let latest_tip = store.recovery_tip().unwrap();
    assert!(latest_tip.generation() > genesis_tip.generation());
    drop(store);

    OpenOptions::new()
        .write(true)
        .open(directory.journal_path())
        .unwrap()
        .set_len(genesis_length)
        .unwrap();
    let rolled_back_bytes = fs::read(directory.journal_path()).unwrap();

    assert!(matches!(
        LedgerStore::open_verified(
            directory.path(),
            limits(),
            &latest_tip,
            TIP_EVIDENCE,
            &ExactTipVerifier,
        ),
        Err(LedgerError::RecoveryTipMismatch {
            expected_generation,
            recovered_generation,
        }) if expected_generation == latest_tip.generation()
            && recovered_generation == genesis_tip.generation()
    ));
    assert_eq!(
        fs::read(directory.journal_path()).unwrap(),
        rolled_back_bytes
    );

    let local = LedgerStore::open_existing(directory.path(), limits()).unwrap();
    assert_eq!(local.recovery_mode(), LedgerRecoveryMode::LocalUnanchored);
    assert!(local.snapshot().unwrap().reconciliation_required);
}

#[test]
fn verified_open_authenticates_exact_canonical_tip_and_bounds_evidence() {
    let directory = TestDirectory::new("verified-open");
    let store = LedgerStore::create(directory.path(), limits()).unwrap();
    let expected_tip = store.recovery_tip().unwrap();
    let canonical_tip = expected_tip.canonical_bytes();
    assert_eq!(
        LedgerRecoveryTip::from_canonical_bytes(&canonical_tip).unwrap(),
        expected_tip
    );
    drop(store);

    assert!(matches!(
        LedgerStore::open_verified(
            directory.path(),
            limits(),
            &expected_tip,
            b"",
            &ExactTipVerifier,
        ),
        Err(LedgerError::RecoveryTipEvidenceRequired)
    ));
    assert!(matches!(
        LedgerStore::open_verified(
            directory.path(),
            limits(),
            &expected_tip,
            &vec![0; MAX_LEDGER_RECOVERY_TIP_EVIDENCE_BYTES + 1],
            &ExactTipVerifier,
        ),
        Err(LedgerError::RecoveryTipEvidenceTooLarge)
    ));
    assert!(matches!(
        LedgerStore::open_verified(
            directory.path(),
            limits(),
            &expected_tip,
            TIP_EVIDENCE,
            &RejectTipVerifier,
        ),
        Err(LedgerError::RecoveryTipAuthenticationFailed)
    ));

    let store = LedgerStore::open_verified(
        directory.path(),
        limits(),
        &expected_tip,
        TIP_EVIDENCE,
        &ExactTipVerifier,
    )
    .unwrap();
    assert_eq!(
        store.recovery_mode(),
        LedgerRecoveryMode::ExternallyVerifiedTip
    );
    assert_eq!(
        store.recovery_tip().unwrap().generation(),
        expected_tip.generation() + 1
    );
    assert!(store.snapshot().unwrap().reconciliation_required);
}

#[test]
fn rejected_verified_open_does_not_repair_a_torn_tail() {
    let directory = TestDirectory::new("verified-torn-tail");
    let store = LedgerStore::create(directory.path(), limits()).unwrap();
    let expected_tip = store.recovery_tip().unwrap();
    drop(store);
    let mut journal = OpenOptions::new()
        .append(true)
        .open(directory.journal_path())
        .unwrap();
    journal.write_all(b"WOBR").unwrap();
    journal.sync_all().unwrap();
    drop(journal);
    let before = fs::read(directory.journal_path()).unwrap();

    assert!(matches!(
        LedgerStore::open_verified(
            directory.path(),
            limits(),
            &expected_tip,
            TIP_EVIDENCE,
            &RejectTipVerifier,
        ),
        Err(LedgerError::RecoveryTipAuthenticationFailed)
    ));
    assert_eq!(fs::read(directory.journal_path()).unwrap(), before);

    let recovered = LedgerStore::open_verified(
        directory.path(),
        limits(),
        &expected_tip,
        TIP_EVIDENCE,
        &ExactTipVerifier,
    )
    .unwrap();
    assert!(recovered.snapshot().unwrap().reconciliation_required);
}

#[test]
fn legacy_v1_journal_requires_an_explicit_offline_migration() {
    let directory = TestDirectory::new("legacy-v1-frame");
    let store = LedgerStore::create(directory.path(), limits()).unwrap();
    drop(store);
    let v2 = fs::read(directory.journal_path()).unwrap();
    assert_eq!(&v2[..8], b"WOBRES02");
    let payload_length =
        usize::try_from(u64::from_le_bytes(v2[8..16].try_into().unwrap())).unwrap();
    let payload_end = 24 + payload_length;
    let mut v1 = Vec::with_capacity(16 + payload_length + 8);
    v1.extend_from_slice(b"WOBRES01");
    v1.extend_from_slice(&(payload_length as u64).to_le_bytes());
    v1.extend_from_slice(&v2[24..payload_end]);
    v1.extend_from_slice(&v2[payload_end..payload_end + 8]);
    overwrite_journal(&directory.journal_path(), &v1);

    assert!(matches!(
        LedgerStore::open_existing(directory.path(), limits()),
        Err(LedgerError::UnsupportedJournalVersion(1))
    ));
    assert_eq!(fs::read(directory.journal_path()).unwrap(), v1);
    assert!(matches!(
        LedgerStore::create(directory.path(), limits()),
        Err(LedgerError::AlreadyInitialized(_))
    ));
}

#[test]
fn corrupted_protected_final_lengths_never_masquerade_as_torn_frames() {
    let directory = TestDirectory::new("protected-length-corruption");
    let store = LedgerStore::create(directory.path(), limits()).unwrap();
    drop(store);
    let valid_prefix = fs::read(directory.journal_path()).unwrap();

    let mut bad_complete_header = valid_prefix.clone();
    bad_complete_header.extend_from_slice(b"WOBRES02");
    bad_complete_header.extend_from_slice(&5_u64.to_le_bytes());
    bad_complete_header.extend_from_slice(&0_u64.to_le_bytes());
    overwrite_journal(&directory.journal_path(), &bad_complete_header);
    assert!(matches!(
        LedgerStore::open_existing(directory.path(), limits()),
        Err(LedgerError::CorruptJournal(reason))
            if reason.contains("invalid protected length")
    ));
    assert_eq!(
        fs::read(directory.journal_path()).unwrap(),
        bad_complete_header
    );

    let mut bad_partial_complement = valid_prefix.clone();
    let payload_length = 5_u64;
    bad_partial_complement.extend_from_slice(b"WOBRES02");
    bad_partial_complement.extend_from_slice(&payload_length.to_le_bytes());
    bad_partial_complement.push((!payload_length).to_le_bytes()[0] ^ 0x80);
    overwrite_journal(&directory.journal_path(), &bad_partial_complement);
    assert!(matches!(
        LedgerStore::open_existing(directory.path(), limits()),
        Err(LedgerError::CorruptJournal(reason))
            if reason.contains("incomplete protected length")
    ));
    assert_eq!(
        fs::read(directory.journal_path()).unwrap(),
        bad_partial_complement
    );

    let mut oversized_partial_length = valid_prefix.clone();
    oversized_partial_length.extend_from_slice(b"WOBRES02");
    oversized_partial_length.extend_from_slice(&(65_u64 * 1024 * 1024).to_le_bytes());
    overwrite_journal(&directory.journal_path(), &oversized_partial_length);
    assert!(matches!(
        LedgerStore::open_existing(directory.path(), limits()),
        Err(LedgerError::CorruptJournal(reason)) if reason.contains("size limit")
    ));
    assert_eq!(
        fs::read(directory.journal_path()).unwrap(),
        oversized_partial_length
    );
}

#[test]
fn invalid_short_final_magic_is_not_repaired() {
    let directory = TestDirectory::new("invalid-short-magic");
    let store = LedgerStore::create(directory.path(), limits()).unwrap();
    drop(store);
    let mut corrupted = fs::read(directory.journal_path()).unwrap();
    corrupted.extend_from_slice(b"WOBX");
    overwrite_journal(&directory.journal_path(), &corrupted);

    assert!(matches!(
        LedgerStore::open_existing(directory.path(), limits()),
        Err(LedgerError::CorruptJournal(reason))
            if reason.contains("incomplete frame magic")
    ));
    assert_eq!(fs::read(directory.journal_path()).unwrap(), corrupted);
}
