// Keep fail-closed compile-time policy assertions under Rust 1.91 Clippy.
#![allow(clippy::assertions_on_constants)]

use wobbegong_contributor_control::{
    CRYPTO_ECONOMIC_MORATORIUM_ACTIVE, ConsentAcknowledgements, ContributionMode,
    ContributionPolicy, ContributorController, ControlAction, ControlError,
    ECONOMIC_VALUE_AVAILABLE, EXTERNAL_JOB_INTAKE_AVAILABLE, ExplicitConsent,
    HARD_MAX_CPU_MILLICORES, HARD_MAX_DISK_BYTES, HARD_MAX_EGRESS_BYTES_PER_SECOND,
    HARD_MAX_MEMORY_BYTES, NETWORK_IO_AVAILABLE, ResourceDimension, ResourceLimits,
    WORKLOAD_EXECUTION_AVAILABLE, WORKLOAD_SAFETY_MORATORIUM_ACTIVE,
};

const MIB: u64 = 1_048_576;
const GIB: u64 = 1_073_741_824;

fn limits(cpu: u64, memory: u64, disk: u64, egress: u64) -> ResourceLimits {
    ResourceLimits::new(cpu, memory, disk, egress)
}

fn policy(generation: u64) -> ContributionPolicy {
    ContributionPolicy::new(
        generation,
        limits(8_000, 32 * GIB, 1_000 * GIB, 100 * MIB),
        limits(2_000, 8 * GIB, 100 * GIB, 20 * MIB),
        limits(4_000, 16 * GIB, 400 * GIB, 40 * MIB),
    )
    .unwrap()
}

fn consent(sequence: u64, policy_generation: u64) -> ExplicitConsent {
    ExplicitConsent::new(sequence, policy_generation, ConsentAcknowledgements::ALL).unwrap()
}

#[test]
fn safety_boundary_is_literal_in_every_lifecycle_mode() {
    const _: () = assert!(CRYPTO_ECONOMIC_MORATORIUM_ACTIVE);
    const _: () = assert!(WORKLOAD_SAFETY_MORATORIUM_ACTIVE);
    const _: () = assert!(!WORKLOAD_EXECUTION_AVAILABLE);
    const _: () = assert!(!EXTERNAL_JOB_INTAKE_AVAILABLE);
    const _: () = assert!(!NETWORK_IO_AVAILABLE);
    const _: () = assert!(!ECONOMIC_VALUE_AVAILABLE);

    let mut controller = ContributorController::new();
    let mut snapshots = vec![controller.snapshot()];
    snapshots.push(controller.activate(policy(1), consent(1, 1)).unwrap());
    snapshots.push(controller.pause().unwrap());
    snapshots.push(controller.resume().unwrap());
    snapshots.push(controller.begin_drain().unwrap());
    snapshots.push(controller.stop());

    for snapshot in snapshots {
        assert!(snapshot.workload_safety_moratorium_active());
        assert!(snapshot.crypto_economic_moratorium_active());
        assert!(!snapshot.workload_execution_available());
        assert!(!snapshot.external_job_intake_available());
        assert!(!snapshot.network_io_available());
        assert!(!snapshot.economic_value_available());
    }
}

#[test]
fn every_resource_dimension_has_a_hard_upper_bound() {
    for (dimension, observed) in [
        (
            ResourceDimension::CpuMillicores,
            limits(HARD_MAX_CPU_MILLICORES + 1, GIB, GIB, 1),
        ),
        (
            ResourceDimension::MemoryBytes,
            limits(1_000, HARD_MAX_MEMORY_BYTES + 1, GIB, 1),
        ),
        (
            ResourceDimension::DiskBytes,
            limits(1_000, GIB, HARD_MAX_DISK_BYTES + 1, 1),
        ),
        (
            ResourceDimension::EgressBytesPerSecond,
            limits(1_000, GIB, GIB, HARD_MAX_EGRESS_BYTES_PER_SECOND + 1),
        ),
    ] {
        assert!(matches!(
            ContributionPolicy::new(
                1,
                observed,
                limits(1, 1, 1, 1),
                limits(1, 1, 1, 1)
            ),
            Err(ControlError::HardLimitExceeded {
                dimension: failed,
                ..
            }) if failed == dimension
        ));
    }
}

#[test]
fn foreground_floor_cannot_be_borrowed_in_any_dimension() {
    let capacity = limits(8_000, 32 * GIB, 1_000 * GIB, 100 * MIB);
    let floor = limits(2_000, 8 * GIB, 100 * GIB, 20 * MIB);
    let valid = [4_000, 16 * GIB, 400 * GIB, 40 * MIB];

    for index in 0..4 {
        let mut attacked = valid;
        attacked[index] = match index {
            0 => 6_001,
            1 => 24 * GIB + 1,
            2 => 900 * GIB + 1,
            3 => 80 * MIB + 1,
            _ => unreachable!(),
        };
        let caps = limits(attacked[0], attacked[1], attacked[2], attacked[3]);
        assert!(matches!(
            ContributionPolicy::new(1, capacity, floor, caps),
            Err(ControlError::ContributionCapExceedsShareable { .. })
        ));
    }
}

#[test]
fn floor_greater_than_capacity_fails_before_activation() {
    assert!(matches!(
        ContributionPolicy::new(
            1,
            limits(1_000, GIB, GIB, 1_000),
            limits(1_001, 1, 1, 1),
            limits(1, 1, 1, 1),
        ),
        Err(ControlError::ProtectedFloorExceedsCapacity {
            dimension: ResourceDimension::CpuMillicores,
            ..
        })
    ));
}

#[test]
fn consent_cannot_be_replayed_after_stop_or_drain() {
    let mut controller = ContributorController::new();
    controller.activate(policy(1), consent(1, 1)).unwrap();
    let _ = controller.stop();
    assert_eq!(
        controller.activate(policy(1), consent(1, 1)),
        Err(ControlError::StaleConsent {
            last_accepted: 1,
            supplied: 1,
        })
    );

    controller.activate(policy(2), consent(2, 2)).unwrap();
    controller.begin_drain().unwrap();
    controller.complete_drain().unwrap();
    assert_eq!(
        controller.activate(policy(2), consent(2, 2)),
        Err(ControlError::StaleConsent {
            last_accepted: 2,
            supplied: 2,
        })
    );
}

#[test]
fn consent_cannot_authorize_an_unreviewed_policy_generation() {
    let mut controller = ContributorController::new();
    assert_eq!(
        controller.activate(policy(9), consent(1, 8)),
        Err(ControlError::ConsentPolicyMismatch {
            consent_policy_generation: 8,
            policy_generation: 9,
        })
    );
    assert_eq!(controller.snapshot().mode(), ContributionMode::Off);
    assert_eq!(controller.snapshot().generation(), 0);
}

#[test]
fn changed_policy_cannot_hide_inside_an_activation_retry() {
    let mut controller = ContributorController::new();
    controller.activate(policy(1), consent(1, 1)).unwrap();
    let changed = ContributionPolicy::new(
        1,
        limits(8_000, 32 * GIB, 1_000 * GIB, 100 * MIB),
        limits(2_000, 8 * GIB, 100 * GIB, 20 * MIB),
        limits(4_001, 16 * GIB, 400 * GIB, 40 * MIB),
    )
    .unwrap();
    let before = controller.snapshot();
    assert_eq!(
        controller.activate(changed, consent(1, 1)),
        Err(ControlError::TransitionNotAllowed {
            action: ControlAction::Activate,
            mode: ContributionMode::Active,
        })
    );
    assert_eq!(controller.snapshot(), before);
}

#[test]
fn invalid_lifecycle_operations_are_atomic() {
    let mut controller = ContributorController::new();
    let initial = controller.snapshot();
    for result in [
        controller.pause(),
        controller.resume(),
        controller.begin_drain(),
        controller.complete_drain(),
    ] {
        assert!(matches!(
            result,
            Err(ControlError::TransitionNotAllowed { .. })
        ));
        assert_eq!(controller.snapshot(), initial);
    }

    controller.activate(policy(1), consent(1, 1)).unwrap();
    controller.begin_drain().unwrap();
    let draining = controller.snapshot();
    assert!(matches!(
        controller.pause(),
        Err(ControlError::TransitionNotAllowed {
            mode: ContributionMode::Draining,
            ..
        })
    ));
    assert_eq!(controller.snapshot(), draining);
}

#[test]
fn emergency_stop_revokes_policy_from_active_paused_and_draining() {
    for target in [
        ContributionMode::Active,
        ContributionMode::Paused,
        ContributionMode::Draining,
    ] {
        let mut controller = ContributorController::new();
        controller.activate(policy(1), consent(1, 1)).unwrap();
        match target {
            ContributionMode::Active => {}
            ContributionMode::Paused => {
                controller.pause().unwrap();
            }
            ContributionMode::Draining => {
                controller.begin_drain().unwrap();
            }
            ContributionMode::Off | ContributionMode::Stopped => unreachable!(),
        }
        let stopped = controller.stop();
        assert_eq!(stopped.mode(), ContributionMode::Stopped);
        assert_eq!(stopped.policy(), None);
        assert_eq!(stopped.consent_sequence(), None);
        assert!(!stopped.consent_is_active());
        assert!(!stopped.synthetic_control_intake_open());
    }
}

#[test]
fn fresh_consent_can_install_a_new_policy_only_after_stop() {
    let mut controller = ContributorController::new();
    controller.activate(policy(1), consent(10, 1)).unwrap();
    let _ = controller.stop();
    let new_policy = policy(2);
    let snapshot = controller
        .activate(new_policy, consent(11, 2))
        .expect("fresh consent may reactivate stopped local model");
    assert_eq!(snapshot.mode(), ContributionMode::Active);
    assert_eq!(snapshot.policy(), Some(new_policy));
    assert_eq!(snapshot.consent_sequence(), Some(11));
    assert_eq!(snapshot.last_accepted_consent_sequence(), 11);
}

#[test]
fn fresh_consent_cannot_reuse_a_retired_policy_generation() {
    let mut controller = ContributorController::new();
    controller.activate(policy(7), consent(10, 7)).unwrap();
    let _ = controller.stop();
    assert_eq!(
        controller.activate(policy(7), consent(11, 7)),
        Err(ControlError::StalePolicyGeneration {
            last_accepted: 7,
            supplied: 7,
        })
    );
    assert_eq!(controller.snapshot().mode(), ContributionMode::Stopped);
    assert_eq!(controller.snapshot().last_accepted_policy_generation(), 7);
}
