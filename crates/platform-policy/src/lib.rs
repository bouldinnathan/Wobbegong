//! Portable, fail-closed policy shared by future `GrapheneOS`, broader Android,
//! and iOS clients. Its early availability does not alter the product's Linux
//! desktop, `GrapheneOS`, broader Android, then Apple delivery order.
//!
//! This crate contains no native UI, push, secure-storage, media, or operating-
//! system integration.  It makes the platform restrictions executable so a
//! client wrapper cannot honestly label a phone as durable capacity or keep
//! donated work active after a configured constraint fails.

#![forbid(unsafe_code)]

/// Supported mobile policy targets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MobilePlatform {
    Ios,
    Android,
    GrapheneOs,
}

/// Configured wake/synchronization path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeliveryMode {
    /// Opaque Apple Push Notification service wake hint.
    ApplePush,
    /// Opaque Firebase Cloud Messaging wake hint.
    FirebasePush,
    /// User-selected `UnifiedPush` distributor.
    UnifiedPush,
    /// User-visible foreground service/session maintaining a connection.
    ForegroundConnection,
    /// No cold wake claim; synchronize when the user opens or refreshes.
    ManualSync,
}

/// Runtime dependencies visible to the mobile client.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DeliveryEnvironment {
    /// The native wrapper has proved that Firebase Messaging is available to
    /// this application in its current profile. No-Google builds leave this
    /// false.
    pub firebase_messaging_available: bool,
    /// Relevant only to `GrapheneOS` and true only in the client's own profile.
    pub same_profile_sandboxed_google_play: bool,
    /// A selected and reachable `UnifiedPush` distributor is registered.
    pub unified_push_distributor: bool,
}

/// Truthful capability label for one configured delivery mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeliveryCapability {
    /// The OS/push path may cold-wake a suspended client. Delivery is still not
    /// guaranteed by this policy value.
    pub cold_wake_possible: bool,
    /// The mode needs a persistent user-visible foreground notification.
    pub persistent_notification_required: bool,
    /// Message bodies and keys must never enter this path; only opaque wake
    /// hints are allowed.
    pub opaque_wake_hints_only: bool,
}

/// Invalid platform/delivery combination.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeliveryPolicyError {
    ApplePushRequiresIos,
    FirebasePushUnsupportedOnIos,
    FirebaseMessagingUnavailable,
    GrapheneSandboxedPlayUnavailableInProfile,
    UnifiedPushUnsupportedOnIos,
    UnifiedPushDistributorUnavailable,
}

/// Validates a platform delivery choice without pretending cold wake is a
/// guarantee.
///
/// # Errors
///
/// Rejects vendor/distributor choices unavailable on the selected platform or
/// `GrapheneOS` profile.
pub const fn delivery_capability(
    platform: MobilePlatform,
    mode: DeliveryMode,
    environment: DeliveryEnvironment,
) -> Result<DeliveryCapability, DeliveryPolicyError> {
    match mode {
        DeliveryMode::ApplePush => {
            if !matches!(platform, MobilePlatform::Ios) {
                return Err(DeliveryPolicyError::ApplePushRequiresIos);
            }
            Ok(DeliveryCapability {
                cold_wake_possible: true,
                persistent_notification_required: false,
                opaque_wake_hints_only: true,
            })
        }
        DeliveryMode::FirebasePush => {
            if matches!(platform, MobilePlatform::Ios) {
                return Err(DeliveryPolicyError::FirebasePushUnsupportedOnIos);
            }
            if matches!(platform, MobilePlatform::GrapheneOs)
                && !environment.same_profile_sandboxed_google_play
            {
                return Err(DeliveryPolicyError::GrapheneSandboxedPlayUnavailableInProfile);
            }
            if !environment.firebase_messaging_available {
                return Err(DeliveryPolicyError::FirebaseMessagingUnavailable);
            }
            Ok(DeliveryCapability {
                cold_wake_possible: true,
                persistent_notification_required: false,
                opaque_wake_hints_only: true,
            })
        }
        DeliveryMode::UnifiedPush => {
            if matches!(platform, MobilePlatform::Ios) {
                return Err(DeliveryPolicyError::UnifiedPushUnsupportedOnIos);
            }
            if !environment.unified_push_distributor {
                return Err(DeliveryPolicyError::UnifiedPushDistributorUnavailable);
            }
            Ok(DeliveryCapability {
                cold_wake_possible: true,
                persistent_notification_required: false,
                opaque_wake_hints_only: true,
            })
        }
        DeliveryMode::ForegroundConnection => Ok(DeliveryCapability {
            cold_wake_possible: false,
            persistent_notification_required: true,
            opaque_wake_hints_only: true,
        }),
        DeliveryMode::ManualSync => Ok(DeliveryCapability {
            cold_wake_possible: false,
            persistent_notification_required: false,
            opaque_wake_hints_only: true,
        }),
    }
}

/// Mobile contribution role requested by a client.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MobileContributionRole {
    OpportunisticCache,
    BandwidthHelper,
    ReviewedFixedRunnerWork,
    DurableStorage,
    AlwaysOnRelay,
    MediaEdge,
    ClearingValidator,
}

impl MobileContributionRole {
    const fn may_run_opportunistically(self) -> bool {
        matches!(
            self,
            Self::OpportunisticCache | Self::BandwidthHelper | Self::ReviewedFixedRunnerWork
        )
    }
}

/// Maximum thermal state the user permits for contributed work.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ThermalState {
    Nominal,
    Fair,
    Serious,
    Critical,
    /// Fail-closed when the wrapper cannot obtain a trustworthy reading.
    Unknown,
}

/// User-consented hard limits for one mobile contribution session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(clippy::struct_excessive_bools)]
pub struct MobileContributionPolicy {
    pub explicitly_enabled: bool,
    pub require_foreground: bool,
    pub require_charging: bool,
    pub require_unmetered_network: bool,
    pub reject_roaming: bool,
    pub minimum_battery_percent: u8,
    pub maximum_thermal_state: ThermalState,
    pub minimum_free_storage_bytes: u64,
    pub maximum_session_egress_bytes: u64,
}

impl MobileContributionPolicy {
    /// Checks static policy bounds.
    ///
    /// # Errors
    ///
    /// Rejects impossible percentages, an unknown thermal ceiling, or a zero
    /// egress ceiling which cannot admit useful work.
    pub const fn validate(self) -> Result<Self, ContributionDenial> {
        if self.minimum_battery_percent > 100
            || matches!(self.maximum_thermal_state, ThermalState::Unknown)
            || self.maximum_session_egress_bytes == 0
        {
            return Err(ContributionDenial::InvalidPolicy);
        }
        Ok(self)
    }
}

/// Live OS/resource observations supplied by a native wrapper.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(clippy::struct_excessive_bools)]
pub struct MobileRuntimeState {
    pub foreground: bool,
    pub background_execution_allowed: bool,
    pub charging: bool,
    pub unmetered_network: bool,
    pub roaming: bool,
    pub battery_percent: u8,
    pub thermal_state: ThermalState,
    pub free_storage_bytes: u64,
    pub session_egress_bytes: u64,
}

/// Resources that one newly admitted mobile task can consume before the next
/// policy reevaluation.
///
/// The native wrapper must conservatively reserve these maxima before starting
/// the task and account actual use against the same session. Unknown or
/// unbounded work is not admissible through this policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MobileContributionRequest {
    pub maximum_additional_storage_bytes: u64,
    pub maximum_additional_egress_bytes: u64,
}

/// All mobile contribution is explicitly opportunistic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OpportunisticContributionAdmission {
    pub role: MobileContributionRole,
    /// Always false for every mobile platform and role.
    pub counts_as_durable_capacity: bool,
    /// Native wrappers must re-evaluate on every relevant OS/resource event.
    pub continuous_reevaluation_required: bool,
}

/// First fail-closed reason preventing or stopping contributed work.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContributionDenial {
    InvalidPolicy,
    NotExplicitlyEnabled,
    RoleCannotRunOnMobile,
    ForegroundRequired,
    BackgroundExecutionUnavailable,
    ChargingRequired,
    UnmeteredNetworkRequired,
    RoamingDisallowed,
    BatteryBelowMinimum,
    ThermalStateUnavailable,
    ThermalLimitExceeded,
    FreeStorageBelowMinimum,
    SessionEgressLimitReached,
    InsufficientStorageReservation,
    InsufficientEgressReservation,
    InvalidRuntimeState,
}

/// Evaluates admission and continued execution using the same fail-closed
/// predicate. A native wrapper must stop active work immediately when this
/// changes from `Ok` to `Err`.
///
/// # Errors
///
/// Returns the first violated consent, OS, battery, network, thermal, storage,
/// or egress constraint. Durable/always-on roles are unconditionally rejected.
pub fn evaluate_mobile_contribution(
    role: MobileContributionRole,
    policy: MobileContributionPolicy,
    state: MobileRuntimeState,
) -> Result<OpportunisticContributionAdmission, ContributionDenial> {
    policy.validate()?;
    if state.battery_percent > 100 {
        return Err(ContributionDenial::InvalidRuntimeState);
    }
    if !policy.explicitly_enabled {
        return Err(ContributionDenial::NotExplicitlyEnabled);
    }
    if !role.may_run_opportunistically() {
        return Err(ContributionDenial::RoleCannotRunOnMobile);
    }
    if policy.require_foreground && !state.foreground {
        return Err(ContributionDenial::ForegroundRequired);
    }
    if !state.foreground && !state.background_execution_allowed {
        return Err(ContributionDenial::BackgroundExecutionUnavailable);
    }
    if policy.require_charging && !state.charging {
        return Err(ContributionDenial::ChargingRequired);
    }
    if policy.require_unmetered_network && !state.unmetered_network {
        return Err(ContributionDenial::UnmeteredNetworkRequired);
    }
    if policy.reject_roaming && state.roaming {
        return Err(ContributionDenial::RoamingDisallowed);
    }
    if state.battery_percent < policy.minimum_battery_percent {
        return Err(ContributionDenial::BatteryBelowMinimum);
    }
    if matches!(state.thermal_state, ThermalState::Unknown) {
        return Err(ContributionDenial::ThermalStateUnavailable);
    }
    if state.thermal_state > policy.maximum_thermal_state {
        return Err(ContributionDenial::ThermalLimitExceeded);
    }
    if state.free_storage_bytes < policy.minimum_free_storage_bytes {
        return Err(ContributionDenial::FreeStorageBelowMinimum);
    }
    if state.session_egress_bytes >= policy.maximum_session_egress_bytes {
        return Err(ContributionDenial::SessionEgressLimitReached);
    }
    Ok(OpportunisticContributionAdmission {
        role,
        counts_as_durable_capacity: false,
        continuous_reevaluation_required: true,
    })
}

/// Evaluates current eligibility and atomically preflights the conservative
/// resource maxima of one new task.
///
/// This does not perform an OS-level reservation. A native scheduler must
/// serialize this decision with its own storage/egress accounting, reserve the
/// accepted maxima, and cancel at the bound. Calling only
/// [`evaluate_mobile_contribution`] is sufficient for continued reevaluation,
/// but never for admitting a task that can consume additional resources.
///
/// # Errors
///
/// Returns the first ordinary contribution denial, arithmetic/runtime error,
/// or insufficient remaining storage/egress reservation.
pub fn evaluate_mobile_contribution_request(
    role: MobileContributionRole,
    policy: MobileContributionPolicy,
    state: MobileRuntimeState,
    request: MobileContributionRequest,
) -> Result<OpportunisticContributionAdmission, ContributionDenial> {
    let admission = evaluate_mobile_contribution(role, policy, state)?;
    let remaining_storage = state
        .free_storage_bytes
        .checked_sub(policy.minimum_free_storage_bytes)
        .ok_or(ContributionDenial::InvalidRuntimeState)?;
    if request.maximum_additional_storage_bytes > remaining_storage {
        return Err(ContributionDenial::InsufficientStorageReservation);
    }
    let projected_egress = state
        .session_egress_bytes
        .checked_add(request.maximum_additional_egress_bytes)
        .ok_or(ContributionDenial::InsufficientEgressReservation)?;
    if projected_egress > policy.maximum_session_egress_bytes {
        return Err(ContributionDenial::InsufficientEgressReservation);
    }
    Ok(admission)
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: MobileContributionPolicy = MobileContributionPolicy {
        explicitly_enabled: true,
        require_foreground: true,
        require_charging: true,
        require_unmetered_network: true,
        reject_roaming: true,
        minimum_battery_percent: 60,
        maximum_thermal_state: ThermalState::Fair,
        minimum_free_storage_bytes: 2 * 1_024 * 1_024 * 1_024,
        maximum_session_egress_bytes: 1_024 * 1_024 * 1_024,
    };

    const READY: MobileRuntimeState = MobileRuntimeState {
        foreground: true,
        background_execution_allowed: false,
        charging: true,
        unmetered_network: true,
        roaming: false,
        battery_percent: 80,
        thermal_state: ThermalState::Nominal,
        free_storage_bytes: 4 * 1_024 * 1_024 * 1_024,
        session_egress_bytes: 0,
    };

    #[test]
    fn no_mobile_role_can_claim_durable_capacity() {
        for role in [
            MobileContributionRole::OpportunisticCache,
            MobileContributionRole::BandwidthHelper,
            MobileContributionRole::ReviewedFixedRunnerWork,
        ] {
            let admission = evaluate_mobile_contribution(role, POLICY, READY).unwrap();
            assert!(!admission.counts_as_durable_capacity);
            assert!(admission.continuous_reevaluation_required);
        }
        for role in [
            MobileContributionRole::DurableStorage,
            MobileContributionRole::AlwaysOnRelay,
            MobileContributionRole::MediaEdge,
            MobileContributionRole::ClearingValidator,
        ] {
            assert_eq!(
                evaluate_mobile_contribution(role, POLICY, READY),
                Err(ContributionDenial::RoleCannotRunOnMobile)
            );
        }
    }

    #[test]
    fn every_runtime_constraint_stops_contribution() {
        let cases = [
            (
                MobileRuntimeState {
                    foreground: false,
                    ..READY
                },
                ContributionDenial::ForegroundRequired,
            ),
            (
                MobileRuntimeState {
                    charging: false,
                    ..READY
                },
                ContributionDenial::ChargingRequired,
            ),
            (
                MobileRuntimeState {
                    unmetered_network: false,
                    ..READY
                },
                ContributionDenial::UnmeteredNetworkRequired,
            ),
            (
                MobileRuntimeState {
                    roaming: true,
                    ..READY
                },
                ContributionDenial::RoamingDisallowed,
            ),
            (
                MobileRuntimeState {
                    battery_percent: 59,
                    ..READY
                },
                ContributionDenial::BatteryBelowMinimum,
            ),
            (
                MobileRuntimeState {
                    thermal_state: ThermalState::Serious,
                    ..READY
                },
                ContributionDenial::ThermalLimitExceeded,
            ),
            (
                MobileRuntimeState {
                    thermal_state: ThermalState::Unknown,
                    ..READY
                },
                ContributionDenial::ThermalStateUnavailable,
            ),
            (
                MobileRuntimeState {
                    free_storage_bytes: 1,
                    ..READY
                },
                ContributionDenial::FreeStorageBelowMinimum,
            ),
            (
                MobileRuntimeState {
                    session_egress_bytes: POLICY.maximum_session_egress_bytes,
                    ..READY
                },
                ContributionDenial::SessionEgressLimitReached,
            ),
        ];
        for (state, expected) in cases {
            assert_eq!(
                evaluate_mobile_contribution(
                    MobileContributionRole::ReviewedFixedRunnerWork,
                    POLICY,
                    state,
                ),
                Err(expected)
            );
        }
    }

    #[test]
    fn delivery_modes_are_platform_and_profile_scoped() {
        assert!(
            delivery_capability(
                MobilePlatform::Ios,
                DeliveryMode::ApplePush,
                DeliveryEnvironment::default(),
            )
            .unwrap()
            .cold_wake_possible
        );
        assert_eq!(
            delivery_capability(
                MobilePlatform::GrapheneOs,
                DeliveryMode::FirebasePush,
                DeliveryEnvironment::default(),
            ),
            Err(DeliveryPolicyError::GrapheneSandboxedPlayUnavailableInProfile)
        );
        assert!(
            delivery_capability(
                MobilePlatform::GrapheneOs,
                DeliveryMode::FirebasePush,
                DeliveryEnvironment {
                    firebase_messaging_available: true,
                    same_profile_sandboxed_google_play: true,
                    unified_push_distributor: false,
                },
            )
            .unwrap()
            .cold_wake_possible
        );
        assert_eq!(
            delivery_capability(
                MobilePlatform::Android,
                DeliveryMode::UnifiedPush,
                DeliveryEnvironment::default(),
            ),
            Err(DeliveryPolicyError::UnifiedPushDistributorUnavailable)
        );
        let manual = delivery_capability(
            MobilePlatform::GrapheneOs,
            DeliveryMode::ManualSync,
            DeliveryEnvironment::default(),
        )
        .unwrap();
        assert!(!manual.cold_wake_possible);
        assert!(manual.opaque_wake_hints_only);
    }

    #[test]
    fn firebase_requires_an_observed_runtime_dependency_on_every_android_profile() {
        assert_eq!(
            delivery_capability(
                MobilePlatform::Android,
                DeliveryMode::FirebasePush,
                DeliveryEnvironment::default(),
            ),
            Err(DeliveryPolicyError::FirebaseMessagingUnavailable)
        );
        assert!(
            delivery_capability(
                MobilePlatform::Android,
                DeliveryMode::FirebasePush,
                DeliveryEnvironment {
                    firebase_messaging_available: true,
                    ..DeliveryEnvironment::default()
                },
            )
            .is_ok()
        );
    }

    #[test]
    fn task_admission_reserves_worst_case_storage_and_egress() {
        let within_bounds = MobileContributionRequest {
            maximum_additional_storage_bytes: READY.free_storage_bytes
                - POLICY.minimum_free_storage_bytes,
            maximum_additional_egress_bytes: POLICY.maximum_session_egress_bytes,
        };
        assert!(
            evaluate_mobile_contribution_request(
                MobileContributionRole::ReviewedFixedRunnerWork,
                POLICY,
                READY,
                within_bounds,
            )
            .is_ok()
        );

        assert_eq!(
            evaluate_mobile_contribution_request(
                MobileContributionRole::ReviewedFixedRunnerWork,
                POLICY,
                READY,
                MobileContributionRequest {
                    maximum_additional_storage_bytes: within_bounds
                        .maximum_additional_storage_bytes
                        + 1,
                    maximum_additional_egress_bytes: 0,
                },
            ),
            Err(ContributionDenial::InsufficientStorageReservation)
        );
        assert_eq!(
            evaluate_mobile_contribution_request(
                MobileContributionRole::ReviewedFixedRunnerWork,
                POLICY,
                MobileRuntimeState {
                    session_egress_bytes: 1,
                    ..READY
                },
                MobileContributionRequest {
                    maximum_additional_storage_bytes: 0,
                    maximum_additional_egress_bytes: POLICY.maximum_session_egress_bytes,
                },
            ),
            Err(ContributionDenial::InsufficientEgressReservation)
        );
    }
}
