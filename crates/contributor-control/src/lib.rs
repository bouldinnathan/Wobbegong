//! Off-by-default local contributor control-plane state.
//!
//! This crate models explicit consent, bounded resource policy, and lifecycle
//! controls for a possible future shared-compute contributor. It deliberately
//! contains no runner, scheduler, sandbox, workload parser, network access,
//! economic accounting, operating-system observation, or resource enforcement.
//! `Active` means only that this local state model has a valid policy and fresh
//! consent; it never authorizes workload execution.
//!
//! The workload-safety and crypto-economic moratoria are unconditional API
//! constants. No state transition can weaken either boundary.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
// Rust 1.91's Clippy flags compile-time assertions on literal public gate
// constants. These assertions are intentionally retained as source-visible
// moratorium guards and are covered by adversarial tests as well.
#![allow(clippy::assertions_on_constants)]

use std::error::Error;
use std::fmt::{self, Display, Formatter};

/// The crypto-economic moratorium is unconditionally active.
pub const CRYPTO_ECONOMIC_MORATORIUM_ACTIVE: bool = true;
/// The workload-safety moratorium is unconditionally active.
pub const WORKLOAD_SAFETY_MORATORIUM_ACTIVE: bool = true;
/// This model can never execute a workload.
pub const WORKLOAD_EXECUTION_AVAILABLE: bool = false;
/// This model can never accept an external job.
pub const EXTERNAL_JOB_INTAKE_AVAILABLE: bool = false;
/// This model performs no network input or output.
pub const NETWORK_IO_AVAILABLE: bool = false;
/// This model creates no reward, credit, token, or other economic value.
pub const ECONOMIC_VALUE_AVAILABLE: bool = false;

const _: () = assert!(CRYPTO_ECONOMIC_MORATORIUM_ACTIVE);
const _: () = assert!(WORKLOAD_SAFETY_MORATORIUM_ACTIVE);
const _: () = assert!(!WORKLOAD_EXECUTION_AVAILABLE);
const _: () = assert!(!EXTERNAL_JOB_INTAKE_AVAILABLE);
const _: () = assert!(!NETWORK_IO_AVAILABLE);
const _: () = assert!(!ECONOMIC_VALUE_AVAILABLE);

/// Hard ceiling for any configured CPU quantity.
pub const HARD_MAX_CPU_MILLICORES: u64 = 4_096_000;
/// Hard ceiling for any configured memory quantity (one pebibyte).
pub const HARD_MAX_MEMORY_BYTES: u64 = 1_u64 << 50;
/// Hard ceiling for any configured disk quantity (one exbibyte).
pub const HARD_MAX_DISK_BYTES: u64 = 1_u64 << 60;
/// Hard ceiling for any configured egress rate (one tebibyte per second).
pub const HARD_MAX_EGRESS_BYTES_PER_SECOND: u64 = 1_u64 << 40;

/// One resource dimension controlled by the local policy.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ResourceDimension {
    /// CPU occupancy in thousandths of one logical core.
    CpuMillicores,
    /// Resident memory in bytes.
    MemoryBytes,
    /// Local disk occupancy in bytes.
    DiskBytes,
    /// Outbound transfer rate in bytes per second.
    EgressBytesPerSecond,
}

impl ResourceDimension {
    const ALL: [Self; 4] = [
        Self::CpuMillicores,
        Self::MemoryBytes,
        Self::DiskBytes,
        Self::EgressBytesPerSecond,
    ];

    const fn hard_maximum(self) -> u64 {
        match self {
            Self::CpuMillicores => HARD_MAX_CPU_MILLICORES,
            Self::MemoryBytes => HARD_MAX_MEMORY_BYTES,
            Self::DiskBytes => HARD_MAX_DISK_BYTES,
            Self::EgressBytesPerSecond => HARD_MAX_EGRESS_BYTES_PER_SECOND,
        }
    }
}

impl Display for ResourceDimension {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::CpuMillicores => "CPU millicores",
            Self::MemoryBytes => "memory bytes",
            Self::DiskBytes => "disk bytes",
            Self::EgressBytesPerSecond => "egress bytes per second",
        })
    }
}

/// Simultaneous local resource quantities used for capacity, floors, and caps.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ResourceLimits {
    cpu_millicores: u64,
    memory_bytes: u64,
    disk_bytes: u64,
    egress_bytes_per_second: u64,
}

impl ResourceLimits {
    /// Creates a resource vector without interpreting it as capacity, floor, or
    /// contribution cap. [`ContributionPolicy::new`] validates its role.
    #[must_use]
    pub const fn new(
        cpu_millicores: u64,
        memory_bytes: u64,
        disk_bytes: u64,
        egress_bytes_per_second: u64,
    ) -> Self {
        Self {
            cpu_millicores,
            memory_bytes,
            disk_bytes,
            egress_bytes_per_second,
        }
    }

    /// Returns the CPU quantity in millicores.
    #[must_use]
    pub const fn cpu_millicores(self) -> u64 {
        self.cpu_millicores
    }

    /// Returns the memory quantity in bytes.
    #[must_use]
    pub const fn memory_bytes(self) -> u64 {
        self.memory_bytes
    }

    /// Returns the disk quantity in bytes.
    #[must_use]
    pub const fn disk_bytes(self) -> u64 {
        self.disk_bytes
    }

    /// Returns the egress rate in bytes per second.
    #[must_use]
    pub const fn egress_bytes_per_second(self) -> u64 {
        self.egress_bytes_per_second
    }

    const fn get(self, dimension: ResourceDimension) -> u64 {
        match dimension {
            ResourceDimension::CpuMillicores => self.cpu_millicores,
            ResourceDimension::MemoryBytes => self.memory_bytes,
            ResourceDimension::DiskBytes => self.disk_bytes,
            ResourceDimension::EgressBytesPerSecond => self.egress_bytes_per_second,
        }
    }
}

/// Immutable resource policy accepted with one explicit consent generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ContributionPolicy {
    generation: u64,
    observed_capacity: ResourceLimits,
    protected_foreground: ResourceLimits,
    contribution_caps: ResourceLimits,
}

impl ContributionPolicy {
    /// Creates and validates a local resource policy.
    ///
    /// The contribution cap for each dimension must fit within observed
    /// capacity after its protected foreground floor. Every dimension with a
    /// positive contribution cap must have a positive foreground floor. CPU and
    /// memory contribution caps must both be nonzero for this compute-specific
    /// controller.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] for a zero generation, a quantity over its hard
    /// ceiling, missing compute capacity, a missing protected floor, or any
    /// overcommitted dimension.
    pub fn new(
        generation: u64,
        observed_capacity: ResourceLimits,
        protected_foreground: ResourceLimits,
        contribution_caps: ResourceLimits,
    ) -> Result<Self, ControlError> {
        let policy = Self {
            generation,
            observed_capacity,
            protected_foreground,
            contribution_caps,
        };
        policy.validate()?;
        Ok(policy)
    }

    /// Validates every policy invariant.
    ///
    /// # Errors
    ///
    /// Returns the first malformed or unsafe dimension.
    pub fn validate(self) -> Result<(), ControlError> {
        if self.generation == 0 {
            return Err(ControlError::InvalidPolicyGeneration);
        }

        for dimension in ResourceDimension::ALL {
            for value in [
                self.observed_capacity.get(dimension),
                self.protected_foreground.get(dimension),
                self.contribution_caps.get(dimension),
            ] {
                if value > dimension.hard_maximum() {
                    return Err(ControlError::HardLimitExceeded {
                        dimension,
                        value,
                        hard_maximum: dimension.hard_maximum(),
                    });
                }
            }

            let capacity = self.observed_capacity.get(dimension);
            let protected = self.protected_foreground.get(dimension);
            let contribution = self.contribution_caps.get(dimension);
            if protected > capacity {
                return Err(ControlError::ProtectedFloorExceedsCapacity {
                    dimension,
                    capacity,
                    protected,
                });
            }
            if contribution > 0 && protected == 0 {
                return Err(ControlError::ProtectedFloorRequired(dimension));
            }
            let shareable = capacity - protected;
            if contribution > shareable {
                return Err(ControlError::ContributionCapExceedsShareable {
                    dimension,
                    capacity,
                    protected,
                    contribution,
                });
            }
        }

        for dimension in [
            ResourceDimension::CpuMillicores,
            ResourceDimension::MemoryBytes,
        ] {
            if self.observed_capacity.get(dimension) == 0
                || self.contribution_caps.get(dimension) == 0
            {
                return Err(ControlError::ComputeCapacityRequired(dimension));
            }
        }
        Ok(())
    }

    /// Returns the caller-defined policy generation.
    #[must_use]
    pub const fn generation(self) -> u64 {
        self.generation
    }

    /// Returns the caller-observed host capacity.
    #[must_use]
    pub const fn observed_capacity(self) -> ResourceLimits {
        self.observed_capacity
    }

    /// Returns the resource floor reserved for foreground use.
    #[must_use]
    pub const fn protected_foreground(self) -> ResourceLimits {
        self.protected_foreground
    }

    /// Returns the hard contribution caps.
    #[must_use]
    pub const fn contribution_caps(self) -> ResourceLimits {
        self.contribution_caps
    }
}

/// One fact that a user must explicitly acknowledge before activation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsentAcknowledgement {
    /// The user reviewed all four resource dimensions and foreground floors.
    ResourceLimitsReviewed,
    /// The user understands this is a local control-plane model only.
    LocalControlPlaneOnly,
    /// The user understands that no external job or network path is allowed.
    NoExternalJobsOrNetwork,
    /// The user understands that no reward, token, credit, or value is created.
    NoRewardsOrValue,
}

impl ConsentAcknowledgement {
    const fn bit(self) -> u8 {
        match self {
            Self::ResourceLimitsReviewed => 1 << 0,
            Self::LocalControlPlaneOnly => 1 << 1,
            Self::NoExternalJobsOrNetwork => 1 << 2,
            Self::NoRewardsOrValue => 1 << 3,
        }
    }
}

/// Explicit acknowledgement set required before a local activation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ConsentAcknowledgements(u8);

impl ConsentAcknowledgements {
    /// All acknowledgements required for explicit local simulation consent.
    pub const ALL: Self = Self(0b1111);

    /// No acknowledgements. This value cannot activate the controller.
    pub const NONE: Self = Self(0);

    /// Returns a copy with one acknowledgement recorded.
    #[must_use]
    pub const fn with(self, acknowledgement: ConsentAcknowledgement) -> Self {
        Self(self.0 | acknowledgement.bit())
    }

    /// Returns a copy with one acknowledgement removed.
    #[must_use]
    pub const fn without(self, acknowledgement: ConsentAcknowledgement) -> Self {
        Self(self.0 & !acknowledgement.bit())
    }

    /// Reports whether one acknowledgement is present.
    #[must_use]
    pub const fn contains(self, acknowledgement: ConsentAcknowledgement) -> bool {
        self.0 & acknowledgement.bit() != 0
    }

    const fn complete(self) -> bool {
        self.0 == Self::ALL.0
    }
}

/// One fresh, policy-bound local activation consent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExplicitConsent {
    sequence: u64,
    policy_generation: u64,
    acknowledgements: ConsentAcknowledgements,
}

impl ExplicitConsent {
    /// Constructs an explicit consent record.
    ///
    /// # Errors
    ///
    /// Rejects zero sequence or policy generations and any missing
    /// acknowledgement.
    pub fn new(
        sequence: u64,
        policy_generation: u64,
        acknowledgements: ConsentAcknowledgements,
    ) -> Result<Self, ControlError> {
        let consent = Self {
            sequence,
            policy_generation,
            acknowledgements,
        };
        consent.validate()?;
        Ok(consent)
    }

    fn validate(self) -> Result<(), ControlError> {
        if self.sequence == 0 {
            return Err(ControlError::InvalidConsentSequence);
        }
        if self.policy_generation == 0 {
            return Err(ControlError::InvalidConsentPolicyGeneration);
        }
        if !self.acknowledgements.complete() {
            return Err(ControlError::IncompleteConsentAcknowledgements);
        }
        Ok(())
    }

    /// Returns the monotonic local consent sequence.
    #[must_use]
    pub const fn sequence(self) -> u64 {
        self.sequence
    }

    /// Returns the exact policy generation reviewed by the user.
    #[must_use]
    pub const fn policy_generation(self) -> u64 {
        self.policy_generation
    }

    /// Returns the reviewed acknowledgement set.
    #[must_use]
    pub const fn acknowledgements(self) -> ConsentAcknowledgements {
        self.acknowledgements
    }
}

/// Lifecycle state of the local control-plane model.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ContributionMode {
    /// Initial off-by-default state; contribution has never been activated.
    #[default]
    Off,
    /// Valid consent and policy are present; no workload execution is implied.
    Active,
    /// Consent is retained, but the model is not willing to accept new intents.
    Paused,
    /// New intents remain closed while a surrounding integration drains work.
    Draining,
    /// Prior consent was revoked or a drain completed; fresh consent is needed.
    Stopped,
}

/// Lifecycle operation named in a transition error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControlAction {
    /// Activate with a policy-bound explicit consent record.
    Activate,
    /// Pause the active model.
    Pause,
    /// Resume a paused model.
    Resume,
    /// Begin an irreversible drain.
    BeginDrain,
    /// Mark the surrounding drain complete and revoke consent.
    CompleteDrain,
}

/// Validation or transition failure from the contributor controller.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ControlError {
    /// Policy generations must be nonzero.
    InvalidPolicyGeneration,
    /// Consent sequences must be nonzero.
    InvalidConsentSequence,
    /// A consent must bind a nonzero policy generation.
    InvalidConsentPolicyGeneration,
    /// One or more explicit consent acknowledgements were absent.
    IncompleteConsentAcknowledgements,
    /// A resource value exceeded the crate hard ceiling.
    HardLimitExceeded {
        /// Resource dimension that exceeded its ceiling.
        dimension: ResourceDimension,
        /// Rejected value.
        value: u64,
        /// Maximum accepted value.
        hard_maximum: u64,
    },
    /// CPU or memory capacity/cap was zero.
    ComputeCapacityRequired(ResourceDimension),
    /// A positive contribution cap had no protected foreground floor.
    ProtectedFloorRequired(ResourceDimension),
    /// A foreground floor was greater than observed capacity.
    ProtectedFloorExceedsCapacity {
        /// Overcommitted resource dimension.
        dimension: ResourceDimension,
        /// Observed capacity.
        capacity: u64,
        /// Requested foreground floor.
        protected: u64,
    },
    /// A contribution cap did not fit after the protected foreground floor.
    ContributionCapExceedsShareable {
        /// Overcommitted resource dimension.
        dimension: ResourceDimension,
        /// Observed capacity.
        capacity: u64,
        /// Protected foreground floor.
        protected: u64,
        /// Requested contribution cap.
        contribution: u64,
    },
    /// Explicit consent named a different policy generation.
    ConsentPolicyMismatch {
        /// Policy generation named by the consent.
        consent_policy_generation: u64,
        /// Actual policy generation.
        policy_generation: u64,
    },
    /// A stopped controller was given a replayed or older consent sequence.
    StaleConsent {
        /// Greatest sequence previously activated.
        last_accepted: u64,
        /// Rejected sequence.
        supplied: u64,
    },
    /// A stopped controller was given a reused or older policy generation.
    StalePolicyGeneration {
        /// Greatest policy generation previously activated.
        last_accepted: u64,
        /// Rejected generation.
        supplied: u64,
    },
    /// The requested operation is not valid from the current mode.
    TransitionNotAllowed {
        /// Rejected operation.
        action: ControlAction,
        /// Current lifecycle mode.
        mode: ContributionMode,
    },
    /// The monotonic controller generation cannot advance.
    GenerationExhausted,
    /// Private state failed an internal consistency check.
    InvariantViolation(&'static str),
}

impl Display for ControlError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPolicyGeneration => {
                formatter.write_str("policy generation must be nonzero")
            }
            Self::InvalidConsentSequence => formatter.write_str("consent sequence must be nonzero"),
            Self::InvalidConsentPolicyGeneration => {
                formatter.write_str("consent policy generation must be nonzero")
            }
            Self::IncompleteConsentAcknowledgements => {
                formatter.write_str("every explicit consent acknowledgement is required")
            }
            Self::HardLimitExceeded {
                dimension,
                value,
                hard_maximum,
            } => write!(
                formatter,
                "{dimension} value {value} exceeds hard maximum {hard_maximum}"
            ),
            Self::ComputeCapacityRequired(dimension) => {
                write!(
                    formatter,
                    "nonzero {dimension} compute capacity is required"
                )
            }
            Self::ProtectedFloorRequired(dimension) => {
                write!(
                    formatter,
                    "positive {dimension} contribution requires a foreground floor"
                )
            }
            Self::ProtectedFloorExceedsCapacity {
                dimension,
                capacity,
                protected,
            } => write!(
                formatter,
                "{dimension} foreground floor {protected} exceeds capacity {capacity}"
            ),
            Self::ContributionCapExceedsShareable {
                dimension,
                capacity,
                protected,
                contribution,
            } => write!(
                formatter,
                "{dimension} contribution cap {contribution} exceeds capacity {capacity} after foreground floor {protected}"
            ),
            Self::ConsentPolicyMismatch {
                consent_policy_generation,
                policy_generation,
            } => write!(
                formatter,
                "consent policy generation {consent_policy_generation} does not match policy generation {policy_generation}"
            ),
            Self::StaleConsent {
                last_accepted,
                supplied,
            } => write!(
                formatter,
                "consent sequence {supplied} is not newer than retained sequence {last_accepted}"
            ),
            Self::StalePolicyGeneration {
                last_accepted,
                supplied,
            } => write!(
                formatter,
                "policy generation {supplied} is not newer than retained generation {last_accepted}"
            ),
            Self::TransitionNotAllowed { action, mode } => {
                write!(
                    formatter,
                    "action {action:?} is not allowed from mode {mode:?}"
                )
            }
            Self::GenerationExhausted => formatter.write_str("controller generation is exhausted"),
            Self::InvariantViolation(reason) => {
                write!(formatter, "controller invariant violation: {reason}")
            }
        }
    }
}

impl Error for ControlError {}

/// Immutable local view of contributor-control state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ContributorSnapshot {
    generation: u64,
    mode: ContributionMode,
    policy: Option<ContributionPolicy>,
    consent_sequence: Option<u64>,
    last_accepted_consent_sequence: u64,
    last_accepted_policy_generation: u64,
}

impl ContributorSnapshot {
    /// Returns the monotonic local state generation.
    #[must_use]
    pub const fn generation(self) -> u64 {
        self.generation
    }

    /// Returns the lifecycle mode.
    #[must_use]
    pub const fn mode(self) -> ContributionMode {
        self.mode
    }

    /// Returns the active policy while consent is retained.
    #[must_use]
    pub const fn policy(self) -> Option<ContributionPolicy> {
        self.policy
    }

    /// Returns the active consent sequence while consent is retained.
    #[must_use]
    pub const fn consent_sequence(self) -> Option<u64> {
        self.consent_sequence
    }

    /// Returns the greatest consent sequence ever accepted by this controller.
    #[must_use]
    pub const fn last_accepted_consent_sequence(self) -> u64 {
        self.last_accepted_consent_sequence
    }

    /// Returns the greatest policy generation ever accepted by this controller.
    #[must_use]
    pub const fn last_accepted_policy_generation(self) -> u64 {
        self.last_accepted_policy_generation
    }

    /// Reports whether a policy and explicit consent remain installed.
    #[must_use]
    pub const fn consent_is_active(self) -> bool {
        matches!(
            self.mode,
            ContributionMode::Active | ContributionMode::Paused | ContributionMode::Draining
        )
    }

    /// Reports whether the local model is willing to accept synthetic
    /// control-plane intents. This is never workload-execution authority.
    #[must_use]
    pub const fn synthetic_control_intake_open(self) -> bool {
        matches!(self.mode, ContributionMode::Active)
    }

    /// Reports the unconditional workload-safety moratorium.
    #[must_use]
    pub const fn workload_safety_moratorium_active(self) -> bool {
        let _ = self;
        WORKLOAD_SAFETY_MORATORIUM_ACTIVE
    }

    /// Reports the unconditional crypto-economic moratorium.
    #[must_use]
    pub const fn crypto_economic_moratorium_active(self) -> bool {
        let _ = self;
        CRYPTO_ECONOMIC_MORATORIUM_ACTIVE
    }

    /// Always reports that workload execution is unavailable.
    #[must_use]
    pub const fn workload_execution_available(self) -> bool {
        let _ = self;
        WORKLOAD_EXECUTION_AVAILABLE
    }

    /// Always reports that external job intake is unavailable.
    #[must_use]
    pub const fn external_job_intake_available(self) -> bool {
        let _ = self;
        EXTERNAL_JOB_INTAKE_AVAILABLE
    }

    /// Always reports that network I/O is unavailable.
    #[must_use]
    pub const fn network_io_available(self) -> bool {
        let _ = self;
        NETWORK_IO_AVAILABLE
    }

    /// Always reports that economic value is unavailable.
    #[must_use]
    pub const fn economic_value_available(self) -> bool {
        let _ = self;
        ECONOMIC_VALUE_AVAILABLE
    }
}

/// In-memory owner of one local contributor lifecycle.
#[derive(Debug, Eq, PartialEq)]
pub struct ContributorController {
    generation: u64,
    mode: ContributionMode,
    policy: Option<ContributionPolicy>,
    active_consent: Option<ExplicitConsent>,
    last_accepted_consent_sequence: u64,
    last_accepted_policy_generation: u64,
}

impl Default for ContributorController {
    fn default() -> Self {
        Self {
            generation: 0,
            mode: ContributionMode::Off,
            policy: None,
            active_consent: None,
            last_accepted_consent_sequence: 0,
            last_accepted_policy_generation: 0,
        }
    }
}

impl ContributorController {
    /// Creates an off-by-default controller with no consent or policy.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns an immutable local snapshot.
    #[must_use]
    pub const fn snapshot(&self) -> ContributorSnapshot {
        ContributorSnapshot {
            generation: self.generation,
            mode: self.mode,
            policy: self.policy,
            consent_sequence: match self.active_consent {
                Some(consent) => Some(consent.sequence),
                None => None,
            },
            last_accepted_consent_sequence: self.last_accepted_consent_sequence,
            last_accepted_policy_generation: self.last_accepted_policy_generation,
        }
    }

    /// Validates private controller consistency and the installed policy.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvariantViolation`] for inconsistent lifecycle
    /// state, or the installed policy/consent validation error.
    pub fn validate(&self) -> Result<(), ControlError> {
        let should_retain_consent = matches!(
            self.mode,
            ContributionMode::Active | ContributionMode::Paused | ContributionMode::Draining
        );
        if should_retain_consent != self.policy.is_some()
            || should_retain_consent != self.active_consent.is_some()
        {
            return Err(ControlError::InvariantViolation(
                "mode, policy, and active consent disagree",
            ));
        }
        if let Some(policy) = self.policy {
            policy.validate()?;
        }
        if let Some(consent) = self.active_consent {
            consent.validate()?;
            let policy = self.policy.ok_or(ControlError::InvariantViolation(
                "active consent lacks policy",
            ))?;
            if consent.policy_generation != policy.generation {
                return Err(ControlError::InvariantViolation(
                    "active consent is bound to another policy",
                ));
            }
            if consent.sequence != self.last_accepted_consent_sequence {
                return Err(ControlError::InvariantViolation(
                    "active consent is not the retained latest sequence",
                ));
            }
            if policy.generation != self.last_accepted_policy_generation {
                return Err(ControlError::InvariantViolation(
                    "active policy is not the retained latest generation",
                ));
            }
        }
        Ok(())
    }

    /// Activates the local model with one fresh, exact policy-bound consent.
    ///
    /// An exact retry while already active is idempotent. Any later activation
    /// after stop requires a strictly greater consent sequence. Changing policy
    /// requires stop plus a fresh consent; activation never mutates a paused or
    /// draining controller.
    ///
    /// # Errors
    ///
    /// Rejects invalid policy/consent, generation mismatch, stale consent,
    /// invalid lifecycle state, or controller-generation exhaustion.
    pub fn activate(
        &mut self,
        policy: ContributionPolicy,
        consent: ExplicitConsent,
    ) -> Result<ContributorSnapshot, ControlError> {
        policy.validate()?;
        consent.validate()?;
        if consent.policy_generation != policy.generation {
            return Err(ControlError::ConsentPolicyMismatch {
                consent_policy_generation: consent.policy_generation,
                policy_generation: policy.generation,
            });
        }
        if self.mode == ContributionMode::Active
            && self.policy == Some(policy)
            && self.active_consent == Some(consent)
        {
            return Ok(self.snapshot());
        }
        if !matches!(self.mode, ContributionMode::Off | ContributionMode::Stopped) {
            return Err(ControlError::TransitionNotAllowed {
                action: ControlAction::Activate,
                mode: self.mode,
            });
        }
        if consent.sequence <= self.last_accepted_consent_sequence {
            return Err(ControlError::StaleConsent {
                last_accepted: self.last_accepted_consent_sequence,
                supplied: consent.sequence,
            });
        }
        if policy.generation <= self.last_accepted_policy_generation {
            return Err(ControlError::StalePolicyGeneration {
                last_accepted: self.last_accepted_policy_generation,
                supplied: policy.generation,
            });
        }
        let next_generation = self.next_generation()?;
        self.generation = next_generation;
        self.mode = ContributionMode::Active;
        self.policy = Some(policy);
        self.active_consent = Some(consent);
        self.last_accepted_consent_sequence = consent.sequence;
        self.last_accepted_policy_generation = policy.generation;
        debug_assert!(self.validate().is_ok());
        Ok(self.snapshot())
    }

    /// Pauses an active controller while retaining its policy and consent.
    ///
    /// A retry while already paused is idempotent.
    ///
    /// # Errors
    ///
    /// Rejects every mode other than active/paused or generation exhaustion.
    pub fn pause(&mut self) -> Result<ContributorSnapshot, ControlError> {
        match self.mode {
            ContributionMode::Paused => return Ok(self.snapshot()),
            ContributionMode::Active => {}
            mode => {
                return Err(ControlError::TransitionNotAllowed {
                    action: ControlAction::Pause,
                    mode,
                });
            }
        }
        self.generation = self.next_generation()?;
        self.mode = ContributionMode::Paused;
        debug_assert!(self.validate().is_ok());
        Ok(self.snapshot())
    }

    /// Resumes a paused controller under its unchanged policy and consent.
    ///
    /// A retry while already active is idempotent. A draining controller cannot
    /// resume; finish or stop it and obtain fresh consent instead.
    ///
    /// # Errors
    ///
    /// Rejects every mode other than paused/active or generation exhaustion.
    pub fn resume(&mut self) -> Result<ContributorSnapshot, ControlError> {
        match self.mode {
            ContributionMode::Active => return Ok(self.snapshot()),
            ContributionMode::Paused => {}
            mode => {
                return Err(ControlError::TransitionNotAllowed {
                    action: ControlAction::Resume,
                    mode,
                });
            }
        }
        self.generation = self.next_generation()?;
        self.mode = ContributionMode::Active;
        debug_assert!(self.validate().is_ok());
        Ok(self.snapshot())
    }

    /// Begins an irreversible drain under the retained policy and consent.
    ///
    /// This model owns no jobs. A surrounding future integration would perform
    /// and verify actual cleanup before calling [`Self::complete_drain`]. A
    /// retry while already draining is idempotent.
    ///
    /// # Errors
    ///
    /// Rejects off/stopped state or generation exhaustion.
    pub fn begin_drain(&mut self) -> Result<ContributorSnapshot, ControlError> {
        match self.mode {
            ContributionMode::Draining => return Ok(self.snapshot()),
            ContributionMode::Active | ContributionMode::Paused => {}
            mode => {
                return Err(ControlError::TransitionNotAllowed {
                    action: ControlAction::BeginDrain,
                    mode,
                });
            }
        }
        self.generation = self.next_generation()?;
        self.mode = ContributionMode::Draining;
        debug_assert!(self.validate().is_ok());
        Ok(self.snapshot())
    }

    /// Completes a modeled drain, revokes consent, and removes the active policy.
    ///
    /// A retry after successful completion or an emergency stop is idempotent.
    /// This method certifies no process, socket, reservation, or file cleanup;
    /// those mechanisms do not exist in this crate.
    ///
    /// # Errors
    ///
    /// Rejects a mode that has not begun draining or generation exhaustion.
    pub fn complete_drain(&mut self) -> Result<ContributorSnapshot, ControlError> {
        match self.mode {
            ContributionMode::Stopped => return Ok(self.snapshot()),
            ContributionMode::Draining => {}
            mode => {
                return Err(ControlError::TransitionNotAllowed {
                    action: ControlAction::CompleteDrain,
                    mode,
                });
            }
        }
        self.generation = self.next_generation()?;
        self.clear_to_stopped();
        debug_assert!(self.validate().is_ok());
        Ok(self.snapshot())
    }

    /// Immediately stops the local model and revokes its active consent.
    ///
    /// Stop is infallible and idempotent so generation exhaustion cannot trap
    /// the controller in an active state. At `u64::MAX` the generation saturates
    /// while the safety transition still commits. This state-only operation
    /// cannot itself terminate a process or clean external resources.
    #[must_use]
    pub fn stop(&mut self) -> ContributorSnapshot {
        if matches!(self.mode, ContributionMode::Off | ContributionMode::Stopped) {
            return self.snapshot();
        }
        self.generation = self.generation.saturating_add(1);
        self.clear_to_stopped();
        debug_assert!(self.validate().is_ok());
        self.snapshot()
    }

    fn next_generation(&self) -> Result<u64, ControlError> {
        self.generation
            .checked_add(1)
            .ok_or(ControlError::GenerationExhausted)
    }

    fn clear_to_stopped(&mut self) {
        self.mode = ContributionMode::Stopped;
        self.policy = None;
        self.active_consent = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1_073_741_824;

    fn policy(generation: u64) -> ContributionPolicy {
        ContributionPolicy::new(
            generation,
            ResourceLimits::new(8_000, 32 * GIB, 1_000 * GIB, 100_000_000),
            ResourceLimits::new(2_000, 8 * GIB, 100 * GIB, 20_000_000),
            ResourceLimits::new(4_000, 16 * GIB, 400 * GIB, 40_000_000),
        )
        .expect("valid policy")
    }

    fn consent(sequence: u64, policy_generation: u64) -> ExplicitConsent {
        ExplicitConsent::new(sequence, policy_generation, ConsentAcknowledgements::ALL)
            .expect("valid consent")
    }

    #[test]
    fn controller_is_off_without_consent_or_capability() {
        let controller = ContributorController::new();
        let snapshot = controller.snapshot();
        assert_eq!(snapshot.generation(), 0);
        assert_eq!(snapshot.mode(), ContributionMode::Off);
        assert_eq!(snapshot.policy(), None);
        assert_eq!(snapshot.consent_sequence(), None);
        assert!(!snapshot.consent_is_active());
        assert!(!snapshot.synthetic_control_intake_open());
        assert!(controller.validate().is_ok());
    }

    #[test]
    fn exact_shareable_boundary_is_valid() {
        let policy = ContributionPolicy::new(
            1,
            ResourceLimits::new(2_000, 4 * GIB, 8 * GIB, 1_000),
            ResourceLimits::new(1_000, GIB, 2 * GIB, 250),
            ResourceLimits::new(1_000, 3 * GIB, 6 * GIB, 750),
        )
        .expect("cap may equal capacity minus protected floor");
        assert_eq!(policy.contribution_caps().cpu_millicores(), 1_000);
        assert_eq!(policy.protected_foreground().memory_bytes(), GIB);
    }

    #[test]
    fn missing_floor_and_compute_capacity_fail_closed() {
        assert_eq!(
            ContributionPolicy::new(
                1,
                ResourceLimits::new(1_000, GIB, GIB, 1),
                ResourceLimits::new(0, 1, 1, 1),
                ResourceLimits::new(1, 1, 1, 1),
            ),
            Err(ControlError::ProtectedFloorRequired(
                ResourceDimension::CpuMillicores
            ))
        );
        assert_eq!(
            ContributionPolicy::new(
                1,
                ResourceLimits::new(1_000, GIB, 0, 0),
                ResourceLimits::new(1, 1, 0, 0),
                ResourceLimits::new(0, 1, 0, 0),
            ),
            Err(ControlError::ComputeCapacityRequired(
                ResourceDimension::CpuMillicores
            ))
        );
    }

    #[test]
    fn explicit_consent_requires_every_acknowledgement() {
        for missing in [
            ConsentAcknowledgement::ResourceLimitsReviewed,
            ConsentAcknowledgement::LocalControlPlaneOnly,
            ConsentAcknowledgement::NoExternalJobsOrNetwork,
            ConsentAcknowledgement::NoRewardsOrValue,
        ] {
            let acknowledgements = ConsentAcknowledgements::ALL.without(missing);
            assert_eq!(
                ExplicitConsent::new(1, 1, acknowledgements),
                Err(ControlError::IncompleteConsentAcknowledgements)
            );
        }
    }

    #[test]
    fn normal_lifecycle_retains_then_revokes_exact_policy() {
        let mut controller = ContributorController::new();
        let policy = policy(7);
        let active = controller.activate(policy, consent(1, 7)).unwrap();
        assert_eq!(active.mode(), ContributionMode::Active);
        assert_eq!(active.policy(), Some(policy));
        assert!(active.synthetic_control_intake_open());

        let paused = controller.pause().unwrap();
        assert_eq!(paused.mode(), ContributionMode::Paused);
        assert_eq!(paused.policy(), Some(policy));
        assert!(!paused.synthetic_control_intake_open());

        assert_eq!(
            controller.resume().unwrap().mode(),
            ContributionMode::Active
        );
        assert_eq!(
            controller.begin_drain().unwrap().mode(),
            ContributionMode::Draining
        );
        let stopped = controller.complete_drain().unwrap();
        assert_eq!(stopped.mode(), ContributionMode::Stopped);
        assert_eq!(stopped.policy(), None);
        assert_eq!(stopped.consent_sequence(), None);
        assert_eq!(stopped.last_accepted_consent_sequence(), 1);
    }

    #[test]
    fn exact_retries_do_not_advance_generation() {
        let mut controller = ContributorController::new();
        let policy = policy(1);
        let consent = consent(1, 1);
        let active = controller.activate(policy, consent).unwrap();
        assert_eq!(controller.activate(policy, consent).unwrap(), active);
        let paused = controller.pause().unwrap();
        assert_eq!(controller.pause().unwrap(), paused);
        let resumed = controller.resume().unwrap();
        assert_eq!(controller.resume().unwrap(), resumed);
        let draining = controller.begin_drain().unwrap();
        assert_eq!(controller.begin_drain().unwrap(), draining);
        let stopped = controller.complete_drain().unwrap();
        assert_eq!(controller.complete_drain().unwrap(), stopped);
    }

    #[test]
    fn drain_cannot_be_resumed_or_reactivated() {
        let mut controller = ContributorController::new();
        controller.activate(policy(1), consent(1, 1)).unwrap();
        controller.begin_drain().unwrap();
        assert_eq!(
            controller.resume(),
            Err(ControlError::TransitionNotAllowed {
                action: ControlAction::Resume,
                mode: ContributionMode::Draining,
            })
        );
        assert_eq!(
            controller.activate(policy(1), consent(1, 1)),
            Err(ControlError::TransitionNotAllowed {
                action: ControlAction::Activate,
                mode: ContributionMode::Draining,
            })
        );
    }

    #[test]
    fn stop_is_infallible_even_when_generation_is_exhausted() {
        let mut controller = ContributorController::new();
        controller.activate(policy(1), consent(1, 1)).unwrap();
        controller.generation = u64::MAX;
        let stopped = controller.stop();
        assert_eq!(stopped.mode(), ContributionMode::Stopped);
        assert_eq!(stopped.generation(), u64::MAX);
        assert_eq!(stopped.policy(), None);
        assert!(controller.validate().is_ok());
    }

    #[test]
    fn generation_exhaustion_is_atomic_for_non_stop_transitions() {
        let mut controller = ContributorController::new();
        controller.activate(policy(1), consent(1, 1)).unwrap();
        controller.generation = u64::MAX;
        let before = controller.snapshot();
        assert_eq!(controller.pause(), Err(ControlError::GenerationExhausted));
        assert_eq!(controller.snapshot(), before);
    }

    #[test]
    fn validator_detects_private_state_corruption() {
        let mut controller = ContributorController::new();
        controller.mode = ContributionMode::Active;
        assert_eq!(
            controller.validate(),
            Err(ControlError::InvariantViolation(
                "mode, policy, and active consent disagree"
            ))
        );
    }
}
