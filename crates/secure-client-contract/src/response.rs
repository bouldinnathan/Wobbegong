//! Borrowed experimental responses and controls. Every value is untrusted syntax.
use crate::command::{CommandKindV1, UntrustedReferenceV1};
use crate::response_values::Result;
pub use crate::response_values::*;
pub use crate::response_views::*;
use core::fmt;

/// Core-to-GUI syntax, not a native result, issued capability or publication permit.
/// `UntrustedResponseEnvelopeV1::new` and decoding validate its complete shape.
#[allow(missing_docs)] // Exact fields and discriminants are documented in the schema.
pub enum UntrustedResponseV1<'a> {
    RequestRejected {
        request_number: u64,
        command: CommandKindV1,
        refusal: RefusalV1,
    },
    RequestAccepted {
        request_number: u64,
        command: CommandKindV1,
        request: UntrustedReferenceV1<'a>,
    },
    TerminalNotice {
        request_number: u64,
        command: CommandKindV1,
        request: UntrustedReferenceV1<'a>,
        terminal_token: &'a [u8; 16],
        completion: CompletionV1,
        effect: EffectDispositionV1,
        refusal: Option<RefusalV1>,
        view_token: Option<&'a [u8; 16]>,
    },
    ViewReady {
        request_number: u64,
        command: CommandKindV1,
        view_token: &'a [u8; 16],
        view_kind: ViewKindV1,
        projection_generation: u64,
    },
    ViewDelivery {
        control_number: u64,
        view_token: &'a [u8; 16],
        projection_generation: u64,
        remaining_age_ms: u16,
        payload: UntrustedViewV1<'a>,
    },
    ViewUnavailable {
        control_number: u64,
        refusal: RefusalV1,
    },
    ObservationUpdate {
        subscription_token: &'a [u8; 16],
        sequence: u64,
        view_token: &'a [u8; 16],
        view_kind: ViewKindV1,
        projection_generation: u64,
    },
    ObservationEnded {
        subscription_token: &'a [u8; 16],
        sequence: u64,
        reason: ObservationEndReasonV1,
    },
    Invalidation {
        projection_generation: u64,
        state: LifecycleStateV1,
        terminal: bool,
    },
    ControlReceipt {
        control_number: u64,
        control: ControlKindV1,
        disposition: ControlDispositionV1,
    },
}
impl UntrustedResponseV1<'_> {
    /// Fixed response selector, not an operation outcome assertion by this crate.
    #[must_use]
    pub const fn kind(&self) -> ResponseKindV1 {
        match self {
            Self::RequestRejected { .. } => ResponseKindV1::RequestRejected,
            Self::RequestAccepted { .. } => ResponseKindV1::RequestAccepted,
            Self::TerminalNotice { .. } => ResponseKindV1::TerminalNotice,
            Self::ViewReady { .. } => ResponseKindV1::ViewReady,
            Self::ViewDelivery { .. } => ResponseKindV1::ViewDelivery,
            Self::ViewUnavailable { .. } => ResponseKindV1::ViewUnavailable,
            Self::ObservationUpdate { .. } => ResponseKindV1::ObservationUpdate,
            Self::ObservationEnded { .. } => ResponseKindV1::ObservationEnded,
            Self::Invalidation { .. } => ResponseKindV1::Invalidation,
            Self::ControlReceipt { .. } => ResponseKindV1::ControlReceipt,
        }
    }
    /// Required encrypted lane. Does not perform I/O or validate peer direction.
    #[must_use]
    pub const fn lane(&self) -> ProtocolLaneV1 {
        match self {
            Self::ViewUnavailable { .. }
            | Self::ObservationEnded { .. }
            | Self::Invalidation { .. }
            | Self::ControlReceipt { .. } => ProtocolLaneV1::Control,
            _ => ProtocolLaneV1::Data,
        }
    }
    /// Whether this record needs the separately reserved opaque control slot.
    /// This label never proves that an invalidation is authentic or applied.
    #[must_use]
    pub const fn requires_reserved_control(&self) -> bool {
        matches!(self, Self::Invalidation { .. })
    }
}

/// Shape-checked borrowed response. Authentication and current ownership are absent.
pub struct UntrustedResponseEnvelopeV1<'a> {
    pub(crate) attachment: &'a [u8; 16],
    pub(crate) record: UntrustedResponseV1<'a>,
}
impl<'a> UntrustedResponseEnvelopeV1<'a> {
    /// Validate all fields, cross-field rules and complete encoded record budget.
    /// # Errors
    /// Refuses invalid syntax without allocating, publishing or retaining a copy.
    pub fn new(attachment: &'a [u8; 16], record: UntrustedResponseV1<'a>) -> Result<Self> {
        let value = Self { attachment, record };
        crate::encoded_response_len_v1(&value)?;
        Ok(value)
    }
    /// Borrow the untrusted attachment candidate; never log it.
    #[must_use]
    pub const fn attachment(&self) -> &'a [u8; 16] {
        self.attachment
    }
    /// Borrow fields for later authenticated, owner-bound interpretation.
    #[must_use]
    pub const fn record(&self) -> &UntrustedResponseV1<'a> {
        &self.record
    }
}

/// GUI-to-core controls; none is an ordinary command-v1 opcode.
#[allow(missing_docs)] // Fixed argument meanings are specified in the new schema.
pub enum UntrustedControlV1<'a> {
    ConsumeView {
        view_token: &'a [u8; 16],
    },
    ReleaseView {
        view_token: &'a [u8; 16],
    },
    AcknowledgeTerminal {
        request: UntrustedReferenceV1<'a>,
        terminal_token: &'a [u8; 16],
    },
    StopObservation {
        subscription_token: &'a [u8; 16],
    },
    ReleaseResource {
        resource: UntrustedReferenceV1<'a>,
    },
}
impl UntrustedControlV1<'_> {
    /// Exact separate control selector, not authorization to perform it.
    #[must_use]
    pub const fn kind(&self) -> ControlKindV1 {
        match self {
            Self::ConsumeView { .. } => ControlKindV1::ConsumeView,
            Self::ReleaseView { .. } => ControlKindV1::ReleaseView,
            Self::AcknowledgeTerminal { .. } => ControlKindV1::AcknowledgeTerminal,
            Self::StopObservation { .. } => ControlKindV1::StopObservation,
            Self::ReleaseResource { .. } => ControlKindV1::ReleaseResource,
        }
    }
}
/// Shape-only control envelope. The caller must enforce exact-next sequencing.
pub struct UntrustedControlRequestV1<'a> {
    pub(crate) attachment: &'a [u8; 16],
    pub(crate) number: u64,
    pub(crate) control: UntrustedControlV1<'a>,
}
impl<'a> UntrustedControlRequestV1<'a> {
    /// Validate nonzero scope/sequence, typed arguments and the 1024-byte ceiling.
    /// # Errors
    /// Refuses invalid control syntax; no resource is consumed/released here.
    pub fn new(
        attachment: &'a [u8; 16],
        number: u64,
        control: UntrustedControlV1<'a>,
    ) -> Result<Self> {
        let value = Self {
            attachment,
            number,
            control,
        };
        crate::encoded_control_len_v1(&value)?;
        Ok(value)
    }
    /// Untrusted scope; not an authenticated peer binding.
    #[must_use]
    pub const fn attachment(&self) -> &'a [u8; 16] {
        self.attachment
    }
    /// Candidate control number; a parse does not advance any high-water mark.
    #[must_use]
    pub const fn control_number(&self) -> u64 {
        self.number
    }
    /// Borrow the untrusted control candidate.
    #[must_use]
    pub const fn control(&self) -> &UntrustedControlV1<'a> {
        &self.control
    }
}

/// Exact composite-suite declaration, not implemented negotiation or peer admission.
/// Suite one comprises command-v1 plus this response/control/view grammar.
pub struct UntrustedProtocolHelloV1<'a> {
    pub(crate) attachment: &'a [u8; 16],
    pub(crate) role: ProtocolRoleV1,
    pub(crate) lane: ProtocolLaneV1,
}
impl<'a> UntrustedProtocolHelloV1<'a> {
    /// Validate a nonzero declared attachment and fixed role/lane/suite grammar.
    /// # Errors
    /// Rejects invalid syntax. A role selector cannot make the caller core or GUI.
    pub fn new(
        attachment: &'a [u8; 16],
        role: ProtocolRoleV1,
        lane: ProtocolLaneV1,
    ) -> Result<Self> {
        let value = Self {
            attachment,
            role,
            lane,
        };
        crate::encoded_protocol_hello_len_v1(&value)?;
        Ok(value)
    }
    /// Untrusted attachment declaration.
    #[must_use]
    pub const fn attachment(&self) -> &'a [u8; 16] {
        self.attachment
    }
    /// Claimed sender role, not authenticated process identity.
    #[must_use]
    pub const fn role(&self) -> ProtocolRoleV1 {
        self.role
    }
    /// Claimed encrypted lane, to match against the actual transport later.
    #[must_use]
    pub const fn lane(&self) -> ProtocolLaneV1 {
        self.lane
    }
}

macro_rules! redacted {
    ($($name:ident),+ $(,)?) => { $(
        impl fmt::Debug for $name<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "([redacted])"))
            }
        }
    )+ };
}
redacted!(
    UntrustedResponseV1,
    UntrustedResponseEnvelopeV1,
    UntrustedControlV1,
    UntrustedControlRequestV1,
    UntrustedProtocolHelloV1
);
