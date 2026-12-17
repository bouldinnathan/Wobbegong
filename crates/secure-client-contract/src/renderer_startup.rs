//! Separate canonical renderer-startup syntax, never readiness or native authority.
//!
//! The renderer-protocol domain selects command/response/control v1 plus this
//! one-use startup exchange. It is NOT the legacy protocol-v1 hello and must
//! be selected explicitly on both encrypted lanes, without fallback.
use super::{Code, Error, Result, Sink, nonzero, small_reader};
use crate::response::{ProtocolLaneV1, ProtocolRoleV1};
use core::fmt;

/// Exact separate hello domain, encoded as an ASCII byte string.
pub const RENDERER_PROTOCOL_DOMAIN_V1: &[u8] = b"org.wobbegong.secure-client.renderer-protocol";
/// Exact one-use setup record domain, encoded as an ASCII byte string.
pub const RENDERER_STARTUP_DOMAIN_V1: &[u8] = b"org.wobbegong.secure-client.renderer-startup";
/// Complete record ceiling; neither byte parsing nor a record grants authority.
pub const MAX_RENDERER_STARTUP_BYTES_V1: usize = 1024;

/// Fixed startup direction/kind; these records use only the encrypted control lane.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RendererStartupKindV1 {
    /// GUI claims its renderer setup completed; not compositor or human evidence.
    Report,
    /// Core consumed that claim under its startup fences; not private-view approval.
    Accepted,
}
impl RendererStartupKindV1 {
    /// Fixed wire selector, never an application command or control number.
    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Self::Report => 1,
            Self::Accepted => 2,
        }
    }
}
impl TryFrom<u64> for RendererStartupKindV1 {
    type Error = crate::response::ResponseWireErrorV1;
    fn try_from(value: u64) -> Result<Self> {
        match value {
            1 => Ok(Self::Report),
            2 => Ok(Self::Accepted),
            _ => Err(Error(Code::UnknownSelector)),
        }
    }
}

/// Borrowed, unauthenticated declaration of the distinct renderer-startup suite.
pub struct UntrustedRendererProtocolHelloV1<'a> {
    attachment: &'a [u8; 16],
    role: ProtocolRoleV1,
    lane: ProtocolLaneV1,
}
impl<'a> UntrustedRendererProtocolHelloV1<'a> {
    /// Validate shape only. Actual role/lane/scope binding belongs to the owner.
    /// # Errors
    /// An all-zero attachment is invalid; no clock or transport is created.
    pub fn new(
        attachment: &'a [u8; 16],
        role: ProtocolRoleV1,
        lane: ProtocolLaneV1,
    ) -> Result<Self> {
        nonzero(attachment)?;
        Ok(Self {
            attachment,
            role,
            lane,
        })
    }
    /// Borrow the untrusted scope; never log it.
    #[must_use]
    pub const fn attachment(&self) -> &'a [u8; 16] {
        self.attachment
    }
    /// Claimed sender role, not authenticated identity.
    #[must_use]
    pub const fn role(&self) -> ProtocolRoleV1 {
        self.role
    }
    /// Claimed lane, to be matched against the actual encrypted lane.
    #[must_use]
    pub const fn lane(&self) -> ProtocolLaneV1 {
        self.lane
    }
}

/// Borrowed setup claim/receipt syntax with no display, path, PID or private payload.
pub struct UntrustedRendererStartupV1<'a> {
    attachment: &'a [u8; 16],
    kind: RendererStartupKindV1,
}
impl<'a> UntrustedRendererStartupV1<'a> {
    /// Validate syntax only; neither kind authenticates a renderer or human.
    /// # Errors
    /// Refuses an all-zero attachment.
    pub fn new(attachment: &'a [u8; 16], kind: RendererStartupKindV1) -> Result<Self> {
        nonzero(attachment)?;
        Ok(Self { attachment, kind })
    }
    /// Borrow the untrusted attachment scope; never log it.
    #[must_use]
    pub const fn attachment(&self) -> &'a [u8; 16] {
        self.attachment
    }
    /// Fixed directional record classification, not authority.
    #[must_use]
    pub const fn kind(&self) -> RendererStartupKindV1 {
        self.kind
    }
}

impl fmt::Debug for UntrustedRendererProtocolHelloV1<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UntrustedRendererProtocolHelloV1([redacted])")
    }
}
impl fmt::Debug for UntrustedRendererStartupV1<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UntrustedRendererStartupV1([redacted])")
    }
}

fn hello(s: &mut Sink<'_>, value: &UntrustedRendererProtocolHelloV1<'_>) -> Result<()> {
    s.head(5, 6)?;
    s.key(0)?;
    s.data(2, RENDERER_PROTOCOL_DOMAIN_V1)?;
    s.key(1)?;
    s.head(0, 1)?;
    s.key(2)?;
    s.token(value.attachment)?;
    s.key(3)?;
    s.head(0, u64::from(value.role.number()))?;
    s.key(4)?;
    s.head(0, u64::from(value.lane.number()))?;
    s.key(5)?;
    s.head(0, 1)
}
fn startup(s: &mut Sink<'_>, value: &UntrustedRendererStartupV1<'_>) -> Result<()> {
    s.head(5, 4)?;
    s.key(0)?;
    s.data(2, RENDERER_STARTUP_DOMAIN_V1)?;
    s.key(1)?;
    s.head(0, 1)?;
    s.key(2)?;
    s.token(value.attachment)?;
    s.key(3)?;
    s.head(0, u64::from(value.kind.number()))
}

fn length(write: impl FnOnce(&mut Sink<'_>) -> Result<()>) -> Result<usize> {
    let mut sink = Sink {
        output: None,
        position: 0,
        limit: MAX_RENDERER_STARTUP_BYTES_V1,
    };
    write(&mut sink)?;
    Ok(sink.position)
}
fn encode(
    length: usize,
    output: &mut [u8],
    write: impl FnOnce(&mut Sink<'_>) -> Result<()>,
) -> Result<usize> {
    if output.len() < length {
        return Err(Error(Code::BufferTooSmall));
    }
    let mut sink = Sink {
        output: Some(output),
        position: 0,
        limit: MAX_RENDERER_STARTUP_BYTES_V1,
    };
    write(&mut sink)?;
    Ok(sink.position)
}

/// Compute exact hello size without writing.
/// # Errors
/// Refuses invalid fields or the complete record bound.
pub fn encoded_renderer_protocol_hello_len_v1(
    value: &UntrustedRendererProtocolHelloV1<'_>,
) -> Result<usize> {
    length(|sink| hello(sink, value))
}
/// Encode a complete hello; a short output is unchanged, and its unused tail is untouched.
/// # Errors
/// Refuses invalid fields or insufficient output before any write.
pub fn encode_renderer_protocol_hello_into_v1(
    value: &UntrustedRendererProtocolHelloV1<'_>,
    output: &mut [u8],
) -> Result<usize> {
    encode(
        encoded_renderer_protocol_hello_len_v1(value)?,
        output,
        |sink| hello(sink, value),
    )
}
/// Decode only the new canonical hello, not a legacy suite or readiness record.
/// # Errors
/// Refuses wrong domain/version/suite, selectors/scope, bounds or noncanonical/trailing data.
pub fn decode_canonical_renderer_protocol_hello_v1(
    bytes: &[u8],
    maximum: usize,
) -> Result<UntrustedRendererProtocolHelloV1<'_>> {
    let mut r = small_reader(bytes, maximum)?;
    r.map(6)?;
    r.key(0)?;
    r.domain(RENDERER_PROTOCOL_DOMAIN_V1)?;
    r.key(1)?;
    if r.head(0)? != 1 {
        return Err(Error(Code::UnsupportedVersion));
    }
    r.key(2)?;
    let attachment = r.token()?;
    r.key(3)?;
    let role = r.selector()?;
    r.key(4)?;
    let lane = r.selector()?;
    r.key(5)?;
    if r.head(0)? != 1 {
        return Err(Error(Code::UnsupportedVersion));
    }
    r.finish()?;
    UntrustedRendererProtocolHelloV1::new(attachment, role, lane)
}

/// Compute exact setup record size without writing.
/// # Errors
/// Refuses invalid fields or the complete record bound.
pub fn encoded_renderer_startup_len_v1(value: &UntrustedRendererStartupV1<'_>) -> Result<usize> {
    length(|sink| startup(sink, value))
}
/// Encode one setup record, with no-write failure and untouched output tail.
/// # Errors
/// Refuses invalid fields or insufficient output before any write.
pub fn encode_renderer_startup_into_v1(
    value: &UntrustedRendererStartupV1<'_>,
    output: &mut [u8],
) -> Result<usize> {
    encode(encoded_renderer_startup_len_v1(value)?, output, |sink| {
        startup(sink, value)
    })
}
/// Decode only a complete canonical setup claim/receipt; no receipt is accepted here.
/// # Errors
/// Refuses wrong domain/version, scope/kind, bounds or noncanonical/trailing data.
pub fn decode_canonical_renderer_startup_v1(
    bytes: &[u8],
    maximum: usize,
) -> Result<UntrustedRendererStartupV1<'_>> {
    let mut r = small_reader(bytes, maximum)?;
    r.map(4)?;
    r.key(0)?;
    r.domain(RENDERER_STARTUP_DOMAIN_V1)?;
    r.key(1)?;
    if r.head(0)? != 1 {
        return Err(Error(Code::UnsupportedVersion));
    }
    r.key(2)?;
    let attachment = r.token()?;
    r.key(3)?;
    let kind = r.selector()?;
    r.finish()?;
    UntrustedRendererStartupV1::new(attachment, kind)
}
