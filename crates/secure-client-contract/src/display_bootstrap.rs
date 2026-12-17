//! Untrusted candidate display-bootstrap-v2 syntax, not descriptor or GUI admission.
//!
//! The offer declares five typed rights but this module cannot receive or validate
//! a descriptor. Digests are unverified input, certificates are bounded bytes,
//! and Ready is only a claim that requires a separately admitted encrypted suite.
//! No application runtime consumes these records. Existing v1 codecs are unchanged.
use core::fmt;

/// Exact candidate public offer/reply domain, without a terminating NUL.
pub const DISPLAY_BOOTSTRAP_DOMAIN_V2: &[u8] = b"org.wobbegong.client.display-bootstrap.v2";
/// Exact candidate encrypted readiness domain, without a terminating NUL.
pub const DISPLAY_READY_DOMAIN_V2: &[u8] = b"org.wobbegong.client.display-ready.v2";
/// Domain for the candidate length-prefixed offer/reply transcript hash.
/// This module neither computes the hash nor authenticates supplied digests.
pub const DISPLAY_TRANSCRIPT_DOMAIN_V2: &[u8] = b"org.wobbegong.client.display-transcript.v2";
/// Receiver-relative control-in/out, data-in/out FIFO roles, then display stream.
pub const DISPLAY_RIGHT_ROLES_V2: [u8; 5] = [1, 2, 3, 4, 5];
/// Maximum bytes in each public certificate-shaped field; not X.509 validation.
pub const MAX_DISPLAY_CERTIFICATE_BYTES_V2: usize = 4096;
/// Largest candidate offer/reply packet, excluding kernel ancillary data.
pub const MAX_DISPLAY_BOOTSTRAP_BYTES_V2: usize =
    DISPLAY_BOOTSTRAP_DOMAIN_V2.len() + 1 + 16 + 32 + 32 + 4 + 2 * MAX_DISPLAY_CERTIFICATE_BYTES_V2;
/// Exact encrypted Ready record size; no optional fields or trailing bytes.
pub const DISPLAY_READY_BYTES_V2: usize = DISPLAY_READY_DOMAIN_V2.len() + 1 + 16 + 32 + 32;

/// Content-free syntax/size refusal, never proof of descriptor cleanup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DisplayWireErrorV2;
impl fmt::Display for DisplayWireErrorV2 {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.write_str("display handoff syntax refused")
    }
}
impl core::error::Error for DisplayWireErrorV2 {}
type Result<T> = core::result::Result<T, DisplayWireErrorV2>;

/// Borrowed and forgeable candidate records; no authentication or issuance.
///
/// Fields are checked by length/encoding functions and by decoding. Public
/// certificates are not parsed as X.509. Hash fields may contain any 32 bytes;
/// their actual computation/comparison belongs to a future authenticated owner.
#[derive(Clone, Copy)]
#[allow(missing_docs)] // Field layouts and future obligations are in the handoff specification.
pub enum UntrustedDisplayBootstrapV2<'a> {
    Offer {
        attachment: &'a [u8; 16],
        grant: &'a [u8; 32],
        root_certificate: &'a [u8],
        leaf_certificate: &'a [u8],
    },
    Reply {
        attachment: &'a [u8; 16],
        grant: &'a [u8; 32],
        offer_sha256: &'a [u8; 32],
        root_certificate: &'a [u8],
        leaf_certificate: &'a [u8],
    },
}
impl fmt::Debug for UntrustedDisplayBootstrapV2<'_> {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.write_str(match self {
            Self::Offer { .. } => "UntrustedDisplayBootstrapV2::Offer([REDACTED])",
            Self::Reply { .. } => "UntrustedDisplayBootstrapV2::Reply([REDACTED])",
        })
    }
}

/// Borrowed mapped-state claim, not a readiness receipt, display grant or permit.
/// A future owner must consume this once on its admitted encrypted successor
/// control suite, check the computed transcript and all current lifetimes under
/// the original deadline. This type does not perform any of those checks.
#[derive(Clone, Copy)]
pub struct UntrustedDisplayReadyV2<'a> {
    /// Unverified association with one attachment; nonzero syntax only.
    pub attachment: &'a [u8; 16],
    /// Unverified association with one display grant; nonzero syntax only.
    pub grant: &'a [u8; 32],
    /// Unverified hash of the complete length-prefixed offer/reply transcript.
    pub transcript_sha256: &'a [u8; 32],
}
impl fmt::Debug for UntrustedDisplayReadyV2<'_> {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.write_str("UntrustedDisplayReadyV2([REDACTED])")
    }
}

fn binding(attachment: &[u8; 16], grant: &[u8; 32]) -> Result<()> {
    if *attachment == [0; 16] || *grant == [0; 32] {
        return Err(DisplayWireErrorV2);
    }
    Ok(())
}

fn certificates(root: &[u8], leaf: &[u8]) -> Result<usize> {
    if !(1..=MAX_DISPLAY_CERTIFICATE_BYTES_V2).contains(&root.len())
        || !(1..=MAX_DISPLAY_CERTIFICATE_BYTES_V2).contains(&leaf.len())
    {
        return Err(DisplayWireErrorV2);
    }
    Ok(4 + root.len() + leaf.len())
}

/// Validate the complete candidate shape and compute its bounded encoded size.
///
/// # Errors
/// Zero attachment/grant or a certificate outside its exact size bounds.
pub fn encoded_display_bootstrap_len_v2(value: &UntrustedDisplayBootstrapV2<'_>) -> Result<usize> {
    let (attachment, grant, root, leaf, extra) = match value {
        UntrustedDisplayBootstrapV2::Offer {
            attachment,
            grant,
            root_certificate,
            leaf_certificate,
        } => (
            attachment,
            grant,
            root_certificate,
            leaf_certificate,
            DISPLAY_RIGHT_ROLES_V2.len(),
        ),
        UntrustedDisplayBootstrapV2::Reply {
            attachment,
            grant,
            root_certificate,
            leaf_certificate,
            ..
        } => (attachment, grant, root_certificate, leaf_certificate, 32),
    };
    binding(attachment, grant)?;
    Ok(DISPLAY_BOOTSTRAP_DOMAIN_V2.len() + 1 + 16 + 32 + extra + certificates(root, leaf)?)
}

struct Writer<'a> {
    bytes: &'a mut [u8],
    position: usize,
}
impl Writer<'_> {
    fn put(&mut self, bytes: &[u8]) {
        // Every public encoder preflights the complete shape and exact output
        // length before constructing this writer. No external failure follows.
        let end = self.position + bytes.len();
        self.bytes[self.position..end].copy_from_slice(bytes);
        self.position = end;
    }
    fn certificate(&mut self, value: &[u8], length: u16) {
        self.put(&length.to_be_bytes());
        self.put(value);
    }
}

/// Encode into caller-owned output, leaving the tail and all output on error unchanged.
///
/// # Errors
/// Invalid candidate shape or insufficient output space. No descriptor is sent.
pub fn encode_display_bootstrap_into_v2(
    value: &UntrustedDisplayBootstrapV2<'_>,
    output: &mut [u8],
) -> Result<usize> {
    let size = encoded_display_bootstrap_len_v2(value)?;
    if output.len() < size {
        return Err(DisplayWireErrorV2);
    }
    let (root, leaf) = match value {
        UntrustedDisplayBootstrapV2::Offer {
            root_certificate,
            leaf_certificate,
            ..
        }
        | UntrustedDisplayBootstrapV2::Reply {
            root_certificate,
            leaf_certificate,
            ..
        } => (root_certificate, leaf_certificate),
    };
    let root_len = u16::try_from(root.len()).map_err(|_| DisplayWireErrorV2)?;
    let leaf_len = u16::try_from(leaf.len()).map_err(|_| DisplayWireErrorV2)?;
    let mut writer = Writer {
        bytes: &mut output[..size],
        position: 0,
    };
    writer.put(DISPLAY_BOOTSTRAP_DOMAIN_V2);
    match value {
        UntrustedDisplayBootstrapV2::Offer {
            attachment,
            grant,
            root_certificate,
            leaf_certificate,
        } => {
            writer.put(&[1]);
            writer.put(*attachment);
            writer.put(*grant);
            writer.put(&DISPLAY_RIGHT_ROLES_V2);
            writer.certificate(root_certificate, root_len);
            writer.certificate(leaf_certificate, leaf_len);
        }
        UntrustedDisplayBootstrapV2::Reply {
            attachment,
            grant,
            offer_sha256,
            root_certificate,
            leaf_certificate,
        } => {
            writer.put(&[2]);
            writer.put(*attachment);
            writer.put(*grant);
            writer.put(*offer_sha256);
            writer.certificate(root_certificate, root_len);
            writer.certificate(leaf_certificate, leaf_len);
        }
    }
    Ok(size)
}

struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        let end = self.position.checked_add(count).ok_or(DisplayWireErrorV2)?;
        let value = self
            .bytes
            .get(self.position..end)
            .ok_or(DisplayWireErrorV2)?;
        self.position = end;
        Ok(value)
    }
    fn array<const N: usize>(&mut self) -> Result<&'a [u8; N]> {
        self.take(N)?.try_into().map_err(|_| DisplayWireErrorV2)
    }
    fn certificate(&mut self) -> Result<&'a [u8]> {
        let length = usize::from(u16::from_be_bytes(*self.array()?));
        if !(1..=MAX_DISPLAY_CERTIFICATE_BYTES_V2).contains(&length) {
            return Err(DisplayWireErrorV2);
        }
        self.take(length)
    }
    fn end(&self) -> Result<()> {
        if self.position != self.bytes.len() {
            return Err(DisplayWireErrorV2);
        }
        Ok(())
    }
}

/// Decode only the exact v2 domain/layout into borrowed, unauthenticated fields.
///
/// # Errors
/// Unknown domain/tag/rights ordering, missing/trailing/oversized bytes, invalid
/// lengths or zero binding. Valid syntax says nothing about ancillary rights.
pub fn decode_display_bootstrap_v2(bytes: &[u8]) -> Result<UntrustedDisplayBootstrapV2<'_>> {
    if bytes.len() > MAX_DISPLAY_BOOTSTRAP_BYTES_V2 {
        return Err(DisplayWireErrorV2);
    }
    let mut reader = Reader { bytes, position: 0 };
    if reader.take(DISPLAY_BOOTSTRAP_DOMAIN_V2.len())? != DISPLAY_BOOTSTRAP_DOMAIN_V2 {
        return Err(DisplayWireErrorV2);
    }
    let tag = reader.array::<1>()?[0];
    let attachment = reader.array()?;
    let grant = reader.array()?;
    binding(attachment, grant)?;
    let value = match tag {
        1 => {
            if reader.take(5)? != DISPLAY_RIGHT_ROLES_V2 {
                return Err(DisplayWireErrorV2);
            }
            UntrustedDisplayBootstrapV2::Offer {
                attachment,
                grant,
                root_certificate: reader.certificate()?,
                leaf_certificate: reader.certificate()?,
            }
        }
        2 => UntrustedDisplayBootstrapV2::Reply {
            attachment,
            grant,
            offer_sha256: reader.array()?,
            root_certificate: reader.certificate()?,
            leaf_certificate: reader.certificate()?,
        },
        _ => return Err(DisplayWireErrorV2),
    };
    reader.end()?;
    Ok(value)
}

/// Encode one fixed mapped-state claim; no partial output on invalid input/space.
///
/// # Errors
/// Zero binding or insufficient output. This does not authorize plaintext IPC.
pub fn encode_display_ready_into_v2(
    value: &UntrustedDisplayReadyV2<'_>,
    output: &mut [u8],
) -> Result<usize> {
    binding(value.attachment, value.grant)?;
    if output.len() < DISPLAY_READY_BYTES_V2 {
        return Err(DisplayWireErrorV2);
    }
    let mut writer = Writer {
        bytes: &mut output[..DISPLAY_READY_BYTES_V2],
        position: 0,
    };
    writer.put(DISPLAY_READY_DOMAIN_V2);
    writer.put(&[1]);
    writer.put(value.attachment);
    writer.put(value.grant);
    writer.put(value.transcript_sha256);
    Ok(DISPLAY_READY_BYTES_V2)
}

/// Decode one exact-size, untrusted mapped claim, without accepting readiness.
///
/// # Errors
/// Wrong size/domain/kind or zero binding. No clock or replay state is consulted.
pub fn decode_display_ready_v2(bytes: &[u8]) -> Result<UntrustedDisplayReadyV2<'_>> {
    if bytes.len() != DISPLAY_READY_BYTES_V2 {
        return Err(DisplayWireErrorV2);
    }
    let mut reader = Reader { bytes, position: 0 };
    if reader.take(DISPLAY_READY_DOMAIN_V2.len())? != DISPLAY_READY_DOMAIN_V2
        || reader.array::<1>()?[0] != 1
    {
        return Err(DisplayWireErrorV2);
    }
    let value = UntrustedDisplayReadyV2 {
        attachment: reader.array()?,
        grant: reader.array()?,
        transcript_sha256: reader.array()?,
    };
    binding(value.attachment, value.grant)?;
    reader.end()?;
    Ok(value)
}
