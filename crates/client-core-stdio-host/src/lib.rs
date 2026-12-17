//! Strict standard-I/O projection for the synthetic ADR 0013 Linux client spike.
//!
//! This experimental crate implements the frozen
//! `org.wobbegong.client-core-stdio/v1` protocol expected by the Python GTK4
//! spike plus opt-in `org.wobbegong.client-core-stdio/v2` and
//! `org.wobbegong.client-core-stdio/v3` Linux experiments. Version 2 preserves
//! all version-1 operations and adds only closed synthetic room browsing.
//! Version 3 preserves both earlier surfaces and adds only a closed composer
//! preview plus deterministic metadata-only attachment lifecycle. No version
//! is a stable protocol, FFI/IPC promise, listener, daemon, production client,
//! package, or platform-support claim. At runtime the host reads standard
//! input and writes standard output; it performs no network, filesystem,
//! temporary-file, logging, secret-store, or process operation. Opaque
//! [`wobbegong_client_core_api`] handles remain inside [`StdioHost`].
//! The nondefault `response-lifetime-evidence` feature additionally compiles a
//! separate v4 connection-local capture/consume/release/invalidation experiment.
//! It does not authenticate IPC, join native lifecycle events, govern legacy
//! callers or enable production operations. See the crate README for its limits.
//!
//! The **crypto-economic moratorium** and **workload-safety moratorium** are
//! both unconditional. No value, wallet, reward, bid, external job, arbitrary
//! code, private AI work, training, or fine-tuning can cross this projection.
//! Platform delivery remains Linux desktop, GrapheneOS/no-Google, broader
//! Android, then Apple; this crate proves support for none of them.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
// Keep fail-closed compile-time policy assertions under Rust 1.91 Clippy.
#![allow(clippy::assertions_on_constants)]

use std::error::Error;
use std::fmt::{Display, Formatter};
use std::io::{ErrorKind, Read, Write};

mod host;
mod strict_json;

pub use host::StdioHost;

/// Frozen version-1 wire-protocol identifier expected by existing decoders.
pub const PROTOCOL_ID: &str = "org.wobbegong.client-core-stdio/v1";
/// Exact version-1 wire-protocol major version.
pub const PROTOCOL_MAJOR: u16 = 1;
/// Exact version-1 wire-protocol minor version.
pub const PROTOCOL_MINOR: u16 = 0;
/// Opt-in experimental room-browsing protocol identifier.
pub const PROTOCOL_V2_ID: &str = "org.wobbegong.client-core-stdio/v2";
/// Exact protocol-v2 major version.
pub const PROTOCOL_V2_MAJOR: u16 = 2;
/// Exact protocol-v2 minor version.
pub const PROTOCOL_V2_MINOR: u16 = 0;
/// Opt-in experimental composer and attachment-lifecycle protocol identifier.
pub const PROTOCOL_V3_ID: &str = "org.wobbegong.client-core-stdio/v3";
/// Exact protocol-v3 major version.
pub const PROTOCOL_V3_MAJOR: u16 = 3;
/// Exact protocol-v3 minor version.
pub const PROTOCOL_V3_MINOR: u16 = 0;
/// Feature-only synthetic delayed-response protocol identifier.
#[cfg(feature = "response-lifetime-evidence")]
pub const PROTOCOL_V4_ID: &str = "org.wobbegong.client-core-stdio/v4";
/// Maximum JSON payload size following the four-byte frame header.
pub const MAX_FRAME_BYTES: usize = 64 * 1_024;
/// Maximum JSON value depth after the root, matching the frozen Python decoder.
pub const MAX_JSON_DEPTH: usize = 8;
/// Maximum UTF-8 bytes in one JSON string value.
pub const MAX_STRING_BYTES: usize = 4 * 1_024;
/// Maximum elements in one JSON array.
pub const MAX_COLLECTION_ITEMS: usize = 128;
/// Maximum members in one JSON object.
pub const MAX_OBJECT_KEYS: usize = 32;
/// Maximum ASCII bytes in one JSON object key.
pub const MAX_KEY_BYTES: usize = 64;
/// Maximum nonnegative JSON integer and request identifier.
pub const MAX_INTEGER: u64 = (1_u64 << 63) - 1;
/// First required request identifier.
pub const FIRST_REQUEST_ID: u64 = 1;
/// Both moratoria are unconditionally active in the host and core.
pub const CRYPTO_ECONOMIC_MORATORIUM_ACTIVE: bool =
    wobbegong_client_core_api::CRYPTO_ECONOMIC_MORATORIUM_ACTIVE;
/// The workload-safety moratorium is unconditionally active.
pub const WORKLOAD_SAFETY_MORATORIUM_ACTIVE: bool =
    wobbegong_client_core_api::WORKLOAD_SAFETY_MORATORIUM_ACTIVE;
/// Required delivery order; none of these entries is a support claim.
pub const PLATFORM_DELIVERY_ORDER: [&str; 4] = [
    "linux_desktop",
    "grapheneos_no_google",
    "broader_android",
    "apple",
];

const _: () = assert!(CRYPTO_ECONOMIC_MORATORIUM_ACTIVE);
const _: () = assert!(WORKLOAD_SAFETY_MORATORIUM_ACTIVE);

/// Privacy-safe terminal host failure category.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostErrorCode {
    /// Standard input or output stopped unexpectedly.
    IoFailure,
    /// EOF occurred in a frame header or payload.
    TruncatedFrame,
    /// Frame length was zero or exceeded [`MAX_FRAME_BYTES`].
    InvalidFrameLength,
    /// JSON was malformed or violated a syntax/shape bound.
    InvalidJson,
    /// Request envelope, version, identifier, operation, or arguments violated the protocol.
    ProtocolViolation,
    /// The core could not be initialized or exactly negotiated.
    CoreInitializationFailed,
    /// The core returned a projection or error outside the frozen contract.
    CoreInvariantViolation,
    /// Contribution activation unexpectedly succeeded despite both moratoria.
    UnexpectedContributionSuccess,
    /// A generated response exceeded its fixed frame bound.
    OutputLimitExceeded,
}

/// Fixed-detail terminal host error.
///
/// It deliberately retains no operating-system message, JSON input, request
/// value, opaque handle, or core content.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostError {
    code: HostErrorCode,
}

impl HostError {
    pub(crate) const fn new(code: HostErrorCode) -> Self {
        Self { code }
    }

    /// Returns the fixed terminal category.
    #[must_use]
    pub const fn code(self) -> HostErrorCode {
        self.code
    }
}

impl Display for HostError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self.code {
            HostErrorCode::IoFailure => "standard-I/O failure",
            HostErrorCode::TruncatedFrame => "truncated standard-I/O frame",
            HostErrorCode::InvalidFrameLength => "invalid standard-I/O frame length",
            HostErrorCode::InvalidJson => "invalid bounded JSON",
            HostErrorCode::ProtocolViolation => "frozen protocol violation",
            HostErrorCode::CoreInitializationFailed => "synthetic core initialization failed",
            HostErrorCode::CoreInvariantViolation => "synthetic core invariant failed",
            HostErrorCode::UnexpectedContributionSuccess => {
                "mandatory contribution denial unexpectedly succeeded"
            }
            HostErrorCode::OutputLimitExceeded => "response exceeded fixed frame bound",
        })
    }
}

impl Error for HostError {}

fn read_into<R: Read>(reader: &mut R, output: &mut [u8]) -> Result<usize, HostError> {
    loop {
        match reader.read(output) {
            Ok(read) => return Ok(read),
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(_) => return Err(HostError::new(HostErrorCode::IoFailure)),
        }
    }
}

/// Reads one unsigned-u32-big-endian framed payload.
///
/// Clean EOF before any header byte returns `Ok(None)`. EOF after any header
/// or payload byte is a terminal [`HostErrorCode::TruncatedFrame`] error.
/// Length is validated before allocating the bounded payload.
///
/// # Errors
///
/// Returns a fixed I/O, truncation, or frame-length error.
pub fn read_frame<R: Read>(reader: &mut R) -> Result<Option<Vec<u8>>, HostError> {
    let mut header = [0_u8; 4];
    let mut header_read = 0;
    while header_read < header.len() {
        let read = read_into(reader, &mut header[header_read..])?;
        if read == 0 {
            return if header_read == 0 {
                Ok(None)
            } else {
                Err(HostError::new(HostErrorCode::TruncatedFrame))
            };
        }
        header_read += read;
    }
    let length = usize::try_from(u32::from_be_bytes(header))
        .map_err(|_| HostError::new(HostErrorCode::InvalidFrameLength))?;
    if length == 0 || length > MAX_FRAME_BYTES {
        return Err(HostError::new(HostErrorCode::InvalidFrameLength));
    }
    let mut payload = vec![0_u8; length];
    let mut payload_read = 0;
    while payload_read < payload.len() {
        let read = read_into(reader, &mut payload[payload_read..])?;
        if read == 0 {
            return Err(HostError::new(HostErrorCode::TruncatedFrame));
        }
        payload_read += read;
    }
    Ok(Some(payload))
}

/// Prefixes one nonempty bounded payload with its four-byte big-endian length.
///
/// # Errors
///
/// Rejects empty or oversized payloads before allocating the output frame.
pub fn frame_payload(payload: &[u8]) -> Result<Vec<u8>, HostError> {
    if payload.is_empty() || payload.len() > MAX_FRAME_BYTES {
        return Err(HostError::new(HostErrorCode::InvalidFrameLength));
    }
    let length = u32::try_from(payload.len())
        .map_err(|_| HostError::new(HostErrorCode::InvalidFrameLength))?;
    let capacity = payload
        .len()
        .checked_add(4)
        .ok_or_else(|| HostError::new(HostErrorCode::OutputLimitExceeded))?;
    let mut frame = Vec::with_capacity(capacity);
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

/// Writes and flushes one bounded frame.
///
/// # Errors
///
/// Returns a fixed length or standard-output failure.
pub fn write_frame<W: Write>(writer: &mut W, payload: &[u8]) -> Result<(), HostError> {
    let frame = frame_payload(payload)?;
    writer
        .write_all(&frame)
        .and_then(|()| writer.flush())
        .map_err(|_| HostError::new(HostErrorCode::IoFailure))
}

/// Runs one strictly sequential version-1 host session over supplied streams.
///
/// A clean frame-boundary EOF ends the session successfully. Any partial,
/// malformed, incompatible, or unsafe request is terminal and yields no error
/// frame. Valid modeled core errors are returned as frozen response frames and
/// the session remains available.
///
/// # Errors
///
/// Returns the first fixed framing, protocol, I/O, initialization, projection,
/// or mandatory-moratorium failure.
pub fn run_stdio_host<R: Read, W: Write>(reader: &mut R, writer: &mut W) -> Result<(), HostError> {
    let mut host = StdioHost::new()?;
    run_host_session(reader, writer, &mut host)
}

/// Runs one opt-in version-2 room-browsing session over supplied streams.
///
/// Version 2 retains every version-1 operation and adds only closed synthetic
/// room selection, timeline paging, search, and mark-read operations. A clean
/// frame-boundary EOF ends the session successfully. Any partial, malformed,
/// incompatible, or unsafe request is terminal and yields no error frame.
/// Valid modeled core errors are returned as exact response frames and the
/// session remains available.
///
/// # Errors
///
/// Returns the first fixed framing, protocol, I/O, initialization, projection,
/// or mandatory-moratorium failure.
pub fn run_stdio_host_v2<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
) -> Result<(), HostError> {
    let mut host = StdioHost::new_v2()?;
    run_host_session(reader, writer, &mut host)
}

/// Runs one opt-in version-3 composer and attachment-lifecycle session.
///
/// Version 3 retains every version-1 and version-2 operation and adds only
/// closed synthetic composer templates and deterministic metadata-only
/// attachment progress, failure, retry, and cancellation. It accepts no
/// arbitrary text, path, bytes, deadline, network target, workload, or value.
///
/// # Errors
///
/// Returns the first fixed framing, protocol, I/O, initialization, projection,
/// or mandatory-moratorium failure.
pub fn run_stdio_host_v3<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
) -> Result<(), HostError> {
    let mut host = StdioHost::new_v3()?;
    run_host_session(reader, writer, &mut host)
}

/// Runs a feature-only v4 synthetic delayed-response ownership session.
///
/// The connection owns all references; it is not authenticated IPC or a native
/// lifecycle join. Earlier protocols retain their exact independent behavior.
///
/// # Errors
/// Returns fixed framing, protocol, I/O, projection or invariant errors.
#[cfg(feature = "response-lifetime-evidence")]
pub fn run_stdio_host_v4<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
) -> Result<(), HostError> {
    let mut host = StdioHost::new_v4()?;
    run_host_session(reader, writer, &mut host)
}

fn run_host_session<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    host: &mut StdioHost,
) -> Result<(), HostError> {
    while let Some(payload) = read_frame(reader)? {
        let response = host.handle_payload(&payload)?;
        write_frame(writer, &response)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Read};

    use super::{HostErrorCode, MAX_FRAME_BYTES, frame_payload, read_frame, run_stdio_host};

    struct FragmentedReader<R> {
        inner: R,
        maximum_chunk: usize,
    }

    impl<R: Read> Read for FragmentedReader<R> {
        fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
            let length = output.len().min(self.maximum_chunk);
            self.inner.read(&mut output[..length])
        }
    }

    #[test]
    fn framing_is_unsigned_u32_big_endian_and_accepts_fragmented_reads() {
        let payload = br#"{"safe":true}"#;
        let frame = frame_payload(payload).expect("bounded payload frames");
        assert_eq!(&frame[..4], &[0, 0, 0, 13]);

        let mut reader = FragmentedReader {
            inner: Cursor::new(frame),
            maximum_chunk: 1,
        };
        assert_eq!(
            read_frame(&mut reader).expect("fragmented frame reads"),
            Some(payload.to_vec())
        );
        assert_eq!(
            read_frame(&mut reader).expect("clean EOF is explicit"),
            None
        );
    }

    #[test]
    fn empty_oversize_and_truncated_frames_fail_before_dispatch() {
        let oversized = u32::try_from(MAX_FRAME_BYTES + 1)
            .expect("fixed bound fits u32")
            .to_be_bytes();
        for (bytes, expected) in [
            (vec![0, 0, 0, 0], HostErrorCode::InvalidFrameLength),
            (oversized.to_vec(), HostErrorCode::InvalidFrameLength),
            (vec![0, 0], HostErrorCode::TruncatedFrame),
            (vec![0, 0, 0, 3, b'{'], HostErrorCode::TruncatedFrame),
        ] {
            let error = read_frame(&mut Cursor::new(bytes)).expect_err("frame is rejected");
            assert_eq!(error.code(), expected);
        }
        assert_eq!(
            frame_payload(&[]).expect_err("empty output rejects").code(),
            HostErrorCode::InvalidFrameLength
        );
        assert_eq!(
            frame_payload(&vec![0; MAX_FRAME_BYTES + 1])
                .expect_err("oversized output rejects")
                .code(),
            HostErrorCode::InvalidFrameLength
        );
    }

    #[test]
    fn sequential_runner_frames_a_response_and_accepts_clean_boundary_eof() {
        let payload = br#"{"arguments":{},"operation":"get_status","protocol":"org.wobbegong.client-core-stdio/v1","request_id":1,"version":{"major":1,"minor":0}}"#;
        let mut input = Cursor::new(frame_payload(payload).expect("request frames"));
        let mut output = Vec::new();
        run_stdio_host(&mut input, &mut output).expect("one request and clean EOF succeed");
        let response = read_frame(&mut Cursor::new(output))
            .expect("response frame reads")
            .expect("one response exists");
        let value: serde_json::Value =
            serde_json::from_slice(&response).expect("response JSON decodes");
        assert_eq!(value["ok"], true);
        assert_eq!(value["request_id"], 1);
    }
}
