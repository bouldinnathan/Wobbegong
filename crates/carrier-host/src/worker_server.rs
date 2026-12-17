//! Blocking worker-side stream pump, never a trusted-core async executor.
use super::worker_wire::HEADER_BYTES;
use super::{
    MAX_WORKER_FRAME_BYTES_V1, WORKER_BOOTSTRAP_BYTES_V1, WorkerFrameV1, WorkerIpcError,
    WorkerServerV1,
};
use std::io::{Read, Write};
use wobbegong_carrier_api::CarrierAdapterV1;
use zeroize::Zeroizing;

/// Reads a single bounded frame; length is checked before allocation.
///
/// # Errors
/// All I/O, truncated, over-bound and malformed-frame failures are redacted.
/// Clean EOF returns None; a session decides whether that EOF is permitted.
/// This blocking helper has no wall-clock deadline. A supervisor must enforce it.
pub fn read_worker_frame_v1(
    reader: &mut impl Read,
) -> Result<Option<WorkerFrameV1>, WorkerIpcError> {
    let mut length = [0_u8; 4];
    loop {
        match reader.read(&mut length[..1]) {
            Ok(0) => return Ok(None),
            Ok(1) => break,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            _ => return Err(WorkerIpcError),
        }
    }
    reader
        .read_exact(&mut length[1..])
        .map_err(|_| WorkerIpcError)?;
    let size = usize::try_from(u32::from_be_bytes(length)).map_err(|_| WorkerIpcError)?;
    if !(HEADER_BYTES + 13..=MAX_WORKER_FRAME_BYTES_V1 - 4).contains(&size) {
        return Err(WorkerIpcError);
    }
    let mut bytes = vec![0; size + 4];
    bytes[..4].copy_from_slice(&length);
    reader
        .read_exact(&mut bytes[4..])
        .map_err(|_| WorkerIpcError)?;
    WorkerFrameV1::from_untrusted_bytes(&bytes).map(Some)
}

/// Writes and flushes one exact encrypted frame.
///
/// # Errors
/// Any partial-write/flush failure is terminal for the caller's session; never
/// retry this helper with the same frame after uncertain I/O.
pub fn write_worker_frame_v1(
    writer: &mut impl Write,
    frame: &WorkerFrameV1,
) -> Result<(), WorkerIpcError> {
    writer
        .write_all(frame.as_bytes())
        .and_then(|()| writer.flush())
        .map_err(|_| WorkerIpcError)
}

/// Runs the blocking worker engine on private inherited streams.
///
/// The first 88 input bytes are private OS-protected bootstrap material, not an
/// encrypted/network bootstrap. Every following frame is AEAD protected.
/// The adapter never receives bootstrap/session keys, journal state or paths.
/// This function does not sandbox code, supervise descendants, impose deadlines,
/// admit executable artifacts or turn EOF into proof of no carrier effect.
///
/// # Errors
/// Startup, unauthenticated/malformed frames, unexpected EOF, or output failure
/// closes without printing the input or an exception. Cleanup is best effort;
/// a real supervisor must still own termination and reap before quiescence.
pub fn serve_worker_v1(
    reader: &mut impl Read,
    writer: &mut impl Write,
    adapter: &mut impl CarrierAdapterV1,
) -> Result<(), WorkerIpcError> {
    serve(reader, writer, adapter, WorkerServerV1::handle)
}

/// Runs the explicit keyless `FileBundle` worker using the same encrypted pump.
/// Bundle authentication keys and filesystem paths are never accepted. Export
/// is read-only; import stages untrusted sealed data, not endpoint authority.
/// # Errors
/// Same bounded framing, I/O and cleanup requirements as `serve_worker_v1`.
pub fn serve_file_worker_v1(
    reader: &mut impl Read,
    writer: &mut impl Write,
    adapter: &mut wobbegong_carrier_file::FileBundleAdapter,
) -> Result<(), WorkerIpcError> {
    serve(reader, writer, adapter, WorkerServerV1::handle_file)
}

fn serve<A: CarrierAdapterV1>(
    reader: &mut impl Read,
    writer: &mut impl Write,
    adapter: &mut A,
    handle: fn(&mut WorkerServerV1, &[u8], &mut A) -> Result<WorkerFrameV1, WorkerIpcError>,
) -> Result<(), WorkerIpcError> {
    let result = (|| {
        let mut bootstrap = Zeroizing::new([0; WORKER_BOOTSTRAP_BYTES_V1]);
        reader
            .read_exact(bootstrap.as_mut())
            .map_err(|_| WorkerIpcError)?;
        let mut server = WorkerServerV1::from_bootstrap(bootstrap.as_ref())?;
        drop(bootstrap);
        write_worker_frame_v1(writer, &server.ready(adapter)?)?;
        while !server.is_closed() {
            let frame = read_worker_frame_v1(reader)?.ok_or(WorkerIpcError)?;
            let reply = handle(&mut server, frame.as_bytes(), adapter)?;
            write_worker_frame_v1(writer, &reply)?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = adapter.close();
    }
    result
}
