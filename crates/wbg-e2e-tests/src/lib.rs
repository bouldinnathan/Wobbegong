//! Multi-daemon end-to-end integration and adversarial canary harness for the `wbg-*` stack.
//!
//! Provides capability-authenticated numeric IPv4 loopback (`127.0.0.1`) HTTP/1.1 + chunked
//! NDJSON test clients, multi-chunk media fixture builders (`PNG`, `GIF`, `MP4`), and recursive
//! on-disk canary leak scanners used by `crates/wbg-e2e-tests/tests/`.

#![forbid(unsafe_code)]

use core::fmt;
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::Path;

use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use wbg_daemon::{
    CAPABILITY_HEADER, DaemonConfig, DaemonHandle, DaemonIpcFile, parse_strict_loopback_ipc_addr,
    validate_loopback_ipc_addr,
};

/// Size of a single encrypted media chunk (`64 KiB`).
pub const MEDIA_CHUNK_BYTES: usize = 65_536;

/// Minimum multi-chunk fixture size (`> 150 KiB`, spanning `3` chunks of `<= 64 KiB`).
pub const DEFAULT_MULTICHUNK_FIXTURE_BYTES: usize = 165_000;

/// Percent-encodes a single URL path segment without ever emitting `?`.
#[must_use]
pub fn pct_encode_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
    for &b in raw.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// Builds a fast loopback [`DaemonConfig`] suitable for multi-daemon integration tests.
#[must_use]
pub fn test_daemon_config(data_dir: &Path, relay_enabled: bool) -> DaemonConfig {
    let mut cfg = DaemonConfig::new(data_dir);
    cfg.relay_enabled = relay_enabled;
    cfg.sync_interval = std::time::Duration::from_millis(110);
    cfg
}

/// Minimal async numeric-loopback (`127.0.0.1`) HTTP/1.1 + chunked NDJSON IPC client.
#[derive(Clone)]
pub struct IpcTestClient {
    ipc_addr: SocketAddr,
    capability: String,
}

impl fmt::Debug for IpcTestClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IpcTestClient")
            .field("ipc_addr", &self.ipc_addr)
            .field("capability", &"[REDACTED]")
            .finish()
    }
}

impl IpcTestClient {
    /// Creates an [`IpcTestClient`] connected to a live [`DaemonHandle`].
    #[must_use]
    pub fn from_handle(handle: &DaemonHandle) -> Self {
        Self {
            ipc_addr: handle.ipc_addr(),
            capability: handle.capability().to_string(),
        }
    }

    /// Creates an [`IpcTestClient`] from a parsed `<data-dir>/daemon-ipc.json` record.
    ///
    /// # Errors
    ///
    /// Returns an error string if `api_url` is not strict numeric IPv4 loopback (`127.0.0.1`).
    pub fn from_ipc_file(file: &DaemonIpcFile) -> Result<Self, String> {
        let authority = file
            .api_url
            .strip_prefix("http://")
            .ok_or_else(|| "daemon-ipc.json api_url missing http:// scheme".to_string())?;
        let addr = parse_strict_loopback_ipc_addr(authority)
            .map_err(|_| "non-loopback IPC address in daemon-ipc.json".to_string())?;
        validate_loopback_ipc_addr(addr)
            .map_err(|_| "non-loopback IPC socket address".to_string())?;
        Ok(Self {
            ipc_addr: addr,
            capability: file.capability.trim().to_string(),
        })
    }

    /// Bound `127.0.0.1:<port>` IPC address.
    #[must_use]
    pub const fn ipc_addr(&self) -> SocketAddr {
        self.ipc_addr
    }

    /// Sends a raw HTTP/1.1 request over numeric loopback with an optional `X-Wbg-Capability` override.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if socket connection, framing, or JSON decoding fails.
    pub async fn raw_request(
        &self,
        method: &str,
        raw_target: &str,
        capability_override: Option<&str>,
        body: Option<&Value>,
    ) -> io::Result<(u16, Value)> {
        let mut stream = TcpStream::connect(self.ipc_addr).await?;
        let body_bytes = match body {
            Some(val) => serde_json::to_vec(val)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
            None if method == "POST" => b"{}".to_vec(),
            None => Vec::new(),
        };

        let mut req_head = String::with_capacity(256);
        let _ = write!(
            req_head,
            "{method} {raw_target} HTTP/1.1\r\nHost: {}\r\n",
            self.ipc_addr
        );
        if let Some(cap) = capability_override {
            let _ = write!(req_head, "{CAPABILITY_HEADER}: {cap}\r\n");
        }
        let _ = write!(
            req_head,
            "Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body_bytes.len()
        );

        stream.write_all(req_head.as_bytes()).await?;
        if !body_bytes.is_empty() {
            stream.write_all(&body_bytes).await?;
        }
        stream.flush().await?;

        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await?;
        let hdr_end = resp
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP header end"))?;
        let head = std::str::from_utf8(&resp[..hdr_end])
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let status_code = head
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|tok| tok.parse::<u16>().ok())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid status line"))?;
        let parsed: Value = serde_json::from_slice(&resp[hdr_end + 4..])
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        Ok((status_code, parsed))
    }

    /// Executes an authenticated `GET` request to `path`.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] on transport or JSON decode failure.
    pub async fn get(&self, path: &str) -> io::Result<(u16, Value)> {
        self.raw_request("GET", path, Some(&self.capability), None)
            .await
    }

    /// Executes an authenticated `POST` request to `path` with JSON `body`.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] on transport or JSON decode failure.
    pub async fn post(&self, path: &str, body: &Value) -> io::Result<(u16, Value)> {
        self.raw_request("POST", path, Some(&self.capability), Some(body))
            .await
    }

    /// Opens a streaming chunked `POST /api/v1/events` NDJSON subscription.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if connecting or writing the HTTP subscription request fails.
    pub async fn subscribe_events(&self) -> io::Result<mpsc::UnboundedReceiver<Value>> {
        let mut stream = TcpStream::connect(self.ipc_addr).await?;
        let req = format!(
            "POST /api/v1/events HTTP/1.1\r\n\
             Host: {}\r\n\
             {CAPABILITY_HEADER}: {}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: 2\r\n\
             Connection: close\r\n\r\n{{}}",
            self.ipc_addr, self.capability
        );
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await?;

        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            loop {
                line.clear();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    return;
                }
                if line == "\r\n" {
                    break;
                }
            }
            loop {
                line.clear();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    break;
                }
                let Ok(chunk_len) = usize::from_str_radix(line.trim(), 16) else {
                    break;
                };
                if chunk_len == 0 {
                    break;
                }
                let mut buf = vec![0u8; chunk_len + 2];
                if reader.read_exact(&mut buf).await.is_err() {
                    break;
                }
                for raw_json in buf[..chunk_len].split(|&b| b == b'\n') {
                    if raw_json.iter().all(u8::is_ascii_whitespace) {
                        continue;
                    }
                    if let Ok(event) = serde_json::from_slice::<Value>(raw_json)
                        && tx.send(event).is_err()
                    {
                        return;
                    }
                }
            }
        });
        Ok(rx)
    }
}

/// Record of an unexpected plaintext canary occurrence found during raw byte scanning.
///
/// Never stores or prints the raw canary value or absolute host path.
#[derive(Clone, PartialEq, Eq)]
pub struct CanaryLeakHit {
    /// Relative artifact/file name within the scanned node root.
    pub relative_file: String,
    /// Symbolic canary identifier (e.g. `"dm_body_1"`).
    pub canary_label: String,
    /// Encoding representation that matched (`"raw-utf8"`, `"utf16le"`, or `"hex"`).
    pub encoding: &'static str,
    /// Byte offset inside the scanned file.
    pub byte_offset: usize,
}

impl fmt::Debug for CanaryLeakHit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CanaryLeakHit")
            .field("relative_file", &self.relative_file)
            .field("canary_label", &self.canary_label)
            .field("encoding", &self.encoding)
            .field("byte_offset", &self.byte_offset)
            .finish()
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn encode_utf16le(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(b);
        out.push(0);
    }
    out
}

/// Scans `haystack` for any raw/UTF-8, UTF-16LE, or lowercase-hex occurrence of `canaries`.
#[must_use]
pub fn scan_bytes_for_canaries(
    relative_file: &str,
    haystack: &[u8],
    canaries: &[(&str, &[u8])],
) -> Vec<CanaryLeakHit> {
    let mut hits = Vec::new();
    for &(label, raw_needle) in canaries {
        if raw_needle.is_empty() {
            continue;
        }
        if let Some(offset) = find_subslice(haystack, raw_needle) {
            hits.push(CanaryLeakHit {
                relative_file: relative_file.to_string(),
                canary_label: label.to_string(),
                encoding: "raw-utf8",
                byte_offset: offset,
            });
        }
        let utf16 = encode_utf16le(raw_needle);
        if let Some(offset) = find_subslice(haystack, &utf16) {
            hits.push(CanaryLeakHit {
                relative_file: relative_file.to_string(),
                canary_label: label.to_string(),
                encoding: "utf16le",
                byte_offset: offset,
            });
        }
        let hex_needle = hex::encode(raw_needle);
        if let Some(offset) = find_subslice(haystack, hex_needle.as_bytes()) {
            hits.push(CanaryLeakHit {
                relative_file: relative_file.to_string(),
                canary_label: label.to_string(),
                encoding: "hex",
                byte_offset: offset,
            });
        }
    }
    hits
}

/// Recursively scans every regular file at or under `target` for any canary leak.
///
/// # Errors
///
/// Returns [`io::Error`] if directory traversal or file reading fails.
pub fn scan_path_for_canaries(
    target: &Path,
    canaries: &[(&str, &[u8])],
) -> io::Result<Vec<CanaryLeakHit>> {
    let mut hits = Vec::new();
    if !target.exists() {
        return Ok(hits);
    }
    if target.is_file() {
        let name = target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("artifact");
        let bytes = fs::read(target)?;
        hits.extend(scan_bytes_for_canaries(name, &bytes, canaries));
        return Ok(hits);
    }
    scan_dir_recursive(target, target, canaries, &mut hits)?;
    Ok(hits)
}

fn scan_dir_recursive(
    base: &Path,
    current: &Path,
    canaries: &[(&str, &[u8])],
    hits: &mut Vec<CanaryLeakHit>,
) -> io::Result<()> {
    let mut entries: Vec<_> = fs::read_dir(current)?.collect::<io::Result<Vec<_>>>()?;
    entries.sort_by_key(fs::DirEntry::file_name);
    for entry in entries {
        let path = entry.path();
        let ft = entry.file_type()?;
        if ft.is_dir() {
            scan_dir_recursive(base, &path, canaries, hits)?;
        } else if ft.is_file() {
            let rel = path
                .strip_prefix(base)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let raw = fs::read(&path)?;
            hits.extend(scan_bytes_for_canaries(&rel, &raw, canaries));
        }
    }
    Ok(())
}

fn fill_multichunk_fixture(header: &[u8], canary: &[u8], total_len: usize) -> Vec<u8> {
    let size = total_len.max(DEFAULT_MULTICHUNK_FIXTURE_BYTES);
    let mut buf = Vec::with_capacity(size);
    for idx in 0..size {
        let mixed = ((idx.wrapping_mul(73)).wrapping_add(19)) % 251;
        buf.push(u8::try_from(mixed).unwrap_or(0));
    }
    buf[..header.len()].copy_from_slice(header);

    // Plant the plaintext canary inside EVERY 64 KiB chunk slice (`chunk 0`, `chunk 1`, `chunk 2`)
    // so that every encrypted chunk stored in `BlockStore` is proven free of plaintext leakage.
    for chunk_idx in 0..(size.div_ceil(MEDIA_CHUNK_BYTES)) {
        let chunk_start = chunk_idx * MEDIA_CHUNK_BYTES;
        let plant_offset = (chunk_start + 64).min(size.saturating_sub(canary.len()));
        if plant_offset >= header.len() && plant_offset + canary.len() <= size {
            buf[plant_offset..plant_offset + canary.len()].copy_from_slice(canary);
        }
    }
    buf
}

/// Builds a deterministic multi-chunk (`> 150 KiB`, 3x `64 KiB` chunks) static `PNG` fixture
/// embedding `canary` in every `64 KiB` chunk segment.
#[must_use]
pub fn build_multichunk_png_fixture(canary: &[u8], total_len: usize) -> Vec<u8> {
    const PNG_SIG: &[u8] = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";
    fill_multichunk_fixture(PNG_SIG, canary, total_len)
}

/// Builds a deterministic multi-chunk (`> 150 KiB`, 3x `64 KiB` chunks) animated `GIF89a` fixture
/// embedding `canary` in every `64 KiB` chunk segment.
#[must_use]
pub fn build_multichunk_gif_fixture(canary: &[u8], total_len: usize) -> Vec<u8> {
    const GIF_SIG: &[u8] = b"GIF89a\x20\x00\x20\x00\xf7\x00\x00";
    fill_multichunk_fixture(GIF_SIG, canary, total_len)
}

/// Builds a deterministic multi-chunk (`> 150 KiB`, 3x `64 KiB` chunks) `MP4` (`ftypmp42`) video
/// fixture embedding `canary` in every `64 KiB` chunk segment.
#[must_use]
pub fn build_multichunk_mp4_fixture(canary: &[u8], total_len: usize) -> Vec<u8> {
    const MP4_SIG: &[u8] = b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom";
    fill_multichunk_fixture(MP4_SIG, canary, total_len)
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn workspace_wiring_smoke() {
        assert_eq!(&wbg_crypto::SUITE_TAG, b"WBG0");
        assert_eq!(wbg_daemon::LOOPBACK_HOST, "127.0.0.1");
        assert_eq!(wbg_overlay::ENVELOPE_BUCKETS[0], 1024);
        assert_eq!(wbg_overlay::ENVELOPE_BUCKETS[4], 131_072);
        assert_eq!(wbg_vault::DEFAULT_BLOCKSTORE_QUOTA_BYTES, 268_435_456);
        assert_eq!(wbg_dht::MAX_SUBKEY_CIPHERTEXT_BYTES, 32_768);
        assert_eq!(pct_encode_segment("WBG0:abc"), "WBG0%3Aabc");
    }

    #[test]
    fn canary_scanner_detects_raw_utf16le_and_hex_leaks() {
        let tmp = TempDir::new().unwrap();
        let needle = b"CANARY_UNIT_SECRET_887766";
        let canaries: &[(&str, &[u8])] = &[("unit_secret", needle)];

        fs::write(tmp.path().join("clean.bin"), [0xAAu8; 512]).unwrap();
        assert!(
            scan_path_for_canaries(tmp.path(), canaries)
                .unwrap()
                .is_empty()
        );

        fs::write(
            tmp.path().join("raw.bin"),
            b"prefix CANARY_UNIT_SECRET_887766 suffix",
        )
        .unwrap();
        fs::write(tmp.path().join("utf16.bin"), encode_utf16le(needle)).unwrap();
        fs::write(tmp.path().join("hex.txt"), hex::encode(needle)).unwrap();

        let hits = scan_path_for_canaries(tmp.path(), canaries).unwrap();
        assert_eq!(hits.len(), 3);
        let dbg = format!("{hits:?}");
        assert!(
            !dbg.contains("CANARY_UNIT_SECRET_887766"),
            "CanaryLeakHit Debug must never echo secret canary value"
        );
    }

    #[test]
    fn multichunk_media_fixtures_span_three_64kib_chunks() {
        let canary = b"CANARY_MEDIA_CHUNK_CHECK";
        let png = build_multichunk_png_fixture(canary, 165_000);
        let gif = build_multichunk_gif_fixture(canary, 166_000);
        let mp4 = build_multichunk_mp4_fixture(canary, 170_000);

        assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
        assert!(gif.starts_with(b"GIF89a"));
        assert_eq!(&mp4[4..12], b"ftypmp42");

        for blob in [&png, &gif, &mp4] {
            assert!(blob.len() > 150 * 1024);
            assert_eq!(blob.len().div_ceil(MEDIA_CHUNK_BYTES), 3);
            for chunk in blob.chunks(MEDIA_CHUNK_BYTES) {
                assert!(find_subslice(chunk, canary).is_some());
            }
        }
    }
}
